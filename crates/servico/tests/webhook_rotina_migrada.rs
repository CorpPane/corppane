//! Testes E2E da tarefa `nucleo-webhook-rotina-migrada-descartado-20261228`:
//! - Rotina migrada (`rotinas_so.ligada = 0` e `agenda_itens` com `dono_motor = novo`, `ligada = 1`,
//!   `autoridade = 'rotina'`) recebe webhook em `POST /api/orq/webhooks/rotinas/{slug}` e gera
//!   execução no motor novo com `origem_disparo = 'webhook'`, `autoridade = 'app'` e dados do aviso
//!   entregues ao gate e ao agente (zero execução no legado);
//! - Caso `so-suporte-nota-plantao` com os DOIS cadastros ligados (`rotinas_so.ligada = 1` e
//!   `agenda_itens.ligada = 1`, `dono_motor = novo`): exatamente UMA execução só, no motor novo;
//! - Respeita `ligada = 0`, `suspensa_por != ''` (inclusive `manual` e `freio`) e `dono_motor = pausado`,
//!   devolvendo resposta honesta (`ok: false`, status não-2xx; descartado nunca volta como `ok`);
//! - Respeita espera mínima (`gatilho_espera_min`) e uma execução por vez: avisos no meio viram
//!   UM pendente só consolidado com os dados mais recentes, drenado depois em 1 execução no motor novo;
//! - Com executor A6 desligado (`agendador_ligado = false`), devolve resposta honesta `503` sem
//!   cair no motor antigo.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use i2_comum::{Ambiente, bearer, pedir, subir_com};
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_agenda::c6::avisos::PoliticaAviso;
use nucleo_agenda::c6::execucao::{ModoExecScript, PoliticaConcorrencia, PoliticaMisfire};
use nucleo_agenda::c6::fontes_e_bastidores::{
    AutoridadeAgenda, DonoMotor, FonteAgenda, QuandoAgenda,
};
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{ItemAgendaRegistro, NovoItemAgendaC6, NovoScriptC6};
use nucleo_agenda::rotinas_so::EntradaCriarRotina;
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};
use servico::i2_comum::guardar_confirmacao;
use sqlx::Row;

fn agora_s() -> i64 {
    servico::util::agora_unix()
}

fn novo_desafio_id() -> String {
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(
        format!("wh-mig-test-{n}-{}", servico::i2_comum::agora_ms()).as_bytes(),
    )
}

async fn subir_a6(ligado: bool) -> Ambiente {
    let amb = subir_com(|cfg| {
        cfg.cadernos.c6_agenda.agendador_ligado = ligado;
    })
    .await;
    let t = servico::i2_comum::agora_ms();
    sqlx::query(
        "INSERT OR REPLACE INTO pessoas (email, nome, usuario, criado_em, visto_em) \
         VALUES ('adm@exemplo.invalid', 'Adm', 'adm', ?1, ?1)",
    )
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir pessoa adm");
    amb.nucleo
        .areas_srv
        .registrar_identidade("adm", "adm@exemplo.invalid", Some("adm"), t)
        .await
        .expect("registrar identidade adm");
    amb
}

fn pessoa_adm() -> PessoaAgenda {
    PessoaAgenda {
        email: "adm@exemplo.invalid".to_owned(),
        nome: "Adm".to_owned(),
        via: "tela".to_owned(),
        usuario: "adm".to_owned(),
        eh_ponte: false,
    }
}

async fn confirmar_n3(amb: &Ambiente, acao_codigo: &str, alvo: &Value) -> (String, String) {
    let id = novo_desafio_id();
    let resumo =
        servico::agentes_contas::json_canonico(&json!({ "acao": acao_codigo, "alvo": alvo }));
    let agora = agora_s();
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: "adm",
            acao_codigo,
            resumo_canonico_json: &resumo,
            ttl_s: 120,
            agora_s: agora,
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
            &id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: acao_codigo,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: agora,
            },
        )
        .await
        .expect("confirmar desafio n3");
    guardar_confirmacao(&amb.nucleo, &d, agora).expect("guardar confirmação");
    (id, d.acao_hash_sha256)
}

async fn aprovar_script_shell(
    amb: &Ambiente,
    item_id: &str,
    comando_shell: &str,
    codigo_vazia: Option<u8>,
) {
    let t = agora_s();
    let spec = NovoScriptC6 {
        item_id: item_id.to_owned(),
        modo_exec: ModoExecScript::Shell,
        executavel: String::new(),
        args: Vec::new(),
        comando_shell: comando_shell.to_owned(),
        cwd_rel: String::new(),
        env_nao_secreto: BTreeMap::new(),
        chaves_refs: Vec::new(),
        codigo_vazia,
    };
    let prop = amb
        .nucleo
        .c6
        .salvar_proposta_script(&spec, t)
        .await
        .expect("salvar proposta script");
    let alvo = json!({
        "item_id": item_id,
        "hash_exec_sha256": prop.hash_exec_sha256,
    });
    let (des_id, acao_hash) = confirmar_n3(amb, "agenda.script.aprovar", &alvo).await;
    amb.nucleo
        .c6
        .aprovar_script_nivel3_com_prova(
            item_id,
            "adm",
            &des_id,
            &acao_hash,
            &prop.hash_exec_sha256,
            &amb.nucleo.chave_aprovacao,
            t,
            &RedatorSegredos::novo(),
        )
        .await
        .expect("aprovar script n3");
}

#[allow(clippy::too_many_arguments)]
async fn criar_par_migrado(
    amb: &Ambiente,
    slug: &str,
    modo_legado: &str,
    tipo_c6: FonteAgenda,
    legado_ligada: bool,
    c6_ligada: bool,
    dono_motor: DonoMotor,
    espera_min: i64,
    prompt: &str,
) -> (i64, String, ItemAgendaRegistro) {
    let p = pessoa_adm();
    let t_ms = servico::i2_comum::agora_ms();
    let (rot_id, _, _, tok_opt) = amb
        .nucleo
        .rotinas_so
        .criar(
            &p,
            &EntradaCriarRotina {
                slug: Some(slug.to_owned()),
                nome: format!("Rotina {slug}"),
                modo: modo_legado.to_owned(),
                cron: "*/15 * * * *".to_owned(),
                fuso: Some("UTC".to_owned()),
                ligada: Some(legado_ligada),
                comando: if modo_legado == "script" {
                    "echo legado-nao-deveria-rodar".to_owned()
                } else {
                    String::new()
                },
                prompt: prompt.to_owned(),
                area_trabalho: Some("trabalho".to_owned()),
                gatilho_espera_min: Some(espera_min),
                webhook: true,
                ..Default::default()
            },
            "trabalho",
            t_ms,
        )
        .await
        .expect("criar rotina legada");
    let token = tok_opt.expect("token webhook");

    let item = amb
        .nucleo
        .c6
        .criar_ou_atualizar_item(&NovoItemAgendaC6 {
            id: None,
            tipo: tipo_c6,
            pessoa: "adm".to_owned(),
            area_id: Some("trabalho".to_owned()),
            slug: slug.to_owned(),
            nome: format!("Rotina {slug}"),
            descricao: format!("Descrição {slug}"),
            rotina_so_id: Some(rot_id),
            agendado_id: None,
            app_slug: None,
            no_id: None,
            dono_motor,
            ligada: c6_ligada,
            quando: QuandoAgenda::Cron {
                expressao: "*/15 * * * *".to_owned(),
            },
            fuso: "UTC".to_owned(),
            politica_misfire: PoliticaMisfire::Pular,
            tolerancia_misfire_s: 300,
            concorrencia: PoliticaConcorrencia::PularSeRodando,
            teto_min: Some(5),
            politica_aviso: PoliticaAviso::QuandoPrecisar,
            autoridade: AutoridadeAgenda::Rotina,
            de_agente: false,
            arquivo_md_rel: None,
            arquivo_md_sha256: None,
            proxima_em: Some(agora_s() + 900),
            agora_s: agora_s(),
        })
        .await
        .expect("criar item c6");

    (rot_id, token, item)
}

async fn aguardar_execucoes_concluidas(amb: &Ambiente, item_id: &str, esperado: i64) {
    let pool = amb.nucleo.pool_nucleo();
    for _ in 0..100 {
        let qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agenda_execucoes_hist \
              WHERE item_id = ?1 AND estado != 'rodando'",
        )
        .bind(item_id)
        .fetch_one(pool)
        .await
        .expect("contar execucoes");
        if qtd >= esperado {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let todas: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, origem_disparo, autoridade, estado FROM agenda_execucoes_hist WHERE item_id = ?1",
    )
    .bind(item_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    panic!(
        "esperava {esperado} execução(ões) concluída(s) para {item_id}, mas histórico tem: {todas:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_rotina_migrada_com_cadastro_antigo_desligado_dispara_no_motor_novo() {
    let amb = subir_a6(true).await;
    let pool = amb.nucleo.pool_nucleo();

    let (rot_id, token, item) = criar_par_migrado(
        &amb,
        "so-vigia-saude",
        "agente",
        FonteAgenda::RotinaAgente,
        false, // cadastro antigo desligado, como em produção!
        true,
        DonoMotor::Novo,
        2,
        "Investigue o alerta de saúde recebido.",
    )
    .await;

    // Gate escreve as variáveis NUCLEO_GATILHO_* recebidas num arquivo da área e sai 0.
    let prova_gate = amb.raiz_trabalho.join("gate-saude.txt");
    let cmd_gate = format!(
        "printf '%s|%s|%s\\n' \"$NUCLEO_GATILHO_ORIGEM\" \"$NUCLEO_GATILHO_NOME\" \"$NUCLEO_GATILHO_DADOS\" > '{}' && echo 'ALERTA_GATE_CONFIRMADO'",
        prova_gate.display()
    );
    aprovar_script_shell(&amb, &item.id, &cmd_gate, Some(1)).await;

    let r = pedir(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/so-vigia-saude",
        &[bearer(&token)],
        Some(r#"{"origem":"painel","alvos":"bot-do-afiliado","resumo":"caiu: health 500"}"#),
    )
    .await;
    assert_eq!(
        r.status,
        202,
        "webhook de rotina migrada deve responder 202: {}",
        r.json()
    );
    assert_eq!(r.json()["ok"], json!(true));
    assert_eq!(r.json()["situacao"], json!("disparada"));

    aguardar_execucoes_concluidas(&amb, &item.id, 1).await;

    // Histórico C6: 1 execução com origem_disparo = 'webhook' e autoridade = 'app'.
    let rows = sqlx::query(
        "SELECT origem_disparo, autoridade, estado, juntados FROM agenda_execucoes_hist WHERE item_id = ?1",
    )
    .bind(&item.id)
    .fetch_all(pool)
    .await
    .expect("ler historico c6");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].try_get::<String, _>("origem_disparo").unwrap(), "webhook");
    assert_eq!(rows[0].try_get::<String, _>("autoridade").unwrap(), "app");
    assert_eq!(rows[0].try_get::<String, _>("estado").unwrap(), "ok");
    assert_eq!(rows[0].try_get::<i64, _>("juntados").unwrap(), 1);

    // Dados do webhook chegaram ao gate.
    let conteudo_gate = std::fs::read_to_string(&prova_gate).expect("ler arquivo do gate");
    assert!(
        conteudo_gate.contains("webhook") && conteudo_gate.contains("bot-do-afiliado"),
        "gate não recebeu os dados do webhook: {conteudo_gate}"
    );

    // Item despachado ao agente na Caixa contém os dados do webhook, a saída do gate e autoridade = 'app'.
    let row_item = sqlx::query(
        "SELECT texto, origem, autoridade FROM itens WHERE email = 'adm@exemplo.invalid' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .expect("ler item da caixa");
    let texto_item: String = row_item.try_get("texto").unwrap();
    let origem_item: String = row_item.try_get("origem").unwrap();
    let aut_item: String = row_item.try_get("autoridade").unwrap();
    assert_eq!(origem_item, "rotina");
    assert_eq!(aut_item, "app");
    assert!(
        texto_item.contains("bot-do-afiliado") && texto_item.contains("ALERTA_GATE_CONFIRMADO"),
        "texto entregue ao agente deve conter dados do aviso e saída do gate: {texto_item}"
    );

    // Nenhuma execução no motor legado (`rotinas_execucoes`).
    let qtd_legado: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM rotinas_execucoes WHERE rotina_id = ?1")
            .bind(rot_id)
            .fetch_one(pool)
            .await
            .expect("contar legado");
    assert_eq!(qtd_legado, 0, "motor antigo não pode rodar rotina migrada");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_plantao_com_dois_cadastros_ligados_executa_uma_vez_no_motor_novo() {
    let amb = subir_a6(true).await;
    let pool = amb.nucleo.pool_nucleo();

    let (rot_id, token, item) = criar_par_migrado(
        &amb,
        "so-suporte-nota-plantao",
        "script",
        FonteAgenda::Script,
        true, // cadastro antigo LIGADO, exatamente como o plantão em produção!
        true,
        DonoMotor::Novo,
        1,
        "",
    )
    .await;

    let prova_script = amb.raiz_trabalho.join("plantao-runs.log");
    let cmd = format!(
        "printf '%s|%s\\n' \"$NUCLEO_GATILHO_ORIGEM\" \"$NUCLEO_GATILHO_DADOS\" >> '{}'",
        prova_script.display()
    );
    aprovar_script_shell(&amb, &item.id, &cmd, None).await;

    let r = pedir(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/so-suporte-nota-plantao",
        &[bearer(&token)],
        Some(r#"{"chamado":"SUP-BOT-42"}"#),
    )
    .await;
    assert_eq!(r.status, 202, "plantão deve responder 202: {}", r.json());
    assert_eq!(r.json()["ok"], json!(true));
    assert_eq!(r.json()["situacao"], json!("disparada"));

    aguardar_execucoes_concluidas(&amb, &item.id, 1).await;

    let linhas = std::fs::read_to_string(&prova_script).expect("ler log do script");
    assert_eq!(
        linhas.lines().count(),
        1,
        "plantão deve executar UMA vez só: {linhas}"
    );
    assert!(
        linhas.contains("SUP-BOT-42") && linhas.contains("webhook"),
        "script do plantão deve receber dados do webhook: {linhas}"
    );

    // Zero execuções no legado (`rotinas_execucoes` e `rodando_desde`).
    let qtd_legado: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM rotinas_execucoes WHERE rotina_id = ?1")
            .bind(rot_id)
            .fetch_one(pool)
            .await
            .expect("contar legado");
    assert_eq!(
        qtd_legado, 0,
        "mesmo com rotinas_so.ligada = 1, rotina com dono_motor = novo não pode rodar no legado"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_respeita_ligada_suspensa_pausado_e_responde_honestamente() {
    let amb = subir_a6(true).await;
    let pool = amb.nucleo.pool_nucleo();

    // 1. Motor novo com `ligada = 0` (mesmo se `rotinas_so.ligada = 1`): descartado -> não pode voltar ok:true.
    let (_rid1, tok1, item1) = criar_par_migrado(
        &amb,
        "so-desligada-c6",
        "script",
        FonteAgenda::Script,
        true,
        false,
        DonoMotor::Novo,
        1,
        "",
    )
    .await;
    let r1 = pedir(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/so-desligada-c6",
        &[bearer(&tok1)],
        Some(r#"{"ping":1}"#),
    )
    .await;
    assert_ne!(r1.status, 202, "descartado não pode voltar 202: {}", r1.json());
    assert_eq!(r1.json()["ok"], json!(false));
    assert_eq!(r1.json()["situacao"], json!("pausada"));

    // 2. Motor novo com `suspensa_por = 'manual'` e depois `'freio'`: descartado -> ok:false.
    let (_rid2, tok2, item2) = criar_par_migrado(
        &amb,
        "so-suspensa-c6",
        "script",
        FonteAgenda::Script,
        false,
        true,
        DonoMotor::Novo,
        1,
        "",
    )
    .await;
    for motivo in ["manual", "freio"] {
        sqlx::query("UPDATE agenda_itens SET suspensa_por = ?1 WHERE id = ?2")
            .bind(motivo)
            .bind(&item2.id)
            .execute(pool)
            .await
            .expect("suspender item");
        let r2 = pedir(
            amb.porta,
            "POST",
            "/api/orq/webhooks/rotinas/so-suspensa-c6",
            &[bearer(&tok2)],
            Some(r#"{"ping":2}"#),
        )
        .await;
        assert_ne!(
            r2.status,
            202,
            "suspensa ({motivo}) não pode voltar 202: {}",
            r2.json()
        );
        assert_eq!(r2.json()["ok"], json!(false));
        assert_eq!(r2.json()["situacao"], json!("suspensa"));
    }

    // 3. `dono_motor = 'pausado'` com `rotinas_so.ligada = 1`: descartado, nunca cai no legado.
    let (rid3, tok3, item3) = criar_par_migrado(
        &amb,
        "so-motor-pausado",
        "script",
        FonteAgenda::Script,
        true,
        true,
        DonoMotor::Pausado,
        1,
        "",
    )
    .await;
    let r3 = pedir(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/so-motor-pausado",
        &[bearer(&tok3)],
        Some(r#"{"ping":3}"#),
    )
    .await;
    assert_ne!(r3.status, 202, "motor pausado não pode voltar 202: {}", r3.json());
    assert_eq!(r3.json()["ok"], json!(false));
    assert_eq!(r3.json()["situacao"], json!("pausada"));
    let leg3: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM rotinas_execucoes WHERE rotina_id = ?1")
            .bind(rid3)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(leg3, 0);

    // Nenhuma execução criada em C6 para nenhum dos 3 itens.
    for id in [&item1.id, &item2.id, &item3.id] {
        let qtd: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM agenda_execucoes_hist WHERE item_id = ?1")
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(qtd, 0, "item {id} não deveria ter rodado");
    }

    // 4. Rotina antiga (sem `agenda_itens`) desligada (`rotinas_so.ligada = 0`): resposta honesta.
    let p = pessoa_adm();
    let (_rid4, _, _, tok4) = amb
        .nucleo
        .rotinas_so
        .criar(
            &p,
            &EntradaCriarRotina {
                slug: Some("so-antiga-pausada".to_owned()),
                nome: "Antiga pausada".to_owned(),
                modo: "agente".to_owned(),
                cron: "0 9 * * *".to_owned(),
                ligada: Some(false),
                prompt: "Teste".to_owned(),
                area_trabalho: Some("trabalho".to_owned()),
                webhook: true,
                ..Default::default()
            },
            "trabalho",
            servico::i2_comum::agora_ms(),
        )
        .await
        .expect("criar rotina antiga");
    let r4 = pedir(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/so-antiga-pausada",
        &[bearer(&tok4.unwrap())],
        Some(r#"{"ping":4}"#),
    )
    .await;
    assert_ne!(r4.status, 202, "antiga pausada não pode voltar 202: {}", r4.json());
    assert_eq!(r4.json()["ok"], json!(false));
    assert_eq!(r4.json()["situacao"], json!("pausada"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_espera_minima_e_uma_execucao_por_vez_consolida_em_um_pendente() {
    let amb = subir_a6(true).await;
    let pool = amb.nucleo.pool_nucleo();

    let (rot_id, token, item) = criar_par_migrado(
        &amb,
        "so-email-processar",
        "script",
        FonteAgenda::Script,
        false,
        true,
        DonoMotor::Novo,
        2, // espera mínima de 2 minutos
        "",
    )
    .await;

    let prova = amb.raiz_trabalho.join("email-runs.log");
    let cmd = format!(
        "printf '%s|%s\\n' \"$NUCLEO_GATILHO_JUNTADOS\" \"$NUCLEO_GATILHO_DADOS\" >> '{}'",
        prova.display()
    );
    aprovar_script_shell(&amb, &item.id, &cmd, None).await;

    // 1º aviso dispara imediatamente.
    let r1 = pedir(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/so-email-processar",
        &[bearer(&token)],
        Some(r#"{"msg":"m1"}"#),
    )
    .await;
    assert_eq!(r1.status, 202, "1o aviso: {}", r1.json());
    assert_eq!(r1.json()["situacao"], json!("disparada"));
    aguardar_execucoes_concluidas(&amb, &item.id, 1).await;

    // 2º e 3º avisos chegam dentro da espera mínima -> juntam em UM pendente só.
    let r2 = pedir(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/so-email-processar",
        &[bearer(&token)],
        Some(r#"{"msg":"m2"}"#),
    )
    .await;
    assert_eq!(r2.status, 202, "2o aviso: {}", r2.json());
    assert_eq!(r2.json()["ok"], json!(true));
    assert_eq!(r2.json()["situacao"], json!("juntada"));

    let r3 = pedir(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/so-email-processar",
        &[bearer(&token)],
        Some(r#"{"msg":"m3"}"#),
    )
    .await;
    assert_eq!(r3.status, 202, "3o aviso: {}", r3.json());
    assert_eq!(r3.json()["ok"], json!(true));
    assert_eq!(r3.json()["situacao"], json!("juntada"));

    // Ainda só 1 execução no histórico; `gatilho_pendente` tem o último payload com juntados = 1.
    let qtd_antes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agenda_execucoes_hist WHERE item_id = ?1")
            .bind(&item.id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(qtd_antes, 1);

    // Simula lease ativo (execução em andamento) e tempo após a espera mínima: passo NÃO dispara!
    let t_futuro_ms = servico::i2_comum::agora_ms() + 3 * 60_000;
    let t_futuro_s = t_futuro_ms / 1000;
    sqlx::query(
        "UPDATE agenda_leases \
            SET fencing_token = fencing_token + 1, estado = 'ativo', detentor_id = 'teste', \
                execucao_id = 'agexec_ocupado_1', adquirido_em = ?1, heartbeat_em = ?1, lease_expira_em = ?2 \
          WHERE item_id = ?3",
    )
    .bind(t_futuro_s)
    .bind(t_futuro_s + 300)
    .bind(&item.id)
    .execute(pool)
    .await
    .expect("travar lease");

    amb.nucleo
        .rotinas_so
        .passo(t_futuro_ms)
        .await
        .expect("passo com lease ativo");
    let qtd_ocupado: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agenda_execucoes_hist WHERE item_id = ?1")
            .bind(&item.id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(qtd_ocupado, 1, "com lease ativo, pendente espera a vez");

    // Libera o lease -> passo drena o pendente único numa única execução do motor novo!
    sqlx::query(
        "UPDATE agenda_leases SET estado = 'livre', detentor_id = '', execucao_id = NULL WHERE item_id = ?1",
    )
    .bind(&item.id)
    .execute(pool)
    .await
    .expect("liberar lease");

    amb.nucleo
        .rotinas_so
        .passo(t_futuro_ms + 1_000)
        .await
        .expect("passo dreno pendente");
    aguardar_execucoes_concluidas(&amb, &item.id, 2).await;

    let hist = sqlx::query(
        "SELECT origem_disparo, autoridade, juntados FROM agenda_execucoes_hist \
          WHERE item_id = ?1 ORDER BY rowid ASC",
    )
    .bind(&item.id)
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(hist.len(), 2, "deve haver exatamente 2 execuções (1 inicial + 1 pendente consolidado)");
    assert_eq!(hist[1].try_get::<String, _>("origem_disparo").unwrap(), "webhook");
    assert_eq!(hist[1].try_get::<String, _>("autoridade").unwrap(), "app");
    assert_eq!(hist[1].try_get::<i64, _>("juntados").unwrap(), 2);

    let log = std::fs::read_to_string(&prova).expect("ler log");
    let linhas: Vec<&str> = log.lines().collect();
    assert_eq!(linhas.len(), 2, "log: {log}");
    assert!(linhas[0].contains("m1"), "1a exec: {}", linhas[0]);
    assert!(
        linhas[1].starts_with("1|") && linhas[1].contains("m3"),
        "2a exec deve trazer juntados=1 e dados consolidados m3: {}",
        linhas[1]
    );

    // Pendente limpo em rotinas_so.
    let pend: String = sqlx::query_scalar("SELECT gatilho_pendente FROM rotinas_so WHERE id = ?1")
        .bind(rot_id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(pend.is_empty(), "gatilho_pendente deve estar limpo: {pend}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_motor_novo_desligado_responde_honesto_sem_cair_no_legado() {
    let amb = subir_a6(false).await;
    let pool = amb.nucleo.pool_nucleo();

    let (rot_id, token, item) = criar_par_migrado(
        &amb,
        "so-a6-desligado",
        "script",
        FonteAgenda::Script,
        true,
        true,
        DonoMotor::Novo,
        1,
        "",
    )
    .await;

    let r = pedir(
        amb.porta,
        "POST",
        "/api/orq/webhooks/rotinas/so-a6-desligado",
        &[bearer(&token)],
        Some(r#"{"ping":1}"#),
    )
    .await;
    assert_eq!(r.status, 503, "motor novo desligado deve responder 503: {}", r.json());
    assert_eq!(r.json()["ok"], json!(false));
    assert_eq!(r.json()["situacao"], json!("indisponivel"));

    let qtd_c6: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agenda_execucoes_hist WHERE item_id = ?1")
            .bind(&item.id)
            .fetch_one(pool)
            .await
            .unwrap();
    let qtd_leg: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM rotinas_execucoes WHERE rotina_id = ?1")
            .bind(rot_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(qtd_c6, 0);
    assert_eq!(qtd_leg, 0);
}
