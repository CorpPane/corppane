//! Testes E2E do disparo manual imediato de rotinas e scripts na Agenda (#106563):
//! - `POST /api/orq/rotinas-so/{id}/rodar` (e `ServicoRotinasSo::disparar_manual`) para rotina ou
//!   script já migrado (`agenda_itens.dono_motor = 'novo'`) encaminha ao executor A6 em vez de
//!   gravar na fila legada sem consumidor, mesmo com `rotinas_so.ligada = 0`;
//! - Item pausado (`ligada = 0`) ou com `dono_motor = 'pausado'` devolve 409 honesto sem cair no legado;
//! - Com executor A6 desligado (`agendador_ligado = false`), devolve 503 sem cair no legado;
//! - Rotas v1 `POST /api/v1/agenda/{scripts,rotinas}/{id}/rodar` respondem 202 e concluem no A6.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use i2_comum::{Ambiente, TOK_ADM, acao, bearer, origem, pedir, subir_com};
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

fn agora_s() -> i64 {
    servico::util::agora_unix()
}

fn novo_desafio_id() -> String {
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(
        format!("rodar-mig-test-{n}-{}", servico::i2_comum::agora_ms()).as_bytes(),
    )
}

fn idem() -> (&'static str, String) {
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    (
        "Idempotency-Key",
        format!("rodar-mig-idem-{n:08}-0123456789abcdef"),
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
         VALUES ('adm@exemplo.com', 'Adm', 'adm', ?1, ?1)",
    )
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir pessoa adm");
    amb.nucleo
        .areas_srv
        .registrar_identidade("adm", "adm@exemplo.com", Some("adm"), t)
        .await
        .expect("registrar identidade adm");
    amb
}

fn pessoa_adm() -> PessoaAgenda {
    PessoaAgenda {
        email: "adm@exemplo.com".to_owned(),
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

async fn aprovar_script_shell(amb: &Ambiente, item_id: &str, comando_shell: &str) {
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
        codigo_vazia: None,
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
) -> (i64, ItemAgendaRegistro) {
    let p = pessoa_adm();
    let t_ms = servico::i2_comum::agora_ms();
    let (rot_id, _, _, _) = amb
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
                prompt: if modo_legado == "agente" {
                    "Verificar saúde agora".to_owned()
                } else {
                    String::new()
                },
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            "trabalho",
            t_ms,
        )
        .await
        .expect("criar rotina legada");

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

    (rot_id, item)
}

async fn aguardar_execucao_concluida(amb: &Ambiente, item_id: &str, exec_id: &str) -> String {
    let pool = amb.nucleo.pool_nucleo();
    for _ in 0..80 {
        let est: Option<String> = sqlx::query_scalar(
            "SELECT estado FROM agenda_execucoes_hist WHERE item_id = ?1 AND id = ?2",
        )
        .bind(item_id)
        .bind(exec_id)
        .fetch_optional(pool)
        .await
        .expect("consultar estado execucao");
        if let Some(e) = est
            && e != "rodando"
        {
            return e;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("execução {exec_id} do item {item_id} não concluiu no prazo");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disparo_manual_legado_encaminha_script_migrado_para_motor_novo() {
    let amb = subir_a6(true).await;
    let pool = amb.nucleo.pool_nucleo();

    let (rot_id, item) = criar_par_migrado(
        &amb,
        "so-script-manual-migrado",
        "script",
        FonteAgenda::Script,
        false, // cadastro antigo desligado, como em produção
        true,
        DonoMotor::Novo,
    )
    .await;
    aprovar_script_shell(&amb, &item.id, "echo rodou-pelo-a6").await;

    let res = amb
        .nucleo
        .rotinas_so
        .disparar_manual(&pessoa_adm(), rot_id, servico::i2_comum::agora_ms())
        .await
        .expect("disparo manual em script migrado deve encaminhar ao motor novo");
    assert_eq!(res.via, "motor_novo");

    let estado = aguardar_execucao_concluida(&amb, &item.id, &res.chave).await;
    assert_eq!(estado, "ok");

    let origem_hist: String =
        sqlx::query_scalar("SELECT origem_disparo FROM agenda_execucoes_hist WHERE id = ?1")
            .bind(&res.chave)
            .fetch_one(pool)
            .await
            .expect("ler origem_disparo");
    assert_eq!(origem_hist, "manual");

    let leg_qtd: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM rotinas_execucoes WHERE rotina_id = ?1")
            .bind(rot_id)
            .fetch_one(pool)
            .await
            .expect("contar rotinas_execucoes");
    assert_eq!(
        leg_qtd, 0,
        "rotina migrada não pode gravar execução no legado"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disparo_manual_legado_respeita_pausa_dono_pausado_e_a6_desligado() {
    // 1. Item pausado no motor novo (ligada=0) → 409 sem cair no legado
    let amb = subir_a6(true).await;
    let (rot_pausada, item_pausada) = criar_par_migrado(
        &amb,
        "so-script-pausado",
        "script",
        FonteAgenda::Script,
        false,
        false,
        DonoMotor::Novo,
    )
    .await;
    aprovar_script_shell(&amb, &item_pausada.id, "echo nao-deve-rodar").await;

    let err_paus = amb
        .nucleo
        .rotinas_so
        .disparar_manual(&pessoa_adm(), rot_pausada, servico::i2_comum::agora_ms())
        .await
        .expect_err("item pausado deve recusar disparo manual");
    assert_eq!(err_paus.status, 409);

    // 2. dono_motor = pausado → 409 sem cair no legado
    let (rot_mp, _) = criar_par_migrado(
        &amb,
        "so-rotina-motor-pausado",
        "agente",
        FonteAgenda::RotinaAgente,
        true,
        true,
        DonoMotor::Pausado,
    )
    .await;
    let err_mp = amb
        .nucleo
        .rotinas_so
        .disparar_manual(&pessoa_adm(), rot_mp, servico::i2_comum::agora_ms())
        .await
        .expect_err("dono_motor=pausado deve recusar disparo manual");
    assert_eq!(err_mp.status, 409);

    // 3. Executor A6 desligado → 503 sem cair no legado
    let amb_off = subir_a6(false).await;
    let (rot_off, item_off) = criar_par_migrado(
        &amb_off,
        "so-script-a6-off",
        "script",
        FonteAgenda::Script,
        false,
        true,
        DonoMotor::Novo,
    )
    .await;
    aprovar_script_shell(&amb_off, &item_off.id, "echo a6-off").await;

    let err_off = amb_off
        .nucleo
        .rotinas_so
        .disparar_manual(&pessoa_adm(), rot_off, servico::i2_comum::agora_ms())
        .await
        .expect_err("A6 desligado deve recusar com 503");
    assert_eq!(err_off.status, 503);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotas_v1_rodar_script_e_rotina_respondem_202_e_409_quando_pausada() {
    let amb = subir_a6(true).await;

    let (_, item_scr) = criar_par_migrado(
        &amb,
        "so-v1-script-rodar",
        "script",
        FonteAgenda::Script,
        false,
        true,
        DonoMotor::Novo,
    )
    .await;
    aprovar_script_shell(&amb, &item_scr.id, "echo ok-v1-script").await;

    let r_scr = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/scripts/{}/rodar", item_scr.id),
        &[bearer(TOK_ADM), origem(), acao(), idem()],
        Some("{}"),
    )
    .await;
    assert_eq!(r_scr.status, 202, "POST scripts/rodar: {:?}", r_scr.json());
    let exec_scr = r_scr.json()["execucao_id"]
        .as_str()
        .expect("execucao_id script")
        .to_owned();
    assert_eq!(aguardar_execucao_concluida(&amb, &item_scr.id, &exec_scr).await, "ok");

    let (_, item_rot) = criar_par_migrado(
        &amb,
        "so-v1-rotina-rodar",
        "agente",
        FonteAgenda::RotinaAgente,
        false,
        true,
        DonoMotor::Novo,
    )
    .await;

    let r_rot = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/rotinas/{}/rodar", item_rot.id),
        &[bearer(TOK_ADM), origem(), acao(), idem()],
        Some("{}"),
    )
    .await;
    assert_eq!(r_rot.status, 202, "POST rotinas/rodar: {:?}", r_rot.json());
    assert!(
        r_rot.json()["execucao_id"].as_str().is_some(),
        "rotina/rodar devolve execucao_id: {:?}",
        r_rot.json()
    );

    // Rotina pausada em v1 → 409 agenda.item_suspenso_ou_desligado
    let (_, item_paus) = criar_par_migrado(
        &amb,
        "so-v1-rotina-pausada",
        "agente",
        FonteAgenda::RotinaAgente,
        false,
        false,
        DonoMotor::Novo,
    )
    .await;
    let r_paus = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/rotinas/{}/rodar", item_paus.id),
        &[bearer(TOK_ADM), origem(), acao(), idem()],
        Some("{}"),
    )
    .await;
    assert_eq!(r_paus.status, 409, "rotina pausada deve dar 409: {:?}", r_paus.json());
    assert_eq!(r_paus.codigo(), "agenda.item_suspenso_ou_desligado");
}
