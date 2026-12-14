//! Teste de integração TC6 — despacho reativo de dúvidas respondidas (`C6-26.1` / T8-A).
//!
//! Prova **0 reenvio** e comportamento *fail-closed* sob todos os cenários da virada:
//! - (a) sucesso normal reativo (HTTP `POST /api/orq/duvidas/{id}/responder` acorda o laço com
//!   varredura longa, exatamente 1 disparo sob cerca A6, `env_clear()`, `chaves_refs` do cofre
//!   redigido em log/resumo/recibo/auditoria, `estado = 'entregue'`, trilha `duvida-despacho` +
//!   `duvida-feita` em `eventos.db::registro`, 0 reenvio em passadas extras);
//! - (b) corrida real de 2 workers simultâneos (`tokio::join!`) + `POST /api/orq/duvidas/{id}/reabrir`
//!   recusado (409) com o executor rodando, numa resposta já fora do prazo do domínio;
//! - (c) queda/reinício em 3 pontos críticos (após entrega antes do recibo; durante execução com
//!   lease vivo vs vencido; após reivindicação sem linha no histórico antes e depois da carência),
//!   com 0 reenvio em todos os casos;
//! - (d) volta de `dono_motor = 'antigo'` (0 disparos quando legado está ativo; recibo tardio
//!   ainda fecha execução já concluída antes da volta) e A6 desligado (`agendador_ligado = false`);
//! - (e) rejeições *fail-closed*: `resposta_via` não-humana (`""`, `"chat"`, `"ponte"`,
//!   `"servidor"`, `"webhook"`), conta suspensa ou `so_apps`, script sem aprovação Nível 3
//!   (`pendente_n3` e selo HMAC adulterado -> 126 `sem_aprovacao` sem spawn), e retorno
//!   `CODIGO_SAIDA_NAO_AGIU` (75) com nova resposta (outra chave) vs falha incerta (`exit 1`);
//! - (f) guarda da reabertura pela rota (livre → 200 sem reserva; cedo demais; reivindicada por
//!   este motor ou com execução registrada → 409; reivindicada pelo antigo → 200), trilha com
//!   outra via e dois executores para a mesma rotina;
//! - (g) barreira 3: a resposta sai das mãos do despacho depois da cerca A6 → linha `falhou` 75
//!   sem lançar e reabertura pelo histórico.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use i2_comum::{Ambiente, TOK_ADM, bearer, origem, pedir, subir_com};
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_agenda::c6::avisos::PoliticaAviso;
use nucleo_agenda::c6::execucao::{
    ChaveDisparo, EstadoExecucaoC6, ModoExecScript, OrigemDisparoC6, PoliticaConcorrencia,
    PoliticaMisfire,
};
use nucleo_agenda::c6::fontes_e_bastidores::{
    AutoridadeAgenda, DonoMotor, FonteAgenda, QuandoAgenda,
};
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{
    DesfechoExecucaoA6, DisparoAdquiridoA6, ItemAgendaRegistro, NovoItemAgendaC6, NovoScriptC6,
    OpcoesTrocaDonoLote, RequisicaoDisparoA6, ResultadoDisparoA6,
};
use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
use nucleo_arquivos_eventos::c5::repositorio::{
    EscopoChaveC5, EscopoCofreC5, PedidoCriarCofre, PedidoSalvarChave, ProvedorCofre,
};
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use nucleo_regras::fluxo::EXECUTOR_LENTO_MS;
use nucleo_regras::regras::{CasoDuvidaRotina, EntradaDuvidasRotina, EntradaResponderDuvida};
use serde_json::{Value, json};
use servico::c6_despacho_duvidas::{
    CODIGO_SAIDA_NAO_AGIU, ContextoDespacho, OpcoesDespachoDuvidas, chave_disparo_da_resposta,
    evento_da_origem, executar_passada, iniciar_com,
};
use servico::c6_executor::EstadoExecutorA6;
use servico::i2_comum::{agora_ms, guardar_confirmacao};
use tokio::sync::watch;

fn agora_s() -> i64 {
    servico::util::agora_unix()
}

fn novo_desafio_id() -> String {
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(format!("t8a-duvidas-n3-{n}-{}", agora_ms()).as_bytes())
}

async fn subir_a6() -> Ambiente {
    subir_com(|cfg| {
        cfg.cadernos.c6_agenda.agendador_ligado = true;
    })
    .await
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

async fn criar_item_executor(
    amb: &Ambiente,
    pessoa: &str,
    slug: &str,
    origem_rotina: &str,
    dono_motor: DonoMotor,
) -> ItemAgendaRegistro {
    let evento = evento_da_origem(origem_rotina).expect("origem válida para evento");
    amb.nucleo
        .c6
        .criar_ou_atualizar_item(&NovoItemAgendaC6 {
            id: None,
            tipo: FonteAgenda::Script,
            pessoa: pessoa.to_owned(),
            area_id: Some("trabalho".to_owned()),
            slug: slug.to_owned(),
            nome: format!("Executor {origem_rotina}"),
            descricao: format!("Executor reativo de {origem_rotina}"),
            rotina_so_id: None,
            agendado_id: None,
            app_slug: None,
            no_id: None,
            dono_motor,
            ligada: true,
            quando: QuandoAgenda::Evento {
                nome_evento: evento,
            },
            fuso: "UTC".to_owned(),
            politica_misfire: PoliticaMisfire::Pular,
            tolerancia_misfire_s: 300,
            concorrencia: PoliticaConcorrencia::PularSeRodando,
            teto_min: Some(2),
            politica_aviso: PoliticaAviso::QuandoPrecisar,
            autoridade: AutoridadeAgenda::Rotina,
            de_agente: false,
            arquivo_md_rel: None,
            arquivo_md_sha256: None,
            proxima_em: None,
            agora_s: agora_s(),
        })
        .await
        .expect("criar item executor")
}

async fn salvar_proposta_script(amb: &Ambiente, spec: &NovoScriptC6) -> String {
    amb.nucleo
        .c6
        .salvar_proposta_script(spec, agora_s())
        .await
        .expect("salvar proposta script")
        .hash_exec_sha256
}

async fn salvar_e_aprovar_script(amb: &Ambiente, spec: NovoScriptC6) {
    let t = agora_s();
    let hash = salvar_proposta_script(amb, &spec).await;
    let alvo = json!({
        "item_id": spec.item_id,
        "hash_exec_sha256": hash,
    });
    let (des_id, acao_hash) = confirmar_n3(amb, "agenda.script.aprovar", &alvo).await;
    amb.nucleo
        .c6
        .aprovar_script_nivel3_com_prova(
            &spec.item_id,
            "adm",
            &des_id,
            &acao_hash,
            &hash,
            &amb.nucleo.chave_aprovacao,
            t,
            &RedatorSegredos::novo(),
        )
        .await
        .expect("aprovar script n3");
}

fn pessoa_adm_tela() -> PessoaAgenda {
    PessoaAgenda {
        email: "adm".to_owned(),
        nome: "Adm".to_owned(),
        via: "tela".to_owned(),
        usuario: "adm".to_owned(),
        eh_ponte: false,
    }
}

async fn criar_duvida_executar(
    amb: &Ambiente,
    pessoa: &PessoaAgenda,
    origem_rotina: &str,
    chave: &str,
    opcoes: &[&str],
    livre: &str,
    dados: Value,
) -> i64 {
    let t = agora_ms();
    let regras = amb.nucleo.regras_vivas().await.expect("regras");
    let pes = regras.tocar_pessoa(pessoa, t).await.expect("tocar_pessoa");
    regras
        .aplicar_duvidas_de_rotina(
            &pes,
            &EntradaDuvidasRotina {
                origem: origem_rotina.to_owned(),
                area_trabalho: "trabalho".to_owned(),
                executor: true,
                abertas: vec![CasoDuvidaRotina {
                    chave: chave.to_owned(),
                    titulo: format!("Caso {chave}"),
                    pergunta: "Aprovar envio ao cliente?".to_owned(),
                    opcoes: opcoes.iter().map(|s| (*s).to_owned()).collect(),
                    contexto: "Contexto de teste".to_owned(),
                    livre: livre.to_owned(),
                    dados,
                }],
            },
            t,
        )
        .await
        .expect("aplicar_duvidas_de_rotina");
    sqlx::query_scalar("SELECT id FROM duvidas WHERE email = ?1 AND origem = ?2 AND chave = ?3")
        .bind(&pes.email)
        .bind(origem_rotina)
        .bind(chave)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .expect("id da dúvida")
}

fn contar_linhas(path: &Path) -> usize {
    match std::fs::read_to_string(path) {
        Ok(s) => s.lines().filter(|l| !l.trim().is_empty()).count(),
        Err(_) => 0,
    }
}

async fn ler_estado_duvida(amb: &Ambiente, id: i64) -> (String, Option<i64>, Option<i64>, String) {
    sqlx::query_as("SELECT estado, entregue_em, mandando_em, resultado FROM duvidas WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .expect("ler duvida")
}

fn contexto_teste(amb: &Ambiente, opcoes: OpcoesDespachoDuvidas) -> ContextoDespacho {
    ContextoDespacho::de_srv(&amb.srv, Arc::clone(&amb.nucleo), opcoes)
}

/// Adquire o disparo da resposta pela cerca A6 real, como o processo que caiu depois de gravar a
/// linha `rodando` no histórico (e o lease) e antes de rodar o script.
async fn adquirir_como_processo_morto(
    amb: &Ambiente,
    item: &ItemAgendaRegistro,
    chave: &ChaveDisparo,
) -> DisparoAdquiridoA6 {
    let req = RequisicaoDisparoA6 {
        item_id: &item.id,
        detentor_id: "servico-morto",
        chave_disparo: chave,
        origem_disparo: OrigemDisparoC6::Evento,
        juntados: 1,
        sessao_id: None,
        agora_s: agora_s(),
        // O mínimo da cerca (5 s): curto para o TC6-C ver o lease vencer sem mexer no banco.
        lease_ttl_s: 5,
        limpar_enfileirado: false,
        chave_aprovacao: Some(&amb.nucleo.chave_aprovacao),
    };
    match amb
        .nucleo
        .c6
        .adquirir_disparo_a6(&req, &RedatorSegredos::novo())
        .await
        .expect("cerca A6")
    {
        ResultadoDisparoA6::Adquirido(d) => d,
        outro => panic!("esperava Adquirido: {outro:?}"),
    }
}

/// Fecha no histórico, pelo repositório real, a execução de um processo que caiu antes do recibo.
async fn concluir_como_processo_morto(
    amb: &Ambiente,
    disparo: &DisparoAdquiridoA6,
    estado: EstadoExecucaoC6,
    codigo_saida: Option<i32>,
    resumo: &str,
) {
    amb.nucleo
        .c6
        .concluir_execucao_a6(
            &DesfechoExecucaoA6 {
                item_id: &disparo.item_id,
                execucao_id: &disparo.execucao_id,
                fencing_token: disparo.fencing_token,
                estado,
                codigo_saida,
                resumo_bruto: resumo,
                aviso_emitido: false,
                fim_em: agora_s(),
                duracao_ms: 120,
                proxima_em_normal: None,
                periodicidade_min: None,
                eh_oneshot_transitorio: false,
                disjuntor_max_falhas: None,
            },
            &RedatorSegredos::novo(),
        )
        .await
        .expect("concluir execução");
}

// =========================================================================
// TC6-A: Sucesso normal reativo + cerca A6 + redação + auditoria + 0 reenvio
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc6a_sucesso_reativo_cerca_a6_redacao_e_zero_reenvio() {
    let amb = subir_a6().await;
    let t = agora_s();

    // Cofre pessoal + segredo real para provar injeção por `chaves_refs` e redação no log/recibo.
    let segredo_valor = "segredo-whatsapp-nota-tc6-9988776655";
    let cofre = amb
        .nucleo
        .c5
        .criar_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "adm",
            true,
            &amb.nucleo.cofre,
            &PedidoCriarCofre {
                nome: "pessoal-adm-tc6".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 10,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            t,
        )
        .await
        .expect("criar cofre");
    amb.nucleo
        .c5
        .salvar_chave_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "adm",
            true,
            &amb.nucleo.cofre,
            &PedidoSalvarChave {
                nome: "WHATSAPP_API_TOKEN_TC6".to_owned(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some("adm".to_owned()),
                cofre_id: cofre.id.clone(),
                valor: segredo_valor.to_owned(),
                servico: "nota".to_owned(),
                finalidade: "envio".to_owned(),
                expira_em: None,
            },
            t,
        )
        .await
        .expect("salvar chave");

    let item = criar_item_executor(
        &amb,
        "adm",
        "exec-suporte-nota",
        "suporte-nota-plantao",
        DonoMotor::Novo,
    )
    .await;

    let marcador = amb.raiz_trabalho.join("envios-tc6a.log");
    let carga_arq = amb.raiz_trabalho.join("carga-tc6a.json");
    let script = format!(
        r#"set -eu
[ "$ORQ_RUNTIME" = "nucleo" ]
[ -n "${{NUCLEO_DUVIDA_ID:-}}" ]
[ -n "${{NUCLEO_DUVIDA_EM:-}}" ]
[ "$NUCLEO_DUVIDA_ORIGEM" = "suporte-nota-plantao" ]
[ -n "${{NUCLEO_DUVIDA_JSON:-}}" ]
[ -n "${{WHATSAPP_API_TOKEN_TC6:-}}" ]
printf '%s\n' "$NUCLEO_DUVIDA_ID:$NUCLEO_DUVIDA_EM" >> '{}'
printf '%s' "$NUCLEO_DUVIDA_JSON" > '{}'
printf 'Enviado ao cliente com token %s confirmado.\n' "$WHATSAPP_API_TOKEN_TC6"
"#,
        marcador.display(),
        carga_arq.display()
    );
    salvar_e_aprovar_script(
        &amb,
        NovoScriptC6 {
            item_id: item.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: script,
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: vec!["WHATSAPP_API_TOKEN_TC6".to_owned()],
            codigo_vazia: None,
        },
    )
    .await;

    // Cria dúvida via domínio antes de subir o laço com varredura de 1 hora (prova despertar reativo).
    let duv_id = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "suporte-nota-plantao",
        "chamado-42",
        &["Enviar resposta pronta", "Descartar"],
        "",
        json!({ "telefone": "5511999990000", "chamado": 42 }),
    )
    .await;

    let (parar_tx, parar_rx) = watch::channel(false);
    let opcoes_reativo = OpcoesDespachoDuvidas {
        intervalo_varredura: Duration::from_secs(3600),
        intervalo_adiado: Duration::from_millis(50),
        carencia_sem_execucao_ms: 60_000,
        carencia_recibo_s: 0,
    };
    let handle = iniciar_com(
        Arc::clone(&amb.srv),
        parar_rx.clone(),
        opcoes_reativo.clone(),
    )
    .expect("laço deve subir com A6 ligado");

    // Aguarda a passada inicial do laço terminar e entrar em espera.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(contar_linhas(&marcador), 0);

    // Responde pela rota HTTP real `POST /api/orq/duvidas/{id}/responder` (dispara `acordar`).
    let corpo = json!({
        "resposta": "Enviar resposta pronta",
        "opcao": 0,
        "jeito": "executar"
    })
    .to_string();
    let resp = pedir(
        amb.porta,
        "POST",
        &format!("/api/orq/duvidas/{duv_id}/responder"),
        &[bearer(TOK_ADM), origem()],
        Some(&corpo),
    )
    .await;
    assert_eq!(
        resp.status,
        200,
        "responder HTTP falhou: {}",
        String::from_utf8_lossy(&resp.corpo)
    );
    let resp_json = resp.json();
    assert_eq!(resp_json["executor"], true);
    let respondida_em = resp_json["respondida_em"].as_i64().expect("respondida_em");

    // Espera entrega reativa (muito menor que 3600 s da varredura periódica).
    let mut entregue = false;
    for _ in 0..80 {
        let (estado, _, _, _) = ler_estado_duvida(&amb, duv_id).await;
        if estado == "entregue" {
            entregue = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(entregue, "despacho reativo deveria ter entregado em < 4s");

    let _ = parar_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;

    // 1. Exatamente 1 disparo externo.
    assert_eq!(contar_linhas(&marcador), 1);

    // 2. Estado final e payload JSON recebido pelo script.
    let (estado, entregue_em, mandando_em, resultado) = ler_estado_duvida(&amb, duv_id).await;
    assert_eq!(estado, "entregue");
    assert!(entregue_em.is_some());
    assert_eq!(mandando_em, None);
    assert!(resultado.contains("Enviado ao cliente"));
    assert!(
        !resultado.contains(segredo_valor),
        "segredo vazou em duvidas.resultado: {resultado}"
    );

    let carga: Value =
        serde_json::from_str(&std::fs::read_to_string(&carga_arq).expect("carga json"))
            .expect("json válido");
    assert_eq!(carga["tipo"], "resposta-rotina");
    assert_eq!(carga["duvida"], duv_id);
    assert_eq!(carga["em"], respondida_em);
    assert_eq!(carga["origem"], "suporte-nota-plantao");
    assert_eq!(carga["opcao"], 0);
    assert_eq!(carga["resposta"], "Enviar resposta pronta");
    assert_eq!(carga["via"], "tela");
    assert_eq!(carga["dados"]["chamado"], 42);

    // 3. Histórico A6 e log redigido sem segredo.
    let chave_esp = chave_disparo_da_resposta(duv_id, respondida_em)
        .expect("chave")
        .into_string();
    let (hist_estado, hist_resumo): (String, String) = sqlx::query_as(
        "SELECT estado, resumo_redigido FROM agenda_execucoes_hist \
          WHERE item_id = ?1 AND chave_disparo = ?2",
    )
    .bind(&item.id)
    .bind(&chave_esp)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("histórico A6");
    assert_eq!(hist_estado, "ok");
    assert!(
        !hist_resumo.contains(segredo_valor),
        "segredo vazou no resumo_redigido"
    );

    let log_txt: String = sqlx::query_scalar(
        "SELECT stdout_stderr_redigido FROM agenda_execucoes_log WHERE item_id = ?1 LIMIT 1",
    )
    .bind(&item.id)
    .fetch_one(amb.nucleo.pool_eventos())
    .await
    .expect("log A6 (eventos.db)");
    assert!(
        !log_txt.contains(segredo_valor),
        "segredo vazou em agenda_execucoes_log"
    );

    // 4. Auditoria em eventos.db::registro (`duvida-despacho` e `duvida-feita`) sem segredo.
    let acoes: Vec<(String, String)> =
        sqlx::query_as("SELECT acao, detalhe FROM registro WHERE alvo = ?1 ORDER BY id ASC")
            .bind(duv_id.to_string())
            .fetch_all(amb.nucleo.pool_eventos())
            .await
            .expect("auditoria eventos.db");
    assert!(
        acoes.iter().any(|(a, _)| a == "duvida-despacho"),
        "faltou duvida-despacho em eventos.db::registro: {acoes:?}"
    );
    assert!(
        acoes.iter().any(|(a, _)| a == "duvida-feita"),
        "faltou duvida-feita em eventos.db::registro: {acoes:?}"
    );
    for (_, det) in &acoes {
        assert!(
            !det.contains(segredo_valor),
            "segredo vazou em eventos.db::registro: {det}"
        );
    }

    // 5. Passadas extras subsequentes: 0 reenvio.
    let (_tx2, rx2) = watch::channel(false);
    let ctx = contexto_teste(&amb, opcoes_reativo);
    let r1 = executar_passada(&ctx, &rx2).await;
    let r2 = executar_passada(&ctx, &rx2).await;
    assert_eq!(r1.despachadas, 0);
    assert_eq!(r2.despachadas, 0);
    assert_eq!(contar_linhas(&marcador), 1);
}

// =========================================================================
// TC6-B: Corrida de 2 workers simultâneos + reabertura pela rota recusada (409) no claim
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc6b_corrida_dois_workers_e_reabrir_pela_rota_recusa_com_executor_rodando() {
    let amb = subir_a6().await;
    let item = criar_item_executor(
        &amb,
        "adm",
        "exec-email-corrida",
        "email-processar",
        DonoMotor::Novo,
    )
    .await;

    let marcador = amb.raiz_trabalho.join("envios-tc6b.log");
    let comecou = amb.raiz_trabalho.join("comecou-tc6b.flag");
    let script = format!(
        "printf 'x' > '{}'\nsleep 1\nprintf '%s\\n' \"$NUCLEO_DUVIDA_ID:$NUCLEO_DUVIDA_EM\" >> '{}'\necho 'Email respondido.'\n",
        comecou.display(),
        marcador.display()
    );
    salvar_e_aprovar_script(
        &amb,
        NovoScriptC6 {
            item_id: item.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: script,
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;

    let duv_id = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "email-processar",
        "msg-900",
        &["Responder cliente"],
        "",
        json!({ "message_id": "msg-900" }),
    )
    .await;

    // Resposta de 4 min atrás: a reabertura já passou do prazo do domínio (`EXECUTOR_LENTO_MS`),
    // então só a guarda da rota pode recusar enquanto o executor trabalha.
    let t_resp = agora_ms() - EXECUTOR_LENTO_MS - 60_000;
    let res = amb
        .nucleo
        .regras_vivas()
        .await
        .expect("regras")
        .responder_duvida(
            &pessoa_adm_tela(),
            duv_id,
            &EntradaResponderDuvida {
                resposta: "Responder cliente".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            t_resp,
        )
        .await
        .expect("responder");
    assert!(res.executor);

    // Dois contextos independentes (como 2 workers concorrentes sobre o mesmo banco).
    let opcoes = OpcoesDespachoDuvidas {
        carencia_recibo_s: 0,
        ..OpcoesDespachoDuvidas::default()
    };
    let mut ctx1 = contexto_teste(&amb, opcoes.clone());
    ctx1.executor = Arc::new(EstadoExecutorA6::novo(4));
    ctx1.opcoes_a6.detentor_id = "worker-1".to_owned();

    let mut ctx2 = contexto_teste(&amb, opcoes);
    ctx2.executor = Arc::new(EstadoExecutorA6::novo(4));
    ctx2.opcoes_a6.detentor_id = "worker-2".to_owned();

    let (_tx, rx) = watch::channel(false);

    // Com o script já rodando, a pessoa pede a reabertura pela rota da central.
    let porta = amb.porta;
    let comecou_tarefa = comecou.clone();
    let tarefa_reabrir = async move {
        for _ in 0..200 {
            if comecou_tarefa.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(comecou_tarefa.exists(), "o script não começou");
        pedir(
            porta,
            "POST",
            &format!("/api/orq/duvidas/{duv_id}/reabrir"),
            &[bearer(TOK_ADM), origem()],
            Some("{}"),
        )
        .await
    };

    let (r1, r2, resp_reabrir) = tokio::join!(
        executar_passada(&ctx1, &rx),
        executar_passada(&ctx2, &rx),
        tarefa_reabrir
    );

    assert_eq!(
        resp_reabrir.status,
        409,
        "reabrir com o executor rodando deveria dar 409: {}",
        String::from_utf8_lossy(&resp_reabrir.corpo)
    );
    assert!(
        String::from_utf8_lossy(&resp_reabrir.corpo).contains("A rotina já pegou"),
        "o 409 tem de vir da guarda da rota: {}",
        String::from_utf8_lossy(&resp_reabrir.corpo)
    );

    assert_eq!(r1.despachadas + r2.despachadas, 1, "r1={r1:?} r2={r2:?}");
    assert_eq!(r1.entregues + r2.entregues, 1, "r1={r1:?} r2={r2:?}");
    assert_eq!(contar_linhas(&marcador), 1);

    let (estado, entregue_em, mandando_em, _) = ler_estado_duvida(&amb, duv_id).await;
    assert_eq!(estado, "entregue");
    assert!(entregue_em.is_some());
    assert_eq!(mandando_em, None);

    let hist_qtd: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agenda_execucoes_hist WHERE item_id = ?1")
            .bind(&item.id)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .expect("contar hist");
    assert_eq!(hist_qtd, 1);

    // Já entregue: a reabertura cai na recusa do domínio, sem nova execução.
    let resp_depois = pedir(
        amb.porta,
        "POST",
        &format!("/api/orq/duvidas/{duv_id}/reabrir"),
        &[bearer(TOK_ADM), origem()],
        Some("{}"),
    )
    .await;
    assert_ne!(resp_depois.status, 200);
    let r3 = executar_passada(&ctx1, &rx).await;
    assert_eq!(r3.despachadas, 0);
    assert_eq!(contar_linhas(&marcador), 1);
}

// =========================================================================
// TC6-C: Crash/restart (pós-entrega sem recibo, rodando/lease vencido, claim órfão)
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc6c_crash_e_restart_zero_reenvio() {
    let amb = subir_a6().await;
    let item = criar_item_executor(
        &amb,
        "adm",
        "exec-suporte-crash",
        "suporte-nota-plantao",
        DonoMotor::Novo,
    )
    .await;

    let marcador = amb.raiz_trabalho.join("envios-tc6c.log");
    salvar_e_aprovar_script(
        &amb,
        NovoScriptC6 {
            item_id: item.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: format!(
                "printf 'DISPAROU\\n' >> '{}'\necho 'ok'\n",
                marcador.display()
            ),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;

    let pool = amb.nucleo.pool_nucleo();
    let regras = amb.nucleo.regras_vivas().await.expect("regras");
    let (_tx, rx) = watch::channel(false);

    // --- Variante 1: crash APÓS entrega confirmada (`agenda_execucoes_hist.estado = 'ok'`)
    //     e ANTES de gravar recibo (`duvidas.estado` ficou em `'respondida'`).
    let d1 = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "suporte-nota-plantao",
        "crash-apos-entrega",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    let t1 = agora_ms();
    let em1 = regras
        .responder_duvida(
            &pessoa_adm_tela(),
            d1,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            t1,
        )
        .await
        .expect("responder d1")
        .respondida_em
        .expect("em1");
    let chave1 = chave_disparo_da_resposta(d1, em1).expect("chave1");
    sqlx::query("UPDATE duvidas SET mandando_em = ?1 WHERE id = ?2")
        .bind(em1)
        .bind(d1)
        .execute(pool)
        .await
        .expect("claim d1");
    let disp1 = adquirir_como_processo_morto(&amb, &item, &chave1).await;
    concluir_como_processo_morto(
        &amb,
        &disp1,
        EstadoExecucaoC6::Ok,
        Some(0),
        "Mensagem já entregue antes da queda.",
    )
    .await;

    // Novo ciclo após restart: 0 disparos, recibo tardio aplicado (`entregue`).
    let ctx_curto = contexto_teste(
        &amb,
        OpcoesDespachoDuvidas {
            carencia_recibo_s: 0,
            carencia_sem_execucao_ms: 10 * 60_000,
            ..OpcoesDespachoDuvidas::default()
        },
    );
    let r = executar_passada(&ctx_curto, &rx).await;
    assert_eq!(r.despachadas, 0);
    assert_eq!(r.entregues, 1);
    assert_eq!(contar_linhas(&marcador), 0, "NUNCA reenviar após entrega!");
    let (est1, ent1, mand1, txt1) = ler_estado_duvida(&amb, d1).await;
    assert_eq!(est1, "entregue");
    assert!(ent1.is_some());
    assert_eq!(mand1, None);
    assert!(txt1.contains("Mensagem já entregue antes da queda."));

    // --- Variante 2: crash DURANTE execução (`estado = 'rodando'`) — com lease ativo espera,
    //     com lease vencido reabre com veredito Incerto (0 reenvio).
    let d2 = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "suporte-nota-plantao",
        "crash-rodando",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    let em2 = regras
        .responder_duvida(
            &pessoa_adm_tela(),
            d2,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            agora_ms(),
        )
        .await
        .expect("responder d2")
        .respondida_em
        .expect("em2");
    let chave2 = chave_disparo_da_resposta(d2, em2).expect("chave2");
    sqlx::query("UPDATE duvidas SET mandando_em = ?1 WHERE id = ?2")
        .bind(em2)
        .bind(d2)
        .execute(pool)
        .await
        .expect("claim d2");
    // O processo caiu com o script rodando: linha `rodando` e lease ainda vivo.
    let disp2 = adquirir_como_processo_morto(&amb, &item, &chave2).await;

    let r_vivo = executar_passada(&ctx_curto, &rx).await;
    assert_eq!(r_vivo.despachadas, 0);
    assert_eq!(r_vivo.em_andamento, 1);
    assert_eq!(ler_estado_duvida(&amb, d2).await.0, "respondida");

    // O lease vence de verdade (o gatilho de fencing barra encurtá-lo na mão): a recuperação
    // reabre pedindo conferência, 0 reenvio.
    let espera_s = (disp2.lease_expira_em - agora_s() + 1).max(0);
    tokio::time::sleep(Duration::from_secs(u64::try_from(espera_s).unwrap())).await;
    let r_exp = executar_passada(&ctx_curto, &rx).await;
    assert_eq!(r_exp.despachadas, 0);
    assert_eq!(r_exp.reabertas, 1);
    assert_eq!(contar_linhas(&marcador), 0);
    let (est2, _, mand2, txt2) = ler_estado_duvida(&amb, d2).await;
    assert_eq!(est2, "aberta");
    assert_eq!(mand2, None);
    assert!(txt2.contains("confira no destino"), "txt2={txt2}");

    // --- Variante 3: crash APÓS reivindicação (`mandando_em`) antes de inserir histórico.
    let d3 = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "suporte-nota-plantao",
        "crash-pos-claim",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    let em3 = regras
        .responder_duvida(
            &pessoa_adm_tela(),
            d3,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            agora_ms(),
        )
        .await
        .expect("responder d3")
        .respondida_em
        .expect("em3");
    sqlx::query("UPDATE duvidas SET mandando_em = ?1 WHERE id = ?2")
        .bind(em3)
        .bind(d3)
        .execute(pool)
        .await
        .expect("claim d3");

    // Antes da carência: não reexecuta nem reabre.
    let r_antes = executar_passada(&ctx_curto, &rx).await;
    assert_eq!(r_antes.despachadas, 0);
    assert_eq!(r_antes.em_andamento, 1);
    assert_eq!(ler_estado_duvida(&amb, d3).await.0, "respondida");

    // Após a carência: reabre com veredito Incerto, 0 reenvio.
    let ctx_sem_carencia = contexto_teste(
        &amb,
        OpcoesDespachoDuvidas {
            carencia_sem_execucao_ms: 0,
            ..OpcoesDespachoDuvidas::default()
        },
    );
    let r_depois = executar_passada(&ctx_sem_carencia, &rx).await;
    assert_eq!(r_depois.despachadas, 0);
    assert_eq!(r_depois.reabertas, 1);
    assert_eq!(contar_linhas(&marcador), 0);
    let (est3, _, mand3, txt3) = ler_estado_duvida(&amb, d3).await;
    assert_eq!(est3, "aberta");
    assert_eq!(mand3, None);
    assert!(txt3.contains("Envio não confirmado"), "txt3={txt3}");
}

// =========================================================================
// TC6-D: Volta de `dono_motor = 'antigo'` e A6 desligado (`agendador_ligado = false`)
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc6d_volta_dono_motor_antigo_e_a6_desligado() {
    let amb = subir_a6().await;
    let item = criar_item_executor(
        &amb,
        "adm",
        "exec-suporte-volta",
        "suporte-nota-plantao",
        DonoMotor::Antigo,
    )
    .await;
    let marcador = amb.raiz_trabalho.join("envios-tc6d.log");
    salvar_e_aprovar_script(
        &amb,
        NovoScriptC6 {
            item_id: item.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: format!(
                "printf 'DISPAROU\\n' >> '{}'\necho 'ok'\n",
                marcador.display()
            ),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;

    let regras = amb.nucleo.regras_vivas().await.expect("regras");
    let duv_id = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "suporte-nota-plantao",
        "caso-antigo",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    regras
        .responder_duvida(
            &pessoa_adm_tela(),
            duv_id,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            agora_ms(),
        )
        .await
        .expect("responder");

    // 1. Com `dono_motor = 'antigo'`: 0 disparos, dúvida permanece intocada para o legado.
    let (_tx, rx) = watch::channel(false);
    let ctx = contexto_teste(&amb, OpcoesDespachoDuvidas::default());
    let r_antigo = executar_passada(&ctx, &rx).await;
    assert_eq!(r_antigo.despachadas, 0);
    assert_eq!(r_antigo.sem_executor, 1);
    assert_eq!(contar_linhas(&marcador), 0);
    let (est, _, mand, _) = ler_estado_duvida(&amb, duv_id).await;
    assert_eq!(est, "respondida");
    assert_eq!(mand, None);

    // 2. Com `dono_motor = 'novo'` mas A6 desligado (`agendador_ligado = false`): o laço sobe
    //    apenas para fechar recibos de execução já registrada no histórico e faz 0 disparos.
    let amb_desl = subir_com(|cfg| {
        cfg.cadernos.c6_agenda.agendador_ligado = false;
    })
    .await;
    let (parar_desl_tx, parar_desl_rx) = watch::channel(false);
    let handle_desl = iniciar_com(
        Arc::clone(&amb_desl.srv),
        parar_desl_rx,
        OpcoesDespachoDuvidas::default(),
    )
    .expect("laço sobe com A6 desligado só para fechar recibos");
    let _ = parar_desl_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle_desl).await;
    let item_desl = criar_item_executor(
        &amb_desl,
        "adm",
        "exec-suporte-desl",
        "suporte-nota-plantao",
        DonoMotor::Novo,
    )
    .await;
    let marcador_desl = amb_desl.raiz_trabalho.join("envios-desl.log");
    salvar_e_aprovar_script(
        &amb_desl,
        NovoScriptC6 {
            item_id: item_desl.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: format!("printf 'DISPAROU\\n' >> '{}'\n", marcador_desl.display()),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;
    let d_desl = criar_duvida_executar(
        &amb_desl,
        &pessoa_adm_tela(),
        "suporte-nota-plantao",
        "caso-desl",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    amb_desl
        .nucleo
        .regras_vivas()
        .await
        .expect("regras")
        .responder_duvida(
            &pessoa_adm_tela(),
            d_desl,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            agora_ms(),
        )
        .await
        .expect("responder");
    let ctx_desl = contexto_teste(&amb_desl, OpcoesDespachoDuvidas::default());
    let r_desl = executar_passada(&ctx_desl, &rx).await;
    assert_eq!(r_desl.despachadas, 0);
    assert_eq!(contar_linhas(&marcador_desl), 0);
    assert_eq!(ler_estado_duvida(&amb_desl, d_desl).await.0, "respondida");

    // 3. Volta após execução concluída sem recibo: mesmo com `dono_motor = 'antigo'`, o recibo
    //    tardio fecha como `entregue` (0 reenvio).
    let d_pos = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "suporte-nota-plantao",
        "caso-pos-volta",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    let em_pos = regras
        .responder_duvida(
            &pessoa_adm_tela(),
            d_pos,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            agora_ms(),
        )
        .await
        .expect("responder d_pos")
        .respondida_em
        .expect("em_pos");
    let chave_pos = chave_disparo_da_resposta(d_pos, em_pos).expect("chave_pos");
    // O item foi deste motor, executou a resposta e voltou para o antigo antes do recibo.
    let trocar = |de: DonoMotor, para: DonoMotor| {
        let amb = &amb;
        let ids = vec![item.id.clone()];
        async move {
            amb.nucleo
                .c6
                .trocar_dono_motor_lote(
                    &ids,
                    &OpcoesTrocaDonoLote {
                        de,
                        para,
                        exigir_scripts_aprovados: false,
                        ator: "adm",
                        agora_s: agora_s(),
                    },
                    &RedatorSegredos::novo(),
                )
                .await
                .expect("trocar dono_motor")
        }
    };
    assert_eq!(trocar(DonoMotor::Antigo, DonoMotor::Novo).await, 1);
    let disp_pos = adquirir_como_processo_morto(&amb, &item, &chave_pos).await;
    concluir_como_processo_morto(
        &amb,
        &disp_pos,
        EstadoExecucaoC6::Ok,
        Some(0),
        "Entregue antes da volta.",
    )
    .await;
    sqlx::query("UPDATE duvidas SET mandando_em = ?1 WHERE id = ?2")
        .bind(em_pos)
        .bind(d_pos)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .expect("claim d_pos");
    assert_eq!(trocar(DonoMotor::Novo, DonoMotor::Antigo).await, 1);

    let ctx = contexto_teste(
        &amb,
        OpcoesDespachoDuvidas {
            carencia_recibo_s: 0,
            ..OpcoesDespachoDuvidas::default()
        },
    );
    let r_pos = executar_passada(&ctx, &rx).await;
    assert_eq!(r_pos.despachadas, 0);
    assert_eq!(r_pos.entregues, 1);
    assert_eq!(contar_linhas(&marcador), 0);
    assert_eq!(ler_estado_duvida(&amb, d_pos).await.0, "entregue");
}

// =========================================================================
// TC6-E: Rejeição fail-closed (via não-humana, conta inativa/so_apps,
//        sem aprovação Nível 3, selo adulterado, código 75 vs exit 1)
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc6e_rejeicao_fail_closed_via_nao_humana_e_sem_aprovacao_n3() {
    let amb = subir_a6().await;
    let pool = amb.nucleo.pool_nucleo();
    let (_tx, rx) = watch::channel(false);
    let ctx = contexto_teste(
        &amb,
        OpcoesDespachoDuvidas {
            carencia_recibo_s: 0,
            ..OpcoesDespachoDuvidas::default()
        },
    );

    // --- 1. `resposta_via` não-humana (recusa sem executar e reabre com aviso).
    let item_via = criar_item_executor(
        &amb,
        "adm",
        "exec-suporte-via",
        "suporte-nota-plantao",
        DonoMotor::Novo,
    )
    .await;
    let marcador_via = amb.raiz_trabalho.join("envios-tc6e-via.log");
    salvar_e_aprovar_script(
        &amb,
        NovoScriptC6 {
            item_id: item_via.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: format!(
                "printf 'DISPAROU\\n' >> '{}'\necho 'ok'\n",
                marcador_via.display()
            ),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;

    for (idx, via_ruim) in ["", "chat", "ponte", "servidor", "webhook"]
        .iter()
        .enumerate()
    {
        let duv_id = criar_duvida_executar(
            &amb,
            &pessoa_adm_tela(),
            "suporte-nota-plantao",
            &format!("via-ruim-{idx}"),
            &["Enviar"],
            "",
            json!({}),
        )
        .await;
        sqlx::query(
            "UPDATE duvidas SET estado = 'respondida', resposta = 'Enviar', \
             respondida_em = ?1, resposta_via = ?2 WHERE id = ?3",
        )
        .bind(agora_ms() + i64::try_from(idx).unwrap())
        .bind(via_ruim)
        .bind(duv_id)
        .execute(pool)
        .await
        .expect("forjar via ruim");

        let r = executar_passada(&ctx, &rx).await;
        assert_eq!(r.despachadas, 0, "via={via_ruim:?}");
        assert_eq!(r.reabertas, 1, "via={via_ruim:?}");
        let (est, _, mand, txt) = ler_estado_duvida(&amb, duv_id).await;
        assert_eq!(est, "aberta", "via={via_ruim:?}");
        assert_eq!(mand, None);
        assert!(
            txt.contains("não é aprovação humana"),
            "via={via_ruim:?} txt={txt}"
        );
    }
    assert_eq!(contar_linhas(&marcador_via), 0);

    // --- 1b. Resposta com `resposta_via = 'tela'` forjada no banco sem trilha `resposta` em
    //     `eventos.db::registro` (passada a carência de 5 s): recusada fail-closed sem envio.
    let duv_sem_trilha = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "suporte-nota-plantao",
        "sem-trilha",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    sqlx::query(
        "UPDATE duvidas SET estado = 'respondida', resposta = 'Enviar', \
         respondida_em = ?1, resposta_via = 'tela' WHERE id = ?2",
    )
    .bind(agora_ms() - 10_000)
    .bind(duv_sem_trilha)
    .execute(pool)
    .await
    .expect("forjar resposta sem trilha");
    let r_st = executar_passada(&ctx, &rx).await;
    assert_eq!(r_st.despachadas, 0);
    assert_eq!(r_st.reabertas, 1);
    assert_eq!(contar_linhas(&marcador_via), 0);
    let (est_st, _, mand_st, txt_st) = ler_estado_duvida(&amb, duv_sem_trilha).await;
    assert_eq!(est_st, "aberta");
    assert_eq!(mand_st, None);
    assert!(txt_st.contains("trilha de auditoria"), "txt_st={txt_st}");

    // --- 2. Script SEM aprovação Nível 3 (`pendente_n3`): bloqueio 126, 0 spawn, item suspenso.
    let item_sem_n3 = criar_item_executor(
        &amb,
        "adm",
        "exec-email-sem-n3",
        "email-processar",
        DonoMotor::Novo,
    )
    .await;
    let marcador_n3 = amb.raiz_trabalho.join("envios-tc6e-n3.log");
    // Apenas salva proposta (`pendente_n3`), SEM aprovação Nível 3.
    salvar_proposta_script(
        &amb,
        &NovoScriptC6 {
            item_id: item_sem_n3.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: format!("printf 'DISPAROU\\n' >> '{}'\n", marcador_n3.display()),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;

    let duv_n3 = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "email-processar",
        "caso-sem-n3",
        &["Responder"],
        "",
        json!({}),
    )
    .await;
    let em_n3 = amb
        .nucleo
        .regras_vivas()
        .await
        .expect("regras")
        .responder_duvida(
            &pessoa_adm_tela(),
            duv_n3,
            &EntradaResponderDuvida {
                resposta: "Responder".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            agora_ms(),
        )
        .await
        .expect("responder duv_n3")
        .respondida_em
        .expect("em_n3");

    let r_n3 = executar_passada(&ctx, &rx).await;
    assert_eq!(r_n3.despachadas, 0);
    assert_eq!(r_n3.reabertas, 1);
    assert_eq!(contar_linhas(&marcador_n3), 0, "script sem N3 jamais roda");

    let (est_n3, _, mand_n3, txt_n3) = ler_estado_duvida(&amb, duv_n3).await;
    assert_eq!(est_n3, "aberta");
    assert_eq!(mand_n3, None);
    assert!(txt_n3.contains("aprovação Nível 3"), "txt_n3={txt_n3}");

    let chave_n3 = chave_disparo_da_resposta(duv_n3, em_n3).expect("chave_n3");
    let (hist_est_n3, hist_cod_n3): (String, Option<i64>) = sqlx::query_as(
        "SELECT estado, codigo_saida FROM agenda_execucoes_hist \
          WHERE item_id = ?1 AND chave_disparo = ?2",
    )
    .bind(&item_sem_n3.id)
    .bind(chave_n3.as_str())
    .fetch_one(pool)
    .await
    .expect("hist 126");
    assert_eq!(hist_est_n3, "sem_aprovacao");
    assert_eq!(hist_cod_n3, Some(126));

    let ligada_n3: i64 = sqlx::query_scalar("SELECT ligada FROM agenda_itens WHERE id = ?1")
        .bind(&item_sem_n3.id)
        .fetch_one(pool)
        .await
        .expect("ligada");
    assert_eq!(ligada_n3, 0, "item sem aprovação deve ser suspenso pelo A6");

    // --- 3. Selo HMAC adulterado em `agenda_scripts`: também bloqueia 126 com 0 spawn.
    let item_adul = criar_item_executor(
        &amb,
        "adm",
        "exec-adulterado",
        "rotina-adulterada",
        DonoMotor::Novo,
    )
    .await;
    let marcador_adul = amb.raiz_trabalho.join("envios-tc6e-adul.log");
    salvar_e_aprovar_script(
        &amb,
        NovoScriptC6 {
            item_id: item_adul.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: format!("printf 'DISPAROU\\n' >> '{}'\n", marcador_adul.display()),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;
    // Adultera o comando no banco sem renovar o selo HMAC.
    sqlx::query("UPDATE agenda_scripts SET comando_shell = 'echo adulterado' WHERE item_id = ?1")
        .bind(&item_adul.id)
        .execute(pool)
        .await
        .expect("adulterar script");
    let duv_adul = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "rotina-adulterada",
        "caso-adul",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    amb.nucleo
        .regras_vivas()
        .await
        .expect("regras")
        .responder_duvida(
            &pessoa_adm_tela(),
            duv_adul,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            agora_ms(),
        )
        .await
        .expect("responder duv_adul");

    let r_adul = executar_passada(&ctx, &rx).await;
    assert_eq!(r_adul.despachadas, 0);
    assert_eq!(r_adul.reabertas, 1);
    assert_eq!(contar_linhas(&marcador_adul), 0);
    assert_eq!(ler_estado_duvida(&amb, duv_adul).await.0, "aberta");

    // --- 4. Conta `so_apps` e conta `suspensa`: 0 disparos fail-closed.
    // Conta `so_apps` não chega a ter executor: o esquema recusa o item (gatilho
    // `trg_agenda_itens_bloqueia_so_apps_ins`) e o rebaixamento de conta com item ligado.
    let evento_soapps = evento_da_origem("rotina-soapps").expect("evento");
    let recusa_soapps = amb
        .nucleo
        .c6
        .criar_ou_atualizar_item(&NovoItemAgendaC6 {
            id: None,
            tipo: FonteAgenda::Script,
            pessoa: "soapps".to_owned(),
            area_id: Some("trabalho".to_owned()),
            slug: "exec-soapps".to_owned(),
            nome: "Executor soapps".to_owned(),
            descricao: "Executor de conta so_apps".to_owned(),
            rotina_so_id: None,
            agendado_id: None,
            app_slug: None,
            no_id: None,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            quando: QuandoAgenda::Evento {
                nome_evento: evento_soapps,
            },
            fuso: "UTC".to_owned(),
            politica_misfire: PoliticaMisfire::Pular,
            tolerancia_misfire_s: 300,
            concorrencia: PoliticaConcorrencia::PularSeRodando,
            teto_min: Some(2),
            politica_aviso: PoliticaAviso::QuandoPrecisar,
            autoridade: AutoridadeAgenda::Rotina,
            de_agente: false,
            arquivo_md_rel: None,
            arquivo_md_sha256: None,
            proxima_em: None,
            agora_s: agora_s(),
        })
        .await
        .expect_err("conta so_apps não pode ter executor");
    assert_eq!(recusa_soapps.codigo, "acesso.somente_apps");

    // Conta `bob` (membro da área `trabalho`, escopo completo) suspensa: 0 disparos fail-closed.
    let item_bob = criar_item_executor(
        &amb,
        "bob",
        "exec-bob-suspenso",
        "rotina-bob-suspenso",
        DonoMotor::Novo,
    )
    .await;
    let marcador_bob = amb.raiz_trabalho.join("envios-tc6e-bob.log");
    salvar_e_aprovar_script(
        &amb,
        NovoScriptC6 {
            item_id: item_bob.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: format!("printf 'DISPAROU\\n' >> '{}'\n", marcador_bob.display()),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;
    let pessoa_bob = PessoaAgenda {
        email: "bob".to_owned(),
        nome: "Bob".to_owned(),
        via: "tela".to_owned(),
        usuario: "bob".to_owned(),
        eh_ponte: false,
    };
    let duv_bob = criar_duvida_executar(
        &amb,
        &pessoa_bob,
        "rotina-bob-suspenso",
        "caso-bob",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    amb.nucleo
        .regras_vivas()
        .await
        .expect("regras")
        .responder_duvida(
            &pessoa_bob,
            duv_bob,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            agora_ms(),
        )
        .await
        .expect("responder bob");
    sqlx::query("UPDATE auth_contas SET estado = 'suspensa', desativado_em = criado_em WHERE pessoa = 'bob'")
        .execute(pool)
        .await
        .expect("suspender bob");

    let r_bob = executar_passada(&ctx, &rx).await;
    assert_eq!(r_bob.despachadas, 0);
    assert_eq!(contar_linhas(&marcador_bob), 0);
    assert_eq!(ler_estado_duvida(&amb, duv_bob).await.0, "respondida");

    // A conta volta a `ativa`: a mesma resposta sai exatamente uma vez.
    sqlx::query(
        "UPDATE auth_contas SET estado = 'ativa', desativado_em = NULL WHERE pessoa = 'bob'",
    )
    .execute(pool)
    .await
    .expect("reativar bob");
    let r_bob_volta = executar_passada(&ctx, &rx).await;
    assert_eq!(r_bob_volta.despachadas, 1);
    assert_eq!(contar_linhas(&marcador_bob), 1);
    assert_eq!(ler_estado_duvida(&amb, duv_bob).await.0, "entregue");
    let r_bob_de_novo = executar_passada(&ctx, &rx).await;
    assert_eq!(r_bob_de_novo.despachadas, 0);
    assert_eq!(contar_linhas(&marcador_bob), 1);

    // --- 5. Código `CODIGO_SAIDA_NAO_AGIU` (75) reabre sem suspender item, e nova resposta no
    //     a nova resposta (outro instante, outra chave de disparo) executa uma vez.
    let item_75 = criar_item_executor(
        &amb,
        "adm",
        "exec-codigo-75",
        "rotina-codigo-75",
        DonoMotor::Novo,
    )
    .await;
    let marcador_75 = amb.raiz_trabalho.join("envios-tc6e-75.log");
    let flag_ok = amb.raiz_trabalho.join("liberar-75.flag");
    salvar_e_aprovar_script(
        &amb,
        NovoScriptC6 {
            item_id: item_75.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: format!(
                r#"if [ ! -f '{}' ]; then
  echo 'Rascunho mudou; nada foi enviado.'
  exit {}
fi
printf '%s\n' "$NUCLEO_DUVIDA_ID:$NUCLEO_DUVIDA_EM" >> '{}'
echo 'Enviado na segunda tentativa.'
"#,
                flag_ok.display(),
                CODIGO_SAIDA_NAO_AGIU,
                marcador_75.display()
            ),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;
    let duv_75 = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "rotina-codigo-75",
        "caso-75",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    let t_fixo = agora_ms();
    let regras = amb.nucleo.regras_vivas().await.expect("regras");
    let em_a = regras
        .responder_duvida(
            &pessoa_adm_tela(),
            duv_75,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            t_fixo,
        )
        .await
        .expect("responder 1")
        .respondida_em
        .expect("em_a");

    let r_75_1 = executar_passada(&ctx, &rx).await;
    assert_eq!(r_75_1.despachadas, 1);
    assert_eq!(r_75_1.reabertas, 1);
    assert_eq!(contar_linhas(&marcador_75), 0);
    let (est_75, _, mand_75, txt_75) = ler_estado_duvida(&amb, duv_75).await;
    assert_eq!(est_75, "aberta");
    assert_eq!(mand_75, None);
    assert_eq!(txt_75, "Rascunho mudou; nada foi enviado.");

    // Libera o envio e responde de novo um segundo depois: é outra resposta, com outra chave de
    // disparo, e entrega exatamente 1 vez. A primeira chave segue no histórico como "não agi".
    std::fs::write(&flag_ok, "ok").expect("flag_ok");
    let em_b = regras
        .responder_duvida(
            &pessoa_adm_tela(),
            duv_75,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            t_fixo + 1_000,
        )
        .await
        .expect("responder 2")
        .respondida_em
        .expect("em_b");
    assert!(em_b > em_a, "a nova resposta tem outro instante");
    assert_ne!(
        chave_disparo_da_resposta(duv_75, em_a).expect("chave a"),
        chave_disparo_da_resposta(duv_75, em_b).expect("chave b")
    );

    let r_75_2 = executar_passada(&ctx, &rx).await;
    assert_eq!(r_75_2.despachadas, 1);
    assert_eq!(r_75_2.entregues, 1);
    assert_eq!(contar_linhas(&marcador_75), 1);
    assert_eq!(ler_estado_duvida(&amb, duv_75).await.0, "entregue");

    // --- 6. Falha incerta (`exit 1`): reabre pedindo conferência no destino e não reenvia.
    let item_inc = criar_item_executor(
        &amb,
        "adm",
        "exec-falha-incerta",
        "rotina-falha-incerta",
        DonoMotor::Novo,
    )
    .await;
    let marcador_inc = amb.raiz_trabalho.join("envios-tc6e-inc.log");
    salvar_e_aprovar_script(
        &amb,
        NovoScriptC6 {
            item_id: item_inc.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: format!(
                "printf 'TENTOU\\n' >> '{}'\necho 'erro de rede apos POST'\nexit 1\n",
                marcador_inc.display()
            ),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;
    let duv_inc = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "rotina-falha-incerta",
        "caso-inc",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    regras
        .responder_duvida(
            &pessoa_adm_tela(),
            duv_inc,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            agora_ms(),
        )
        .await
        .expect("responder inc");

    let r_inc = executar_passada(&ctx, &rx).await;
    assert_eq!(r_inc.despachadas, 1);
    assert_eq!(r_inc.reabertas, 1);
    assert_eq!(contar_linhas(&marcador_inc), 1);
    let (est_inc, _, mand_inc, txt_inc) = ler_estado_duvida(&amb, duv_inc).await;
    assert_eq!(est_inc, "aberta");
    assert_eq!(mand_inc, None);
    assert!(txt_inc.contains("confira no destino"), "txt_inc={txt_inc}");

    // Nova passada não reenvia nada automaticamente.
    let r_inc_2 = executar_passada(&ctx, &rx).await;
    assert_eq!(r_inc_2.despachadas, 0);
    assert_eq!(contar_linhas(&marcador_inc), 1);
}

// =========================================================================
// TC6-F: Guarda da reabertura pela rota, trilha com outra via e dois executores
// =========================================================================

/// Script aprovado que só anota no marcador cada vez que roda.
async fn aprovar_script_marcador(amb: &Ambiente, item: &ItemAgendaRegistro, marcador: &Path) {
    salvar_e_aprovar_script(
        amb,
        NovoScriptC6 {
            item_id: item.id.clone(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell: format!(
                "printf 'DISPAROU\\n' >> '{}'\necho 'ok'\n",
                marcador.display()
            ),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            codigo_vazia: None,
        },
    )
    .await;
}

/// Responde pela regra do domínio (grava a trilha `resposta` com a via `tela`) no instante `t`.
async fn responder_em(amb: &Ambiente, duvida: i64, t: i64) -> i64 {
    amb.nucleo
        .regras_vivas()
        .await
        .expect("regras")
        .responder_duvida(
            &pessoa_adm_tela(),
            duvida,
            &EntradaResponderDuvida {
                resposta: "Enviar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            t,
        )
        .await
        .expect("responder")
        .respondida_em
        .expect("respondida_em")
}

async fn reabrir_pela_rota(amb: &Ambiente, duvida: i64) -> (u16, String) {
    let resp = pedir(
        amb.porta,
        "POST",
        &format!("/api/orq/duvidas/{duvida}/reabrir"),
        &[bearer(TOK_ADM), origem()],
        Some("{}"),
    )
    .await;
    (
        resp.status,
        String::from_utf8_lossy(&resp.corpo).into_owned(),
    )
}

async fn marcar_reivindicada(amb: &Ambiente, duvida: i64, marca: i64) {
    sqlx::query("UPDATE duvidas SET mandando_em = ?1 WHERE id = ?2")
        .bind(marca)
        .bind(duvida)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .expect("reivindicar");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc6f_reabrir_guardada_trilha_divergente_e_dois_executores() {
    let amb = subir_a6().await;
    let (_tx, rx) = watch::channel(false);
    let ctx = contexto_teste(
        &amb,
        OpcoesDespachoDuvidas {
            carencia_recibo_s: 0,
            ..OpcoesDespachoDuvidas::default()
        },
    );
    let antes = || agora_ms() - EXECUTOR_LENTO_MS - 60_000;

    let item =
        criar_item_executor(&amb, "adm", "exec-guarda", "rotina-guarda", DonoMotor::Novo).await;
    let marcador = amb.raiz_trabalho.join("envios-tc6f.log");
    aprovar_script_marcador(&amb, &item, &marcador).await;

    // 1. Resposta pendente, ninguém a pegou: a rota reserva, o domínio reabre (200) e nada sai.
    let d_livre = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "rotina-guarda",
        "livre",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    responder_em(&amb, d_livre, antes()).await;
    let (st, corpo) = reabrir_pela_rota(&amb, d_livre).await;
    assert_eq!(st, 200, "{corpo}");
    let (est, _, mand, _) = ler_estado_duvida(&amb, d_livre).await;
    assert_eq!(est, "aberta");
    assert_eq!(
        mand, None,
        "a reserva da reabertura não pode ficar para trás"
    );
    let r = executar_passada(&ctx, &rx).await;
    assert_eq!(r.despachadas, 0);
    assert_eq!(contar_linhas(&marcador), 0);

    // 2. Cedo demais (resposta de agora): a recusa é a do domínio e não deixa reserva. (Rotina
    //    sem executor aqui, para nenhuma passada mexer nesta resposta.)
    let d_cedo = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "rotina-cedo",
        "cedo",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    responder_em(&amb, d_cedo, agora_ms()).await;
    let (st, corpo) = reabrir_pela_rota(&amb, d_cedo).await;
    assert_ne!(st, 200, "{corpo}");
    assert_ne!(st, 500, "{corpo}");
    let (est, _, mand, _) = ler_estado_duvida(&amb, d_cedo).await;
    assert_eq!(est, "respondida");
    assert_eq!(mand, None);

    // 3. Reivindicada por este motor (rotina com executor elegível) e sem execução registrada:
    //    409, a dúvida segue nas mãos do despacho.
    let d_pega = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "rotina-guarda",
        "pega",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    let em_pega = responder_em(&amb, d_pega, antes()).await;
    marcar_reivindicada(&amb, d_pega, agora_ms()).await;
    let (st, corpo) = reabrir_pela_rota(&amb, d_pega).await;
    assert_eq!(st, 409, "{corpo}");
    assert!(corpo.contains("A rotina já pegou"), "{corpo}");
    assert_eq!(ler_estado_duvida(&amb, d_pega).await.0, "respondida");

    // 4. Com execução registrada para a resposta (o processo caiu depois da cerca): 409.
    let chave_pega = chave_disparo_da_resposta(d_pega, em_pega).expect("chave");
    let disp = adquirir_como_processo_morto(&amb, &item, &chave_pega).await;
    let (st, corpo) = reabrir_pela_rota(&amb, d_pega).await;
    assert_eq!(st, 409, "{corpo}");
    concluir_como_processo_morto(&amb, &disp, EstadoExecucaoC6::Ok, Some(0), "Feito antes.").await;
    let r = executar_passada(&ctx, &rx).await;
    assert_eq!(r.despachadas, 0);
    assert_eq!(ler_estado_duvida(&amb, d_pega).await.0, "entregue");
    assert_eq!(contar_linhas(&marcador), 0);

    // 5. Reivindicada pelo motor antigo (rotina sem executor elegível aqui): reabre como sempre.
    let item_antigo = criar_item_executor(
        &amb,
        "adm",
        "exec-guarda-antigo",
        "rotina-guarda-antiga",
        DonoMotor::Antigo,
    )
    .await;
    aprovar_script_marcador(&amb, &item_antigo, &marcador).await;
    let d_antigo = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "rotina-guarda-antiga",
        "antigo",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    let em_antigo = responder_em(&amb, d_antigo, antes()).await;
    marcar_reivindicada(&amb, d_antigo, em_antigo).await;
    let (st, corpo) = reabrir_pela_rota(&amb, d_antigo).await;
    assert_eq!(st, 200, "{corpo}");
    assert_eq!(ler_estado_duvida(&amb, d_antigo).await.0, "aberta");

    // 6. Trilha com outra via (mesmo instante, via da lista branca trocada na tabela): recusa.
    let d_via = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "rotina-guarda",
        "via-trocada",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    responder_em(&amb, d_via, agora_ms()).await;
    sqlx::query("UPDATE duvidas SET resposta_via = 'web' WHERE id = ?1")
        .bind(d_via)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .expect("trocar via");
    let r = executar_passada(&ctx, &rx).await;
    assert_eq!(r.despachadas, 0);
    assert_eq!(r.reabertas, 1);
    let (est, _, mand, txt) = ler_estado_duvida(&amb, d_via).await;
    assert_eq!(est, "aberta");
    assert_eq!(mand, None);
    assert!(txt.contains("outra via"), "txt={txt}");
    assert_eq!(contar_linhas(&marcador), 0);

    // 7. Dois executores ligados para a mesma rotina: recusa sem enviar por nenhum.
    let item_2a =
        criar_item_executor(&amb, "adm", "exec-duplo-a", "rotina-dupla", DonoMotor::Novo).await;
    let item_2b =
        criar_item_executor(&amb, "adm", "exec-duplo-b", "rotina-dupla", DonoMotor::Novo).await;
    aprovar_script_marcador(&amb, &item_2a, &marcador).await;
    aprovar_script_marcador(&amb, &item_2b, &marcador).await;
    let d_dupla = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "rotina-dupla",
        "dupla",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    responder_em(&amb, d_dupla, agora_ms()).await;
    let r = executar_passada(&ctx, &rx).await;
    assert_eq!(r.despachadas, 0);
    assert_eq!(r.reabertas, 1);
    let (est, _, _, txt) = ler_estado_duvida(&amb, d_dupla).await;
    assert_eq!(est, "aberta");
    assert!(txt.contains("mais de um script"), "txt={txt}");
    assert_eq!(contar_linhas(&marcador), 0);
}

// =========================================================================
// TC6-G: Barreira 3 — a resposta sai das mãos do despacho depois da cerca A6
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tc6g_barreira_3_fecha_sem_lancar() {
    let amb = subir_a6().await;
    let pool = amb.nucleo.pool_nucleo();
    let (_tx, rx) = watch::channel(false);
    let ctx = contexto_teste(
        &amb,
        OpcoesDespachoDuvidas {
            carencia_recibo_s: 0,
            ..OpcoesDespachoDuvidas::default()
        },
    );
    let item = criar_item_executor(
        &amb,
        "adm",
        "exec-barreira",
        "rotina-barreira",
        DonoMotor::Novo,
    )
    .await;
    let marcador = amb.raiz_trabalho.join("envios-tc6g.log");
    aprovar_script_marcador(&amb, &item, &marcador).await;
    let d = criar_duvida_executar(
        &amb,
        &pessoa_adm_tela(),
        "rotina-barreira",
        "b3",
        &["Enviar"],
        "",
        json!({}),
    )
    .await;
    let em = responder_em(&amb, d, agora_ms()).await;

    // Assim que a cerca grava a linha do histórico, alguém tira a reivindicação do despacho.
    sqlx::query(&format!(
        "CREATE TRIGGER tc6g_tira_reivindicacao AFTER INSERT ON agenda_execucoes_hist \
         BEGIN UPDATE duvidas SET mandando_em = NULL WHERE id = {d}; END"
    ))
    .execute(pool)
    .await
    .expect("criar gatilho");
    let r = executar_passada(&ctx, &rx).await;
    sqlx::query("DROP TRIGGER tc6g_tira_reivindicacao")
        .execute(pool)
        .await
        .expect("tirar gatilho");
    assert_eq!(r.despachadas, 0, "r={r:?}");
    assert_eq!(contar_linhas(&marcador), 0, "nada pode ser lançado");

    let chave = chave_disparo_da_resposta(d, em).expect("chave");
    let (estado, codigo): (String, Option<i64>) = sqlx::query_as(
        "SELECT estado, codigo_saida FROM agenda_execucoes_hist \
          WHERE item_id = ?1 AND chave_disparo = ?2",
    )
    .bind(&item.id)
    .bind(chave.as_str())
    .fetch_one(pool)
    .await
    .expect("linha fechada sem lançar");
    assert_eq!(estado, "falhou");
    assert_eq!(codigo, Some(i64::from(CODIGO_SAIDA_NAO_AGIU)));

    // A próxima passada lê o histórico: "não agi" reabre a dúvida, e nada é reenviado.
    let r2 = executar_passada(&ctx, &rx).await;
    assert_eq!(r2.despachadas, 0);
    assert_eq!(r2.reabertas, 1);
    let (est, _, mand, _) = ler_estado_duvida(&amb, d).await;
    assert_eq!(est, "aberta");
    assert_eq!(mand, None);
    let r3 = executar_passada(&ctx, &rx).await;
    assert_eq!(r3.despachadas, 0);
    assert_eq!(contar_linhas(&marcador), 0);
}
