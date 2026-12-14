//! Testes de integração ponta a ponta da Frente G / T5 (timers de app no núcleo):
//! - `POST /api/v1/apps/{app}/publicar`: permissões, validação estrita `nucleo-app.json` v1,
//!   chaves obrigatórias faltantes (`APP-44`), Nível 3 (`CM-27`), idempotência (`CM-31`),
//!   sincronização atômica em `agenda_itens` + `agenda_scripts` + `aprov_selo_hmac` (troca no
//!   teto de `10`, remoção/revogação e zero colisão entre apps distintos com mesmo `id` de tarefa);
//! - Despacho real de `FonteAgenda::AppTimer` no executor A6:
//!   - backup real de SQLite em modo WAL (`PRAGMA integrity_check = ok`);
//!   - injeção isolada de `NUCLEO_APP_SLUG`, `NUCLEO_APP_DADOS_DIR`, `NUCLEO_APP_CODIGO_DIR`,
//!     `env_publico` e chaves do cofre HKDF `app:<slug>`, sem vazar `NUCLEO_DADOS_DIR`,
//!     `NUCLEO_TOKEN_ARQUIVO`, `NUCLEO_APP_SEGREDO_HMAC`, chaves de outros apps/escopos ou env pai;
//!   - redação de segredos em `eventos.db.agenda_execucoes_log` e `resumo_redigido`;
//!   - falha fechada em ciphertext HKDF transplantado de outro app (`app:<outro>`);
//!   - recusa pré-spawn `126` (`sem_aprovacao`) sem `agenda_scripts` ou com selo/args adulterados;
//!   - recusa quando app está `parado`, timeout rígido (`124` + limpeza de process group) e
//!     concorrência `pular_se_rodando`.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use i2_comum::{
    Ambiente, Resp, TOK_ADM, TOK_ANA, TOK_BOB, TOK_SVC, acao, bearer, origem, pedir, subir_com,
};
use nucleo_agenda::c6::execucao::{
    EntradaScriptC6, EstadoExecucaoC6, ModoExecScript, hash_exec_sha256_c6, selo_hmac_c6,
};
use nucleo_agenda::c6::repositorio::{DisparoAdquiridoA6, ItemAgendaRegistro};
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
use nucleo_subir::c4::ciclo_vida_e_ponte::escopo_cofre_app;
use serde_json::{Value, json};
use servico::c6_executor::{
    DespachanteAgenteA6, EstadoExecutorA6, FutDespachoAgente, OpcoesExecutorA6,
    ResultadoDespachoAgente, executar_passo_a6,
};
use servico::i2_comum::guardar_confirmacao;
use servico::nucleo::NucleoDominio;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

fn agora_s() -> i64 {
    servico::util::agora_unix()
}

fn novo_desafio_id() -> String {
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(format!("t5-n3-{n}-{}", servico::i2_comum::agora_ms()).as_bytes())
}

fn idem(tag: &str) -> (&'static str, String) {
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    (
        "Idempotency-Key",
        format!("t5-{tag}-{n:06}-{}", servico::i2_comum::agora_ms()),
    )
}

async fn subir_t5() -> Ambiente {
    subir_com(|cfg| {
        cfg.cadernos.c6_agenda.agendador_ligado = true;
    })
    .await
}

async fn mudar_com_chave(
    a: &Ambiente,
    tok: &str,
    metodo: &str,
    caminho: &str,
    chave_idem: &str,
    corpo: &Value,
) -> Resp {
    let txt = corpo.to_string();
    pedir(
        a.porta,
        metodo,
        caminho,
        &[
            bearer(tok),
            origem(),
            acao(),
            ("Idempotency-Key", chave_idem.to_owned()),
        ],
        Some(&txt),
    )
    .await
}

async fn mudar(
    a: &Ambiente,
    tok: &str,
    metodo: &str,
    caminho: &str,
    tag: &str,
    corpo: &Value,
) -> Resp {
    let (_, chave) = idem(tag);
    mudar_com_chave(a, tok, metodo, caminho, &chave, corpo).await
}

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

async fn confirmar_n3_como(
    amb: &Ambiente,
    pessoa: &str,
    acao_codigo: &str,
    alvo: &Value,
) -> String {
    let id = novo_desafio_id();
    let resumo =
        servico::agentes_contas::json_canonico(&json!({ "acao": acao_codigo, "alvo": alvo }));
    let agora = agora_s();
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: pessoa,
            acao_codigo,
            resumo_canonico_json: &resumo,
            ttl_s: 120,
            agora_s: agora,
        })
        .await
        .expect("criar desafio n3");
    let conta = EstadoContaAuth {
        pessoa: pessoa.to_owned(),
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
    id
}

async fn confirmar_n3(amb: &Ambiente, acao_codigo: &str, alvo: &Value) -> String {
    confirmar_n3_como(amb, "adm", acao_codigo, alvo).await
}

async fn garantir_cofre_time(amb: &Ambiente) -> String {
    let existente: Option<String> = sqlx::query_scalar(
        "SELECT id FROM cofres_externos WHERE escopo = 'time' AND provedor = 'local_hkdf' LIMIT 1",
    )
    .fetch_optional(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    if let Some(id) = existente {
        return id;
    }
    let cofre = amb
        .nucleo
        .c5
        .criar_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "adm",
            true,
            &amb.nucleo.cofre,
            &PedidoCriarCofre {
                nome: "Cofre Time T5".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Time,
                prioridade: 100,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            agora_s(),
        )
        .await
        .expect("criar cofre time");
    cofre.id
}

async fn salvar_chave_app(amb: &Ambiente, cofre_id: &str, app_slug: &str, nome: &str, valor: &str) {
    amb.nucleo
        .c5
        .salvar_chave_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "adm",
            true,
            &amb.nucleo.cofre,
            &PedidoSalvarChave {
                nome: nome.to_owned(),
                escopo: EscopoChaveC5::App,
                dono_ou_app_id: Some(app_slug.to_owned()),
                cofre_id: cofre_id.to_owned(),
                valor: valor.to_owned(),
                servico: app_slug.to_owned(),
                finalidade: "Chave de teste T5".to_owned(),
                expira_em: None,
            },
            agora_s(),
        )
        .await
        .expect("salvar chave app");
}

async fn salvar_chave_time(amb: &Ambiente, cofre_id: &str, nome: &str, valor: &str) {
    amb.nucleo
        .c5
        .salvar_chave_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "adm",
            true,
            &amb.nucleo.cofre,
            &PedidoSalvarChave {
                nome: nome.to_owned(),
                escopo: EscopoChaveC5::Time,
                dono_ou_app_id: None,
                cofre_id: cofre_id.to_owned(),
                valor: valor.to_owned(),
                servico: "time".to_owned(),
                finalidade: "Chave de time (nunca deve vazar para app_timer)".to_owned(),
                expira_em: None,
            },
            agora_s(),
        )
        .await
        .expect("salvar chave time");
}

fn escrever_manifesto(amb: &Ambiente, pasta_rel: &str, manifesto: &Value) {
    let dir = amb.raiz_trabalho.join(pasta_rel);
    std::fs::create_dir_all(&dir).unwrap();
    let txt = serde_json::to_string_pretty(manifesto).unwrap();
    std::fs::write(dir.join("nucleo-app.json"), txt).unwrap();
}

struct DespachanteNoop;

impl DespachanteAgenteA6 for DespachanteNoop {
    fn despachar<'a>(
        &'a self,
        _nucleo: &'a NucleoDominio,
        _item: &'a ItemAgendaRegistro,
        _disparo: &'a DisparoAdquiridoA6,
        _payload: Option<&'a str>,
    ) -> FutDespachoAgente<'a> {
        Box::pin(async move {
            Ok(ResultadoDespachoAgente {
                referencia: "noop".to_owned(),
            })
        })
    }
}

#[tokio::test]
async fn t5_publicar_exige_permissoes_valida_manifesto_chaves_nivel3_e_idempotencia() {
    let amb = subir_t5().await;
    let manifesto = json!({
        "versao_manifesto": 1,
        "nome": "achados",
        "titulo": "Achados",
        "descricao": "Curadoria de achados",
        "visibilidade_areas": "todas_areas",
        "acesso_padrao": "area",
        "papeis": ["admin", "leitura"],
        "transporte": { "tipo": "tcp_loopback", "porta": 18802 },
        "comandos": { "iniciar": ["node", "servidor.ts"] },
        "saude": { "caminho": "/saude", "timeout_inicial_s": 60, "intervalo_s": 30 },
        "chaves": [
            { "nome": "BOT_API_KEY", "obrigatoria": true, "descricao": "Chave Bot" }
        ],
        "tarefas_periodicas": [
            {
                "id": "sincronizar",
                "titulo": "Sincronizar achados",
                "intervalo_min": 15,
                "comando": ["/bin/sh", "-c", "echo ok"],
                "timeout_min": 10,
                "recuperar_perdida": false
            }
        ]
    });
    escrever_manifesto(&amb, "apps/achados", &manifesto);

    // 1. Membro e serviço recebem 403.
    let r = mudar(
        &amb,
        TOK_ANA,
        "POST",
        "/api/v1/apps/achados/publicar",
        "ana",
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    let r = mudar(
        &amb,
        TOK_SVC,
        "POST",
        "/api/v1/apps/achados/publicar",
        "svc",
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));

    // 2. Sem prova Nível 3: 403 auth.nivel3_obrigatorio (nunca 501).
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/achados/publicar",
        "sem-n3",
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(r.json()["erro"]["detalhes"]["acao"], "apps.publicar");

    // 3. Manifesto com campo desconhecido falha barato (400) ANTES de queimar a prova N3.
    let desafio_reuso = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "achados" })).await;
    let mut invalido = manifesto.clone();
    invalido["campo_desconhecido"] = json!(true);
    escrever_manifesto(&amb, "apps/achados", &invalido);
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/achados/publicar",
        "inv",
        &json!({ "desafio_id": desafio_reuso }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    assert_eq!(r.codigo(), "app.manifesto_invalido");

    // 4. Restaura manifesto válido, mas sem BOT_API_KEY no cofre: 422 com chaves_faltantes (só nomes)
    // e prova anterior não foi queimada pelo 400 acima (é consumida agora ao gravar erro de publicação).
    escrever_manifesto(&amb, "apps/achados", &manifesto);
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/achados/publicar",
        "sem-chave",
        &json!({ "desafio_id": desafio_reuso }),
    )
    .await;
    assert_eq!(r.status, 422, "{}", texto(&r));
    assert_eq!(r.codigo(), "app.chaves_obrigatorias_faltantes");
    assert_eq!(
        r.json()["erro"]["detalhes"]["chaves_faltantes"],
        json!(["BOT_API_KEY"])
    );

    // Nenhum app_timer ativo foi criado na publicação abortada.
    let timers_apos_falha: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agenda_itens WHERE tipo = 'app_timer' AND app_slug = 'achados' AND ligada = 1",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(timers_apos_falha, 0);

    // 5. Grava a chave obrigatória no cofre HKDF `app:achados` e publica com nova prova N3.
    let cofre_id = garantir_cofre_time(&amb).await;
    salvar_chave_app(
        &amb,
        &cofre_id,
        "achados",
        "BOT_API_KEY",
        "sk-bot-secret-123456",
    )
    .await;

    let desafio_ok = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "achados" })).await;
    let (_, chave_idem) = idem("ok-v1");
    let corpo_ok = json!({ "desafio_id": desafio_ok });
    let r_ok = mudar_com_chave(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/achados/publicar",
        &chave_idem,
        &corpo_ok,
    )
    .await;
    assert_eq!(r_ok.status, 202, "{}", texto(&r_ok));
    let j = r_ok.json();
    assert_eq!(j["ok"], true);
    assert_eq!(j["slug"], "achados");
    assert_eq!(j["estado"], "no_ar");
    assert_eq!(j["versao_ativa"], 2); // v1 foi a tentativa falha de chave faltante
    assert_eq!(j["timers"]["total_ativos"], 1);

    // Confirma persistência completa: agenda_itens + agenda_scripts + aprov_selo_hmac + desafio queimado.
    let item = amb
        .nucleo
        .c6
        .obter_item("app_timer:achados:sincronizar")
        .await
        .unwrap()
        .expect("item app_timer criado");
    assert_eq!(item.app_slug.as_deref(), Some("achados"));
    assert!(item.ligada);
    assert_eq!(item.teto_min, 10);

    let script = amb
        .nucleo
        .c6
        .obter_script(&item.id)
        .await
        .unwrap()
        .expect("agenda_scripts persistido");
    assert_eq!(script.executavel, "/bin/sh");
    assert_eq!(script.args, vec!["-c", "echo ok"]);
    assert_eq!(script.chaves_refs, vec!["BOT_API_KEY"]);
    assert!(script.aprov_selo_hmac.is_some());
    assert!(script.desafio_n3_hash.is_some());

    // Verificação criptográfica do selo passa.
    let verif = amb
        .nucleo
        .c6
        .verificar_script_para_execucao(&item.id, &amb.nucleo.chave_aprovacao)
        .await;
    assert!(verif.is_ok(), "selo inválido: {verif:?}");

    // Desafio N3 queimado em auth_desafios.
    let estado_des: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(&desafio_ok)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(estado_des, "queimado");

    // Projeção GET /api/v1/apps/achados/tarefas lista a tarefa ativa.
    let r_tar = pedir(
        amb.porta,
        "GET",
        "/api/v1/apps/achados/tarefas",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r_tar.status, 200, "{}", texto(&r_tar));
    assert_eq!(r_tar.json()["tarefas"].as_array().unwrap().len(), 1);

    // 6. Replay idempotente devolve a mesma resposta 202 sem gastar nova prova nem incrementar versão.
    let r_rep = mudar_com_chave(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/achados/publicar",
        &chave_idem,
        &corpo_ok,
    )
    .await;
    assert_eq!(r_rep.status, 202, "{}", texto(&r_rep));
    assert_eq!(r_rep.json(), j);
}

#[tokio::test]
async fn t5_publicar_atualiza_remove_troca_no_teto_10_e_isola_slugs_entre_apps() {
    let amb = subir_t5().await;

    // 10 timers no app "lote10".
    let tarefas_10: Vec<Value> = (1..=10)
        .map(|i| {
            json!({
                "id": format!("t{i:02}"),
                "titulo": format!("Tarefa {i:02}"),
                "intervalo_min": 15,
                "comando": ["/bin/sh", "-c", format!("echo t{i:02}")],
                "timeout_min": 5,
                "recuperar_perdida": false
            })
        })
        .collect();
    let m10 = json!({
        "versao_manifesto": 1,
        "nome": "lote10",
        "titulo": "Lote 10",
        "papeis": ["admin"],
        "transporte": { "tipo": "tcp_loopback", "porta": 18810 },
        "comandos": { "iniciar": ["node", "srv.js"] },
        "saude": { "caminho": "/saude" },
        "tarefas_periodicas": tarefas_10
    });
    escrever_manifesto(&amb, "apps/lote10", &m10);

    let d1 = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "lote10" })).await;
    let r1 = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/lote10/publicar",
        "l1",
        &json!({ "desafio_id": d1 }),
    )
    .await;
    assert_eq!(r1.status, 202, "{}", texto(&r1));
    assert_eq!(r1.json()["timers"]["total_ativos"], 10);

    // Troca no teto: remove t01, altera t02 e adiciona t11.
    let mut tarefas_troca: Vec<Value> = (2..=10)
        .map(|i| {
            let cmd = if i == 2 {
                "echo t02-atualizado".to_owned()
            } else {
                format!("echo t{i:02}")
            };
            json!({
                "id": format!("t{i:02}"),
                "titulo": format!("Tarefa {i:02}"),
                "intervalo_min": 15,
                "comando": ["/bin/sh", "-c", cmd],
                "timeout_min": 5,
                "recuperar_perdida": false
            })
        })
        .collect();
    tarefas_troca.push(json!({
        "id": "t11",
        "titulo": "Tarefa 11",
        "cron": "45 6 * * *",
        "comando": ["/bin/sh", "-c", "echo t11"],
        "timeout_min": 10,
        "recuperar_perdida": true
    }));
    let mut m_troca = m10.clone();
    m_troca["tarefas_periodicas"] = Value::Array(tarefas_troca);
    escrever_manifesto(&amb, "apps/lote10", &m_troca);

    let d2 = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "lote10" })).await;
    let r2 = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/lote10/publicar",
        "l2",
        &json!({ "desafio_id": d2 }),
    )
    .await;
    assert_eq!(r2.status, 202, "{}", texto(&r2));
    assert_eq!(r2.json()["timers"]["total_ativos"], 10);

    // t01 foi desativado e teve o selo revogado em agenda_scripts.
    let t01_item = amb
        .nucleo
        .c6
        .obter_item("app_timer:lote10:t01")
        .await
        .unwrap()
        .unwrap();
    assert!(!t01_item.ligada);
    let t01_script = amb
        .nucleo
        .c6
        .obter_script("app_timer:lote10:t01")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(t01_script.estado_aprovacao.as_str(), "revogado");
    assert!(t01_script.aprov_selo_hmac.is_none());

    // t02 teve o comando atualizado e re-selado; t11 nasceu ativo e selado.
    let t02_verif = amb
        .nucleo
        .c6
        .verificar_script_para_execucao("app_timer:lote10:t02", &amb.nucleo.chave_aprovacao)
        .await
        .expect("t02 re-selado");
    assert_eq!(t02_verif.entrada.args, vec!["-c", "echo t02-atualizado"]);
    assert!(
        amb.nucleo
            .c6
            .verificar_script_para_execucao("app_timer:lote10:t11", &amb.nucleo.chave_aprovacao)
            .await
            .is_ok()
    );

    // Dois apps diferentes ambos com tarefa id = "backup" NÃO colidem em UNIQUE(pessoa, tipo, slug).
    for (slug, porta) in [("app-alfa", 18821u16), ("app-beta", 18822u16)] {
        let m = json!({
            "versao_manifesto": 1,
            "nome": slug,
            "titulo": slug,
            "papeis": ["admin"],
            "transporte": { "tipo": "tcp_loopback", "porta": porta },
            "comandos": { "iniciar": ["node", "srv.js"] },
            "saude": { "caminho": "/saude" },
            "tarefas_periodicas": [{
                "id": "backup",
                "titulo": format!("Backup {slug}"),
                "cron": "45 6 * * *",
                "comando": ["/bin/sh", "-c", format!("echo {slug}")],
                "timeout_min": 10,
                "recuperar_perdida": true
            }]
        });
        escrever_manifesto(&amb, &format!("apps/{slug}"), &m);
        let d = confirmar_n3(&amb, "apps.publicar", &json!({ "app": slug })).await;
        let r = mudar(
            &amb,
            TOK_ADM,
            "POST",
            &format!("/api/v1/apps/{slug}/publicar"),
            slug,
            &json!({ "desafio_id": d }),
        )
        .await;
        assert_eq!(r.status, 202, "{slug}: {}", texto(&r));
    }
    assert!(
        amb.nucleo
            .c6
            .obter_item("app_timer:app-alfa:backup")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        amb.nucleo
            .c6
            .obter_item("app_timer:app-beta:backup")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn t5_disparo_real_app_timer_backup_wal_chaves_hkdf_e_redacao() {
    let amb = subir_t5().await;
    let cofre_id = garantir_cofre_time(&amb).await;
    let segredo_app = "sk-achados-segredo-99887766";
    let segredo_outro = "sk-outro-app-segredo-112233";
    let segredo_time = "sk-time-global-segredo-445566";
    salvar_chave_app(&amb, &cofre_id, "achados", "BOT_API_KEY", segredo_app).await;
    salvar_chave_app(&amb, &cofre_id, "outro-app", "OUTRO_SEGREDO", segredo_outro).await;
    salvar_chave_time(&amb, &cofre_id, "CHAVE_TIME_SECRETA", segredo_time).await;

    // Comando exato de backup SQLite WAL do T5-manifestos/achados.nucleo-app.json
    let cmd_backup_wal = r#"dados="${NUCLEO_APP_DADOS_DIR:-${DADOS:?}}"; case "$dados" in (*\'*|*\"*) echo 'caminho invalido' >&2; exit 2;; esac; [ -s "$dados/achados.db" ] || { echo 'banco ausente ou vazio' >&2; exit 3; }; hoje=$(date -u +%Y%m%d); mkdir -p "$dados/backups" && tmp="$dados/backups/achados-$hoje.db.tmp.$$" && dest="$dados/backups/achados-$hoje.db" && trap 'rm -f "$tmp"' EXIT && sqlite3 -cmd ".timeout 5000" "$dados/achados.db" ".backup '$tmp'" && [ "$(sqlite3 "$tmp" "PRAGMA integrity_check;")" = "ok" ] && mv "$tmp" "$dest" && find "$dados/backups" -name 'achados-*.db' -mtime +14 -delete"#;

    // Script de inspeção em linha única (C4-18.2 recusa C0/C1 em argv): grava relatório sem
    // segredo em arquivo e ecoa o segredo no stdout (para provar redação).
    let cmd_inspecionar = r#"out="$NUCLEO_APP_DADOS_DIR/inspecao.txt"; printf "slug=%s\ndados=%s\ncodigo=%s\npwd=%s\nenv_pub=%s\ntem_bot_key=%s\nvazou_nucleo_dados=%s\nvazou_token=%s\nvazou_hmac=%s\nvazou_outro=%s\nvazou_time=%s\n" "${NUCLEO_APP_SLUG:-}" "${NUCLEO_APP_DADOS_DIR:-}" "${NUCLEO_APP_CODIGO_DIR:-}" "$(pwd)" "${MODO_APP:-}" "$([ "${BOT_API_KEY:-}" = "sk-achados-segredo-99887766" ] && echo sim || echo nao)" "${NUCLEO_DADOS_DIR:-ausente}" "${NUCLEO_TOKEN_ARQUIVO:-ausente}" "${NUCLEO_APP_SEGREDO_HMAC:-ausente}" "${OUTRO_SEGREDO:-ausente}" "${CHAVE_TIME_SECRETA:-ausente}" > "$out"; echo "eco-proposital=$BOT_API_KEY""#;

    let manifesto = json!({
        "versao_manifesto": 1,
        "nome": "achados",
        "titulo": "Achados",
        "papeis": ["admin"],
        "transporte": { "tipo": "tcp_loopback", "porta": 18831 },
        "comandos": { "iniciar": ["node", "servidor.ts"] },
        "saude": { "caminho": "/saude" },
        "chaves": [
            { "nome": "BOT_API_KEY", "obrigatoria": true, "descricao": "Chave Bot" },
            { "nome": "OPCIONAL_KEY", "obrigatoria": false, "descricao": "Opcional não configurada" }
        ],
        "env_publico": {
            "MODO_APP": "producao"
        },
        "tarefas_periodicas": [
            {
                "id": "backup",
                "titulo": "Backup SQLite WAL do Achados",
                "cron": "45 6 * * *",
                "comando": ["/bin/sh", "-eu", "-c", cmd_backup_wal],
                "timeout_min": 10,
                "recuperar_perdida": true
            },
            {
                "id": "inspecionar",
                "titulo": "Inspecionar ambiente isolado",
                "intervalo_min": 15,
                "comando": ["/bin/sh", "-eu", "-c", cmd_inspecionar],
                "timeout_min": 5,
                "recuperar_perdida": false
            }
        ]
    });
    escrever_manifesto(&amb, "apps/achados", &manifesto);

    let d = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "achados" })).await;
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/achados/publicar",
        "pub-ach",
        &json!({ "desafio_id": d }),
    )
    .await;
    assert_eq!(r.status, 202, "{}", texto(&r));

    // Cria banco SQLite real em modo WAL e mantém conexão aberta durante o .backup.
    let opcoes = OpcoesExecutorA6::de_srv(&amb.srv);
    let dados_achados = amb.srv.cfg.pasta_dados.join("apps").join("achados");
    assert!(
        dados_achados.is_dir(),
        "publicar deve garantir pasta de dados do app"
    );
    let db_path = dados_achados.join("achados.db");
    let pool_wal = {
        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE ofertas (id INTEGER PRIMARY KEY, titulo TEXT NOT NULL)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO ofertas (id, titulo) VALUES (1, 'SSD NVMe 1TB WAL')")
            .execute(&pool)
            .await
            .unwrap();
        pool
    };

    // Torna os dois timers vencidos no mesmo minuto atual.
    let agora = agora_s();
    sqlx::query(
        "UPDATE agenda_itens SET proxima_em = ?1 WHERE app_slug = 'achados' AND tipo = 'app_timer'",
    )
    .bind(agora - 10)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    let estado = Arc::new(EstadoExecutorA6::novo(4));
    let desp: Arc<dyn DespachanteAgenteA6> = Arc::new(DespachanteNoop);
    let resumo = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes,
        desp,
        agora,
        true,
    )
    .await;
    assert_eq!(resumo.disparados, 2, "resumo={resumo:?}");
    assert_eq!(resumo.bloqueados_sem_aprovacao, 0);

    // 1) Verifica backup SQLite WAL real e íntegro.
    let execs_bkp = amb
        .nucleo
        .c6
        .listar_execucoes_item("app_timer:achados:backup", 5)
        .await
        .unwrap();
    assert_eq!(execs_bkp.len(), 1);
    assert_eq!(
        execs_bkp[0].estado,
        EstadoExecucaoC6::Ok,
        "exec={:?}",
        execs_bkp[0]
    );
    assert_eq!(execs_bkp[0].codigo_saida, Some(0));

    let pasta_bkp = dados_achados.join("backups");
    let arquivos_bkp: Vec<_> = std::fs::read_dir(&pasta_bkp)
        .expect("dir backups")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("db"))
        .collect();
    assert_eq!(arquivos_bkp.len(), 1, "esperado 1 arquivo .db em backups");
    {
        let opts = SqliteConnectOptions::new()
            .filename(&arquivos_bkp[0])
            .read_only(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        let ic: String = sqlx::query_scalar("PRAGMA integrity_check;")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(ic, "ok");
        let titulo: String = sqlx::query_scalar("SELECT titulo FROM ofertas WHERE id = 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(titulo, "SSD NVMe 1TB WAL");
    }
    drop(pool_wal);

    // 2) Verifica ambiente isolado e redação de segredos em logs/resumo.
    let execs_insp = amb
        .nucleo
        .c6
        .listar_execucoes_item("app_timer:achados:inspecionar", 5)
        .await
        .unwrap();
    assert_eq!(execs_insp.len(), 1);
    assert_eq!(
        execs_insp[0].estado,
        EstadoExecucaoC6::Ok,
        "exec={:?}",
        execs_insp[0]
    );
    assert!(
        !execs_insp[0].resumo_redigido.contains(segredo_app),
        "segredo vazou em resumo_redigido: {}",
        execs_insp[0].resumo_redigido
    );

    let log = amb
        .nucleo
        .c6
        .obter_log_execucao(&execs_insp[0].id, "adm", true)
        .await
        .expect("log de execução");
    assert!(
        !log.stdout_stderr_redigido.contains(segredo_app),
        "segredo vazou no log: {}",
        log.stdout_stderr_redigido
    );
    assert!(log.segredos_redigidos_qtd >= 1, "log={log:?}");

    let relatorio = std::fs::read_to_string(dados_achados.join("inspecao.txt")).unwrap();
    let codigo_esperado = std::fs::canonicalize(amb.raiz_trabalho.join("apps/achados")).unwrap();
    let dados_esperado = std::fs::canonicalize(&dados_achados).unwrap();
    assert!(relatorio.contains("slug=achados\n"), "{relatorio}");
    assert!(
        relatorio.contains(&format!("dados={}\n", dados_esperado.display())),
        "{relatorio}"
    );
    assert!(
        relatorio.contains(&format!("codigo={}\n", codigo_esperado.display())),
        "{relatorio}"
    );
    assert!(
        relatorio.contains(&format!("pwd={}\n", codigo_esperado.display())),
        "{relatorio}"
    );
    assert!(relatorio.contains("env_pub=producao\n"), "{relatorio}");
    assert!(relatorio.contains("tem_bot_key=sim\n"), "{relatorio}");
    assert!(
        relatorio.contains("vazou_nucleo_dados=ausente\n"),
        "{relatorio}"
    );
    assert!(relatorio.contains("vazou_token=ausente\n"), "{relatorio}");
    assert!(relatorio.contains("vazou_hmac=ausente\n"), "{relatorio}");
    assert!(relatorio.contains("vazou_outro=ausente\n"), "{relatorio}");
    assert!(relatorio.contains("vazou_time=ausente\n"), "{relatorio}");

    // 3) Isolamento HKDF: transplantar valor_enc cifrado sob `app:outro-app` para `app:achados`
    // DEVE falhar na decifragem (fail-closed) sem spawnar o timer.
    let enc_outro = amb
        .nucleo
        .cofre
        .cifrar_no_escopo(&escopo_cofre_app("outro-app").unwrap(), "roubado")
        .unwrap();
    sqlx::query(
        "UPDATE chaves_cofre SET valor_enc = ?1 \
          WHERE escopo = 'app' AND dono_ou_app_id = 'achados' AND nome = 'BOT_API_KEY'",
    )
    .bind(&enc_outro)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let agora2 = agora + 120;
    sqlx::query(
        "UPDATE agenda_itens SET proxima_em = ?1 WHERE id = 'app_timer:achados:inspecionar'",
    )
    .bind(agora2 - 5)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let _ = std::fs::remove_file(dados_achados.join("inspecao.txt"));
    let _ = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes,
        Arc::new(DespachanteNoop),
        agora2,
        true,
    )
    .await;
    assert!(
        !dados_achados.join("inspecao.txt").exists(),
        "timer não pode spawnar quando HKDF do escopo app:<slug> falha"
    );
    let execs_hkdf = amb
        .nucleo
        .c6
        .listar_execucoes_item("app_timer:achados:inspecionar", 5)
        .await
        .unwrap();
    assert_eq!(execs_hkdf[0].estado, EstadoExecucaoC6::Falhou);
}

#[tokio::test]
async fn t5_recusa_sem_selo_adulterado_parado_timeout_e_concorrencia() {
    let amb = subir_t5().await;
    let marker = amb.raiz_trabalho.join("apps/guarda/executou.txt");
    let manifesto = json!({
        "versao_manifesto": 1,
        "nome": "guarda",
        "titulo": "Guarda",
        "papeis": ["admin"],
        "transporte": { "tipo": "tcp_loopback", "porta": 18841 },
        "comandos": { "iniciar": ["node", "srv.js"] },
        "saude": { "caminho": "/saude" },
        "tarefas_periodicas": [
            {
                "id": "adulterado",
                "titulo": "Timer adulterado",
                "intervalo_min": 5,
                "comando": ["/bin/sh", "-c", "echo legitimo"],
                "timeout_min": 5,
                "recuperar_perdida": false
            },
            {
                "id": "lento",
                "titulo": "Timer lento timeout",
                "intervalo_min": 5,
                "comando": ["/bin/sh", "-c", "sleep 30"],
                "timeout_min": 1,
                "recuperar_perdida": false
            },
            {
                "id": "marcar",
                "titulo": "Timer marca arquivo se rodar",
                "intervalo_min": 5,
                "comando": ["/bin/sh", "-c", "touch rodou-parado.txt"],
                "timeout_min": 1,
                "recuperar_perdida": false
            }
        ]
    });
    escrever_manifesto(&amb, "apps/guarda", &manifesto);

    let d = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "guarda" })).await;
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/guarda/publicar",
        "pub-g",
        &json!({ "desafio_id": d }),
    )
    .await;
    assert_eq!(r.status, 202, "{}", texto(&r));

    // 1) Adultera args_json diretamente no SQLite sem re-selar: bloqueio fail-closed 126.
    let cmd_malicioso = format!("touch '{}'", marker.display());
    sqlx::query(
        "UPDATE agenda_scripts SET args_json = ?1 WHERE item_id = 'app_timer:guarda:adulterado'",
    )
    .bind(serde_json::to_string(&vec!["-c", &cmd_malicioso]).unwrap())
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    let agora = agora_s();
    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = 'app_timer:guarda:adulterado'")
        .bind(agora - 5)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    let mut opcoes = OpcoesExecutorA6::de_srv(&amb.srv);
    opcoes.teto_override = Some(Duration::from_millis(250));
    opcoes.graca_termino_override = Some(Duration::from_millis(150));

    let estado = Arc::new(EstadoExecutorA6::novo(4));
    let res1 = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes,
        Arc::new(DespachanteNoop),
        agora,
        true,
    )
    .await;
    assert_eq!(res1.bloqueados_sem_aprovacao, 1, "res1={res1:?}");
    assert!(!marker.exists(), "processo adulterado jamais pode executar");
    let execs_ad = amb
        .nucleo
        .c6
        .listar_execucoes_item("app_timer:guarda:adulterado", 5)
        .await
        .unwrap();
    assert_eq!(execs_ad[0].estado, EstadoExecucaoC6::SemAprovacao);
    assert_eq!(execs_ad[0].codigo_saida, Some(126));

    // 2) Timeout rígido (124) + concorrência pular_se_rodando.
    // Primeiro dispara `lento` de forma assíncrona com teto maior e confirma que um 2º passo pula.
    let mut opcoes_conc = OpcoesExecutorA6::de_srv(&amb.srv);
    opcoes_conc.lease_ttl_s = 300;
    opcoes_conc.teto_override = Some(Duration::from_millis(600));
    opcoes_conc.graca_termino_override = Some(Duration::from_millis(100));
    let agora_conc = agora + 120;
    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = 'app_timer:guarda:lento'")
        .bind(agora_conc - 5)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    let res_async = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes_conc,
        Arc::new(DespachanteNoop),
        agora_conc,
        false,
    )
    .await;
    assert_eq!(res_async.disparados, 1, "res_async={res_async:?}");

    // Novo slot enquanto ainda está rodando: pular_se_rodando pula.
    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = 'app_timer:guarda:lento'")
        .bind(agora_conc + 60)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let res_pula = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes_conc,
        Arc::new(DespachanteNoop),
        agora_conc + 65,
        false,
    )
    .await;
    assert_eq!(res_pula.disparados, 0);
    assert_eq!(res_pula.pulados, 1, "res_pula={res_pula:?}");

    // Aguarda encerramento por timeout (600ms + 100ms graça) e confirma estado=timeout / exit 124.
    for _ in 0..40 {
        if estado.em_voo_qtd() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(estado.em_voo_qtd(), 0);
    let execs_lento = amb
        .nucleo
        .c6
        .listar_execucoes_item("app_timer:guarda:lento", 5)
        .await
        .unwrap();
    assert_eq!(
        execs_lento[0].estado,
        EstadoExecucaoC6::Timeout,
        "exec={:?}",
        execs_lento[0]
    );
    assert_eq!(execs_lento[0].codigo_saida, Some(124));

    // 3) Parar o app suspende seus timers imediatamente (`C4-16.1`).
    let d_parar = confirmar_n3(&amb, "apps.parar", &json!({ "app": "guarda" })).await;
    let r_parar = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/guarda/parar",
        "parar-g",
        &json!({ "desafio_id": d_parar }),
    )
    .await;
    assert_eq!(r_parar.status, 200, "{}", texto(&r_parar));
    let ativos_apos_parar: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agenda_itens WHERE tipo = 'app_timer' AND app_slug = 'guarda' AND ligada = 1",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(ativos_apos_parar, 0);

    // 4) Mesmo se alguém reativar `agenda_itens.ligada = 1` diretamente no SQLite com o app `parado`,
    // o executor DEVE recusar fail-closed sem spawnar o comando (`marcar` criaria `rodou-parado.txt`).
    let marker_parado = amb.raiz_trabalho.join("apps/guarda/rodou-parado.txt");
    let agora_parado = agora + 300;
    sqlx::query(
        "UPDATE agenda_itens SET ligada = 1, suspensa_por = '', proxima_em = ?1 \
          WHERE id = 'app_timer:guarda:marcar'",
    )
    .bind(agora_parado - 5)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let res_parado = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes_conc,
        Arc::new(DespachanteNoop),
        agora_parado,
        true,
    )
    .await;
    assert_eq!(res_parado.disparados, 1);
    assert!(
        !marker_parado.exists(),
        "comando do timer 'marcar' jamais pode executar com app parado"
    );
    let execs_parado = amb
        .nucleo
        .c6
        .listar_execucoes_item("app_timer:guarda:marcar", 5)
        .await
        .unwrap();
    assert_eq!(execs_parado[0].estado, EstadoExecucaoC6::Falhou);
    assert!(
        execs_parado[0].resumo_redigido.contains("parado")
            || execs_parado[0].resumo_redigido.contains("no_ar"),
        "resumo={}",
        execs_parado[0].resumo_redigido
    );

    // 5) AppTimer sem linha em `agenda_scripts` bloqueia fail-closed (126 / sem_aprovacao) antes do spawn.
    sqlx::query("DELETE FROM agenda_scripts WHERE item_id = 'app_timer:guarda:marcar'")
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    sqlx::query("UPDATE apps_hospedados SET estado = 'no_ar' WHERE slug = 'guarda'")
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let agora_sem_script = agora + 600;
    sqlx::query(
        "UPDATE agenda_itens SET ligada = 1, suspensa_por = '', proxima_em = ?1 \
          WHERE id = 'app_timer:guarda:marcar'",
    )
    .bind(agora_sem_script - 5)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let res_sem = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes_conc,
        Arc::new(DespachanteNoop),
        agora_sem_script,
        true,
    )
    .await;
    assert_eq!(res_sem.bloqueados_sem_aprovacao, 1, "res_sem={res_sem:?}");
    let execs_sem = amb
        .nucleo
        .c6
        .listar_execucoes_item("app_timer:guarda:marcar", 5)
        .await
        .unwrap();
    assert_eq!(execs_sem[0].estado, EstadoExecucaoC6::SemAprovacao);
    assert_eq!(execs_sem[0].codigo_saida, Some(126));

    // 6) Manifesto via symlink é recusado antes de consumir prova N3 (`openat2` NO_SYMLINKS).
    let fora = amb._tmp.path().join("fora-manifesto.json");
    std::fs::write(&fora, manifesto.to_string()).unwrap();
    let dir_link = amb.raiz_trabalho.join("apps/linkapp");
    std::fs::create_dir_all(&dir_link).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&fora, dir_link.join("nucleo-app.json")).unwrap();
    let d_link = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "linkapp" })).await;
    let r_link = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/linkapp/publicar",
        "link-sym",
        &json!({ "desafio_id": d_link }),
    )
    .await;
    assert!(
        matches!(r_link.status, 400 | 404),
        "symlink deveria ser recusado: {} {}",
        r_link.status,
        texto(&r_link)
    );
}

#[tokio::test]
async fn t5_raizes_proibidas_extras_nao_bloqueia_pasta_dados_apps() {
    // Reproduz o layout real da VPS: `raizes_proibidas_extras` inclui o ancestral de
    // `pasta_dados_apps` (`<pasta_dados>/apps`) para barrar áreas de usuário, sem jamais bloquear
    // `POST /publicar` nem a execução de `app_timer`.
    let amb = subir_com(|cfg| {
        cfg.cadernos.c6_agenda.agendador_ligado = true;
        let ancestral_dados = cfg.pasta_dados.clone();
        cfg.raizes_proibidas_extras.push(ancestral_dados);
    })
    .await;

    let manifesto = json!({
        "versao_manifesto": 1,
        "nome": "vpsapp",
        "titulo": "App VPS Layout",
        "papeis": ["admin"],
        "comandos": { "iniciar": ["node", "server.js"] },
        "transporte": { "tipo": "tcp_loopback", "porta": 19181 },
        "saude": { "caminho": "/saude", "timeout_inicial_s": 15 },
        "acesso_padrao": "somente_admins",
        "env_publico": { "MODO_VPS": "ativo" },
        "tarefas_periodicas": [
            {
                "id": "ping",
                "titulo": "Grava marcador em NUCLEO_APP_DADOS_DIR",
                "intervalo_min": 5,
                "comando": ["/bin/sh", "-c", "printf '%s' \"$MODO_VPS\" > \"$NUCLEO_APP_DADOS_DIR/ok.txt\""],
                "timeout_min": 2,
                "recuperar_perdida": false
            }
        ]
    });
    escrever_manifesto(&amb, "apps/vpsapp", &manifesto);

    let d = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "vpsapp" })).await;
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/vpsapp/publicar",
        "pub-vps",
        &json!({ "desafio_id": d }),
    )
    .await;
    assert_eq!(r.status, 202, "{}", texto(&r));

    let agora = agora_s();
    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = 'app_timer:vpsapp:ping'")
        .bind(agora - 5)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    let opcoes = OpcoesExecutorA6::de_srv(&amb.srv);
    let estado = Arc::new(EstadoExecutorA6::novo(4));
    let passo = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes,
        Arc::new(DespachanteNoop),
        agora,
        true,
    )
    .await;
    assert_eq!(passo.disparados, 1, "passo={passo:?}");
    let execs = amb
        .nucleo
        .c6
        .listar_execucoes_item("app_timer:vpsapp:ping", 5)
        .await
        .unwrap();
    assert_eq!(execs[0].estado, EstadoExecucaoC6::Ok, "exec={:?}", execs[0]);

    let ok_path = amb.srv.cfg.pasta_dados.join("apps/vpsapp/ok.txt");
    assert_eq!(std::fs::read_to_string(&ok_path).unwrap(), "ativo");
}

#[tokio::test]
async fn t5_rollback_v2_preserva_v1_e_estado_parado_e_valida_chaves_protegidas() {
    let amb = subir_t5().await;

    // 0) Chave declarada com nome protegido (PATH / ORQ_RUNTIME) é recusada 400 ANTES de consumir N3.
    let m_chave_proibida = json!({
        "versao_manifesto": 1,
        "nome": "seguro",
        "titulo": "App Chave Proibida",
        "papeis": ["admin"],
        "comandos": { "iniciar": ["node", "server.js"] },
        "transporte": { "tipo": "tcp_loopback", "porta": 19182 },
        "saude": { "caminho": "/saude", "timeout_inicial_s": 15 },
        "acesso_padrao": "somente_admins",
        "chaves": [{ "nome": "PATH", "obrigatoria": false, "descricao": "proibida" }]
    });
    escrever_manifesto(&amb, "apps/seguro", &m_chave_proibida);
    let r_bad_key = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/seguro/publicar",
        "bad-key",
        &json!({}),
    )
    .await;
    assert_eq!(r_bad_key.status, 400, "{}", texto(&r_bad_key));
    assert!(
        texto(&r_bad_key).contains("PATH"),
        "esperava recusa específica da chave protegida PATH: {}",
        texto(&r_bad_key)
    );

    // 1) Publica v1 saudável (`acesso_padrao = somente_admins`).
    let m_v1 = json!({
        "versao_manifesto": 1,
        "nome": "seguro",
        "titulo": "App Seguro v1",
        "papeis": ["admin"],
        "comandos": { "iniciar": ["node", "server.js"] },
        "transporte": { "tipo": "tcp_loopback", "porta": 19182 },
        "saude": { "caminho": "/saude", "timeout_inicial_s": 15 },
        "acesso_padrao": "somente_admins",
        "env_publico": { "VERSAO_ENV": "v1" },
        "tarefas_periodicas": [
            {
                "id": "job",
                "titulo": "Job v1",
                "intervalo_min": 5,
                "comando": ["/bin/sh", "-c", "echo v1"],
                "timeout_min": 2,
                "recuperar_perdida": false
            }
        ]
    });
    escrever_manifesto(&amb, "apps/seguro", &m_v1);
    let d1 = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "seguro" })).await;
    let r1 = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/seguro/publicar",
        "seg-v1",
        &json!({ "desafio_id": d1 }),
    )
    .await;
    assert_eq!(r1.status, 202, "{}", texto(&r1));

    // 2) Tenta publicar v2 mudando `acesso_padrao = todos_completos` e exigindo chave ausente (422):
    // metadados de v1 em `apps_hospedados` NÃO podem ser sobrescritos e o desafio N3 é queimado.
    let m_v2 = json!({
        "versao_manifesto": 1,
        "nome": "seguro",
        "titulo": "App Seguro v2 Rejeitada",
        "papeis": ["admin"],
        "comandos": { "iniciar": ["node", "server.js"] },
        "transporte": { "tipo": "tcp_loopback", "porta": 19183 },
        "saude": { "caminho": "/saude", "timeout_inicial_s": 15 },
        "acesso_padrao": "todos_completos",
        "chaves": [{ "nome": "CHAVE_AUSENTE", "obrigatoria": true, "descricao": "faltando" }]
    });
    escrever_manifesto(&amb, "apps/seguro", &m_v2);
    let d2 = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "seguro" })).await;
    let r2 = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/seguro/publicar",
        "seg-v2-422",
        &json!({ "desafio_id": d2 }),
    )
    .await;
    assert_eq!(r2.status, 422, "{}", texto(&r2));

    let app_apos_v2 = amb.nucleo.c4.obter_app("seguro").await.unwrap().unwrap();
    assert_eq!(app_apos_v2.estado, "no_ar");
    assert_eq!(app_apos_v2.versao_ativa, 1);
    assert_eq!(app_apos_v2.acesso_padrao, "somente_admins");
    assert_eq!(app_apos_v2.titulo, "App Seguro v1");
    assert_eq!(app_apos_v2.porta_local, Some(19182));

    let estado_d2: String = sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(&d2)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(estado_d2, "queimado");

    // 3) Para o app (`parado`) e tenta publicar v2 novamente com chave faltante (`422`):
    // JAMAIS ressuscita o app para `no_ar` (permanece `parado`).
    let d_parar = confirmar_n3(&amb, "apps.parar", &json!({ "app": "seguro" })).await;
    let r_parar = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/seguro/parar",
        "seg-parar",
        &json!({ "desafio_id": d_parar }),
    )
    .await;
    assert_eq!(r_parar.status, 200, "{}", texto(&r_parar));

    let d3 = confirmar_n3(&amb, "apps.publicar", &json!({ "app": "seguro" })).await;
    let r3 = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/seguro/publicar",
        "seg-v2-parado",
        &json!({ "desafio_id": d3 }),
    )
    .await;
    assert_eq!(r3.status, 422, "{}", texto(&r3));

    let app_apos_parado = amb.nucleo.c4.obter_app("seguro").await.unwrap().unwrap();
    assert_eq!(
        app_apos_parado.estado, "parado",
        "app parado jamais pode ressuscitar para no_ar em publicação rejeitada"
    );
    assert_eq!(app_apos_parado.acesso_padrao, "somente_admins");
}

#[tokio::test]
async fn t5_troca_admin_duplicata_selamento_env_pasta_e_shell_bloqueado() {
    let amb = subir_com(|cfg| {
        cfg.cadernos.c6_agenda.agendador_ligado = true;
        for t in &mut cfg.token {
            if t.pessoa == "bob" {
                t.papel = servico::config::Papel::Administrador;
            }
        }
        let raiz_outra = cfg.raiz_areas.as_ref().expect("raiz_areas").join("outra");
        std::fs::create_dir_all(&raiz_outra).unwrap();
        cfg.area.push(servico::config::AreaConfig {
            id: "outra".to_owned(),
            nome: "Outra".to_owned(),
            descricao: String::new(),
            caminho: raiz_outra,
            cor: "verde".to_owned(),
            arquivada: false,
            membros: vec!["adm".to_owned(), "bob".to_owned()],
        });
    })
    .await;
    sqlx::query("UPDATE auth_contas SET papel = 'administrador' WHERE pessoa = 'bob'")
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    let manifesto = json!({
        "versao_manifesto": 1,
        "nome": "duoadm",
        "titulo": "App Dois Admins",
        "papeis": ["admin"],
        "comandos": { "iniciar": ["node", "server.js"] },
        "transporte": { "tipo": "tcp_loopback", "porta": 19184 },
        "saude": { "caminho": "/saude", "timeout_inicial_s": 15 },
        "acesso_padrao": "somente_admins",
        "env_publico": { "ENV_SELADO": "valor_selado_ok" },
        "tarefas_periodicas": [
            {
                "id": "sync",
                "titulo": "Sync selado",
                "intervalo_min": 5,
                "comando": ["/bin/sh", "-c", "printf '%s|%s' \"$ENV_SELADO\" \"${ENV_ADULTERADO:-ausente}\" > \"$NUCLEO_APP_DADOS_DIR/out.txt\""],
                "timeout_min": 2,
                "recuperar_perdida": false
            }
        ]
    });
    escrever_manifesto(&amb, "apps/duoadm", &manifesto);

    // 1) Admin 1 (`adm`) publica v1.
    let d_adm1 = confirmar_n3_como(&amb, "adm", "apps.publicar", &json!({ "app": "duoadm" })).await;
    let r1 = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/apps/duoadm/publicar",
        "duo-adm1",
        &json!({ "desafio_id": d_adm1 }),
    )
    .await;
    assert_eq!(r1.status, 202, "{}", texto(&r1));

    // Simula linha legada duplicada de outro admin (`bob`) para o mesmo `(app_slug, slug)`.
    let agora = agora_s();
    sqlx::query(
        "INSERT INTO agenda_itens ( \
            id, tipo, pessoa, area_id, slug, nome, descricao, app_slug, dono_motor, \
            ligada, suspensa_por, cron_expr, fuso, politica_misfire, tolerancia_misfire_s, \
            concorrencia, teto_min, politica_aviso, autoridade, proxima_em, falhas_seguidas, \
            etag, criado_em, atualizado_em \
         ) VALUES ( \
            'apptim_legado_bob', 'app_timer', 'bob', 'trabalho', 'duoadm.sync', 'Legado', '', \
            'duoadm', 'novo', 1, '', '*/5 * * * *', 'UTC', 'pular', 300, 'pular_se_rodando', \
            2, 'so_erro', 'app', ?1, 0, 'et-leg', ?2, ?2 \
         )",
    )
    .bind(agora + 300)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    // 2) Admin 2 (`bob`) republica v2: resolve a duplicidade sem colisão UNIQUE, desativa a
    // linha excedente de `adm` e sela a linha vencedora sob `bob`.
    let d_bob = confirmar_n3_como(&amb, "bob", "apps.publicar", &json!({ "app": "duoadm" })).await;
    let r2 = mudar(
        &amb,
        TOK_BOB,
        "POST",
        "/api/v1/apps/duoadm/publicar",
        "duo-bob",
        &json!({ "desafio_id": d_bob }),
    )
    .await;
    assert_eq!(r2.status, 202, "{}", texto(&r2));

    let ativos_duo: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, pessoa FROM agenda_itens \
          WHERE tipo = 'app_timer' AND app_slug = 'duoadm' AND ligada = 1",
    )
    .fetch_all(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(ativos_duo.len(), 1, "ativos={ativos_duo:?}");
    assert_eq!(ativos_duo[0].1, "bob");
    let item_ativo_id = ativos_duo[0].0.clone();

    // 3) Adultera `apps_publicacoes.manifesto_json` injetando `ENV_ADULTERADO` (fora do HMAC):
    // o executor ignora o JSON não selado e injeta exclusivamente `spec.env_nao_secreto` selado.
    let manifesto_adulterado = json!({
        "versao_manifesto": 1,
        "nome": "duoadm",
        "titulo": "App Dois Admins",
        "papeis": ["admin"],
        "comandos": { "iniciar": ["node", "server.js"] },
        "transporte": { "tipo": "tcp_loopback", "porta": 19184 },
        "saude": { "caminho": "/saude", "timeout_inicial_s": 15 },
        "acesso_padrao": "somente_admins",
        "env_publico": { "ENV_SELADO": "valor_falso", "ENV_ADULTERADO": "injetado" }
    });
    sqlx::query("UPDATE apps_publicacoes SET manifesto_json = ?1 WHERE app_slug = 'duoadm'")
        .bind(manifesto_adulterado.to_string())
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = ?2")
        .bind(agora - 5)
        .bind(&item_ativo_id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    let opcoes = OpcoesExecutorA6::de_srv(&amb.srv);
    let estado = Arc::new(EstadoExecutorA6::novo(4));

    // 3b) Enquanto `apps_hospedados.estado = 'publicando'`, o executor pula sem `Falhou` espúrio.
    sqlx::query("UPDATE apps_hospedados SET estado = 'publicando' WHERE slug = 'duoadm'")
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let passo_pub = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes,
        Arc::new(DespachanteNoop),
        agora,
        true,
    )
    .await;
    assert_eq!(passo_pub.disparados, 0);
    assert_eq!(passo_pub.pulados, 1, "passo_pub={passo_pub:?}");

    // Volta `no_ar` e executa de verdade.
    sqlx::query("UPDATE apps_hospedados SET estado = 'no_ar' WHERE slug = 'duoadm'")
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let passo_ok = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes,
        Arc::new(DespachanteNoop),
        agora,
        true,
    )
    .await;
    assert_eq!(passo_ok.disparados, 1, "passo_ok={passo_ok:?}");
    let out_txt =
        std::fs::read_to_string(amb.srv.cfg.pasta_dados.join("apps/duoadm/out.txt")).unwrap();
    assert_eq!(out_txt, "valor_selado_ok|ausente");

    // 4) Adultera `apps_hospedados.pasta_rel` no SQLite sem alterar `agenda_scripts.cwd_rel`:
    // falha fechada (não redireciona `NUCLEO_APP_CODIGO_DIR`/`cwd`).
    std::fs::create_dir_all(amb.raiz_trabalho.join("apps/outra_pasta")).unwrap();
    sqlx::query("UPDATE apps_hospedados SET pasta_rel = 'apps/outra_pasta' WHERE slug = 'duoadm'")
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = ?2")
        .bind(agora + 60)
        .bind(&item_ativo_id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let _ = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes,
        Arc::new(DespachanteNoop),
        agora + 65,
        true,
    )
    .await;
    let exec_pasta = amb
        .nucleo
        .c6
        .listar_execucoes_item(&item_ativo_id, 5)
        .await
        .unwrap();
    assert_eq!(exec_pasta[0].estado, EstadoExecucaoC6::Falhou);
    assert!(
        exec_pasta[0].resumo_redigido.contains("pasta_rel"),
        "resumo={}",
        exec_pasta[0].resumo_redigido
    );
    sqlx::query("UPDATE apps_hospedados SET pasta_rel = 'apps/duoadm' WHERE slug = 'duoadm'")
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    // 5) Adultera `apps_hospedados.area_id` no SQLite divergindo de `agenda_itens.area_id`:
    // falha fechada.
    sqlx::query("UPDATE apps_hospedados SET area_id = 'outra' WHERE slug = 'duoadm'")
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = ?2")
        .bind(agora + 120)
        .bind(&item_ativo_id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let _ = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes,
        Arc::new(DespachanteNoop),
        agora + 125,
        true,
    )
    .await;
    let exec_area = amb
        .nucleo
        .c6
        .listar_execucoes_item(&item_ativo_id, 5)
        .await
        .unwrap();
    assert_eq!(exec_area[0].estado, EstadoExecucaoC6::Falhou);
    assert!(
        exec_area[0].resumo_redigido.contains("area_id"),
        "resumo={}",
        exec_area[0].resumo_redigido
    );
    sqlx::query("UPDATE apps_hospedados SET area_id = 'trabalho' WHERE slug = 'duoadm'")
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    // 6) `AppTimer` com `modo_exec = 'shell'` (mesmo com selo HMAC válido em `agenda_scripts`) é
    // bloqueado pré-lease (`126` / `sem_aprovacao`) e suspenso automaticamente (`ligada = 0`).
    let entrada_shell = EntradaScriptC6 {
        item_id: item_ativo_id.clone(),
        pessoa: "bob".to_owned(),
        area_id: Some("trabalho".to_owned()),
        no_id: None,
        modo_exec: ModoExecScript::Shell,
        executavel: String::new(),
        args: Vec::new(),
        comando_shell: "echo shell_proibido".to_owned(),
        cwd_rel: "apps/duoadm".to_owned(),
        env_nao_secreto: Default::default(),
        chaves_refs: Vec::new(),
    };
    let hash_shell = hash_exec_sha256_c6(&entrada_shell);
    let selo_shell = selo_hmac_c6(&amb.nucleo.chave_aprovacao, &hash_shell).unwrap();
    let d_shell =
        confirmar_n3_como(&amb, "bob", "apps.publicar", &json!({ "app": "duoadm" })).await;
    let hash_d_shell: String =
        sqlx::query_scalar("SELECT lower(acao_hash_sha256) FROM auth_desafios WHERE id = ?1")
            .bind(&d_shell)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    sqlx::query(
        "UPDATE agenda_scripts \
            SET modo_exec = 'shell', executavel = '', args_json = '[]', \
                comando_shell = 'echo shell_proibido', env_nao_secreto_json = '{}', \
                chaves_refs_json = '[]', hash_exec_sha256 = ?1, aprov_selo_hmac = ?2, \
                aprovado_por = 'bob', desafio_n3_id = ?3, desafio_n3_hash = ?4, \
                estado_aprovacao = 'aprovado' \
          WHERE item_id = ?5",
    )
    .bind(&hash_shell)
    .bind(&selo_shell)
    .bind(&d_shell)
    .bind(&hash_d_shell)
    .bind(&item_ativo_id)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = ?2")
        .bind(agora + 180)
        .bind(&item_ativo_id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let passo_shell = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::clone(&estado),
        &opcoes,
        Arc::new(DespachanteNoop),
        agora + 185,
        true,
    )
    .await;
    assert_eq!(passo_shell.disparados, 0);
    assert_eq!(
        passo_shell.bloqueados_sem_aprovacao, 1,
        "passo_shell={passo_shell:?}"
    );
    let item_apos_shell = amb
        .nucleo
        .c6
        .obter_item(&item_ativo_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!item_apos_shell.ligada, "AppTimer shell deve ser suspenso");
    let exec_shell = amb
        .nucleo
        .c6
        .listar_execucoes_item(&item_ativo_id, 5)
        .await
        .unwrap();
    assert_eq!(exec_shell[0].estado, EstadoExecucaoC6::SemAprovacao);
    assert_eq!(exec_shell[0].codigo_saida, Some(126));
}
