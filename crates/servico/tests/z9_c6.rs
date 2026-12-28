//! Z9 (PLANO-Z §Z9): C6 agenda e avisos depois da fatia Z.
//!
//! **Escritos e não rodados** (regra das fatias: nenhum `cargo`); a rodada final roda.
//!
//! Cobre: R4 (`DELETE /agenda/rotinas/{id}`: alheio `404`, sem etag `428`, etag velha `409`,
//! dono remove), N4 (`dono-lote` e `scripts/{id}`: membro recusado, sem desafio
//! `auth.nivel3_obrigatorio`, com confirmação do C3 passa; `para = novo` recusado com A6
//! desligado), 501 com `detalhes.motivo`, F4 (aviso de app: o por IP conta antes do global, e o
//! recusado no IP não gasta o global), F1 no webhook (balde anônimo por `chave_ip` antes de
//! autenticar), M18 (teto de fontes por slug), Q7 (serviço sem o escopo emitindo aviso `403`) e o
//! item 4 da
//! PEND 52 (erro interno ao resolver acesso → `503`, sem gastar o nonce).
//!
//! Z13a: `POST /agenda/{scripts,rotinas}/{id}/aprovar` (selo com a prova do C3; hash divergente
//! `409` antes da prova, que segue valendo), `POST /agenda/rotinas/{id}/token` (token uma vez,
//! `no-store`, fora da idempotência; repetição `409`) e regra `webhook_saida` com Nível 3 (o
//! segredo fica fora do `alvo`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use i2_comum::{
    Ambiente, Resp, TOK_ADM, TOK_ANA, TOK_BOB, TOK_SVC, acao, bearer, origem, pedir, subir,
};
use nucleo_agenda::c6::execucao::ModoExecScript;
use nucleo_agenda::c6::repositorio::NovoScriptC6;
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use nucleo_subir::c4::ciclo_vida_e_ponte::{assinar_aviso_app, escopo_cofre_app};
use nucleo_subir::c4::manifesto_e_acesso::{
    AcessoPadraoApp, ComandosApp, ManifestoApp, PapelBaseApp, RecursosApp, SaudeApp,
    TipoTransporteApp, TransporteApp, VisibilidadeAreas,
};
use nucleo_subir::c4::repositorio::{
    EntradaAppHospedado, EntradaHospedagemConfig, EntradaIniciarPublicacaoApp,
};
use serde_json::{Value, json};
use servico::i2_comum::guardar_confirmacao;

const APP: &str = "avisador";
const SEGREDO_APP: &str = "segredo-hmac-do-avisador-z9-0123456789abcdef";
const CAB_ASSINATURA: &str = "x-nucleo-app-assinatura";

// ------------------------------------------------------------ apoio

/// O ambiente comum põe `adm`, `bob` e `soapps` em `auth_contas`, mas `ana` só na tabela legada
/// de contas web. `agenda_itens.pessoa` e `pessoas_apps_acesso.pessoa` têm FK para
/// `auth_contas(pessoa)` (com `foreign_keys = ON`): esta suíte semeia `ana` como membro completo.
async fn subir_z9() -> Ambiente {
    let amb = subir().await;
    let hash = servico::sessao_web::derivar(i2_comum::SENHA).expect("derivar senha");
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT OR IGNORE INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'usuario', 'completo', 'ativa', 'local', ?1, ?2, ?2)",
    )
    .bind(&hash)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("semear ana em auth_contas");
    amb
}

fn idem() -> (&'static str, String) {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    (
        "Idempotency-Key",
        format!("z9-idem-{n:08}-{}", servico::i2_comum::agora_ms()),
    )
}

fn novo_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(format!("z9-{n}-{}", servico::i2_comum::agora_ms()).as_bytes())
}

/// Confirmação de Nível 3 de `adm` pelo caminho real do C3 (criar, consumir por CAS com Passkey
/// `UV`, guardar), como o `/confirmar` fará. Devolve o `desafio_id`.
async fn confirmar_n3(amb: &Ambiente, acao_codigo: &str, alvo: &Value) -> String {
    let id = novo_id();
    let resumo =
        servico::agentes_contas::json_canonico(&json!({ "acao": acao_codigo, "alvo": alvo }));
    let agora = servico::util::agora_unix();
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
        .expect("criar desafio");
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
        .expect("confirmar desafio");
    guardar_confirmacao(&amb.nucleo, &d, agora).expect("guardar confirmação");
    id
}

/// Item da agenda gravado direto (o C6 não cria item por rota enquanto valer a P2).
async fn semear_item(amb: &Ambiente, id: &str, tipo: &str, pessoa: &str, etag: &str) {
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, cron_expr, etag, criado_em, \
         atualizado_em) VALUES (?1, ?2, ?3, ?4, 'Item Z9', '0 8 * * *', ?5, ?6, ?6)",
    )
    .bind(id)
    .bind(tipo)
    .bind(pessoa)
    .bind(format!("slug-{id}"))
    .bind(etag)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("semear agenda_itens");
}

async fn existe_item(amb: &Ambiente, id: &str) -> bool {
    amb.nucleo
        .c6
        .obter_item(id)
        .await
        .expect("obter_item")
        .is_some()
}

async fn apagar(
    amb: &Ambiente,
    tok: &str,
    caminho: &str,
    extra: &[(&'static str, String)],
) -> Resp {
    let mut cab = vec![bearer(tok), origem(), acao()];
    cab.extend_from_slice(extra);
    pedir(amb.porta, "DELETE", caminho, &cab, None).await
}

async fn postar(amb: &Ambiente, tok: &str, caminho: &str, corpo: &Value) -> Resp {
    pedir(
        amb.porta,
        "POST",
        caminho,
        &[bearer(tok), origem(), acao(), idem()],
        Some(&corpo.to_string()),
    )
    .await
}

fn manifesto(nome: &str) -> ManifestoApp {
    ManifestoApp {
        versao_manifesto: 1,
        nome: nome.to_owned(),
        titulo: "Avisador".to_owned(),
        descricao: Some("App que manda avisos".to_owned()),
        icone: None,
        visibilidade_areas: VisibilidadeAreas::TodasAreas,
        suporta_areas: true,
        // Só quem recebeu acesso explícito: `bob`, membro da área, fica de fora.
        acesso_padrao: AcessoPadraoApp::ListaExplicita,
        papeis: vec![
            "administrador".to_owned(),
            "operador".to_owned(),
            "leitura".to_owned(),
        ],
        transporte: TransporteApp {
            tipo: TipoTransporteApp::TcpLoopback,
            porta: Some(18_331),
            socket_nome: None,
        },
        comandos: ComandosApp {
            preparar: None,
            iniciar: vec!["./servidor".to_owned()],
        },
        saude: SaudeApp {
            caminho: "/saude".to_owned(),
            timeout_inicial_s: 30,
            intervalo_s: 30,
        },
        rotas_publicas: vec![],
        websocket: false,
        palco_permitido: true,
        cartoes_prefixos: vec![],
        coop_popups: false,
        cookies_proprios: vec![],
        pacotes_sistema: vec![],
        chaves: vec![],
        env_publico: Default::default(),
        recursos: RecursosApp::default(),
        tarefas_periodicas: vec![],
        mcp: None,
        roteador: None,
        dados_compartilhados_area: Some(true),
        privado: vec![],
    }
}

/// Publica `avisador` (no ar) com o segredo cifrado no escopo do app e dá acesso explícito a
/// `ana` (operador) e `soapps` (leitura).
async fn semear_app(amb: &Ambiente) {
    let agora = servico::util::agora_unix();
    let c4 = &amb.nucleo.c4;
    c4.salvar_hospedagem_config(
        &EntradaHospedagemConfig {
            dominio_portal: "portal.exemplo.invalid".to_owned(),
            dominio_apps: i2_comum::DOMINIO_APPS.to_owned(),
            dominio_publicados: Some("pub.exemplo-pub.invalid".to_owned()),
            modo_dev_loopback: false,
            bilhete_ttl_s: 45,
            previa_isolada_habilitada: false,
            previa_estado_habilitado: false,
            previa_segredo_enc: None,
            etag: "hc-z9-1".to_owned(),
            ator_pessoa: "adm".to_owned(),
            mesmo_site_aceito: false,
            host_hospedagem: None,
        },
        agora,
    )
    .await
    .expect("salvar hospedagem_config");

    let escopo = escopo_cofre_app(APP).expect("escopo do app");
    let segredo_enc = amb
        .nucleo
        .cofre
        .cifrar_no_escopo(&escopo, SEGREDO_APP)
        .expect("cifrar segredo do app");
    let man = manifesto(APP);
    c4.registrar_ou_atualizar_app(
        &EntradaAppHospedado {
            manifesto: man.clone(),
            area_id: Some("trabalho".to_owned()),
            pasta_rel: format!("apps/{APP}"),
            palco_liberado: true,
            segredo_hmac_enc: segredo_enc,
            etag: "app-z9-1".to_owned(),
        },
        agora,
    )
    .await
    .expect("registrar app");
    let publicacao = c4
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: "pub-z9-1".to_owned(),
                app_slug: APP.to_owned(),
                manifesto: man,
                chaves_faltantes: vec![],
                ajudante_op_id: Some("op-z9-1".to_owned()),
                iniciado_por: "adm".to_owned(),
            },
            agora,
        )
        .await
        .expect("iniciar publicação");
    c4.concluir_publicacao_app(APP, &publicacao.id, agora + 1)
        .await
        .expect("concluir publicação");
    c4.definir_acesso_app_pessoa(APP, "ana", PapelBaseApp::Operador, None, "adm", agora + 2)
        .await
        .expect("acesso de ana");
    c4.definir_acesso_app_pessoa(APP, "soapps", PapelBaseApp::Leitura, None, "adm", agora + 2)
        .await
        .expect("acesso de soapps");
}

fn nonce_novo() -> String {
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!("nonce-z9-{n:012}")
}

async fn aviso_app(amb: &Ambiente, slug: &str, assinatura: &str, corpo: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/apps/{slug}/avisos"),
        &[(CAB_ASSINATURA, assinatura.to_owned())],
        Some(corpo),
    )
    .await
}

// ------------------------------------------------------------ R4: remover rotina

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z9_remover_rotina_dono_etag_e_alheio() {
    let amb = subir_z9().await;
    semear_item(&amb, "rotina-z9-0001", "rotina_agente", "ana", "etag-a1").await;
    let caminho = "/api/v1/agenda/rotinas/rotina-z9-0001";

    // Alheio: o mesmo 404 de inexistente (sem oráculo), e nada some.
    let r = apagar(
        &amb,
        TOK_BOB,
        caminho,
        &[("If-Match", "\"etag-a1\"".to_owned())],
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());
    assert_eq!(r.codigo(), "agenda.item_nao_encontrado");
    let r = apagar(
        &amb,
        TOK_BOB,
        "/api/v1/agenda/rotinas/rotina-z9-nada",
        &[("If-Match", "x".to_owned())],
    )
    .await;
    assert_eq!(r.status, 404);

    // Sem etag: 428; etag velha: 409.
    let r = apagar(&amb, TOK_ANA, caminho, &[]).await;
    assert_eq!(r.status, 428, "{:?}", r.json());
    assert_eq!(r.codigo(), "agenda.etag_obrigatorio");
    let r = apagar(
        &amb,
        TOK_ANA,
        caminho,
        &[("If-Match", "\"etag-velha\"".to_owned())],
    )
    .await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "agenda.etag_divergente");
    assert!(existe_item(&amb, "rotina-z9-0001").await);

    // Dono com a etag certa (por `?etag_base=`): remove.
    let r = apagar(&amb, TOK_ANA, &format!("{caminho}?etag_base=etag-a1"), &[]).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["removido"], json!(true));
    assert!(!existe_item(&amb, "rotina-z9-0001").await);

    // Administrador remove rotina alheia.
    semear_item(&amb, "rotina-z9-0002", "rotina_agente", "bob", "etag-b1").await;
    let r = apagar(
        &amb,
        TOK_ADM,
        "/api/v1/agenda/rotinas/rotina-z9-0002",
        &[("If-Match", "etag-b1".to_owned())],
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());

    // Script não sai por esta rota (tipo errado = 404).
    semear_item(&amb, "script-z9-0001", "script", "adm", "etag-s1").await;
    let r = apagar(
        &amb,
        TOK_ADM,
        "/api/v1/agenda/rotinas/script-z9-0001",
        &[("If-Match", "etag-s1".to_owned())],
    )
    .await;
    assert_eq!(r.status, 404);
    assert!(existe_item(&amb, "script-z9-0001").await);
}

// ------------------------------------------------------------ N4: scripts e dono-lote

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z9_remover_script_exige_admin_e_nivel3() {
    let amb = subir_z9().await;
    semear_item(&amb, "script-z9-0101", "script", "adm", "etag-s2").await;
    let caminho = "/api/v1/agenda/scripts/script-z9-0101";

    let r = apagar(
        &amb,
        TOK_ANA,
        caminho,
        &[("If-Match", "etag-s2".to_owned())],
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    let r = apagar(
        &amb,
        TOK_ADM,
        caminho,
        &[("If-Match", "etag-s2".to_owned())],
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(
        r.json()["erro"]["detalhes"]["acao"],
        json!("agenda.script.remover")
    );

    // Confirmação para outra etag não vale (o alvo leva a etag).
    let outro = confirmar_n3(
        &amb,
        "agenda.script.remover",
        &json!({ "item_id": "script-z9-0101", "etag_base": "etag-x" }),
    )
    .await;
    let r = apagar(
        &amb,
        TOK_ADM,
        &format!("{caminho}?desafio_id={outro}"),
        &[("If-Match", "etag-s2".to_owned())],
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");
    assert!(existe_item(&amb, "script-z9-0101").await);

    let id = confirmar_n3(
        &amb,
        "agenda.script.remover",
        &json!({ "item_id": "script-z9-0101", "etag_base": "etag-s2" }),
    )
    .await;
    let r = apagar(
        &amb,
        TOK_ADM,
        &format!("{caminho}?desafio_id={id}"),
        &[("If-Match", "etag-s2".to_owned())],
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert!(!existe_item(&amb, "script-z9-0101").await);

    // Uso único: o mesmo desafio não vale de novo.
    semear_item(&amb, "script-z9-0102", "script", "adm", "etag-s2").await;
    let r = apagar(
        &amb,
        TOK_ADM,
        &format!("/api/v1/agenda/scripts/script-z9-0102?desafio_id={id}"),
        &[("If-Match", "etag-s2".to_owned())],
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.desafio_expirado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z9_dono_lote_nivel3_e_p2() {
    let amb = subir_z9().await;
    semear_item(&amb, "rotina-z9-0201", "rotina_agente", "ana", "e").await;
    semear_item(&amb, "rotina-z9-0202", "rotina_agente", "bob", "e").await;
    let caminho = "/api/v1/agenda/dono-lote";

    // Membro: recusado pelas travas do Nível 3.
    let corpo =
        json!({ "item_ids": ["rotina-z9-0202", "rotina-z9-0201"], "de": "novo", "para": "antigo" });
    let r = postar(&amb, TOK_ANA, caminho, &corpo).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_requer_administrador");

    // P2: virar para o motor novo com o A6 desligado.
    let r = postar(
        &amb,
        TOK_ADM,
        caminho,
        &json!({ "item_ids": ["rotina-z9-0201"], "de": "antigo", "para": "novo" }),
    )
    .await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "agenda.agendador_a6_desligado");

    // Sem desafio: diz qual prova.
    let r = postar(&amb, TOK_ADM, caminho, &corpo).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    // Sem Idempotency-Key: 400 (a rota exige).
    let r = pedir(
        amb.porta,
        "POST",
        caminho,
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r.status / 100, 4, "{:?}", r.json());

    // Alvo do servidor: ids ordenados e sem repetição.
    let alvo =
        json!({ "item_ids": ["rotina-z9-0201", "rotina-z9-0202"], "de": "novo", "para": "antigo" });
    let id = confirmar_n3(&amb, "agenda.dono_lote", &alvo).await;
    let mut c = corpo.clone();
    c["item_ids"] = json!(["rotina-z9-0202", "rotina-z9-0201", "rotina-z9-0201"]);
    c["desafio_id"] = json!(id);
    let r = postar(&amb, TOK_ADM, caminho, &c).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["trocados"], json!(2));
    let dono: String =
        sqlx::query_scalar("SELECT dono_motor FROM agenda_itens WHERE id = 'rotina-z9-0201'")
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(dono, "antigo");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z9_rotas_ainda_em_501_dizem_o_motivo() {
    let amb = subir_z9().await;
    // Z13a: `aprovar` e `token` saíram do 501 (testes `z13a_*` abaixo).
    for caminho in ["/api/v1/agenda/scripts"] {
        let r = postar(&amb, TOK_ADM, caminho, &json!({})).await;
        assert_eq!(r.status, 501, "{caminho}: {:?}", r.json());
        assert_eq!(r.codigo(), "servidor.nao_ligado");
        assert!(
            r.json()["erro"]["detalhes"]["motivo"]
                .as_str()
                .is_some_and(|m| !m.is_empty()),
            "{caminho}"
        );
        let r = pedir(amb.porta, "POST", caminho, &[origem(), acao()], Some("{}")).await;
        assert_eq!(r.status, 401, "{caminho}");
    }
}

// ------------------------------------------------------------ Z13a: aprovar, token, webhook_saida

async fn postar_com_chave(
    amb: &Ambiente,
    tok: &str,
    caminho: &str,
    corpo: &Value,
    chave: &str,
) -> Resp {
    pedir(
        amb.porta,
        "POST",
        caminho,
        &[
            bearer(tok),
            origem(),
            acao(),
            ("Idempotency-Key", chave.to_owned()),
        ],
        Some(&corpo.to_string()),
    )
    .await
}

/// Especificação de script válida gravada pelo C6 (proposta `pendente_n3`); devolve o hash.
async fn semear_script(amb: &Ambiente, item_id: &str) -> String {
    let s = amb
        .nucleo
        .c6
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item_id.to_owned(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/env".to_owned(),
                args: vec!["node".to_owned(), "scripts/sync.mjs".to_owned()],
                comando_shell: String::new(),
                cwd_rel: "scripts".to_owned(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar_proposta_script");
    s.hash_exec_sha256
}

async fn estado_script(amb: &Ambiente, item_id: &str) -> (String, Option<String>, Option<String>) {
    sqlx::query_as(
        "SELECT estado_aprovacao, aprov_selo_hmac, desafio_n3_id FROM agenda_scripts \
          WHERE item_id = ?1",
    )
    .bind(item_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("ler agenda_scripts")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z13a_aprovar_script_com_selo() {
    let amb = subir_z9().await;
    let item = "script-z13-0101";
    semear_item(&amb, item, "script", "adm", "e1").await;
    let hash = semear_script(&amb, item).await;
    let caminho = format!("/api/v1/agenda/scripts/{item}/aprovar");

    // Membro: 403 antes de tudo.
    let r = postar(
        &amb,
        TOK_ANA,
        &caminho,
        &json!({ "hash_exec_sha256": hash }),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // Sem Idempotency-Key: 400.
    let r = pedir(
        amb.porta,
        "POST",
        &caminho,
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&json!({ "hash_exec_sha256": hash }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Hash fora do formato: 400.
    let r = postar(&amb, TOK_ADM, &caminho, &json!({ "hash_exec_sha256": "x" })).await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Sem desafio: diz qual prova.
    let r = postar(
        &amb,
        TOK_ADM,
        &caminho,
        &json!({ "hash_exec_sha256": hash }),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(
        r.json()["erro"]["detalhes"]["acao"],
        json!("agenda.script.aprovar")
    );

    // Confirmação do alvo certo; mandada com outro hash: 409 antes da prova (não a gasta).
    let alvo = json!({ "item_id": item, "hash_exec_sha256": hash });
    let id = confirmar_n3(&amb, "agenda.script.aprovar", &alvo).await;
    let r = postar(
        &amb,
        TOK_ADM,
        &caminho,
        &json!({ "hash_exec_sha256": "ab".repeat(32), "desafio_id": id }),
    )
    .await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "script.hash_divergente");
    assert_eq!(estado_script(&amb, item).await.0, "pendente_n3");

    // A mesma confirmação, com o hash certo: aprova e grava o selo.
    let corpo = json!({ "hash_exec_sha256": hash, "desafio_id": id });
    let r = postar_com_chave(&amb, TOK_ADM, &caminho, &corpo, "z13a-aprovar-0001").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["script"]["estado_aprovacao"], json!("aprovado"));
    assert!(r.json()["script"].get("aprov_selo_hmac").is_none());
    let (estado, selo, desafio) = estado_script(&amb, item).await;
    assert_eq!(estado, "aprovado");
    assert!(selo.is_some_and(|s| !s.is_empty()));
    assert_eq!(desafio.as_deref(), Some(id.as_str()));

    // Repetição da chave: a resposta guardada, sem outra prova.
    let r = postar_com_chave(&amb, TOK_ADM, &caminho, &corpo, "z13a-aprovar-0001").await;
    assert_eq!(r.status, 200, "{:?}", r.json());

    // A mesma prova com outra chave: já usada.
    let r = postar(&amb, TOK_ADM, &caminho, &corpo).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.desafio_expirado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z13a_aprovar_rotina_e_tipo_errado() {
    let amb = subir_z9().await;
    let rotina = "rotina-z13-0201";
    semear_item(&amb, rotina, "rotina_agente", "adm", "e1").await;
    let hash = semear_script(&amb, rotina).await;

    // Script pela rota de rotina (e vice-versa): 404 sem oráculo, antes da prova.
    semear_item(&amb, "script-z13-0202", "script", "adm", "e1").await;
    let r = postar(
        &amb,
        TOK_ADM,
        "/api/v1/agenda/rotinas/script-z13-0202/aprovar",
        &json!({ "hash_exec_sha256": hash }),
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());

    // Confirmação com a ação de script não vale para rotina.
    let alvo = json!({ "item_id": rotina, "hash_exec_sha256": hash });
    let errada = confirmar_n3(&amb, "agenda.script.aprovar", &alvo).await;
    let caminho = format!("/api/v1/agenda/rotinas/{rotina}/aprovar");
    let r = postar(
        &amb,
        TOK_ADM,
        &caminho,
        &json!({ "hash_exec_sha256": hash, "desafio_id": errada }),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");

    let id = confirmar_n3(&amb, "agenda.rotina.aprovar", &alvo).await;
    let r = postar(
        &amb,
        TOK_ADM,
        &caminho,
        &json!({ "hash_exec_sha256": hash, "desafio_id": id }),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(estado_script(&amb, rotina).await.0, "aprovado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z13a_token_de_rotina_uma_vez_e_fora_da_idempotencia() {
    let amb = subir_z9().await;
    let agora = servico::util::agora_unix();
    let rotina_so_id: i64 = sqlx::query_scalar(
        "INSERT INTO rotinas_so (email, slug, nome, cron, webhook_hash, webhook_dica, criado_em, \
            atualizado_em) \
         VALUES ('adm@exemplo.invalid', 'ronda-z13', 'Ronda', '0 9 * * *', '', '', ?1, ?1) \
         RETURNING id",
    )
    .bind(agora * 1000)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("semear rotinas_so");
    let item = "rotina-z13-0301";
    semear_item(&amb, item, "rotina_agente", "adm", "e1").await;
    sqlx::query("UPDATE agenda_itens SET rotina_so_id = ?1 WHERE id = ?2")
        .bind(rotina_so_id)
        .bind(item)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .expect("ligar rotina_so_id");
    let caminho = format!("/api/v1/agenda/rotinas/{item}/token");

    // Item sem `rotinas_so`: 404 antes da prova.
    semear_item(&amb, "rotina-z13-0302", "rotina_agente", "adm", "e1").await;
    let r = postar(
        &amb,
        TOK_ADM,
        "/api/v1/agenda/rotinas/rotina-z13-0302/token",
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 404, "{:?}", r.json());
    assert_eq!(r.codigo(), "rotina.nao_encontrada");

    // Membro: 403. Sem desafio: diz qual prova.
    let r = postar(&amb, TOK_ANA, &caminho, &json!({})).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = postar(&amb, TOK_ADM, &caminho, &json!({})).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(
        r.json()["erro"]["detalhes"]["acao"],
        json!("agenda.rotina.token")
    );

    let id = confirmar_n3(&amb, "agenda.rotina.token", &json!({ "item_id": item })).await;
    let corpo = json!({ "desafio_id": id });
    let r = postar_com_chave(&amb, TOK_ADM, &caminho, &corpo, "z13a-token-0001").await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.h("cache-control"), Some("no-store"));
    let token = r.json()["token"].as_str().expect("token").to_owned();
    assert!(nucleo_agenda::rotinas_so::token_webhook_valido(&token));
    assert_eq!(r.json()["dica"].as_str(), token.get(token.len() - 4..));
    let guardado: String = sqlx::query_scalar("SELECT webhook_hash FROM rotinas_so WHERE id = ?1")
        .bind(rotina_so_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .expect("ler webhook_hash");
    assert_eq!(
        guardado,
        nucleo_agenda::rotinas_so::hash_token_webhook(&token)
    );

    // O token nunca vai para a idempotência.
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM idempotencia_http WHERE resposta_json LIKE '%' || ?1 || '%'",
    )
    .bind(&token)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .expect("ler idempotencia_http");
    assert_eq!(n, 0);

    // Repetir a chave não reexibe o token: 409.
    let r = postar_com_chave(&amb, TOK_ADM, &caminho, &corpo, "z13a-token-0001").await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "agenda.token_ja_rotacionado");
    assert!(!String::from_utf8_lossy(&r.corpo).contains(&token));
    let ainda: String = sqlx::query_scalar("SELECT webhook_hash FROM rotinas_so WHERE id = ?1")
        .bind(rotina_so_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .expect("ler webhook_hash");
    assert_eq!(ainda, guardado, "a repetição não rotaciona de novo");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z13a_regra_webhook_saida_com_nivel3() {
    let amb = subir_z9().await;
    let caminho = "/api/v1/agenda/gatilhos/regras";
    let segredo = "segredo-de-assinatura-z13a-0123";
    let corpo = json!({
        "nome": "Avisar fora",
        "gatilho_evento": "externo.loja.pedido",
        "acao_tipo": "webhook_saida",
        "acao_config": { "url": "https://exemplo.com/gancho", "segredo": segredo },
    });

    // Porta fora de 80/443: 400 antes da prova.
    let mut ruim = corpo.clone();
    ruim["acao_config"]["url"] = json!("https://exemplo.com:8443/gancho");
    let r = postar(&amb, TOK_ADM, caminho, &ruim).await;
    assert_eq!(r.status, 400, "{:?}", r.json());

    // Sem desafio: diz qual prova.
    let r = postar(&amb, TOK_ADM, caminho, &corpo).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    // O `alvo` é o corpo com o segredo trocado por `segredo_definido`.
    let mut alvo_regra = corpo.clone();
    alvo_regra["acao_config"] =
        json!({ "url": "https://exemplo.com/gancho", "segredo_definido": true });
    let id = confirmar_n3(
        &amb,
        "agenda.regra.webhook_saida.criar",
        &json!({ "regra": alvo_regra }),
    )
    .await;
    let resumo: String = sqlx::query_scalar(
        "SELECT COALESCE(resumo_canonico_json, '') FROM auth_desafios WHERE id = ?1",
    )
    .bind(&id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap_or_default();
    assert!(
        !resumo.contains(segredo),
        "o segredo não vai para o desafio"
    );
    let mut c = corpo.clone();
    c["desafio_id"] = json!(id);
    let r = postar(&amb, TOK_ADM, caminho, &c).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let regra_id = r.json()["regra"]["id"].as_i64().expect("id da regra");

    // Editar a regra de saída: Nível 3 sobre `{ regra_id, mudanca }`.
    let editar = format!("{caminho}/{regra_id}");
    let mudanca = json!({ "ativa": false });
    let r = pedir(
        amb.porta,
        "PATCH",
        &editar,
        &[bearer(TOK_ADM), origem(), acao(), idem()],
        Some(&mudanca.to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    let id = confirmar_n3(
        &amb,
        "agenda.regra.webhook_saida.editar",
        &json!({ "regra_id": regra_id, "mudanca": mudanca }),
    )
    .await;
    let r = pedir(
        amb.porta,
        "PATCH",
        &editar,
        &[bearer(TOK_ADM), origem(), acao(), idem()],
        Some(&json!({ "ativa": false, "desafio_id": id }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
}

/// Revisão: confirmação feita para OUTRO `item_id` não aprova (alvo divergente) e não muda
/// nada, nem no item do pedido nem no outro.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z13a_aprovar_com_desafio_de_outro_item_recusa_sem_efeito() {
    let amb = subir_z9().await;
    let (alvo_item, outro_item) = ("script-z13-0401", "script-z13-0402");
    semear_item(&amb, alvo_item, "script", "adm", "e1").await;
    semear_item(&amb, outro_item, "script", "adm", "e1").await;
    let hash = semear_script(&amb, alvo_item).await;
    let hash_outro = semear_script(&amb, outro_item).await;
    // C6-09.3: o `item_id` entra na tupla do hash, então a mesma especificação em itens
    // diferentes dá hashes diferentes. O desafio abaixo leva o hash CERTO do item do pedido e
    // só o `item_id` do outro: a única divergência é o item.
    assert_ne!(hash, hash_outro);

    let id = confirmar_n3(
        &amb,
        "agenda.script.aprovar",
        &json!({ "item_id": outro_item, "hash_exec_sha256": hash }),
    )
    .await;
    let r = postar(
        &amb,
        TOK_ADM,
        &format!("/api/v1/agenda/scripts/{alvo_item}/aprovar"),
        &json!({ "hash_exec_sha256": hash, "desafio_id": id }),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");
    for item in [alvo_item, outro_item] {
        let (estado, selo, desafio) = estado_script(&amb, item).await;
        assert_eq!(estado, "pendente_n3", "{item}");
        assert!(selo.is_none_or(|s| s.is_empty()), "{item}");
        assert!(desafio.is_none(), "{item}");
    }
}

async fn acao_config_da_regra(amb: &Ambiente, regra_id: i64) -> String {
    sqlx::query_scalar("SELECT acao_config FROM gatilho_regras WHERE id = ?1")
        .bind(regra_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .expect("ler gatilho_regras")
}

/// Revisão: `PATCH` de regra `webhook_saida` que troca só a URL pede prova nova: sem prova
/// `403`, prova feita para outra mudança `403` (divergente), e a URL antiga fica.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z13a_patch_url_de_webhook_saida_exige_prova_nova() {
    let amb = subir_z9().await;
    let caminho = "/api/v1/agenda/gatilhos/regras";
    let corpo = json!({
        "nome": "Saída Z13a",
        "gatilho_evento": "externo.loja.pedido",
        "acao_tipo": "webhook_saida",
        "acao_config": { "url": "https://exemplo.com/gancho-antigo" },
    });
    let id = confirmar_n3(
        &amb,
        "agenda.regra.webhook_saida.criar",
        &json!({ "regra": corpo }),
    )
    .await;
    let mut c = corpo.clone();
    c["desafio_id"] = json!(id);
    let r = postar(&amb, TOK_ADM, caminho, &c).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let regra_id = r.json()["regra"]["id"].as_i64().expect("id da regra");
    let editar = format!("{caminho}/{regra_id}");
    let mudanca = json!({ "acao_config": { "url": "https://exemplo.com/gancho-novo" } });
    let patch = |corpo: Value| {
        let porta = amb.porta;
        let editar = editar.clone();
        async move {
            pedir(
                porta,
                "PATCH",
                &editar,
                &[bearer(TOK_ADM), origem(), acao(), idem()],
                Some(&corpo.to_string()),
            )
            .await
        }
    };

    // Sem prova.
    let r = patch(mudanca.clone()).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    // Prova feita para outra mudança (desligar a regra).
    let id_outra = confirmar_n3(
        &amb,
        "agenda.regra.webhook_saida.editar",
        &json!({ "regra_id": regra_id, "mudanca": { "ativa": false } }),
    )
    .await;
    let mut c = mudanca.clone();
    c["desafio_id"] = json!(id_outra);
    let r = patch(c).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");

    // A URL antiga permanece.
    let cfg = acao_config_da_regra(&amb, regra_id).await;
    assert!(cfg.contains("gancho-antigo"), "{cfg}");
    assert!(!cfg.contains("gancho-novo"), "{cfg}");

    // Com a prova desta mudança: troca.
    let id_certa = confirmar_n3(
        &amb,
        "agenda.regra.webhook_saida.editar",
        &json!({ "regra_id": regra_id, "mudanca": mudanca }),
    )
    .await;
    let mut c = mudanca.clone();
    c["desafio_id"] = json!(id_certa);
    let r = patch(c).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert!(
        acao_config_da_regra(&amb, regra_id)
            .await
            .contains("gancho-novo")
    );
}

// ------------------------------------------------------------ webhook público (F1, M18)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z9_webhook_balde_por_ip_antes_de_autenticar() {
    let amb = subir_z9().await;
    // Esgota o balde anônimo do IP do teste (loopback, sem proxy confiável).
    let chave = servico::seguranca::chave_ip("127.0.0.1".parse().unwrap());
    for _ in 0..300 {
        amb.srv
            .taxa
            .contar_anonimo(&chave, "webhook_ip", 300)
            .expect("dentro do teto");
    }
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/qualquer-fonte",
        &[("Authorization", "Bearer qualquer".to_owned())],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 429, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.taxa_excedida");
    assert!(r.h("retry-after").is_some());
    // Outro tipo de balde do mesmo IP segue livre (a chave não vazou para outro limitador).
    assert!(
        amb.srv
            .taxa
            .contar_anonimo(&chave, "app_aviso_ip", 120)
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z9_webhook_teto_de_fontes_por_slug() {
    let amb = subir_z9().await;
    let agora = servico::util::agora_unix();
    for i in 0..17 {
        sqlx::query(
            "INSERT INTO webhook_fontes (email, slug, nome, modo_auth, segredo_hash, evento_base, \
             criado_em, atualizado_em) VALUES (?1, 'muitas', 'F', 'bearer', 'x', 'externo.teste', ?2, ?2)",
        )
        .bind(format!("p{i}@exemplo.invalid"))
        .bind(agora)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    }
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/muitas",
        &[("Authorization", "Bearer qualquer".to_owned())],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 503, "{:?}", r.json());
    assert_eq!(r.codigo(), "webhook.fontes_demais_no_slug");
    // Com 16, o domínio responde (401: nenhuma fonte autentica).
    sqlx::query("UPDATE webhook_fontes SET ativa = 0 WHERE email = 'p0@exemplo.invalid'")
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/webhooks/muitas",
        &[("Authorization", "Bearer qualquer".to_owned())],
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 401, "{:?}", r.json());
}

// ------------------------------------------------------------ avisos (F4, Q7, PEND 52 item 4)

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z9_aviso_app_por_ip_antes_do_global() {
    let amb = subir_z9().await;
    // 130 tentativas do mesmo IP: 120 passam o balde do IP (401, assinatura ruim), 10 param nele.
    for i in 0..130 {
        let r = aviso_app(
            &amb,
            &format!("inventado-{i}"),
            "t=1,n=nonce-qualquer-123,sig=00",
            "{}",
        )
        .await;
        let esperado = if i < 120 { 401 } else { 429 };
        assert_eq!(r.status, esperado, "pedido {i}: {:?}", r.json());
    }
    // O global contou só as 120 que passaram no IP: cabem mais 480, e a 481ª estoura.
    for i in 0..480 {
        assert!(
            amb.srv
                .taxa
                .contar_com_espera("global:app_aviso", "app_aviso_global", 600)
                .is_ok(),
            "global cheio cedo demais em {i}"
        );
    }
    assert!(
        amb.srv
            .taxa
            .contar_com_espera("global:app_aviso", "app_aviso_global", 600)
            .is_err()
    );
}

/// Q7, como ficou depois da T6: serviço sem o escopo `avisos:emitir` segue recusado. Com o
/// escopo, emite só para a conta dona do token (`t6_avisos_servico.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z9_servico_emitindo_aviso_403() {
    let amb = subir_z9().await;
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/avisos/emitir",
        &[bearer(TOK_SVC), acao()],
        Some(&json!({ "destinatario": "ana", "titulo": "Oi" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.proibido");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z9_aviso_app_erro_interno_503_sem_gastar_nonce() {
    let amb = subir_z9().await;
    semear_app(&amb).await;
    // `papeis_json` ilegível: o C4 dá erro interno ao resolver o acesso de `ana`.
    sqlx::query("UPDATE apps_hospedados SET papeis_json = '{' WHERE slug = ?1")
        .bind(APP)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let corpo = json!({
        "destino": { "pessoa": "ana" },
        "titulo": "Pedido pronto",
        "detalhe": "",
    })
    .to_string();
    let sig = assinar_aviso_app(
        SEGREDO_APP.as_bytes(),
        servico::util::agora_unix(),
        &nonce_novo(),
        &corpo,
    )
    .expect("assinar");
    let r = aviso_app(&amb, APP, &sig, &corpo).await;
    assert_eq!(r.status, 503, "{:?}", r.json());
    assert_eq!(r.codigo(), "servidor.interno");
    assert_eq!(r.json()["erro"]["pode_repetir"], json!(true));

    // Conserta e reenvia o MESMO pedido assinado (mesmo nonce): o nonce não foi gasto.
    sqlx::query("UPDATE apps_hospedados SET papeis_json = '[\"administrador\",\"operador\",\"leitura\"]' WHERE slug = ?1")
        .bind(APP)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let r = aviso_app(&amb, APP, &sig, &corpo).await;
    assert_eq!(r.status, 202, "{:?}", r.json());
    // E o terceiro envio igual é replay.
    let r = aviso_app(&amb, APP, &sig, &corpo).await;
    assert_eq!(r.status, 409, "{:?}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn z13a_listar_rotinas_expoe_script_gate_e_visao_script_expoe_codigo_vazia() {
    let amb = subir_z9().await;
    let rot_gate = "rotina-ui-gate-01";
    let rot_pura = "rotina-ui-pura-02";
    let sc_id = "script-ui-cv-03";
    semear_item(&amb, rot_gate, "rotina_agente", "adm", "etag-rg").await;
    semear_item(&amb, rot_pura, "rotina_agente", "adm", "etag-rp").await;
    semear_item(&amb, sc_id, "script", "adm", "etag-sc").await;

    let gate = amb
        .nucleo
        .c6
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: rot_gate.to_owned(),
                modo_exec: ModoExecScript::Shell,
                executavel: String::new(),
                args: Vec::new(),
                comando_shell: "node scripts/gate.mjs".to_owned(),
                cwd_rel: "scripts".to_owned(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: Some(1),
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar gate_cmd");

    let _sc = amb
        .nucleo
        .c6
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: sc_id.to_owned(),
                modo_exec: ModoExecScript::Shell,
                executavel: String::new(),
                args: Vec::new(),
                comando_shell: "node scripts/actions.mjs".to_owned(),
                cwd_rel: "scripts".to_owned(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: Some(10),
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar script");

    // 1. GET /api/v1/agenda/rotinas expõe script (estado_aprovacao, hash_exec_sha256, codigo_vazia) no gate e null na pura.
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/rotinas?todas=1",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let r_json = r.json();
    let rotinas = r_json["rotinas"].as_array().expect("rotinas array");
    let item_gate = rotinas
        .iter()
        .find(|x| x["id"] == rot_gate)
        .expect("rotina com gate");
    assert_eq!(
        item_gate["script"]["estado_aprovacao"],
        json!("pendente_n3")
    );
    assert_eq!(
        item_gate["script"]["hash_exec_sha256"],
        json!(gate.hash_exec_sha256)
    );
    assert_eq!(item_gate["script"]["codigo_vazia"], json!(1));
    assert!(item_gate["script"].get("aprov_selo_hmac").is_none());

    let item_pura = rotinas
        .iter()
        .find(|x| x["id"] == rot_pura)
        .expect("rotina pura");
    assert!(item_pura["script"].is_null());

    // 2. Aprovar rotina usando exatamente o hash devolvido pela listagem.
    let hash_lido = item_gate["script"]["hash_exec_sha256"]
        .as_str()
        .expect("hash string")
        .to_owned();
    let des_rot = confirmar_n3(
        &amb,
        "agenda.rotina.aprovar",
        &json!({ "item_id": rot_gate, "hash_exec_sha256": hash_lido }),
    )
    .await;
    let r_ap = postar(
        &amb,
        TOK_ADM,
        &format!("/api/v1/agenda/rotinas/{rot_gate}/aprovar"),
        &json!({ "hash_exec_sha256": hash_lido, "desafio_id": des_rot }),
    )
    .await;
    assert_eq!(r_ap.status, 200, "{:?}", r_ap.json());
    assert_eq!(r_ap.json()["script"]["estado_aprovacao"], json!("aprovado"));

    let r_pos = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/rotinas?todas=1",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    let item_gate_pos = r_pos.json()["rotinas"]
        .as_array()
        .expect("rotinas pos")
        .iter()
        .find(|x| x["id"] == rot_gate)
        .expect("rotina pos")
        .clone();
    assert_eq!(
        item_gate_pos["script"]["estado_aprovacao"],
        json!("aprovado")
    );

    // 3. GET /api/v1/agenda/scripts expõe codigo_vazia e PATCH preserva codigo_vazia ao editar chaves_refs.
    let r_sc = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/scripts?todas=1",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r_sc.status, 200, "{:?}", r_sc.json());
    let item_sc = r_sc.json()["scripts"]
        .as_array()
        .expect("scripts array")
        .iter()
        .find(|x| x["id"] == sc_id)
        .expect("script encontrado")
        .clone();
    assert_eq!(item_sc["script"]["codigo_vazia"], json!(10));

    let alvo_ed = json!({
        "item_id": sc_id,
        "etag_base": "etag-sc",
        "script": {
            "modo_exec": "shell",
            "executavel": "",
            "args": [],
            "comando_shell": "node scripts/actions.mjs",
            "cwd_rel": "scripts",
            "env_nao_secreto": {},
            "chaves_refs": ["GH_TOKEN"],
            "codigo_vazia": 10,
        },
    });
    let des_ed = confirmar_n3(&amb, "agenda.script.editar", &alvo_ed).await;
    let corpo_ed = json!({
        "etag_base": "etag-sc",
        "desafio_id": des_ed,
        "modo_exec": "shell",
        "executavel": "",
        "args": [],
        "comando_shell": "node scripts/actions.mjs",
        "cwd_rel": "scripts",
        "env_nao_secreto": {},
        "chaves_refs": ["GH_TOKEN"],
        "codigo_vazia": 10,
    });
    let r_ed = pedir(
        amb.porta,
        "PATCH",
        &format!("/api/v1/agenda/scripts/{sc_id}"),
        &[bearer(TOK_ADM), origem(), acao(), idem()],
        Some(&corpo_ed.to_string()),
    )
    .await;
    assert_eq!(r_ed.status, 200, "{:?}", r_ed.json());
    assert_eq!(r_ed.json()["script"]["chaves_refs"], json!(["GH_TOKEN"]));
    assert_eq!(r_ed.json()["script"]["codigo_vazia"], json!(10));
    assert_eq!(
        r_ed.json()["script"]["estado_aprovacao"],
        json!("pendente_n3")
    );
}
