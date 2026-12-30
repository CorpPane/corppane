//! Testes de integração de `POST /api/v1/apps/{app}/texto` e `POST /_ratoeira/texto`:
//! inferência sem ferramenta para apps hospedados (ex.: ARTEX), sob a mesma governança em 3 etapas
//! (`manifesto -> admin -> pessoa`), autenticação HMAC, anti-replay, limite de corpo e failover.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac as _};
use i2_comum::{
    Ambiente, Resp, TOK_ADM, TOK_ANA, acao, bearer, origem, pedir, pedir_proxy, subir,
};
use nucleo_subir::c4::ciclo_vida_e_ponte::{assinar_aviso_app, escopo_cofre_app};
use nucleo_subir::c4::manifesto_e_acesso::{
    AcessoPadraoApp, ComandosApp, ManifestoApp, ModoRoteadorApp, PapelBaseApp, RecursosApp,
    RoteadorApp, SaudeApp, TipoTransporteApp, TransporteApp, VisibilidadeAreas,
    VisibilidadeChatApp,
};
use nucleo_subir::c4::repositorio::{
    EntradaAppHospedado, EntradaHospedagemConfig, EntradaIniciarPublicacaoApp,
};
use serde_json::{Value, json};
use servico::c4_plugins::revisao::{
    DescricaoConta, FalhaMotorRevisor, FuturoMotorRevisor, MotorRevisor, PedidoMotorRevisor,
    RespostaMotorRevisor, registrar_motor_revisor,
};
use servico::util;
use sha2::Sha256;

const APP: &str = "artex";
const SEGREDO_APP: &str = "segredo-hmac-teste-artex-texto-0123456789abcdef";
const CAB_ASSINATURA: &str = "x-nucleo-app-assinatura";
const CONTA_QUE_SERVE: &str = "ct_ana_app_texto";

#[derive(Clone, Copy)]
enum Modo {
    Serve,
    SemConta,
    TetoCusto,
}

struct MotorFalso {
    modo: Modo,
    pedidos: Arc<Mutex<Vec<PedidoMotorRevisor>>>,
}

impl MotorRevisor for MotorFalso {
    fn descrever(&self, _agente: &str, conta: &str) -> Option<DescricaoConta> {
        (matches!(self.modo, Modo::Serve | Modo::TetoCusto) && conta == CONTA_QUE_SERVE).then(
            || DescricaoConta {
                rotulo: "Claude Max Ana".to_owned(),
                provedor: "Anthropic".to_owned(),
                modelo: "claude-opus-5-5".to_owned(),
                local: false,
            },
        )
    }

    fn motivo_indisponivel(&self, _agente: &str, _conta: &str) -> Option<&'static str> {
        Some("versao_nao_provada")
    }

    fn revisar(&self, p: PedidoMotorRevisor) -> FuturoMotorRevisor {
        let resposta = format!("eco: {}", p.texto);
        self.pedidos.lock().unwrap().push(p);
        let modo = self.modo;
        Box::pin(async move {
            match modo {
                Modo::TetoCusto => Err(FalhaMotorRevisor::TetoCusto),
                Modo::SemConta => Err(FalhaMotorRevisor::Indisponivel),
                Modo::Serve => Ok(RespostaMotorRevisor {
                    texto: resposta,
                    tokens_entrada: 42,
                    tokens_saida: 11,
                    imagens_entregues: 0,
                }),
            }
        })
    }
}

fn manifesto_artex() -> ManifestoApp {
    ManifestoApp {
        versao_manifesto: 1,
        nome: APP.to_owned(),
        titulo: "ARTEX".to_owned(),
        descricao: Some("Pentest autônomo".to_owned()),
        icone: None,
        visibilidade_areas: VisibilidadeAreas::TodasAreas,
        suporta_areas: false,
        acesso_padrao: AcessoPadraoApp::Area,
        papeis: vec![
            "administrador".to_owned(),
            "operador".to_owned(),
            "leitura".to_owned(),
        ],
        transporte: TransporteApp {
            tipo: TipoTransporteApp::TcpLoopback,
            porta: Some(18_789),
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
        roteador: Some(RoteadorApp {
            motivo: "Executar inferência LLM sem ferramenta do ARTEX".to_owned(),
            modo: ModoRoteadorApp::PerguntaSempre,
            visibilidade: VisibilidadeChatApp::Escolha,
            rodando: 2,
        }),
        dados_compartilhados_area: Some(false),
        privado: vec![],
    }
}

async fn preparar_app_e_contas(amb: &Ambiente) {
    let agora = util::agora_unix();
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
            etag: "hc-artex-1".to_owned(),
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
        .expect("cifrar segredo");
    let man = manifesto_artex();
    c4.registrar_ou_atualizar_app(
        &EntradaAppHospedado {
            manifesto: man.clone(),
            area_id: Some("trabalho".to_owned()),
            pasta_rel: format!("apps/{APP}"),
            palco_liberado: true,
            segredo_hmac_enc: segredo_enc,
            etag: "app-artex-1".to_owned(),
        },
        agora,
    )
    .await
    .expect("registrar app");
    let pub_app = c4
        .iniciar_publicacao_app(
            &EntradaIniciarPublicacaoApp {
                id: "pub-artex-1".to_owned(),
                app_slug: APP.to_owned(),
                manifesto: man.clone(),
                chaves_faltantes: vec![],
                ajudante_op_id: Some("op-artex-1".to_owned()),
                iniciado_por: "adm".to_owned(),
            },
            agora,
        )
        .await
        .expect("iniciar publicacao");
    c4.concluir_publicacao_app(APP, &pub_app.id, agora + 1)
        .await
        .expect("concluir publicacao");
    c4.definir_acesso_app_pessoa(APP, "ana", PapelBaseApp::Operador, None, "adm", agora + 2)
        .await
        .expect("acesso ana");

    // Sincroniza manifesto do roteador no banco (etapa 1).
    sqlx::query(
        "INSERT INTO apps_roteador_manifesto \
         (app_slug, motivo, modo, visibilidade, rodando_max, atualizado_em) \
         VALUES (?1, ?2, 'pergunta_sempre', 'escolha', 2, ?3) \
         ON CONFLICT(app_slug) DO UPDATE SET \
           motivo = excluded.motivo, \
           modo = excluded.modo, \
           visibilidade = excluded.visibilidade, \
           rodando_max = excluded.rodando_max, \
           atualizado_em = excluded.atualizado_em",
    )
    .bind(APP)
    .bind("Executar inferência LLM sem ferramenta do ARTEX")
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    // Conta pessoal de Claude para ana.
    let hash = util::sha256_hex(format!("teste.conta\0{CONTA_QUE_SERVE}").as_bytes());
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES (?1, 'pessoal', 'ana', 'claude', 'login_assinatura', 'Claude Max Ana', 'dono', \
                 'ativa', 0, 'ativa', '', 'vigente', NULL, NULL, '', 'a•••@exemplo.com', 'adm', \
                 'admin_nivel3', ?2, 'etag-artex-1', ?3, ?3, ?3)",
    )
    .bind(CONTA_QUE_SERVE)
    .bind(&hash)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
}

fn ligar_motor(amb: &Ambiente, modo: Modo) -> Arc<Mutex<Vec<PedidoMotorRevisor>>> {
    let pedidos = Arc::new(Mutex::new(Vec::new()));
    registrar_motor_revisor(
        &amb.nucleo.pasta_dados,
        Arc::new(MotorFalso {
            modo,
            pedidos: pedidos.clone(),
        }),
    );
    pedidos
}

static SEQ_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn nonce_novo() -> String {
    let n = SEQ_NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("nonce-artex-{n:012}")
}

async fn chamar_texto_hmac(amb: &Ambiente, corpo: &str, sig: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/apps/{APP}/texto"),
        &[(CAB_ASSINATURA, sig.to_owned())],
        Some(corpo),
    )
    .await
}

async fn chamar_texto_ok(amb: &Ambiente, payload: &Value) -> Resp {
    let corpo = payload.to_string();
    let sig = assinar_aviso_app(SEGREDO_APP.as_bytes(), util::agora_unix(), &nonce_novo(), &corpo)
        .expect("assinar");
    chamar_texto_hmac(amb, &corpo, &sig).await
}

fn assinar_ratoeira(segredo: &str, corpo: &str) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(segredo.as_bytes()).unwrap();
    mac.update(corpo.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

async fn aprovar_e_consentir(amb: &Ambiente) {
    let r_adm = pedir(
        amb.porta,
        "PUT",
        &format!("/api/v1/apps/{APP}/roteador/aprovacao"),
        &[bearer(TOK_ADM), origem(), acao()],
        Some(
            &json!({
                "habilitado": true,
                "modo_teto": "pergunta_sempre",
                "visibilidade": "escolha",
                "rodando_max": 2
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_adm.status, 200, "{}", String::from_utf8_lossy(&r_adm.corpo));

    let r_ana = pedir(
        amb.porta,
        "PUT",
        &format!("/api/v1/apps/{APP}/roteador/consentimento"),
        &[bearer(TOK_ANA), origem(), acao()],
        Some(
            &json!({
                "permitido": true,
                "modo_escolhido": "pergunta_sempre",
                "permite_chat_oculto": true
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_ana.status, 200, "{}", String::from_utf8_lossy(&r_ana.corpo));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apps_texto_governanca_hmac_replay_e_caminho_feliz() {
    let amb = subir().await;
    preparar_app_e_contas(&amb).await;
    let pedidos = ligar_motor(&amb, Modo::Serve);

    let payload = json!({
        "pessoa": "ana",
        "pedido": "liste duas verificações de cabeçalhos HTTP",
        "prazo_s": 60,
        "agente": "auto",
        "modelo": "auto"
    });
    let corpo = payload.to_string();

    // 1. Sem assinatura ou assinatura inválida → 401.
    let r_sem = chamar_texto_hmac(&amb, &corpo, "").await;
    assert_eq!(r_sem.status, 401);
    assert_eq!(r_sem.codigo(), "app.roteador_assinatura_invalida");

    let sig_errada = assinar_aviso_app(
        b"segredo-errado-para-falhar-assinatura-0123456789",
        util::agora_unix(),
        &nonce_novo(),
        &corpo,
    )
    .unwrap();
    let r_err = chamar_texto_hmac(&amb, &corpo, &sig_errada).await;
    assert_eq!(r_err.status, 401);

    // 2. Sem aprovação do admin → 403 app.roteador_nao_aprovado.
    let r_nao_ap = chamar_texto_ok(&amb, &payload).await;
    assert_eq!(r_nao_ap.status, 403, "{}", String::from_utf8_lossy(&r_nao_ap.corpo));
    assert_eq!(r_nao_ap.codigo(), "app.roteador_nao_aprovado");

    // 3. Aprova no admin, mas sem consentimento da pessoa → 403 app.roteador_sem_consentimento.
    let r_adm = pedir(
        amb.porta,
        "PUT",
        &format!("/api/v1/apps/{APP}/roteador/aprovacao"),
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&json!({ "habilitado": true, "rodando_max": 2 }).to_string()),
    )
    .await;
    assert_eq!(r_adm.status, 200);

    let r_sem_cons = chamar_texto_ok(&amb, &payload).await;
    assert_eq!(
        r_sem_cons.status,
        403,
        "{}",
        String::from_utf8_lossy(&r_sem_cons.corpo)
    );
    assert_eq!(r_sem_cons.codigo(), "app.roteador_sem_consentimento");

    // 4. Pessoa consente → 200 OK com resposta do motor e Cache-Control: no-store.
    let r_ana = pedir(
        amb.porta,
        "PUT",
        &format!("/api/v1/apps/{APP}/roteador/consentimento"),
        &[bearer(TOK_ANA), origem(), acao()],
        Some(&json!({ "permitido": true }).to_string()),
    )
    .await;
    assert_eq!(r_ana.status, 200);

    let nonce_fixo = nonce_novo();
    let sig_fixa =
        assinar_aviso_app(SEGREDO_APP.as_bytes(), util::agora_unix(), &nonce_fixo, &corpo).unwrap();
    let r_ok = chamar_texto_hmac(&amb, &corpo, &sig_fixa).await;
    assert_eq!(r_ok.status, 200, "{}", String::from_utf8_lossy(&r_ok.corpo));
    assert_eq!(r_ok.h("cache-control"), Some("no-store"));
    let v = r_ok.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["app"], APP);
    assert_eq!(v["texto"], "eco: liste duas verificações de cabeçalhos HTTP");
    assert_eq!(v["agente"], "claude");
    assert_eq!(v["conta"], "Claude Max Ana");
    assert_eq!(v["modelo"], "claude-opus-5-5");
    assert_eq!(v["tokens_entrada"], 42);
    assert_eq!(v["tokens_saida"], 11);
    assert_eq!(pedidos.lock().unwrap().len(), 1);

    // 5. Replay do mesmo nonce → 409 app.roteador_nonce_repetido.
    let r_replay = chamar_texto_hmac(&amb, &corpo, &sig_fixa).await;
    assert_eq!(r_replay.status, 409, "{}", String::from_utf8_lossy(&r_replay.corpo));
    assert_eq!(r_replay.codigo(), "app.roteador_nonce_repetido");

    // 6. Validações de esquema (campo desconhecido, agente/modelo inválidos, pedido vazio, prazo) → 400.
    for ruim in [
        json!({ "pessoa": "ana", "pedido": "" }),
        json!({ "pessoa": "ana", "pedido": "ok", "prazo_s": 5 }),
        json!({ "pessoa": "ana", "pedido": "ok", "agente": "openai" }),
        json!({ "pessoa": "ana", "pedido": "ok", "modelo": "gpt-5" }),
        json!({ "pessoa": "ana", "pedido": "ok", "extra": 1 }),
    ] {
        let r = chamar_texto_ok(&amb, &ruim).await;
        assert_eq!(r.status, 400, "{ruim}: {}", String::from_utf8_lossy(&r.corpo));
    }

    // 7. Corpo acima de 540 KiB → 413 pedido.grande_demais.
    let grande = json!({ "pessoa": "ana", "pedido": "a".repeat(550 * 1024) }).to_string();
    let sig_g =
        assinar_aviso_app(SEGREDO_APP.as_bytes(), util::agora_unix(), &nonce_novo(), &grande)
            .unwrap();
    let r_413 = chamar_texto_hmac(&amb, &grande, &sig_g).await;
    assert_eq!(r_413.status, 413, "{}", String::from_utf8_lossy(&r_413.corpo));
    assert_eq!(r_413.codigo(), "pedido.grande_demais");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apps_texto_laco_ratoeira_e_erros_de_motor() {
    let amb = subir().await;
    preparar_app_e_contas(&amb).await;
    aprovar_e_consentir(&amb).await;
    ligar_motor(&amb, Modo::Serve);

    // Loopback /_ratoeira/texto com x-ratoeira-app + x-ratoeira-assinatura + em → 200 OK.
    let corpo = json!({
        "pessoa": "ana",
        "pedido": "via ratoeira",
        "agente": "antigravity",
        "modelo": "gemini-4-neon",
        "em": util::agora_unix()
    })
    .to_string();
    let sig = assinar_ratoeira(SEGREDO_APP, &corpo);
    let r = pedir(
        amb.porta,
        "POST",
        "/_ratoeira/texto",
        &[
            ("x-ratoeira-app", APP.to_owned()),
            ("x-ratoeira-assinatura", sig.clone()),
        ],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    assert_eq!(r.json()["texto"], "eco: via ratoeira");

    // Replay no laço → 409.
    let r_rep = pedir(
        amb.porta,
        "POST",
        "/_ratoeira/texto",
        &[
            ("x-ratoeira-app", APP.to_owned()),
            ("x-ratoeira-assinatura", sig.clone()),
        ],
        Some(&corpo),
    )
    .await;
    assert_eq!(r_rep.status, 409, "{}", String::from_utf8_lossy(&r_rep.corpo));

    // Pelo soquete de proxy (borda) → 404 (nunca responde fora do laço).
    let r_borda = pedir_proxy(
        &amb,
        "POST",
        "/_ratoeira/texto",
        &[
            ("x-ratoeira-app", APP.to_owned()),
            ("x-ratoeira-assinatura", sig),
        ],
        Some(&corpo),
    )
    .await;
    assert_eq!(r_borda.status, 404);

    // Teto de custo → 422 texto.teto_custo.
    ligar_motor(&amb, Modo::TetoCusto);
    let r_422 = chamar_texto_ok(&amb, &json!({ "pessoa": "ana", "pedido": "caro" })).await;
    assert_eq!(r_422.status, 422, "{}", String::from_utf8_lossy(&r_422.corpo));
    assert_eq!(r_422.codigo(), "texto.teto_custo");

    // Sem conta disponível → 503 texto.sem_conta.
    ligar_motor(&amb, Modo::SemConta);
    let r_503 = chamar_texto_ok(&amb, &json!({ "pessoa": "ana", "pedido": "sem conta" })).await;
    assert_eq!(r_503.status, 503, "{}", String::from_utf8_lossy(&r_503.corpo));
    assert_eq!(r_503.codigo(), "texto.sem_conta");
}
