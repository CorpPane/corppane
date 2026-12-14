//! Z10: C7 (extensão, nuvem, WARP) e C11 (rede) no Nível 3 central, taxa do `parear` por IP e
//! global, `PATCH` de modo pela Z5, `conversa_id` dos comandos, proteções dinâmicas do bloqueio
//! (M11), pasta da extensão (M8) e motor de ditado injetado (M7).
//!
//! **Escritos e não rodados** (regra das fatias: sem cargo até o portão). As confirmações de
//! Nível 3 saem do caminho real do C3 (`criar_desafio_confirmacao`, CAS com Passkey `UV` e
//! `guardar_confirmacao`), como em `z2_nivel3.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use i2_comum::{Ambiente, Resp, TOK_ADM, TOK_BOB, acao, bearer, origem, pedir, subir};
use nucleo_equipe::c3::autenticacao_2fa::{DesafioConfirmacaoDom, PedidoConfirmarDesafio};
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use nucleo_navegadores::ditado::{
    EntradaTranscricao, ErroMotorDitado, FutDitado, MotorDitado, PedidoMotorDitado,
    ResultadoMotorDitado,
};
use serde_json::{Value, json};
use servico::c7_extensao::{
    ACAO_N3_NUVEM_CHAVE_APAGAR, ACAO_N3_NUVEM_CHAVE_CRIAR, CHAVE_PAREAR_GLOBAL, ConfigC7Extensao,
    TETO_PAREAR_GLOBAL_MIN, TETO_PAREAR_IP_MIN, TIPO_TAXA_PAREAR,
};
use servico::c11_rede::{ACAO_N3_BLOQUEIO_CRIAR, ACAO_N3_CONFIG_REDE};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};

const EXT: &str = "/api/v1/conexoes/navegadores/extensao";
const NUVEM: &str = "/api/v1/conexoes/navegadores/nuvem";
const WARP: &str = "/api/v1/conexoes/proxy/warp";
const BLOQUEIOS: &str = "/api/v1/config/rede/bloqueios";

// ------------------------------------------------------------ apoio

fn idem(k: &str) -> (&'static str, String) {
    ("Idempotency-Key", format!("z10-{k}-0123456789"))
}

fn mutacao(tok: &str, k: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao(), idem(k)]
}

fn txt(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn agora() -> i64 {
    servico::util::agora_unix()
}

async fn mudar(a: &Ambiente, tok: &str, metodo: &str, caminho: &str, k: &str, c: &Value) -> Resp {
    let corpo = c.to_string();
    pedir(a.porta, metodo, caminho, &mutacao(tok, k), Some(&corpo)).await
}

fn novo_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    servico::util::sha256_hex(format!("z10-{n}-{}", servico::i2_comum::agora_ms()).as_bytes())
}

/// Confirma um desafio `admin_nivel3` de `adm` para `(acao, alvo)` pelo caminho real do C3 e
/// devolve o `desafio_id`.
async fn confirmar_n3(a: &Ambiente, acao_codigo: &str, alvo: &Value) -> String {
    let tipo = TipoDesafioConfirmacao::AdminNivel3;
    let id = novo_id();
    let res = servico::agentes_contas::json_canonico(&json!({ "acao": acao_codigo, "alvo": alvo }));
    let t = agora();
    a.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo,
            pessoa_titular: "adm",
            acao_codigo,
            resumo_canonico_json: &res,
            ttl_s: 120,
            agora_s: t,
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
    let d: DesafioConfirmacaoDom = a
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &id,
            &PedidoConfirmarDesafio {
                tipo_exigido: tipo,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: acao_codigo,
                resumo_canonico_esperado: &res,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: t,
            },
        )
        .await
        .expect("confirmar desafio");
    servico::i2_comum::guardar_confirmacao(&a.nucleo, &d, t).expect("guardar confirmação");
    d.id
}

/// Gera um código de pareamento pela tela de `tok`.
async fn gerar_codigo(a: &Ambiente, tok: &str, k: &str) -> String {
    let r = mudar(
        a,
        tok,
        "POST",
        &format!("{EXT}/pareamentos"),
        k,
        &json!({ "nome_sugerido": "Casa" }),
    )
    .await;
    assert_eq!(r.status, 201, "pareamentos: {}", txt(&r));
    r.json()["codigo"].as_str().unwrap().to_owned()
}

async fn parear(a: &Ambiente, codigo: &str) -> Resp {
    let c = json!({ "codigo": codigo, "versao": "0.3.0", "navegador": "Chrome 130" });
    pedir(
        a.porta,
        "POST",
        &format!("{EXT}/parear"),
        &[],
        Some(&c.to_string()),
    )
    .await
}

// ------------------------------------------------------------ C7: parear (M3)

#[tokio::test]
async fn parear_por_dono_sem_efemero_e_com_nome() {
    let a = subir().await;
    let codigo = gerar_codigo(&a, TOK_BOB, "par-ok").await;
    let r = parear(&a, &codigo).await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    let v = r.json();
    assert!(v["token"].as_str().unwrap().starts_with("orqchrome:"));
    assert_eq!(v["sessao"]["nome"], "Casa");
    // O código vale uma vez: o segundo uso é recusado sem abrir outra sessão.
    let r2 = parear(&a, &codigo).await;
    assert_eq!(r2.status, 401, "{}", txt(&r2));
}

#[tokio::test]
async fn parear_teto_por_ip_da_429_com_retry_after() {
    let a = subir().await;
    for i in 0..TETO_PAREAR_IP_MIN {
        let r = parear(&a, &format!("CODIGO-ERRADO-{i:02}")).await;
        assert_ne!(r.status, 429, "tentativa {i}: {}", txt(&r));
    }
    let r = parear(&a, "CODIGO-ERRADO-XX").await;
    assert_eq!(r.status, 429, "{}", txt(&r));
    assert!(r.h("retry-after").is_some());
    // Até um código bom do mesmo IP espera a janela.
    let codigo = gerar_codigo(&a, TOK_BOB, "par-ip").await;
    assert_eq!(parear(&a, &codigo).await.status, 429);
}

#[tokio::test]
async fn parear_teto_global_vale_para_qualquer_ip() {
    let a = subir().await;
    // Enche o balde global pela mesma `Taxa` do servidor, sem tocar o mapa anônimo.
    for _ in 0..TETO_PAREAR_GLOBAL_MIN {
        let _ = a.srv.taxa.contar_com_espera(
            CHAVE_PAREAR_GLOBAL,
            TIPO_TAXA_PAREAR,
            TETO_PAREAR_GLOBAL_MIN,
        );
    }
    let codigo = gerar_codigo(&a, TOK_BOB, "par-glob").await;
    let r = parear(&a, &codigo).await;
    assert_eq!(r.status, 429, "{}", txt(&r));
    assert!(r.h("retry-after").is_some());
    // O balde por IP é outro: a chave anônima do 127.0.0.1 ainda tem folga.
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(
        a.srv
            .taxa
            .contar_anonimo(&servico::seguranca::chave_ip(ip), TIPO_TAXA_PAREAR, 12)
            .is_ok()
    );
}

// ------------------------------------------------------------ C7: PATCH modo (M4) e comandos (M10)

#[tokio::test]
async fn patch_modo_pela_z5_e_modo_invalido_400() {
    let a = subir().await;
    let codigo = gerar_codigo(&a, TOK_BOB, "pm-cod").await;
    let r = parear(&a, &codigo).await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    let sid = r.json()["sessao"]["id"].as_i64().unwrap();
    let cam = format!("{EXT}/sessoes/{sid}");

    let r = mudar(
        &a,
        TOK_BOB,
        "PATCH",
        &cam,
        "pm-1",
        &json!({ "modo": "aprovar" }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    assert_eq!(r.json()["sessao"]["modo"], "aprovar");

    for (k, m) in [("pm-2", json!("so_leitura")), ("pm-3", json!(3))] {
        let r = mudar(&a, TOK_BOB, "PATCH", &cam, k, &json!({ "modo": m })).await;
        assert_eq!(r.status, 400, "{k}: {}", txt(&r));
    }

    // Sessão alheia: 404 igual à inexistente.
    let r = mudar(
        &a,
        TOK_ADM,
        "PATCH",
        &cam,
        "pm-4",
        &json!({ "modo": "todas" }),
    )
    .await;
    assert_eq!(r.status, 404, "{}", txt(&r));

    // Revogada: 409.
    let r = mudar(
        &a,
        TOK_BOB,
        "POST",
        &format!("{cam}/revogar"),
        "pm-5",
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    let r = mudar(
        &a,
        TOK_BOB,
        "PATCH",
        &cam,
        "pm-6",
        &json!({ "modo": "todas" }),
    )
    .await;
    assert_eq!(r.status, 409, "{}", txt(&r));
}

#[tokio::test]
async fn comando_com_conversa_alheia_ou_inexistente_da_404() {
    let a = subir().await;
    // Conversa do `adm` (`conversas.email` sem FK); o `bob` não pode citá-la.
    let t = agora();
    let (alheia,): (i64,) = sqlx::query_as(
        "INSERT INTO conversas (email, criado_em, atualizado_em) VALUES (?1, ?2, ?2) RETURNING id",
    )
    .bind("adm@exemplo.invalid")
    .bind(t)
    .fetch_one(a.srv.banco.pool_nucleo())
    .await
    .expect("conversa do adm");
    for (k, cid) in [
        ("cv-0", alheia),
        ("cv-1", 999_999_i64),
        ("cv-2", 0),
        ("cv-3", -4),
    ] {
        let r = mudar(
            &a,
            TOK_BOB,
            "POST",
            &format!("{EXT}/comandos"),
            k,
            &json!({ "acao": "listar_abas", "parametros": {}, "conversa_id": cid }),
        )
        .await;
        assert_eq!(r.status, 404, "{k}: {}", txt(&r));
    }
}

// ------------------------------------------------------------ C7: nuvem e WARP (Nível 3)

#[tokio::test]
async fn nuvem_criar_chave_exige_nivel3_e_nao_ecoa_segredo() {
    let a = subir().await;
    let cam = format!("{NUVEM}/chaves");
    let segredo = "bb_live_segredo_z10_0123456789";
    let corpo = json!({ "provedor": "browserbase", "segredo": segredo, "apelido": "time" });

    let r = mudar(&a, TOK_ADM, "POST", &cam, "nv-1", &corpo).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert!(!txt(&r).contains(segredo));

    // Desafio de outro `alvo` (outro apelido): divergente.
    let errado = confirmar_n3(
        &a,
        ACAO_N3_NUVEM_CHAVE_CRIAR,
        &json!({ "provedor": "browserbase", "apelido": "outro" }),
    )
    .await;
    let mut c = corpo.clone();
    c["desafio_id"] = json!(errado);
    let r = mudar(&a, TOK_ADM, "POST", &cam, "nv-2", &c).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");

    // Desafio certo: 201, e a repetição com a mesma chave não pede prova nova.
    let certo = confirmar_n3(
        &a,
        ACAO_N3_NUVEM_CHAVE_CRIAR,
        &json!({ "provedor": "browserbase", "apelido": "time" }),
    )
    .await;
    let mut c = corpo.clone();
    c["desafio_id"] = json!(certo);
    let r = mudar(&a, TOK_ADM, "POST", &cam, "nv-3", &c).await;
    assert_eq!(r.status, 201, "{}", txt(&r));
    assert!(!txt(&r).contains(segredo));
    let id = r.json()["chave"]["id"].as_i64().unwrap();
    let r2 = mudar(&a, TOK_ADM, "POST", &cam, "nv-3", &c).await;
    assert_eq!(r2.status, 201, "{}", txt(&r2));
    assert_eq!(r2.json()["chave"]["id"], id);

    // Membro: recusado antes do Nível 3.
    let r = mudar(&a, TOK_BOB, "POST", &cam, "nv-4", &corpo).await;
    assert_eq!(r.status, 403);
    assert_ne!(r.codigo(), "auth.nivel3_obrigatorio");

    // Apagar: sem prova 403; com prova de `{ id }` 200; repetição com a mesma chave 200.
    let cam_id = format!("{cam}/{id}");
    let r = pedir(a.porta, "DELETE", &cam_id, &mutacao(TOK_ADM, "nv-5"), None).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    let d = confirmar_n3(
        &a,
        ACAO_N3_NUVEM_CHAVE_APAGAR,
        &json!({ "id": id.to_string() }),
    )
    .await;
    let corpo_del = json!({ "desafio_id": d });
    let r = mudar(&a, TOK_ADM, "DELETE", &cam_id, "nv-6", &corpo_del).await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    let r = mudar(&a, TOK_ADM, "DELETE", &cam_id, "nv-6", &corpo_del).await;
    assert_eq!(r.status, 200, "repetição: {}", txt(&r));

    // Campo a mais no corpo do DELETE: 400.
    let r = mudar(&a, TOK_ADM, "DELETE", &cam_id, "nv-7", &json!({ "x": 1 })).await;
    assert_eq!(r.status, 400, "{}", txt(&r));
}

/// Z13a: `PUT warp/config` grava com Nível 3 (`atualizar_config_warp_com_prova`); `etag_base`
/// velha dá `409` antes da prova; a repetição da chave devolve a resposta guardada.
#[tokio::test]
async fn warp_config_com_nivel3_grava() {
    let a = subir().await;
    let cfg = json!({ "habilitado": true, "bind_host": "127.0.0.1", "bind_porta": 40111,
                      "url_sonda": "https://www.cloudflare.com/cdn-cgi/trace",
                      "intervalo_sonda_s": 180 });
    // Sem desafio: diz qual prova.
    let r = mudar(&a, TOK_ADM, "PUT", &format!("{WARP}/config"), "wp-1", &cfg).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(
        r.json()["erro"]["detalhes"]["acao"],
        "c7.warp.atualizar_config"
    );

    // Etag atual (o GET do administrador semeia a linha).
    let r = pedir(
        a.porta,
        "GET",
        &format!("{WARP}/estado"),
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    let etag = r.json()["config"]["etag"].as_str().unwrap().to_owned();

    // A confirmação do pedido certo, feita uma vez e usada em três fases abaixo.
    let id = confirmar_n3(
        &a,
        "c7.warp.atualizar_config",
        &json!({ "config": cfg, "etag_base": etag }),
    )
    .await;

    // Etag velha: 409 antes da prova; a mesma confirmação não é gasta (vale no pedido feliz).
    let mut velho = cfg.clone();
    velho["etag_base"] = json!("etag-velha");
    velho["desafio_id"] = json!(id);
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        &format!("{WARP}/config"),
        "wp-2",
        &velho,
    )
    .await;
    assert_eq!(r.status, 409, "{}", txt(&r));
    assert_eq!(r.codigo(), "navegador.conflito_versao");

    // Confirmação de outro alvo (outra porta): divergente.
    let mut outro = cfg.clone();
    outro["bind_porta"] = json!(40112);
    let id_outro = confirmar_n3(
        &a,
        "c7.warp.atualizar_config",
        &json!({ "config": outro, "etag_base": etag }),
    )
    .await;
    let mut c = cfg.clone();
    c["etag_base"] = json!(etag);
    c["desafio_id"] = json!(id_outro);
    let r = mudar(&a, TOK_ADM, "PUT", &format!("{WARP}/config"), "wp-3", &c).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");

    // Feliz, com a confirmação que passou pela recusa barata da etag: não tinha sido gasta.
    c["desafio_id"] = json!(id);
    let r = mudar(&a, TOK_ADM, "PUT", &format!("{WARP}/config"), "wp-4", &c).await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    assert_eq!(r.json()["config"]["bind_porta"], json!(40111));
    let nova_etag = r.json()["config"]["etag"].clone();
    assert_ne!(nova_etag, json!(etag));
    let porta: i64 = sqlx::query_scalar("SELECT bind_porta FROM proxy_warp_config WHERE id = 1")
        .fetch_one(a.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(porta, 40111);

    // Repetição da mesma chave: a resposta guardada, sem outra prova.
    let r = mudar(&a, TOK_ADM, "PUT", &format!("{WARP}/config"), "wp-4", &c).await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    assert_eq!(r.json()["config"]["etag"], nova_etag);

    // O mesmo corpo com outra chave: a etag base ficou velha e a recusa barata (409) vem antes
    // da prova.
    let r = mudar(&a, TOK_ADM, "PUT", &format!("{WARP}/config"), "wp-5", &c).await;
    assert_eq!(r.status, 409, "{}", txt(&r));
    assert_eq!(r.codigo(), "navegador.conflito_versao");
    // Com a etag nova, o mesmo desafio chega à prova: já usado.
    let mut c2 = cfg.clone();
    c2["etag_base"] = nova_etag.clone();
    c2["desafio_id"] = json!(id);
    let r = mudar(&a, TOK_ADM, "PUT", &format!("{WARP}/config"), "wp-6", &c2).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.desafio_expirado");
    let porta: i64 = sqlx::query_scalar("SELECT bind_porta FROM proxy_warp_config WHERE id = 1")
        .fetch_one(a.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(porta, 40111);
}

/// Z13a: as operações do ajudante param em `501 c7.ajudante_warp_ausente` antes da prova e sem
/// gravar intenção.
#[tokio::test]
async fn warp_operacoes_sem_ajudante_em_501_antes_da_prova() {
    let a = subir().await;
    for op in ["iniciar", "parar", "reiniciar", "recadastrar"] {
        let r = mudar(
            &a,
            TOK_ADM,
            "POST",
            &format!("{WARP}/{op}"),
            &format!("wo-{op}"),
            &json!({}),
        )
        .await;
        assert_eq!(r.status, 501, "{op}: {}", txt(&r));
        assert_eq!(r.codigo(), "servidor.nao_ligado");
        assert_eq!(
            r.json()["erro"]["detalhes"]["motivo"],
            "c7.ajudante_warp_ausente"
        );
    }
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM proxy_warp_ajudante_ops")
        .fetch_one(a.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(n, 0);
}

// ------------------------------------------------------------ C11: Nível 3 central

async fn etag(a: &Ambiente) -> String {
    let r = pedir(
        a.porta,
        "GET",
        "/api/v1/config/rede",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    r.json()["config"]["etag"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn config_escudo_ligado_com_nivel3() {
    let a = subir().await;
    let e = etag(&a).await;
    let corpo = json!({ "etag_base": e, "escudo_l7": "ligado" });
    let r = mudar(&a, TOK_ADM, "PUT", "/api/v1/config/rede", "es-1", &corpo).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(etag(&a).await, e);

    let d = confirmar_n3(&a, ACAO_N3_CONFIG_REDE, &corpo).await;
    let mut c = corpo.clone();
    c["desafio_id"] = json!(d);
    let r = mudar(&a, TOK_ADM, "PUT", "/api/v1/config/rede", "es-2", &c).await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    assert_eq!(r.json()["config"]["escudo_l7"], "ligado");

    // Gestão do firewall: duas fases sem ajudante, 501 com motivo.
    let e2 = etag(&a).await;
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        "/api/v1/config/rede",
        "es-3",
        &json!({ "etag_base": e2, "gestao_firewall": "ufw" }),
    )
    .await;
    assert_eq!(r.status, 501, "{}", txt(&r));
    assert_eq!(
        r.json()["erro"]["detalhes"]["motivo"],
        "rede.duas_fases_sem_ajudante"
    );
}

#[tokio::test]
async fn bloqueio_permanente_com_nivel3_e_amplo_em_501() {
    let a = subir().await;
    let corpo = json!({ "cidr": "203.0.113.9/32", "camada": "l7", "motivo": "varredura" });
    let r = mudar(&a, TOK_ADM, "POST", BLOQUEIOS, "bq-1", &corpo).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    let d = confirmar_n3(&a, ACAO_N3_BLOQUEIO_CRIAR, &corpo).await;
    let mut c = corpo.clone();
    c["desafio_id"] = json!(d);
    let r = mudar(&a, TOK_ADM, "POST", BLOQUEIOS, "bq-2", &c).await;
    assert_eq!(r.status, 201, "{}", txt(&r));
    let id = r.json()["bloqueio"]["id"].as_str().unwrap().to_owned();
    let (hash,): (Option<String>,) =
        sqlx::query_as("SELECT desafio_n3_hash FROM rede_bloqueios WHERE id = ?1")
            .bind(&id)
            .fetch_one(a.nucleo.c11.pool_nucleo())
            .await
            .expect("ler bloqueio");
    assert!(hash.is_some_and(|h| h.len() == 64));

    let amplo = json!({ "cidr": "203.0.0.0/16", "camada": "l7", "motivo": "x",
                        "expira_em": agora() + 3_600 });
    let r = mudar(&a, TOK_ADM, "POST", BLOQUEIOS, "bq-3", &amplo).await;
    assert_eq!(r.status, 501, "{}", txt(&r));
    assert_eq!(
        r.json()["erro"]["detalhes"]["motivo"],
        "rede.duas_fases_sem_ajudante"
    );
}

#[tokio::test]
async fn bloqueio_do_ip_de_quem_pede_cai_na_protecao_dinamica() {
    let a = subir().await;
    // O pedido sai de 127.0.0.1, faixa reservada `sempre` (não `privada`): o repositório recusa
    // com ou sem prova, antes da proteção dinâmica.
    let corpo = json!({ "cidr": "127.0.0.1/32", "camada": "l7", "motivo": "x",
                        "expira_em": agora() + 3_600 });
    let r = mudar(&a, TOK_ADM, "POST", BLOQUEIOS, "pd-1", &corpo).await;
    assert_eq!(r.status, 409, "{}", txt(&r));
    assert_eq!(r.codigo(), "rede.bloqueio_faixa_reservada");

    // Faixa privada: sem prova 403; com prova confirmada 201.
    let privada = json!({ "cidr": "10.1.2.3/32", "camada": "l7", "motivo": "x",
                          "expira_em": agora() + 3_600 });
    let r = mudar(&a, TOK_ADM, "POST", BLOQUEIOS, "pd-p1", &privada).await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    let d = confirmar_n3(&a, ACAO_N3_BLOQUEIO_CRIAR, &privada).await;
    let mut c = privada.clone();
    c["desafio_id"] = json!(d);
    let r = mudar(&a, TOK_ADM, "POST", BLOQUEIOS, "pd-p2", &c).await;
    assert_eq!(r.status, 201, "{}", txt(&r));

    // IP de administrador visto nas últimas 24 h numa sessão web.
    let t = agora();
    sqlx::query(
        "INSERT INTO sessoes_web (sessao_hash, pessoa, versao_seguranca, criado_em, \
         ultimo_uso_em, expira_em, ip_ultimo) VALUES (?1, 'adm', 1, ?2, ?2, ?3, ?4)",
    )
    .bind("a".repeat(64))
    .bind(t)
    .bind(t + 86_400)
    .bind("203.0.113.50")
    .execute(a.nucleo.c3.pool_nucleo())
    .await
    .expect("sessão web de teste");
    let corpo = json!({ "cidr": "203.0.113.50/32", "camada": "l7", "motivo": "x",
                        "expira_em": t + 3_600 });
    let r = mudar(&a, TOK_ADM, "POST", BLOQUEIOS, "pd-2", &corpo).await;
    assert_eq!(r.status, 409, "{}", txt(&r));
    assert_eq!(r.codigo(), "rede.bloqueio_derruba_sessao");
    let mut c = corpo.clone();
    c["confirmar_derrubar"] = json!(true);
    let r = mudar(&a, TOK_ADM, "POST", BLOQUEIOS, "pd-3", &c).await;
    assert_eq!(r.status, 201, "{}", txt(&r));
}

// ------------------------------------------------------------ M8 e M7

#[test]
fn pasta_da_extensao_relativa_ou_com_ponto_ponto_recusada() {
    for p in ["extensao", "/srv/x/../y"] {
        let c = ConfigC7Extensao {
            pasta_extensao: Some(PathBuf::from(p)),
            ..ConfigC7Extensao::default()
        };
        assert!(c.conferir().is_err(), "{p}");
    }
    let c = ConfigC7Extensao {
        pasta_extensao: Some(PathBuf::from("/srv/extensao")),
        ..ConfigC7Extensao::default()
    };
    assert!(c.conferir().is_ok());
}

struct MotorFalso;
impl MotorDitado for MotorFalso {
    fn transcrever<'a>(
        &'a self,
        pedido: PedidoMotorDitado,
    ) -> FutDitado<'a, Result<ResultadoMotorDitado, ErroMotorDitado>> {
        Box::pin(async move {
            Ok(ResultadoMotorDitado {
                texto: "olá do motor falso".to_owned(),
                idioma: pedido.idioma,
                duracao_ms: pedido.duracao_ms,
            })
        })
    }
}

#[tokio::test]
async fn motor_de_ditado_injetado_pela_config() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = ConfigNucleoDominio::padrao(tmp.path().to_path_buf());
    cfg.motor_ditado = Some(Arc::new(MotorFalso));
    let nucleo: Arc<NucleoDominio> = NucleoDominio::abrir(cfg).await.expect("abrir domínio");
    let mut audio = vec![0x1a, 0x45, 0xdf, 0xa3];
    audio.extend_from_slice(&[0u8; 64]);
    let r = nucleo
        .ditado
        .transcrever(EntradaTranscricao {
            email: "bob@exemplo.invalid".to_owned(),
            audio,
            mime: "audio/webm".to_owned(),
            nome: None,
            idioma: Some("pt".to_owned()),
            duracao_ms: Some(1_000),
        })
        .await
        .expect("transcrever");
    assert_eq!(r.texto.as_deref(), Some("olá do motor falso"));
}
