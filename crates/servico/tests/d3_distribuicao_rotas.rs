//! D3 da distribuição entre nós (`distribuicao_rotas.rs`): rotas do dono do nó para ligar e
//! desligar o nó numa área (Nível 3) e a preferência "Onde roda" da própria pessoa.
//!
//! **Escritos e não rodados** (regra das fatias: nenhum `cargo`); a rodada da coordenação roda.
//!
//! Tabela das recusas da rota de ligar: dono liga com Nível 3; autorizado do nó não liga; pessoa
//! sem relação com o nó não liga (mesmo `403`, sem oráculo); dono sem prova de Nível 3 é recusado
//! (`auth.nivel3_obrigatorio`) e nada é gravado; prova de outro alvo é recusada; área em que o
//! dono não entra é recusada antes da prova (a prova não é queimada); campo desconhecido no corpo
//! e `raiz_no` relativa dão `400`. Depois: desligar com Nível 3, e a preferência só aceita nó
//! ligado à área que a pessoa pode usar.
//!
//! O desafio sai da rota real do C3 (`POST /api/v1/auth/nivel3/desafios`) e é confirmado pelo CAS
//! do C3, como em `z14_agentes_n3.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{Ambiente, Resp, TOK_ADM, TOK_ANA, TOK_BOB, acao, bearer, origem, pedir, subir_com};
use nucleo_equipe::c3::autenticacao_2fa::{DesafioConfirmacaoDom, PedidoConfirmarDesafio};
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};
use servico::config::AreaConfig;
use servico::util;

const NO: &str = "no-adm";
const LIGAR: &str = "nos.area.ligar";
const DESLIGAR: &str = "nos.area.desligar";

fn txt(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn cab(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

/// Ambiente com a área `fin` (só `ana` entra) e o nó `no-adm` (dono `adm`, autorizada `ana`).
async fn subir_d3() -> Ambiente {
    let a = subir_com(|cfg| {
        let raiz = cfg.raiz_areas.clone().expect("raiz_areas");
        let fin = raiz.join("fin");
        std::fs::create_dir_all(&fin).unwrap();
        cfg.area.push(AreaConfig {
            id: "fin".to_owned(),
            nome: "Financeiro".to_owned(),
            descricao: String::new(),
            caminho: fin,
            cor: "verde".to_owned(),
            arquivada: false,
            membros: vec!["ana".to_owned()],
        });
    })
    .await;
    a.srv
        .banco
        .gravar(
            servico::banco::NOS,
            NO,
            &json!({
                "no": NO, "chave_publica": "x", "impressao_digital": "x",
                "dono": "adm", "autorizados": ["ana"], "estado": "ativo",
                "maquina": "m", "usuario": "u", "criado_em": "2026-12-08T00:00:00Z"
            }),
        )
        .unwrap();
    a
}

/// Prova de Nível 3 pedida pela tela: rota do C3 + CAS do C3 + `guardar_confirmacao`.
async fn provar(a: &Ambiente, acao_codigo: &str, alvo: &Value) -> DesafioConfirmacaoDom {
    let corpo = json!({ "acao_codigo": acao_codigo, "alvo": alvo }).to_string();
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/auth/nivel3/desafios",
        &cab(TOK_ADM),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "criar desafio: {}", txt(&r));
    let v = r.json();
    let id = v["desafio_id"].as_str().unwrap().to_owned();
    let resumo = v["resumo_canonico"].as_str().unwrap().to_owned();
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
    let t = util::agora_unix();
    let d = a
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
                agora_s: t,
            },
        )
        .await
        .expect("confirmar desafio");
    servico::i2_comum::guardar_confirmacao(&a.nucleo, &d, t).expect("guardar confirmação");
    d
}

fn alvo_ligar(area: &str, raiz: &str) -> Value {
    json!({ "no": NO, "area": area, "raiz_no": raiz, "teto_sessoes": null })
}

async fn put_ligar(a: &Ambiente, tok: &str, area: &str, corpo: &Value) -> Resp {
    pedir(
        a.porta,
        "PUT",
        &format!("/api/v1/nos/{NO}/areas/{area}"),
        &cab(tok),
        Some(&corpo.to_string()),
    )
    .await
}

async fn vinculos(a: &Ambiente) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM nos_areas WHERE no_id = ?1")
        .bind(NO)
        .fetch_one(a.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

#[tokio::test]
async fn ligar_no_area_tabela_de_recusas_e_dono_com_nivel3() {
    let a = subir_d3().await;
    let raiz = "/srv/areas/trabalho";

    // (pessoa, área, corpo, status, código): todas antes de qualquer prova; nada gravado.
    let casos: Vec<(&str, &str, Value, u16, &str)> = vec![
        // Autorizado do nó não liga.
        (
            TOK_ANA,
            "trabalho",
            json!({ "raiz_no": raiz }),
            403,
            "no_area.so_dono",
        ),
        // Quem não tem relação com o nó leva o mesmo 403 (sem oráculo).
        (
            TOK_BOB,
            "trabalho",
            json!({ "raiz_no": raiz }),
            403,
            "no_area.so_dono",
        ),
        // Dono sem prova de Nível 3.
        (
            TOK_ADM,
            "trabalho",
            json!({ "raiz_no": raiz }),
            403,
            "auth.nivel3_obrigatorio",
        ),
        // Área em que o dono não entra (`fin` é só da `ana`).
        (
            TOK_ADM,
            "fin",
            json!({ "raiz_no": "/srv/areas/fin" }),
            403,
            "acesso.proibido",
        ),
        // Corpo fora do esquema.
        (
            TOK_ADM,
            "trabalho",
            json!({ "raiz_no": raiz, "ligado_por": "ana" }),
            400,
            "pedido.invalido",
        ),
        (
            TOK_ADM,
            "trabalho",
            json!({ "raiz_no": "areas/trabalho" }),
            400,
            "pedido.invalido",
        ),
        (
            TOK_ADM,
            "trabalho",
            json!({ "raiz_no": "/srv/../etc" }),
            400,
            "pedido.invalido",
        ),
        (
            TOK_ADM,
            "trabalho",
            json!({ "raiz_no": raiz, "teto_sessoes": 0 }),
            400,
            "pedido.invalido",
        ),
        (
            TOK_ADM,
            "Trabalho!",
            json!({ "raiz_no": raiz }),
            400,
            "pedido.invalido",
        ),
    ];
    for (tok, area, corpo, status, codigo) in &casos {
        let r = put_ligar(&a, tok, area, corpo).await;
        assert_eq!(r.status, *status, "{area} {corpo}: {}", txt(&r));
        assert_eq!(r.codigo(), *codigo, "{area} {corpo}: {}", txt(&r));
    }
    assert_eq!(vinculos(&a).await, 0, "nenhuma recusa grava");

    // Área de outra pessoa com prova válida para ela: recusada antes da prova, que não queima.
    let d_fin = provar(&a, LIGAR, &alvo_ligar("fin", "/srv/areas/fin")).await;
    let r = put_ligar(
        &a,
        TOK_ADM,
        "fin",
        &json!({ "raiz_no": "/srv/areas/fin", "desafio_id": d_fin.id }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(r.codigo(), "acesso.proibido");

    // Prova de OUTRO alvo (outra raiz) não serve.
    let d_outra = provar(&a, LIGAR, &alvo_ligar("trabalho", "/outra/raiz")).await;
    let r = put_ligar(
        &a,
        TOK_ADM,
        "trabalho",
        &json!({ "raiz_no": raiz, "desafio_id": d_outra.id }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    assert_eq!(vinculos(&a).await, 0);

    // Dono com Nível 3 do alvo certo liga.
    let d = provar(&a, LIGAR, &alvo_ligar("trabalho", raiz)).await;
    let r = put_ligar(
        &a,
        TOK_ADM,
        "trabalho",
        &json!({ "raiz_no": raiz, "desafio_id": d.id }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    assert_eq!(r.json()["raiz_no"], raiz);
    assert_eq!(vinculos(&a).await, 1);

    // A mesma prova não serve duas vezes.
    let r = put_ligar(
        &a,
        TOK_ADM,
        "trabalho",
        &json!({ "raiz_no": raiz, "desafio_id": d.id }),
    )
    .await;
    assert_eq!(r.status, 403, "reuso: {}", txt(&r));

    // Dono e autorizado veem o vínculo; quem não tem relação com o nó, não.
    for tok in [TOK_ADM, TOK_ANA] {
        let r = pedir(
            a.porta,
            "GET",
            &format!("/api/v1/nos/{NO}/areas"),
            &[bearer(tok)],
            None,
        )
        .await;
        assert_eq!(r.status, 200, "{}", txt(&r));
        assert_eq!(r.json()["areas"][0]["area"], "trabalho");
    }
    let r = pedir(
        a.porta,
        "GET",
        &format!("/api/v1/nos/{NO}/areas"),
        &[bearer(TOK_BOB)],
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", txt(&r));

    // Desligar: autorizado não desliga; dono sem prova não desliga; dono com prova desliga.
    let caminho = format!("/api/v1/nos/{NO}/areas/trabalho");
    let r = pedir(a.porta, "DELETE", &caminho, &cab(TOK_ANA), Some("{}")).await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (403, "no_area.so_dono"),
        "{}",
        txt(&r)
    );
    let r = pedir(a.porta, "DELETE", &caminho, &cab(TOK_ADM), Some("{}")).await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (403, "auth.nivel3_obrigatorio"),
        "{}",
        txt(&r)
    );
    assert_eq!(vinculos(&a).await, 1);
    let d = provar(&a, DESLIGAR, &json!({ "no": NO, "area": "trabalho" })).await;
    let r = pedir(
        a.porta,
        "DELETE",
        &caminho,
        &cab(TOK_ADM),
        Some(&json!({ "desafio_id": d.id }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    assert_eq!(r.json()["desligado"], true);
    assert_eq!(vinculos(&a).await, 0);
}

#[tokio::test]
async fn mutacao_sem_cabecalho_de_acao_e_recusada() {
    let a = subir_d3().await;
    let r = pedir(
        a.porta,
        "PUT",
        &format!("/api/v1/nos/{NO}/areas/trabalho"),
        &[bearer(TOK_ADM), origem()],
        Some(r#"{"raiz_no":"/srv/areas/trabalho"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "{}", txt(&r));
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/distribuicao/preferencias/trabalho",
        &[bearer(TOK_ADM), origem()],
        Some(r#"{"modo":"auto"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "{}", txt(&r));
}

#[tokio::test]
async fn preferencia_onde_roda_so_com_no_ligado_e_utilizavel() {
    let a = subir_d3().await;
    let pref = "/api/v1/distribuicao/preferencias/trabalho";

    // Sem linha: padrão automático.
    let r = pedir(a.porta, "GET", pref, &[bearer(TOK_ADM)], None).await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    assert_eq!(
        (r.json()["modo"].clone(), r.json()["padrao"].clone()),
        (json!("auto"), json!(true))
    );

    // Nó ainda não ligado à área: recusado pelo gatilho da 068.
    let fixo = json!({ "modo": "fixo", "no_fixo": NO }).to_string();
    let r = pedir(a.porta, "PUT", pref, &cab(TOK_ADM), Some(&fixo)).await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (422, "distribuicao.no_invalido"),
        "{}",
        txt(&r)
    );

    // Liga (dono, Nível 3) e a preferência passa.
    let raiz = "/srv/areas/trabalho";
    let d = provar(&a, LIGAR, &alvo_ligar("trabalho", raiz)).await;
    let r = put_ligar(
        &a,
        TOK_ADM,
        "trabalho",
        &json!({ "raiz_no": raiz, "desafio_id": d.id }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    let r = pedir(a.porta, "PUT", pref, &cab(TOK_ADM), Some(&fixo)).await;
    assert_eq!(r.status, 200, "{}", txt(&r));
    let r = pedir(a.porta, "GET", pref, &[bearer(TOK_ADM)], None).await;
    assert_eq!(r.json()["no_fixo"], NO);
    assert_eq!(r.json()["padrao"], false);

    // Quem não pode usar o nó não o fixa; corpo fora do esquema dá 400; área alheia, 403.
    let r = pedir(a.porta, "PUT", pref, &cab(TOK_BOB), Some(&fixo)).await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (422, "distribuicao.no_invalido"),
        "{}",
        txt(&r)
    );
    for corpo in [
        json!({ "modo": "auto", "no_fixo": NO }),
        json!({ "modo": "fixo" }),
        json!({ "modo": "auto", "pessoa": "ana" }),
        json!({ "modo": "qualquer" }),
    ] {
        let r = pedir(
            a.porta,
            "PUT",
            pref,
            &cab(TOK_ADM),
            Some(&corpo.to_string()),
        )
        .await;
        assert_eq!(r.status, 400, "{corpo}: {}", txt(&r));
    }
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/distribuicao/preferencias/fin",
        &cab(TOK_ADM),
        Some(r#"{"modo":"auto"}"#),
    )
    .await;
    assert_eq!(
        (r.status, r.codigo().as_str()),
        (403, "acesso.proibido"),
        "{}",
        txt(&r)
    );
    let r = pedir(
        a.porta,
        "GET",
        "/api/v1/distribuicao/preferencias/fin",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", txt(&r));
}
