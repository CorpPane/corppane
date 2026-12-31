//! Testes de integração do roteador externo de IA (`POST /api/v1/roteador/texto`) e gestão de
//! tokens `cp_rot_<64 hex>` (`/api/v1/roteador/tokens`, `/api/v1/roteador/tokens/{id}/revogar`).

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::{Arc, Mutex};

use i2_comum::{TOK_ANA, acao, bearer, origem, pedir, subir};
use serde_json::{Value, json};
use servico::c4_plugins::revisao::{
    DescricaoConta, FuturoMotorRevisor, MotorRevisor, PedidoMotorRevisor, RespostaMotorRevisor,
    registrar_motor_revisor,
};
use servico::util;

const CONTA_CLAUDE: &str = "ct_ana_roteador_ext";
const PNG_1X1_B64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

struct MotorFalso {
    aceita_img: bool,
    entregar_img_divergente: bool,
    pedidos: Arc<Mutex<Vec<PedidoMotorRevisor>>>,
}

impl MotorRevisor for MotorFalso {
    fn descrever(&self, _agente: &str, conta: &str) -> Option<DescricaoConta> {
        (conta == CONTA_CLAUDE).then(|| DescricaoConta {
            rotulo: "Claude Max Ana".to_owned(),
            provedor: "Anthropic".to_owned(),
            modelo: "claude-opus-5-5".to_owned(),
            local: false,
        })
    }

    fn aceita_imagem(&self, _agente: &str, _conta: &str) -> bool {
        self.aceita_img
    }

    fn motivo_indisponivel(&self, _agente: &str, _conta: &str) -> Option<&'static str> {
        Some("indisponivel")
    }

    fn revisar(&self, p: PedidoMotorRevisor) -> FuturoMotorRevisor {
        let qtd_img = if self.entregar_img_divergente {
            0
        } else {
            p.imagens.len()
        };
        let resposta = format!(r#"{{"decisao":"aprovar","motivo":"eco:{}"}}"#, p.texto.len());
        self.pedidos.lock().unwrap().push(p);
        Box::pin(async move {
            Ok(RespostaMotorRevisor {
                texto: resposta,
                tokens_entrada: 90,
                tokens_saida: 18,
                imagens_entregues: qtd_img,
            })
        })
    }
}

async fn inserir_conta_claude_ana(amb: &i2_comum::Ambiente) {
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_contas \
         (id, escopo, dono_pessoa, provedor, tipo_credencial, apelido, estado, \
          prioridade, quem_usa, criado_em, atualizado_em) \
         VALUES (?1, 'pessoal', 'ana', 'claude', 'login_no_agente', 'Claude Max Ana', \
                 'ativa', 10, 'dono', ?2, ?2)",
    )
    .bind(CONTA_CLAUDE)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
}

#[tokio::test]
async fn ciclo_completo_token_roteador_externo_texto_imagens_e_revogacao() {
    let amb = subir().await;
    inserir_conta_claude_ana(&amb).await;
    let pedidos = Arc::new(Mutex::new(Vec::new()));
    registrar_motor_revisor(
        &amb.nucleo,
        Arc::new(MotorFalso {
            aceita_img: true,
            entregar_img_divergente: false,
            pedidos: Arc::clone(&pedidos),
        }),
    );

    // 1. Sem login, listar/criar tokens devolve 401.
    let r_unauth = pedir(&amb, "GET", "/api/v1/roteador/tokens", &[], b"").await;
    assert_eq!(r_unauth.status, 401);

    // 2. Criar token sem permissão de imagem (somente texto).
    let cab_ana = [bearer(TOK_ANA), origem(), acao()];
    let r_criar_txt = pedir(
        &amb,
        "POST",
        "/api/v1/roteador/tokens",
        &cab_ana,
        json!({
            "nome": "so-texto",
            "permite_imagens": false,
            "max_concorrencia": 2,
            "max_chamadas_hora": 30,
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(r_criar_txt.status, 201, "{}", r_criar_txt.corpo);
    let body_txt: Value = serde_json::from_str(&r_criar_txt.corpo).unwrap();
    let tok_txt = body_txt["token"].as_str().unwrap().to_owned();
    let tok_txt_id = body_txt["registro"]["id"].as_str().unwrap().to_owned();
    assert!(tok_txt.starts_with("cp_rot_"));
    assert_eq!(tok_txt.len(), 7 + 64);

    // 3. Token sem `permite_imagens` consegue chamar texto puro.
    let cab_rot_txt = [bearer(&tok_txt)];
    let r_ok_txt = pedir(
        &amb,
        "POST",
        "/api/v1/roteador/texto",
        &cab_rot_txt,
        json!({
            "pedido": "classifique este cadastro",
            "prazo_s": 30,
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(r_ok_txt.status, 200, "{}", r_ok_txt.corpo);
    let ok_txt: Value = serde_json::from_str(&r_ok_txt.corpo).unwrap();
    assert_eq!(ok_txt["ok"], true);
    assert_eq!(ok_txt["cliente"], "so-texto");
    assert_eq!(ok_txt["imagens_entregues"], 0);

    // 4. Token sem `permite_imagens` enviando imagem é barrado com 403.
    let r_neg_img = pedir(
        &amb,
        "POST",
        "/api/v1/roteador/texto",
        &cab_rot_txt,
        json!({
            "pedido": "leia o print",
            "imagens": [{ "mime": "image/png", "dados_b64": PNG_1X1_B64 }],
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(r_neg_img.status, 403, "{}", r_neg_img.corpo);
    assert!(r_neg_img.corpo.contains("roteador.imagens_nao_permitidas"));

    // 5. Criar token com `permite_imagens: true` e chamar com imagem base64.
    let r_criar_img = pedir(
        &amb,
        "POST",
        "/api/v1/roteador/tokens",
        &cab_ana,
        json!({
            "nome": "diretorios-moderacao",
            "permite_imagens": true,
            "max_concorrencia": 3,
            "max_chamadas_hora": 120,
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(r_criar_img.status, 201, "{}", r_criar_img.corpo);
    let body_img: Value = serde_json::from_str(&r_criar_img.corpo).unwrap();
    let tok_img = body_img["token"].as_str().unwrap().to_owned();

    let cab_rot_img = [bearer(&tok_img)];
    let r_ok_img = pedir(
        &amb,
        "POST",
        "/api/v1/roteador/texto",
        &cab_rot_img,
        json!({
            "pedido": "analise a imagem do saas",
            "prazo_s": 30,
            "imagens": [{ "mime": "image/png", "dados_b64": PNG_1X1_B64 }],
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(r_ok_img.status, 200, "{}", r_ok_img.corpo);
    let ok_img: Value = serde_json::from_str(&r_ok_img.corpo).unwrap();
    assert_eq!(ok_img["ok"], true);
    assert_eq!(ok_img["cliente"], "diretorios-moderacao");
    assert_eq!(ok_img["imagens_entregues"], 1);
    assert_eq!(pedidos.lock().unwrap().len(), 2);
    assert_eq!(pedidos.lock().unwrap()[1].imagens.len(), 1);

    // 6. Listar tokens mostra os dois metadados sem expor hash nem segredo.
    let r_list = pedir(&amb, "GET", "/api/v1/roteador/tokens", &[bearer(TOK_ANA)], b"").await;
    assert_eq!(r_list.status, 200, "{}", r_list.corpo);
    assert!(!r_list.corpo.contains(&tok_txt));
    assert!(!r_list.corpo.contains(&tok_img));
    let list_json: Value = serde_json::from_str(&r_list.corpo).unwrap();
    assert_eq!(list_json["tokens"].as_array().unwrap().len(), 2);

    // 7. Revogar token e provar que passa a responder 401 imediatamente.
    let r_rev = pedir(
        &amb,
        "POST",
        &format!("/api/v1/roteador/tokens/{tok_txt_id}/revogar"),
        &cab_ana,
        b"{}",
    )
    .await;
    assert_eq!(r_rev.status, 200, "{}", r_rev.corpo);
    let r_pos_rev = pedir(
        &amb,
        "POST",
        "/api/v1/roteador/texto",
        &cab_rot_txt,
        json!({ "pedido": "depois de revogar" })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(r_pos_rev.status, 401, "{}", r_pos_rev.corpo);

    // 8. Token malformado ou ausente -> 401.
    let r_sem_tok = pedir(
        &amb,
        "POST",
        "/api/v1/roteador/texto",
        &[],
        json!({ "pedido": "oi" }).to_string().as_bytes(),
    )
    .await;
    assert_eq!(r_sem_tok.status, 401);
}
