//!   item 2: `POST /api/v1/script/texto`, texto por modelo sem ferramenta para script
//! da agenda, autenticado pelo token da execução (`script_texto`).
//!
//! Cobre: token vivo responde pelo executor do revisor, na conta pessoal do dono do item (a de
//! outra pessoa nunca entra); sem token, token errado, token de execução que já terminou e pedido
//! pelo soquete da borda dão `401`; corpo fora do esquema dá `400`; sem conta que sirva,
//! `503 texto.sem_conta` com o motivo de cada conta ao alcance; teto de tokens, `422`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::{Arc, Mutex};

use i2_comum::{bearer, pedir, pedir_proxy, subir};
use serde_json::json;
use servico::c4_plugins::revisao::{
    DescricaoConta, FalhaMotorRevisor, FuturoMotorRevisor, MotorRevisor, PedidoMotorRevisor,
    RespostaMotorRevisor, registrar_motor_revisor,
};
use servico::util;

const ROTA: &str = "/api/v1/script/texto";

#[derive(Clone, Copy)]
enum Modo {
    Serve,
    SemModoSeguro,
    TetoCusto,
}

struct MotorFalso {
    modo: Modo,
    pedidos: Arc<Mutex<Vec<PedidoMotorRevisor>>>,
}

fn descricao() -> DescricaoConta {
    DescricaoConta {
        rotulo: "Claude do time".to_owned(),
        provedor: "Anthropic".to_owned(),
        modelo: "claude-opus-5-5".to_owned(),
        local: false,
    }
}

/// Só a conta pessoal da ana serve (nos modos que servem).
const CONTA_QUE_SERVE: &str = "ct_ana_texto";

impl MotorRevisor for MotorFalso {
    fn descrever(&self, _agente: &str, conta: &str) -> Option<DescricaoConta> {
        (matches!(self.modo, Modo::Serve | Modo::TetoCusto) && conta == CONTA_QUE_SERVE)
            .then(descricao)
    }

    fn motivo_indisponivel(&self, agente: &str, _conta: &str) -> Option<&'static str> {
        Some(if agente == "claude" {
            "versao_nao_provada"
        } else {
            "revisor_sem_modo_seguro"
        })
    }

    fn revisar(&self, p: PedidoMotorRevisor) -> FuturoMotorRevisor {
        let texto = format!("resposta: {}", p.texto);
        self.pedidos.lock().unwrap().push(p);
        let modo = self.modo;
        Box::pin(async move {
            match modo {
                Modo::TetoCusto => Err(FalhaMotorRevisor::TetoCusto),
                Modo::SemModoSeguro => Err(FalhaMotorRevisor::Indisponivel),
                Modo::Serve => Ok(RespostaMotorRevisor {
                    texto,
                    tokens_entrada: 12,
                    tokens_saida: 3,
                }),
            }
        })
    }
}

/// Contas: a pessoal da ana e a do bob (claude) e uma de time de todos (codex).
async fn contas(amb: &i2_comum::Ambiente) {
    let agora = util::agora_unix();
    let pool = amb.nucleo.pool_nucleo();
    for (pessoa, nome) in [("ana", "Ana"), ("bob", "Bob")] {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, criado_em, atualizado_em) \
             VALUES (?1, ?4, ?2, 'usuario', 'completo', 'oidc', 'ativa', ?3, ?3) \
             ON CONFLICT(pessoa) DO NOTHING",
        )
        .bind(pessoa)
        .bind(nome)
        .bind(agora)
        .bind(format!("{pessoa}@exemplo.invalid"))
        .execute(pool)
        .await
        .unwrap();
    }
    for (conta, escopo, dono, provedor, apelido, quem_usa) in [
        (
            CONTA_QUE_SERVE,
            "pessoal",
            Some("ana"),
            "claude",
            "Ana texto",
            "dono",
        ),
        (
            "ct_bob_texto",
            "pessoal",
            Some("bob"),
            "claude",
            "Bob texto",
            "dono",
        ),
        (
            "ct_time_codex",
            "time",
            None,
            "codex",
            "Time codex",
            "todos",
        ),
    ] {
        let hash = util::sha256_hex(format!("teste.conta\0{conta}").as_bytes());
        // Conta de time com login pede o risco aceito (CHECK da 050).
        let (risco_por, risco_em, risco_versao) = if escopo == "time" {
            (Some("adm"), Some(agora), "v1")
        } else {
            (None, None, "")
        };
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES (?1, ?2, ?3, ?4, 'login_assinatura', ?5, ?6, \
                     'ativa', 0, 'ativa', '', 'vigente', ?9, ?10, ?11, 'a•••@exemplo.com', 'adm', \
                     'admin_nivel3', ?7, 'etag-12345678', ?8, ?8, ?8)",
        )
        .bind(conta)
        .bind(escopo)
        .bind(dono)
        .bind(provedor)
        .bind(apelido)
        .bind(quem_usa)
        .bind(&hash)
        .bind(agora)
        .bind(risco_por)
        .bind(risco_em)
        .bind(risco_versao)
        .execute(pool)
        .await
        .unwrap();
    }
}

fn ligar(amb: &i2_comum::Ambiente, modo: Modo) -> Arc<Mutex<Vec<PedidoMotorRevisor>>> {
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

#[tokio::test]
async fn texto_para_script_so_com_token_vivo_por_loopback() {
    let amb = subir().await;
    contas(&amb).await;
    let pedidos = ligar(&amb, Modo::Serve);
    let l = servico::script_texto::emitir(&amb.nucleo.pasta_dados, "exec-t1", "item-t1", "ana")
        .expect("token da execução");
    let corpo = json!({ "pedido": "diga oi", "prazo_s": 60 }).to_string();

    // Caminho feliz: a conta que serve, com o modelo dela, e os tetos fixos.
    let r = pedir(amb.porta, "POST", ROTA, &[bearer(l.token())], Some(&corpo)).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let v = r.json();
    assert_eq!(v["texto"], "resposta: diga oi");
    assert_eq!(v["agente"], "claude");
    assert_eq!(
        v["conta"], "Claude do time",
        "o rótulo que o motor dá à conta"
    );
    assert_eq!(v["modelo"], "claude-opus-5-5");
    assert_eq!(v["tokens_entrada"], 12);
    assert_eq!(v["tokens_saida"], 3);
    {
        let p = pedidos.lock().unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].conta, CONTA_QUE_SERVE);
        assert_eq!(p[0].modelo, "claude-opus-5-5");
        assert_eq!(
            p[0].teto_tokens_entrada,
            servico::script_texto::TETO_TOKENS_ENTRADA
        );
    }

    // Sem token, token de outro formato, token errado: 401, e o motor não é chamado.
    for cab in [
        vec![],
        vec![bearer("mst_qualquer")],
        vec![bearer("ntx_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")],
    ] {
        let r = pedir(amb.porta, "POST", ROTA, &cab, Some(&corpo)).await;
        assert_eq!(r.status, 401, "{}", String::from_utf8_lossy(&r.corpo));
        assert_eq!(r.codigo(), "acesso.nao_autenticado");
    }
    // Pelo soquete da borda (o par de lá também é loopback): 401.
    let r = pedir_proxy(&amb, "POST", ROTA, &[bearer(l.token())], Some(&corpo)).await;
    assert_eq!(r.status, 401, "{}", String::from_utf8_lossy(&r.corpo));

    // Corpo fora do esquema.
    for ruim in [
        json!({ "pedido": "" }),
        json!({ "pedido": "x", "prazo_s": 5 }),
        json!({ "pedido": "x", "modelo": "outro" }),
        json!({ "texto": "x" }),
    ] {
        let r = pedir(
            amb.porta,
            "POST",
            ROTA,
            &[bearer(l.token())],
            Some(&ruim.to_string()),
        )
        .await;
        assert_eq!(
            r.status,
            400,
            "{ruim}: {}",
            String::from_utf8_lossy(&r.corpo)
        );
    }
    assert_eq!(
        pedidos.lock().unwrap().len(),
        1,
        "só o pedido válido chegou ao motor"
    );

    // A execução terminou: o mesmo token não vale mais.
    let token = l.token().to_owned();
    drop(l);
    let r = pedir(amb.porta, "POST", ROTA, &[bearer(&token)], Some(&corpo)).await;
    assert_eq!(r.status, 401, "{}", String::from_utf8_lossy(&r.corpo));
}

#[tokio::test]
async fn texto_para_script_sem_conta_e_teto_de_custo() {
    let amb = subir().await;
    contas(&amb).await;
    let corpo = json!({ "pedido": "diga oi" }).to_string();

    // Script do bob: a conta da ana (a única que serve) não está ao alcance dele.
    ligar(&amb, Modo::Serve);
    let lb =
        servico::script_texto::emitir(&amb.nucleo.pasta_dados, "exec-b", "item-b", "bob").unwrap();
    let r = pedir(amb.porta, "POST", ROTA, &[bearer(lb.token())], Some(&corpo)).await;
    assert_eq!(r.status, 503, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(
        r.json()["erro"]["detalhes"]["contas"],
        json!([
            { "agente": "claude", "conta": "Bob texto", "motivo": "versao_nao_provada" },
            { "agente": "codex", "conta": "Time codex", "motivo": "revisor_sem_modo_seguro" },
        ])
    );

    // Nenhuma conta serve (a CLI ainda sem prova): o motivo de cada conta da ana.
    ligar(&amb, Modo::SemModoSeguro);
    let l = servico::script_texto::emitir(&amb.nucleo.pasta_dados, "exec-t2", "item-t2", "ana")
        .unwrap();
    let r = pedir(amb.porta, "POST", ROTA, &[bearer(l.token())], Some(&corpo)).await;
    assert_eq!(r.status, 503, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.codigo(), "texto.sem_conta");
    let contas = r.json()["erro"]["detalhes"]["contas"].clone();
    assert_eq!(
        contas,
        json!([
            { "agente": "claude", "conta": "Ana texto", "motivo": "versao_nao_provada" },
            { "agente": "codex", "conta": "Time codex", "motivo": "revisor_sem_modo_seguro" },
        ])
    );

    ligar(&amb, Modo::TetoCusto);
    let r = pedir(amb.porta, "POST", ROTA, &[bearer(l.token())], Some(&corpo)).await;
    assert_eq!(r.status, 422, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.codigo(), "texto.teto_custo");
}

struct MotorFailover {
    falha_em: std::collections::HashSet<String>,
    chamadas: Arc<Mutex<Vec<String>>>,
}

impl MotorRevisor for MotorFailover {
    fn descrever(&self, agente: &str, conta: &str) -> Option<DescricaoConta> {
        (agente == "claude").then(|| DescricaoConta {
            rotulo: format!("Conta {conta}"),
            provedor: "Anthropic".to_owned(),
            modelo: "claude-opus-5-5".to_owned(),
            local: false,
        })
    }

    fn motivo_indisponivel(&self, _agente: &str, _conta: &str) -> Option<&'static str> {
        Some("revisor_sem_modo_seguro")
    }

    fn revisar(&self, p: PedidoMotorRevisor) -> FuturoMotorRevisor {
        self.chamadas.lock().unwrap().push(p.conta.clone());
        let falhar = self.falha_em.contains(&p.conta);
        let conta = p.conta;
        Box::pin(async move {
            if falhar {
                Err(FalhaMotorRevisor::Indisponivel)
            } else {
                Ok(RespostaMotorRevisor {
                    texto: format!("ok:{conta}"),
                    tokens_entrada: 10,
                    tokens_saida: 2,
                })
            }
        })
    }
}

#[tokio::test]
async fn texto_para_script_pula_conta_limitada_e_faz_failover_entre_contas() {
    let amb = subir().await;
    contas(&amb).await;
    let agora = util::agora_unix();
    let pool = amb.nucleo.pool_nucleo();

    // Segunda conta Claude pessoal da ana (`ct_ana_texto` < `ct_ana_texto_2` na ordenação por id).
    let conta2 = "ct_ana_texto_2";
    let hash2 = util::sha256_hex(format!("teste.conta\0{conta2}").as_bytes());
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES (?1, 'pessoal', 'ana', 'claude', 'login_assinatura', 'Ana texto 2', 'dono', \
                 'ativa', 0, 'ativa', '', 'vigente', NULL, NULL, '', 'b•••@exemplo.com', 'adm', \
                 'admin_nivel3', ?2, 'etag-22345678', ?3, ?3, ?3)",
    )
    .bind(conta2)
    .bind(&hash2)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // Marca a 1ª conta (`ct_ana_texto`) como limitada semanalmente no banco de cotas.
    sqlx::query(
        "INSERT INTO agentes_cotas_estado \
         (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, apelido_conta, \
          estado_conta, estado_grupo, uso_5h_pct, uso_semanal_pct, volta_semanal_em, \
          volta_efetiva_em, ultimo_erro_codigo, medido_em, atualizado_em, fonte_ultima_marca) \
         VALUES ('pessoal', 'ana', 'claude', ?1, 'padrao', 'Ana texto', \
                 'ativa', 'limitado_semanal', 100.0, 100.0, ?2, ?2, 'limitado_semanal', \
                 ?3, ?3, 'leitura_uso')",
    )
    .bind(CONTA_QUE_SERVE)
    .bind(agora + 3_600)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let chamadas = Arc::new(Mutex::new(Vec::new()));
    registrar_motor_revisor(
        &amb.nucleo.pasta_dados,
        Arc::new(MotorFailover {
            falha_em: std::collections::HashSet::new(),
            chamadas: chamadas.clone(),
        }),
    );

    let l = servico::script_texto::emitir(&amb.nucleo.pasta_dados, "exec-f1", "item-f1", "ana")
        .unwrap();
    let corpo = json!({ "pedido": "ola" }).to_string();

    // 1. Pula `ct_ana_texto` (limitada) sem chamá-la e usa `ct_ana_texto_2`.
    let r1 = pedir(amb.porta, "POST", ROTA, &[bearer(l.token())], Some(&corpo)).await;
    assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.corpo));
    assert_eq!(r1.json()["texto"], format!("ok:{conta2}"));
    assert_eq!(*chamadas.lock().unwrap(), vec![conta2.to_owned()]);

    // 2. Quando todas as contas Claude estão limitadas, devolve 503 com `cota_limitada`.
    sqlx::query(
        "INSERT INTO agentes_cotas_estado \
         (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, apelido_conta, \
          estado_conta, estado_grupo, uso_5h_pct, volta_5h_em, volta_efetiva_em, \
          ultimo_erro_codigo, medido_em, atualizado_em, fonte_ultima_marca) \
         VALUES ('pessoal', 'ana', 'claude', ?1, 'padrao', 'Ana texto 2', \
                 'ativa', 'limitado_5h', 100.0, ?2, ?2, 'limitado_5h', \
                 ?3, ?3, 'erro_turno')",
    )
    .bind(conta2)
    .bind(agora + 1_800)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let r2 = pedir(amb.porta, "POST", ROTA, &[bearer(l.token())], Some(&corpo)).await;
    assert_eq!(r2.status, 503, "{}", String::from_utf8_lossy(&r2.corpo));
    assert_eq!(r2.codigo(), "texto.sem_conta");
    let contas_motivos = r2.json()["erro"]["detalhes"]["contas"].clone();
    assert_eq!(
        contas_motivos,
        json!([
            { "agente": "claude", "conta": "Ana texto", "motivo": "cota_limitada" },
            { "agente": "claude", "conta": "Ana texto 2", "motivo": "cota_limitada" },
            { "agente": "codex", "conta": "Time codex", "motivo": "revisor_sem_modo_seguro" },
        ])
    );

    // 3. Ambas com limite expirado/livre, mas a 1ª falha em runtime (`Indisponivel`):
    //    faz failover automático para a 2ª conta e responde 200.
    sqlx::query("UPDATE agentes_cotas_estado SET volta_efetiva_em = ?1")
        .bind(agora - 10)
        .execute(pool)
        .await
        .unwrap();

    let chamadas2 = Arc::new(Mutex::new(Vec::new()));
    let mut falha_em = std::collections::HashSet::new();
    falha_em.insert(CONTA_QUE_SERVE.to_owned());
    registrar_motor_revisor(
        &amb.nucleo.pasta_dados,
        Arc::new(MotorFailover {
            falha_em,
            chamadas: chamadas2.clone(),
        }),
    );

    let r3 = pedir(amb.porta, "POST", ROTA, &[bearer(l.token())], Some(&corpo)).await;
    assert_eq!(r3.status, 200, "{}", String::from_utf8_lossy(&r3.corpo));
    assert_eq!(r3.json()["texto"], format!("ok:{conta2}"));
    assert_eq!(
        *chamadas2.lock().unwrap(),
        vec![CONTA_QUE_SERVE.to_owned(), conta2.to_owned()]
    );
}
