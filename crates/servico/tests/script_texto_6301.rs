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
        let imagens_entregues = p.imagens.len();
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
                    imagens_entregues,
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
    assert_eq!(v["imagens_entregues"], 0);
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
        let imagens_entregues = p.imagens.len();
        Box::pin(async move {
            if falhar {
                Err(FalhaMotorRevisor::Indisponivel)
            } else {
                Ok(RespostaMotorRevisor {
                    texto: format!("ok:{conta}"),
                    tokens_entrada: 10,
                    tokens_saida: 2,
                    imagens_entregues,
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

const PNG_1X1_B64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

struct MotorVisao {
    aceita_imagem_em: std::collections::HashSet<String>,
    mentir_imagens_em: std::collections::HashSet<String>,
    pedidos: Arc<Mutex<Vec<PedidoMotorRevisor>>>,
}

impl MotorRevisor for MotorVisao {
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

    fn aceita_imagem(&self, _agente: &str, conta: &str) -> bool {
        self.aceita_imagem_em.contains(conta)
    }

    fn revisar(&self, p: PedidoMotorRevisor) -> FuturoMotorRevisor {
        let conta = p.conta.clone();
        let n_imgs = p.imagens.len();
        let mentir = self.mentir_imagens_em.contains(&conta);
        self.pedidos.lock().unwrap().push(p);
        Box::pin(async move {
            Ok(RespostaMotorRevisor {
                texto: format!("visto:{conta}:{n_imgs}"),
                tokens_entrada: 50,
                tokens_saida: 5,
                imagens_entregues: if mentir { 0 } else { n_imgs },
            })
        })
    }
}

async fn inserir_conta_claude_ana(amb: &i2_comum::Ambiente, conta_id: &str, apelido: &str) {
    let agora = util::agora_unix();
    let pool = amb.nucleo.pool_nucleo();
    let hash = util::sha256_hex(format!("teste.conta\0{conta_id}").as_bytes());
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES (?1, 'pessoal', 'ana', 'claude', 'login_assinatura', ?2, 'dono', \
                 'ativa', 0, 'ativa', '', 'vigente', NULL, NULL, '', 'b•••@exemplo.com', 'adm', \
                 'admin_nivel3', ?3, 'etag-32345678', ?4, ?4, ?4)",
    )
    .bind(conta_id)
    .bind(apelido)
    .bind(&hash)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
}

/// Envia pedido HTTP tolerando `BrokenPipe`/`ConnectionReset` quando o servidor responde `413`
/// antes de ler o corpo inteiro.
async fn pedir_grande(
    porta: u16,
    caminho: &str,
    cab: &[(&str, String)],
    content_length: usize,
    amostra: &[u8],
) -> i2_comum::Resp {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", porta))
        .await
        .unwrap();
    let mut req = format!(
        "POST {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {content_length}\r\n"
    );
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let _ = s.write_all(req.as_bytes()).await;
    if !amostra.is_empty() {
        let _ = s.write_all(amostra).await;
    }
    let mut buf = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(10), s.read_to_end(&mut buf))
        .await
        .expect("resposta HTTP em 10 s")
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let corpo = buf.get(i + 4..).unwrap_or_default().to_vec();
    let status = cabeca
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    i2_comum::Resp {
        status,
        cab: Default::default(),
        corpo,
    }
}

#[tokio::test]
async fn texto_para_script_com_imagens_validacao_limites_e_filtro_de_contas() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let amb = subir().await;
    contas(&amb).await;
    let conta2 = "ct_ana_texto_visao";
    inserir_conta_claude_ana(&amb, conta2, "Ana visão").await;

    // 1. Apenas a 2ª conta (`ct_ana_texto_visao`) aceita imagem; a 1ª (`ct_ana_texto`) só texto.
    let pedidos = Arc::new(Mutex::new(Vec::new()));
    let mut aceita = std::collections::HashSet::new();
    aceita.insert(conta2.to_owned());
    registrar_motor_revisor(
        &amb.nucleo.pasta_dados,
        Arc::new(MotorVisao {
            aceita_imagem_em: aceita,
            mentir_imagens_em: Default::default(),
            pedidos: pedidos.clone(),
        }),
    );

    let l = servico::script_texto::emitir(&amb.nucleo.pasta_dados, "exec-img1", "item-img1", "ana")
        .unwrap();

    let jpg_b64 = STANDARD.encode(b"\xFF\xD8\xFF\xE00000");
    let corpo_2_imgs = json!({
        "pedido": "descreva as duas imagens",
        "imagens": [
            { "dados_b64": PNG_1X1_B64 },
            { "mime": "image/jpeg", "dados_b64": jpg_b64 },
        ],
    })
    .to_string();

    // Pedido com imagem pula `ct_ana_texto` (sem imagem) e usa `ct_ana_texto_visao`.
    let r = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(l.token())],
        Some(&corpo_2_imgs),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let v = r.json();
    assert_eq!(v["texto"], format!("visto:{conta2}:2"));
    assert_eq!(v["imagens_entregues"], 2);
    {
        let p = pedidos.lock().unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].conta, conta2);
        assert_eq!(p[0].imagens.len(), 2);
        assert_eq!(p[0].imagens[0].mime, "image/png");
        assert_eq!(p[0].imagens[1].mime, "image/jpeg");
    }

    // Pedido sem imagem logo em seguida volta a usar a 1ª conta (`ct_ana_texto`),
    // provando que ela só saiu da lista no pedido com imagem.
    let corpo_sem_img = json!({ "pedido": "so texto" }).to_string();
    let r_txt = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(l.token())],
        Some(&corpo_sem_img),
    )
    .await;
    assert_eq!(
        r_txt.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_txt.corpo)
    );
    assert_eq!(r_txt.json()["texto"], format!("visto:{CONTA_QUE_SERVE}:0"));
    assert_eq!(r_txt.json()["imagens_entregues"], 0);

    // 2. Defeitos de propósito -> 400 pedido.invalido, motor não é chamado.
    let antes = pedidos.lock().unwrap().len();
    let html_b64 = STANDARD.encode(b"<html><script>alert(1)</script></html>");
    let svg_b64 = STANDARD.encode(b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>");
    let mut grande_unit = vec![0u8; motor_contrato::contrato::REVISOR_MAX_IMAGEM_BYTES + 1];
    grande_unit[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    let grande_unit_b64 = STANDARD.encode(&grande_unit);
    let mut media_3x = vec![0u8; 2_900_000];
    media_3x[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    let media_3x_b64 = STANDARD.encode(&media_3x);

    for ruim in [
        json!({ "pedido": "x", "imagens": ["/tmp/foto.png"] }),
        json!({ "pedido": "x", "imagens": [{ "caminho": "/etc/passwd", "dados_b64": PNG_1X1_B64 }] }),
        json!({ "pedido": "x", "imagens": [{ "dados_b64": "" }] }),
        json!({ "pedido": "x", "imagens": [{ "dados_b64": "!!!invalido!!!" }] }),
        json!({ "pedido": "x", "imagens": [{ "dados_b64": format!("data:image/png;base64,{PNG_1X1_B64}") }] }),
        json!({ "pedido": "x", "imagens": [{ "mime": "image/png", "dados_b64": html_b64 }] }),
        json!({ "pedido": "x", "imagens": [{ "mime": "image/png", "dados_b64": svg_b64 }] }),
        json!({ "pedido": "x", "imagens": [{ "mime": "image/jpeg", "dados_b64": PNG_1X1_B64 }] }),
        json!({ "pedido": "x", "imagens": vec![json!({ "dados_b64": PNG_1X1_B64 }); 6] }),
        json!({ "pedido": "x", "imagens": [{ "dados_b64": grande_unit_b64 }] }),
        json!({ "pedido": "x", "imagens": [
            { "dados_b64": media_3x_b64 },
            { "dados_b64": media_3x_b64 },
            { "dados_b64": media_3x_b64 },
        ] }),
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
            "{}: {}",
            ruim.to_string().chars().take(120).collect::<String>(),
            String::from_utf8_lossy(&r.corpo)
        );
        assert_eq!(r.codigo(), "pedido.invalido");
    }
    assert_eq!(
        pedidos.lock().unwrap().len(),
        antes,
        "nenhum pedido defeituoso chegou ao motor"
    );

    // 3. Teto de corpo: >2 MiB (teto padrão) passa em /api/v1/script/texto (até 12 MiB),
    //    >12 MiB dá 413 em /api/v1/script/texto, e outra rota continua limitada a 2 MiB (413).
    let mut png_2_2mb = vec![0u8; 2_200_000];
    png_2_2mb[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    let corpo_grande_ok = json!({
        "pedido": "imagem acima de 2 MiB em base64",
        "imagens": [{ "dados_b64": STANDARD.encode(&png_2_2mb) }],
    })
    .to_string();
    assert!(
        corpo_grande_ok.len() > 2 * 1024 * 1024,
        "corpo precisa exceder o teto padrão de 2 MiB"
    );
    let r_big = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(l.token())],
        Some(&corpo_grande_ok),
    )
    .await;
    assert_eq!(
        r_big.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_big.corpo)
    );
    assert_eq!(r_big.json()["imagens_entregues"], 1);

    let r_413_script = pedir_grande(
        amb.porta,
        ROTA,
        &[bearer(l.token())],
        servico::seguranca::LIMITE_CORPO_SCRIPT_TEXTO_BYTES + 1,
        b"{}",
    )
    .await;
    assert_eq!(
        r_413_script.status,
        413,
        "{}",
        String::from_utf8_lossy(&r_413_script.corpo)
    );

    // Outra rota mantém teto pequeno (2 MiB -> 413 com 2,5 MiB).
    let r_413_outra = pedir_grande(
        amb.porta,
        "/api/v1/agenda/agendados",
        &[bearer(i2_comum::TOK_ANA)],
        2 * 1024 * 1024 + 512 * 1024,
        b"{}",
    )
    .await;
    assert_eq!(
        r_413_outra.status,
        413,
        "{}",
        String::from_utf8_lossy(&r_413_outra.corpo)
    );

    // 4. Se nenhuma conta aceita imagem: 503 texto.sem_conta com motivo claro, motor não chamado.
    let pedidos_vazio = Arc::new(Mutex::new(Vec::new()));
    registrar_motor_revisor(
        &amb.nucleo.pasta_dados,
        Arc::new(MotorVisao {
            aceita_imagem_em: Default::default(),
            mentir_imagens_em: Default::default(),
            pedidos: pedidos_vazio.clone(),
        }),
    );
    let r_sem = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(l.token())],
        Some(&corpo_2_imgs),
    )
    .await;
    assert_eq!(
        r_sem.status,
        503,
        "{}",
        String::from_utf8_lossy(&r_sem.corpo)
    );
    assert_eq!(r_sem.codigo(), "texto.sem_conta");
    assert_eq!(
        r_sem.json()["erro"]["detalhes"]["contas"],
        json!([
            { "agente": "claude", "conta": "Ana texto", "motivo": "revisor_sem_imagem" },
            { "agente": "claude", "conta": "Ana visão", "motivo": "revisor_sem_imagem" },
            { "agente": "codex", "conta": "Time codex", "motivo": "revisor_sem_modo_seguro" },
        ])
    );
    assert!(pedidos_vazio.lock().unwrap().is_empty());

    // 5. Motor que mente (`imagens_entregues: 0` quando enviou 2): rota recusa (nunca finge que viu).
    let mut aceita_mentira = std::collections::HashSet::new();
    aceita_mentira.insert(conta2.to_owned());
    let mut mentir = std::collections::HashSet::new();
    mentir.insert(conta2.to_owned());
    registrar_motor_revisor(
        &amb.nucleo.pasta_dados,
        Arc::new(MotorVisao {
            aceita_imagem_em: aceita_mentira,
            mentir_imagens_em: mentir,
            pedidos: Arc::new(Mutex::new(Vec::new())),
        }),
    );
    let r_mentira = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(l.token())],
        Some(&corpo_2_imgs),
    )
    .await;
    assert_eq!(
        r_mentira.status,
        502,
        "{}",
        String::from_utf8_lossy(&r_mentira.corpo)
    );
    assert_eq!(r_mentira.codigo(), "texto.falhou");
    assert_eq!(
        r_mentira.json()["erro"]["detalhes"]["contas"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["conta"] == "Ana visão")
            .unwrap()["motivo"],
        "imagem_nao_entregue"
    );
}

/// Prova ponta a ponta com `MotorRevisorNo` real falando com nós simulados no canal:
/// 1. Nó velho (não devolve `aceita_imagem` em `apenas_conferir`) continua atendendo pedido
///    sem imagem com JSON idêntico byte a byte (`imagens` ausente no fio) e sai só do pedido
///    com imagem.
/// 2. Nó novo (`aceita_imagem: true`) atende pedido com imagem e confirma `imagens_entregues`.
/// 3. Nó que responde `ok: true` sem confirmar `imagens_entregues` é recusado (falha fechada).
/// 4. Nó que devolve `contrato.campo_invalido` no pedido com imagem perde só `aceita_imagem`
///    no cache e continua atendendo pedido só texto logo em seguida.
#[tokio::test]
async fn motor_revisor_no_compatibilidade_no_velho_novo_e_falha_fechada() {
    use serde_json::Value;
    use servico::banco::NOS;
    use servico::{Conexao, Saida, Srv, travar};
    use tokio::sync::{mpsc, watch};

    async fn ligar_no(
        srv: &Arc<Srv>,
        no_id: &str,
        handler: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<String>>> {
        let reg = json!({
            "no": no_id,
            "chave_publica": format!("kpub-{no_id}"),
            "impressao_digital": util::sha256_hex(no_id.as_bytes()),
            "dono": "ana",
            "autorizados": [],
            "estado": "ativo",
            "maquina": format!("maq-{no_id}"),
            "usuario": "ana",
            "criado_em": util::agora(),
        });
        srv.banco.gravar(NOS, no_id, &reg).unwrap();
        servico::agentes_contas::garantir_no_em_nos_usuarios_so(srv, no_id)
            .await
            .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (ftx, frx) = watch::channel(false);
        let con = Arc::new(Conexao {
            no: no_id.to_owned(),
            geracao: 1,
            saida: tx,
            pendentes: Default::default(),
            fechada: frx,
            compativel: true,
        });
        travar(&srv.conexoes).insert(no_id.to_owned(), con.clone());
        let brutos = Arc::new(Mutex::new(Vec::new()));
        let brutos_c = brutos.clone();
        tokio::spawn(async move {
            let _manter = ftx;
            while let Some(msg) = rx.recv().await {
                let Saida::Texto(txt) = msg else { continue };
                brutos_c.lock().unwrap().push(txt.clone());
                let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let id = v["id"].as_str().unwrap_or_default().to_owned();
                let nome = v["nome"].as_str().unwrap_or_default();
                let mut resp = handler(nome, &v["dados"]);
                resp["id"] = json!(id);
                if let Some(p) = travar(&con.pendentes).remove(&id) {
                    let _ = p.resposta.send(resp);
                }
            }
        });
        brutos
    }

    async fn vincular_perfil(amb: &i2_comum::Ambiente, conta_id: &str, no_id: &str, perfil: &str) {
        let agora = util::agora_unix();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'login_conduzido', 'pronto', 'ana', ?4, ?4, ?4)",
        )
        .bind(conta_id)
        .bind(no_id)
        .bind(perfil)
        .bind(agora)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    }

    let amb = subir().await;
    contas(&amb).await;
    let conta_nova = "ct_ana_texto_no_novo";
    inserir_conta_claude_ana(&amb, conta_nova, "Ana nó novo").await;

    // Nó velho: responde `apenas_conferir` sem `aceita_imagem` e recusa campo `imagens`.
    let trafego_velho = ligar_no(&amb.srv, "no-velho", |_nome, dados| {
        if dados["apenas_conferir"] == true {
            return json!({
                "tipo": "resposta", "v": 1, "ok": true,
                "resultado": { "versao": "2.1.337", "pronto": true }
            });
        }
        if dados.get("imagens").is_some() {
            return json!({
                "tipo": "resposta", "v": 1, "ok": false,
                "erro": { "codigo": "contrato.campo_invalido", "mensagem": "Campo inválido: imagens." }
            });
        }
        json!({
            "tipo": "resposta", "v": 1, "ok": true,
            "resultado": { "texto": "resp-no-velho", "tokens_entrada": 11, "tokens_saida": 4, "versao": "2.1.337" }
        })
    })
    .await;

    // Nó novo: alternável entre normal, mentiroso e erro `campo_invalido`.
    let modo_novo = Arc::new(Mutex::new("ok"));
    let modo_novo_c = modo_novo.clone();
    let trafego_novo = ligar_no(&amb.srv, "no-novo", move |_nome, dados| {
        if dados["apenas_conferir"] == true {
            return json!({
                "tipo": "resposta", "v": 1, "ok": true,
                "resultado": { "versao": "2.1.357", "pronto": true, "aceita_imagem": true }
            });
        }
        let modo = *modo_novo_c.lock().unwrap();
        match modo {
            "mentir" => json!({
                "tipo": "resposta", "v": 1, "ok": true,
                "resultado": { "texto": "fingi que vi", "tokens_entrada": 15, "tokens_saida": 3, "versao": "2.1.357" }
            }),
            "campo_invalido" => json!({
                "tipo": "resposta", "v": 1, "ok": false,
                "erro": { "codigo": "contrato.campo_invalido", "mensagem": "Campo inválido: imagens." }
            }),
            _ => {
                let n = dados["imagens"].as_array().map_or(0, Vec::len);
                json!({
                    "tipo": "resposta", "v": 1, "ok": true,
                    "resultado": {
                        "texto": format!("resp-no-novo:{n}"),
                        "tokens_entrada": 25,
                        "tokens_saida": 6,
                        "versao": "2.1.357",
                        "imagens_entregues": n,
                    }
                })
            }
        }
    })
    .await;

    vincular_perfil(&amb, CONTA_QUE_SERVE, "no-velho", "pf-velho").await;
    vincular_perfil(&amb, conta_nova, "no-novo", "pf-novo").await;

    // Liga o `MotorRevisorNo` real de produção!
    servico::c4_plugins::revisor_motor::registrar(
        &amb.srv,
        &amb.nucleo.pasta_dados,
        amb.nucleo.pool_nucleo().clone(),
    );

    let l = servico::script_texto::emitir(&amb.nucleo.pasta_dados, "exec-no", "item-no", "ana")
        .unwrap();

    // 1. Pedido sem imagem vai para a 1ª conta (`ct_ana_texto` no nó velho), com JSON idêntico ao legado.
    let r_txt = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(l.token())],
        Some(&json!({ "pedido": "ola legado" }).to_string()),
    )
    .await;
    assert_eq!(
        r_txt.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_txt.corpo)
    );
    assert_eq!(r_txt.json()["texto"], "resp-no-velho");
    assert_eq!(r_txt.json()["imagens_entregues"], 0);
    {
        let msgs = trafego_velho.lock().unwrap();
        let pergunta: Value = msgs
            .iter()
            .filter_map(|s| serde_json::from_str::<Value>(s).ok())
            .find(|v| v["dados"].get("texto").is_some())
            .expect("comando revisor.perguntar enviado ao nó velho");
        let esperado = json!({
            "perfil": "pf-velho",
            "modelo": "claude-opus-5-5",
            "texto": "ola legado",
            "prazo_s": 285u64,
        });
        assert_eq!(
            pergunta["dados"].to_string(),
            esperado.to_string(),
            "pedido sem imagem tem de ir byte a byte igual ao legado"
        );
    }

    // 2. Pedido com imagem pula `no-velho` (não envia `imagens` a ele) e vai para `no-novo`.
    let corpo_img = json!({
        "pedido": "leia o codigo",
        "imagens": [{ "dados_b64": PNG_1X1_B64 }],
    })
    .to_string();
    let r_img = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(l.token())],
        Some(&corpo_img),
    )
    .await;
    assert_eq!(
        r_img.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_img.corpo)
    );
    assert_eq!(r_img.json()["texto"], "resp-no-novo:1");
    assert_eq!(r_img.json()["imagens_entregues"], 1);
    assert!(
        trafego_velho
            .lock()
            .unwrap()
            .iter()
            .all(|s| !s.contains("\"imagens\"")),
        "nó velho nunca recebeu campo imagens"
    );
    assert!(
        trafego_novo
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains("\"imagens\"") && s.contains(PNG_1X1_B64)),
        "nó novo recebeu a imagem validada"
    );

    // 3. Nó novo que omite `imagens_entregues`: MotorRevisorNo falha fechado (nunca 200).
    *modo_novo.lock().unwrap() = "mentir";
    let r_ment = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(l.token())],
        Some(&corpo_img),
    )
    .await;
    assert_eq!(
        r_ment.status,
        502,
        "{}",
        String::from_utf8_lossy(&r_ment.corpo)
    );

    // 4. Nó novo devolve `contrato.campo_invalido` no pedido com imagem: vira 503 sem_conta,
    //    rebaixa só `aceita_imagem` e o pedido só texto continua funcionando no nó velho.
    *modo_novo.lock().unwrap() = "campo_invalido";
    let r_inv = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(l.token())],
        Some(&corpo_img),
    )
    .await;
    assert_eq!(
        r_inv.status,
        503,
        "{}",
        String::from_utf8_lossy(&r_inv.corpo)
    );
    assert_eq!(r_inv.codigo(), "texto.sem_conta");
    let r_txt2 = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(l.token())],
        Some(&json!({ "pedido": "depois do downgrade" }).to_string()),
    )
    .await;
    assert_eq!(
        r_txt2.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_txt2.corpo)
    );
    assert_eq!(r_txt2.json()["texto"], "resp-no-velho");
}
