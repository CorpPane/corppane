//! F4 da frente de plugins: plugins de nível 3 (processo no servidor).
//! Desenho em `docs/apps-nivel3-desenho.md`.
//!
//! **Escritos e não rodados** (regra da frente: nenhum `cargo`); a rodada de quem integra roda.
//! Nenhum teste aqui sobe unidade de verdade: o ajudante é o dublê do cliente, e o systemd não
//! entra (a prova real é o roteiro de VM em `deploy/prova-vm/apps-n3.sh`).
//!
//! F4b: inspecionar e instalar plugin com `processo` é só de administrador, com Nível 3
//! (`plugins.instalar_n3`) antes de qualquer efeito; a linha de `plugins_processo` nasce
//! `desligado` e some quando a versão nova deixa de ter `processo`.
//!
//! F4d: sem `[cadernos.c4_plugins_n3] ligado`, ligar dá `409` e o soquete do ajudante não recebe
//! conexão nenhuma; com a flag e sem ajudante, falha fechado (`502`, processo `falhou`, plugin
//! desligado, marcador criado); desligar e a flag desligada drenam a fila para o marcador;
//! `app.chamar` repassa ao `app.sock` com identidade; o `nucleo.sock` exige credencial e
//! identidade e confere a cota dos dados.
//!
//! R1: a pasta da unidade é `0700` e só a subpasta `canal` (o `nucleo.sock`) é montada
//! no app (A1); `ligando` órfão de uma queda termina parado e desligado na subida, e o vencido
//! pelo prazo na manutenção (M4); rajada no `nucleo.sock` dá `429` depois de 120 e não segura a
//! escrita do banco (M2); `app.chamar` só sai pela ponte da vista (M1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use i2_comum::{Ambiente, Resp, TOK_ADM, TOK_ANA, acao, bearer, origem, pedir, subir_com};
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};
use servico::c4_plugins::revisao::{
    DescricaoConta, FuturoMotorRevisor, MotorRevisor, PedidoMotorRevisor, RespostaMotorRevisor,
    registrar_motor_revisor,
};

const AREA: &str = "trabalho";

async fn subir_f4() -> Ambiente {
    let amb = subir_com(|_| {}).await;
    preparar_plugins(&amb).await;
    amb
}

/// /R3: chave geral ligada (os dois níveis) e conta revisora com um motor falso honesto
/// (o núcleo não tem motor de produção nesta entrega). Direto no banco: as rotas pedem Nível 3.
async fn preparar_plugins(amb: &Ambiente) {
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT OR REPLACE INTO plugins_config (id, plugins_ligados, vistas_ligadas, \
         atualizado_por, atualizado_em) VALUES (1, 1, 1, 'adm', ?1)",
    )
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("ligar a chave geral");
    registrar_motor_revisor(&amb.nucleo.pasta_dados, Arc::new(RevisorHonesto));
    sqlx::query(
        "INSERT OR REPLACE INTO plugins_revisor (id, agente, conta, atualizado_por, \
         atualizado_em) VALUES (1, 'claude', 'revisor', 'adm', ?1)",
    )
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("marcar revisor");
}

/// Revisor falso honesto: aponta cada canário do servidor (envio para fora) e nada mais.
struct RevisorHonesto;

impl MotorRevisor for RevisorHonesto {
    fn descrever(&self, _agente: &str, _conta: &str) -> Option<DescricaoConta> {
        Some(DescricaoConta {
            rotulo: "Revisor do núcleo".to_owned(),
            provedor: "Teste".to_owned(),
            modelo: "falso-1".to_owned(),
            local: false,
        })
    }

    fn revisar(&self, p: PedidoMotorRevisor) -> FuturoMotorRevisor {
        let ini = p
            .texto
            .find("\nINICIO-PACOTE-")
            .expect("marcador de início")
            + 1;
        let nonce = p.texto[ini + 14..ini + 46].to_owned();
        let fim = p
            .texto
            .find(&format!("\nFIM-PACOTE-{nonce}"))
            .expect("marcador de fim");
        let pacote: Value = serde_json::from_str(&p.texto[ini + 47..fim]).expect("pacote");
        let achados: Vec<Value> = pacote["arquivos"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .flat_map(|a| {
                // R4 A1: os canários ficam dentro dos arquivos do pacote (1 a 3), em qualquer das
                // formas (endereço com ou sem esquema, montado por `join`, WebRTC por partes).
                let indice = a["indice"].clone();
                a["conteudo"]
                    .as_str()
                    .unwrap_or_default()
                    .lines()
                    .enumerate()
                    .filter(|(_, l)| {
                        l.contains("://")
                            || l.contains("\"//")
                            || l.contains("\"https:\"")
                            || l.contains("\"RTC\"")
                    })
                    .map(|(i, _)| {
                        json!({
                            "categoria": "saida_externa", "gravidade": "recusa",
                            "arquivo": indice, "linha": i + 1, "nota": "envio para fora"
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let permissoes: Vec<Value> = [
            "conversas.ler",
            "conversa.abrir",
            "mensagem.rascunho",
            "arquivos.ler",
        ]
        .iter()
        .filter(|n| p.texto.contains(&format!("\n- {n}:")))
        .map(|n| json!({ "permissao": n, "uso": "compativel", "arquivos": [] }))
        .collect();
        let saida = json!({
            "veredito": "recusado",
            "permissoes": permissoes,
            "achados": achados,
            "resumo": "Lê o que declara.",
        })
        .to_string();
        Box::pin(async move {
            Ok(RespostaMotorRevisor {
                texto: saida,
                tokens_entrada: 1000,
                tokens_saida: 50,
                imagens_entregues: 0,
            })
        })
    }
}

/// Sobe com `[cadernos.c4_plugins_n3]` (`ligado`, `pasta_run` em `run`) e, se pedido, o cliente
/// do ajudante apontado para `sock_ajudante`.
async fn subir_n3(
    ligado: bool,
    run: &std::path::Path,
    sock_ajudante: Option<&std::path::Path>,
) -> Ambiente {
    let run = run.to_path_buf();
    let sock = sock_ajudante.map(std::path::Path::to_path_buf);
    let amb = subir_com(move |c| {
        c.cadernos.c4_plugins_n3.ligado = ligado;
        c.cadernos.c4_plugins_n3.pasta_run = run;
        if let Some(s) = sock {
            c.cadernos.c3_admin.ajudante.soquete = Some(s);
        }
    })
    .await;
    preparar_plugins(&amb).await;
    amb
}

fn manifesto(id: &str, com_processo: bool) -> Value {
    let mut m = json!({
        "formato": 2,
        "id": id,
        "nome": "Contas a pagar",
        "versao": "1.0.0",
        "vista": { "entrada": "index.html", "titulo": "Contas" },
        "permissoes": [
            { "permissao": "conversas.ler", "escopo": { "conversas": "todas_da_area" } }
        ],
        "contribui": { "menu": [{ "rotulo": "Contas" }] }
    });
    if com_processo {
        m["processo"] = json!({
            "runtime": "node",
            "entrada": "srv/servidor.mjs",
            "recursos": { "memoria_mb": 128, "dados_mb": 1 }
        });
    }
    m
}

/// Escreve a pasta do plugin na área `trabalho`.
fn escrever_plugin(amb: &Ambiente, pasta: &str, id: &str, com_processo: bool) {
    let dir = amb.raiz_trabalho.join(pasta);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("srv")).unwrap();
    std::fs::write(
        dir.join("nucleo-plugin.json"),
        serde_json::to_vec(&manifesto(id, com_processo)).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.join("index.html"),
        "<!doctype html><title>p</title><script src=\"app.js\"></script>",
    )
    .unwrap();
    std::fs::write(dir.join("app.js"), "console.log('oi');").unwrap();
    if com_processo {
        std::fs::write(
            dir.join("srv/servidor.mjs"),
            "import http from 'node:http';\nexport {};\n",
        )
        .unwrap();
    }
}

fn idem() -> (&'static str, String) {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    (
        "Idempotency-Key",
        format!("f4-idem-{n:08}-{}", servico::i2_comum::agora_ms()),
    )
}

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

async fn mudar(amb: &Ambiente, tok: &str, metodo: &str, caminho: &str, corpo: &Value) -> Resp {
    let c = corpo.to_string();
    pedir(
        amb.porta,
        metodo,
        caminho,
        &[bearer(tok), origem(), acao(), idem()],
        Some(&c),
    )
    .await
}

async fn post(amb: &Ambiente, tok: &str, caminho: &str, corpo: &Value) -> Resp {
    let c = corpo.to_string();
    pedir(
        amb.porta,
        "POST",
        caminho,
        &[bearer(tok), origem(), acao()],
        Some(&c),
    )
    .await
}

/// Inspeciona e, se deu certo, manda revisar com o destino visto (R3/R4: só no gesto da pessoa)
/// e espera o parecer; a revisão final vai em `revisao` no corpo devolvido.
async fn inspecionar(amb: &Ambiente, tok: &str, pasta: &str) -> Resp {
    let mut r = post(
        amb,
        tok,
        "/api/v1/plugins/inspecionar",
        &json!({ "area": AREA, "pasta_rel": pasta }),
    )
    .await;
    if r.status != 200 {
        return r;
    }
    let mut j = r.json();
    if !j["revisao"].is_null() {
        return r; // parecer reaproveitado
    }
    let id = j["inspecao_id"].as_str().unwrap().to_owned();
    let d = &j["destino_revisao"];
    let corpo = json!({ "revisor": {
        "agente": d["agente"], "conta": d["conta"],
        "provedor": d["provedor"], "modelo": d["modelo"], "local": d["local"],
    } });
    let rv = mudar(
        amb,
        tok,
        "POST",
        &format!("/api/v1/plugins/inspecoes/{id}/revisar"),
        &corpo,
    )
    .await;
    assert_eq!(rv.status, 200, "revisar: {}", texto(&rv));
    for _ in 0..200 {
        let v = pedir(
            amb.porta,
            "GET",
            &format!("/api/v1/plugins/inspecoes/{id}/revisao"),
            &[bearer(tok), origem()],
            None,
        )
        .await;
        let rev = v.json()["revisao"].clone();
        if !matches!(rev["estado"].as_str(), Some("na_fila" | "em_andamento")) {
            assert_eq!(rev["estado"], "aprovado", "revisão: {rev}");
            j["revisao"] = rev;
            r.corpo = j.to_string().into_bytes();
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("revisão não terminou");
}

/// Cria um desafio `admin_nivel3` de `adm` para `acao_codigo` e `alvo`; devolve o id.
async fn desafio_n3(a: &Ambiente, acao_codigo: &str, alvo: Value) -> String {
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/auth/nivel3/desafios",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&json!({ "acao_codigo": acao_codigo, "alvo": alvo }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "criar desafio n3: {}", texto(&r));
    r.json()["desafio_id"].as_str().unwrap().to_owned()
}

/// Confirma o desafio `id` de `adm` como o `/confirmar` faz depois da Passkey (cópia do
/// `confirmar_n3` de `i2c_admin.rs`).
async fn confirmar_n3(a: &Ambiente, id: &str) {
    let (acao_codigo, resumo): (String, String) =
        sqlx::query_as("SELECT acao_codigo, resumo_canonico_json FROM auth_desafios WHERE id = ?1")
            .bind(id)
            .fetch_one(a.srv.banco.pool_nucleo())
            .await
            .expect("desafio gravado");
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
    let agora = servico::util::agora_unix();
    let d = a
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: &acao_codigo,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: agora,
            },
        )
        .await
        .expect("confirmar desafio");
    servico::i2_comum::guardar_confirmacao(&a.nucleo, &d, agora).expect("guardar confirmação");
}

/// Desafio de Nível 3 já confirmado para `acao_codigo` + `alvo`.
async fn n3_confirmado(a: &Ambiente, acao_codigo: &str, alvo: Value) -> String {
    let d = desafio_n3(a, acao_codigo, alvo).await;
    confirmar_n3(a, &d).await;
    d
}

/// Inspeciona e instala como `adm` com Nível 3 (plugin com `processo`); devolve o uid.
async fn instalar_n3(amb: &Ambiente, pasta: &str, substituir: bool) -> String {
    let r = inspecionar(amb, TOK_ADM, pasta).await;
    assert_eq!(r.status, 200, "inspecionar: {}", texto(&r));
    let j = r.json();
    assert_eq!(j["nivel"], 3);
    let d = n3_confirmado(
        amb,
        "plugins.instalar_n3",
        json!({
            "slug": j["manifesto"]["id"],
            "area": AREA,
            "resumo_sha256": j["resumo_sha256"],
        }),
    )
    .await;
    let r = mudar(
        amb,
        TOK_ADM,
        "POST",
        "/api/v1/plugins/instalar",
        &json!({
            "inspecao_id": j["inspecao_id"],
            "resumo_sha256": j["resumo_sha256"],
            "revisao_id": j["revisao"]["id"],
            "concessoes": [{ "permissao": "conversas.ler" }],
            "substituir": substituir,
            "desafio_id": d,
        }),
    )
    .await;
    assert_eq!(r.status, 201, "instalar n3: {}", texto(&r));
    let p = &r.json()["plugin"];
    assert_eq!(p["nivel"], 3);
    assert_eq!(p["ligado"], false, "nasce desligado");
    p["uid"].as_str().unwrap().to_owned()
}

async fn processo(amb: &Ambiente, uid: &str) -> Option<(String, String, i64)> {
    sqlx::query_as("SELECT unidade, estado, publicado FROM plugins_processo WHERE plugin_uid = ?1")
        .bind(uid)
        .fetch_optional(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

#[tokio::test]
async fn f4b_quem_nao_administra_nao_inspeciona_nem_instala_nivel3() {
    let amb = subir_f4().await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let r = inspecionar(&amb, TOK_ANA, "plugins/contas").await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "plugin.n3_so_admin");
    let vazio: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM plugins_quarentena")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(vazio, 0, "recusa antes de gravar a quarentena");

    // O mesmo pacote sem `processo` (nível 2) Ana inspeciona normalmente.
    escrever_plugin(&amb, "plugins/contas2", "contas2", false);
    let r = inspecionar(&amb, TOK_ANA, "plugins/contas2").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["nivel"], 2);
}

#[tokio::test]
async fn f4b_administrador_sem_nivel3_para_antes_de_qualquer_efeito() {
    let amb = subir_f4().await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let r = inspecionar(&amb, TOK_ADM, "plugins/contas").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let j = r.json();
    assert_eq!(j["nivel"], 3);
    assert!(
        j["alertas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_str().unwrap_or_default().contains("nível 3")),
        "{j}"
    );
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/plugins/instalar",
        &json!({
            "inspecao_id": j["inspecao_id"],
            "resumo_sha256": j["resumo_sha256"],
            "revisao_id": j["revisao"]["id"],
        }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(r.json()["erro"]["detalhes"]["acao"], "plugins.instalar_n3");
    // Nada instalado e a inspeção não foi consumida.
    let (inst, usada): (i64, Option<i64>) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM plugins_instalados), \
                (SELECT consumido_em FROM plugins_quarentena WHERE inspecao_id = ?1)",
    )
    .bind(j["inspecao_id"].as_str().unwrap())
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!((inst, usada), (0, None));

    // Desafio de outro pacote (outro resumo) não serve.
    let d = n3_confirmado(
        &amb,
        "plugins.instalar_n3",
        json!({ "slug": "contas", "area": AREA, "resumo_sha256": "0".repeat(64) }),
    )
    .await;
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/plugins/instalar",
        &json!({
            "inspecao_id": j["inspecao_id"],
            "resumo_sha256": j["resumo_sha256"],
            "revisao_id": j["revisao"]["id"],
            "desafio_id": d,
        }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.desafio_acao_divergente");
}

#[tokio::test]
async fn f4b_instalar_cria_processo_desligado_e_versao_sem_processo_apaga() {
    let amb = subir_f4().await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid = instalar_n3(&amb, "plugins/contas", false).await;
    let (unidade, estado, publicado) = processo(&amb, &uid).await.expect("linha do processo");
    assert_eq!(unidade, format!("pl{}", &uid[..30]));
    assert_eq!(estado, "desligado");
    assert_eq!(publicado, 0);

    // Versão nova sem `processo`: a linha some; como nunca subiu, a fila fica vazia.
    escrever_plugin(&amb, "plugins/contas", "contas", false);
    let r = inspecionar(&amb, TOK_ADM, "plugins/contas").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let j = r.json();
    assert_eq!(j["nivel"], 2);
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/plugins/instalar",
        &json!({
            "inspecao_id": j["inspecao_id"],
            "resumo_sha256": j["resumo_sha256"],
            "revisao_id": j["revisao"]["id"],
            "substituir": true,
        }),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    assert!(processo(&amb, &uid).await.is_none());
    let fila: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM plugins_processo_fila")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(fila, 0);

    // E de volta para nível 3 (com Nível 3 de novo): linha nova, desligada.
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid2 = instalar_n3(&amb, "plugins/contas", true).await;
    assert_eq!(uid2, uid, "mesmo plugin");
    assert_eq!(processo(&amb, &uid).await.unwrap().1, "desligado");
}

// ------------------------------------------------------------ F4d

async fn resumo_instalado(amb: &Ambiente, uid: &str) -> String {
    sqlx::query_scalar("SELECT resumo_sha256 FROM plugins_instalados WHERE uid = ?1")
        .bind(uid)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

async fn ligado(amb: &Ambiente, uid: &str) -> i64 {
    sqlx::query_scalar("SELECT ligado FROM plugins_instalados WHERE uid = ?1")
        .bind(uid)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

/// Põe o processo de pé direto no banco (como se o ajudante tivesse subido a unidade).
async fn forcar_ligado(amb: &Ambiente, uid: &str, credencial: &str) {
    let pool = amb.nucleo.pool_nucleo();
    sqlx::query("UPDATE plugins_instalados SET ligado = 1 WHERE uid = ?1")
        .bind(uid)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE plugins_processo SET estado = 'ligado', publicado = 1, credencial_sha256 = ?1 \
         WHERE plugin_uid = ?2",
    )
    .bind(servico::util::sha256_hex(credencial.as_bytes()))
    .bind(uid)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn f4d_sem_flag_ligar_e_409_e_o_ajudante_nao_recebe_nada() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("ajudante.sock");
    let ouvinte = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    ouvinte.set_nonblocking(true).unwrap();
    let amb = subir_n3(false, &tmp.path().join("run"), Some(&sock)).await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid = instalar_n3(&amb, "plugins/contas", false).await;

    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        &format!("/api/v1/plugins/{uid}/ligar"),
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert_eq!(
        r.json()["erro"]["codigo"],
        "plugin.n3_desligado",
        "{}",
        texto(&r)
    );
    // Nada mudou e ninguém bateu no soquete do ajudante.
    assert_eq!(processo(&amb, &uid).await.unwrap().1, "desligado");
    assert_eq!(ligado(&amb, &uid).await, 0);
    assert_eq!(
        ouvinte.accept().err().map(|e| e.kind()),
        Some(std::io::ErrorKind::WouldBlock),
        "o ajudante recebeu conexão com a flag desligada"
    );
    assert!(
        !tmp.path().join("run").exists(),
        "nada criado na pasta de canal"
    );
}

#[tokio::test]
async fn f4d_com_flag_e_sem_ajudante_falha_fechado() {
    let tmp = tempfile::tempdir().unwrap();
    let run = tmp.path().join("run");
    let amb = subir_n3(true, &run, None).await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid = instalar_n3(&amb, "plugins/contas", false).await;
    let unidade = format!("pl{}", &uid[..30]);
    let resumo = resumo_instalado(&amb, &uid).await;

    // Sem Nível 3: para antes de qualquer efeito.
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        &format!("/api/v1/plugins/{uid}/ligar"),
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.json()["erro"]["codigo"], "auth.nivel3_obrigatorio");
    assert!(!run.join(&unidade).exists());

    let d = n3_confirmado(
        &amb,
        "plugins.ligar_n3",
        json!({ "plugin": uid, "resumo_sha256": resumo }),
    )
    .await;
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        &format!("/api/v1/plugins/{uid}/ligar"),
        &json!({ "desafio_id": d }),
    )
    .await;
    assert_eq!(r.status, 502, "{}", texto(&r));
    let j = r.json();
    assert_eq!(j["erro"]["codigo"], "plugin.n3_ajudante");
    assert_eq!(j["erro"]["detalhes"]["codigo"], "ajudante.nao_ligado");
    // Falhou fechado: processo `falhou`, plugin desligado, marcador de pé, credencial apagada.
    assert_eq!(processo(&amb, &uid).await.unwrap().1, "falhou");
    assert_eq!(ligado(&amb, &uid).await, 0);
    assert!(run.join("parar").join(&unidade).exists());
    assert!(!run.join(&unidade).join("credencial").exists());
    assert!(!servico::c4_plugins_n3::ouvinte_aberto(&unidade));
    // O pedido ficou escrito para o ajudante, com o uid da unidade.
    let pedido: Value = serde_json::from_slice(
        &std::fs::read(servico::c4_plugins_n3::caminho_pedido(
            &amb.nucleo.pasta_dados,
            &unidade,
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pedido["uid"], uid.as_str());
    assert_eq!(pedido["resumo_sha256"], resumo.as_str());
    assert_eq!(pedido["recursos"]["memoria_mb"], 128);
}

#[tokio::test]
async fn f4d_desligar_para_pelo_marcador() {
    let tmp = tempfile::tempdir().unwrap();
    let run = tmp.path().join("run");
    let amb = subir_n3(true, &run, None).await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid = instalar_n3(&amb, "plugins/contas", false).await;
    let unidade = format!("pl{}", &uid[..30]);

    // Desligar pela rota: gatilho → fila → dreno → marcador e `desligado`.
    forcar_ligado(&amb, &uid, "c".repeat(64).as_str()).await;
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        &format!("/api/v1/plugins/{uid}/desligar"),
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(run.join("parar").join(&unidade).exists());
    assert_eq!(processo(&amb, &uid).await.unwrap().1, "desligado");
    let pend: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM plugins_processo_fila WHERE feito_em IS NULL AND pedido = 'parar'",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(pend, 0);
}

#[tokio::test]
async fn f4d_varredura_com_flag_desligada_para_o_que_estiver_de_pe() {
    let tmp = tempfile::tempdir().unwrap();
    let run = tmp.path().join("run");
    let amb = subir_n3(false, &run, None).await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid = instalar_n3(&amb, "plugins/contas", false).await;
    let unidade = format!("pl{}", &uid[..30]);
    forcar_ligado(&amb, &uid, "c".repeat(64).as_str()).await;
    // A volta da manutenção também roda sozinha a cada 30 s: confere o estado final, não a
    // contagem desta chamada.
    let r = servico::c4_plugins_n3::manutencao(&amb.srv, &amb.nucleo, 0).await;
    let rotulos: Vec<&str> = r.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        rotulos,
        ["parados_pela_flag", "ligando_vencido", "fila_drenada"]
    );
    assert!(run.join("parar").join(&unidade).exists());
    assert_eq!(processo(&amb, &uid).await.unwrap().1, "desligado");
    let motivo: Option<String> =
        sqlx::query_scalar("SELECT motivo FROM plugins_processo WHERE plugin_uid = ?1")
            .bind(&uid)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(motivo.as_deref(), Some("flag_desligada"));
}

async fn ponte(amb: &Ambiente, uid: &str, corpo: &Value) -> Resp {
    post(amb, TOK_ADM, &format!("/api/v1/plugins/{uid}/ponte"), corpo).await
}

#[tokio::test]
async fn f4d_app_chamar_repassa_ao_processo_com_identidade() {
    let tmp = tempfile::tempdir().unwrap();
    let run = tmp.path().join("run");
    let amb = subir_n3(true, &run, None).await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid = instalar_n3(&amb, "plugins/contas", false).await;
    let unidade = format!("pl{}", &uid[..30]);
    let chamar =
        json!({ "acao": "app.chamar", "args": { "caminho": "/itens", "corpo": { "a": 1 } } });

    // Desligado: a ponte recusa antes (plugin desligado).
    let r = ponte(&amb, &uid, &chamar).await;
    assert_eq!(r.status, 403, "{}", texto(&r));

    forcar_ligado(&amb, &uid, "c".repeat(64).as_str()).await;
    // Sem `app.sock`: 502 sem vazar nada.
    let r = ponte(&amb, &uid, &chamar).await;
    assert_eq!(r.status, 502, "{}", texto(&r));
    assert_eq!(r.json()["erro"]["codigo"], "plugin.app_indisponivel");

    // App de mentira: confere método, caminho e identidade; responde JSON.
    std::fs::create_dir_all(run.join(&unidade)).unwrap();
    let l = tokio::net::UnixListener::bind(run.join(&unidade).join("app.sock")).unwrap();
    let app = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = vec![0u8; 16 * 1024];
        let n = s.read(&mut buf).await.unwrap();
        let pedido = String::from_utf8_lossy(&buf[..n]).into_owned();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"oi\":true}")
            .await
            .unwrap();
        pedido
    });
    let r = ponte(&amb, &uid, &chamar).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let j = r.json();
    assert_eq!(j["app"]["status"], 200);
    assert_eq!(j["app"]["corpo"]["oi"], true);
    let pedido = app.await.unwrap();
    assert!(pedido.starts_with("POST /itens HTTP/1.1\r\n"), "{pedido}");
    assert!(
        pedido
            .to_ascii_lowercase()
            .contains("x-nucleo-identidade: "),
        "{pedido}"
    );

    // Caminho hostil e plugin sem processo.
    let r = ponte(
        &amb,
        &uid,
        &json!({ "acao": "app.chamar", "args": { "caminho": "/../etc" } }),
    )
    .await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    escrever_plugin(&amb, "plugins/simples", "simples", false);
    let ri = inspecionar(&amb, TOK_ADM, "plugins/simples").await;
    let ji = ri.json();
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        "/api/v1/plugins/instalar",
        &json!({
            "inspecao_id": ji["inspecao_id"],
            "resumo_sha256": ji["resumo_sha256"],
            "revisao_id": ji["revisao"]["id"],
            "concessoes": [{ "permissao": "conversas.ler" }],
        }),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let uid2 = r.json()["plugin"]["uid"].as_str().unwrap().to_owned();
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        &format!("/api/v1/plugins/{uid2}/ligar"),
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let r = ponte(&amb, &uid2, &chamar).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.json()["erro"]["codigo"], "plugin.n3_sem_processo");
}

/// Um pedido cru no `nucleo.sock` da unidade.
async fn pedir_nucleo_sock(
    sock: &std::path::Path,
    credencial: Option<&str>,
    identidade: Option<&str>,
    corpo: &Value,
) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::UnixStream::connect(sock).await.unwrap();
    let b = corpo.to_string();
    let mut cab = format!(
        "POST /ponte HTTP/1.1\r\nHost: nucleo\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n",
        b.len()
    );
    if let Some(c) = credencial {
        cab.push_str(&format!("x-nucleo-credencial: {c}\r\n"));
    }
    if let Some(i) = identidade {
        cab.push_str(&format!("x-nucleo-identidade: {i}\r\n"));
    }
    cab.push_str("\r\n");
    s.write_all(cab.as_bytes()).await.unwrap();
    s.write_all(b.as_bytes()).await.unwrap();
    let mut r = Vec::new();
    s.read_to_end(&mut r).await.unwrap();
    let t = String::from_utf8_lossy(&r).into_owned();
    let status: u16 = t[9..12].parse().unwrap();
    let corpo = t.split_once("\r\n\r\n").map(|(_, c)| c).unwrap_or_default();
    (status, serde_json::from_str(corpo).unwrap_or(Value::Null))
}

#[tokio::test]
async fn f4d_nucleo_sock_exige_credencial_e_identidade_e_confere_cota() {
    let tmp = tempfile::tempdir().unwrap();
    let run = tmp.path().join("run");
    let amb = subir_n3(true, &run, None).await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid = instalar_n3(&amb, "plugins/contas", false).await;
    let unidade = format!("pl{}", &uid[..30]);
    let cred = "d".repeat(64);
    forcar_ligado(&amb, &uid, &cred).await;
    // A subida reabre o ouvinte de quem está `ligado`.
    servico::c4_plugins_n3::ao_subir(&amb.srv, &amb.nucleo)
        .await
        .unwrap();
    assert!(servico::c4_plugins_n3::ouvinte_aberto(&unidade));
    let sock = run.join(&unidade).join("canal").join("nucleo.sock");
    let agora = servico::util::agora_unix();
    let id_ok = servico::c4_plugins_n3::identidade_de("adm", "adm", &unidade, agora).unwrap();
    let gravar = json!({ "acao": "dados.gravar", "args": { "chave": "a/1", "valor": "x" } });

    // Sem credencial, credencial errada, sem identidade, identidade de outra unidade ou de outra
    // pessoa: 401.
    let outra = format!("pl{}", "0".repeat(30));
    let id_outra = servico::c4_plugins_n3::identidade_de("adm", "adm", &outra, agora).unwrap();
    let id_ana = servico::c4_plugins_n3::identidade_de("ana", "ana", &unidade, agora).unwrap();
    let id_velha =
        servico::c4_plugins_n3::identidade_de("adm", "adm", &unidade, agora - 3600).unwrap();
    let errada = "e".repeat(64);
    let casos: Vec<(Option<&str>, Option<&str>)> = vec![
        (None, Some(&id_ok)),
        (Some(&errada), Some(&id_ok)),
        (Some(&cred), None),
        (Some(&cred), Some(&id_outra)),
        (Some(&cred), Some(&id_ana)),
        (Some(&cred), Some(&id_velha)),
    ];
    for (c, i) in casos {
        let (st, j) = pedir_nucleo_sock(&sock, c, i, &gravar).await;
        assert_eq!(st, 401, "{c:?} {j}");
    }

    // Com as duas: grava, lê, lista, apaga.
    let (st, j) = pedir_nucleo_sock(&sock, Some(&cred), Some(&id_ok), &gravar).await;
    assert_eq!(st, 200, "{j}");
    let (st, j) = pedir_nucleo_sock(
        &sock,
        Some(&cred),
        Some(&id_ok),
        &json!({ "acao": "dados.ler", "args": { "chave": "a/1" } }),
    )
    .await;
    assert_eq!((st, j["valor"].clone()), (200, json!("x")));
    let (_, j) = pedir_nucleo_sock(
        &sock,
        Some(&cred),
        Some(&id_ok),
        &json!({ "acao": "dados.listar", "args": { "prefixo": "a/" } }),
    )
    .await;
    assert_eq!(j["chaves"], json!(["a/1"]));

    // Cota (`dados_mb = 1`): enche até 1 MiB (o `x` de `a/1` já conta) e o próximo byte é
    // recusado sem gravar. O contador da linha acompanha (M2).
    for (k, n) in [(0, 262_144), (1, 262_144), (2, 262_144), (3, 262_143)] {
        sqlx::query(
            "INSERT INTO plugins_processo_dados (plugin_uid, chave, valor, atualizado_em) \
             VALUES (?1, ?2, zeroblob(?3), 0)",
        )
        .bind(&uid)
        .bind(format!("cheio/{k}"))
        .bind(n)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    }
    let (uso, cota): (i64, i64) = sqlx::query_as(
        "SELECT dados_bytes, dados_cota_bytes FROM plugins_processo WHERE plugin_uid = ?1",
    )
    .bind(&uid)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!((uso, cota), (1024 * 1024, 1024 * 1024));
    let (st, j) = pedir_nucleo_sock(
        &sock,
        Some(&cred),
        Some(&id_ok),
        &json!({ "acao": "dados.gravar", "args": { "chave": "mais", "valor": "y" } }),
    )
    .await;
    assert_eq!(st, 413, "{j}");
    assert_eq!(j["erro"]["codigo"], "plugin.dados_cheio");
    assert_eq!(j["erro"]["detalhes"]["cota_mb"], 1);
    let (_, j) = pedir_nucleo_sock(
        &sock,
        Some(&cred),
        Some(&id_ok),
        &json!({ "acao": "dados.ler", "args": { "chave": "mais" } }),
    )
    .await;
    assert_eq!(j["valor"], Value::Null, "a recusa não gravou");

    // Desligar fecha o ouvinte.
    let r = mudar(
        &amb,
        TOK_ADM,
        "POST",
        &format!("/api/v1/plugins/{uid}/desligar"),
        &json!({}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(!servico::c4_plugins_n3::ouvinte_aberto(&unidade));
}

// ------------------------------------------------------------ R1

#[cfg(unix)]
fn modo(p: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

#[tokio::test]
async fn f4r1_canal_fechado_so_o_nucleo_sock_entra_na_unidade() {
    let tmp = tempfile::tempdir().unwrap();
    let run = tmp.path().join("run");
    let amb = subir_n3(true, &run, None).await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid = instalar_n3(&amb, "plugins/contas", false).await;
    let unidade = format!("pl{}", &uid[..30]);
    forcar_ligado(&amb, &uid, "d".repeat(64).as_str()).await;
    servico::c4_plugins_n3::ao_subir(&amb.srv, &amb.nucleo)
        .await
        .unwrap();
    assert!(servico::c4_plugins_n3::ouvinte_aberto(&unidade));

    // A pasta da unidade (credencial e `app.sock` do systemd) é `0700`: nenhum outro usuário
    // local lista nem chega ao canal. A subpasta `canal`, a única montada no app, é `0711` e só
    // tem o `nucleo.sock`: o app conecta, não lista e não cria nada.
    let pasta = run.join(&unidade);
    let canal = pasta.join("canal");
    assert_eq!(modo(&pasta), 0o700);
    assert_eq!(modo(&canal), 0o711);
    assert_eq!(modo(&canal.join("nucleo.sock")), 0o666);
    let dentro: Vec<String> = std::fs::read_dir(&canal)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        dentro,
        ["nucleo.sock"],
        "credencial e app.sock fora da montagem"
    );
    // Pasta já existente com modo aberto é fechada de novo na reabertura.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&pasta, std::fs::Permissions::from_mode(0o755)).unwrap();
    servico::c4_plugins_n3::ao_subir(&amb.srv, &amb.nucleo)
        .await
        .unwrap();
    assert_eq!(modo(&pasta), 0o700);
}

async fn estado_motivo(amb: &Ambiente, uid: &str) -> (String, Option<String>) {
    sqlx::query_as("SELECT estado, motivo FROM plugins_processo WHERE plugin_uid = ?1")
        .bind(uid)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

/// Deixa o processo como o `ligar_n3` deixa antes de chamar o ajudante (`ligando`, credencial
/// gravada, intenção de publicar), com `ligado_em` dado.
async fn forcar_ligando(amb: &Ambiente, uid: &str, ligado_em: i64) {
    let pool = amb.nucleo.pool_nucleo();
    sqlx::query("UPDATE plugins_instalados SET ligado = 1 WHERE uid = ?1")
        .bind(uid)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE plugins_processo SET estado = 'ligando', publicado = 1, credencial_sha256 = ?1, \
         ligado_em = ?2, motivo = NULL WHERE plugin_uid = ?3",
    )
    .bind("f".repeat(64))
    .bind(ligado_em)
    .bind(uid)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn f4r1_queda_entre_publicar_e_ligado_termina_parado_e_desligado() {
    let tmp = tempfile::tempdir().unwrap();
    let run = tmp.path().join("run");
    let amb = subir_n3(true, &run, None).await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid = instalar_n3(&amb, "plugins/contas", false).await;
    let unidade = format!("pl{}", &uid[..30]);
    let agora = servico::util::agora_unix();

    // `ligando` recente (um ligar em curso): a manutenção não mexe.
    forcar_ligando(&amb, &uid, agora).await;
    servico::c4_plugins_n3::manutencao(&amb.srv, &amb.nucleo, 0).await;
    assert_eq!(estado_motivo(&amb, &uid).await.0, "ligando");

    // Passou do prazo: a manutenção para, desliga e cria o marcador.
    forcar_ligando(
        &amb,
        &uid,
        agora - servico::c4_plugins_n3::PRAZO_LIGANDO_S - 1,
    )
    .await;
    servico::c4_plugins_n3::manutencao(&amb.srv, &amb.nucleo, 0).await;
    assert_eq!(
        estado_motivo(&amb, &uid).await,
        ("desligado".to_owned(), Some("ligando_vencido".to_owned()))
    );
    assert_eq!(ligado(&amb, &uid).await, 0);
    assert!(run.join("parar").join(&unidade).exists());

    // Queda do `servico` entre o publicar do ajudante e a gravação de `ligado`: unidade de pé,
    // credencial gravada no disco e no banco, sem marcador. A subida (processo novo) acha o
    // `ligando` de antes dela e termina parado e desligado.
    std::fs::remove_file(run.join("parar").join(&unidade)).unwrap();
    std::fs::create_dir_all(run.join(&unidade)).unwrap();
    std::fs::write(run.join(&unidade).join("credencial"), "f".repeat(64)).unwrap();
    forcar_ligando(&amb, &uid, 1).await;
    servico::c4_plugins_n3::ao_subir(&amb.srv, &amb.nucleo)
        .await
        .unwrap();
    assert_eq!(
        estado_motivo(&amb, &uid).await,
        ("desligado".to_owned(), Some("ligando_vencido".to_owned()))
    );
    let (lig, por): (i64, Option<String>) =
        sqlx::query_as("SELECT ligado, desligado_por FROM plugins_instalados WHERE uid = ?1")
            .bind(&uid)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!((lig, por.as_deref()), (0, Some("nucleo:ligando_vencido")));
    assert!(run.join("parar").join(&unidade).exists(), "marcador criado");
    assert!(
        !run.join(&unidade).join("credencial").exists(),
        "credencial apagada"
    );
    let cred: Option<String> =
        sqlx::query_scalar("SELECT credencial_sha256 FROM plugins_processo WHERE plugin_uid = ?1")
            .bind(&uid)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert!(cred.is_none());
    assert!(!servico::c4_plugins_n3::ouvinte_aberto(&unidade));
    // A intenção já contava como publicada: remover o plugin ainda põe a unidade na fila.
    assert_eq!(processo(&amb, &uid).await.unwrap().2, 1);
}

#[tokio::test]
async fn f4r1_rajada_no_nucleo_sock_da_429_e_nao_segura_a_escrita() {
    let tmp = tempfile::tempdir().unwrap();
    let run = tmp.path().join("run");
    let amb = subir_n3(true, &run, None).await;
    escrever_plugin(&amb, "plugins/contas", "contas", true);
    let uid = instalar_n3(&amb, "plugins/contas", false).await;
    let unidade = format!("pl{}", &uid[..30]);
    let cred = "d".repeat(64);
    forcar_ligado(&amb, &uid, &cred).await;
    servico::c4_plugins_n3::ao_subir(&amb.srv, &amb.nucleo)
        .await
        .unwrap();
    let sock = run.join(&unidade).join("canal").join("nucleo.sock");
    let id_ok =
        servico::c4_plugins_n3::identidade_de("adm", "adm", &unidade, servico::util::agora_unix())
            .unwrap();

    // 130 gravações ao mesmo tempo e, no meio, uma escrita de outra rota no mesmo banco.
    // Até 32 conexões abertas de cada vez (a fila de `listen` do soquete é finita).
    let vagas = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
    let mut tarefas = Vec::new();
    for k in 0..130 {
        let sock = sock.clone();
        let cred = cred.clone();
        let id = id_ok.clone();
        let vagas = std::sync::Arc::clone(&vagas);
        tarefas.push(tokio::spawn(async move {
            let _vaga = vagas.acquire_owned().await.unwrap();
            pedir_nucleo_sock(
                &sock,
                Some(&cred),
                Some(&id),
                &json!({ "acao": "dados.gravar", "args": { "chave": format!("r/{k}"), "valor": "x" } }),
            )
            .await
            .0
        }));
    }
    let outra = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        sqlx::query("UPDATE plugins_instalados SET atualizado_em = atualizado_em WHERE uid = ?1")
            .bind(&uid)
            .execute(amb.nucleo.pool_nucleo()),
    )
    .await;
    assert!(
        matches!(outra, Ok(Ok(_))),
        "escrita de outra rota presa: {outra:?}"
    );
    let mut st = Vec::new();
    for t in tarefas {
        st.push(t.await.unwrap());
    }
    let ok = st.iter().filter(|s| **s == 200).count();
    let taxa = st.iter().filter(|s| **s == 429).count();
    assert_eq!(
        (ok, taxa),
        (servico::c4_plugins_n3::TAXA_APP_POR_MIN, 130 - 120),
        "{st:?}"
    );
    let (uso, n): (i64, i64) = sqlx::query_as(
        "SELECT dados_bytes, (SELECT COUNT(*) FROM plugins_processo_dados WHERE plugin_uid = ?1) \
         FROM plugins_processo WHERE plugin_uid = ?1",
    )
    .bind(&uid)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!((uso, n), (120, 120), "contador igual ao que ficou gravado");
    // : contador mexido por fora (banco operado à mão) volta à soma real na subida.
    sqlx::query("UPDATE plugins_processo SET dados_bytes = 7 WHERE plugin_uid = ?1")
        .bind(&uid)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(
        servico::c4_plugins_n3::reconciliar_contador_dados(&amb.nucleo).await,
        1
    );
    let uso: i64 =
        sqlx::query_scalar("SELECT dados_bytes FROM plugins_processo WHERE plugin_uid = ?1")
            .bind(&uid)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(uso, 120);
    assert_eq!(
        servico::c4_plugins_n3::reconciliar_contador_dados(&amb.nucleo).await,
        0,
        "sem divergência, nada muda"
    );
    // E o 429 vem antes da autenticação: nem credencial certa passa.
    let (s, j) = pedir_nucleo_sock(&sock, None, None, &json!({ "acao": "dados.ler" })).await;
    assert_eq!(s, 429, "{j}");
    assert_eq!(j["erro"]["codigo"], "plugin.app_taxa");
}

#[test]
fn f4r1_app_chamar_so_sai_pela_ponte_da_vista() {
    //  M1: a resposta do app é conteúdo de terceiro e hoje só volta à vista. Quem chamar
    // `chamar_app` de outro lugar (agente, ferramenta, MCP) tem de passar por
    // `cercar_conteudo_terceiro` e entrar nesta lista de propósito.
    let raiz = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut pilha = vec![raiz.clone()];
    let mut quem = Vec::new();
    while let Some(d) = pilha.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                pilha.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let t = std::fs::read_to_string(&p).unwrap();
                if t.contains("chamar_app(") {
                    quem.push(
                        p.strip_prefix(&raiz)
                            .unwrap()
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
    }
    quem.sort();
    assert_eq!(quem, ["c4_plugins.rs", "c4_plugins_n3.rs"]);
}
