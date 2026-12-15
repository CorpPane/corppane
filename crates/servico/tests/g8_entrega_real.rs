//! G8 parte 2 (cartão `nucleo-g8-agendados-acp-aprovar-script-20261129`): o agendado de
//! conversa vencido é entregue de verdade, pelo enviador que o passo recebe
//! (`executar_passo_com_entrega`). Aqui com um enviador falso, sem nó:
//! - entrega aceita fecha o agendado uma vez só (o recorrente ganha o próximo `quando`);
//! - entrega retida ou bloqueada (passageira) volta para `agendado`, com o mesmo `quando`,
//!   e espera o intervalo para a próxima tentativa; bloqueada há mais de 24 h encerra;
//! - recusa permanente encerra o avulso e pula só a ocorrência da série, uma vez;
//! - `mandando` órfão (queda entre o CAS e a volta) é recuperado depois do prazo e entregue
//!   uma vez pela mesma chave; o recente fica quieto;
//! - o promovido de `armado` é tentado no mesmo passo (ressalva (a) da parte 1);
//! - `quando == agora` é tentado uma vez, não duas (ressalva (b));
//! - os da Caixa seguem primeiro no lote; o teto de entregas por passo deixa o resto
//!   intocado para o passo seguinte.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use nucleo_regras::regras::AreaDefinicao;
use serde_json::json;
use servico::config::{Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::nucleo::passo::{
    EntregaConversa, EnviadorConversa, FutEntrega, PedidoEntregaConversa,
    executar_passo_com_entrega,
};
use servico::retencao::Retencao;
use servico::{Srv, montar_app};
use sqlx::SqlitePool;

const EMAIL: &str = "ana@exemplo.com";
const INTERVALO_MS: i64 = 2 * 60 * 1000;
const TETO_BLOQUEADA_MS: i64 = 24 * 60 * 60 * 1000;

// ------------------------------------------------------------ enviador falso

/// Responde sempre `resposta`, guarda cada pedido e, a cada chamada, o estado dos agendados
/// da Caixa naquele instante (para provar que eles drenaram antes).
struct EnviadorFalso {
    resposta: EntregaConversa,
    pool: SqlitePool,
    chamadas: Mutex<Vec<PedidoEntregaConversa>>,
    caixa_na_hora: Mutex<Vec<Vec<String>>>,
}

impl EnviadorFalso {
    fn novo(resposta: EntregaConversa, pool: &SqlitePool) -> Self {
        Self {
            resposta,
            pool: pool.clone(),
            chamadas: Mutex::new(Vec::new()),
            caixa_na_hora: Mutex::new(Vec::new()),
        }
    }
    fn n(&self) -> usize {
        self.chamadas.lock().unwrap().len()
    }
    fn pedidos(&self) -> Vec<PedidoEntregaConversa> {
        self.chamadas.lock().unwrap().clone()
    }
}

impl EnviadorConversa for EnviadorFalso {
    fn entregar<'a>(&'a self, pedido: &'a PedidoEntregaConversa) -> FutEntrega<'a> {
        Box::pin(async move {
            let caixa: Vec<String> = sqlx::query_scalar(
                "SELECT estado FROM agendados WHERE conversa_id IS NULL ORDER BY id",
            )
            .fetch_all(&self.pool)
            .await
            .unwrap();
            self.caixa_na_hora.lock().unwrap().push(caixa);
            self.chamadas.lock().unwrap().push(pedido.clone());
            self.resposta.clone()
        })
    }
}

/// O enviador como o passo recebe.
fn com(env: &EnviadorFalso) -> Option<&dyn EnviadorConversa> {
    Some(env)
}

// ------------------------------------------------------------ ambiente

struct Amb {
    nucleo: Arc<NucleoDominio>,
    _app: axum::Router,
    _dir: tempfile::TempDir,
}

impl Amb {
    fn pool(&self) -> &SqlitePool {
        self.nucleo.pool_nucleo()
    }
}

/// O mesmo domínio N2 da `nucleo_integracao.rs` (área `trabalho`, identidade da `ana`
/// registrada como faz o `--mapear-pessoa`), sem ouvinte HTTP.
async fn subir() -> Amb {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    let pasta_n2 = dir.path().join("n2");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let trabalho = pasta_n2.join("areas").join("trabalho");
    std::fs::create_dir_all(trabalho.join("operacao").join("tarefas")).unwrap();
    std::fs::create_dir_all(trabalho.join("scripts")).unwrap();
    std::fs::write(
        trabalho.join("scripts").join("tarefas.mjs"),
        "// stub fixture\n",
    )
    .unwrap();
    let cfg = Config {
        pasta_dados: pasta_srv.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta_srv.join("dummy.crt"),
        chave_tls: pasta_srv.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 30,
        prazo_abrir_s: 60,
        token: vec![Token {
            resumo: format!("sha256:{}", sha256_hex("tok-g8-ana-0123456789abcdef")),
            pessoa: EMAIL.to_owned(),
            nome: "Ana".to_owned(),
            papel: Papel::Administrador,
            tipo_ator: TipoAtor::Pessoa,
            escopos: Vec::new(),
        }],
        origens_permitidas: vec!["https://tela.exemplo".to_owned()],
        limites: Limites::default(),
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: Vec::new(),
        introspeccao_resumo: None,
        validade_credencial_s: 600,
        retencao: Retencao::default(),
        pasta_ativos: None,
        raiz_areas: None,
        raizes_proibidas_extras: Vec::new(),
        area_padrao: None,
        area: Vec::new(),
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
    };
    let srv = Srv::novo(cfg).unwrap();
    let mut cfg_n2 = ConfigNucleoDominio::padrao(pasta_n2.clone());
    cfg_n2.areas = vec![AreaDefinicao {
        id: "trabalho".to_owned(),
        nome: "Trabalho".to_owned(),
        caminho: trabalho.to_string_lossy().into_owned(),
        membros: Vec::new(),
    }];
    let nucleo = NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &[], &[])
        .await
        .unwrap();
    nucleo
        .areas_srv
        .registrar_identidade(EMAIL, EMAIL, Some("ana"), servico::nucleo::agora_ms())
        .await
        .unwrap();
    let pasta_tar = pasta_n2.join("tarefas");
    std::fs::create_dir_all(&pasta_tar).unwrap();
    std::fs::write(
        pasta_tar.join("area-trabalho.json"),
        json!({
            "tipo": "retrato",
            "em": servico::nucleo::agora_ms(),
            "area": "trabalho",
            "tarefas": [],
            "concluidas": []
        })
        .to_string(),
    )
    .unwrap();
    // Como no servidor: `montar_app` liga o domínio ao `Srv`.
    let app = montar_app(srv, Some(nucleo.clone()));
    Amb {
        nucleo,
        _app: app,
        _dir: dir,
    }
}

async fn conversa(amb: &Amb, sessao: &str, agora: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, agente, sessao, cwd, orquestrada, criado_em, atualizado_em) \
         VALUES (?1, 'Conv G8 p2', 'trabalho', 'ativa', 'claude', ?2, '/tmp', 1, ?3, ?3) RETURNING id",
    )
    .bind(EMAIL)
    .bind(sessao)
    .bind(agora)
    .fetch_one(amb.pool())
    .await
    .unwrap()
}

/// Agendado de conversa (`conversa_id`) ou da Caixa (`None`), com `atualizado_em` dado.
async fn agendado(
    amb: &Amb,
    conversa_id: Option<i64>,
    texto: &str,
    quando: i64,
    repetir_min: i64,
    atualizado_em: i64,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO agendados (email, conversa_id, texto, quando, repetir, estado, origem, area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'agendado', 'pessoa', 'trabalho', ?6, ?6) RETURNING id",
    )
    .bind(EMAIL)
    .bind(conversa_id)
    .bind(texto)
    .bind(quando)
    .bind(repetir_min)
    .bind(atualizado_em)
    .fetch_one(amb.pool())
    .await
    .unwrap()
}

async fn ler(amb: &Amb, id: i64) -> (String, i64, i64, i64) {
    sqlx::query_as("SELECT estado, vezes, quando, atualizado_em FROM agendados WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.pool())
        .await
        .unwrap()
}

fn erros_de_agendado(erros: &[String]) -> Vec<&String> {
    erros.iter().filter(|e| e.contains("agendado")).collect()
}

// ------------------------------------------------------------ testes

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entrega_aceita_marca_mandado_uma_vez_so() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-aceita", agora - 60_000).await;
    let quando = agora - 10_000;
    let id = agendado(
        &amb,
        Some(conv),
        "Lembrete aceito",
        quando,
        0,
        quando - 1_000,
    )
    .await;
    let env = EnviadorFalso::novo(EntregaConversa::Aceita, amb.pool());

    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert!(erros_de_agendado(&rel.erros).is_empty(), "{:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_entregues, 1);
    assert_eq!(rel.agendados_conversa_retidos, 0);
    let pedidos = env.pedidos();
    assert_eq!(pedidos.len(), 1);
    let p = &pedidos[0];
    assert_eq!(
        (p.agendado_id, p.quando, p.email.as_str(), p.sessao.as_str()),
        (id, quando, EMAIL, "sess-g8-aceita")
    );
    assert!(p.como_pessoa && !p.de_agente, "{p:?}");
    assert!(p.texto.contains("Lembrete aceito"), "{}", p.texto);
    assert!(
        p.texto
            .contains(&format!("[orquestrador · agendado #{id}]")),
        "{}",
        p.texto
    );
    let (estado, vezes, q, _) = ler(&amb, id).await;
    assert_eq!((estado.as_str(), vezes, q), ("mandado", 1, quando));

    // Passos seguintes (logo depois e depois do intervalo): nada de novo.
    for t in [agora + 15_000, agora + 11 * 60_000] {
        let rel = executar_passo_com_entrega(&amb.nucleo, t, com(&env)).await;
        assert_eq!(rel.agendados_conversa_entregues, 0);
    }
    assert_eq!(env.n(), 1, "entregue uma vez só");
    assert_eq!(ler(&amb, id).await.1, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entrega_aceita_do_recorrente_recalcula_quando() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-recorrente", agora - 60_000).await;
    let quando = agora - 10_000;
    // De hora em hora (`repetir` em minutos).
    let id = agendado(
        &amb,
        Some(conv),
        "Lembrete de hora em hora",
        quando,
        60,
        quando,
    )
    .await;
    let env = EnviadorFalso::novo(EntregaConversa::Aceita, amb.pool());

    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert_eq!(rel.agendados_conversa_entregues, 1, "{:?}", rel.erros);
    let (estado, vezes, q, _) = ler(&amb, id).await;
    assert_eq!((estado.as_str(), vezes), ("agendado", 1));
    assert_eq!(q, quando + 60 * 60_000, "próxima hora");
    // Antes da próxima hora, nada; na próxima hora, a segunda entrega.
    let _ = executar_passo_com_entrega(&amb.nucleo, agora + 15_000, com(&env)).await;
    assert_eq!(env.n(), 1);
    let rel = executar_passo_com_entrega(&amb.nucleo, q, com(&env)).await;
    assert_eq!(rel.agendados_conversa_entregues, 1, "{:?}", rel.erros);
    assert_eq!(env.n(), 2);
    let pedidos = env.pedidos();
    assert_ne!(
        pedidos[0].quando, pedidos[1].quando,
        "cada ocorrência tem a sua chave de idempotência"
    );
    assert_eq!(ler(&amb, id).await.1, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entrega_bloqueada_volta_para_agendado_e_espera_o_intervalo() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-bloqueada", agora - 60_000).await;
    let quando = agora - 10_000;
    let id = agendado(&amb, Some(conv), "Lembrete bloqueado", quando, 0, quando).await;
    let env = EnviadorFalso::novo(
        EntregaConversa::Bloqueada("o envio voltou 409".to_owned()),
        amb.pool(),
    );

    // Passageira (vencido há menos de 24 h): volta sem aviso, mesmo `quando`.
    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert!(erros_de_agendado(&rel.erros).is_empty(), "{:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_entregues, 0);
    assert_eq!(rel.agendados_conversa_encerrados, 0);
    assert_eq!(rel.agendados_conversa_retidos, 1);
    let (estado, vezes, q, atualizado) = ler(&amb, id).await;
    assert_eq!((estado.as_str(), vezes, q), ("agendado", 0, quando));
    assert_eq!(atualizado, agora, "a volta carimba o passo");

    // Dentro do intervalo: não tenta.
    let _ = executar_passo_com_entrega(&amb.nucleo, agora + 15_000, com(&env)).await;
    let _ = executar_passo_com_entrega(&amb.nucleo, agora + INTERVALO_MS - 1, com(&env)).await;
    assert_eq!(env.n(), 1);
    // Passado o intervalo: tenta de novo, uma vez, e segue retentando.
    let _ = executar_passo_com_entrega(&amb.nucleo, agora + INTERVALO_MS, com(&env)).await;
    assert_eq!(env.n(), 2);
    let _ = executar_passo_com_entrega(&amb.nucleo, agora + 2 * INTERVALO_MS, com(&env)).await;
    assert_eq!(env.n(), 3);
    assert_eq!(ler(&amb, id).await.0, "agendado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entrega_bloqueada_ha_mais_de_24h_encerra() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-bloqueada-velha", agora - 60_000).await;
    let quando = agora - TETO_BLOQUEADA_MS;
    let id = agendado(
        &amb,
        Some(conv),
        "Lembrete bloqueado há um dia",
        quando,
        0,
        quando,
    )
    .await;
    let env = EnviadorFalso::novo(
        EntregaConversa::Bloqueada("o envio voltou 409".to_owned()),
        amb.pool(),
    );
    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert_eq!(rel.agendados_conversa_encerrados, 1, "{:?}", rel.erros);
    assert_eq!(ler(&amb, id).await.0, "cancelado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recusa_permanente_encerra_e_nao_tenta_de_novo() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-recusa", agora - 60_000).await;
    let quando = agora - 10_000;
    let id = agendado(&amb, Some(conv), "Lembrete recusado", quando, 0, quando).await;
    let env = EnviadorFalso::novo(
        EntregaConversa::Recusada("o envio voltou 422".to_owned()),
        amb.pool(),
    );

    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert_eq!(rel.agendados_conversa_encerrados, 1, "{:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_retidos, 0);
    let linhas: Vec<&String> = rel
        .erros
        .iter()
        .filter(|e| e.contains(&format!("agendado {id} ")))
        .collect();
    assert_eq!(linhas.len(), 1, "uma linha só: {:?}", rel.erros);
    assert!(linhas[0].contains("cancelado"), "{linhas:?}");
    let (cancelado_por,): (String,) =
        sqlx::query_as("SELECT cancelado_por FROM agendados WHERE id = ?1")
            .bind(id)
            .fetch_one(amb.pool())
            .await
            .unwrap();
    assert_eq!(ler(&amb, id).await.0, "cancelado");
    assert_eq!(cancelado_por, "sistema");

    // Nunca mais: nem no passo seguinte, nem depois do intervalo.
    for t in [agora + 15_000, agora + 11 * 60_000] {
        let rel = executar_passo_com_entrega(&amb.nucleo, t, com(&env)).await;
        assert!(erros_de_agendado(&rel.erros).is_empty(), "{:?}", rel.erros);
    }
    assert_eq!(env.n(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recusa_permanente_da_serie_pula_so_a_ocorrencia() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-recusa-serie", agora - 60_000).await;
    let quando = agora - 10_000;
    let id = agendado(
        &amb,
        Some(conv),
        "Lembrete de hora em hora",
        quando,
        60,
        quando,
    )
    .await;
    let env = EnviadorFalso::novo(
        EntregaConversa::Recusada("o envio voltou 403".to_owned()),
        amb.pool(),
    );
    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert_eq!(rel.agendados_conversa_encerrados, 1, "{:?}", rel.erros);
    assert!(
        rel.erros
            .iter()
            .any(|e| e.contains(&format!("agendado {id} pulado"))),
        "{:?}",
        rel.erros
    );
    let (estado, vezes, q, _) = ler(&amb, id).await;
    assert_eq!((estado.as_str(), vezes), ("agendado", 0));
    assert_eq!(q, quando + 60 * 60_000, "a série segue na próxima hora");
    let _ = executar_passo_com_entrega(&amb.nucleo, agora + 11 * 60_000, com(&env)).await;
    assert_eq!(env.n(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mandando_orfao_velho_volta_e_e_entregue_uma_vez() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-orfao", agora - 60 * 60_000).await;
    let quando = agora - 30 * 60_000;
    let velho = agendado(&amb, Some(conv), "Lembrete órfão", quando, 0, quando).await;
    let recente = agendado(&amb, Some(conv), "Lembrete em voo", quando, 0, quando).await;
    // O processo caiu depois do CAS: um há 11 min em `mandando`, outro há 1 min.
    for (id, em) in [(velho, agora - 11 * 60_000), (recente, agora - 60_000)] {
        sqlx::query("UPDATE agendados SET estado = 'mandando', atualizado_em = ?1 WHERE id = ?2")
            .bind(em)
            .bind(id)
            .execute(amb.pool())
            .await
            .unwrap();
    }
    let env = EnviadorFalso::novo(EntregaConversa::Aceita, amb.pool());

    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert_eq!(rel.agendados_mandando_recuperados, 1, "{:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_entregues, 1, "{:?}", rel.erros);
    let pedidos = env.pedidos();
    assert_eq!(pedidos.len(), 1);
    assert_eq!(
        (pedidos[0].agendado_id, pedidos[0].quando),
        (velho, quando),
        "mesma ocorrência, mesma chave de idempotência"
    );
    let (estado, vezes, _, _) = ler(&amb, velho).await;
    assert_eq!((estado.as_str(), vezes), ("mandado", 1));
    // O recente fica quieto: nem recuperado, nem tocado.
    let (estado, vezes, _, atualizado) = ler(&amb, recente).await;
    assert_eq!(
        (estado.as_str(), vezes, atualizado),
        ("mandando", 0, agora - 60_000)
    );

    // Passos seguintes: o entregue não volta; o recente só é recuperado depois do prazo.
    let rel = executar_passo_com_entrega(&amb.nucleo, agora + 15_000, com(&env)).await;
    assert_eq!(rel.agendados_mandando_recuperados, 0);
    assert_eq!(env.n(), 1);
    let rel = executar_passo_com_entrega(&amb.nucleo, agora + 9 * 60_000, com(&env)).await;
    assert_eq!(rel.agendados_mandando_recuperados, 1, "{:?}", rel.erros);
    assert_eq!(env.n(), 2);
    assert_eq!(env.pedidos()[1].agendado_id, recente);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entrega_retida_volta_sem_aviso() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-ocupada", agora - 60_000).await;
    let id = agendado(
        &amb,
        Some(conv),
        "Lembrete retido",
        agora - 10_000,
        0,
        agora - 20_000,
    )
    .await;
    let env = EnviadorFalso::novo(
        EntregaConversa::Retida("conversa em turno".to_owned()),
        amb.pool(),
    );
    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert!(erros_de_agendado(&rel.erros).is_empty(), "{:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_retidos, 1);
    assert_eq!(env.n(), 1);
    assert_eq!(ler(&amb, id).await.0, "agendado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promovido_de_armado_e_tentado_no_mesmo_passo() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-armado", agora - 60_000).await;
    let vencido = agora - 5_000;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO agendados (email, conversa_id, texto, quando, repetir, estado, origem, area_trabalho, \
                                evento, evento_dados, evento_sempre, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'Rotina por evento na conversa', ?3, 0, 'armado', 'pessoa', 'trabalho', \
                 'entrega.no_ar', '{\"ok\":true}', 0, ?3, ?3) RETURNING id",
    )
    .bind(EMAIL)
    .bind(conv)
    .bind(vencido)
    .fetch_one(amb.pool())
    .await
    .unwrap();
    let env = EnviadorFalso::novo(EntregaConversa::Aceita, amb.pool());

    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert_eq!(rel.agendados_promovidos, 1, "{:?}", rel.erros);
    assert_eq!(env.n(), 1, "tentado no mesmo passo da promoção");
    assert_eq!(rel.agendados_conversa_entregues, 1, "{:?}", rel.erros);
    let (estado, vezes, _, _) = ler(&amb, id).await;
    assert_eq!((estado.as_str(), vezes), ("mandado", 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quando_igual_a_agora_tenta_uma_vez() {
    let amb = subir().await;
    let t = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-na-hora", t - 60_000).await;
    let id = agendado(&amb, Some(conv), "Lembrete na hora exata", t, 0, t - 1_000).await;
    let env = EnviadorFalso::novo(
        EntregaConversa::Retida("conversa em turno".to_owned()),
        amb.pool(),
    );

    let _ = executar_passo_com_entrega(&amb.nucleo, t, com(&env)).await;
    assert_eq!(env.n(), 1);
    let (estado, _, q, atualizado) = ler(&amb, id).await;
    assert_eq!((estado.as_str(), q), ("agendado", t));
    assert_eq!(atualizado, t + 1, "a volta fica depois do `quando`");
    // O passo seguinte não pega de novo pelo `atualizado_em <= quando`.
    let _ = executar_passo_com_entrega(&amb.nucleo, t + 15_000, com(&env)).await;
    assert_eq!(env.n(), 1, "duas tentativas seguidas com quando == agora");
    // Depois do intervalo (contado da volta), sim.
    let _ = executar_passo_com_entrega(&amb.nucleo, t + 1 + INTERVALO_MS, com(&env)).await;
    assert_eq!(env.n(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caixa_segue_primeiro_no_lote() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-caixa", agora - 60_000).await;
    // O de conversa venceu antes, e mesmo assim os da Caixa vão primeiro.
    let id_conv = agendado(
        &amb,
        Some(conv),
        "Lembrete da conversa",
        agora - 30_000,
        0,
        agora - 30_000,
    )
    .await;
    let mut caixas = Vec::new();
    for i in 0..3_i64 {
        caixas.push(
            agendado(
                &amb,
                None,
                "Agendado da Caixa",
                agora - 10_000 + i,
                0,
                agora - 10_000,
            )
            .await,
        );
    }
    let env = EnviadorFalso::novo(EntregaConversa::Aceita, amb.pool());

    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert_eq!(rel.agendados_disparados, 3, "{:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_entregues, 1, "{:?}", rel.erros);
    let na_hora = env.caixa_na_hora.lock().unwrap().clone();
    assert_eq!(na_hora.len(), 1);
    assert!(
        na_hora[0].iter().all(|e| e == "mandado"),
        "a Caixa drenou antes da entrega na conversa: {na_hora:?}"
    );
    assert_eq!(ler(&amb, id_conv).await.0, "mandado");
    for id in caixas {
        assert_eq!(ler(&amb, id).await.0, "mandado");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn teto_de_entregas_deixa_o_resto_para_o_passo_seguinte() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let mut ids = Vec::new();
    for i in 0..12_i64 {
        let conv = conversa(&amb, &format!("sess-g8-teto-{i}"), agora - 60_000).await;
        ids.push(
            agendado(
                &amb,
                Some(conv),
                "Lembrete em massa",
                agora - 10_000 + i,
                0,
                agora - 20_000,
            )
            .await,
        );
    }
    let env = EnviadorFalso::novo(EntregaConversa::Aceita, amb.pool());

    let rel = executar_passo_com_entrega(&amb.nucleo, agora, com(&env)).await;
    assert_eq!(rel.agendados_conversa_entregues, 10, "{:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_retidos, 2);
    // Os 2 que ficaram não foram tocados (sem CAS): seguem elegíveis já no passo seguinte.
    for id in &ids[10..] {
        let (estado, vezes, _, atualizado) = ler(&amb, *id).await;
        assert_eq!(
            (estado.as_str(), vezes, atualizado),
            ("agendado", 0, agora - 20_000)
        );
    }
    let rel = executar_passo_com_entrega(&amb.nucleo, agora + 15_000, com(&env)).await;
    assert_eq!(rel.agendados_conversa_entregues, 2, "{:?}", rel.erros);
    assert_eq!(env.n(), 12);
    for id in ids {
        assert_eq!(ler(&amb, id).await.0, "mandado");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sem_enviador_segue_retido_como_na_parte_1() {
    let amb = subir().await;
    let agora = servico::nucleo::agora_ms();
    let conv = conversa(&amb, "sess-g8-sem-enviador", agora - 60_000).await;
    let id = agendado(
        &amb,
        Some(conv),
        "Lembrete sem enviador",
        agora - 10_000,
        0,
        agora - 10_000,
    )
    .await;
    let rel = executar_passo_com_entrega(&amb.nucleo, agora, None).await;
    assert!(erros_de_agendado(&rel.erros).is_empty(), "{:?}", rel.erros);
    assert_eq!(rel.agendados_conversa_retidos, 1);
    let (estado, vezes, _, _) = ler(&amb, id).await;
    assert_eq!((estado.as_str(), vezes), ("agendado", 0));
}
