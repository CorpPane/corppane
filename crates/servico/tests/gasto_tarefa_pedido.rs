#![forbid(unsafe_code)]
//! Testes de integração de contabilização e exposição de gasto (tokens + US$)
//! por pedido/sessão e por tarefa no novo núcleo.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nucleo_regras::regras::AreaDefinicao;
use serde_json::{Value, json};
use servico::banco::{self, NOS, SESSOES};
use servico::canal::No;
use servico::config::{Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{AberturaEmVoo, Srv, montar_app, projecao};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const ORIGEM_OK: &str = "https://tela.exemplo";
const TOKEN_ANA: &str = "tok-gasto-ana-0123456789abcdef";
const TOKEN_BOB: &str = "tok-gasto-bob-0123456789abcdef";

struct Resp {
    status: u16,
    corpo: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }
}

fn desfazer_chunked(mut r: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = r.windows(2).position(|w| w == b"\r\n") {
        let n = usize::from_str_radix(String::from_utf8_lossy(&r[..i]).trim(), 16).unwrap_or(0);
        r = &r[i + 2..];
        if n == 0 || r.len() < n {
            break;
        }
        out.extend_from_slice(&r[..n]);
        r = &r[n..];
        r = r.strip_prefix(b"\r\n").unwrap_or(r);
    }
    out
}

async fn http_req(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, &str)],
    corpo: Option<&[u8]>,
) -> Res<Resp> {
    let dados = corpo.unwrap_or(&[]);
    let mut req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        dados.len()
    );
    if !dados.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    let mut s = TcpStream::connect(("127.0.0.1", porta)).await?;
    s.write_all(req.as_bytes()).await?;
    if !dados.is_empty() {
        s.write_all(dados).await?;
    }

    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut buf)).await??;
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).into_owned();
    let resto = buf.get(i + 4..).unwrap_or_default();
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabs: HashMap<String, Vec<String>> = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabs.entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    let corpo = if cabs
        .get("transfer-encoding")
        .is_some_and(|v| v.iter().any(|x| x.eq_ignore_ascii_case("chunked")))
    {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Ok(Resp { status, corpo })
}

struct AmbienteGasto {
    _dir: tempfile::TempDir,
    porta: u16,
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    pasta_n2: PathBuf,
    pasta_trabalho: String,
    parar: watch::Sender<bool>,
}

impl Drop for AmbienteGasto {
    fn drop(&mut self) {
        let _ = self.parar.send(true);
    }
}

async fn subir_ambiente() -> Res<AmbienteGasto> {
    let dir = tempfile::tempdir()?;
    let pasta_srv = dir.path().join("srv");
    let pasta_n2 = dir.path().join("n2");
    std::fs::create_dir_all(&pasta_srv)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700))?;
    }
    let pasta_trab = pasta_n2.join("areas").join("trabalho");
    std::fs::create_dir_all(pasta_trab.join("operacao").join("tarefas"))?;
    std::fs::create_dir_all(pasta_trab.join("scripts"))?;
    std::fs::write(pasta_trab.join("scripts").join("tarefas.mjs"), "// stub\n")?;
    let pasta_rest = pasta_n2.join("areas").join("restrita");
    std::fs::create_dir_all(&pasta_rest)?;

    let mut cfg_srv = Config {
        pasta_dados: pasta_srv.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>()?,
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta_srv.join("dummy.crt"),
        chave_tls: pasta_srv.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>()?,
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 30,
        prazo_abrir_s: 60,
        token: vec![
            Token {
                resumo: format!("sha256:{}", sha256_hex(TOKEN_ANA)),
                pessoa: "ana@exemplo.com".to_owned(),
                nome: "Ana".to_owned(),
                papel: Papel::Administrador,
                tipo_ator: TipoAtor::Pessoa,
                escopos: Vec::new(),
            },
            Token {
                resumo: format!("sha256:{}", sha256_hex(TOKEN_BOB)),
                pessoa: "bob@exemplo.com".to_owned(),
                nome: "Bob".to_owned(),
                papel: Papel::Usuario,
                tipo_ator: TipoAtor::Pessoa,
                escopos: Vec::new(),
            },
        ],
        origens_permitidas: vec![ORIGEM_OK.to_owned()],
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
        // : régua do `%` da semana 20x como em produção (sem conta 20x calibrada).
        gasto: servico::config::GastoConfig {
            semanal_20x_usd: Some(2100.0),
        },
        distribuicao: Default::default(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
    };
    // Hermético (igual a `i2_comum`): desliga o coletor de rede para não ler `/proc` do host
    // nem gravar `rede_marcos_interface` em `nucleo.db` no meio do teste de cache por `data_version`.
    cfg_srv.cadernos.c11_rede.coletor = false;

    let srv = Srv::novo(cfg_srv)?;

    let mut cfg_n2 = ConfigNucleoDominio::padrao(pasta_n2.clone());
    let pasta_trabalho = pasta_trab.to_string_lossy().into_owned();
    cfg_n2.areas = vec![
        AreaDefinicao {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            caminho: pasta_trabalho.clone(),
            membros: Vec::new(),
        },
        AreaDefinicao {
            id: "restrita".to_owned(),
            nome: "Restrita Bob".to_owned(),
            caminho: pasta_rest.to_string_lossy().into_owned(),
            membros: vec!["bob@exemplo.com".to_owned()],
        },
    ];

    let nucleo =
        NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &[], &[]).await?;
    for (conta, usuario) in [("ana@exemplo.com", "ana"), ("bob@exemplo.com", "bob")] {
        nucleo
            .areas_srv
            .registrar_identidade(conta, conta, Some(usuario), servico::nucleo::agora_ms())
            .await?;
    }

    // Semeia dois nós: no-ana (dono Ana) e no-bob (dono Bob, isolado).
    srv.banco.transacao(|tx| {
        banco::gravar(
            tx,
            NOS,
            "no-ana",
            &No {
                no: "no-ana".to_owned(),
                chave_publica: "pk-ana".to_owned(),
                impressao_digital: "fp-ana".to_owned(),
                dono: "ana@exemplo.com".to_owned(),
                autorizados: Vec::new(),
                estado: "ativo".to_owned(),
                maquina: "vps-ana".to_owned(),
                nome: None,
                usuario: "ana".to_owned(),
                motor: Some("1".to_owned()),
                ultimo_seq: 0,
                epoca: None,
                versao_incompativel: false,
                ultimo_no_estado: None,
                sinal_de_vida: None,
                criado_em: "2026-12-03T00:00:00Z".to_owned(),
            },
        )?;
        banco::gravar(
            tx,
            NOS,
            "no-bob",
            &No {
                no: "no-bob".to_owned(),
                chave_publica: "pk-bob".to_owned(),
                impressao_digital: "fp-bob".to_owned(),
                dono: "bob@exemplo.com".to_owned(),
                autorizados: Vec::new(),
                estado: "ativo".to_owned(),
                maquina: "vps-bob".to_owned(),
                nome: None,
                usuario: "bob".to_owned(),
                motor: Some("1".to_owned()),
                ultimo_seq: 0,
                epoca: None,
                versao_incompativel: false,
                ultimo_no_estado: None,
                sinal_de_vida: None,
                criado_em: "2026-12-03T00:00:00Z".to_owned(),
            },
        )
    })?;

    let app = montar_app(srv.clone(), Some(nucleo.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let porta = listener.local_addr()?.port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(listener)?;
    let (parar_tx, mut parar_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>())
            .with_graceful_shutdown(async move {
                let _ = parar_rx.changed().await;
            })
            .await;
    });

    Ok(AmbienteGasto {
        _dir: dir,
        porta,
        srv,
        nucleo,
        pasta_n2,
        pasta_trabalho,
        parar: parar_tx,
    })
}

fn voo_teste(
    pessoa: &str,
    sessao_mae: Option<&str>,
    delegacao: Option<Value>,
    tarefa_id: Option<&str>,
) -> AberturaEmVoo {
    AberturaEmVoo {
        id: 1,
        pessoa: pessoa.to_owned(),
        area: Some("trabalho".to_owned()),
        sessao_mae: sessao_mae.map(str::to_owned),
        delegacao,
        tarefa_id: tarefa_id.map(str::to_owned),
        item_id: None,
        dados: json!({}),
        conta_resolvida: None,
        chave: None,
        resumo_conteudo: String::new(),
        geracao_conexao: 1,
        criada_em: Instant::now(),
        reconectou_em: None,
        cmd_ids: Vec::new(),
    }
}

fn aplicar_eventos(
    srv: &Srv,
    no_id: &str,
    em_voo: Option<&AberturaEmVoo>,
    eventos: &[Value],
) -> Res<()> {
    srv.banco.transacao(|tx| {
        let mut no: No = banco::ler(tx, NOS, no_id)?.ok_or_else(|| "nó ausente".to_owned())?;
        let mut voo = em_voo;
        for (idx, ev) in eventos.iter().enumerate() {
            let consumiu = projecao::aplicar(tx, &mut no, ev, Some((idx + 1) as u64), voo)?;
            if consumiu {
                voo = None;
            }
        }
        banco::gravar(tx, NOS, no_id, &no)?;
        Ok(())
    })?;
    Ok(())
}

fn bearer(tok: &str) -> String {
    format!("Bearer {tok}")
}

#[tokio::test]
async fn t01_gasto_por_pedido_arvore_isolamento_e_modelos() -> Res<()> {
    let amb = subir_ambiente().await?;

    // 1) Sessão mãe da Ana com custo informado cumulativo + reinício do adaptador no meio.
    let voo_mae = voo_teste("ana@exemplo.com", None, None, Some("tar-demo"));
    aplicar_eventos(
        &amb.srv,
        "no-ana",
        Some(&voo_mae),
        &[
            json!({
                "sessao": "sess-mae", "nome": "sessao.aberta",
                "dados": { "agente": "claude", "modelo": "claude-opus-4-6", "pasta": amb.pasta_trabalho, "perfil": "p1", "modo": { "classe": "pergunta_sempre" } }
            }),
            json!({ "sessao": "sess-mae", "nome": "sessao.info", "dados": { "titulo": "Pedido principal" } }),
            json!({ "sessao": "sess-mae", "nome": "turno.inicio", "dados": { "turno": "t1", "pedido": { "texto": "Rodar análise" } } }),
            json!({ "sessao": "sess-mae", "nome": "uso", "dados": { "contexto_usado": 12000, "janela": 200000, "custo": { "valor": "0.10", "moeda": "USD" } } }),
            json!({ "sessao": "sess-mae", "nome": "turno.fim", "dados": { "turno": "t1", "motivo": "fim", "tokens": { "entrada": 2000, "saida": 1000, "cache_lida": 9000, "total": 12000 } } }),
            // Reinício de processo do agente: contador cumulativo reinicia em 0.04
            json!({ "sessao": "sess-mae", "nome": "sessao.estado", "dados": { "estado": "dormindo" } }),
            json!({ "sessao": "sess-mae", "nome": "turno.inicio", "dados": { "turno": "t2", "pedido": { "texto": "Continuar" } } }),
            json!({ "sessao": "sess-mae", "nome": "uso", "dados": { "contexto_usado": 15000, "janela": 200000, "custo": { "valor": "0.04", "moeda": "USD" } } }),
            json!({ "sessao": "sess-mae", "nome": "turno.fim", "dados": { "turno": "t2", "motivo": "fim", "tokens": { "entrada": 1000, "saida": 500, "cache_lida": 1500, "total": 3000 } } }),
        ],
    )?;

    // 2) Sessão filha da Ana sem `uso.custo`: deve estimar pela tabela de preços (gemini-2.5-pro: $1.25/1M in, $10/1M out).
    let voo_filha = voo_teste(
        "ana@exemplo.com",
        Some("sess-mae"),
        Some(json!({ "agente": "revisor", "slug": "revisor", "assunto": "Revisão" })),
        None,
    );
    aplicar_eventos(
        &amb.srv,
        "no-ana",
        Some(&voo_filha),
        &[
            json!({
                "sessao": "sess-filha", "nome": "sessao.aberta",
                "dados": { "agente": "gemini", "modelo": "gemini-2.5-pro", "pasta": amb.pasta_trabalho, "perfil": "p2", "modo": { "classe": "planejamento" } }
            }),
            json!({ "sessao": "sess-filha", "nome": "sessao.info", "dados": { "titulo": "Revisão da entrega" } }),
            json!({ "sessao": "sess-filha", "nome": "turno.inicio", "dados": { "turno": "tf1", "pedido": { "texto": "Revisar" } } }),
            // OpenAI/Gemini style: entrada já inclui cache_lida (total == entrada + saida) -> 400k fora de cache + 600k cache_lida (0.1x) + 100k saida
            // Custo = 0.4 * 1.25 + 0.6 * 0.125 + 0.1 * 10 = 0.50 + 0.075 + 1.00 = US$ 1.575
            json!({ "sessao": "sess-filha", "nome": "turno.fim", "dados": { "turno": "tf1", "motivo": "fim", "tokens": { "entrada": 1000000, "saida": 100000, "cache_lida": 600000, "total": 1100000 } } }),
        ],
    )?;

    // 3) Sessão invasora de Bob apontando como filha de sess-mae (anti-IDOR: NÃO pode entrar no rollup da Ana!)
    let voo_bob = voo_teste("bob@exemplo.com", Some("sess-mae"), None, None);
    aplicar_eventos(
        &amb.srv,
        "no-bob",
        Some(&voo_bob),
        &[
            json!({
                "sessao": "sess-bob-invasora", "nome": "sessao.aberta",
                "dados": { "agente": "claude", "modelo": "claude-opus-4-6", "pasta": amb.pasta_trabalho, "perfil": "pb", "modo": { "classe": "pergunta_sempre" } }
            }),
            json!({ "sessao": "sess-bob-invasora", "nome": "uso", "dados": { "contexto_usado": 99999, "janela": 200000, "custo": { "valor": "99.00", "moeda": "USD" } } }),
            json!({ "sessao": "sess-bob-invasora", "nome": "turno.fim", "dados": { "turno": "tb1", "motivo": "fim", "tokens": { "entrada": 500000, "saida": 500000, "total": 1000000 } } }),
        ],
    )?;

    // 4) Sessão com modelo desconhecido sem `uso.custo`: não pode inventar US$ 0,00 (origem_custo = "indisponivel").
    let voo_desc = voo_teste("ana@exemplo.com", None, None, None);
    aplicar_eventos(
        &amb.srv,
        "no-ana",
        Some(&voo_desc),
        &[
            json!({
                "sessao": "sess-desconhecido", "nome": "sessao.aberta",
                "dados": { "agente": "custom", "modelo": "modelo-proprietario-zz9", "pasta": amb.pasta_trabalho, "perfil": "p3", "modo": { "classe": "pergunta_sempre" } }
            }),
            json!({ "sessao": "sess-desconhecido", "nome": "turno.fim", "dados": { "turno": "td1", "motivo": "fim", "tokens": { "entrada": 3000, "saida": 1000, "total": 4000 } } }),
        ],
    )?;

    // Valida GET /api/v1/sessoes para Ana
    let auth_ana = bearer(TOKEN_ANA);
    let r_lista = http_req(
        amb.porta,
        "GET",
        "/api/v1/sessoes?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert_eq!(r_lista.status, 200);
    let j_lista = r_lista.json();
    let sessoes = j_lista["sessoes"].as_array().ok_or("sessoes ausente")?;
    let item_mae = sessoes
        .iter()
        .find(|x| x["sessao"] == "sess-mae")
        .ok_or("sess-mae ausente")?;
    // Proprio = 15.000 tokens, US$ 0.14 (0.10 + 0.04)
    assert_eq!(item_mae["gasto"]["proprio"]["tokens_total"], 15000);
    assert_eq!(item_mae["gasto"]["proprio"]["custo_micros"], 140_000);
    assert_eq!(item_mae["gasto"]["proprio"]["origem_custo"], "informado");
    // Total = mae (15k / 0.14) + filha (1.1M / 1.575), SEM sess-bob-invasora!
    assert_eq!(item_mae["gasto"]["delegados_sessoes"], 1);
    assert_eq!(item_mae["gasto"]["total"]["tokens_total"], 1_115_000);
    assert_eq!(item_mae["gasto"]["total"]["custo_micros"], 1_715_000);
    assert_eq!(item_mae["gasto"]["total"]["origem_custo"], "misto");
    // : a lista leva a régua da semana 20x dentro do `gasto`.
    assert_eq!(item_mae["gasto"]["semanal_20x"]["usd"], 2100.0);
    assert_eq!(item_mae["gasto"]["semanal_20x"]["fonte"], "config");

    let item_desc = sessoes
        .iter()
        .find(|x| x["sessao"] == "sess-desconhecido")
        .ok_or("sess-desconhecido ausente")?;
    assert_eq!(item_desc["gasto"]["proprio"]["tokens_total"], 4000);
    assert_eq!(item_desc["gasto"]["proprio"]["custo_micros"], 0);
    assert_eq!(
        item_desc["gasto"]["proprio"]["origem_custo"],
        "indisponivel"
    );

    // Valida GET /api/v1/sessoes/sess-mae: sem vazamento de gasto_estado interno, com por_modelo, filhas, por_turno e tarefas_ids
    let r_det = http_req(
        amb.porta,
        "GET",
        "/api/v1/sessoes/sess-mae",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert_eq!(r_det.status, 200);
    let j_det = r_det.json();
    let ses = &j_det["sessao"];
    assert!(
        ses.get("gasto_estado").is_none(),
        "gasto_estado interno não deve vazar na API pública"
    );
    assert_eq!(ses["gasto"]["total"]["custo_micros"], 1_715_000);
    assert_eq!(ses["gasto"]["filhas"].as_array().map(Vec::len), Some(1));
    assert_eq!(ses["gasto"]["filhas"][0]["sessao"], "sess-filha");
    assert_eq!(ses["gasto"]["por_modelo"].as_array().map(Vec::len), Some(2));
    assert_eq!(ses["gasto"]["por_turno"]["t1"]["custo_micros"], 100_000);
    assert_eq!(ses["gasto"]["por_turno"]["t2"]["custo_micros"], 40_000);
    assert_eq!(ses["gasto"]["tarefas_ids"], json!(["tar-demo"]));
    assert_eq!(ses["gasto"]["semanal_20x"]["usd"], 2100.0);

    // Valida evento ao vivo `gasto.atualizado`: entrega ao dono Ana, nunca ao Bob
    let mut rx = amb.srv.avisos.subscribe();
    servico::gasto::notificar_atualizacao(&amb.srv, "ana@exemplo.com", "sess-filha");
    let mut vistos_ids = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if ev.nome == "gasto.atualizado" {
            assert!(
                matches!(ev.publico, servico::Publico::Pessoa(ref p) if p == "ana@exemplo.com")
            );
            if let Some(sid) = ev.dados["sessao"].as_str() {
                vistos_ids.push(sid.to_owned());
            }
        }
    }
    assert!(vistos_ids.contains(&"sess-filha".to_owned()));
    assert!(vistos_ids.contains(&"sess-mae".to_owned()));

    Ok(())
}

#[tokio::test]
async fn t02_gasto_por_tarefa_orq_multi_fontes_e_anti_idor() -> Res<()> {
    let amb = subir_ambiente().await?;

    // Cria duas tarefas reais na área trabalho + uma concluída via retrato de tarefas.
    let pasta_tar = amb.pasta_n2.join("tarefas");
    std::fs::create_dir_all(&pasta_tar)?;
    std::fs::write(
        pasta_tar.join("area-trabalho.json"),
        json!({
            "tipo": "retrato",
            "em": servico::nucleo::agora_ms(),
            "area": "trabalho",
            "tarefas": [
                {
                    "id": "tar-alfa",
                    "titulo": "Entrega Alfa",
                    "status": "em-andamento",
                    "owner": "orquestrador-101",
                    "historico": [
                        { "quando": 1000, "evento": "fazer", "por": "ana", "nota": "Enviado no pedido #501" }
                    ]
                },
                {
                    "id": "tar-beta",
                    "titulo": "Entrega Beta",
                    "status": "em-andamento",
                    "owner": null,
                    "historico": []
                }
            ],
            "concluidas": [
                {
                    "id": "tar-gama",
                    "titulo": "Entrega Gama concluída",
                    "status": "concluidas",
                    "owner": null,
                    "historico": []
                }
            ]
        })
        .to_string(),
    )?;

    // Popula conversas (101 com sessoes_antes + sub-conversa 102) e item 501 no nucleo.db
    let pool = amb.nucleo.pool_nucleo();
    sqlx::query(
        "INSERT INTO conversas (id, email, titulo, area_trabalho, cwd, agente, situacao, sessao, sessoes_antes, mae_id, criado_em, atualizado_em) \
         VALUES (101, 'ana@exemplo.com', 'Conv Alfa', 'trabalho', ?1, 'claude', 'trabalhando', 's-alfa-2', '[\"s-alfa-1\"]', NULL, 1000, 1000), \
                (102, 'ana@exemplo.com', 'Subconv Alfa', 'trabalho', ?1, 'codex', 'concluida', 's-alfa-sub', '[]', 101, 1000, 1000)",
    )
    .bind(&amb.pasta_trabalho)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO itens (id, email, texto, estado, conversa_id, area_trabalho, criado_em) \
         VALUES (501, 'ana@exemplo.com', 'Toca a tarefa `tar-alfa`', 'em_andamento', 101, 'trabalho', 1000)",
    )
    .execute(pool)
    .await?;

    // Semeia preço customizado em `benchmarks` para validar sobrecarga viva da tabela do banco
    sqlx::query(
        "INSERT INTO benchmarks (especialidade, fonte, atualizado_em, ranking) VALUES ('codigo', 'teste', 1000, ?1)",
    )
    .bind(
        json!([
            {
                "harness": "custom-bench",
                "modelo": "bench-pro-1",
                "esforco": "alto",
                "nome": "Bench Pro 1",
                "score": 95.0,
                "precoIn": 2.0,
                "precoOut": 8.0,
                "motivo": "teste"
            }
        ])
        .to_string(),
    )
    .execute(pool)
    .await?;

    // Sessões de tar-alfa: s-alfa-1 (anterior), s-alfa-2 (atual) e s-alfa-sub (sub-conversa)
    for (sid, custo, tok) in [
        ("s-alfa-1", "0.20", 10000u64),
        ("s-alfa-2", "0.35", 18000u64),
        ("s-alfa-sub", "0.15", 7000u64),
    ] {
        let voo = voo_teste("ana@exemplo.com", None, None, None);
        aplicar_eventos(
            &amb.srv,
            "no-ana",
            Some(&voo),
            &[
                json!({
                    "sessao": sid, "nome": "sessao.aberta",
                    "dados": { "agente": "claude", "modelo": "claude-sonnet-4-6", "pasta": amb.pasta_trabalho, "perfil": "p1", "modo": { "classe": "pergunta_sempre" } }
                }),
                json!({ "sessao": sid, "nome": "uso", "dados": { "custo": { "valor": custo, "moeda": "USD" } } }),
                json!({ "sessao": sid, "nome": "turno.fim", "dados": { "turno": "t1", "motivo": "fim", "tokens": { "entrada": tok / 2, "saida": tok / 2, "total": tok } } }),
            ],
        )?;
    }

    // Sessão multi-tarefa: turno 1 em tar-beta, turno 2 em tar-gama (atribuição separada sem somar tudo em ambas!)
    let voo_multi = voo_teste("ana@exemplo.com", None, None, None);
    aplicar_eventos(
        &amb.srv,
        "no-ana",
        Some(&voo_multi),
        &[
            json!({
                "sessao": "s-multi", "nome": "sessao.aberta",
                "dados": { "agente": "custom-bench", "modelo": "bench-pro-1", "pasta": amb.pasta_trabalho, "perfil": "p1", "modo": { "classe": "pergunta_sempre" } }
            }),
            json!({ "sessao": "s-multi", "nome": "turno.inicio", "dados": { "turno": "tm1", "pedido": { "texto": "Toca a tarefa `tar-beta` com prioridade" } } }),
            // 500k in * $2/1M + 100k out * $8/1M = $1.00 + $0.80 = $1.80 (via tabela `benchmarks` do banco!)
            json!({ "sessao": "s-multi", "nome": "turno.fim", "dados": { "turno": "tm1", "motivo": "fim", "tokens": { "entrada": 500000, "saida": 100000, "total": 600000 } } }),
            json!({ "sessao": "s-multi", "nome": "turno.inicio", "dados": { "turno": "tm2", "pedido": { "texto": "Agora toca a tarefa `tar-gama`" } } }),
            // 250k in * $2/1M + 50k out * $8/1M = $0.50 + $0.40 = $0.90
            json!({ "sessao": "s-multi", "nome": "turno.fim", "dados": { "turno": "tm2", "motivo": "fim", "tokens": { "entrada": 250000, "saida": 50000, "total": 300000 } } }),
        ],
    )?;

    // Verifica GET /api/orq/tarefas
    let auth_ana = bearer(TOKEN_ANA);
    let r_tars = http_req(
        amb.porta,
        "GET",
        "/api/orq/tarefas?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert_eq!(r_tars.status, 200);
    let j_tars = r_tars.json();
    let alfa = j_tars["tarefas"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == "tar-alfa"))
        .ok_or("tar-alfa ausente")?;
    // tar-alfa = s-alfa-1 (10k / 0.20) + s-alfa-2 (18k / 0.35) + s-alfa-sub (7k / 0.15) = 35k / US$ 0.70 (sem contagem dupla!)
    assert_eq!(alfa["gasto"]["tokens_total"], 35000);
    assert_eq!(alfa["gasto"]["custo_micros"], 700_000);
    assert_eq!(alfa["gasto"]["origem_custo"], "informado");

    let beta = j_tars["tarefas"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == "tar-beta"))
        .ok_or("tar-beta ausente")?;
    assert_eq!(beta["gasto"]["tokens_total"], 600_000);
    assert_eq!(beta["gasto"]["custo_micros"], 1_800_000);
    assert_eq!(beta["gasto"]["origem_custo"], "estimado");

    let gama = j_tars["concluidas"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == "tar-gama"))
        .ok_or("tar-gama ausente")?;
    assert_eq!(gama["gasto"]["tokens_total"], 300_000);
    assert_eq!(gama["gasto"]["custo_micros"], 900_000);
    assert_eq!(gama["gasto"]["origem_custo"], "estimado");

    assert_eq!(j_tars["gasto_resumo"]["tarefas_com_gasto"], 3);
    assert_eq!(j_tars["gasto_resumo"]["total"]["tokens_total"], 935_000);
    assert_eq!(j_tars["gasto_resumo"]["total"]["custo_micros"], 3_400_000);
    // : régua em cada tarefa, no resumo e no total do resumo.
    assert_eq!(alfa["gasto"]["semanal_20x"]["usd"], 2100.0);
    assert_eq!(j_tars["gasto_resumo"]["semanal_20x"]["usd"], 2100.0);
    assert_eq!(
        j_tars["gasto_resumo"]["total"]["semanal_20x"]["usd"],
        2100.0
    );

    // Verifica GET /api/orq/tarefas/tar-alfa/gasto
    let r_det = http_req(
        amb.porta,
        "GET",
        "/api/orq/tarefas/tar-alfa/gasto?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert_eq!(r_det.status, 200);
    let j_det = r_det.json();
    assert_eq!(j_det["tarefa_id"], "tar-alfa");
    assert_eq!(j_det["resumo"]["tokens_total"], 35000);
    assert_eq!(j_det["resumo"]["custo_micros"], 700_000);
    assert_eq!(j_det["resumo"]["semanal_20x"]["usd"], 2100.0);
    assert_eq!(j_det["por_sessao"].as_array().map(Vec::len), Some(3));
    assert_eq!(j_det["por_modelo"].as_array().map(Vec::len), Some(1));

    // Verifica GET /api/orq/gasto
    let r_area = http_req(
        amb.porta,
        "GET",
        "/api/orq/gasto?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert_eq!(r_area.status, 200);
    let j_area = r_area.json();
    assert_eq!(j_area["total"]["tokens_total"], 935_000);
    assert_eq!(j_area["total"]["custo_micros"], 3_400_000);
    assert!(j_area["por_pedido"].as_array().map(Vec::len).unwrap_or(0) >= 4);
    assert_eq!(j_area["por_tarefa"].as_array().map(Vec::len), Some(3));
    assert_eq!(j_area["semanal_20x"]["usd"], 2100.0);
    assert_eq!(j_area["total"]["semanal_20x"]["usd"], 2100.0);
    assert_eq!(
        j_area["por_pedido"][0]["gasto"]["semanal_20x"]["usd"],
        2100.0
    );
    assert_eq!(
        j_area["por_tarefa"][0]["gasto"]["semanal_20x"]["usd"],
        2100.0
    );

    // Verifica GET /api/orq/estado: conversa 101 e item 501 têm `gasto` preenchido
    let r_est = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert_eq!(r_est.status, 200);
    let j_est = r_est.json();
    let item501 = j_est["itens"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == 501))
        .ok_or("item 501 ausente em /api/orq/estado")?;
    assert_eq!(item501["gasto"]["tokens_total"], 35000);
    assert_eq!(item501["gasto"]["custo_micros"], 700_000);
    assert_eq!(item501["gasto"]["semanal_20x"]["usd"], 2100.0);

    // Anti-IDOR: Bob não tem acesso às sessões de Ana na área trabalho (vê 0) e Ana não vê área restrita de Bob se tentar acesso inválido
    let auth_bob = bearer(TOKEN_BOB);
    let r_bob = http_req(
        amb.porta,
        "GET",
        "/api/orq/tarefas/tar-alfa/gasto?area=trabalho",
        &[("Authorization", &auth_bob)],
        None,
    )
    .await?;
    assert_eq!(r_bob.status, 200);
    let j_bob = r_bob.json();
    assert_eq!(
        j_bob["resumo"]["tokens_total"], 0,
        "Bob nunca pode ver gasto de sessões da Ana"
    );
    assert_eq!(j_bob["resumo"]["custo_micros"], 0);

    // ID de tarefa malicioso é rejeitado com 400
    let r_inv = http_req(
        amb.porta,
        "GET",
        "/api/orq/tarefas/..%2Fetc/gasto?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert!(r_inv.status == 400 || r_inv.status == 404);

    // Confirma que SESSOES tem gasto_estado persistido (sem quebrar nada no banco)
    let raw: Option<Value> = amb.srv.banco.ler(SESSOES, "s-multi")?;
    assert!(raw.as_ref().and_then(|v| v.get("gasto_estado")).is_some());

    Ok(())
}

#[tokio::test]
async fn t03_orq_estado_coalescing_enriquecimento_subarvore_e_read_after_write() -> Res<()> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Barrier;

    let amb = subir_ambiente().await?;
    let pool = amb.nucleo.pool_nucleo();
    let pool_ev = amb.nucleo.pool_eventos();
    let agora = servico::nucleo::agora_ms();

    // 1) Coalescing determinístico + cache validado por `PRAGMA data_version`
    //    (`resolver_estado_orq_incremental`, usado por `GET /api/orq/estado`):
    //    20 chamadas simultâneas na mesma chave executam o cálculo exatamente 1 vez;
    //    cancelamento do líder não derruba seguidores; chaves diferentes isolam;
    //    chamada sem escrita reaproveita o snapshot; escrita no SQLite invalida imediatamente.
    use servico::nucleo::estado::{PedidoEstadoOrqIncremental, SaidaEstadoOrq};

    let execucoes = Arc::new(AtomicUsize::new(0));
    let barreira_inicio = Arc::new(Barrier::new(2));
    let barreira_liberar = Arc::new(Barrier::new(2));
    let chave_a = servico::nucleo::estado::ChaveEstadoOrq {
        pessoa_casca: "ana@exemplo.com".to_owned(),
        email: "ana@exemplo.com".to_owned(),
        area_id: "trabalho".to_owned(),
        aba: String::new(),
        busca: None,
    };
    let chave_b = servico::nucleo::estado::ChaveEstadoOrq {
        pessoa_casca: "bob@exemplo.com".to_owned(),
        email: "bob@exemplo.com".to_owned(),
        area_id: "trabalho".to_owned(),
        aba: String::new(),
        busca: None,
    };

    let lider = {
        let n = Arc::clone(&amb.nucleo);
        let c = chave_a.clone();
        let ex = Arc::clone(&execucoes);
        let bi = Arc::clone(&barreira_inicio);
        let bl = Arc::clone(&barreira_liberar);
        tokio::spawn(async move {
            n.resolver_estado_orq_incremental(
                c,
                PedidoEstadoOrqIncremental::default(),
                move |_, _| async move {
                    ex.fetch_add(1, Ordering::SeqCst);
                    bi.wait().await;
                    bl.wait().await;
                    Ok(json!({"ok": true, "rodada": 1}))
                },
            )
            .await
        })
    };
    barreira_inicio.wait().await;

    let mut seguidores = Vec::new();
    for _ in 0..19 {
        let n = Arc::clone(&amb.nucleo);
        let c = chave_a.clone();
        let ex = Arc::clone(&execucoes);
        seguidores.push(tokio::spawn(async move {
            n.resolver_estado_orq_incremental(
                c,
                PedidoEstadoOrqIncremental::default(),
                move |_, _| async move {
                    ex.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({"nao": "deveria"}))
                },
            )
            .await
        }));
    }
    // Chave diferente (Bob) não se mistura com Ana e completa imediatamente.
    let res_bob = amb
        .nucleo
        .resolver_estado_orq_incremental(
            chave_b,
            PedidoEstadoOrqIncremental::default(),
            |_, _| async { Ok(json!({"dono": "bob"})) },
        )
        .await
        .map_err(|e| e.mensagem)?;
    match res_bob {
        SaidaEstadoOrq::Corpo {
            bytes,
            versao,
            eh_delta,
            ..
        } => {
            assert!(!eh_delta);
            assert!(versao.starts_with("e1:"));
            let v: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(v["dono"], "bob");
            assert_eq!(v["versao"], versao);
        }
        SaidaEstadoOrq::NaoModificado { .. } => return Err("bob não podia retornar 304".into()),
    }

    // Dá chance aos 19 seguidores se inscreverem no watch e então aborta o líder!
    tokio::task::yield_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    lider.abort();
    barreira_liberar.wait().await;

    for h in seguidores {
        let r = h.await?.map_err(|e| e.mensagem)?;
        match r {
            SaidaEstadoOrq::Corpo {
                bytes,
                versao,
                eh_delta,
                ..
            } => {
                assert!(!eh_delta);
                assert!(versao.starts_with("e1:"));
                let v: Value = serde_json::from_slice(&bytes)?;
                assert_eq!(v["ok"], true);
                assert_eq!(v["rodada"], 1);
            }
            SaidaEstadoOrq::NaoModificado { .. } => {
                return Err("seguidor não podia retornar 304".into());
            }
        }
    }
    assert_eq!(
        execucoes.load(Ordering::SeqCst),
        1,
        "20 chamadas simultâneas da mesma chave devem executar o cálculo apenas 1 vez"
    );

    // Chamada subsequente sem nenhuma escrita no banco reaproveita o snapshot (hit de camada 1).
    let r_hit = amb
        .nucleo
        .resolver_estado_orq_incremental(
            chave_a.clone(),
            PedidoEstadoOrqIncremental::default(),
            |_, _| async { Ok(json!({"nao": "deveria_recalcular"})) },
        )
        .await
        .map_err(|e| e.mensagem)?;
    match r_hit {
        SaidaEstadoOrq::Corpo {
            bytes, do_cache, ..
        } => {
            assert!(do_cache, "sem escrita no SQLite deve responder do cache");
            let v: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(v["rodada"], 1);
        }
        SaidaEstadoOrq::NaoModificado { .. } => {
            return Err("hit sem If-None-Match não é 304".into());
        }
    }
    assert_eq!(execucoes.load(Ordering::SeqCst), 1);

    // Qualquer escrita no SQLite invalida imediatamente via `PRAGMA data_version` (sem cache stale).
    sqlx::query(
        "INSERT OR REPLACE INTO empresa_config (chave, valor, atualizado_em) \
         VALUES ('t03_invalida_cache', '1', ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await?;
    let ex2 = Arc::clone(&execucoes);
    let r2 = amb
        .nucleo
        .resolver_estado_orq_incremental(
            chave_a,
            PedidoEstadoOrqIncremental::default(),
            move |_, _| async move {
                ex2.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true, "rodada": 2}))
            },
        )
        .await
        .map_err(|e| e.mensagem)?;
    match r2 {
        SaidaEstadoOrq::Corpo {
            bytes, do_cache, ..
        } => {
            assert!(
                !do_cache,
                "escrita no SQLite deve invalidar cache imediatamente"
            );
            let v: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(v["ok"], true);
            assert_eq!(v["rodada"], 2);
        }
        SaidaEstadoOrq::NaoModificado { .. } => return Err("r2 não podia retornar 304".into()),
    }
    assert_eq!(execucoes.load(Ordering::SeqCst), 2);

    // 2) Enriquecimento enxuto em `GET /api/orq/estado` com sub-conversa (`mae_id`),
    //    `sessoes_antes`, sessão filha (`servico_sessoes_filhas`) e ruído de itens/registro.
    for (sid, mae, custo, tok, turno) in [
        ("s-raiz", None, "0.10", 1500u64, "t1"),
        ("s-filha-ses", Some("s-raiz"), "0.20", 2500u64, "t2"),
        ("s-antes", None, "0.30", 3500u64, "t3"),
        ("s-subconv", None, "0.40", 4500u64, "t4"),
    ] {
        let voo = voo_teste("ana@exemplo.com", mae, None, None);
        aplicar_eventos(
            &amb.srv,
            "no-ana",
            Some(&voo),
            &[
                json!({
                    "sessao": sid, "nome": "sessao.aberta",
                    "dados": { "agente": "claude", "modelo": "claude-sonnet-4-6", "pasta": amb.pasta_trabalho, "perfil": "p1", "modo": { "classe": "pergunta_sempre" } }
                }),
                json!({ "sessao": sid, "nome": "uso", "dados": { "custo": { "valor": custo, "moeda": "USD" } } }),
                json!({ "sessao": sid, "nome": "turno.fim", "dados": { "turno": turno, "motivo": "fim", "tokens": { "entrada": tok - 500, "saida": 500, "total": tok } } }),
            ],
        )?;
    }

    sqlx::query(
        "INSERT INTO conversas (id, email, titulo, area_trabalho, cwd, agente, situacao, sessao, sessoes_antes, mae_id, criado_em, atualizado_em) \
         VALUES (701, 'ana@exemplo.com', 'Conv Principal', 'trabalho', ?1, 'claude', 'trabalhando', 's-raiz', '[\"s-antes\"]', NULL, ?2, ?2), \
                (702, 'ana@exemplo.com', 'Subconversa', 'trabalho', ?1, 'claude', 'concluida', 's-subconv', '[]', 701, ?3, ?3)",
    )
    .bind(&amb.pasta_trabalho)
    .bind(agora)
    .bind(agora - 1_000)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO itens (id, email, origem, texto, estado, destino, conversa_id, area, motivo, criado_em, area_trabalho) \
         VALUES (901, 'ana@exemplo.com', 'manual', 'Pedido principal', 'em_andamento', 'nova', 701, 'dev', '', ?1, 'trabalho')",
    )
    .bind(agora)
    .execute(pool)
    .await?;

    // Injeta ruído de 1.500 registros de credencial no `eventos.db` (o mesmo padrão que causava
    // varredura linear na query de `aviso-concluida`) e 300 itens antigos de rotina com texto grande.
    let mut tx_ev = pool_ev.begin().await?;
    for i in 0..1_500_i64 {
        sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES ('ana@exemplo.com', 'sistema', 'credencial.emitida', 'no-ana', '{}', ?1)",
        )
        .bind(agora - i * 1_000)
        .execute(&mut *tx_ev)
        .await?;
    }
    sqlx::query(
        "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
         VALUES ('ana@exemplo.com', 'sistema', 'aviso-concluida', '702', '', ?1)",
    )
    .bind(agora - 500)
    .execute(&mut *tx_ev)
    .await?;
    tx_ev.commit().await?;

    let texto_ruido = "x".repeat(2048);
    let mut tx_nu = pool.begin().await?;
    for i in 0..300_i64 {
        sqlx::query(
            "INSERT INTO itens (id, email, origem, texto, estado, destino, area, motivo, criado_em, area_trabalho) \
             VALUES (?1, 'ana@exemplo.com', 'rotina', ?2, 'entregue', 'nova', 'dev', '', ?3, 'trabalho')",
        )
        .bind(2000 + i)
        .bind(&texto_ruido)
        .bind(agora - 100_000 - i)
        .execute(&mut *tx_nu)
        .await?;
    }
    tx_nu.commit().await?;

    let auth_ana = bearer(TOKEN_ANA);
    let inicio_http = std::time::Instant::now();
    let r = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert_eq!(r.status, 200);
    assert!(
        inicio_http.elapsed() < std::time::Duration::from_secs(5),
        "GET /api/orq/estado demorou demais: {:?}",
        inicio_http.elapsed()
    );
    let j = r.json();
    let conv701 = j["conversas"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == 701))
        .ok_or("conversa 701 ausente em /api/orq/estado")?;
    // Soma das 4 sessões ligadas: s-raiz (1500, 0.10) + s-filha-ses (2500, 0.20)
    // + s-antes (3500, 0.30) + s-subconv (4500, 0.40) = 12000 tokens, 1_000_000 micros.
    assert_eq!(conv701["gasto"]["tokens_total"], 12_000);
    assert_eq!(conv701["gasto"]["custo_micros"], 1_000_000);
    let item901 = j["itens"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == 901))
        .ok_or("item 901 ausente em /api/orq/estado")?;
    assert_eq!(item901["gasto"]["tokens_total"], 12_000);
    assert_eq!(item901["gasto"]["custo_micros"], 1_000_000);

    // 3) Read-after-write: novo item inserido imediatamente após aparece na próxima leitura.
    sqlx::query(
        "INSERT INTO itens (id, email, origem, texto, estado, destino, conversa_id, area, motivo, criado_em, area_trabalho) \
         VALUES (902, 'ana@exemplo.com', 'manual', 'Pedido novo pós-leitura', 'pendente', '', 701, 'dev', '', ?1, 'trabalho')",
    )
    .bind(agora + 1000)
    .execute(pool)
    .await?;
    let r_apos = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert_eq!(r_apos.status, 200);
    let j_apos = r_apos.json();
    let item902 = j_apos["itens"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == 902))
        .ok_or("item 902 inserido após a primeira leitura deve aparecer imediatamente")?;
    assert_eq!(item902["gasto"]["tokens_total"], 12_000);
    assert_eq!(item902["gasto"]["custo_micros"], 1_000_000);

    // 4) Delta HTTP incremental (`?versao=<v1>&modo=delta`) traz o item 902 com gasto preenchido,
    //    e `If-None-Match` da versão mais recente responde `304 Not Modified`.
    let v1 = j["versao"]
        .as_str()
        .ok_or("campo `versao` ausente na 1ª resposta de /api/orq/estado")?;
    let v2 = j_apos["versao"]
        .as_str()
        .ok_or("campo `versao` ausente na 2ª resposta de /api/orq/estado")?;
    assert_ne!(v1, v2);
    let r_delta = http_req(
        amb.porta,
        "GET",
        &format!("/api/orq/estado?area=trabalho&versao={v1}&modo=delta"),
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert_eq!(r_delta.status, 200);
    let j_delta = r_delta.json();
    assert_eq!(j_delta["delta"], true);
    assert_eq!(j_delta["base_versao"], v1);
    assert_eq!(j_delta["versao"], v2);
    let item902_delta = j_delta["colecoes"]["itens"]["alterados"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == 902))
        .ok_or("item 902 deve chegar no delta incremental HTTP")?;
    assert_eq!(item902_delta["gasto"]["tokens_total"], 12_000);
    assert_eq!(item902_delta["gasto"]["custo_micros"], 1_000_000);

    let inm_v2 = format!("W/\"{v2}\"");
    let r_304 = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado?area=trabalho",
        &[("Authorization", &auth_ana), ("If-None-Match", &inm_v2)],
        None,
    )
    .await?;
    assert_eq!(r_304.status, 304);
    assert!(r_304.corpo.is_empty());

    // 5) Ruído operacional (credencial em eventos.db, nos_metricas, heartbeat em servico_nos)
    //    NÃO invalida `304 Not Modified` nem recomputa o estado.
    let exec_antes_ruido = amb.nucleo.total_execucoes_estado_orq();
    sqlx::query(
        "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
         VALUES ('ana@exemplo.com', 'servidor', 'credencial.emitida', 'no-ana', '{}', ?1), \
                ('ana@exemplo.com', 'servidor', 'credencial.revogada', 'no-ana', '{}', ?1)",
    )
    .bind(agora + 2_000)
    .execute(pool_ev)
    .await?;
    sqlx::query(
        "INSERT INTO nos_metricas (no_id, em, cpu_pct, ram_pct, disco_pct, rede_rx_bps, rede_tx_bps) \
         VALUES ('no-ana', ?1, 15.0, 35.0, 60.0, 500, 900)",
    )
    .bind(agora + 2_000)
    .execute(pool)
    .await?;
    sqlx::query(
        "UPDATE servico_nos SET ultimo_seq = ultimo_seq + 1, atualizado_em = atualizado_em + 1 \
         WHERE no_id = 'no-ana'",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
         VALUES ('ultimo_evento_id', '9001', ?1), \
                ('eventos_registro_cursor', '{\"ultimo_id\":9001}', ?1) \
         ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
    )
    .bind(agora / 1000 + 2)
    .execute(pool)
    .await?;

    let r_304_ruido = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado?area=trabalho",
        &[("Authorization", &auth_ana), ("If-None-Match", &inm_v2)],
        None,
    )
    .await?;
    assert_eq!(r_304_ruido.status, 304, "ruído não pode invalidar 304");
    assert_eq!(
        amb.nucleo.total_execucoes_estado_orq(),
        exec_antes_ruido,
        "304 sob ruído não pode recomputar o estado"
    );

    // 6) Novo gasto em uma sessão (`s-raiz`) invalida apenas o necessário e reflete imediatamente.
    let voo_extra = voo_teste("ana@exemplo.com", None, None, None);
    aplicar_eventos(
        &amb.srv,
        "no-ana",
        Some(&voo_extra),
        &[
            json!({ "sessao": "s-raiz", "nome": "uso", "dados": { "custo": { "valor": "0.15", "moeda": "USD" } } }),
            json!({ "sessao": "s-raiz", "nome": "turno.fim", "dados": { "turno": "t1b", "motivo": "fim", "tokens": { "entrada": 700, "saida": 300, "total": 1000 } } }),
        ],
    )?;
    let r_gasto2 = http_req(
        amb.porta,
        "GET",
        "/api/orq/estado?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await?;
    assert_eq!(r_gasto2.status, 200);
    let j_gasto2 = r_gasto2.json();
    let conv701_g2 = j_gasto2["conversas"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == 701))
        .ok_or("conversa 701 ausente após novo gasto")?;
    assert_eq!(conv701_g2["gasto"]["tokens_total"], 13_000);
    assert_eq!(conv701_g2["gasto"]["custo_micros"], 1_050_000);

    Ok(())
}
