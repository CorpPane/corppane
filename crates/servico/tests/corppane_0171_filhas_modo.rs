//! CorpPane 0.17.1 — Frente B (Orquestração de Filhas + Herança Segura de Modo):
//!
//! 1. **P0 — Filha esperando ok da pessoa + `travada` protegida + contrato `orq`:**
//!    - Filha termina o turno com pendência explícita de aprovação humana (`extrair_pendencia_aprovacao`),
//!      entrega `pronta` ou dúvida aberta -> grava `situacao = 'esperando'`, `situacao_de = 'app'`,
//!      emite `sessao.situacao`, não fecha prematuramente a troca da mãe, projeta `estado = "esperando"`
//!      em `equipe.delegados` (nunca `"concluido"`) e expõe `orq.{esperando_ok, motivo_espera,
//!      mae_id, mae_titulo, origem}` em `GET /api/v1/sessoes` e `GET /api/v1/sessoes/{id}`.
//!    - `ao_turno_inicio` com `origem = "colega"` não sobrescreve `situacao = 'travada'`;
//!      `origem = "pessoa"` libera `travada` para `trabalhando`.
//!
//! 2. **P0 — Herança segura de modo + fix `/modo` com motor real (`Mesa`):**
//!    - Mãe `claude` em `sem_permissao` -> filha `claude` (serviço `robo`, sem `modo` no corpo)
//!      herda `sem_permissao` no motor real, grava `modo_herdado_de` e projeta `modo_classe` +
//!      `modo_herdado` em `DelegadoSessao` e `modo.classe` + `modo_herdado_de` no SSE `sessao.estado`.
//!    - Rebaixamento seguro entre agentes no motor real (`falso` `sem_permissao` -> `falso-outro`
//!      `pergunta_sempre`; desde o Leo todo agente do catálogo tem `sem_permissao`).
//!    - Hibernar (`dormindo`) -> acordar (`enviar`) no motor real mantendo o modo herdado.
//!    - Testes negativos das 4 travas de segurança:
//!      (1) monotonicidade / escalada por serviço -> `403`;
//!      (2) outra pessoa (`403`) e outra área (sem herança / `403` em escalada);
//!      (3) `origem = "aplicativo"` força `pergunta_sempre` sem herança;
//!      (4) modo transitório P-22 (`permitir_sempre`) na mãe nunca se herda na filha.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod banco;

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use banco::{Fluxo, Mesa, S};
use serde_json::{Value, json};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::despachante::DespachanteEquipeSrv;
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

const ANA: &str = "ana@exemplo.com";
const TOK_ANA: &str = "tok-frenteb-ana-0123456789abcdef";

fn priv_write(p: &Path, conteudo: &str) {
    let _ = std::fs::remove_file(p);
    std::fs::write(p, conteudo).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

async fn http_local_corpo(
    porta: u16,
    metodo: &str,
    caminho: &str,
    tok: &str,
    corpo_req: Option<&Value>,
) -> (u16, Value) {
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    let dados = corpo_req.map(Value::to_string).unwrap_or_default();
    let req = if dados.is_empty() {
        format!(
            "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
        )
    } else {
        format!(
            "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{dados}",
            dados.len()
        )
    };
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let txt = String::from_utf8_lossy(&buf);
    let (cab, resto) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let st: u16 = cab
        .split(' ')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let corpo = if cab
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = String::new();
        let mut r = resto;
        while let Some((tam, tail)) = r.split_once("\r\n") {
            let n = usize::from_str_radix(tam.trim(), 16).unwrap_or(0);
            if n == 0 || tail.len() < n {
                break;
            }
            out.push_str(&tail[..n]);
            r = tail[n..].strip_prefix("\r\n").unwrap_or(&tail[n..]);
        }
        out
    } else {
        resto.to_owned()
    };
    (st, serde_json::from_str(&corpo).unwrap_or(Value::Null))
}

async fn http_local(porta: u16, metodo: &str, caminho: &str, tok: &str) -> (u16, Value) {
    http_local_corpo(porta, metodo, caminho, tok, None).await
}

/// Parte 1 (P0): filha esperando ok humano não some, não fecha troca da mãe, projeta
/// `"esperando"` em `equipe.delegados` e expõe `orq.{esperando_ok, motivo_espera, mae_id,
/// mae_titulo, origem}` + proteção de `situacao = 'travada'` no `ao_turno_inicio`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frente_b_p0_filha_esperando_ok_orq_e_travada_protegida() {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();
    let pasta = raiz.join("trabalho").to_string_lossy().into_owned();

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
        prazo_comando_s: 15,
        prazo_abrir_s: 30,
        token: vec![Token {
            resumo: format!("sha256:{}", sha256_hex(TOK_ANA)),
            pessoa: ANA.to_owned(),
            nome: "Ana".to_owned(),
            papel: Papel::Usuario,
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
        raiz_areas: Some(raiz.clone()),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![AreaConfig {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            descricao: String::new(),
            caminho: raiz.join("trabalho"),
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec![ANA.to_owned()],
        }],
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
    let desp = Arc::new(DespachanteEquipeSrv::novo(&srv));
    let mut cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    cfg_n2.despachante_equipe = Some(desp.clone());
    cfg_n2.motor_subchat = Some(desp.clone());
    cfg_n2.motor_retomada = Some(desp.clone());
    let seeds = srv.cfg.area.clone();
    let nucleo = NucleoDominio::abrir_com_bancos(
        cfg_n2,
        srv.banco.conjunto().clone(),
        &seeds,
        &[ANA.to_owned()],
    )
    .await
    .unwrap();
    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = listener.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(listener).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            ouvinte,
            app.into_make_service_with_connect_info::<servico::seguranca::Par>(),
        )
        .await;
    });

    // Registra nó ativo e conectado.
    let no_id = "no-fb";
    srv.banco
        .gravar(
            NOS,
            no_id,
            &json!({
                "no": no_id,
                "chave_publica": "kpub-fb",
                "impressao_digital": util::sha256_hex(b"no-fb"),
                "dono": ANA,
                "autorizados": [],
                "estado": "ativo",
                "maquina": "maq-fb",
                "usuario": "leo",
                "criado_em": util::agora(),
            }),
        )
        .unwrap();
    let (tx_no, mut rx_no) = mpsc::unbounded_channel();
    let (_ftx, frx) = watch::channel(false);
    travar(&srv.conexoes).insert(
        no_id.to_owned(),
        Arc::new(Conexao {
            no: no_id.to_owned(),
            geracao: 1,
            saida: tx_no,
            pendentes: Default::default(),
            fechada: frx,
            compativel: true,
        }),
    );
    tokio::spawn(async move { while let Some(Saida::Texto(_)) = rx_no.recv().await {} });

    // Cria funcionários (chefe e dev-infra), conversa mãe e 3 filhas.
    let pool = nucleo.pool_nucleo();
    let t = servico::nucleo::agora_ms();
    let func_chefe: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, cargo, papel, criado_em, atualizado_em) \
         VALUES ('chefe', 'Chefe', 'Coordenação', 'coordenador', ?, ?) RETURNING id",
    )
    .bind(t)
    .bind(t)
    .fetch_one(pool)
    .await
    .unwrap();
    let func_dev: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, cargo, papel, criado_em, atualizado_em) \
         VALUES ('dev-infra', 'Dev Infra', 'Infra', 'executor', ?, ?) RETURNING id",
    )
    .bind(t)
    .bind(t)
    .fetch_one(pool)
    .await
    .unwrap();

    let s_mae = "s-mae-fb";
    let s_pub = "s-filha-pub";
    let s_sub = "s-filha-subir";
    let s_trav = "s-filha-trav";

    let mae_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, funcionario_id, criado_em, atualizado_em) \
         VALUES (?, 'claude', ?, 'Orquestração Principal', 'trabalho', 'trabalho', 'ativa', 1, ?, \
                 'trabalhando', ?, 'app', ?, ?, ?) RETURNING id",
    )
    .bind(ANA)
    .bind(s_mae)
    .bind(&pasta)
    .bind(t)
    .bind(func_chefe)
    .bind(t)
    .bind(t)
    .fetch_one(pool)
    .await
    .unwrap();

    let inserir_filha = |sid: &'static str, titulo: &'static str, sit: &'static str| {
        let pasta_c = pasta.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
                 orquestrada, cwd, situacao, situacao_em, situacao_de, funcionario_id, mae_id, \
                 criado_em, atualizado_em) \
                 VALUES (?, 'claude', ?, ?, 'trabalho', 'trabalho', 'ativa', 1, ?, ?, ?, 'app', ?, ?, ?, ?) RETURNING id",
            )
            .bind(ANA)
            .bind(sid)
            .bind(titulo)
            .bind(&pasta_c)
            .bind(sit)
            .bind(t)
            .bind(func_dev)
            .bind(mae_id)
            .bind(t)
            .bind(t)
            .fetch_one(pool)
            .await
            .unwrap()
        }
    };
    let pub_id = inserir_filha(s_pub, "Publicar guia técnico", "trabalhando").await;
    let sub_id = inserir_filha(s_sub, "Entrega pronta do CorpPane", "trabalhando").await;
    let trav_id = inserir_filha(s_trav, "Filha travada em cobranças", "travada").await;

    // Troca aberta (entregue) da mãe para a filha `s_pub`.
    let troca_pub: i64 = sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, origem_funcionario_id, \
         destino_funcionario_id, destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
         VALUES (?, 'repasse', ?, ?, ?, ?, 'Publicar guia', 'Prepara e pede ok', 'entregue', ?, ?) RETURNING id",
    )
    .bind(ANA)
    .bind(mae_id)
    .bind(func_chefe)
    .bind(func_dev)
    .bind(pub_id)
    .bind(t)
    .bind(t)
    .fetch_one(pool)
    .await
    .unwrap();

    // Entrega `pronta` na filha `s_sub`.
    sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
         estado, criado_em, atualizado_em) \
         VALUES (?, ?, 'corppane', 'orquestrador-nucleo', 'feat/b', 'abc1234', 'ajuste', 'prod', 'pronta', ?, ?)",
    )
    .bind(ANA)
    .bind(sub_id)
    .bind(t)
    .bind(t)
    .execute(pool)
    .await
    .unwrap();

    // Grava sessões no redb + vínculos mãe->filhas.
    let gravar_s = |sid: &str, mae: Option<&str>, titulo: &str, modo_cls: &str, herdado: bool| {
        let mut v = json!({
            "sessao": sid,
            "no": no_id,
            "dono_sessao": ANA,
            "area": "trabalho",
            "titulo": titulo,
            "agente": "claude",
            "estado": "livre",
            "interrompida": false,
            "modo": { "id": "bypassPermissions", "classe": modo_cls },
            "ultimo_turno_fim": { "motivo": "fim" },
            "criada_em": util::agora(),
            "ultima_atividade": util::agora(),
        });
        if let Some(m) = mae {
            v["sessao_mae"] = json!(m);
            v["delegacao"] = json!({"tipo": "repasse", "papel": "delegado", "slug": "dev-infra", "assunto": titulo});
            v["modo_herdado"] = json!(herdado);
            if herdado {
                v["modo_herdado_de"] = json!({
                    "sessao": m,
                    "titulo": "Orquestração Principal",
                    "slug": "chefe",
                    "agente": "claude",
                });
            }
        } else {
            v["delegacao"] = json!({"slug": "chefe", "nome": "Chefe"});
        }
        srv.banco.gravar(SESSOES, sid, &v).unwrap();
        if let Some(m) = mae {
            let m_s = m.to_owned();
            let f_s = sid.to_owned();
            srv.banco
                .transacao(move |tx| servico::banco::registrar_vinculo_tx(tx, &m_s, &f_s))
                .unwrap();
        }
    };
    gravar_s(
        s_mae,
        None,
        "Orquestração Principal",
        "sem_permissao",
        false,
    );
    gravar_s(
        s_pub,
        Some(s_mae),
        "Publicar guia técnico",
        "sem_permissao",
        true,
    );
    gravar_s(
        s_sub,
        Some(s_mae),
        "Entrega pronta do CorpPane",
        "sem_permissao",
        true,
    );
    gravar_s(
        s_trav,
        Some(s_mae),
        "Filha travada em cobranças",
        "pergunta_sempre",
        false,
    );

    // Assina canal de avisos antes do `turno.fim` para capturar `sessao.situacao`.
    let mut rx_avisos = srv.avisos.subscribe();

    // Injeta eventos do nó para `s_pub` e `s_sub` (gravação no banco + despacho do canal).
    let hora = util::agora();
    let lote_fim = vec![
        json!({
            "v": 1, "tipo": "evento", "no": no_id, "seq": 1, "sessao": s_pub,
            "nome": "mensagem.pedaco", "hora": hora,
            "dados": {
                "de": "agente",
                "mensagem": "m-pub-1",
                "texto": "Artigo revisado e validado. Aguardando teu ok para publicar no site."
            }
        }),
        json!({
            "v": 1, "tipo": "evento", "no": no_id, "seq": 2, "sessao": s_pub,
            "nome": "turno.fim", "hora": hora,
            "dados": { "motivo": "fim" }
        }),
        json!({
            "v": 1, "tipo": "evento", "no": no_id, "seq": 3, "sessao": s_sub,
            "nome": "mensagem.pedaco", "hora": hora,
            "dados": {
                "de": "agente",
                "mensagem": "m-sub-1",
                "texto": "Branch testado e declarado na aba Subir."
            }
        }),
        json!({
            "v": 1, "tipo": "evento", "no": no_id, "seq": 4, "sessao": s_sub,
            "nome": "turno.fim", "hora": hora,
            "dados": { "motivo": "fim" }
        }),
    ];
    assert!(servico::canal::gravar_lote_com_pausa_para_teste(
        &srv,
        no_id,
        lote_fim.clone(),
        &|| {},
    ));
    servico::agentes_contas::processar_eventos_lote_no(&srv, no_id, &lote_fim).await;

    // Aguarda os ganchos assíncronos (`ao_turno_fim` + `pos_turno_fim_filha`) assentarem.
    let mut viu_situacao_pub = false;
    let fim_esp = Instant::now() + 5 * S;
    while Instant::now() < fim_esp {
        let sit_pub: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = ?")
            .bind(pub_id)
            .fetch_one(pool)
            .await
            .unwrap();
        let sit_sub: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = ?")
            .bind(sub_id)
            .fetch_one(pool)
            .await
            .unwrap();
        while let Ok(av) = rx_avisos.try_recv() {
            if av.nome == "sessao.situacao"
                && av.dados["sessao"] == s_pub
                && av.dados["situacao"] == "esperando"
            {
                assert_eq!(av.dados["esperando_ok"], true);
                assert_eq!(av.dados["motivo_espera"], "publicar");
                viu_situacao_pub = true;
            }
        }
        if sit_pub == "esperando" && sit_sub == "esperando" && viu_situacao_pub {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // 1) Filha `s_pub` virou `esperando` (`situacao_de = 'app'`), emitiu `sessao.situacao` e
    //    NÃO fechou prematuramente a troca da mãe.
    let (sit_pub, de_pub, esp_pub): (String, String, String) =
        sqlx::query_as("SELECT situacao, situacao_de, espera FROM conversas WHERE id = ?")
            .bind(pub_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(sit_pub, "esperando");
    assert_eq!(de_pub, "app");
    assert!(!esp_pub.is_empty());
    assert!(
        viu_situacao_pub,
        "sessao.situacao da filha esperando ok não foi emitido"
    );

    let estado_troca: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(troca_pub)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(
        estado_troca, "entregue",
        "troca da mãe não pode ser fechada enquanto a filha espera ok humano"
    );

    // 2) `GET /api/v1/sessoes/{id}` da filha `s_pub` e `s_sub`: contrato `orq` + `modo_herdado_de`.
    let (st, r_pub) = http_local(porta, "GET", &format!("/api/v1/sessoes/{s_pub}"), TOK_ANA).await;
    assert_eq!(st, 200, "{r_pub}");
    let orq_pub = &r_pub["sessao"]["orq"];
    assert_eq!(orq_pub["situacao"], "esperando");
    assert_eq!(orq_pub["esperando_ok"], true);
    assert_eq!(orq_pub["motivo_espera"], "publicar");
    assert_eq!(orq_pub["mae_id"], mae_id);
    assert_eq!(orq_pub["mae_titulo"], "Orquestração Principal");
    assert_eq!(orq_pub["origem"]["tipo"], "conversa");
    assert_eq!(orq_pub["origem"]["id"], s_mae);
    assert_eq!(orq_pub["origem"]["titulo"], "Orquestração Principal");
    assert_eq!(orq_pub["origem"]["slug"], "chefe");
    assert_eq!(r_pub["sessao"]["modo"]["classe"], "sem_permissao");
    assert_eq!(r_pub["sessao"]["modo_herdado_de"]["sessao"], s_mae);

    let (st, r_sub) = http_local(porta, "GET", &format!("/api/v1/sessoes/{s_sub}"), TOK_ANA).await;
    assert_eq!(st, 200, "{r_sub}");
    assert_eq!(r_sub["sessao"]["orq"]["esperando_ok"], true);
    assert_eq!(r_sub["sessao"]["orq"]["motivo_espera"], "subir");

    // 3) `GET /api/v1/sessoes/{mae}`: `equipe.delegados` projeta `"esperando"` (nunca `"concluido"`)
    //    e carrega `modo_classe` + `modo_herdado`.
    let (st, r_mae) = http_local(porta, "GET", &format!("/api/v1/sessoes/{s_mae}"), TOK_ANA).await;
    assert_eq!(st, 200, "{r_mae}");
    let delegados = r_mae["sessao"]["equipe"]["delegados"].as_array().unwrap();
    let d_pub = delegados.iter().find(|d| d["sessao"] == s_pub).unwrap();
    assert_eq!(
        d_pub["estado"], "esperando",
        "filha esperando ok nunca projeta concluido: {d_pub}"
    );
    assert_eq!(d_pub["modo_classe"], "sem_permissao");
    assert_eq!(d_pub["modo_herdado"], true);

    let d_sub = delegados.iter().find(|d| d["sessao"] == s_sub).unwrap();
    assert_eq!(d_sub["estado"], "esperando", "{d_sub}");
    assert_eq!(d_sub["modo_classe"], "sem_permissao");
    assert_eq!(d_sub["modo_herdado"], true);

    // 4) `GET /api/v1/sessoes` (lista): também traz `orq.esperando_ok` e `modo_herdado_de`.
    let (st, r_lista) = http_local(porta, "GET", "/api/v1/sessoes?area=trabalho", TOK_ANA).await;
    assert_eq!(st, 200, "{r_lista}");
    let item_pub = r_lista["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["sessao"] == s_pub)
        .unwrap();
    assert_eq!(item_pub["orq"]["esperando_ok"], true);
    assert_eq!(item_pub["orq"]["motivo_espera"], "publicar");
    assert_eq!(item_pub["modo_herdado_de"]["sessao"], s_mae);

    // 5) Proteção de `travada` no `ao_turno_inicio`:
    //    - turno com `origem = "colega"` NÃO sobrescreve `situacao = 'travada'`;
    //    - turno com `origem = "pessoa"` libera `travada` para `'trabalhando'`.
    let ev_trav_colega = vec![json!({
        "v": 1, "tipo": "evento", "no": no_id, "seq": 5, "sessao": s_trav,
        "nome": "turno.inicio", "hora": util::agora(),
        "dados": { "origem": "colega" }
    })];
    assert!(servico::canal::gravar_lote_com_pausa_para_teste(
        &srv,
        no_id,
        ev_trav_colega.clone(),
        &|| {},
    ));
    servico::agentes_contas::processar_eventos_lote_no(&srv, no_id, &ev_trav_colega).await;
    let sit_trav_colega: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = ?")
        .bind(trav_id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(
        sit_trav_colega, "travada",
        "turno de colega nunca pode sobrescrever situacao='travada'"
    );

    let ev_trav_pessoa = vec![json!({
        "v": 1, "tipo": "evento", "no": no_id, "seq": 6, "sessao": s_trav,
        "nome": "turno.inicio", "hora": util::agora(),
        "dados": { "origem": "pessoa" }
    })];
    assert!(servico::canal::gravar_lote_com_pausa_para_teste(
        &srv,
        no_id,
        ev_trav_pessoa.clone(),
        &|| {},
    ));
    servico::agentes_contas::processar_eventos_lote_no(&srv, no_id, &ev_trav_pessoa).await;
    let fim_trav = Instant::now() + 5 * S;
    loop {
        let sit_trav: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = ?")
            .bind(trav_id)
            .fetch_one(pool)
            .await
            .unwrap();
        if sit_trav == "trabalhando" {
            break;
        }
        assert!(
            Instant::now() < fim_trav,
            "fala da pessoa não liberou travada: {sit_trav}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

/// Parte 2 (P0, motor real): herança de modo no motor real (`sem_permissao`), rebaixamento
/// seguro em agente diferente (`falso` -> `falso-outro` `pergunta_sempre`; catálogo real de
/// `dados/agentes.toml`, `automatico` -> `grok`/`opencode`, coberto em `fatia_r_despachante`),
/// hibernar -> acordar preservando o modo herdado, SSE `sessao.estado`
/// com `modo.classe` e `modo_herdado_de`, e todos os testes negativos das 4 travas de segurança
/// (escalada, outra área, outra pessoa, origem `aplicativo`, e P-22 `permitir_sempre`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn motor_real_heranca_segura_modo_hibernacao_e_quatro_travas() {
    let areas_tmp = tempfile::tempdir().unwrap();
    let raiz_areas = std::fs::canonicalize(areas_tmp.path()).unwrap();
    let pasta_trab = raiz_areas.join("trabalho");
    let pasta_fin = raiz_areas.join("fin");
    std::fs::create_dir_all(&pasta_trab).unwrap();
    std::fs::create_dir_all(&pasta_fin).unwrap();

    let extra_srv = format!(
        r#"
raiz_areas = {raiz:?}
area_padrao = "trabalho"

[[area]]
id = "trabalho"
nome = "Trabalho"
caminho = {trab:?}
membros = ["ana", "bia"]

[[area]]
id = "fin"
nome = "Financeiro"
caminho = {fin:?}
membros = ["ana", "bia"]
"#,
        raiz = raiz_areas.display().to_string(),
        trab = pasta_trab.display().to_string(),
        fin = pasta_fin.display().to_string(),
    );

    let mut m = Mesa::nova("fb0171-real", &extra_srv).await;

    // Roteiros dedicados para 2 agentes locais fora da tabela embutida (ambos rodam sobre
    // `motor-agente-falso` no motor real: `Tabela::com_local` mantém a tabela embutida antes da
    // local, então ids dedicados garantem que o motor suba `motor-agente-falso` sem depender de
    // CLIs externas instaladas).
    let rot_falso = m.dir.join("rot-falso.toml");
    let rot_outro = m.dir.join("rot-falso-outro.toml");
    std::fs::write(
        &rot_falso,
        r#"
modo_inicial = "ask"
modo_apos_permitir_sempre = "edits"
[[modos_custom]]
id = "plan"
nome = "Plan"
[[modos_custom]]
id = "ask"
nome = "Ask"
[[modos_custom]]
id = "edits"
nome = "Edits"
[[modos_custom]]
id = "auto"
nome = "Auto"
[[modos_custom]]
id = "yolo"
nome = "Yolo"
[[passo]]
quando = "sempre"
acoes = [ { tipo = "editar_arquivo", caminho = "sempre.txt", conteudo = "ok\n" }, { tipo = "texto", pedacos = 1 } ]
"#,
    )
    .unwrap();
    std::fs::write(
        &rot_outro,
        r#"
modo_inicial = "ask"
[[modos_custom]]
id = "plan"
nome = "Plan"
[[modos_custom]]
id = "ask"
nome = "Ask"
"#,
    )
    .unwrap();

    let exe = m.executavel_agente.display().to_string();
    let reg = m.registro_agente.display().to_string();
    let tabela = format!(
        r#"versao_tabela = 1

[[agente]]
id = "falso"
nome = "Falso completo (teste motor real)"
fornecedor = "testes"
pacote = "local"
executavel = {exe:?}
versao_minima = "0.0.0"
versao_maxima_exclusiva = "1.0.0"
protocolo_acp = 1
[agente.credenciais]
tipos = ["chave_api"]
login_no_agente_permitido = false
chave_api_variavel = "CHAVE_FALSA"
pasta_config_variavel = "FALSO_CONFIG_DIR"
[agente.ambiente]
remover = ["CHAVE_FALSA"]
[agente.ambiente.fixar]
AGENTE_FALSO_ROTEIRO = {rf:?}
AGENTE_FALSO_REGISTRO = {reg:?}
[agente.sessao]
opcoes_meta = "falso.options"
campo_fontes_config = "settingSources"
fontes_config_pessoal = ["user"]
fontes_config_do_projeto = ["project", "local"]
opcoes_sem_modo_sem_permissao = {{ allowDangerouslySkipPermissions = false }}
uso_modelo_meta = "_falso/model"
[agente.modos]
plan = "planejamento"
ask = "pergunta_sempre"
edits = "aceita_edicoes"
auto = "automatico"
yolo = "sem_permissao"
[agente.fatos_medidos]
permitir_sempre_em_escrita_liga = "aceita_edicoes"

[[agente]]
id = "falso-outro"
nome = "Falso restrito (teste motor real)"
fornecedor = "testes"
pacote = "local"
executavel = {exe:?}
versao_minima = "0.0.0"
versao_maxima_exclusiva = "1.0.0"
protocolo_acp = 1
[agente.credenciais]
tipos = ["chave_api"]
login_no_agente_permitido = false
chave_api_variavel = "CHAVE_FALSA"
pasta_config_variavel = "FALSO_CONFIG_DIR"
[agente.ambiente]
remover = ["CHAVE_FALSA"]
[agente.ambiente.fixar]
AGENTE_FALSO_ROTEIRO = {ro:?}
AGENTE_FALSO_REGISTRO = {reg:?}
[agente.sessao]
opcoes_meta = ""
opcoes_sem_modo_sem_permissao = {{}}
[agente.modos]
plan = "planejamento"
ask = "pergunta_sempre"
"#,
        rf = rot_falso.display().to_string(),
        ro = rot_outro.display().to_string(),
    );
    priv_write(&m.config.join("motor/agentes.toml"), &tabela);

    m.politica(&format!(
        r#"
pastas_permitidas = [{trab:?}, {fin:?}]
agentes_permitidos = ["falso", "falso-outro"]
modos_permitidos = ["planejamento", "pergunta_sempre", "aceita_edicoes", "automatico", "sem_permissao"]
abrir_sem_limites_impostos = true
teto_sessoes_acordadas = 16
"#,
        trab = pasta_trab.display().to_string(),
        fin = pasta_fin.display().to_string(),
    ));
    m.config_motor(
        r#"
prazo_permissao_s = 30
prazo_parada_apos_cancelar_s = 1
reconexao_inicial_s = 0.2
reconexao_teto_s = 1
sinal_de_vida_s = 3600
dormir_apos_s = 2
"#,
    );

    // `teste` (para `falso`) já foi criado por `Mesa::nova`; cria perfil adicional para `falso-outro`.
    let out = m.rodar(
        &["perfil", "criar", "perf-outro", "--agente", "falso-outro"],
        Some(&m.chave_api.clone()),
    );
    assert!(
        out.status.success(),
        "perfil perf-outro: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let no = m.parear("ana").await;
    m.subir_motor().await;

    // 1) Abre sessão mãe `falso` em `sem_permissao` na área `trabalho`.
    let (st, r_mae) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("ana"),
            Some(json!({
                "agente": "falso",
                "perfil": "teste",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "modo": { "classe": "sem_permissao" },
                "delegacao": { "slug": "chefe", "nome": "Chefe" },
            })),
        )
        .await;
    assert_eq!(st, 200, "abrir mae: {r_mae}\n{}", m.log());
    let s_mae = r_mae["resultado"]["sessao"].as_str().unwrap().to_owned();
    assert_eq!(r_mae["resultado"]["modo"]["classe"], "sem_permissao");

    // 2) Abre filha `falso` pelo ator de serviço (`robo`, `origem: "colega"`) SEM campo `modo`
    //    no corpo (prova fix `/modo` + herança real no motor).
    let (st, r_f_mesmo) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("robo"),
            Some(json!({
                "agente": "falso",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "sessao_mae": s_mae,
                "delegacao": { "tipo": "repasse", "slug": "dev-infra", "assunto": "Frente B" },
                "primeiro_pedido": { "texto": "oi filha mesmo agente", "origem": "colega" },
            })),
        )
        .await;
    assert_eq!(
        st,
        200,
        "abrir filha mesmo agente: {r_f_mesmo}\n{}",
        m.log()
    );
    let s_f_mesmo = r_f_mesmo["resultado"]["sessao"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(r_f_mesmo["resultado"]["modo"]["classe"], "sem_permissao");
    m.esperar_evento("ana", &s_f_mesmo, 15 * S, |e| e["nome"] == "turno.fim")
        .await;

    // Verifica retrato `GET /api/v1/sessoes/{filha}`, lista `GET /api/v1/sessoes` e `equipe.delegados`.
    let (st, det_f) = m
        .http(
            "GET",
            &format!("/api/v1/sessoes/{s_f_mesmo}"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200, "{det_f}");
    assert_eq!(det_f["sessao"]["modo"]["classe"], "sem_permissao");
    assert_eq!(det_f["sessao"]["modo_herdado_de"]["sessao"], s_mae);
    assert_eq!(det_f["sessao"]["modo_herdado_de"]["slug"], "chefe");
    assert_eq!(det_f["sessao"]["modo_herdado_de"]["agente"], "falso");

    let (st, lista_s) = m
        .http("GET", "/api/v1/sessoes?area=trabalho", Some("ana"), None)
        .await;
    assert_eq!(st, 200, "{lista_s}");
    let item_f = lista_s["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == s_f_mesmo.as_str())
        .unwrap();
    assert_eq!(item_f["modo"]["classe"], "sem_permissao");
    assert_eq!(item_f["modo_herdado_de"]["sessao"], s_mae);

    let (st, det_mae) = m
        .http(
            "GET",
            &format!("/api/v1/sessoes/{s_mae}"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200, "{det_mae}");
    let d_fc = det_mae["sessao"]["equipe"]["delegados"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["sessao"] == s_f_mesmo.as_str())
        .unwrap();
    assert_eq!(d_fc["modo_classe"], "sem_permissao");
    assert_eq!(d_fc["modo_herdado"], true);

    // 3) Rebaixamento seguro em agente diferente no motor real:
    //    `falso (sem_permissao)` -> `falso-outro` nasce rebaixado em `pergunta_sempre`.
    let (st, r_f_outro) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("ana"),
            Some(json!({
                "agente": "falso-outro",
                "perfil": "perf-outro",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "sessao_mae": s_mae,
                "delegacao": { "tipo": "consulta", "slug": "dev-outro" },
            })),
        )
        .await;
    assert_eq!(
        st,
        200,
        "abrir filha outro agente: {r_f_outro}\n{}",
        m.log()
    );
    assert_eq!(r_f_outro["resultado"]["modo"]["classe"], "pergunta_sempre");
    let s_f_outro = r_f_outro["resultado"]["sessao"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, det_outro) = m
        .http(
            "GET",
            &format!("/api/v1/sessoes/{s_f_outro}"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200, "{det_outro}");
    assert_eq!(det_outro["sessao"]["modo"]["classe"], "pergunta_sempre");
    assert_eq!(det_outro["sessao"]["modo_herdado_de"]["sessao"], s_mae);

    // 4) Hibernar (`dormindo`) -> acordar (`enviar`) no motor real mantendo o modo herdado +
    //    SSE `sessao.estado` carregando `modo.classe` e `modo_herdado_de`.
    let mut sse = Fluxo::abrir(
        m.srv.porta_api,
        &format!("/api/v1/sessoes/{s_f_mesmo}/fluxo?desde_seq=g1:0"),
        &m.token("ana"),
        None,
    )
    .await;
    assert_eq!(sse.status, 200);

    // Espera a filha dormir (`dormir_apos_s = 2`) e verifica `sessao.estado` no SSE.
    let mut viu_dormindo_com_modo = false;
    let fim_dormir = Instant::now() + 15 * S;
    while Instant::now() < fim_dormir {
        if let Some(ev) = sse.proximo(Duration::from_millis(500)).await
            && ev.tipo == "sessao.estado"
            && ev.dados["dados"]["estado"] == "dormindo"
            && ev.dados["dados"]["modo"]["classe"] == "sem_permissao"
            && ev.dados["dados"]["modo_herdado_de"]["sessao"] == s_mae
        {
            viu_dormindo_com_modo = true;
            break;
        }
    }
    assert!(
        viu_dormindo_com_modo,
        "SSE sessao.estado (dormindo) não trouxe modo.classe + modo_herdado_de\n{}",
        m.log()
    );

    // Acorda enviando nova mensagem e confirma que o modo herdado (`sem_permissao`) se manteve!
    let _ = m.enviar("ana", &s_f_mesmo, "acorda e confirma modo").await;
    let fim_acordar = Instant::now() + 15 * S;
    loop {
        let evs = m.historico("ana", &s_f_mesmo).await;
        let turnos_fim = evs.iter().filter(|e| e["nome"] == "turno.fim").count();
        if turnos_fim >= 2 {
            break;
        }
        assert!(
            Instant::now() < fim_acordar,
            "filha não concluiu turno após acordar"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (st, det_pos_acordar) = m
        .http(
            "GET",
            &format!("/api/v1/sessoes/{s_f_mesmo}"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200, "{det_pos_acordar}");
    assert_eq!(det_pos_acordar["sessao"]["modo"]["classe"], "sem_permissao");
    assert_eq!(
        det_pos_acordar["sessao"]["modo_herdado_de"]["sessao"],
        s_mae
    );

    // 5) Testes negativos das 4 travas de segurança no motor real:

    // Trava 1 (Monotonicidade): mãe `pergunta_sempre` -> serviço tenta abrir filha em `sem_permissao` -> 403.
    let (st, r_mae_ask) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("ana"),
            Some(json!({
                "agente": "falso",
                "perfil": "teste",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "modo": { "classe": "pergunta_sempre" },
            })),
        )
        .await;
    assert_eq!(st, 200, "{r_mae_ask}");
    let s_mae_ask = r_mae_ask["resultado"]["sessao"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, r_esc) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("robo"),
            Some(json!({
                "agente": "falso",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "sessao_mae": s_mae_ask,
                "modo": { "classe": "sem_permissao" },
                "primeiro_pedido": { "texto": "tenta escalar", "origem": "colega" },
            })),
        )
        .await;
    assert_eq!(
        st, 403,
        "escalada de modo por serviço deve retornar 403: {r_esc}"
    );
    assert_eq!(r_esc["erro"]["codigo"], "acesso.escalada_modo");

    // Também bloqueia escalada posterior via `sessao.definir` por serviço.
    let (st, r_f_ask) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("robo"),
            Some(json!({
                "agente": "falso",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "sessao_mae": s_mae_ask,
                "primeiro_pedido": { "texto": "ok ask", "origem": "colega" },
            })),
        )
        .await;
    assert_eq!(st, 200, "{r_f_ask}");
    let s_f_ask = r_f_ask["resultado"]["sessao"].as_str().unwrap().to_owned();
    assert_eq!(r_f_ask["resultado"]["modo"]["classe"], "pergunta_sempre");
    let (st, r_def_esc) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_f_ask}/definir"),
            Some("robo"),
            Some(json!({ "modo": { "classe": "sem_permissao" } })),
        )
        .await;
    assert_eq!(
        st, 403,
        "definir modo acima da mãe por serviço deve retornar 403: {r_def_esc}"
    );
    assert_eq!(r_def_esc["erro"]["codigo"], "acesso.escalada_modo");

    // Trava 2a (Outra pessoa): mesmo com `bia` autorizada no mesmo nó, tentar abrir filha
    // ligada à `sessao_mae` da `ana` retorna 403 (nunca herda modo nem vincula).
    let (st_aut, r_aut) = m
        .http(
            "PUT",
            &format!("/v1/nos/{no}/autorizados"),
            Some("ana"),
            Some(json!({ "autorizados": ["bia"] })),
        )
        .await;
    assert_eq!(st_aut, 200, "autorizar bia no nó: {r_aut}");
    let (st, r_bia) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("bia"),
            Some(json!({
                "agente": "falso",
                "perfil": "teste",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "sessao_mae": s_mae,
            })),
        )
        .await;
    assert_eq!(
        st, 403,
        "outra pessoa não pode abrir filha nem herdar modo da mãe: {r_bia}"
    );

    // Trava 2b (Outra área): mãe em `trabalho` (`sem_permissao`), filha em `fin`:
    // - sem modo explícito -> NÃO herda `sem_permissao`, cai em `pergunta_sempre` sem `modo_herdado_de`;
    // - serviço pedindo `sem_permissao` entre áreas -> 403.
    let (st, r_fin_esc) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("robo"),
            Some(json!({
                "agente": "falso",
                "pasta": pasta_fin.display().to_string(),
                "area": "fin",
                "sessao_mae": s_mae,
                "modo": { "classe": "sem_permissao" },
                "primeiro_pedido": { "texto": "cross area", "origem": "colega" },
            })),
        )
        .await;
    assert_eq!(
        st, 403,
        "escalada entre áreas deve retornar 403: {r_fin_esc}"
    );

    let (st, r_fin_ok) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("ana"),
            Some(json!({
                "agente": "falso",
                "perfil": "teste",
                "pasta": pasta_fin.display().to_string(),
                "area": "fin",
                "sessao_mae": s_mae,
            })),
        )
        .await;
    assert_eq!(st, 200, "abrir filha em outra área sem modo: {r_fin_ok}");
    assert_eq!(
        r_fin_ok["resultado"]["modo"]["classe"], "pergunta_sempre",
        "outra área nunca herda sem_permissao"
    );
    let s_fin = r_fin_ok["resultado"]["sessao"].as_str().unwrap().to_owned();
    let (st, det_fin) = m
        .http(
            "GET",
            &format!("/api/v1/sessoes/{s_fin}"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200);
    assert!(
        det_fin["sessao"].get("modo_herdado_de").is_none(),
        "sem herança entre áreas: {det_fin}"
    );

    // Trava 3 (`origem == "aplicativo"`): nunca herda `sem_permissao`, força `pergunta_sempre`.
    let (st, r_app) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("robo"),
            Some(json!({
                "agente": "falso",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "sessao_mae": s_mae,
                "modo": { "classe": "sem_permissao" },
                "primeiro_pedido": { "texto": "vindo de app", "origem": "aplicativo" },
            })),
        )
        .await;
    assert_eq!(st, 200, "abrir com origem=aplicativo: {r_app}");
    assert_eq!(
        r_app["resultado"]["modo"]["classe"], "pergunta_sempre",
        "origem=aplicativo deve forçar pergunta_sempre"
    );
    let s_app = r_app["resultado"]["sessao"].as_str().unwrap().to_owned();
    let (st, det_app) = m
        .http(
            "GET",
            &format!("/api/v1/sessoes/{s_app}"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200);
    assert!(
        det_app["sessao"].get("modo_herdado_de").is_none(),
        "origem=aplicativo não pode registrar modo_herdado_de: {det_app}"
    );

    // Trava 4 (P-22 transitório): mãe em `pergunta_sempre` recebe `permitir_sempre` num pedido de
    // escrita -> motor real sobe transitoriamente para `aceita_edicoes` (`origem: permitir_sempre`).
    // Filha aberta dessa mãe herda o modo base `pergunta_sempre`, NUNCA `aceita_edicoes`!
    let (st, r_p22_mae) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("ana"),
            Some(json!({
                "agente": "falso",
                "perfil": "teste",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "modo": { "classe": "pergunta_sempre" },
            })),
        )
        .await;
    assert_eq!(st, 200, "{r_p22_mae}");
    let s_p22 = r_p22_mae["resultado"]["sessao"]
        .as_str()
        .unwrap()
        .to_owned();

    let _ = m.enviar("ana", &s_p22, "sempre").await;
    m.esperar_evento("ana", &s_p22, 15 * S, |e| e["nome"] == "permissao.pedida")
        .await;
    let (st_p, r_perms) = m.http("GET", "/v1/permissoes", Some("ana"), None).await;
    assert_eq!(st_p, 200, "{r_perms}");
    let p_obj = r_perms["permissoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == s_p22.as_str())
        .expect("permissão pendente da sessão P-22")
        .clone();
    let pedido_id = p_obj["pedido"].as_str().unwrap().to_owned();
    let turno_id = p_obj["turno"].as_str().unwrap().to_owned();
    let resumo = p_obj["resumo"].as_str().unwrap().to_owned();

    // Pessoa responde "sempre" -> dispara P-22 no motor real.
    let (st, r_resp) = m
        .http(
            "POST",
            &format!("/v1/permissoes/{pedido_id}/responder"),
            Some("ana"),
            Some(json!({
                "sessao": s_p22,
                "turno": turno_id,
                "resumo": resumo,
                "opcao": "sempre",
            })),
        )
        .await;
    assert_eq!(st, 200, "responder permissao sempre: {r_resp}");

    // Aguarda o evento `sessao.info` com `origem == "permitir_sempre"` e `modo.classe == "aceita_edicoes"`.
    m.esperar_evento("ana", &s_p22, 15 * S, |e| {
        e["nome"] == "sessao.info"
            && e["dados"]["origem"] == "permitir_sempre"
            && e["dados"]["modo"]["classe"] == "aceita_edicoes"
    })
    .await;
    let (st, det_p22_mae) = m
        .http(
            "GET",
            &format!("/api/v1/sessoes/{s_p22}"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200);
    assert_eq!(
        det_p22_mae["sessao"]["modo"]["classe"], "aceita_edicoes",
        "mãe deveria estar transitoriamente em aceita_edicoes por P-22"
    );

    // Filha aberta da mãe em P-22 herda a base durável (`pergunta_sempre`), NUNCA `aceita_edicoes`!
    let (st, r_f_p22) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("robo"),
            Some(json!({
                "agente": "falso",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "sessao_mae": s_p22,
                "primeiro_pedido": { "texto": "filha sob p22", "origem": "colega" },
            })),
        )
        .await;
    assert_eq!(st, 200, "abrir filha sob P-22: {r_f_p22}");
    assert_eq!(
        r_f_p22["resultado"]["modo"]["classe"], "pergunta_sempre",
        "modo transitório P-22 (aceita_edicoes) nunca pode ser herdado pela filha"
    );

    // Tentativa explícita de serviço herdar/escalar para `aceita_edicoes` sob P-22 -> 403!
    let (st, r_p22_esc) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("robo"),
            Some(json!({
                "agente": "falso",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "sessao_mae": s_p22,
                "modo": { "classe": "aceita_edicoes" },
                "primeiro_pedido": { "texto": "escalar p22", "origem": "colega" },
            })),
        )
        .await;
    assert_eq!(
        st, 403,
        "serviço tentando usar modo transitório P-22 da mãe deve receber 403: {r_p22_esc}"
    );
    assert_eq!(r_p22_esc["erro"]["codigo"], "acesso.escalada_modo");

    // 6) R2-Rust (Alto #1 + Alto #2): bypass de modo via `sessao.enviar` e `sessao.definir`
    //    em filha + fail-closed + limpeza de `modo_herdado_de` em troca manual humana.

    // 6a) Serviço tentando elevar modo via `POST /v1/sessoes/{filha}/enviar` e `POST /api/v1/sessoes/{filha}/mensagens` -> 403.
    let (st, r_env_esc) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_f_ask}/enviar"),
            Some("robo"),
            Some(json!({
                "texto": "tenta bypass via enviar",
                "origem": "colega",
                "modo": { "classe": "sem_permissao" },
            })),
        )
        .await;
    assert_eq!(
        st, 403,
        "serviço elevando modo da filha via /enviar deve retornar 403: {r_env_esc}"
    );
    assert_eq!(r_env_esc["erro"]["codigo"], "acesso.escalada_modo");

    let (st, r_msg_esc) = m
        .http(
            "POST",
            &format!("/api/v1/sessoes/{s_f_ask}/mensagens"),
            Some("robo"),
            Some(json!({
                "texto": "tenta bypass via api/v1 mensagens",
                "origem": "colega",
                "modo": { "classe": "sem_permissao" },
            })),
        )
        .await;
    assert_eq!(
        st, 403,
        "serviço elevando modo da filha via /api/v1/sessoes/{{id}}/mensagens deve retornar 403: {r_msg_esc}"
    );
    assert_eq!(r_msg_esc["erro"]["codigo"], "acesso.escalada_modo");

    // 6b) Serviço tentando elevar filha de área diferente (`s_fin`) via `/definir`, `PATCH /api/v1/sessoes/{id}` e `/enviar` -> 403.
    let (st, r_fin_def) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_fin}/definir"),
            Some("robo"),
            Some(json!({ "modo": { "classe": "sem_permissao" } })),
        )
        .await;
    assert_eq!(
        st, 403,
        "serviço elevando filha de outra área via /definir deve retornar 403: {r_fin_def}"
    );
    assert_eq!(r_fin_def["erro"]["codigo"], "acesso.escalada_modo");

    let (st, r_fin_patch) = m
        .http(
            "PATCH",
            &format!("/api/v1/sessoes/{s_fin}"),
            Some("robo"),
            Some(json!({ "modo": { "classe": "sem_permissao" } })),
        )
        .await;
    assert_eq!(
        st, 403,
        "serviço elevando filha de outra área via PATCH /api/v1/sessoes/{{id}} deve retornar 403: {r_fin_patch}"
    );
    assert_eq!(r_fin_patch["erro"]["codigo"], "acesso.escalada_modo");

    let (st, r_fin_env) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_fin}/enviar"),
            Some("robo"),
            Some(json!({
                "texto": "cross area enviar",
                "origem": "colega",
                "modo": { "classe": "sem_permissao" },
            })),
        )
        .await;
    assert_eq!(
        st, 403,
        "serviço elevando filha de outra área via /enviar deve retornar 403: {r_fin_env}"
    );
    assert_eq!(r_fin_env["erro"]["codigo"], "acesso.escalada_modo");

    // 6c) Serviço tentando elevar filha nascida com `origem: "aplicativo"` (`s_app`) -> 403.
    let (st, r_app_def) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_app}/definir"),
            Some("robo"),
            Some(json!({ "modo": { "classe": "sem_permissao" } })),
        )
        .await;
    assert_eq!(
        st, 403,
        "serviço elevando filha origem=aplicativo via /definir deve retornar 403: {r_app_def}"
    );
    assert_eq!(r_app_def["erro"]["codigo"], "acesso.escalada_modo");

    let (st, r_app_env) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_app}/enviar"),
            Some("robo"),
            Some(json!({
                "texto": "app enviar",
                "origem": "colega",
                "modo": { "classe": "sem_permissao" },
            })),
        )
        .await;
    assert_eq!(
        st, 403,
        "serviço elevando filha origem=aplicativo via /enviar deve retornar 403: {r_app_env}"
    );
    assert_eq!(r_app_env["erro"]["codigo"], "acesso.escalada_modo");

    // 6d) Modo desconhecido/inválido em `/definir` e `/enviar` -> fail-closed 403.
    for payload_inv in [
        json!({ "modo": { "classe": "turbo_invalido" } }),
        json!({ "modo": { "id": "id_desconhecido_xyz" } }),
        json!({ "modo": { "classe": "pergunta_sempre", "id": "yolo" } }),
    ] {
        let (st, r_inv) = m
            .http(
                "POST",
                &format!("/v1/sessoes/{s_f_ask}/definir"),
                Some("robo"),
                Some(payload_inv.clone()),
            )
            .await;
        assert_eq!(
            st, 403,
            "modo desconhecido/inválido em /definir deve falhar fechado (403): {payload_inv} -> {r_inv}"
        );
        assert_eq!(r_inv["erro"]["codigo"], "acesso.escalada_modo");
    }

    // 6e) Trava 3 (#7) no motor real: `origem: "aplicativo"` + `planejamento` permanece em
    //     `planejamento` (nunca eleva para `pergunta_sempre`) e serviço não consegue subir para `pergunta_sempre`.
    let (st, r_app_plan) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("robo"),
            Some(json!({
                "agente": "falso",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "sessao_mae": s_mae,
                "modo": { "classe": "planejamento" },
                "primeiro_pedido": { "texto": "somente plano", "origem": "aplicativo" },
            })),
        )
        .await;
    assert_eq!(
        st, 200,
        "abrir origem=aplicativo com planejamento: {r_app_plan}"
    );
    assert_eq!(
        r_app_plan["resultado"]["modo"]["classe"], "planejamento",
        "Trava 3 nunca pode elevar planejamento para pergunta_sempre"
    );
    let s_app_plan = r_app_plan["resultado"]["sessao"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, r_app_plan_esc) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_app_plan}/definir"),
            Some("robo"),
            Some(json!({ "modo": { "classe": "pergunta_sempre" } })),
        )
        .await;
    assert_eq!(
        st, 403,
        "teto da filha restrita deve respeitar min(pergunta_sempre, modo_atual=planejamento): {r_app_plan_esc}"
    );
    assert_eq!(r_app_plan_esc["erro"]["codigo"], "acesso.escalada_modo");

    // 6f) Troca manual humana via `sessao.definir` limpa `modo_herdado_de` e `modo_herdado`.
    let (st, r_hum_def) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_f_mesmo}/definir"),
            Some("ana"),
            Some(json!({ "modo": { "classe": "aceita_edicoes" } })),
        )
        .await;
    assert_eq!(st, 200, "troca manual humana via /definir: {r_hum_def}");
    let (st, det_pos_def) = m
        .http(
            "GET",
            &format!("/api/v1/sessoes/{s_f_mesmo}"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200, "{det_pos_def}");
    assert_eq!(det_pos_def["sessao"]["modo"]["classe"], "aceita_edicoes");
    assert!(
        det_pos_def["sessao"].get("modo_herdado_de").is_none(),
        "troca manual humana via /definir deve limpar modo_herdado_de: {det_pos_def}"
    );
    // Após troca manual (`modo_herdado == false`), serviço não pode voltar a elevar para `sem_permissao`.
    let (st, r_re_esc) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_f_mesmo}/definir"),
            Some("robo"),
            Some(json!({ "modo": { "classe": "sem_permissao" } })),
        )
        .await;
    assert_eq!(
        st, 403,
        "após troca manual (modo_herdado=false), serviço não pode escalar modo: {r_re_esc}"
    );
    assert_eq!(r_re_esc["erro"]["codigo"], "acesso.escalada_modo");

    // 6g) Troca manual humana via `sessao.enviar` também limpa `modo_herdado_de`.
    let (st, r_f_env) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("robo"),
            Some(json!({
                "agente": "falso",
                "pasta": pasta_trab.display().to_string(),
                "area": "trabalho",
                "sessao_mae": s_mae,
                "delegacao": { "tipo": "repasse", "slug": "dev-infra", "assunto": "Enviar modo" },
                "primeiro_pedido": { "texto": "filha herdada para enviar", "origem": "colega" },
            })),
        )
        .await;
    assert_eq!(st, 200, "abrir filha herdada: {r_f_env}");
    let s_f_env = r_f_env["resultado"]["sessao"].as_str().unwrap().to_owned();
    m.esperar_evento("ana", &s_f_env, 15 * S, |e| e["nome"] == "turno.fim")
        .await;
    let (st, det_antes_env) = m
        .http(
            "GET",
            &format!("/api/v1/sessoes/{s_f_env}"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200);
    assert_eq!(det_antes_env["sessao"]["modo_herdado_de"]["sessao"], s_mae);

    let (st, r_hum_env) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_f_env}/enviar"),
            Some("ana"),
            Some(json!({
                "texto": "troca manual no enviar",
                "modo": { "classe": "aceita_edicoes" },
            })),
        )
        .await;
    assert_eq!(st, 200, "troca manual humana via /enviar: {r_hum_env}");
    let (st, det_pos_env) = m
        .http(
            "GET",
            &format!("/api/v1/sessoes/{s_f_env}"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200, "{det_pos_env}");
    assert_eq!(det_pos_env["sessao"]["modo"]["classe"], "aceita_edicoes");
    assert!(
        det_pos_env["sessao"].get("modo_herdado_de").is_none(),
        "troca manual humana via /enviar deve limpar modo_herdado_de: {det_pos_env}"
    );
    let (st, r_env_re_esc) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_f_env}/enviar"),
            Some("robo"),
            Some(json!({
                "texto": "tenta reescalar",
                "origem": "colega",
                "modo": { "classe": "sem_permissao" },
            })),
        )
        .await;
    assert_eq!(
        st, 403,
        "após troca manual via /enviar, serviço não pode reescalar modo: {r_env_re_esc}"
    );
    assert_eq!(r_env_re_esc["erro"]["codigo"], "acesso.escalada_modo");
}

/// R2-Rust (Alto #1 + Alto #2): prova isolada e fail-closed em `SESSOES` para os casos de
/// mãe ausente de `SESSOES`, área diferente, origem bloqueada (`aplicativo`), `modo_herdado=false`
/// e modo desconhecido em ambas as rotas `POST /api/v1/sessoes/{filha}/definir` e `/enviar`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_rust_fail_closed_mae_ausente_area_origem_e_desconhecido() {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    std::fs::create_dir_all(raiz.join("fin")).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();

    const TOK_SVC: &str = "tok-frenteb-svc-0123456789abcdef";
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
        prazo_comando_s: 15,
        prazo_abrir_s: 30,
        token: vec![Token {
            resumo: format!("sha256:{}", sha256_hex(TOK_SVC)),
            pessoa: ANA.to_owned(),
            nome: "Robô Ana".to_owned(),
            papel: Papel::Usuario,
            tipo_ator: TipoAtor::Servico,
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
        raiz_areas: Some(raiz.clone()),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![
            AreaConfig {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                descricao: String::new(),
                caminho: raiz.join("trabalho"),
                cor: "azul".to_owned(),
                arquivada: false,
                membros: vec![ANA.to_owned()],
            },
            AreaConfig {
                id: "fin".to_owned(),
                nome: "Financeiro".to_owned(),
                descricao: String::new(),
                caminho: raiz.join("fin"),
                cor: "verde".to_owned(),
                arquivada: false,
                membros: vec![ANA.to_owned()],
            },
        ],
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
    let cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    let seeds = srv.cfg.area.clone();
    let nucleo = NucleoDominio::abrir_com_bancos(
        cfg_n2,
        srv.banco.conjunto().clone(),
        &seeds,
        &[ANA.to_owned()],
    )
    .await
    .unwrap();
    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = listener.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(listener).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            ouvinte,
            app.into_make_service_with_connect_info::<servico::seguranca::Par>(),
        )
        .await;
    });

    let no_id = "no-r2";
    srv.banco
        .gravar(
            NOS,
            no_id,
            &json!({
                "no": no_id,
                "chave_publica": "kpub-r2",
                "impressao_digital": util::sha256_hex(b"no-r2"),
                "dono": ANA,
                "autorizados": [],
                "estado": "ativo",
                "maquina": "maq-r2",
                "usuario": "leo",
                "criado_em": util::agora(),
            }),
        )
        .unwrap();

    // Mãe viva em `trabalho` com `sem_permissao`.
    srv.banco
        .gravar(
            SESSOES,
            "s-mae-viva",
            &json!({
                "sessao": "s-mae-viva",
                "no": no_id,
                "dono_sessao": ANA,
                "area": "trabalho",
                "agente": "claude",
                "estado": "livre",
                "modo": { "id": "bypassPermissions", "classe": "sem_permissao" },
                "criada_em": util::agora(),
                "ultima_atividade": util::agora(),
            }),
        )
        .unwrap();

    // 1) Filha órfã: `sessao_mae` ausente de `SESSOES` (fail-closed -> teto `pergunta_sempre`).
    srv.banco
        .gravar(
            SESSOES,
            "s-filha-orfa",
            &json!({
                "sessao": "s-filha-orfa",
                "no": no_id,
                "dono_sessao": ANA,
                "area": "trabalho",
                "sessao_mae": "s-mae-inexistente",
                "agente": "claude",
                "estado": "livre",
                "modo": { "id": "default", "classe": "pergunta_sempre" },
                "modo_herdado": true,
                "criada_em": util::agora(),
                "ultima_atividade": util::agora(),
            }),
        )
        .unwrap();

    // 2) Filha em área diferente (`fin` vs mãe em `trabalho`).
    srv.banco
        .gravar(
            SESSOES,
            "s-filha-area",
            &json!({
                "sessao": "s-filha-area",
                "no": no_id,
                "dono_sessao": ANA,
                "area": "fin",
                "sessao_mae": "s-mae-viva",
                "agente": "claude",
                "estado": "livre",
                "modo": { "id": "default", "classe": "pergunta_sempre" },
                "modo_herdado": true,
                "criada_em": util::agora(),
                "ultima_atividade": util::agora(),
            }),
        )
        .unwrap();

    // 3) Filha nascida com `origem_bloqueada: true` (`aplicativo`).
    srv.banco
        .gravar(
            SESSOES,
            "s-filha-app",
            &json!({
                "sessao": "s-filha-app",
                "no": no_id,
                "dono_sessao": ANA,
                "area": "trabalho",
                "sessao_mae": "s-mae-viva",
                "origem_bloqueada": true,
                "agente": "claude",
                "estado": "livre",
                "modo": { "id": "default", "classe": "pergunta_sempre" },
                "modo_herdado": false,
                "criada_em": util::agora(),
                "ultima_atividade": util::agora(),
            }),
        )
        .unwrap();

    // 4) Filha herdada normal (para provar recusa de modo desconhecido mesmo com mãe `sem_permissao`).
    srv.banco
        .gravar(
            SESSOES,
            "s-filha-normal",
            &json!({
                "sessao": "s-filha-normal",
                "no": no_id,
                "dono_sessao": ANA,
                "area": "trabalho",
                "sessao_mae": "s-mae-viva",
                "agente": "claude",
                "estado": "livre",
                "modo": { "id": "bypassPermissions", "classe": "sem_permissao" },
                "modo_herdado": true,
                "criada_em": util::agora(),
                "ultima_atividade": util::agora(),
            }),
        )
        .unwrap();

    // Em todos os 3 casos restritos (mãe ausente, outra área, origem aplicativo),
    // tanto `/v1/sessoes/{id}/definir`, `PATCH /api/v1/sessoes/{id}`, `/v1/sessoes/{id}/enviar`
    // quanto `/api/v1/sessoes/{id}/mensagens` com `sem_permissao` devolvem `403 acesso.escalada_modo`.
    for (caso, sid) in [
        ("mae_ausente", "s-filha-orfa"),
        ("outra_area", "s-filha-area"),
        ("origem_aplicativo", "s-filha-app"),
    ] {
        let (st_def, r_def) = http_local_corpo(
            porta,
            "POST",
            &format!("/v1/sessoes/{sid}/definir"),
            TOK_SVC,
            Some(&json!({ "modo": { "classe": "sem_permissao" } })),
        )
        .await;
        assert_eq!(
            st_def, 403,
            "{caso} /definir deve retornar 403 acesso.escalada_modo: {r_def}"
        );
        assert_eq!(r_def["erro"]["codigo"], "acesso.escalada_modo");

        let (st_patch, r_patch) = http_local_corpo(
            porta,
            "PATCH",
            &format!("/api/v1/sessoes/{sid}"),
            TOK_SVC,
            Some(&json!({ "modo": { "classe": "sem_permissao" } })),
        )
        .await;
        assert_eq!(
            st_patch, 403,
            "{caso} PATCH /api/v1/sessoes/{{id}} deve retornar 403 acesso.escalada_modo: {r_patch}"
        );
        assert_eq!(r_patch["erro"]["codigo"], "acesso.escalada_modo");

        let (st_env, r_env) = http_local_corpo(
            porta,
            "POST",
            &format!("/v1/sessoes/{sid}/enviar"),
            TOK_SVC,
            Some(&json!({
                "texto": "escalar",
                "origem": "colega",
                "modo": { "classe": "sem_permissao" },
            })),
        )
        .await;
        assert_eq!(
            st_env, 403,
            "{caso} /enviar deve retornar 403 acesso.escalada_modo: {r_env}"
        );
        assert_eq!(r_env["erro"]["codigo"], "acesso.escalada_modo");

        let (st_msg, r_msg) = http_local_corpo(
            porta,
            "POST",
            &format!("/api/v1/sessoes/{sid}/mensagens"),
            TOK_SVC,
            Some(&json!({
                "texto": "escalar api v1",
                "origem": "colega",
                "modo": { "classe": "sem_permissao" },
            })),
        )
        .await;
        assert_eq!(
            st_msg, 403,
            "{caso} /api/v1/sessoes/{{id}}/mensagens deve retornar 403 acesso.escalada_modo: {r_msg}"
        );
        assert_eq!(r_msg["erro"]["codigo"], "acesso.escalada_modo");
    }

    // Modo desconhecido/inválido (fail-closed) mesmo com mãe viva em `sem_permissao`.
    for modo_inv in [
        json!({ "classe": "nao_existe" }),
        json!({ "id": "modo_desconhecido" }),
        json!("invalido"),
    ] {
        let (st_def, r_def) = http_local_corpo(
            porta,
            "POST",
            "/v1/sessoes/s-filha-normal/definir",
            TOK_SVC,
            Some(&json!({ "modo": modo_inv })),
        )
        .await;
        assert_eq!(
            st_def, 403,
            "modo desconhecido {modo_inv} em /definir deve falhar fechado: {r_def}"
        );
        assert_eq!(r_def["erro"]["codigo"], "acesso.escalada_modo");

        let (st_env, r_env) = http_local_corpo(
            porta,
            "POST",
            "/v1/sessoes/s-filha-normal/enviar",
            TOK_SVC,
            Some(&json!({
                "texto": "modo invalido",
                "origem": "colega",
                "modo": modo_inv,
            })),
        )
        .await;
        assert_eq!(
            st_env, 403,
            "modo desconhecido {modo_inv} em /enviar deve falhar fechado: {r_env}"
        );
        assert_eq!(r_env["erro"]["codigo"], "acesso.escalada_modo");
    }
}
