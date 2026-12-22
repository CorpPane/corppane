//! Regressões das correções de:
//! 1. Respostas `{ok:true}` / sucesso falso em ferramentas MCP (`drive`, `agendar`, `rotinas`,
//!    `fiscal_subidas`) e executores padrão (`ExecutorNavegadorPadrao`, `ExecutorSincroniaPadrao`);
//! 2. Resolução canônica `ip_cliente` (`[cadernos.ip_cliente]`, `C3-04.1` / `C3-04.2`) nas rotas
//!    `/api/orq/mcp`, `/api/orq/no/*` (`autenticar_no_desktop`), ponte desktop
//!    (`autenticar_humano_ou_ponte`) e validação `400` no `middleware_c8`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{
    ConfigNucleoDominio, MAX_PEDIDOS_IP_MCP_MIN, NucleoDominio, RegistroTokenMcp, agora_ms,
    sha256_hex,
};
use servico::retencao::Retencao;
use servico::seguranca::{ConfigIpCliente, Par};
use servico::{Srv, montar_app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ANA: &str = "ana@exemplo.com";
const TOK_ANA: &str = "tok-okip-ana-0123456789abcdef";
const TOK_MCP_ANA: &str = "mcp-okip-ana-0123456789abcdef";
const MAX_PEDIDOS_IP_NO_MIN: usize = 300;

struct Amb {
    nucleo: Arc<NucleoDominio>,
    porta: u16,
    /// Soquete Unix do proxy da borda (`SO_PEERCRED` com o UID deste processo): o único caminho
    /// em que o cabeçalho de IP encaminhado vale; o laço nunca é proxy confiável.
    proxy: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

struct Resp {
    status: u16,
    corpo: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }

    fn texto(&self) -> String {
        String::from_utf8_lossy(&self.corpo).into_owned()
    }

    fn saida_mcp(&self) -> String {
        self.json()["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    fn erro_mcp(&self) -> bool {
        self.json()["result"]["isError"] == json!(true)
    }
}

fn token_pessoa(t: &str, pessoa: &str) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel: Papel::Administrador,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

async fn subir(ip_cfg: ConfigIpCliente) -> Amb {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    std::fs::create_dir_all(raiz.join("cofre")).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();

    let mut cfg = Config {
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
        token: vec![token_pessoa(TOK_ANA, ANA)],
        origens_permitidas: vec!["https://tela.exemplo".to_owned()],
        limites: Limites {
            escritas_por_minuto: 500,
            aberturas_por_minuto: 200,
            ..Limites::default()
        },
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
                id: "cofre".to_owned(),
                nome: "Cofre".to_owned(),
                descricao: String::new(),
                caminho: raiz.join("cofre"),
                cor: "roxo".to_owned(),
                arquivada: false,
                membros: vec![ANA.to_owned()],
            },
        ],
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
    };
    cfg.cadernos.ip_cliente = ip_cfg;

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
    let app = montar_app(srv, Some(Arc::clone(&nucleo)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let proxy = dir.path().join("proxy.sock");
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir.path()).unwrap());
    let ouvinte = servico::ouvinte::Ouvinte::claro(l)
        .unwrap()
        .com_proxy_uds(servico::ouvinte::soquete_proxy(&proxy).unwrap(), vec![uid]);
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });
    Amb {
        nucleo,
        porta,
        proxy,
        _dir: dir,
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
    cabecalhos: &[(&str, &str)],
    corpo: Option<&[u8]>,
) -> Resp {
    let c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    http_req_por(c, porta, metodo, caminho, cabecalhos, corpo).await
}

/// Como [`http_req`], mas pelo soquete Unix do proxy da borda.
async fn http_proxy(
    amb: &Amb,
    metodo: &str,
    caminho: &str,
    cabecalhos: &[(&str, &str)],
    corpo: Option<&[u8]>,
) -> Resp {
    let c = tokio::net::UnixStream::connect(&amb.proxy).await.unwrap();
    http_req_por(c, amb.porta, metodo, caminho, cabecalhos, corpo).await
}

async fn http_req_por<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut c: S,
    porta: u16,
    metodo: &str,
    caminho: &str,
    cabecalhos: &[(&str, &str)],
    corpo: Option<&[u8]>,
) -> Resp {
    use std::fmt::Write as _;
    let mut req =
        format!("{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n");
    for (k, v) in cabecalhos {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    let bytes = corpo.unwrap_or(&[]);
    if corpo.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        let _ = write!(req, "Content-Length: {}\r\n", bytes.len());
    }
    req.push_str("\r\n");

    c.write_all(req.as_bytes()).await.unwrap();
    if !bytes.is_empty() {
        c.write_all(bytes).await.unwrap();
    }
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), c.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
    let status = cabeca
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let resto = buf.get(i + 4..).unwrap_or_default().to_vec();
    let corpo = if cabeca.contains("transfer-encoding: chunked") {
        desfazer_chunked(&resto)
    } else {
        resto
    };
    Resp { status, corpo }
}

async fn chamar_mcp(amb: &Amb, tok: &str, ferramenta: &str, args: Value) -> Resp {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": ferramenta, "arguments": args }
    })
    .to_string();
    let auth = format!("Bearer {tok}");
    http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("Authorization", &auth)],
        Some(payload.as_bytes()),
    )
    .await
}

async fn criar_conversa_mcp(amb: &Amb, tok: &str) -> i64 {
    let t = agora_ms();
    let conv_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, situacao, criado_em, atualizado_em) \
         VALUES (?1, 'Conversa Teste', 'trabalho', 'aberta', 'trabalhando', ?2, ?2) RETURNING id",
    )
    .bind(ANA)
    .bind(t)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    amb.nucleo
        .registrar_token_mcp(
            tok,
            RegistroTokenMcp {
                email: ANA.to_owned(),
                nome: "Ana".to_owned(),
                usuario: "ana".to_owned(),
                conversa_id: conv_id,
                funcionario_id: 0,
                expira_em: None,
            },
        )
        .unwrap();
    conv_id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p1_mcp_acoes_nao_ligadas_recusam_e_agendar_executa() {
    let amb = subir(ConfigIpCliente::default()).await;
    let conv_id = criar_conversa_mcp(&amb, TOK_MCP_ANA).await;

    // 1. `orq_drive`: listar funciona; ações de escrita/leitura não ligadas devolvem erro explícito.
    let r_drv_list = chamar_mcp(&amb, TOK_MCP_ANA, "orq_drive", json!({"acao": "listar"})).await;
    assert_eq!(r_drv_list.status, 200);
    assert!(!r_drv_list.erro_mcp(), "{}", r_drv_list.texto());

    for acao in ["salvar", "apagar", "mover", "ler"] {
        let r = chamar_mcp(
            &amb,
            TOK_MCP_ANA,
            "orq_drive",
            json!({"acao": acao, "caminho": "notas.md", "texto": "oi"}),
        )
        .await;
        assert_eq!(r.status, 200);
        assert!(r.erro_mcp(), "drive/{acao} deveria falhar: {}", r.texto());
        assert!(
            r.saida_mcp().contains("nada foi feito"),
            "drive/{acao}: {}",
            r.saida_mcp()
        );
    }

    // 2. `orq_rotinas`: listar, historico e propor ligados (nunca devolvem ferramenta.nao_implementada).
    let r_rot_list = chamar_mcp(&amb, TOK_MCP_ANA, "orq_rotinas", json!({"acao": "listar"})).await;
    assert_eq!(r_rot_list.status, 200);
    assert!(!r_rot_list.erro_mcp(), "{}", r_rot_list.texto());

    for acao in ["propor", "historico"] {
        let r = chamar_mcp(
            &amb,
            TOK_MCP_ANA,
            "orq_rotinas",
            json!({"acao": acao, "slug": "teste", "nota": "mudar"}),
        )
        .await;
        assert_eq!(r.status, 200);
        assert!(
            !r.saida_mcp().contains("ferramenta.nao_implementada"),
            "rotinas/{acao} não deveria ser não-implementada: {}",
            r.saida_mcp()
        );
    }

    // 3. `orq_fiscal_subidas`: diagnosticar, provar_git, cobrar e propor_acao chegam ao domínio.
    for acao in ["diagnosticar", "provar_git"] {
        let r_fisc = chamar_mcp(
            &amb,
            TOK_MCP_ANA,
            "orq_fiscal_subidas",
            json!({"acao": acao}),
        )
        .await;
        assert_eq!(r_fisc.status, 200);
        assert!(
            !r_fisc.erro_mcp(),
            "fiscal_subidas/{acao} falhou: {}",
            r_fisc.texto()
        );
    }

    for acao in ["cobrar", "propor_acao"] {
        let r = chamar_mcp(
            &amb,
            TOK_MCP_ANA,
            "orq_fiscal_subidas",
            json!({"acao": acao, "entrega": 1, "motivo": "parada"}),
        )
        .await;
        assert_eq!(r.status, 200);
        assert!(
            r.erro_mcp(),
            "fiscal_subidas/{acao} sem args completos/permissão deveria recusar no domínio: {}",
            r.texto()
        );
        assert!(
            !r.saida_mcp().contains("ferramenta.nao_implementada")
                && !r.saida_mcp().contains("nada foi feito"),
            "fiscal_subidas/{acao} não deve mais recusar como não-implementada: {}",
            r.saida_mcp()
        );
    }

    // 4. `orq_agendar`: realmente cria, lista e cancela na tabela `agendados` (nunca lista ignorando args).
    let r_ag = chamar_mcp(
        &amb,
        TOK_MCP_ANA,
        "orq_agendar",
        json!({"texto": "Conferir resultado do teste", "em": "30min"}),
    )
    .await;
    assert_eq!(r_ag.status, 200);
    assert!(!r_ag.erro_mcp(), "{}", r_ag.texto());
    let ag_json: Value = serde_json::from_str(&r_ag.saida_mcp()).unwrap();
    let ag_id = ag_json["agendado"].as_i64().unwrap_or(0);
    assert!(ag_id > 0, "esperado id agendado > 0, veio: {ag_json}");

    let qtd_db: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agendados WHERE id = ?1 AND conversa_id = ?2 AND estado = 'agendado'",
    )
    .bind(ag_id)
    .bind(conv_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(qtd_db, 1, "agendado deve existir no banco");

    let r_cancel = chamar_mcp(&amb, TOK_MCP_ANA, "orq_agendar", json!({"cancelar": ag_id})).await;
    assert_eq!(r_cancel.status, 200);
    assert!(!r_cancel.erro_mcp(), "{}", r_cancel.texto());
    let estado_db: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = ?1")
        .bind(ag_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(estado_db, "cancelado");

    // 5. `orq_desktop` com ação não ligada e ferramenta não ligada continuam recusando sem ok falso.
    let r_desk = chamar_mcp(
        &amb,
        TOK_MCP_ANA,
        "orq_desktop",
        json!({"acao": "executar", "pedido": "rodar teste"}),
    )
    .await;
    assert_eq!(r_desk.status, 200);
    assert!(r_desk.erro_mcp(), "{}", r_desk.texto());
    assert!(
        r_desk.saida_mcp().contains("nada foi feito"),
        "desktop/executar: {}",
        r_desk.saida_mcp()
    );
    assert!(!r_desk.saida_mcp().contains("\"ok\":true"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p1_mcp_rotinas_isola_area_da_conversa_e_normaliza_email() {
    let amb = subir(ConfigIpCliente::default()).await;
    let conv_id = criar_conversa_mcp(&amb, TOK_MCP_ANA).await;
    let t = agora_ms();

    // Duas rotinas da mesma titular em áreas distintas (`trabalho` vs `cofre`).
    sqlx::query(
        "INSERT INTO rotinas_so (email, slug, nome, cron, area_trabalho, prompt, comando, criado_em, atualizado_em) \
         VALUES (?1, 'rot-trabalho', 'Rotina Trabalho', '0 * * * *', 'trabalho', 'prompt-trabalho', 'echo ok', ?2, ?2), \
                (?1, 'rot-cofre', 'Rotina Cofre', '0 * * * *', 'cofre', 'segredo-area-cofre-991', 'echo cofre', ?2, ?2)",
    )
    .bind(ANA)
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    // Token MCP com e-mail não normalizado (espaços + maiúsculas) na mesma conversa de `trabalho`.
    let tok_caixa = "mcp-okip-ana-caixa-0123456789abc";
    amb.nucleo
        .registrar_token_mcp(
            tok_caixa,
            RegistroTokenMcp {
                email: "  ANA@Exemplo.COM  ".to_owned(),
                nome: "Ana".to_owned(),
                usuario: "ana".to_owned(),
                conversa_id: conv_id,
                funcionario_id: 0,
                expira_em: None,
            },
        )
        .unwrap();

    // A-3b / C-B2: conversa em `trabalho` enxerga só `rot-trabalho`, nunca `rot-cofre`.
    let r_rot = chamar_mcp(&amb, tok_caixa, "orq_rotinas", json!({"acao": "listar"})).await;
    assert_eq!(r_rot.status, 200);
    assert!(!r_rot.erro_mcp(), "{}", r_rot.texto());
    let saida = r_rot.saida_mcp();
    assert!(
        saida.contains("rot-trabalho"),
        "esperado rot-trabalho na área da conversa: {saida}"
    );
    assert!(
        !saida.contains("rot-cofre") && !saida.contains("segredo-area-cofre-991"),
        "vazamento cross-área em orq_rotinas(listar): {saida}"
    );

    // Normalização de caixa em `orq_agendar` e `orq_fiscal_subidas` também aceita o token.
    let r_ag = chamar_mcp(
        &amb,
        tok_caixa,
        "orq_agendar",
        json!({"texto": "Teste normalização", "em": "15min"}),
    )
    .await;
    assert_eq!(r_ag.status, 200);
    assert!(!r_ag.erro_mcp(), "{}", r_ag.texto());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p1_executores_padrao_navegador_e_sincronia_respondem_501() {
    let amb = subir(ConfigIpCliente::default()).await;
    let auth = format!("Bearer {TOK_ANA}");
    let t = agora_ms();

    // 1. Computadores sem `navegador.socket_daemon`: ligar, clip e cookies devolvem 501 `servidor.nao_ligado`.
    let r_site = http_req(
        amb.porta,
        "POST",
        "/api/orq/computadores/sites",
        &[("Authorization", &auth)],
        Some(br#"{"nome":"Portal","url_inicial":"https://app.exemplo.com","dominios":["app.exemplo.com"]}"#),
    )
    .await;
    assert_eq!(r_site.status, 201, "{}", r_site.texto());
    let site_id = r_site.json()["id"].as_i64().unwrap();

    let r_ligar = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/computadores/sites/{site_id}/ligar"),
        &[("Authorization", &auth)],
        Some(br#"{"modo":"chrome"}"#),
    )
    .await;
    assert_eq!(r_ligar.status, 501, "{}", r_ligar.texto());
    assert_eq!(r_ligar.json()["erro"]["codigo"], "servidor.nao_ligado");

    let r_clip = http_req(
        amb.porta,
        "GET",
        &format!("/api/orq/computadores/sites/{site_id}/clip"),
        &[("Authorization", &auth)],
        None,
    )
    .await;
    assert_eq!(r_clip.status, 501, "{}", r_clip.texto());
    assert_eq!(r_clip.json()["erro"]["codigo"], "servidor.nao_ligado");

    let r_cookies = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/computadores/sites/{site_id}/cookies"),
        &[("Authorization", &auth)],
        Some(br#"{"cookies":[{"name":"sid","value":"1","domain":"app.exemplo.com"}],"storage":[],"origem":"https://app.exemplo.com"}"#),
    )
    .await;
    assert_eq!(r_cookies.status, 501, "{}", r_cookies.texto());
    assert_eq!(r_cookies.json()["erro"]["codigo"], "servidor.nao_ligado");

    // 2. Sincronia (`ExecutorSincroniaPadrao`): `clonar_vps` e `atualizar_vps` devolvem 501 `servidor.nao_ligado`.
    let estado_pc = json!({
        "lado": "pc",
        "coletadoEm": t,
        "produtos": [{
            "slug": "meu-prod",
            "originUrl": "https://github.com/org/meu-prod.git",
            "branch": "main",
            "headSha": "abc1234"
        }],
        "skills": []
    })
    .to_string();
    let no_id: i64 = sqlx::query_scalar(
        "INSERT INTO desktop_nos (email, slug, nome, token_hash, estado, sync_estado_pc, criado_em, atualizado_em, ultimo_visto_em) \
         VALUES (?1, 'pc-ana', 'PC Ana', ?2, 'online', ?3, ?4, ?4, ?4) RETURNING id",
    )
    .bind(ANA)
    .bind(sha256_hex("tok-no-sync-0123456789abcdef"))
    .bind(estado_pc)
    .bind(t)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    let r_clonar = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/sincronia/{no_id}/acao"),
        &[("Authorization", &auth)],
        Some(br#"{"acao":"clonar_vps","slug":"meu-prod"}"#),
    )
    .await;
    assert_eq!(r_clonar.status, 501, "{}", r_clonar.texto());
    assert_eq!(r_clonar.json()["erro"]["codigo"], "servidor.nao_ligado");

    let r_atualizar = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/sincronia/{no_id}/acao"),
        &[("Authorization", &auth)],
        Some(br#"{"acao":"atualizar_vps","slug":"meu-prod"}"#),
    )
    .await;
    assert_eq!(r_atualizar.status, 501, "{}", r_atualizar.texto());
    assert_eq!(r_atualizar.json()["erro"]["codigo"], "servidor.nao_ligado");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_ip_cliente_mcp_e_no_desktop_respeitam_proxy_confiavel_e_ipv6_64() {
    // O proxy confiável é o do soquete Unix (`Amb::proxy`): o laço nunca é proxy confiável, nem
    // posto em `proxies_confiaveis` (qualquer processo da máquina conecta no laço).
    let amb = subir(ConfigIpCliente {
        cabecalho: Some("cf-connecting-ip".to_owned()),
        ..ConfigIpCliente::default()
    })
    .await;

    // 0. Pelo laço o cabeçalho não vale: duplicado ou não, conta o IP do soquete e segue para a
    //    autenticação (401), sem o 400 do proxy confiável.
    let r_laco = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[
            ("CF-Connecting-IP", "203.0.113.1"),
            ("CF-Connecting-IP", "203.0.113.2"),
        ],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_laco.status, 401, "{}", r_laco.texto());

    // 1. `middleware_c8` em `/api/orq/*`: cabeçalho de proxy confiável duplicado ou inválido -> 400 C3-04.1.
    let r_dup = http_proxy(
        &amb,
        "POST",
        "/api/orq/mcp",
        &[
            ("CF-Connecting-IP", "203.0.113.1"),
            ("CF-Connecting-IP", "203.0.113.2"),
        ],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_dup.status, 400, "{}", r_dup.texto());
    assert_eq!(r_dup.json()["erro"]["detalhes"]["regra"], "C3-04.1");

    let r_inv = http_proxy(
        &amb,
        "POST",
        "/api/orq/no/heartbeat",
        &[("CF-Connecting-IP", "nao-e-um-ip")],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_inv.status, 400, "{}", r_inv.texto());
    assert_eq!(r_inv.json()["erro"]["detalhes"]["regra"], "C3-04.1");

    // 2. `/api/orq/mcp`: 300 reqs de 203.0.113.10 esgotam só esse IP; 203.0.113.20 segue livre.
    for _ in 0..MAX_PEDIDOS_IP_MCP_MIN {
        let r = http_proxy(
            &amb,
            "POST",
            "/api/orq/mcp",
            &[("CF-Connecting-IP", "203.0.113.10")],
            Some(b"{}"),
        )
        .await;
        assert_eq!(r.status, 401);
    }
    let r_429_mcp = http_proxy(
        &amb,
        "POST",
        "/api/orq/mcp",
        &[("CF-Connecting-IP", "203.0.113.10")],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_429_mcp.status, 429, "esperado 429 no IP estourado");

    let r_outro_mcp = http_proxy(
        &amb,
        "POST",
        "/api/orq/mcp",
        &[("CF-Connecting-IP", "203.0.113.20")],
        Some(b"{}"),
    )
    .await;
    assert_eq!(
        r_outro_mcp.status,
        401,
        "outro IP atrás do proxy confiável não pode levar 429: {}",
        r_outro_mcp.texto()
    );

    // 3. `/api/orq/mcp` com IPv6: endereços no mesmo `/64` dividem balde (`C3-04.2`), outro `/64` não.
    for i in 0..MAX_PEDIDOS_IP_MCP_MIN {
        let ip6 = format!("2001:db8:1:2::{:x}", i + 1);
        let r = http_proxy(
            &amb,
            "POST",
            "/api/orq/mcp",
            &[("CF-Connecting-IP", &ip6)],
            Some(b"{}"),
        )
        .await;
        assert_eq!(r.status, 401);
    }
    let r_v6_429 = http_proxy(
        &amb,
        "POST",
        "/api/orq/mcp",
        &[("CF-Connecting-IP", "2001:db8:1:2::ffff")],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_v6_429.status, 429, "mesmo /64 deve compartilhar limite");

    let r_v6_outro = http_proxy(
        &amb,
        "POST",
        "/api/orq/mcp",
        &[("CF-Connecting-IP", "2001:db8:1:3::1")],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_v6_outro.status, 401, "outro /64 deve seguir livre");

    // 4. Nó Desktop (`autenticar_no_desktop` em `/api/orq/no/heartbeat` e
    //    `autenticar_humano_ou_ponte` em `/api/orq/desktop/resumo` com `x-orq-desktop-token`):
    //    esgotar 198.51.100.10 não derruba 198.51.100.20.
    for _ in 0..MAX_PEDIDOS_IP_NO_MIN {
        let r = http_proxy(
            &amb,
            "POST",
            "/api/orq/no/heartbeat",
            &[
                ("CF-Connecting-IP", "198.51.100.10"),
                ("x-orq-desktop-token", "tok-invalido-0123456789"),
            ],
            Some(b"{}"),
        )
        .await;
        assert_eq!(r.status, 401);
    }
    let r_no_429 = http_proxy(
        &amb,
        "POST",
        "/api/orq/no/heartbeat",
        &[
            ("CF-Connecting-IP", "198.51.100.10"),
            ("x-orq-desktop-token", "tok-invalido-0123456789"),
        ],
        Some(b"{}"),
    )
    .await;
    assert_eq!(r_no_429.status, 429);

    let r_ponte_429 = http_proxy(
        &amb,
        "GET",
        "/api/orq/desktop/resumo",
        &[
            ("CF-Connecting-IP", "198.51.100.10"),
            ("x-orq-desktop-token", "tok-invalido-0123456789"),
        ],
        None,
    )
    .await;
    assert_eq!(
        r_ponte_429.status, 429,
        "ponte desktop do mesmo IP estourado também deve levar 429"
    );

    let r_no_outro = http_proxy(
        &amb,
        "POST",
        "/api/orq/no/heartbeat",
        &[
            ("CF-Connecting-IP", "198.51.100.20"),
            ("x-orq-desktop-token", "tok-invalido-0123456789"),
        ],
        Some(b"{}"),
    )
    .await;
    assert_eq!(
        r_no_outro.status, 401,
        "outro IP atrás do proxy confiável não pode levar 429 no heartbeat"
    );

    let r_ponte_outro = http_proxy(
        &amb,
        "GET",
        "/api/orq/desktop/resumo",
        &[
            ("CF-Connecting-IP", "198.51.100.20"),
            ("x-orq-desktop-token", "tok-invalido-0123456789"),
        ],
        None,
    )
    .await;
    assert_eq!(
        r_ponte_outro.status, 401,
        "outro IP atrás do proxy confiável não pode levar 429 na ponte desktop"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_ip_cliente_sem_proxy_confiavel_ignora_cabecalho_forjado() {
    let amb = subir(ConfigIpCliente::default()).await;

    // Sem proxy confiável configurado, variar CF-Connecting-IP não burla o teto do par 127.0.0.1.
    for i in 0..MAX_PEDIDOS_IP_MCP_MIN {
        let ip_forjado = format!("203.0.{}.{}", (i / 250) + 1, (i % 250) + 1);
        let r = http_req(
            amb.porta,
            "POST",
            "/api/orq/mcp",
            &[("CF-Connecting-IP", &ip_forjado)],
            Some(b"{}"),
        )
        .await;
        assert_eq!(r.status, 401);
    }
    let r_mcp_429 = http_req(
        amb.porta,
        "POST",
        "/api/orq/mcp",
        &[("CF-Connecting-IP", "198.51.100.254")],
        Some(b"{}"),
    )
    .await;
    assert_eq!(
        r_mcp_429.status, 429,
        "sem proxy confiável, cabeçalho forjado deve ser ignorado"
    );
}
