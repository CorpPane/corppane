//! Testes de aceite do servidor do contrato (Caderno 1, seção 11), contra o
//! `servico`, o motor real e o agente falso.
//!
//! O motor roda como executável (caixa-preta); esta crate não depende da
//! crate `motor` nem da `motor-acp` (S-1).
//!
//! Parte 1: T-21, T-1, T-2, T-3, T-5 a T-10 e T-15, depois T-4, T-13, T-16,
//! T-17 e T-19. Parte 2: T-14, o TLS da P-36, T-12, a matriz de
//! administrador do T-4, T-11, T-18, o resto do T-19 e o T-20 (ignorado por
//! padrão: carga de 60 s).

mod banco;

use std::path::Path;
use std::time::Duration;

use futures_util::SinkExt;
use motor_contrato::identidade::{self, Papel, ParDoNo};
use serde_json::{Value, json};

/// Primeiro evento do fluxo com o nome dado.
fn com_nome<'a>(l: &'a [Ev], nome: &str) -> Option<&'a Ev> {
    l.iter().find(|e| e.dados["nome"] == nome)
}

fn ids(l: &[Value]) -> Vec<u64> {
    l.iter().map(|e| e["evento_id"].as_u64().unwrap()).collect()
}
use banco::*;
use tokio_tungstenite::tungstenite::Message;

// ------------------------------------------------------------------ T-21

/// T-21 (S-1, S-3, S-47): o servidor compila no espaço de trabalho sem
/// depender do motor nem da crate do ACP (M-60).
#[test]
fn t21_fronteira_de_crates() {
    let raiz = banco::raiz();
    let raiz = raiz.as_path();
    let manifesto = std::fs::read_to_string(raiz.join("crates/servico/Cargo.toml")).unwrap();
    for proibido in [
        "motor-acp =",
        "agent-client-protocol =",
        "motor = ",
        "path = \"../..\"",
    ] {
        assert!(
            !manifesto.contains(proibido),
            "crates/servico/Cargo.toml não pode ter {proibido}"
        );
    }
    // A árvore inteira de dependências do servico (cargo tree).
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let s = std::process::Command::new(cargo)
        .args([
            "tree",
            "--offline",
            "-p",
            "servico",
            "-e",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .current_dir(raiz)
        .output()
        .unwrap();
    assert!(s.status.success(), "{}", String::from_utf8_lossy(&s.stderr));
    let arvore = String::from_utf8_lossy(&s.stdout);
    for l in arvore.lines() {
        let nome = l.split(' ').next().unwrap_or_default();
        assert!(
            !["motor", "motor-acp", "agent-client-protocol"].contains(&nome),
            "o servico depende de {nome}"
        );
    }
    assert!(
        arvore.lines().any(|l| l.starts_with("motor-contrato ")),
        "o servico usa as definições do contrato"
    );
    // O código do servidor não fala o protocolo dos agentes nem lê o disco do nó.
    // Percorre também as subpastas (`api_v1/`, `c4_plugins/`): antes o teste lia a pasta como arquivo.
    let mut pendentes = vec![raiz.join("crates/servico/src")];
    let mut arquivos = Vec::new();
    while let Some(d) = pendentes.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                pendentes.push(p);
            } else {
                arquivos.push(p);
            }
        }
    }
    assert!(arquivos.len() > 10, "achou os fontes do servico");
    for p in arquivos {
        let t = std::fs::read_to_string(&p).unwrap();
        for proibido in [
            "agent_client_protocol",
            "motor_acp",
            "politica.toml",
            "XDG_CONFIG_HOME",
        ] {
            assert!(!t.contains(proibido), "{} cita {proibido}", p.display());
        }
    }
}

// ------------------------------------------------------------------ T-1

/// T-1 (S-12 a S-15): pareamento ponta a ponta e proteção contra corrida.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t01_pareamento() {
    let mut m = Mesa::nova("t01", "").await;
    let ca = m.aut.ca.clone();
    // Código errado: recusado, nada gravado.
    let r = m.rodar(
        &[
            "parear",
            &format!("wss://localhost:{}", m.rep.porta),
            "AAAA-BBBB-CCCC",
        ],
        None,
    );
    assert!(!r.status.success());
    assert!(
        String::from_utf8_lossy(&r.stderr).contains("recusado"),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let (_, nos) = m.http("GET", "/v1/nos", Some("ana"), None).await;
    assert_eq!(nos["nos"], json!([]));

    // Serviço não pede código (S-12: só pessoa).
    assert_eq!(
        m.http("POST", "/v1/pareamentos/codigo", Some("robo"), None)
            .await
            .0,
        403
    );
    let codigo = m.codigo("ana").await;
    let partes: Vec<&str> = codigo.split('-').collect();
    assert_eq!(
        partes.iter().map(|p| p.len()).collect::<Vec<_>>(),
        vec![4, 4, 4],
        "{codigo}"
    );
    // S-12: o código em claro não fica no banco nem no registro.
    let filho = m.parear_motor(&codigo);
    let t = m.tentativa("ana").await;
    let id = t["tentativa"].as_str().unwrap().to_owned();
    assert_eq!(t["usuario"], "teste");
    // Bia não vê nem confirma a tentativa da Ana.
    let (_, rb) = m.http("GET", "/v1/pareamentos", Some("bia"), None).await;
    assert_eq!(rb["pareamentos"], json!([]));
    let (st, _) = m
        .http(
            "POST",
            &format!("/v1/pareamentos/{id}/confirmar"),
            Some("bia"),
            Some(json!({"impressao_digital": t["impressao_digital"]})),
        )
        .await;
    assert_eq!(st, 403);
    // Segunda conexão `parear` com o mesmo código pendente: recusada (S-13).
    let intruso = ParDoNo::gerar().unwrap();
    let mut ws = parear_bruto(&ca, m.srv.porta_nos, &codigo, &intruso).await;
    let r = ws_receber(&mut ws, 5 * S).await.unwrap();
    assert_eq!(r["tipo"], "recusado", "{r}");
    assert!(
        r.get("assinatura").is_none(),
        "recusa de pareamento vai sem assinatura"
    );
    // Impressão divergente: 409, sem consumir o código.
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/pareamentos/{id}/confirmar"),
            Some("ana"),
            Some(json!({"impressao_digital": "0000 0000 0000 0000 0000 0000 0000 0000"})),
        )
        .await;
    assert_eq!(st, 409, "{r}");
    assert_eq!(r["ok"], false);
    assert_eq!(r["erro"]["codigo"], "pareamento.impressao_divergente");
    // Confirmação com a impressão exata (S-14).
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/pareamentos/{id}/confirmar"),
            Some("ana"),
            Some(json!({"impressao_digital": t["impressao_digital"]})),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    let saida = tokio::time::timeout(15 * S, filho.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    let err = String::from_utf8_lossy(&saida.stderr);
    // O motor confere a assinatura Ed25519 do `pareado` antes de guardar.
    assert!(saida.status.success(), "motor parear: {err}");
    assert!(err.contains(t["impressao_digital"].as_str().unwrap()));
    let no = r["no"].as_str().unwrap().to_owned();
    m.no = Some(no.clone());
    let e = m.estado_no("ana").await;
    assert_eq!(e["dono"], "ana");
    assert_eq!(e["estado"], "ativo");
    // Código reutilizado: recusado sem gravar.
    let mut ws = parear_bruto(&ca, m.srv.porta_nos, &codigo, &intruso).await;
    assert_eq!(
        ws_receber(&mut ws, 5 * S).await.unwrap()["tipo"],
        "recusado"
    );
    let (_, nos) = m.http("GET", "/v1/nos", Some("ana"), None).await;
    assert_eq!(nos["nos"].as_array().unwrap().len(), 1);
    // O motor pareado conecta.
    m.subir_motor().await;
    // Nada em claro no banco nem no registro do servidor.
    let segredos = [
        codigo.clone(),
        codigo.replace('-', ""),
        m.token("ana"),
        m.token("bia"),
    ];
    procurar_em_claro(&m, &segredos);
    // S-9: a semente da chave do servidor só existe no arquivo dela.
    let semente = std::fs::read(m.srv.dados.join("identidade/servidor.chave")).unwrap();
    assert_eq!(semente.len(), 32);
    assert!(
        !m.srv.dados.join("bancos/estado.redb").exists()
            && !m.srv.dados.join("bancos/eventos.redb").exists(),
        "CM-2: nenhum arquivo .redb deve ser criado"
    );
    for a in [
        m.srv.dados.join("bancos/nucleo.db"),
        m.srv.dados.join("bancos/eventos.db"),
        m.srv.log.clone(),
    ] {
        let b = std::fs::read(&a).unwrap();
        assert!(
            !b.windows(32).any(|w| w == semente.as_slice()),
            "{} contém a chave privada",
            a.display()
        );
        let t = String::from_utf8_lossy(&b).into_owned();
        assert!(
            !t.contains(&b64(&semente)),
            "{} contém a chave privada em base64",
            a.display()
        );
    }
}

/// T-1, vencimento e bloqueio por endereço (S-12, S-15), num servidor com
/// código de 1 segundo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t01_codigo_vencido_e_bloqueio() {
    let mut m = Mesa::nova("t01b", "validade_codigo_s = 1").await;
    let ca = m.aut.ca.clone();
    let par = ParDoNo::gerar().unwrap();
    let vencido = m.codigo("ana").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut ws = parear_bruto(&ca, m.srv.porta_nos, &vencido, &par).await;
    let r = ws_receber(&mut ws, 5 * S).await.unwrap();
    assert_eq!(r["tipo"], "recusado", "código vencido: {r}");
    // Mais 4 códigos errados: 5 em 15 minutos.
    for i in 0..4 {
        let mut ws = parear_bruto(&ca, m.srv.porta_nos, &format!("ERRO-{i:04}-XXXX"), &par).await;
        assert_eq!(
            ws_receber(&mut ws, 5 * S).await.unwrap()["erro"]["codigo"],
            "pareamento.codigo_invalido"
        );
    }
    // A 6ª tentativa, mesmo com código válido, é bloqueada.
    let bom = m.codigo("ana").await;
    let mut ws = parear_bruto(&ca, m.srv.porta_nos, &bom, &par).await;
    let r = ws_receber(&mut ws, 5 * S).await.unwrap();
    assert_eq!(r["erro"]["codigo"], "pareamento.bloqueado", "{r}");
    let (_, l) = m.http("GET", "/v1/pareamentos", Some("ana"), None).await;
    assert_eq!(l["pareamentos"], json!([]), "bloqueado não grava tentativa");
    // O bloqueio sobrevive a um reinício do servidor.
    assert!(m.srv.sigterm().await.success());
    m.srv.subir().await;
    let bom = m.codigo("ana").await;
    let mut ws = parear_bruto(&ca, m.srv.porta_nos, &bom, &par).await;
    assert_eq!(
        ws_receber(&mut ws, 5 * S).await.unwrap()["erro"]["codigo"],
        "pareamento.bloqueado"
    );
}

/// Confere que nenhum dos textos aparece nos arquivos do servidor (bancos,
/// registro, configuração).
fn procurar_em_claro(m: &Mesa, segredos: &[String]) {
    let mut arquivos = vec![m.srv.log.clone(), m.srv.arquivo_cfg.clone()];
    fn varrer(d: &Path, saida: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                varrer(&p, saida);
            } else {
                saida.push(p);
            }
        }
    }
    varrer(&m.srv.dados, &mut arquivos);
    for a in arquivos {
        let b = std::fs::read(&a).unwrap_or_default();
        for s in segredos {
            assert!(
                !b.windows(s.len()).any(|w| w == s.as_bytes()),
                "{} contém um segredo em claro",
                a.display()
            );
        }
    }
}

// ------------------------------------------------------------------ T-2

/// T-2 (S-9, S-10, S-16, S-18): motor real autentica e renova sem
/// interromper turno; nó que não renova recebe `credencial_vencida`
/// assinado com o desafio vigente.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t02_aperto_e_renovacao() {
    let mut m = Mesa::nova("t02", "validade_conexao_s = 10").await;
    // S-9: chave privada em arquivo 0600 numa pasta 0700.
    use std::os::unix::fs::PermissionsExt;
    let k = m.srv.dados.join("identidade/servidor.chave");
    assert_eq!(
        std::fs::metadata(&k).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(k.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    m.roteiro("[[passo]]\nquando = \"longo\"\nacoes = [ { tipo = \"texto\", pedacos = 3 }, { tipo = \"esperar\", ms = 9000 }, { tipo = \"texto\", pedacos = 2 } ]\n");
    m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let turno = m.enviar("ana", &s, "longo").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    // O motor renova aos 2/3 dos 10 s; o turno segue até o fim.
    let fim = m
        .esperar_evento("ana", &s, 30 * S, |e| {
            e["nome"] == "turno.fim" && e["turno"] == turno.as_str()
        })
        .await;
    assert_eq!(fim["dados"]["motivo"], "fim");
    // Mais de uma validade inteira: pelo menos duas renovações.
    tokio::time::sleep(6 * S).await;
    let log = m.srv.ler_log();
    assert!(
        log.matches("credencial de conexão renovada").count() >= 2,
        "o motor não renovou:\n{log}"
    );
    assert_eq!(
        log.matches(&format!("nó {} conectado", m.no.clone().unwrap()))
            .count(),
        1,
        "a conexão caiu:\n{log}"
    );
    m.esperar_conectado(true).await;

    // Nó de teste: renova uma vez e depois deixa vencer.
    let n = m.parear_no_de_teste("ana").await;
    let mut c = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c.aceito["tipo"], "aceito", "{}", c.aceito);
    assert_eq!(c.aceito["validade_s"], 10);
    c.ws.send(Message::text(
        json!({"v": 0, "tipo": "renovar"}).to_string(),
    ))
    .await
    .unwrap();
    let d = ws_receber(&mut c.ws, 5 * S).await.unwrap();
    assert_eq!(d["tipo"], "desafio");
    let novo: [u8; 32] = de_b64(d["desafio"].as_str().unwrap()).try_into().unwrap();
    assert_ne!(novo, c.desafio);
    let prova = n.par.assinar(Papel::No, &n.t(&c, &novo, 1, ""));
    c.ws.send(Message::text(
        json!({"v": 0, "tipo": "prova", "assinatura": b64(&prova)}).to_string(),
    ))
    .await
    .unwrap();
    let a = ws_receber(&mut c.ws, 5 * S).await.unwrap();
    assert_eq!(a["tipo"], "aceito", "{a}");
    let r = ws_receber(&mut c.ws, 15 * S)
        .await
        .expect("recusado por vencimento");
    assert_eq!(
        r,
        json!({"v": 0, "tipo": "recusado", "erro": r["erro"], "assinatura": r["assinatura"]})
    );
    assert_eq!(r["erro"]["codigo"], "conexao.credencial_vencida");
    assert!(
        n.recusa_assinada(&c, &r, &novo),
        "assinada com o desafio da renovação"
    );
    assert!(
        !n.recusa_assinada(&c, &r, &c.desafio),
        "não com o do aperto inicial"
    );
    assert!(
        ws_receber(&mut c.ws, 3 * S).await.is_none(),
        "a conexão fecha"
    );

    // Prova errada no aperto: `desafio_invalido`.
    let falso = NoDeTeste {
        par: ParDoNo::gerar().unwrap(),
        no: n.no.clone(),
        servidor: n.servidor.clone(),
        chave_servidor: n.chave_servidor,
    };
    let c2 = falso.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(
        c2.aceito["erro"]["codigo"], "conexao.desafio_invalido",
        "{}",
        c2.aceito
    );
    // Nó desconhecido: `identidade_recusada`, assinada.
    let estranho = NoDeTeste {
        par: ParDoNo::gerar().unwrap(),
        no: "no-que-nao-existe".into(),
        servidor: n.servidor.clone(),
        chave_servidor: n.chave_servidor,
    };
    let c3 = estranho.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c3.aceito["erro"]["codigo"], "conexao.identidade_recusada");
    assert!(estranho.recusa_assinada(&c3, &c3.aceito, &c3.desafio));
    // S-2: o canal dos nós não serve a interface de consumo.
    let (st, _) = http_tls(&m.aut.ca, m.srv.porta_nos, "/v1/nos", &m.token("ana")).await;
    assert_ne!(st, 200);
}

/// GET simples sobre TLS (para conferir que o ouvinte dos nós não responde
/// rota de consumo).
async fn http_tls(ca: &Path, porta: u16, caminho: &str, token: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", porta))
        .await
        .unwrap();
    let mut t = cliente_tls(ca)
        .connect(
            rustls_pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    t.write_all(format!("GET {caminho} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut b = Vec::new();
    let _ = tokio::time::timeout(5 * S, t.read_to_end(&mut b)).await;
    let s = String::from_utf8_lossy(&b).into_owned();
    (
        s.split(' ')
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0),
        s,
    )
}

// ------------------------------------------------------------------ T-3

/// T-3 (S-16, S-19): revogar envia `recusado` assinado com o desafio
/// vigente, derruba o canal, desparelha o motor real; a mesma chave volta a
/// ser recusada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t03_revogacao() {
    let mut m = Mesa::nova("t03", "").await;
    let no = m.parear("ana").await;
    m.subir_motor().await;
    // Bia não revoga o nó da Ana; serviço também não.
    assert_eq!(
        m.http("POST", &format!("/v1/nos/{no}/revogar"), Some("bia"), None)
            .await
            .0,
        403
    );
    assert_eq!(
        m.http("POST", &format!("/v1/nos/{no}/revogar"), Some("robo"), None)
            .await
            .0,
        403
    );
    let (st, r) = m
        .http("POST", &format!("/v1/nos/{no}/revogar"), Some("ana"), None)
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["conexao_derrubada"], true);
    m.esperar_conectado(false).await;
    // M-68: o motor real fica desparelhado (só com recusa assinada válida).
    let fim = std::time::Instant::now() + 10 * S;
    loop {
        let e = m.rodar(&["estado"], None);
        if String::from_utf8_lossy(&e.stdout).contains("DESPARELHADO") {
            break;
        }
        assert!(
            std::time::Instant::now() < fim,
            "o motor não ficou desparelhado:\n{}",
            m.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(m.estado_no("ana").await["estado"], "revogado");

    // Nó de teste: revogado depois de renovar, a recusa usa o desafio novo.
    let n = m.parear_no_de_teste("ana").await;
    let mut c = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c.aceito["tipo"], "aceito");
    c.ws.send(Message::text(
        json!({"v": 0, "tipo": "renovar"}).to_string(),
    ))
    .await
    .unwrap();
    let d = ws_receber(&mut c.ws, 5 * S).await.unwrap();
    let novo: [u8; 32] = de_b64(d["desafio"].as_str().unwrap()).try_into().unwrap();
    let prova = n.par.assinar(Papel::No, &n.t(&c, &novo, 1, ""));
    c.ws.send(Message::text(
        json!({"v": 0, "tipo": "prova", "assinatura": b64(&prova)}).to_string(),
    ))
    .await
    .unwrap();
    assert_eq!(
        ws_receber(&mut c.ws, 5 * S).await.unwrap()["tipo"],
        "aceito"
    );
    // Administrador pode revogar o nó da Ana (S-22).
    let (st, _) = m
        .http(
            "POST",
            &format!("/v1/nos/{}/revogar", n.no),
            Some("adm"),
            None,
        )
        .await;
    assert_eq!(st, 200);
    let r = ws_receber(&mut c.ws, 5 * S).await.expect("recusado");
    assert_eq!(r["v"], 0);
    assert_eq!(r["tipo"], "recusado");
    assert_eq!(r["erro"]["codigo"], "conexao.identidade_revogada");
    assert!(
        n.recusa_assinada(&c, &r, &novo),
        "assinada sobre T(recusa) com o desafio vigente"
    );
    assert!(ws_receber(&mut c.ws, 3 * S).await.is_none());
    // Reconexão da mesma chave: recusada de novo, assinada.
    let c2 = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c2.aceito["erro"]["codigo"], "conexao.identidade_revogada");
    assert!(n.recusa_assinada(&c2, &c2.aceito, &c2.desafio));
    let _ = identidade::impressao(&n.par.publica());
}

// ------------------------------------------------------------------ T-5

/// T-5 (S-29, S-41 a S-43, com S-22 e S-23): ciclo completo de sessão ao
/// vivo pela interface de consumo, contra o motor real.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t05_ciclo_de_sessao() {
    let mut m = Mesa::nova("t05", "").await;
    m.roteiro("[[passo]]\nquando = \"lento\"\nacoes = [ { tipo = \"texto\", pedacos = 2 }, { tipo = \"esperar\", ms = 20000 } ]\n[[passo]]\nacoes = [ { tipo = \"texto\", pedacos = 5 } ]\n");
    let no = m.parear("ana").await;
    m.subir_motor().await;
    let corpo = json!({"agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"}});
    // S-22: Bia não abre no nó da Ana; o administrador também não.
    for quem in ["bia", "adm"] {
        let (st, r) = m
            .http(
                "POST",
                &format!("/v1/nos/{no}/sessoes"),
                Some(quem),
                Some(corpo.clone()),
            )
            .await;
        assert_eq!(st, 403, "{quem}: {r}");
        assert_eq!(r["ok"], false);
    }
    // Administrador vê o nó nos metadados (S-22).
    let (_, l) = m.http("GET", "/v1/nos", Some("adm"), None).await;
    assert_eq!(l["nos"][0]["no"], no.as_str());
    assert!(l["nos"][0].get("ultimo_no_estado").is_none());
    let s = m.abrir("ana", json!({})).await;
    let mut f = m.fluxo(&format!("/v1/fluxo?sessao={s}"), "ana", None).await;
    assert_eq!(f.status, 200);
    let t1 = m.enviar("ana", &s, "oi").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    let lidos = f
        .ate(20 * S, |e| {
            e.dados["nome"] == "turno.fim" && e.dados["turno"] == t1.as_str()
        })
        .await;
    // Mesmo formato do contrato, com evento_id, no, seq e epoca (S-41).
    let aberta = com_nome(&lidos, "sessao.aberta").expect("sessao.aberta no fluxo");
    for k in [
        "evento_id",
        "no",
        "seq",
        "epoca",
        "nome",
        "sessao",
        "hora",
        "dados",
    ] {
        assert!(aberta.dados.get(k).is_some(), "falta {k}: {}", aberta.dados);
    }
    assert_eq!(aberta.dados["no"], no.as_str());
    assert_eq!(aberta.id, aberta.dados["evento_id"].as_u64());
    let nomes: Vec<&str> = lidos
        .iter()
        .map(|e| e.dados["nome"].as_str().unwrap())
        .collect();
    let pi = nomes.iter().position(|n| *n == "turno.inicio").unwrap();
    let pp = nomes.iter().position(|n| *n == "mensagem.pedaco").unwrap();
    assert!(pi < pp, "ordem: {nomes:?}");
    assert_eq!(nomes.iter().filter(|n| **n == "mensagem.pedaco").count(), 5);
    let v: Vec<Value> = lidos.iter().map(|e| e.dados.clone()).collect();
    sem_buraco_nem_repetido(&v);

    // Fila: um turno lento e dois na fila.
    let t2 = m.enviar("ana", &s, "lento 1").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(m.enviar("ana", &s, "lento 2").await["posicao"], 1);
    assert_eq!(m.enviar("ana", &s, "lento 3").await["posicao"], 2);
    let (st, r) = m
        .http("POST", &format!("/v1/sessoes/{s}/parar"), Some("ana"), None)
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["resultado"]["situacao"], "cancelado");
    assert_eq!(r["resultado"]["turno"], t2.as_str());
    f.ate(10 * S, |e| {
        e.dados["nome"] == "turno.fim" && e.dados["turno"] == t2.as_str()
    })
    .await;
    let (_, fila) = m
        .http("GET", &format!("/v1/sessoes/{s}/fila"), Some("ana"), None)
        .await;
    assert_eq!(fila["resultado"]["fila"]["parada"], true, "{fila}");
    let itens = fila["resultado"]["fila"]["itens"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(itens.len(), 2);
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s}/fila/editar"),
            Some("ana"),
            Some(json!({"item": itens[0]["item"], "texto": "lento editado"})),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s}/fila/tirar"),
            Some("ana"),
            Some(json!({"item": itens[1]["item"]})),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["resultado"]["tirado"], itens[1]["item"]);
    let (_, fila) = m
        .http("GET", &format!("/v1/sessoes/{s}/fila"), Some("ana"), None)
        .await;
    assert_eq!(
        fila["resultado"]["fila"]["itens"].as_array().unwrap().len(),
        1
    );
    // A projeção também tem a fila (S-35).
    let (_, det) = m
        .http("GET", &format!("/v1/sessoes/{s}"), Some("ana"), None)
        .await;
    assert_eq!(
        det["sessao"]["fila"]["itens"].as_array().map(Vec::len),
        Some(1),
        "{det}"
    );
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s}/fila/soltar"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["resultado"]["situacao"], "andando");
    f.ate(10 * S, |e| {
        e.dados["nome"] == "turno.inicio" && e.dados["dados"]["pedido"]["texto"] == "lento editado"
    })
    .await;
    assert_eq!(
        m.http("POST", &format!("/v1/sessoes/{s}/parar"), Some("ana"), None)
            .await
            .0,
        200
    );
    // Definir e fechar.
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s}/definir"),
            Some("ana"),
            Some(json!({"modo": {"classe": "aceita_edicoes"}})),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["resultado"]["modo"]["classe"], "aceita_edicoes");
    // S-23: Bia não lê, não assina, não comanda.
    assert_eq!(
        m.http("GET", &format!("/v1/sessoes/{s}"), Some("bia"), None)
            .await
            .0,
        403
    );
    assert_eq!(
        m.http(
            "GET",
            &format!("/v1/sessoes/{s}/eventos"),
            Some("bia"),
            None
        )
        .await
        .0,
        403
    );
    assert_eq!(
        m.http(
            "POST",
            &format!("/v1/sessoes/{s}/fechar"),
            Some("bia"),
            None
        )
        .await
        .0,
        403
    );
    assert_eq!(
        m.fluxo(&format!("/v1/fluxo?sessao={s}"), "bia", None)
            .await
            .status,
        403
    );
    let (_, lb) = m.http("GET", "/v1/sessoes", Some("bia"), None).await;
    assert_eq!(lb["sessoes"], json!([]));
    // Sem credencial: 401; token na URL não vale (S-5).
    assert_eq!(m.http("GET", "/v1/sessoes", None, None).await.0, 401);
    assert_eq!(
        m.http(
            "GET",
            &format!("/v1/sessoes?token={}", m.token("ana")),
            None,
            None
        )
        .await
        .0,
        401
    );
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s}/fechar"),
            Some("ana"),
            None,
        )
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["resultado"]["situacao"], "fechada");
    f.ate(10 * S, |e| {
        e.dados["nome"] == "sessao.estado" && e.dados["dados"]["estado"] == "fechada"
    })
    .await;
    let (_, l) = m
        .http("GET", "/v1/sessoes?estados=fechada", Some("ana"), None)
        .await;
    assert_eq!(l["sessoes"][0]["sessao"], s.as_str(), "{l}");
}

// ------------------------------------------------------------------ T-6 e T-7

const ROTEIRO_EDITAR: &str = r#"
modo_inicial = "yolo"
[[passo]]
quando = "crie novo.txt"
acoes = [ { tipo = "editar_arquivo", caminho = "novo.txt", conteudo = "conteúdo X\n" } ]
[[passo]]
quando = "crie outro.txt"
acoes = [ { tipo = "editar_arquivo", caminho = "outro.txt", conteudo = "conteúdo Y\n" } ]
[[passo]]
quando = "crie mais.txt"
acoes = [ { tipo = "editar_arquivo", caminho = "mais.txt", conteudo = "conteúdo Z\n" } ]
"#;

async fn responder(
    m: &Mesa,
    quem: &str,
    p: &Value,
    opcao: &str,
    resumo: Option<&str>,
) -> (u16, Value) {
    let mut d = json!({"sessao": p["sessao"], "turno": p["turno"], "opcao": opcao, "quem": {"pessoa": "mallory", "nome": "Forjado"}});
    if let Some(r) = resumo {
        d["resumo"] = json!(r);
    }
    m.http(
        "POST",
        &format!("/v1/permissoes/{}/responder", p["pedido"].as_str().unwrap()),
        Some(quem),
        Some(d),
    )
    .await
}

async fn pendentes(m: &Mesa, quem: &str) -> Vec<Value> {
    let (st, r) = m.http("GET", "/v1/permissoes", Some(quem), None).await;
    assert_eq!(st, 200, "{r}");
    r["permissoes"].as_array().unwrap().clone()
}

/// T-6 (S-8, S-24): permissão ponta a ponta e anti-forja.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t06_permissao_e_anti_forja() {
    let mut m = Mesa::nova("t06", "").await;
    m.roteiro(ROTEIRO_EDITAR);
    m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let mut f = m.fluxo("/v1/fluxo", "ana", None).await;
    m.enviar("ana", &s, "crie novo.txt").await;
    f.ate(10 * S, |e| e.dados["nome"] == "permissao.pedida")
        .await;
    let l = pendentes(&m, "ana").await;
    assert_eq!(l.len(), 1, "{l:?}");
    let p = l[0].clone();
    for k in [
        "pedido",
        "sessao",
        "turno",
        "chamada",
        "tipo_ferramenta",
        "titulo",
        "conteudo_cru",
        "resumo",
        "caminhos",
        "fora_da_pasta",
        "opcoes",
        "vence_em",
        "sinais_texto",
        "mascarado",
    ] {
        assert!(p.get(k).is_some(), "falta {k}: {p}");
    }
    assert!(pendentes(&m, "bia").await.is_empty());
    let resumo = p["resumo"].as_str().unwrap().to_owned();
    // `resumo` ausente: 400.
    let (st, r) = responder(&m, "ana", &p, "permitir", None).await;
    assert_eq!(st, 400, "{r}");
    // `resumo` divergente: sem efeito, sem chegar ao agente.
    let (st, r) = responder(
        &m,
        "ana",
        &p,
        "permitir",
        Some("hmac-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(
        r["resultado"],
        json!({"situacao": "sem_efeito", "motivo": "resumo_diferente"})
    );
    // Outra pessoa e credencial de serviço: 403.
    assert_eq!(
        responder(&m, "bia", &p, "permitir", Some(&resumo)).await.0,
        403
    );
    assert_eq!(
        responder(&m, "robo", &p, "permitir", Some(&resumo)).await.0,
        403
    );
    // S-8: serviço não fala como pessoa; com `aplicativo` passa.
    let (st, _) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s}/enviar"),
            Some("robo"),
            Some(json!({"texto": "x", "origem": "pessoa"})),
        )
        .await;
    assert_eq!(st, 403);
    assert!(
        m.registro_agente()
            .iter()
            .all(|r| r["tipo"] != "resposta_permissao"),
        "nada chegou ao agente ainda"
    );
    // O dono aprova; o `quem` forjado é ignorado.
    let (st, r) = responder(&m, "ana", &p, "permitir", Some(&resumo)).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["resultado"]["situacao"], "aceita");
    let enc = f
        .ate(10 * S, |e| e.dados["nome"] == "permissao.encerrada")
        .await;
    let enc = &enc.last().unwrap().dados;
    assert_eq!(enc["dados"]["quem"]["pessoa"], "ana", "{enc}");
    assert_eq!(enc["dados"]["quem"]["nome"], "Ana");
    m.esperar(10 * S, "novo.txt", || m.projeto.join("novo.txt").exists())
        .await;
    assert!(
        pendentes(&m, "ana").await.is_empty(),
        "a pendente sai da projeção"
    );
    let (_, r) = responder(&m, "ana", &p, "permitir", Some(&resumo)).await;
    assert_eq!(
        r["resultado"]["situacao"], "sem_efeito",
        "resposta tardia: {r}"
    );
}

/// T-7 (S-24, S-35): permissão vencida ou cancelada limpa a pendente, e a
/// resposta tardia não tem efeito.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t07_permissao_vencida_ou_cancelada() {
    let mut m = Mesa::nova("t07", "").await;
    m.roteiro(ROTEIRO_EDITAR);
    m.config_motor(&CONFIG_MOTOR.replace("prazo_permissao_s = 30", "prazo_permissao_s = 2"));
    m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let mut f = m.fluxo(&format!("/v1/fluxo?sessao={s}"), "ana", None).await;
    m.enviar("ana", &s, "crie outro.txt").await;
    f.ate(10 * S, |e| e.dados["nome"] == "permissao.pedida")
        .await;
    let p = pendentes(&m, "ana").await.remove(0);
    let e = f
        .ate(10 * S, |e| e.dados["nome"] == "permissao.encerrada")
        .await;
    assert_eq!(e.last().unwrap().dados["dados"]["motivo"], "vencida");
    assert!(pendentes(&m, "ana").await.is_empty());
    let (_, r) = responder(&m, "ana", &p, "permitir", p["resumo"].as_str()).await;
    assert_eq!(
        r["resultado"],
        json!({"situacao": "sem_efeito", "motivo": "vencida"})
    );
    f.ate(10 * S, |e| e.dados["nome"] == "turno.fim").await;
    // Cancelado pelo `parar`.
    m.enviar("ana", &s, "crie mais.txt").await;
    f.ate(10 * S, |e| e.dados["nome"] == "permissao.pedida")
        .await;
    let p = pendentes(&m, "ana").await.remove(0);
    assert_eq!(
        m.http("POST", &format!("/v1/sessoes/{s}/parar"), Some("ana"), None)
            .await
            .0,
        200
    );
    let e = f
        .ate(10 * S, |e| e.dados["nome"] == "permissao.encerrada")
        .await;
    assert_eq!(
        e.last().unwrap().dados["dados"]["motivo"],
        "turno_cancelado"
    );
    assert!(pendentes(&m, "ana").await.is_empty());
    let (_, r) = responder(&m, "ana", &p, "permitir", p["resumo"].as_str()).await;
    assert_eq!(
        r["resultado"],
        json!({"situacao": "sem_efeito", "motivo": "turno_cancelado"})
    );
    assert!(!m.projeto.join("outro.txt").exists() && !m.projeto.join("mais.txt").exists());
}

// ------------------------------------------------------------------ T-8 e T-9

const ROTEIRO_MUITO: &str = "[[passo]]\nquando = \"muito\"\nacoes = [ { tipo = \"texto\", pedacos = 600, intervalo_ms = 5 } ]\n";

async fn pedacos_gravados(m: &Mesa, s: &str) -> usize {
    m.historico("ana", s)
        .await
        .iter()
        .filter(|e| e["nome"] == "mensagem.pedaco")
        .count()
}

/// T-8 (S-32, S-33, S-35): cortar o canal duas vezes no meio do turno.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t08_queda_no_meio_do_turno() {
    let mut m = Mesa::nova("t08", "").await;
    m.roteiro(ROTEIRO_MUITO);
    let no = m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let mut f = m.fluxo(&format!("/v1/fluxo?sessao={s}"), "ana", None).await;
    let t = m.enviar("ana", &s, "muito").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    for limiar in [60, 250] {
        let fim = std::time::Instant::now() + 20 * S;
        while pedacos_gravados(&m, &s).await < limiar {
            assert!(std::time::Instant::now() < fim);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        m.rep.cortar();
    }
    let lidos = f
        .ate(30 * S, |e| {
            e.dados["nome"] == "turno.fim" && e.dados["turno"] == t.as_str()
        })
        .await;
    let h = m.historico("ana", &s).await;
    assert_eq!(
        h.iter().filter(|e| e["nome"] == "mensagem.pedaco").count(),
        600,
        "todos os pedaços, sem perda nem duplicata"
    );
    sem_buraco_nem_repetido(&h);
    let do_fluxo: Vec<Value> = lidos.iter().map(|e| e.dados.clone()).collect();
    assert_eq!(
        ids(&do_fluxo),
        ids(&ate_id(&h, lidos.last().and_then(|e| e.id))),
        "o fluxo ao vivo tem exatamente o que foi gravado"
    );
    let conexoes = m
        .srv
        .ler_log()
        .matches(&format!("nó {no} conectado"))
        .count();
    assert!(
        conexoes >= 3,
        "o canal não foi cortado duas vezes ({conexoes})"
    );
}

/// T-9 (S-32, S-37, S-40): `SIGTERM` no servidor no meio do turno.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t09_reinicio_do_servidor() {
    let mut m = Mesa::nova("t09", "").await;
    m.roteiro(ROTEIRO_MUITO);
    m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let mut f = m.fluxo(&format!("/v1/fluxo?sessao={s}"), "ana", None).await;
    let t = m.enviar("ana", &s, "muito").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut antes = Vec::new();
    while antes
        .iter()
        .filter(|e: &&Ev| e.dados["nome"] == "mensagem.pedaco")
        .count()
        < 100
    {
        antes.push(f.proximo(10 * S).await.expect("fluxo"));
    }
    let st = m.srv.sigterm().await;
    assert!(st.success(), "o servidor saiu com {st:?}");
    // T-19: depois do SIGTERM com carga, os dois bancos estão íntegros.
    integros(&m.srv.dados).await;
    // O fluxo cai junto; o que já tinha chegado fica.
    while let Some(e) = f.proximo(2 * S).await {
        antes.push(e);
    }
    m.srv.subir().await;
    m.esperar_conectado(true).await;
    let ultimo = antes.last().and_then(|e| e.id);
    let mut f2 = m
        .fluxo(&format!("/v1/fluxo?sessao={s}"), "ana", ultimo)
        .await;
    let depois = f2
        .ate(30 * S, |e| {
            e.dados["nome"] == "turno.fim" && e.dados["turno"] == t.as_str()
        })
        .await;
    let h = m.historico("ana", &s).await;
    assert_eq!(
        h.iter().filter(|e| e["nome"] == "mensagem.pedaco").count(),
        600,
        "nada se perdeu nem duplicou"
    );
    sem_buraco_nem_repetido(&h);
    let mut juntos: Vec<Value> = antes.iter().map(|e| e.dados.clone()).collect();
    juntos.extend(depois.iter().map(|e| e.dados.clone()));
    assert_eq!(
        ids(&juntos),
        ids(&ate_id(&h, depois.last().and_then(|e| e.id))),
        "fluxo antes + depois = gravado, sem buraco nem duplicata"
    );
}

// ------------------------------------------------- queda com o lote aberto

const ROTEIRO_RAJADA: &str = "[[passo]]\nquando = \"rajada\"\nacoes = [ { tipo = \"texto\", pedacos = 3000, intervalo_ms = 2 } ]\n";

async fn abrir_sqlite_ro(caminho: &Path) -> sqlx::SqlitePool {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(caminho)
        .read_only(true);
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap_or_else(|e| panic!("abrir {}: {e}", caminho.display()))
}

/// O que está gravado nos dois bancos SQLite (`eventos.db` e `nucleo.db`), lido direto dos
/// arquivos com o servidor fora do ar: os eventos por `evento_id` e o `ultimo_seq` do nó.
async fn gravado(dados: &Path, no: &str) -> (std::collections::HashMap<u64, Value>, u64) {
    use sqlx::Row;
    let pool_ev = abrir_sqlite_ro(&dados.join("bancos/eventos.db")).await;
    let rows = sqlx::query(
        "SELECT seq_global, evento_id, envelope_json FROM eventos_consumo WHERE evento_id IS NOT NULL",
    )
    .fetch_all(&pool_ev)
    .await
    .unwrap();
    let mut ev = std::collections::HashMap::with_capacity(rows.len());
    for r in rows {
        let id: i64 = r.try_get("evento_id").unwrap();
        let env: String = r.try_get("envelope_json").unwrap();
        ev.insert(id as u64, serde_json::from_str(&env).unwrap());
    }
    pool_ev.close().await;

    let pool_n = abrir_sqlite_ro(&dados.join("bancos/nucleo.db")).await;
    let dados_json: String =
        sqlx::query_scalar("SELECT dados_json FROM servico_nos WHERE no_id = ?1")
            .bind(no)
            .fetch_one(&pool_n)
            .await
            .unwrap();
    pool_n.close().await;
    let n: Value = serde_json::from_str(&dados_json).unwrap();
    (ev, n["ultimo_seq"].as_u64().unwrap())
}

/// Os `dados` de um envelope para comparar o gravado com o que saiu no fluxo. Em
/// `sessao.estado`, `sessao.aberta` e `sessao.info`, `dados.modo` e `dados.modo_herdado_de` são
/// projeção da saída: o fluxo os preenche na hora de mandar, com o modo atual da sessão, e o
/// envelope gravado fica como o nó mandou (`enriquecer_evento_modo`, 8e38fb99, frente-b). Só esses
/// dois campos, só nesses três eventos, saem da comparação; todo o resto segue exigindo
/// igualdade exata.
fn dados_sem_projecao_da_saida(envelope: &Value) -> Value {
    let mut dados = envelope["dados"].clone();
    if matches!(
        envelope["nome"].as_str(),
        Some("sessao.estado" | "sessao.aberta" | "sessao.info")
    ) && let Some(o) = dados.as_object_mut()
    {
        o.remove("modo");
        o.remove("modo_herdado_de");
    }
    dados
}

/// P-48 (S-32, S-33, M-31): `SIGKILL` no servidor três vezes, no meio de
/// uma rajada, com o lote aberto. A cada queda, com o servidor fora do ar,
/// tudo o que o fluxo ao vivo já tinha mostrado está nos dois bancos, com o
/// mesmo `evento_id` e o mesmo conteúdo, e o `ultimo_seq` gravado alcança o
/// maior `seq` mostrado. No fim, nada se perdeu nem duplicou, e o fluxo
/// antes e depois das quedas é igual ao gravado.
///
/// Prova por mutação (entrega 9): publicar o lote antes do `commit` faz
/// este teste falhar (`docs/servico.md`, "Lote de eventos").
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queda_do_servidor_com_lote_aberto() {
    let mut m = Mesa::nova("queda-lote", "").await;
    m.roteiro(ROTEIRO_RAJADA);
    let no = m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let mut f = m.fluxo(&format!("/v1/fluxo?sessao={s}"), "ana", None).await;
    let t = m.enviar("ana", &s, "rajada").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut vistos: Vec<Ev> = Vec::new();
    for queda in 0..3 {
        let mut novos = 0;
        while novos < 150 {
            let e = f.proximo(20 * S).await.expect("fluxo antes da queda");
            if e.dados["nome"] == "mensagem.pedaco" {
                novos += 1;
            }
            vistos.push(e);
        }
        m.srv.sigkill().await;
        // O fluxo cai junto; o que já tinha saído fica.
        while let Some(e) = f.proximo(2 * S).await {
            vistos.push(e);
        }
        let (ev, ultimo_seq) = gravado(&m.srv.dados, &no).await;
        let mut maior = 0;
        for e in vistos.iter().filter(|e| e.id.is_some()) {
            let id = e.id.unwrap();
            let g = ev.get(&id).unwrap_or_else(|| {
                panic!(
                    "queda {queda}: o evento {id} ({}, seq {}) saiu no fluxo e não está gravado",
                    e.dados["nome"], e.dados["seq"]
                )
            });
            for campo in ["seq", "epoca", "nome", "sessao"] {
                assert_eq!(
                    g[campo], e.dados[campo],
                    "queda {queda}: o evento {id} gravado não é o que saiu ({campo})"
                );
            }
            assert_eq!(
                dados_sem_projecao_da_saida(g),
                dados_sem_projecao_da_saida(&e.dados),
                "queda {queda}: o evento {id} gravado não é o que saiu (dados)"
            );
            maior = maior.max(e.dados["seq"].as_u64().unwrap());
        }
        assert!(
            ultimo_seq >= maior,
            "queda {queda}: o fluxo mostrou o seq {maior} e o nó gravado está em {ultimo_seq}"
        );
        m.srv.subir().await;
        m.esperar_conectado(true).await;
        let ultimo = vistos.iter().rev().find_map(|e| e.id);
        f = m
            .fluxo(&format!("/v1/fluxo?sessao={s}"), "ana", ultimo)
            .await;
    }
    let depois = f
        .ate(60 * S, |e| {
            e.dados["nome"] == "turno.fim" && e.dados["turno"] == t.as_str()
        })
        .await;
    vistos.extend(depois);
    let h = m.historico("ana", &s).await;
    assert_eq!(
        h.iter().filter(|e| e["nome"] == "mensagem.pedaco").count(),
        3000,
        "nada se perdeu nem duplicou"
    );
    sem_buraco_nem_repetido(&h);
    let juntos: Vec<Value> = vistos.iter().map(|e| e.dados.clone()).collect();
    assert_eq!(
        ids(&juntos),
        ids(&ate_id(&h, vistos.last().and_then(|e| e.id))),
        "fluxo antes + depois das quedas = gravado, sem buraco nem duplicata"
    );
}

// ------------------------------------------------------------------ T-10

/// T-10 (S-41, S-42): cliente cai no evento 200 de 1.000 e volta com
/// `Last-Event-ID: 200`: recebe exatamente o resto, em ordem.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_retomada_do_fluxo() {
    let mut m = Mesa::nova("t10", "").await;
    m.roteiro("[[passo]]\nquando = \"mil\"\nacoes = [ { tipo = \"texto\", pedacos = 1000, intervalo_ms = 1 } ]\n");
    m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let t = m.enviar("ana", &s, "mil").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut f = m.fluxo(&format!("/v1/fluxo?sessao={s}"), "ana", None).await;
    let mut primeiros = Vec::new();
    while primeiros.len() < 200 {
        primeiros.push(f.proximo(10 * S).await.expect("fluxo"));
    }
    drop(f);
    m.esperar_evento("ana", &s, 30 * S, |e| {
        e["nome"] == "turno.fim" && e["turno"] == t.as_str()
    })
    .await;
    let h = m.historico("ana", &s).await;
    assert!(h.len() >= 1000, "{} eventos", h.len());
    let corte = primeiros[199].id.unwrap();
    assert_eq!(
        ids(&primeiros
            .iter()
            .map(|e| e.dados.clone())
            .collect::<Vec<_>>()),
        ids(&h[..200])
    );
    let mut f2 = m
        .fluxo(&format!("/v1/fluxo?sessao={s}"), "ana", Some(corte))
        .await;
    let resto = f2.ate(20 * S, |e| e.dados["nome"] == "turno.fim").await;
    let esperado: Vec<u64> = ids(&ate_id(&h, resto.last().and_then(|e| e.id))[200..]);
    assert_eq!(
        ids(&resto.iter().map(|e| e.dados.clone()).collect::<Vec<_>>()),
        esperado,
        "exatamente o resto, sem buraco nem duplicata"
    );
    // `desde_evento` sem versão dispara `reconectar` com `motivo: "ressincronizar"` (CM-29).
    let mut f_sem_v = m
        .fluxo(
            &format!("/v1/fluxo?sessao={s}&desde_evento={corte}"),
            "ana",
            None,
        )
        .await;
    let ev_rec = f_sem_v.proximo(5 * S).await.unwrap();
    assert_eq!(ev_rec.tipo, "reconectar");
    assert_eq!(ev_rec.dados["motivo"], "ressincronizar");

    // `desde_evento=g1:<corte>` na URL vale igual ao `Last-Event-ID: g1:<corte>`.
    let mut f3 = m
        .fluxo(
            &format!("/v1/fluxo?sessao={s}&desde_evento=g1:{corte}"),
            "ana",
            None,
        )
        .await;
    assert_eq!(
        f3.proximo(5 * S).await.unwrap().id,
        esperado.first().copied()
    );
}

// ------------------------------------------------------------------ T-15

/// T-15 (S-29 a S-31): queda logo depois do `recebido` e antes da
/// `resposta`: o servidor reenvia com a mesma chave e o motor não cria
/// sessão nem turno duplicado; nó desconectado dá 503.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t15_idempotencia_e_no_desconectado() {
    let mut m = Mesa::nova("t15", "").await;
    // Agente que demora 2 s a subir: a resposta de `sessao.abrir` atrasa.
    let lento = m.dir.join("agente-lento.sh");
    std::fs::write(
        &lento,
        format!(
            "#!/bin/sh\ncase \"$1\" in --*) ;; *) sleep 2 ;; esac\nexec {:?} \"$@\"\n",
            m.executavel_agente.display().to_string()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&lento, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    m.usar_agente(lento);
    let no = m.parear("ana").await;
    // Nó desconectado: 503 `no_desconectado`, sem fila no servidor.
    let corpo = json!({"agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"}});
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("ana"),
            Some(corpo.clone()),
        )
        .await;
    assert_eq!(st, 503, "{r}");
    assert_eq!(r["erro"]["codigo"], "no_desconectado");
    assert_eq!(r["erro"]["pode_repetir"], true);
    m.subir_motor().await;
    let antes = m.srv.ler_log().matches(": recebido ").count();
    let mut d = corpo.clone();
    d["primeiro_pedido"] = json!({"texto": "oi", "origem": "pessoa"});
    let porta = m.srv.porta_api;
    let token = m.token("ana");
    let caminho = format!("/v1/nos/{no}/sessoes");
    let pedido = tokio::spawn(async move {
        http_bruto(
            porta,
            "POST",
            &caminho,
            &[("Authorization".into(), format!("Bearer {token}"))],
            Some(&d),
        )
        .await
        .unwrap()
    });
    m.esperar(10 * S, "recebido do sessao.abrir", || {
        m.srv.ler_log().matches(": recebido ").count() > antes
    })
    .await;
    m.rep.cortar();
    let (st, r) = pedido.await.unwrap();
    assert_eq!(st, 200, "{r}\n{}", m.srv.ler_log());
    let log = m.srv.ler_log();
    assert!(
        log.contains("reenviando sessao.abrir com a mesma chave"),
        "{log}"
    );
    let s = r["resultado"]["sessao"].as_str().unwrap().to_owned();
    let (_, l) = m.http("GET", "/v1/sessoes", Some("ana"), None).await;
    assert_eq!(
        l["sessoes"].as_array().unwrap().len(),
        1,
        "uma sessão só: {l}"
    );
    m.esperar_evento("ana", &s, 20 * S, |e| e["nome"] == "turno.fim")
        .await;
    tokio::time::sleep(S).await;
    let h = m.historico("ana", &s).await;
    assert_eq!(
        h.iter().filter(|e| e["nome"] == "turno.inicio").count(),
        1,
        "um turno só"
    );
    let sessoes_no_agente = m
        .registro_agente()
        .iter()
        .filter(|r| r["tipo"] == "recebido" && r["dados"]["method"] == "session/new")
        .count();
    assert_eq!(sessoes_no_agente, 1);
    // `Idempotency-Key` do cliente: a retentativa não duplica o pedido.
    let cab = vec![
        (
            "Authorization".to_owned(),
            format!("Bearer {}", m.token("ana")),
        ),
        ("Idempotency-Key".to_owned(), "pedido-cliente-1".to_owned()),
    ];
    let (st1, r1) = m
        .http_cab(
            "POST",
            &format!("/v1/sessoes/{s}/enviar"),
            &cab,
            Some(json!({"texto": "de novo"})),
        )
        .await;
    let (st2, r2) = m
        .http_cab(
            "POST",
            &format!("/v1/sessoes/{s}/enviar"),
            &cab,
            Some(json!({"texto": "de novo"})),
        )
        .await;
    assert_eq!((st1, st2), (200, 200), "{r1} {r2}");
    assert_eq!(r2["repetida"], true, "{r2}");
    assert_eq!(r1["resultado"]["item"], r2["resultado"]["item"]);
    tokio::time::sleep(2 * S).await;
    let h = m.historico("ana", &s).await;
    assert_eq!(
        h.iter().filter(|e| e["nome"] == "turno.inicio").count(),
        2,
        "o segundo envio não criou turno"
    );
}

/// O histórico até um `evento_id` (o fluxo do teste para no `turno.fim`).
fn ate_id(h: &[Value], ultimo: Option<u64>) -> Vec<Value> {
    let u = ultimo.expect("último id do fluxo");
    h.iter()
        .filter(|e| e["evento_id"].as_u64().unwrap() <= u)
        .cloned()
        .collect()
}

// ------------------------------------------------------------------ T-4, T-13, T-17 (parte 1)

/// T-4 (S-2, S-4, S-21 a S-23), sem a matriz completa de administrador
/// (parte 2): a identidade do nó não abre a interface de consumo; Bia não
/// mexe no nó nem nas sessões da Ana; o administrador vê e revoga, mas não
/// comanda.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t04_canais_e_autorizacao() {
    let mut m = Mesa::nova("t04", "").await;
    let no = m.parear("ana").await;
    m.subir_motor().await;
    let e = m.estado_no("ana").await;
    for credencial_do_no in [
        no.clone(),
        e["impressao_digital"].as_str().unwrap().replace(' ', ""),
    ] {
        let cab = vec![(
            "Authorization".to_owned(),
            format!("Bearer {credencial_do_no}"),
        )];
        assert_eq!(m.http_cab("GET", "/v1/nos", &cab, None).await.0, 401);
    }
    let s = m.abrir("ana", json!({})).await;
    // Bia: não vê o nó, não abre, não lê, não comanda, não muda autorizados.
    let (_, l) = m.http("GET", "/v1/nos", Some("bia"), None).await;
    assert_eq!(l["nos"], json!([]));
    let corpo = json!({"agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"}});
    assert_eq!(
        m.http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("bia"),
            Some(corpo.clone())
        )
        .await
        .0,
        403
    );
    assert_eq!(
        m.http("GET", &format!("/v1/sessoes/{s}"), Some("bia"), None)
            .await
            .0,
        403
    );
    assert_eq!(
        m.http(
            "POST",
            &format!("/v1/sessoes/{s}/enviar"),
            Some("bia"),
            Some(json!({"texto": "x"}))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        m.http(
            "PUT",
            &format!("/v1/nos/{no}/autorizados"),
            Some("bia"),
            Some(json!({"autorizados": ["bia"]}))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        m.http("GET", &format!("/v1/nos/{no}/estado"), Some("bia"), None)
            .await
            .0,
        403
    );
    // Administrador: vê, não abre nem comanda sem estar em `autorizados`.
    let (_, l) = m.http("GET", "/v1/nos", Some("adm"), None).await;
    assert_eq!(l["nos"][0]["estado_conexao"], "conectado");
    assert_eq!(
        m.http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("adm"),
            Some(corpo.clone())
        )
        .await
        .0,
        403
    );
    assert_eq!(
        m.http(
            "POST",
            &format!("/v1/sessoes/{s}/enviar"),
            Some("adm"),
            Some(json!({"texto": "x"}))
        )
        .await
        .0,
        403
    );
    // A Ana autoriza a Bia: Bia abre a própria sessão, e a Ana não lê a dela (S-23).
    let (st, _) = m
        .http(
            "PUT",
            &format!("/v1/nos/{no}/autorizados"),
            Some("ana"),
            Some(json!({"autorizados": ["bia"]})),
        )
        .await;
    assert_eq!(st, 200);
    let sb = m.abrir("bia", json!({})).await;
    assert_eq!(
        m.http("GET", &format!("/v1/sessoes/{sb}"), Some("ana"), None)
            .await
            .0,
        403
    );
    assert_eq!(
        m.http("GET", &format!("/v1/sessoes/{sb}"), Some("bia"), None)
            .await
            .0,
        200
    );
    let (st, r) = m
        .http("GET", &format!("/v1/nos/{no}/estado"), Some("bia"), None)
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["resultado"]["contrato"], json!([1]));
    // O administrador revoga o nó da Ana.
    assert_eq!(
        m.http("POST", &format!("/v1/nos/{no}/revogar"), Some("adm"), None)
            .await
            .0,
        200
    );
    m.esperar_conectado(false).await;
}

/// T-13 (S-5, S-8): token de pessoa manda `origem = "pessoa"`; token de
/// serviço não fala como pessoa e só passa com `aplicativo`, `colega` ou
/// `rotina`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t13_origem_e_tipo_ator() {
    let mut m = Mesa::nova("t13", "").await;
    let no = m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s}/enviar"),
            Some("ana"),
            Some(json!({"texto": "um", "origem": "aplicativo"})),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    let e = m
        .esperar_evento("ana", &s, 10 * S, |e| {
            e["nome"] == "turno.inicio" && e["dados"]["pedido"]["texto"] == "um"
        })
        .await;
    assert_eq!(
        e["dados"]["origem"], "pessoa",
        "pessoa sempre fala como pessoa"
    );
    let envio = |o: Value| json!({"texto": "dois", "origem": o});
    assert_eq!(
        m.http(
            "POST",
            &format!("/v1/sessoes/{s}/enviar"),
            Some("robo"),
            Some(envio(json!("pessoa")))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        m.http(
            "POST",
            &format!("/v1/sessoes/{s}/enviar"),
            Some("robo"),
            Some(envio(Value::Null))
        )
        .await
        .0,
        400
    );
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s}/enviar"),
            Some("robo"),
            Some(envio(json!("aplicativo"))),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    let e = m
        .esperar_evento("ana", &s, 10 * S, |e| {
            e["nome"] == "turno.inicio" && e["dados"]["pedido"]["texto"] == "dois"
        })
        .await;
    assert_eq!(e["dados"]["origem"], "aplicativo");
    let corpo = json!({"agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"},
        "primeiro_pedido": {"texto": "três", "origem": "pessoa"}});
    assert_eq!(
        m.http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("robo"),
            Some(corpo)
        )
        .await
        .0,
        403
    );
    let (_, eu) = m.http("GET", "/v1/eu", Some("robo"), None).await;
    assert_eq!(eu["tipo_ator"], "servico");
}

/// T-17 (S-11, S-17, S-34, S-36, com S-32): versão incompatível, conexão
/// duplicada, sinal de vida, evento desconhecido, reenvio e salto, com o nó
/// de teste.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t17_versao_duplicada_sinal_de_vida_e_desconhecido() {
    let m = Mesa::nova("t17", "").await;
    let ca = m.aut.ca.clone();
    let porta = m.srv.porta_nos;
    let n = m.parear_no_de_teste("ana").await;
    let ver = |l: &Value| {
        l["nos"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["no"] == n.no.as_str())
            .cloned()
            .unwrap()
    };
    // Sem versão em comum: `versao: null`, aceito, visível como incompatível, sem comandos.
    let c = n.conectar_com(&ca, porta, &[99]).await;
    assert_eq!(c.aceito["tipo"], "aceito", "{}", c.aceito);
    let (_, l) = m.http("GET", "/v1/nos", Some("ana"), None).await;
    assert_eq!(ver(&l)["estado_conexao"], "versao_incompativel");
    let corpo = json!({"agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"}});
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/nos/{}/sessoes", n.no),
            Some("ana"),
            Some(corpo),
        )
        .await;
    assert_eq!(st, 503, "{r}");
    drop(c);
    // Duas conexões do mesmo nó: a antiga fecha.
    let mut c1 = n.conectar(&ca, porta).await;
    assert_eq!(c1.aceito["tipo"], "aceito");
    let mut c2 = n.conectar(&ca, porta).await;
    assert_eq!(c2.aceito["tipo"], "aceito");
    assert!(
        ws_receber(&mut c1.ws, 3 * S).await.is_none(),
        "a conexão antiga fechou"
    );
    let (_, l) = m.http("GET", "/v1/nos", Some("ana"), None).await;
    assert_eq!(ver(&l)["estado_conexao"], "conectado");
    // Sinal de vida: atualiza a projeção e avança o ultimo_seq.
    let ev = |seq: u64, nome: &str, dados: Value| {
        Message::text(json!({"v": 1, "tipo": "evento", "seq": seq, "epoca": "ep-1", "nome": nome, "hora": "2026-11-27T08:00:00.000Z", "dados": dados}).to_string())
    };
    c2.ws.send(ev(1, "no.estado", json!({"motor": "teste", "contrato": [1], "sessoes_abertas": 0, "sessoes_rodando": 0, "sessoes_acordadas": 0, "memoria_bytes": 123}))).await.unwrap();
    assert_eq!(
        ws_receber(&mut c2.ws, 5 * S).await.unwrap(),
        json!({"v": 1, "tipo": "confirmacao", "ate_seq": 1})
    );
    let (_, l) = m.http("GET", "/v1/nos", Some("ana"), None).await;
    assert_eq!(ver(&l)["ultimo_no_estado"]["memoria_bytes"], 123);
    assert_eq!(ver(&l)["ultimo_seq"], 1);
    // Evento de nome desconhecido: gravado e confirmado.
    c2.ws
        .send(ev(2, "coisa.do.futuro", json!({"x": 1})))
        .await
        .unwrap();
    assert_eq!(ws_receber(&mut c2.ws, 5 * S).await.unwrap()["ate_seq"], 2);
    // Reenvio duplicado: confirma de novo sem gravar.
    c2.ws
        .send(ev(2, "coisa.do.futuro", json!({"x": 1})))
        .await
        .unwrap();
    assert_eq!(ws_receber(&mut c2.ws, 5 * S).await.unwrap()["ate_seq"], 2);
    // Salto: não confirma e fecha.
    c2.ws
        .send(ev(5, "coisa.do.futuro", json!({})))
        .await
        .unwrap();
    assert!(
        ws_receber(&mut c2.ws, 5 * S).await.is_none(),
        "salto fecha sem confirmar"
    );
    // Na volta, o `aceito` diz de onde seguir.
    let mut c3 = n.conectar(&ca, porta).await;
    assert_eq!(c3.aceito["ultimo_seq"], 2);
    assert_eq!(c3.aceito["epoca"], "ep-1");
    // Quadro binário fecha a conexão (S-10).
    c3.ws
        .send(Message::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    assert!(ws_receber(&mut c3.ws, 5 * S).await.is_none());
}

/// Retrato do nó (contrato 4.6): o sinal de vida de 30 s é o reduzido e não pode apagar o
/// retrato completo guardado, venha ele de um evento completo ou do comando `no.estado`.
/// Reprova o código de `0972e7a`, que trocava `ultimo_no_estado` inteiro a cada batida e
/// não guardava o resultado do comando.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t17b_sinal_de_vida_nao_apaga_o_retrato_completo() {
    let m = Mesa::nova("t17b", "").await;
    let n = m.parear_no_de_teste("ana").await;
    let mut c = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c.aceito["tipo"], "aceito");
    let ver = |l: &Value| {
        l["nos"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["no"] == n.no.as_str())
            .cloned()
            .unwrap()["ultimo_no_estado"]
            .clone()
    };
    let ev = |seq: u64, dados: Value| {
        Message::text(
            json!({"v": 1, "tipo": "evento", "seq": seq, "epoca": "ep-r", "nome": "no.estado",
            "hora": "2026-12-08T08:00:00.000Z", "dados": dados})
            .to_string(),
        )
    };
    let reduzido = |mem: u64| {
        json!({"motor": "teste", "contrato": [1], "sessoes_abertas": 0,
        "sessoes_rodando": 0, "sessoes_acordadas": 0, "memoria_bytes": mem})
    };
    let mut completo = reduzido(10);
    completo["politica"] = json!({"valida": true, "teto_sessoes_acordadas": 3});
    completo["perfis"] = json!([{"nome": "p1", "tipo": "chave_api", "estado": "pronto"}]);

    // 1. Evento completo e, depois, o sinal de vida reduzido.
    c.ws.send(ev(1, completo.clone())).await.unwrap();
    assert_eq!(ws_receber(&mut c.ws, 5 * S).await.unwrap()["ate_seq"], 1);
    c.ws.send(ev(2, reduzido(20))).await.unwrap();
    assert_eq!(ws_receber(&mut c.ws, 5 * S).await.unwrap()["ate_seq"], 2);
    let (_, l) = m.http("GET", "/v1/nos", Some("ana"), None).await;
    let u = ver(&l);
    assert_eq!(u["memoria_bytes"], 20, "{u}");
    assert_eq!(
        u["politica"]["teto_sessoes_acordadas"], 3,
        "a batida apagou a política: {u}"
    );
    assert_eq!(
        u["perfis"][0]["nome"], "p1",
        "a batida apagou os perfis: {u}"
    );

    // 2. O comando `no.estado` (única fonte do completo no motor real) fica guardado.
    let (porta, token, no) = (m.srv.porta_api, m.token("ana"), n.no.clone());
    let pedir = tokio::spawn(async move {
        http_bruto(
            porta,
            "GET",
            &format!("/v1/nos/{no}/estado"),
            &[("Authorization".into(), format!("Bearer {token}"))],
            None,
        )
        .await
        .unwrap()
    });
    let mut do_comando = reduzido(30);
    do_comando["politica"] = json!({"valida": true, "teto_sessoes_acordadas": 5});
    do_comando["perfis"] = json!([{"nome": "p2", "tipo": "login_no_agente", "estado": "pronto"}]);
    atender_comando(&mut c, "no.estado", vec![], do_comando).await;
    let (st, r) = pedir.await.unwrap();
    assert_eq!(st, 200, "{r}");
    c.ws.send(ev(3, reduzido(40))).await.unwrap();
    assert_eq!(ws_receber(&mut c.ws, 5 * S).await.unwrap()["ate_seq"], 3);
    let (_, l) = m.http("GET", "/v1/nos", Some("ana"), None).await;
    let u = ver(&l);
    assert_eq!(u["memoria_bytes"], 40, "{u}");
    assert_eq!(
        u["politica"]["teto_sessoes_acordadas"], 5,
        "o completo do comando não ficou: {u}"
    );
    assert_eq!(
        u["perfis"].as_array().unwrap().len(),
        1,
        "o completo substitui por inteiro: {u}"
    );
    assert_eq!(u["perfis"][0]["nome"], "p2", "{u}");
}

// ------------------------------------------------------------------ T-16

/// Responde ao próximo comando do servidor no nó de teste: `recebido`,
/// os eventos dados (cada um confirmado) e a `resposta`.
async fn atender_comando(
    c: &mut ConexaoDeTeste,
    nome: &str,
    eventos: Vec<Value>,
    resultado: Value,
) -> Value {
    let cmd = loop {
        let m = ws_receber(&mut c.ws, 10 * S).await.expect("comando");
        if m["tipo"] == "comando" {
            break m;
        }
    };
    assert_eq!(cmd["nome"], nome, "{cmd}");
    if cmd.get("chave").is_some() {
        c.ws.send(Message::text(
            json!({"v": 1, "tipo": "recebido", "id": cmd["id"]}).to_string(),
        ))
        .await
        .unwrap();
    }
    for e in eventos {
        let seq = e["seq"].clone();
        c.ws.send(Message::text(e.to_string())).await.unwrap();
        let conf = ws_receber(&mut c.ws, 5 * S).await.unwrap();
        assert_eq!(conf["ate_seq"], seq, "{conf}");
    }
    c.ws.send(Message::text(
        json!({"v": 1, "tipo": "resposta", "id": cmd["id"], "ok": true, "resultado": resultado})
            .to_string(),
    ))
    .await
    .unwrap();
    cmd
}

/// T-16 (S-35, S-36, S-41, S-43): caractere bidi e de largura zero, e
/// máscara, chegam intactos ao fluxo e à consulta de pendentes; `saida_de`
/// volta a saída completa pelo nó.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_sinais_mascara_projecao_e_saida_de() {
    let m = Mesa::nova("t16", "").await;
    let n = m.parear_no_de_teste("ana").await;
    let mut c = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c.aceito["tipo"], "aceito");
    let corpo = json!({"agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"}});
    let (porta, token, no) = (m.srv.porta_api, m.token("ana"), n.no.clone());
    let abrir = tokio::spawn(async move {
        http_bruto(
            porta,
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            &[("Authorization".into(), format!("Bearer {token}"))],
            Some(&corpo),
        )
        .await
        .unwrap()
    });
    let hora = "2026-11-27T08:00:00.000Z";
    let aberta = json!({"v": 1, "tipo": "evento", "seq": 1, "epoca": "ep", "nome": "sessao.aberta", "sessao": "s-1", "hora": hora,
        "dados": {"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": "/tmp/p", "modo": {"classe": "pergunta_sempre", "id": "ask"},
            "anuncio": {}, "config_imposta": {"ativa": false}, "config_pessoal_carregada": false}});
    let cmd = atender_comando(&mut c, "sessao.abrir", vec![aberta], json!({"sessao": "s-1", "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})).await;
    let chave = cmd["chave"].as_str().unwrap();
    assert!(
        (16..=128).contains(&chave.len())
            && chave
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)),
        "chave do S-29: {chave}"
    );
    let (st, r) = abrir.await.unwrap();
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["resultado"]["sessao"], "s-1");
    let mut f = m.fluxo("/v1/fluxo?sessao=s-1", "ana", None).await;
    let dados = json!({"pedido": "p1", "turno": "t1", "chamada": "c1", "tipo_ferramenta": "editar",
        "titulo": "Editar a\u{202e}txt.exe\u{202c} agora", "conteudo_cru": "token=[mascarado:credencial] e\u{200b}mais",
        "resumo": "hmac-sha256:GRNW5ZiuXuS5xXIiTx1ZTFUktqaAsQuOG5fw1MJgNDA",
        "caminhos": [{"caminho": "/tmp/p/a\u{200b}b.txt", "fora_da_pasta": false}, {"caminho": "/etc/x\u{2066}y", "linha": 3, "fora_da_pasta": true}],
        "fora_da_pasta": true, "opcoes": [{"opcao": "o1", "nome": "Permitir", "tipo": "permitir_uma_vez"}, {"opcao": "o2", "nome": "Negar", "tipo": "negar_uma_vez"}],
        "vence_em": "2026-11-27T08:15:00.000Z"});
    let sinais = json!([{"campo": "/titulo", "tipos": ["direcao"]}, {"campo": "/conteudo_cru", "tipos": ["largura_zero"]}, {"campo": "/caminhos/0/caminho", "tipos": ["largura_zero"]}, {"campo": "/caminhos/1/caminho", "tipos": ["direcao"]}]);
    let pedida = json!({"v": 1, "tipo": "evento", "seq": 2, "epoca": "ep", "nome": "permissao.pedida", "sessao": "s-1", "turno": "t1", "hora": hora,
        "sinais_texto": sinais, "mascarado": true, "dados": dados});
    c.ws.send(Message::text(pedida.to_string())).await.unwrap();
    assert_eq!(ws_receber(&mut c.ws, 5 * S).await.unwrap()["ate_seq"], 2);
    let lidos = f
        .ate(10 * S, |e| e.dados["nome"] == "permissao.pedida")
        .await;
    let e = &lidos.last().unwrap().dados;
    assert_eq!(e["dados"], dados, "dados intactos no fluxo");
    assert_eq!(e["sinais_texto"], sinais);
    assert_eq!(e["mascarado"], true);
    let p = pendentes(&m, "ana").await;
    assert_eq!(p.len(), 1);
    for (k, v) in dados.as_object().unwrap() {
        assert_eq!(&p[0][k], v, "campo {k} na pendente");
    }
    assert_eq!(p[0]["sessao"], "s-1");
    assert_eq!(p[0]["sinais_texto"], sinais);
    assert_eq!(p[0]["mascarado"], true);
    // `saida_de`: repasse ao nó com `sessao.historico`.
    let token = m.token("ana");
    let pedir = tokio::spawn(async move {
        http_bruto(
            porta,
            "GET",
            "/v1/sessoes/s-1/eventos?saida_de=c1",
            &[("Authorization".into(), format!("Bearer {token}"))],
            None,
        )
        .await
        .unwrap()
    });
    let saida = json!({"chamada": "c1", "texto": "linha 1\nlinha 2\u{202e}\n", "total_bytes": 19});
    let cmd = atender_comando(
        &mut c,
        "sessao.historico",
        vec![],
        json!({"eventos": [], "mais": false, "saida": saida}),
    )
    .await;
    assert_eq!(cmd["dados"]["saida_de"], "c1");
    assert!(
        cmd.get("chave").is_none(),
        "comando que só lê vai sem chave"
    );
    let (st, r) = pedir.await.unwrap();
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["saida"], saida);
}

// ------------------------------------------------------------------ T-19 (parte 1)

/// Confere a integridade dos bancos SQLite unificados (`PRAGMA integrity_check`
/// + `PRAGMA foreign_key_check`; ver CM-2 e P-33).
async fn integros(dados: &Path) {
    use sqlx::Row;
    for b in ["nucleo.db", "eventos.db", "busca.db"] {
        let p = dados.join("bancos").join(b);
        let pool = abrir_sqlite_ro(&p).await;
        let ic: String = sqlx::query("PRAGMA integrity_check")
            .fetch_one(&pool)
            .await
            .unwrap()
            .try_get(0)
            .unwrap();
        assert_eq!(ic, "ok", "{b} não está íntegro: {ic}");
        let fks = sqlx::query("PRAGMA foreign_key_check")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(fks.is_empty(), "{b} tem violação de FK: {}", fks.len());
        pool.close().await;
    }
}

/// T-19 (S-39, S-40): `/saude` responde `200` em até
/// 2 s na subida, não expõe nada além de `ok`, e o servidor sai limpo com
/// `SIGTERM`, com os bancos SQLite íntegros.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t19_saude_e_sigterm() {
    let mut m = Mesa::nova("t19", "").await;
    let st = m.srv.sigterm().await;
    assert!(st.success(), "{st:?}");
    integros(&m.srv.dados).await;
    let t0 = std::time::Instant::now();
    m.srv.subir().await;
    let partida = t0.elapsed();
    assert!(partida <= 2 * S, "partida até /saude 200: {partida:?}");
    let (st, r) = http_bruto(m.srv.porta_api, "GET", "/saude", &[], None)
        .await
        .unwrap();
    assert_eq!((st, r), (200, json!({"ok": true})));
    let st = m.srv.sigterm().await;
    assert!(st.success());
    integros(&m.srv.dados).await;
}

// ================================================================== parte 2

/// Resposta HTTP com os cabeçalhos (em minúsculas).
#[derive(Debug)]
struct Resp {
    status: u16,
    cab: std::collections::HashMap<String, String>,
    corpo: Value,
}

/// Manda bytes crus e lê a resposta. Num fluxo ao vivo, para depois dos
/// cabeçalhos.
async fn cru(porta: u16, pedido: Vec<u8>) -> Resp {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", porta))
        .await
        .unwrap();
    let _ = s.write_all(&pedido).await;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 16384];
    loop {
        let n = match tokio::time::timeout(15 * S, s.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            _ => 0,
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let cabeca = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
            if cabeca.contains("text/event-stream") {
                break;
            }
        }
    }
    let t = String::from_utf8_lossy(&buf).into_owned();
    let (cabeca, resto) = t.split_once("\r\n\r\n").unwrap_or((&t, ""));
    let mut linhas = cabeca.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let cab: std::collections::HashMap<String, String> = linhas
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let corpo = if cab.get("transfer-encoding").is_some_and(|v| v == "chunked") {
        let mut out = String::new();
        let mut r = resto;
        while let Some((tam, x)) = r.split_once("\r\n") {
            let n = usize::from_str_radix(tam.trim(), 16).unwrap_or(0);
            if n == 0 || x.len() < n {
                break;
            }
            out.push_str(&x[..n]);
            r = x[n..].strip_prefix("\r\n").unwrap_or(&x[n..]);
        }
        out
    } else {
        resto.to_owned()
    };
    Resp {
        status,
        cab,
        corpo: serde_json::from_str(&corpo).unwrap_or(Value::Null),
    }
}

async fn pedir(
    porta: u16,
    metodo: &str,
    caminho: &str,
    cab: &[(&str, String)],
    corpo: Option<&str>,
) -> Resp {
    let corpo = corpo.unwrap_or_default();
    let mut req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        corpo.len()
    );
    if !corpo.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in cab {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(corpo);
    cru(porta, req.into_bytes()).await
}

/// S-7 em toda resposta.
fn cabecalhos_s7(r: &Resp) {
    assert_eq!(
        r.cab.get("cache-control").map(String::as_str),
        Some("no-store"),
        "{r:?}"
    );
    assert_eq!(
        r.cab.get("x-content-type-options").map(String::as_str),
        Some("nosniff"),
        "{r:?}"
    );
}

/// S-44: o formato de erro único, com o status dado.
fn erro_unico(r: &Resp, status: u16) {
    assert_eq!(r.status, status, "{r:?}");
    assert_eq!(r.corpo["ok"], false, "{r:?}");
    let e = &r.corpo["erro"];
    assert!(
        e["codigo"].is_string() && e["mensagem"].is_string() && e["pode_repetir"].is_boolean(),
        "{r:?}"
    );
    assert!(
        r.cab
            .get("content-type")
            .is_some_and(|c| c.starts_with("application/json")),
        "{r:?}"
    );
    cabecalhos_s7(r);
}

/// HMAC-SHA256 da RFC 2104, escrito aqui para não conferir o servidor com
/// o próprio código dele.
fn hmac_sha256(k: &[u8], m: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut chave = [0u8; 64];
    if k.len() > 64 {
        chave[..32].copy_from_slice(&sha2::Sha256::digest(k));
    } else {
        chave[..k.len()].copy_from_slice(k);
    }
    let mut dentro = sha2::Sha256::new();
    dentro.update(chave.iter().map(|b| b ^ 0x36).collect::<Vec<u8>>());
    dentro.update(m);
    let mut fora = sha2::Sha256::new();
    fora.update(chave.iter().map(|b| b ^ 0x5c).collect::<Vec<u8>>());
    fora.update(dentro.finalize());
    fora.finalize().into()
}

fn rfc3339(daqui_s: i64) -> String {
    (time::OffsetDateTime::now_utc() + time::Duration::seconds(daqui_s))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// Cabeçalho do proxy confiável: `<carga>.<HMAC>`.
fn identidade_proxy(chave: &[u8], pessoa: &str, expira_em: &str) -> String {
    let carga = b64(json!({"pessoa": pessoa, "nome": "Cris", "papel": "usuario", "tipo_ator": "pessoa", "expira_em": expira_em}).to_string().as_bytes());
    let ass = b64(&hmac_sha256(chave, carga.as_bytes()));
    format!("{carga}.{ass}")
}

fn arquivo_0600(p: &Path, t: &str) {
    let _ = std::fs::remove_file(p);
    std::fs::write(p, t).unwrap();
    std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

/// Pasta fora da mesa (a mesa apaga a dela ao nascer).
fn pasta_fora(nome: &str) -> std::path::PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(nome);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

// ------------------------------------------------------------------ T-14

const PERMITIDA: &str = "https://tela.exemplo";
const DE_FORA: &str = "https://mal.exemplo";

/// T-14 (S-5 a S-7, S-9, S-44, S-45): `Origin` em mutação e WebSocket,
/// fluxo ao vivo com cookie, cabeçalhos, proxy confiável, limites de corpo
/// e de taxa, formato de erro único e nenhum segredo em claro.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t14_seguranca_http() {
    let fora = pasta_fora("t14-proxy");
    let chave_proxy = b64(&identidade::aleatorio::<32>().unwrap());
    let arq = fora.join("proxy.chave");
    arquivo_0600(&arq, &chave_proxy);
    let extra = format!(
        "origens_permitidas = [\"{PERMITIDA}\"]\n[limites]\ncorpo_bytes = 65536\naberturas_por_minuto = 2\n[proxy_confiavel]\nchave = {:?}\n",
        arq.display().to_string()
    );
    let m = Mesa::nova("t14", &extra).await;
    let p = m.srv.porta_api;
    let bearer = |q: &str| ("Authorization", format!("Bearer {}", m.token(q)));
    let origem = |o: &str| ("Origin", o.to_owned());
    let codigo = "/v1/pareamentos/codigo";

    // CM-3.2: o cookie legado `motor_sessao` está desativado (401 mesmo com Origin válida).
    erro_unico(
        &pedir(
            p,
            "POST",
            codigo,
            &[
                ("Cookie", format!("motor_sessao={}", m.token("ana"))),
                origem(PERMITIDA),
            ],
            None,
        )
        .await,
        401,
    );

    // Sessão web real (`orq_sessao`) para provar as regras de CSRF de cookie (S-6).
    let senha_t14 = "senha-segura-t14-2026";
    let mut def = std::process::Command::new(servico_exe());
    def.env("ORQ_TESTE_TOKEN_PESSOA", "1")
        .args([
            "conta",
            "definir",
            "--config",
            m.srv.arquivo_cfg.to_str().unwrap(),
            "--pessoa",
            "ana",
            "--nome",
            "Ana",
            "--papel",
            "usuario",
            "--senha-stdin",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = def.spawn().unwrap();
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(format!("{senha_t14}\n").as_bytes())
            .unwrap();
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "conta definir t14: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r_entrar = pedir(
        p,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[origem(PERMITIDA)],
        Some(&json!({"pessoa": "ana", "senha": senha_t14}).to_string()),
    )
    .await;
    assert_eq!(r_entrar.status, 200, "{r_entrar:?}");
    let cookie_ana_web = r_entrar
        .cab
        .get("set-cookie")
        .expect("Set-Cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let cookie = |_q: &str| ("Cookie", cookie_ana_web.clone());

    // S-6, item 1: mutação.
    erro_unico(
        &pedir(p, "POST", codigo, &[bearer("ana"), origem(DE_FORA)], None).await,
        403,
    );
    erro_unico(
        &pedir(p, "POST", codigo, &[bearer("ana"), origem("null")], None).await,
        403,
    );
    let r = pedir(p, "POST", codigo, &[bearer("ana"), origem(PERMITIDA)], None).await;
    assert_eq!(r.status, 200, "{r:?}");
    cabecalhos_s7(&r);
    let codigo_em_claro = r.corpo["codigo"].as_str().unwrap().to_owned();
    assert_eq!(
        pedir(p, "POST", codigo, &[bearer("ana")], None)
            .await
            .status,
        200
    );
    erro_unico(&pedir(p, "POST", codigo, &[cookie("ana")], None).await, 403);
    erro_unico(
        &pedir(p, "POST", codigo, &[cookie("ana"), origem(DE_FORA)], None).await,
        403,
    );
    assert_eq!(
        pedir(p, "POST", codigo, &[cookie("ana"), origem(PERMITIDA)], None)
            .await
            .status,
        200
    );
    for metodo in ["PUT", "DELETE", "PATCH"] {
        erro_unico(
            &pedir(
                p,
                metodo,
                "/v1/nos/no-x/autorizados",
                &[bearer("ana"), origem(DE_FORA)],
                None,
            )
            .await,
            403,
        );
    }
    // S-6, item 1: upgrade WebSocket.
    let ws = |o: Option<&str>, credencial: (&'static str, String)| {
        let mut c = vec![
            ("Upgrade", "websocket".to_owned()),
            ("Connection", "Upgrade".to_owned()),
            ("Sec-WebSocket-Version", "13".to_owned()),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==".to_owned()),
            credencial,
        ];
        if let Some(o) = o {
            c.push(("Origin", o.to_owned()));
        }
        c
    };
    erro_unico(
        &pedir(
            p,
            "GET",
            "/v1/fluxo",
            &ws(Some(DE_FORA), bearer("ana")),
            None,
        )
        .await,
        403,
    );
    erro_unico(
        &pedir(p, "GET", "/v1/fluxo", &ws(None, cookie("ana")), None).await,
        403,
    );

    // S-6, item 2: fluxo ao vivo.
    let sse = |mut c: Vec<(&'static str, String)>| {
        c.push(("Accept", "text/event-stream".to_owned()));
        c
    };
    let passa = |r: &Resp| {
        assert_eq!(r.status, 200, "{r:?}");
        assert!(
            r.cab["content-type"].starts_with("text/event-stream"),
            "{r:?}"
        );
        cabecalhos_s7(r);
    };
    erro_unico(
        &pedir(p, "GET", "/v1/fluxo", &sse(vec![cookie("ana")]), None).await,
        403,
    );
    passa(
        &pedir(
            p,
            "GET",
            "/v1/fluxo",
            &sse(vec![
                cookie("ana"),
                ("Sec-Fetch-Site", "same-origin".into()),
            ]),
            None,
        )
        .await,
    );
    for site in ["cross-site", "same-site", "none"] {
        erro_unico(
            &pedir(
                p,
                "GET",
                "/v1/fluxo",
                &sse(vec![cookie("ana"), ("Sec-Fetch-Site", site.into())]),
                None,
            )
            .await,
            403,
        );
    }
    passa(
        &pedir(
            p,
            "GET",
            "/v1/fluxo",
            &sse(vec![
                cookie("ana"),
                ("Referer", format!("{PERMITIDA}/painel?x=1")),
            ]),
            None,
        )
        .await,
    );
    erro_unico(
        &pedir(
            p,
            "GET",
            "/v1/fluxo",
            &sse(vec![cookie("ana"), ("Referer", format!("{DE_FORA}/"))]),
            None,
        )
        .await,
        403,
    );
    passa(
        &pedir(
            p,
            "GET",
            "/v1/fluxo",
            &sse(vec![cookie("ana"), origem(PERMITIDA)]),
            None,
        )
        .await,
    );
    erro_unico(
        &pedir(
            p,
            "GET",
            "/v1/fluxo",
            &sse(vec![
                cookie("ana"),
                origem(DE_FORA),
                ("Sec-Fetch-Site", "same-origin".into()),
            ]),
            None,
        )
        .await,
        403,
    );
    passa(&pedir(p, "GET", "/v1/fluxo", &sse(vec![bearer("ana")]), None).await);
    erro_unico(
        &pedir(
            p,
            "GET",
            "/v1/fluxo",
            &sse(vec![bearer("ana"), origem(DE_FORA)]),
            None,
        )
        .await,
        403,
    );

    // S-7 e S-44 nas respostas que não são de rota.
    let r = pedir(p, "GET", "/saude", &[], None).await;
    assert_eq!((r.status, &r.corpo), (200, &json!({"ok": true})));
    cabecalhos_s7(&r);
    erro_unico(&pedir(p, "GET", "/v1/eu", &[], None).await, 401);
    erro_unico(
        &pedir(p, "GET", "/v1/nada", &[bearer("ana")], None).await,
        404,
    );
    erro_unico(&pedir(p, "GET", codigo, &[bearer("ana")], None).await, 405);
    erro_unico(
        &pedir(p, "GET", "/v1/eu?token=abc", &[bearer("ana")], None).await,
        401,
    );
    erro_unico(
        &pedir(
            p,
            "POST",
            "/v1/pareamentos/x/confirmar",
            &[bearer("ana")],
            Some("[1, 2"),
        )
        .await,
        400,
    );

    // S-45: corpo acima do limite, recusado só pelo Content-Length (o
    // servidor nem lê o corpo).
    let grande = format!(
        "POST {codigo} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: 70000\r\n\r\n",
        m.token("ana")
    );
    let r = cru(p, grande.into_bytes()).await;
    erro_unico(&r, 413);
    assert_eq!(r.corpo["erro"]["codigo"], "pedido.grande_demais");
    // Envio com anexos tem teto próprio (16 MiB): 100 kB passam do filtro.
    let cem_k = json!({"texto": "a".repeat(100_000)}).to_string();
    erro_unico(
        &pedir(
            p,
            "POST",
            "/v1/sessoes/s-nao/enviar",
            &[bearer("ana")],
            Some(&cem_k),
        )
        .await,
        404,
    );
    // Texto até 200.000 bytes UTF-8.
    let limite = json!({"texto": "é".repeat(100_000)}).to_string();
    erro_unico(
        &pedir(
            p,
            "POST",
            "/v1/sessoes/s-nao/enviar",
            &[bearer("ana")],
            Some(&limite),
        )
        .await,
        404,
    );
    let acima = json!({"texto": format!("{}x", "é".repeat(100_000))}).to_string();
    let r = pedir(
        p,
        "POST",
        "/v1/sessoes/s-nao/enviar",
        &[bearer("ana")],
        Some(&acima),
    )
    .await;
    erro_unico(&r, 413);
    assert_eq!(r.corpo["erro"]["codigo"], "pedido.texto_grande_demais");

    // S-45: taxa de abertura (2 por minuto nesta mesa) e de escrita (120).
    for _ in 0..2 {
        erro_unico(
            &pedir(
                p,
                "POST",
                "/v1/nos/no-x/sessoes",
                &[bearer("bia")],
                Some("{}"),
            )
            .await,
            404,
        );
    }
    let r = pedir(
        p,
        "POST",
        "/v1/nos/no-x/sessoes",
        &[bearer("bia")],
        Some("{}"),
    )
    .await;
    erro_unico(&r, 429);
    assert_eq!(r.corpo["erro"]["pode_repetir"], true);
    let mut aceitas = 0;
    loop {
        let r = pedir(
            p,
            "POST",
            "/v1/pareamentos/x/recusar",
            &[bearer("adm")],
            None,
        )
        .await;
        if r.status == 429 {
            erro_unico(&r, 429);
            break;
        }
        assert_eq!(r.status, 404, "{r:?}");
        aceitas += 1;
        assert!(aceitas <= 120, "a 121ª escrita no minuto passou");
    }
    assert_eq!(aceitas, 120);
    // Leitura não conta como escrita.
    assert_eq!(
        pedir(p, "GET", "/v1/eu", &[bearer("adm")], None)
            .await
            .status,
        200
    );

    // S-45: no máximo 16 fluxos ao vivo por pessoa.
    let mut abertos = Vec::new();
    for _ in 0..16 {
        let f = m.fluxo("/v1/fluxo", "bia", None).await;
        assert_eq!(f.status, 200);
        abertos.push(f);
    }
    erro_unico(
        &pedir(p, "GET", "/v1/fluxo", &sse(vec![bearer("bia")]), None).await,
        429,
    );
    assert_eq!(
        m.fluxo("/v1/fluxo", "ana", None).await.status,
        200,
        "o teto é por pessoa"
    );
    drop(abertos.pop());
    let fim = std::time::Instant::now() + 30 * S;
    loop {
        if m.fluxo("/v1/fluxo", "bia", None).await.status == 200 {
            break;
        }
        assert!(
            std::time::Instant::now() < fim,
            "a vaga do fluxo fechado não voltou"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    drop(abertos);

    // S-5, item 2: proxy confiável.
    let chave = chave_proxy.as_bytes();
    let proxy = |v: String| ("X-Motor-Identidade", v);
    let r = pedir(
        p,
        "GET",
        "/v1/eu",
        &[proxy(identidade_proxy(chave, "cris", &rfc3339(30)))],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.corpo["pessoa"], "cris");
    assert_eq!(r.corpo["tipo_ator"], "pessoa");
    let outra = b64(&identidade::aleatorio::<32>().unwrap());
    erro_unico(
        &pedir(
            p,
            "GET",
            "/v1/eu",
            &[proxy(identidade_proxy(
                outra.as_bytes(),
                "cris",
                &rfc3339(30),
            ))],
            None,
        )
        .await,
        401,
    );
    erro_unico(
        &pedir(
            p,
            "GET",
            "/v1/eu",
            &[proxy(identidade_proxy(chave, "cris", &rfc3339(-1)))],
            None,
        )
        .await,
        401,
    );
    erro_unico(
        &pedir(
            p,
            "GET",
            "/v1/eu",
            &[proxy(identidade_proxy(chave, "cris", &rfc3339(61 + 5)))],
            None,
        )
        .await,
        401,
    );
    let boa = identidade_proxy(chave, "cris", &rfc3339(30));
    let (carga, ass) = boa.split_once('.').unwrap();
    let trocada = b64(String::from_utf8(de_b64(carga))
        .unwrap()
        .replace("cris", "adm")
        .as_bytes());
    erro_unico(
        &pedir(
            p,
            "GET",
            "/v1/eu",
            &[proxy(format!("{trocada}.{ass}"))],
            None,
        )
        .await,
        401,
    );
    erro_unico(
        &pedir(
            p,
            "GET",
            "/v1/eu",
            &[proxy(boa.clone()), bearer("ana")],
            None,
        )
        .await,
        401,
    );
    // Credencial de ambiente: mutação sem Origin é recusada.
    erro_unico(
        &pedir(p, "POST", codigo, &[proxy(boa.clone())], None).await,
        403,
    );
    assert_eq!(
        pedir(
            p,
            "POST",
            codigo,
            &[proxy(boa.clone()), origem(PERMITIDA)],
            None
        )
        .await
        .status,
        200
    );
    // Fora de endereço local o proxy nem liga (a configuração é recusada).
    // Troca `tipo_ator = "pessoa"` para `"servico"` na cópia para isolar o erro do proxy (CM-3.1).
    let cfg = std::fs::read_to_string(&m.srv.arquivo_cfg)
        .unwrap()
        .replace(
            &format!("endereco_api = \"127.0.0.1:{p}\""),
            "endereco_api = \"0.0.0.0:1\"",
        )
        .replace("tipo_ator = \"pessoa\"", "tipo_ator = \"servico\"");
    let tls = m.dir.join("tls-api");
    let aut2 = autoridade(&tls);
    let cfg = cfg.replacen(
        "[limites]",
        &format!(
            "[tls_consumo]\ncertificado = {:?}\nchave = {:?}\n[limites]",
            aut2.localhost.0.display().to_string(),
            aut2.localhost.1.display().to_string()
        ),
        1,
    );
    let arq_cfg = m.dir.join("fora-do-laco.toml");
    arquivo_0600(&arq_cfg, &cfg);
    let r = std::process::Command::new(servico_exe())
        .args(["conferir", "--config"])
        .arg(&arq_cfg)
        .output()
        .unwrap();
    assert!(!r.status.success());
    assert!(
        String::from_utf8_lossy(&r.stderr).contains("proxy_confiavel"),
        "{r:?}"
    );

    // Nenhum segredo em claro (S-5, S-12, S-44).
    let mut segredos: Vec<String> = ["ana", "bia", "adm", "robo"]
        .iter()
        .map(|q| m.token(q))
        .collect();
    segredos.push(chave_proxy.clone());
    segredos.push(codigo_em_claro.clone());
    segredos.push(codigo_em_claro.replace('-', ""));
    procurar_em_claro(&m, &segredos);
}

// ------------------------------------------------------------------ P-36

fn conferir_cfg(dir: &Path, nome: &str, t: &str) -> std::process::Output {
    let a = dir.join(nome);
    arquivo_0600(&a, t);
    std::process::Command::new(servico_exe())
        .args(["conferir", "--config"])
        .arg(&a)
        .output()
        .unwrap()
}

/// P-36: fora do laço local só com TLS 1.3 nos dois ouvintes. A recusa só
/// confere a configuração (`servico conferir`) e o `executar` sai sem
/// escutar; o positivo roda com TLS em `127.0.0.1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p36_tls_fora_do_laco_local() {
    let dir = pasta_fora("p36-tls");
    let nos = autoridade(&dir.join("nos"));
    let consumo = autoridade(&dir.join("consumo"));
    let base = |api: &str, tls: Option<(&Path, &Path)>| {
        let mut t = format!(
            "pasta_dados = {:?}\nendereco_nos = \"0.0.0.0:{}\"\nendereco_api = \"{api}\"\ncertificado = {:?}\nchave_tls = {:?}\n",
            dir.join("dados").display().to_string(),
            porta_livre(),
            nos.localhost.0.display().to_string(),
            nos.localhost.1.display().to_string()
        );
        if let Some((c, k)) = tls {
            t.push_str(&format!(
                "[tls_consumo]\ncertificado = {:?}\nchave = {:?}\n",
                c.display().to_string(),
                k.display().to_string()
            ));
        }
        t
    };
    let tls_ok = Some((consumo.localhost.0.as_path(), consumo.localhost.1.as_path()));
    for api in [
        "0.0.0.0:8443",
        "[::]:8443",
        "192.0.2.10:8443",
        "127.0.0.2:8443",
        "[::ffff:127.0.0.1]:8443",
    ] {
        let r = conferir_cfg(&dir, "sem-tls.toml", &base(api, None));
        assert!(!r.status.success(), "{api} sem TLS passou");
        assert!(
            String::from_utf8_lossy(&r.stderr).contains("tls_consumo"),
            "{r:?}"
        );
        let r = conferir_cfg(&dir, "com-tls.toml", &base(api, tls_ok));
        assert!(r.status.success(), "{api} com TLS: {r:?}");
    }
    // Laço local sem TLS: vale (o canal dos nós é sempre TLS).
    assert!(
        conferir_cfg(&dir, "local.toml", &base("127.0.0.1:8443", None))
            .status
            .success()
    );
    assert!(
        conferir_cfg(&dir, "local6.toml", &base("[::1]:8443", None))
            .status
            .success()
    );
    // Chave mais aberta que 0600: recusa.
    std::fs::set_permissions(
        &consumo.localhost.1,
        std::os::unix::fs::PermissionsExt::from_mode(0o640),
    )
    .unwrap();
    let r = conferir_cfg(&dir, "chave-aberta.toml", &base("0.0.0.0:8443", tls_ok));
    assert!(
        !r.status.success() && String::from_utf8_lossy(&r.stderr).contains("0600"),
        "{r:?}"
    );
    std::fs::set_permissions(
        &consumo.localhost.1,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    // Não reaproveita o certificado dos nós.
    let r = conferir_cfg(
        &dir,
        "mesmo.toml",
        &base(
            "0.0.0.0:8443",
            Some((nos.localhost.0.as_path(), nos.localhost.1.as_path())),
        ),
    );
    assert!(!r.status.success(), "{r:?}");
    // `executar` sem TLS fora do laço local sai com erro antes de escutar.
    let porta = porta_livre();
    let a = dir.join("executar.toml");
    arquivo_0600(&a, &base(&format!("0.0.0.0:{porta}"), None));
    let t0 = std::time::Instant::now();
    let r = std::process::Command::new(servico_exe())
        .args(["executar", "--config"])
        .arg(&a)
        .output()
        .unwrap();
    assert!(!r.status.success() && t0.elapsed() < 5 * S, "{r:?}");
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", porta))
            .await
            .is_err()
    );
    assert!(!dir.join("dados").exists(), "nada foi criado");

    // Positivo: TLS 1.3 em 127.0.0.1.
    let fora = pasta_fora("p36-consumo");
    let aut = autoridade(&fora);
    let extra = format!(
        "[tls_consumo]\ncertificado = {:?}\nchave = {:?}\n",
        aut.localhost.0.display().to_string(),
        aut.localhost.1.display().to_string()
    );
    let m = Mesa::nova_com("p36", &extra, Some(aut.ca.clone())).await;
    let p = m.srv.porta_api;
    let (st, r) = https_bruto(&aut.ca, p, "GET", "/saude", &[], None)
        .await
        .unwrap();
    assert_eq!((st, r), (200, json!({"ok": true})));
    let (st, r) = https_bruto(
        &aut.ca,
        p,
        "GET",
        "/v1/eu",
        &[("Authorization".into(), format!("Bearer {}", m.token("ana")))],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st, 200);
    assert_eq!(r["pessoa"], "ana");
    // A autoridade dos nós não vale aqui (certificado próprio).
    assert!(
        https_bruto(&m.aut.ca, p, "GET", "/saude", &[], None)
            .await
            .is_err()
    );
    // Em claro, nada responde.
    let claro = http_bruto(p, "GET", "/saude", &[], None).await;
    assert!(!matches!(claro, Ok((200, _))), "{claro:?}");
    // Só TLS 1.3: um cliente só de TLS 1.2 (o `openssl` do sistema) não
    // completa o aperto; com 1.3 completa.
    let s_client = |versao: &str| {
        std::process::Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{p}"),
                versao,
                "-CAfile",
            ])
            .arg(&aut.ca)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    };
    let r12 = s_client("-tls1_2");
    assert!(
        !r12.status.success(),
        "TLS 1.2 foi aceito: {}",
        String::from_utf8_lossy(&r12.stdout)
    );
    let r13 = s_client("-tls1_3");
    assert!(
        r13.status.success() && String::from_utf8_lossy(&r13.stdout).contains("TLSv1.3"),
        "{r13:?}"
    );
}

// ------------------------------------------------------------------ T-12

/// Pede algo ao servidor pelo canal do nó de teste e espera o `retorno`.
async fn pedido_do_no(c: &mut ConexaoDeTeste, nome: &str, dados: Value) -> Value {
    let id = format!("ped-{}", b64(&identidade::aleatorio::<6>().unwrap()));
    c.ws.send(Message::text(
        json!({"v": 1, "tipo": "pedido", "id": id, "nome": nome, "dados": dados}).to_string(),
    ))
    .await
    .unwrap();
    loop {
        let m = ws_receber(&mut c.ws, 10 * S).await.expect("retorno");
        if m["tipo"] == "retorno" && m["id"] == id.as_str() {
            return m;
        }
    }
}

async fn proximo_comando(c: &mut ConexaoDeTeste, nome: &str) -> Value {
    loop {
        let m = ws_receber(&mut c.ws, 10 * S).await.expect("comando");
        if m["tipo"] == "comando" {
            assert_eq!(m["nome"], nome, "{m}");
            if m.get("chave").is_some() {
                c.ws.send(Message::text(
                    json!({"v": 1, "tipo": "recebido", "id": m["id"]}).to_string(),
                ))
                .await
                .unwrap();
            }
            return m;
        }
    }
}

async fn responder_comando(c: &mut ConexaoDeTeste, cmd: &Value, ok: bool, resultado: Value) {
    let r = if ok {
        json!({"v": 1, "tipo": "resposta", "id": cmd["id"], "ok": true, "resultado": resultado})
    } else {
        json!({"v": 1, "tipo": "resposta", "id": cmd["id"], "ok": false,
            "erro": {"codigo": "agente.nao_iniciou", "mensagem": "O agente não subiu.", "pode_repetir": true}})
    };
    c.ws.send(Message::text(r.to_string())).await.unwrap();
}

async fn evento_do_no(c: &mut ConexaoDeTeste, seq: u64, nome: &str, sessao: &str, dados: Value) {
    let e = json!({"v": 1, "tipo": "evento", "seq": seq, "epoca": "ep", "nome": nome, "sessao": sessao,
        "hora": "2026-11-27T08:00:00.000Z", "dados": dados});
    c.ws.send(Message::text(e.to_string())).await.unwrap();
    loop {
        let m = ws_receber(&mut c.ws, 5 * S).await.expect("confirmacao");
        if m["tipo"] == "confirmacao" {
            assert_eq!(m["ate_seq"], seq, "{m}");
            return;
        }
    }
}

fn aberta() -> Value {
    json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": "/tmp/p",
        "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false},
        "config_pessoal_carregada": false, "servidores_ferramentas": ["docs"]})
}

/// T-12 (S-2, S-25 a S-28): lista branca e `https://` antes do nó;
/// `credencial.emitir` antes de `sessao.aberta` vincula provisoriamente e
/// devolve segredo guardado só por resumo; falha de abertura revoga;
/// introspecção por audiência e ferramenta; fora de abertura em voo ou
/// sessão ativa, recusa; `sessao.fechar` revoga; e a credencial não vale na
/// interface de consumo nem responde permissão.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t12_credenciais_de_ferramentas() {
    let segredo = format!("int_{}", b64(&identidade::aleatorio::<32>().unwrap()));
    let resumo: String = {
        use sha2::Digest;
        sha2::Sha256::digest(segredo.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    // O servidor de ferramentas fica no laço local, por https (S-25).
    let url = "https://127.0.0.1:9443/mcp";
    let extra = format!(
        "introspeccao_resumo = \"sha256:{resumo}\"\n[[servidor_ferramentas]]\nnome = \"docs\"\nurl = \"{url}\"\n[[servidor_ferramentas]]\nnome = \"busca\"\nurl = \"https://127.0.0.1:9444/mcp\"\n"
    );
    let mut m = Mesa::nova("t12", &extra).await;
    let p = m.srv.porta_api;
    let no_motor = m.parear("ana").await;
    m.subir_motor().await;
    let base = json!({"agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"}});
    let com = |sf: Value| {
        let mut d = base.clone();
        d["servidores_ferramentas"] = sf;
        Some(d)
    };
    let caminho = format!("/v1/nos/{no_motor}/sessoes");
    // S-25, item 1: recusas antes de acionar o nó.
    let (st, r) = m.http("POST", &caminho, Some("ana"), com(json!([{"nome": "docs", "url": "http://127.0.0.1:9443/mcp", "ferramentas": ["buscar"]}]))).await;
    assert_eq!(
        (st, r["erro"]["codigo"].as_str()),
        (400, Some("ferramentas.url_invalida")),
        "{r}"
    );
    let (st, r) = m.http("POST", &caminho, Some("ana"), com(json!([{"nome": "docs", "url": "https://127.0.0.1:9999/mcp", "ferramentas": ["buscar"]}]))).await;
    assert_eq!(
        (st, r["erro"]["codigo"].as_str()),
        (403, Some("ferramentas.nao_permitido")),
        "{r}"
    );
    let (st, r) = m
        .http(
            "POST",
            &caminho,
            Some("ana"),
            com(json!([{"nome": "outro", "url": url, "ferramentas": ["buscar"]}])),
        )
        .await;
    assert_eq!(st, 403, "{r}");
    let (st, r) = m
        .http(
            "POST",
            &caminho,
            Some("ana"),
            com(json!([{"nome": "docs", "url": url, "ferramentas": []}])),
        )
        .await;
    assert_eq!(st, 400, "{r}");
    assert!(
        !std::fs::read_to_string(&m.registro_agente)
            .unwrap_or_default()
            .contains("session/new"),
        "nada chegou ao agente"
    );
    // Motor real: `credencial.emitir` antes de subir o agente (e antes de
    // `sessao.aberta`); a abertura só dá certo se a credencial sair.
    let (st, r) = m
        .http(
            "POST",
            &caminho,
            Some("ana"),
            com(json!([{"nome": "docs", "url": url, "ferramentas": ["buscar", "ler"]}])),
        )
        .await;
    assert_eq!(st, 200, "{r}\n{}", m.log());
    let s_motor = r["resultado"]["sessao"].as_str().unwrap().to_owned();
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/sessoes/{s_motor}/fechar"),
            Some("ana"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, 200, "{r}");

    // Nó de teste: o resto, com o tempo de cada mensagem nas mãos do teste.
    let n = m.parear_no_de_teste("ana").await;
    let mut c = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(c.aceito["tipo"], "aceito");
    let emitir = |sessao: &str, ferramentas: Value| json!({"sessao": sessao, "servidor_ferramentas": "docs", "url": url, "ferramentas": ferramentas});
    // Fora de abertura em voo e sem sessão ativa: recusado.
    let r = pedido_do_no(
        &mut c,
        "credencial.emitir",
        emitir("s-solta", json!(["buscar"])),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert!(r.get("resultado").is_none());

    let introspectar = |credencial: String, url: String, ferramenta: &str, segredo: String| {
        let corpo = json!({"credencial": credencial, "url": url, "ferramenta": ferramenta});
        async move {
            http_bruto(
                p,
                "POST",
                "/interno/credenciais/introspeccao",
                &[("Authorization".into(), format!("Bearer {segredo}"))],
                Some(&corpo),
            )
            .await
            .unwrap()
        }
    };

    // Abertura com servidores de ferramentas, credencial antes de `sessao.aberta`.
    let abrir = |no: String| {
        let token = m.token("ana");
        let corpo = json!({"agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"},
            "servidores_ferramentas": [{"nome": "docs", "url": url, "ferramentas": ["buscar", "ler"]}]});
        tokio::spawn(async move {
            http_bruto(
                p,
                "POST",
                &format!("/v1/nos/{no}/sessoes"),
                &[("Authorization".into(), format!("Bearer {token}"))],
                Some(&corpo),
            )
            .await
            .unwrap()
        })
    };
    let h = abrir(n.no.clone());
    let cmd = proximo_comando(&mut c, "sessao.abrir").await;
    assert_eq!(
        cmd["dados"]["servidores_ferramentas"][0]["nome"], "docs",
        "{cmd}"
    );
    let r = pedido_do_no(
        &mut c,
        "credencial.emitir",
        emitir("s-t", json!(["buscar"])),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let cred1 = r["resultado"]["credencial"].as_str().unwrap().to_owned();
    let id1 = r["resultado"]["id"].as_str().unwrap().to_owned();
    assert!(cred1.len() >= 43, "pelo menos 256 bits: {cred1}");
    assert_ne!(cred1, id1);
    assert!(r["resultado"]["expira_em"].is_string());
    // Ferramenta fora da lista da abertura, ou outra sessão: recusado.
    let r = pedido_do_no(
        &mut c,
        "credencial.emitir",
        emitir("s-t", json!(["apagar"])),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    let r = pedido_do_no(
        &mut c,
        "credencial.emitir",
        emitir("s-outra", json!(["buscar"])),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    // Provisória já vale na introspecção (o agente sobe antes da sessão abrir).
    let (st, r) = introspectar(cred1.clone(), url.into(), "buscar", segredo.clone()).await;
    assert_eq!((st, &r["valida"]), (200, &json!(true)), "{r}");
    evento_do_no(&mut c, 1, "sessao.aberta", "s-t", aberta()).await;
    responder_comando(&mut c, &cmd, true, json!({"sessao": "s-t", "anuncio": {}, "modo": {"classe": "pergunta_sempre", "id": "ask"}, "config_imposta": {"ativa": false}})).await;
    let (st, r) = h.await.unwrap();
    assert_eq!(st, 200, "{r}");

    // S-27: introspecção.
    let (st, r) = introspectar(cred1.clone(), url.into(), "buscar", segredo.clone()).await;
    assert_eq!(st, 200);
    assert_eq!(
        r,
        json!({"valida": true, "sessao": "s-t", "pessoa": "ana", "no": n.no, "expira_em": r["expira_em"]})
    );
    assert_eq!(
        introspectar(cred1.clone(), url.into(), "ler", segredo.clone())
            .await
            .1,
        json!({"valida": false}),
        "ferramenta não pedida na emissão"
    );
    assert_eq!(
        introspectar(
            cred1.clone(),
            "https://127.0.0.1:9444/mcp".into(),
            "buscar",
            segredo.clone()
        )
        .await
        .1,
        json!({"valida": false}),
        "outra audiência"
    );
    assert_eq!(
        introspectar(cred1.clone(), format!("{url}/"), "buscar", segredo.clone())
            .await
            .1,
        json!({"valida": false}),
        "audiência exata"
    );
    assert_eq!(
        introspectar(
            "mcf_inventada".into(),
            url.into(),
            "buscar",
            segredo.clone()
        )
        .await
        .1,
        json!({"valida": false})
    );
    assert_eq!(
        introspectar(cred1.clone(), url.into(), "buscar", "errado".into())
            .await
            .0,
        401
    );
    assert_eq!(
        introspectar(cred1.clone(), url.into(), "buscar", m.token("ana"))
            .await
            .0,
        401,
        "token de pessoa não vale ali"
    );

    // (b) renovação numa sessão ativa: credencial nova, a antiga revogada pelo nó.
    let r = pedido_do_no(
        &mut c,
        "credencial.emitir",
        emitir("s-t", json!(["buscar", "ler"])),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let cred2 = r["resultado"]["credencial"].as_str().unwrap().to_owned();
    let r = pedido_do_no(
        &mut c,
        "credencial.revogar",
        json!({"sessao": "s-t", "ids": [id1]}),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        introspectar(cred1.clone(), url.into(), "buscar", segredo.clone())
            .await
            .1,
        json!({"valida": false}),
        "revogada pelo nó"
    );
    assert_eq!(
        introspectar(cred2.clone(), url.into(), "ler", segredo.clone())
            .await
            .1["valida"],
        true
    );

    // S-2: a credencial não vale na interface de consumo nem responde permissão.
    for cab in [
        ("Authorization".to_owned(), format!("Bearer {cred2}")),
        ("Cookie".to_owned(), format!("motor_sessao={cred2}")),
    ] {
        let (st, r) = http_bruto(p, "GET", "/v1/sessoes", std::slice::from_ref(&cab), None)
            .await
            .unwrap();
        assert_eq!(st, 401, "{r}");
        let corpo =
            json!({"sessao": "s-t", "turno": "t1", "opcao": "o1", "resumo": "hmac-sha256:x"});
        let (st, r) = http_bruto(
            p,
            "POST",
            "/v1/permissoes/p1/responder",
            &[cab],
            Some(&corpo),
        )
        .await
        .unwrap();
        // Com cookie, a falta de Origin já recusa (403) antes da credencial (401).
        assert!(matches!(st, 401 | 403), "{st} {r}");
    }

    // S-28: `sessao.fechar` pela interface de consumo revoga.
    let token = m.token("ana");
    let fechar = tokio::spawn(async move {
        http_bruto(
            p,
            "POST",
            "/v1/sessoes/s-t/fechar",
            &[("Authorization".into(), format!("Bearer {token}"))],
            Some(&json!({})),
        )
        .await
        .unwrap()
    });
    let cmd = proximo_comando(&mut c, "sessao.fechar").await;
    responder_comando(&mut c, &cmd, true, json!({})).await;
    assert_eq!(fechar.await.unwrap().0, 200);
    assert_eq!(
        introspectar(cred2.clone(), url.into(), "ler", segredo.clone())
            .await
            .1,
        json!({"valida": false}),
        "depois de sessao.fechar"
    );
    let r = pedido_do_no(
        &mut c,
        "credencial.emitir",
        emitir("s-t", json!(["buscar"])),
    )
    .await;
    assert_eq!(
        r["ok"], true,
        "a sessão só fecha de vez com o sessao.estado: {r}"
    );
    let cred3 = r["resultado"]["credencial"].as_str().unwrap().to_owned();
    // `sessao.estado` `fechada` revoga, e emitir para ela é recusado.
    evento_do_no(
        &mut c,
        2,
        "sessao.estado",
        "s-t",
        json!({"estado": "fechada"}),
    )
    .await;
    assert_eq!(
        introspectar(cred3.clone(), url.into(), "buscar", segredo.clone())
            .await
            .1,
        json!({"valida": false}),
        "depois de sessao.estado fechada"
    );
    let r = pedido_do_no(
        &mut c,
        "credencial.emitir",
        emitir("s-t", json!(["buscar"])),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");

    // S-26, item 4: `sessao.abrir` que falha depois do `credencial.emitir`
    // revoga a provisória.
    let h = abrir(n.no.clone());
    let cmd = proximo_comando(&mut c, "sessao.abrir").await;
    let r = pedido_do_no(
        &mut c,
        "credencial.emitir",
        emitir("s-f", json!(["buscar"])),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let cred4 = r["resultado"]["credencial"].as_str().unwrap().to_owned();
    responder_comando(&mut c, &cmd, false, Value::Null).await;
    let (st, r) = h.await.unwrap();
    assert_ne!(st, 200, "{r}");
    assert_eq!(
        introspectar(cred4.clone(), url.into(), "buscar", segredo.clone())
            .await
            .1,
        json!({"valida": false}),
        "provisória revogada"
    );
    let r = pedido_do_no(
        &mut c,
        "credencial.emitir",
        emitir("s-f", json!(["buscar"])),
    )
    .await;
    assert_eq!(r["ok"], false, "sem abertura em voo: {r}");

    // S-19, S-28: revogar o nó derruba as credenciais das sessões dele.
    let h = abrir(n.no.clone());
    let cmd = proximo_comando(&mut c, "sessao.abrir").await;
    let r = pedido_do_no(
        &mut c,
        "credencial.emitir",
        emitir("s-r", json!(["buscar"])),
    )
    .await;
    let cred5 = r["resultado"]["credencial"].as_str().unwrap().to_owned();
    evento_do_no(&mut c, 3, "sessao.aberta", "s-r", aberta()).await;
    responder_comando(&mut c, &cmd, true, json!({"sessao": "s-r"})).await;
    assert_eq!(h.await.unwrap().0, 200);
    assert_eq!(
        introspectar(cred5.clone(), url.into(), "buscar", segredo.clone())
            .await
            .1["valida"],
        true
    );
    let (st, _) = m
        .http(
            "POST",
            &format!("/v1/nos/{}/revogar", n.no),
            Some("ana"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, 200);
    assert_eq!(
        introspectar(cred5.clone(), url.into(), "buscar", segredo.clone())
            .await
            .1,
        json!({"valida": false}),
        "nó revogado"
    );

    // Só resumo no banco: nenhuma credencial (nem o segredo de
    // introspecção) em claro nos arquivos do servidor.
    m.srv.sigterm().await;
    let segredos = vec![cred1, cred2, cred3, cred4, cred5, segredo];
    procurar_em_claro(&m, &segredos);
    let pool_n = abrir_sqlite_ro(&m.srv.dados.join("bancos/nucleo.db")).await;
    let rows = sqlx::query("SELECT resumo, dados_json FROM servico_ferramentas_credenciais")
        .fetch_all(&pool_n)
        .await
        .unwrap();
    let mut vistas = 0;
    for r in rows {
        use sqlx::Row;
        let k: String = r.try_get("resumo").unwrap();
        let v: String = r.try_get("dados_json").unwrap();
        assert!(
            k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()),
            "chave é o SHA-256"
        );
        let c: Value = serde_json::from_str(&v).unwrap();
        assert!(c.get("credencial").is_none(), "{c}");
        if c["no"] == no_motor.as_str() {
            assert_eq!(c["sessao"], s_motor.as_str());
            assert!(
                c["revogada_unix"].is_i64(),
                "a do motor caiu com sessao.fechar: {c}"
            );
        }
        vistas += 1;
    }
    pool_n.close().await;
    assert_eq!(vistas, 6, "1 do motor e 5 do nó de teste");
}

// ------------------------------------------------------------------ T-4 (matriz de administrador)

/// T-4, matriz de administrador (S-21 a S-23): o administrador lista os
/// nós (só metadados) e revoga qualquer um, muda `autorizados`, mas recebe
/// `403` em toda rota de sessão e de comando no nó da Ana enquanto não
/// constar em `autorizados`; constando, abre a própria sessão e continua
/// sem acesso à sessão da Ana.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t04_matriz_de_administrador() {
    let mut m = Mesa::nova("t04adm", "").await;
    let no = m.parear("ana").await;
    m.subir_motor().await;
    let s = m.abrir("ana", json!({})).await;
    let corpo_abrir = json!({"agente": "falso", "perfil": "teste", "pasta": m.projeto, "modo": {"classe": "pergunta_sempre"}});
    let matriz_no = |no: &str| -> Vec<(&'static str, String, Option<Value>)> {
        vec![
            (
                "POST",
                format!("/v1/nos/{no}/sessoes"),
                Some(corpo_abrir.clone()),
            ),
            ("GET", format!("/v1/nos/{no}/estado"), None),
            (
                "POST",
                format!("/v1/nos/{no}/sondar"),
                Some(json!({"agente": "falso"})),
            ),
        ]
    };
    let matriz_sessao = |s: &str| -> Vec<(&'static str, String, Option<Value>)> {
        vec![
            ("GET", format!("/v1/sessoes/{s}"), None),
            ("GET", format!("/v1/sessoes/{s}/eventos"), None),
            ("GET", format!("/v1/sessoes/{s}/eventos?saida_de=c1"), None),
            (
                "POST",
                format!("/v1/sessoes/{s}/enviar"),
                Some(json!({"texto": "x"})),
            ),
            ("POST", format!("/v1/sessoes/{s}/parar"), Some(json!({}))),
            (
                "POST",
                format!("/v1/sessoes/{s}/definir"),
                Some(json!({"modelo": "m"})),
            ),
            ("POST", format!("/v1/sessoes/{s}/fechar"), Some(json!({}))),
            ("GET", format!("/v1/sessoes/{s}/fila"), None),
            (
                "POST",
                format!("/v1/sessoes/{s}/fila/editar"),
                Some(json!({"item": "i1", "texto": "y"})),
            ),
            (
                "POST",
                format!("/v1/sessoes/{s}/fila/tirar"),
                Some(json!({"item": "i1"})),
            ),
            (
                "POST",
                format!("/v1/sessoes/{s}/fila/soltar"),
                Some(json!({})),
            ),
            (
                "POST",
                "/v1/permissoes/p1/responder".into(),
                Some(json!({"sessao": s, "turno": "t1", "opcao": "o1", "resumo": "hmac-sha256:x"})),
            ),
            ("GET", format!("/v1/fluxo?sessao={s}"), None),
        ]
    };
    let conferir =
        async |quem: &str, l: Vec<(&'static str, String, Option<Value>)>, esperado: u16| {
            for (metodo, rota, corpo) in l {
                // Só esperamos recusa aqui, e a recusa do fluxo é JSON e fecha.
                let (st, r) = m.http(metodo, &rota, Some(quem), corpo).await;
                assert_eq!(st, esperado, "{quem} {metodo} {rota}: {r}");
                if esperado >= 400 {
                    assert_eq!(r["ok"], false, "{metodo} {rota}: {r}");
                }
            }
        };
    conferir("adm", matriz_no(&no), 403).await;
    conferir("adm", matriz_sessao(&s), 403).await;
    // Vê o nó, só com metadados, e nada das sessões nem permissões da Ana.
    let (_, l) = m.http("GET", "/v1/nos", Some("adm"), None).await;
    assert_eq!(l["nos"].as_array().unwrap().len(), 1);
    let n = &l["nos"][0];
    assert_eq!(
        (
            n["no"].as_str(),
            n["dono"].as_str(),
            n["estado_conexao"].as_str()
        ),
        (Some(no.as_str()), Some("ana"), Some("conectado"))
    );
    assert!(
        n.get("ultimo_no_estado").is_none() && n.get("ultimo_seq").is_none(),
        "{n}"
    );
    assert_eq!(
        m.http("GET", "/v1/sessoes", Some("adm"), None).await.1["sessoes"],
        json!([])
    );
    assert_eq!(
        m.http("GET", "/v1/permissoes", Some("adm"), None).await.1["permissoes"],
        json!([])
    );
    // Muda `autorizados` (S-21) e passa a usar o nó, mas não a sessão da Ana.
    let (st, r) = m
        .http(
            "PUT",
            &format!("/v1/nos/{no}/autorizados"),
            Some("adm"),
            Some(json!({"autorizados": ["adm"]})),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = m
        .http("GET", &format!("/v1/nos/{no}/estado"), Some("adm"), None)
        .await;
    assert_eq!(st, 200, "{r}");
    let sa = m.abrir("adm", json!({})).await;
    assert_eq!(
        m.http("GET", &format!("/v1/sessoes/{sa}"), Some("adm"), None)
            .await
            .0,
        200
    );
    conferir("adm", matriz_sessao(&s), 403).await;
    conferir("ana", matriz_sessao(&sa), 403).await;
    // Bia, sem nada, recebe 403 em tudo também.
    conferir("bia", matriz_no(&no), 403).await;
    conferir("bia", matriz_sessao(&s), 403).await;
    // Tirado de `autorizados`, volta a 403 no nó.
    let (st, _) = m
        .http(
            "PUT",
            &format!("/v1/nos/{no}/autorizados"),
            Some("ana"),
            Some(json!({"autorizados": []})),
        )
        .await;
    assert_eq!(st, 200);
    conferir("adm", matriz_no(&no), 403).await;
    conferir("adm", matriz_sessao(&sa), 403).await;
    // Revoga o nó da Ana; o dono não abre mais sessão nele.
    assert_eq!(
        m.http("POST", &format!("/v1/nos/{no}/revogar"), Some("adm"), None)
            .await
            .0,
        200
    );
    m.esperar_conectado(false).await;
    let (st, r) = m
        .http(
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            Some("ana"),
            Some(corpo_abrir.clone()),
        )
        .await;
    assert_eq!(
        (st, r["erro"]["codigo"].as_str()),
        (409, Some("no.revogado")),
        "{r}"
    );
}

// ------------------------------------------------------------------ T-11

fn rss_kib(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap()
}

/// T-11 (S-42): um assinante que para de ler durante uma rajada é
/// desconectado ao estourar a fila, com `reconectar` a partir do último
/// `evento_id` que recebeu; o nó não espera (todas as confirmações chegam),
/// o outro assinante recebe tudo, e a memória não cresce com a rajada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t11_contrapressao_do_cliente_lento() {
    const N: u64 = 6000;
    let m = Mesa::nova("t11", "").await;
    let n = m.parear_no_de_teste("ana").await;
    let mut c = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let (porta, token, no) = (m.srv.porta_api, m.token("ana"), n.no.clone());
    // M-5: a pasta da sessão dentro da raiz da área (conta restrita).
    let pasta = m.projeto.clone();
    let abrir = tokio::spawn(async move {
        let corpo = json!({"agente": "falso", "perfil": "teste", "pasta": pasta, "modo": {"classe": "pergunta_sempre"}});
        http_bruto(
            porta,
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            &[("Authorization".into(), format!("Bearer {token}"))],
            Some(&corpo),
        )
        .await
        .unwrap()
    });
    let ev = |seq: u64, nome: &str, dados: Value| json!({"v": 1, "tipo": "evento", "seq": seq, "epoca": "ep", "nome": nome, "sessao": "s-1", "turno": "t1", "hora": "2026-11-27T08:00:00.000Z", "dados": dados});
    let aberta = ev(
        1,
        "sessao.aberta",
        json!({"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"}, "pasta": "/tmp/p", "modo": {"classe": "pergunta_sempre", "id": "ask"}, "anuncio": {}, "config_imposta": {"ativa": false}, "config_pessoal_carregada": false}),
    );
    atender_comando(
        &mut c,
        "sessao.abrir",
        vec![aberta],
        json!({"sessao": "s-1"}),
    )
    .await;
    assert_eq!(abrir.await.unwrap().0, 200);
    // O lento: janela de recepção pequena, e para de ler depois dos cabeçalhos.
    let lento = {
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.set_recv_buffer_size(4096).unwrap();
        let s = s.connect(([127, 0, 0, 1], porta).into()).await.unwrap();
        Fluxo::sobre(s, porta, "/v1/fluxo?sessao=s-1", &m.token("ana"), None).await
    };
    assert_eq!(lento.status, 200);
    let mut rapido = m.fluxo("/v1/fluxo?sessao=s-1", "ana", None).await;
    let le_tudo = tokio::spawn(async move {
        let l = rapido
            .ate(120 * S, |e| {
                e.tipo == "reconectar" || e.dados["seq"] == N + 1
            })
            .await;
        l.into_iter().map(|e| (e.tipo, e.dados)).collect::<Vec<_>>()
    });
    let pid = m.srv.filho.as_ref().unwrap().id().unwrap();
    let antes = rss_kib(pid);
    // A rajada: N pedaços de 2 kB, mandados sem esperar confirmação.
    let texto = "x".repeat(2048);
    let t0 = std::time::Instant::now();
    let (mut envio, mut recepcao) = futures_util::StreamExt::split(c.ws);
    let manda = tokio::spawn(async move {
        for seq in 2..=N + 1 {
            envio
                .send(Message::text(
                    ev(
                        seq,
                        "mensagem.pedaco",
                        json!({"texto": texto, "mensagem": "m1"}),
                    )
                    .to_string(),
                ))
                .await
                .unwrap();
        }
        envio
    });
    let mut confirmado = 0;
    while confirmado < N + 1 {
        let m2 = tokio::time::timeout(60 * S, futures_util::StreamExt::next(&mut recepcao))
            .await
            .expect("o nó ficou esperando confirmação")
            .unwrap()
            .unwrap();
        if let Message::Text(t) = m2 {
            let v: Value = serde_json::from_str(t.as_str()).unwrap();
            if v["tipo"] == "confirmacao" {
                confirmado = v["ate_seq"].as_u64().unwrap();
            }
        }
    }
    let _ = manda.await.unwrap();
    let duracao = t0.elapsed();
    assert!(duracao < 60 * S, "rajada confirmada em {duracao:?}");
    // O outro assinante recebeu tudo, em ordem, sem `reconectar`.
    let rapidos = le_tudo.await.unwrap();
    assert!(
        rapidos.iter().all(|(t, _)| t == "evento"),
        "o rápido foi desconectado"
    );
    let seqs: Vec<u64> = rapidos
        .iter()
        .filter(|(_, d)| d["nome"] == "mensagem.pedaco")
        .map(|(_, d)| d["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(seqs, (2..=N + 1).collect::<Vec<_>>());
    let depois = rss_kib(pid);
    // A rajada tem 12 MB; a fila do lento é limitada. Folga para o cache do
    // banco e o alocador, mas longe de guardar a rajada para o lento.
    assert!(
        depois.saturating_sub(antes) < 48 * 1024,
        "RSS cresceu de {antes} kB para {depois} kB"
    );
    // O lento volta a ler: recebe uma parte, depois `reconectar` e o fim.
    let mut lento = lento;
    let mut recebidos: Vec<Value> = Vec::new();
    let fim = loop {
        let e = lento
            .proximo(30 * S)
            .await
            .expect("o lento não recebeu reconectar");
        if e.tipo == "reconectar" {
            break e;
        }
        recebidos.push(e.dados);
    };
    assert!(
        (recebidos.len() as u64) < N / 2,
        "o lento recebeu {} de {N} antes de cair: a fila não é limitada",
        recebidos.len()
    );
    let ultimo = recebidos
        .last()
        .and_then(|e| e["evento_id"].as_u64())
        .unwrap_or(0);
    eprintln!(
        "T-11: rajada de {N} confirmada em {duracao:?}; RSS {antes} -> {depois} kB; o lento recebeu {} antes de reconectar",
        recebidos.len()
    );
    assert_eq!(
        fim.dados["desde_evento"].as_u64(),
        Some(ultimo),
        "reconecta do último recebido"
    );
    assert!(
        lento.proximo(5 * S).await.is_none(),
        "o fluxo fecha depois de reconectar"
    );
    // Retomando de onde parou, o lento recebe exatamente o resto.
    let mut volta = m.fluxo("/v1/fluxo?sessao=s-1", "ana", Some(ultimo)).await;
    let resto = volta.ate(60 * S, |e| e.dados["seq"] == N + 1).await;
    let mut todos: Vec<Value> = recebidos;
    todos.extend(resto.into_iter().map(|e| e.dados));
    let pedacos: Vec<Value> = todos
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco")
        .collect();
    assert_eq!(pedacos.len() as u64, N);
    sem_buraco_nem_repetido(&pedacos);
}

// ------------------------------------------------------------------ T-18

/// Abre `sessao` pelo nó de teste, com os eventos dados depois de
/// `sessao.aberta` (todos confirmados antes da resposta).
async fn abrir_no_de_teste(
    m: &Mesa,
    n: &NoDeTeste,
    c: &mut ConexaoDeTeste,
    sessao: &str,
    seq: &mut u64,
    depois: Vec<(&str, Value)>,
) {
    let (porta, token, no) = (m.srv.porta_api, m.token("ana"), n.no.clone());
    // M-5: a pasta da sessão dentro da raiz da área (conta restrita).
    let pasta = m.projeto.clone();
    let h = tokio::spawn(async move {
        let corpo = json!({"agente": "falso", "perfil": "teste", "pasta": pasta, "modo": {"classe": "pergunta_sempre"}});
        http_bruto(
            porta,
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            &[("Authorization".into(), format!("Bearer {token}"))],
            Some(&corpo),
        )
        .await
        .unwrap()
    });
    let cmd = proximo_comando(c, "sessao.abrir").await;
    *seq += 1;
    evento_do_no(c, *seq, "sessao.aberta", sessao, aberta()).await;
    responder_comando(c, &cmd, true, json!({"sessao": sessao})).await;
    assert_eq!(h.await.unwrap().0, 200);
    for (nome, dados) in depois {
        *seq += 1;
        evento_do_no(c, *seq, nome, sessao, dados).await;
    }
}

async fn contar_tabela(dados: &Path, banco: &str, tabela: &str) -> usize {
    let pool = abrir_sqlite_ro(&dados.join("bancos").join(banco)).await;
    let sql = match tabela {
        "servico_pareamento_codigos" => "SELECT COUNT(*) FROM servico_pareamento_codigos",
        "servico_ferramentas_credenciais" => "SELECT COUNT(*) FROM servico_ferramentas_credenciais",
        "registro" => "SELECT COUNT(*) FROM registro",
        outra => panic!("tabela inesperada em contar_tabela: {outra}"),
    };
    let n: i64 = sqlx::query_scalar(sql).fetch_one(&pool).await.unwrap();
    pool.close().await;
    n as usize
}

async fn auditoria(dados: &Path) -> Vec<Value> {
    use sqlx::Row;
    let pool = abrir_sqlite_ro(&dados.join("bancos/eventos.db")).await;
    let rows = sqlx::query("SELECT detalhe FROM registro WHERE via = 'servico' ORDER BY id ASC")
        .fetch_all(&pool)
        .await
        .unwrap();
    let saida: Vec<Value> = rows
        .into_iter()
        .filter_map(|r| {
            let d: String = r.try_get("detalhe").ok()?;
            serde_json::from_str(&d).ok()
        })
        .collect();
    pool.close().await;
    saida
}

fn nomes(h: &[Value]) -> Vec<String> {
    h.iter()
        .map(|e| e["nome"].as_str().unwrap().to_owned())
        .collect()
}

/// T-18 (S-38): a limpeza remove códigos de pareamento e credenciais
/// vencidos ou revogados, chaves de idempotência antigas e eventos de
/// volume antigos de sessões fechadas, e preserva sessões abertas, sessão
/// com permissão pendente, todos os eventos de estado e a auditoria. Os
/// prazos vêm encurtados pela configuração (são configuráveis); o teto de
/// disco descarta em bloco a sessão fechada mais antiga.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t18_retencao_e_limpeza() {
    let extra = "validade_codigo_s = 3\n[[servidor_ferramentas]]\nnome = \"docs\"\nurl = \"https://127.0.0.1:9443/mcp\"\n[retencao]\nvolume_s = 2\nsegredos_s = 2\nidempotencia_s = 2\n";
    let mut m = Mesa::nova("t18", extra).await;
    let n = m.parear_no_de_teste("ana").await;
    let _sobra = m.codigo("ana").await;
    let mut c = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let mut seq = 0;
    // s-a: com credencial de ferramentas; fecha depois.
    let (porta, token, no) = (m.srv.porta_api, m.token("ana"), n.no.clone());
    // M-5: a pasta da sessão dentro da raiz da área (conta restrita).
    let pasta = m.projeto.clone();
    let h = tokio::spawn(async move {
        let corpo = json!({"agente": "falso", "perfil": "teste", "pasta": pasta, "modo": {"classe": "pergunta_sempre"},
            "servidores_ferramentas": [{"nome": "docs", "url": "https://127.0.0.1:9443/mcp", "ferramentas": ["buscar"]}]});
        http_bruto(
            porta,
            "POST",
            &format!("/v1/nos/{no}/sessoes"),
            &[("Authorization".into(), format!("Bearer {token}"))],
            Some(&corpo),
        )
        .await
        .unwrap()
    });
    let cmd = proximo_comando(&mut c, "sessao.abrir").await;
    let r = pedido_do_no(&mut c, "credencial.emitir", json!({"sessao": "s-a", "servidor_ferramentas": "docs", "url": "https://127.0.0.1:9443/mcp", "ferramentas": ["buscar"]})).await;
    assert_eq!(r["ok"], true, "{r}");
    seq += 1;
    evento_do_no(&mut c, seq, "sessao.aberta", "s-a", aberta()).await;
    responder_comando(&mut c, &cmd, true, json!({"sessao": "s-a"})).await;
    assert_eq!(h.await.unwrap().0, 200);
    let pedaco = || ("mensagem.pedaco", json!({"texto": "abc", "mensagem": "m1"}));
    for (nome, dados) in [
        ("turno.inicio", json!({"turno": "t1"})),
        pedaco(),
        pedaco(),
        pedaco(),
        ("uso", json!({"contexto_usado": 10, "janela": 100})),
        ("aviso", json!({"codigo": "x", "mensagem": "y"})),
        ("turno.fim", json!({"turno": "t1", "motivo": "fim"})),
        ("sessao.estado", json!({"estado": "fechada"})),
    ] {
        seq += 1;
        evento_do_no(&mut c, seq, nome, "s-a", dados).await;
    }
    // s-b: aberta. s-c: fechada, mas com permissão pendente.
    abrir_no_de_teste(
        &m,
        &n,
        &mut c,
        "s-b",
        &mut seq,
        vec![pedaco(), ("uso", json!({"contexto_usado": 1, "janela": 9}))],
    )
    .await;
    let pedida = json!({"pedido": "p1", "turno": "t1", "chamada": "c1", "tipo_ferramenta": "editar", "titulo": "t", "conteudo_cru": "x",
        "resumo": "hmac-sha256:GRNW5ZiuXuS5xXIiTx1ZTFUktqaAsQuOG5fw1MJgNDA", "caminhos": [], "fora_da_pasta": false,
        "opcoes": [{"opcao": "o1", "nome": "Permitir", "tipo": "permitir_uma_vez"}], "vence_em": "2026-11-27T09:00:00.000Z"});
    abrir_no_de_teste(
        &m,
        &n,
        &mut c,
        "s-c",
        &mut seq,
        vec![
            pedaco(),
            ("permissao.pedida", pedida),
            ("sessao.estado", json!({"estado": "fechada"})),
        ],
    )
    .await;
    let antes_a = nomes(&m.historico("ana", "s-a").await);
    assert_eq!(
        antes_a.iter().filter(|x| *x == "mensagem.pedaco").count(),
        3
    );
    // Código vence em 3 s, e some 2 s depois do vencimento.
    tokio::time::sleep(7 * S).await;
    // Só administrador, como pessoa.
    assert_eq!(
        m.http("POST", "/v1/admin/limpeza", Some("ana"), None)
            .await
            .0,
        403
    );
    assert_eq!(
        m.http("POST", "/v1/admin/limpeza", Some("robo"), None)
            .await
            .0,
        403
    );
    let (st, r) = m.http("POST", "/v1/admin/limpeza", Some("adm"), None).await;
    assert_eq!(st, 200, "{r}");
    let l = &r["limpeza"];
    assert_eq!(l["eventos_por_idade"], 4, "3 pedaços e 1 uso da s-a: {r}");
    assert_eq!(l["credenciais"], 1, "{r}");
    assert!(
        l["codigos"].as_u64().unwrap() >= 2,
        "o usado e o que sobrou: {r}"
    );
    assert!(l["idempotencia"].as_u64().unwrap() >= 3, "{r}");
    // s-a perdeu só os de volume; os de estado ficaram todos, em ordem.
    assert_eq!(
        nomes(&m.historico("ana", "s-a").await),
        [
            "sessao.aberta",
            "turno.inicio",
            "aviso",
            "turno.fim",
            "sessao.estado"
        ]
    );
    assert_eq!(
        antes_a
            .into_iter()
            .filter(|x| !matches!(x.as_str(), "mensagem.pedaco" | "uso"))
            .collect::<Vec<_>>()
            .len(),
        5
    );
    assert_eq!(
        nomes(&m.historico("ana", "s-b").await),
        ["sessao.aberta", "mensagem.pedaco", "uso"],
        "sessão aberta intacta"
    );
    assert_eq!(
        nomes(&m.historico("ana", "s-c").await),
        [
            "sessao.aberta",
            "mensagem.pedaco",
            "permissao.pedida",
            "sessao.estado"
        ],
        "sessão com permissão pendente intacta"
    );
    assert_eq!(pendentes(&m, "ana").await.len(), 1);
    // Rodar de novo não apaga mais nada.
    let (_, r) = m.http("POST", "/v1/admin/limpeza", Some("adm"), None).await;
    assert_eq!(
        (
            r["limpeza"]["eventos_por_idade"].as_u64(),
            r["limpeza"]["credenciais"].as_u64()
        ),
        (Some(0), Some(0)),
        "{r}"
    );
    m.srv.sigterm().await;
    assert_eq!(
        contar_tabela(&m.srv.dados, "nucleo.db", "servico_pareamento_codigos").await,
        0
    );
    assert_eq!(
        contar_tabela(&m.srv.dados, "nucleo.db", "servico_ferramentas_credenciais").await,
        0
    );
    let aud = auditoria(&m.srv.dados).await;
    for tipo in [
        "pareamento.codigo_criado",
        "pareamento.confirmado",
        "credencial.emitida",
        "credencial.revogada",
        "limpeza",
        "limpeza.pedida",
    ] {
        assert!(
            aud.iter().any(|a| a["tipo"] == tipo),
            "auditoria sem {tipo}"
        );
    }
    integros(&m.srv.dados).await;
    // A mesa segura a trava dos testes: solta antes de montar a próxima.
    drop(c);
    drop(m);

    // Teto de disco: em bloco, da sessão fechada mais antiga, até caber.
    let mut m = Mesa::nova("t18teto", "[retencao]\nteto_eventos_bytes = 9000\n").await;
    let n = m.parear_no_de_teste("ana").await;
    let mut c = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    let mut seq = 0;
    let grande = || {
        (
            "mensagem.pedaco",
            json!({"texto": "g".repeat(4000), "mensagem": "m1"}),
        )
    };
    let pequeno = || {
        (
            "mensagem.pedaco",
            json!({"texto": "p".repeat(100), "mensagem": "m1"}),
        )
    };
    let fecha = || ("sessao.estado", json!({"estado": "fechada"}));
    abrir_no_de_teste(
        &m,
        &n,
        &mut c,
        "s-velha",
        &mut seq,
        vec![grande(), grande(), grande(), fecha()],
    )
    .await;
    abrir_no_de_teste(
        &m,
        &n,
        &mut c,
        "s-nova",
        &mut seq,
        vec![pequeno(), pequeno(), pequeno(), fecha()],
    )
    .await;
    abrir_no_de_teste(
        &m,
        &n,
        &mut c,
        "s-aberta",
        &mut seq,
        vec![pequeno(), pequeno()],
    )
    .await;
    let (st, r) = m.http("POST", "/v1/admin/limpeza", Some("adm"), None).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["limpeza"]["eventos_por_idade"], 0, "{r}");
    assert_eq!(
        r["limpeza"]["eventos_por_teto"], 3,
        "só os da mais antiga: {r}"
    );
    assert!(
        r["limpeza"]["bytes_de_eventos"].as_u64().unwrap() <= 9000,
        "{r}"
    );
    assert_eq!(
        nomes(&m.historico("ana", "s-velha").await),
        ["sessao.aberta", "sessao.estado"]
    );
    assert_eq!(nomes(&m.historico("ana", "s-nova").await).len(), 5);
    assert_eq!(nomes(&m.historico("ana", "s-aberta").await).len(), 3);
    m.srv.sigterm().await;
    integros(&m.srv.dados).await;
}

// ------------------------------------------------------------------ T-19 (o resto)

/// T-19 (S-39): `/saude` responde `503` com `{"ok": false}` quando o banco
/// falha (disco cheio simulado pela `falha-disco`, por `LD_PRELOAD`, sem
/// administrador), sem expor nada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t19_saude_503_com_banco_falhando() {
    let mut m = Mesa::nova("t19b", "").await;
    m.srv.sigterm().await;
    let gatilho = m.dir.join("disco-cheio");
    m.srv.env_extra = vec![
        ("LD_PRELOAD".into(), falha_disco().display().to_string()),
        ("FALHA_DISCO_GATILHO".into(), gatilho.display().to_string()),
        ("FALHA_DISCO_ARQUIVO".into(), "nucleo.db-wal".into()),
    ];
    m.srv.subir().await;
    let porta = m.srv.porta_api;
    let saude = || http_bruto(porta, "GET", "/saude", &[], None);
    assert_eq!(saude().await.unwrap(), (200, json!({"ok": true})));
    std::fs::write(&gatilho, "").unwrap();
    assert_eq!(saude().await.unwrap(), (503, json!({"ok": false})));
    m.srv.env_extra.clear();
    let _ = std::fs::remove_file(&gatilho);
    let st = m.srv.sigterm().await;
    assert!(st.success(), "{st:?}");
    integros(&m.srv.dados).await;
    m.srv.subir().await;
    assert_eq!(saude().await.unwrap(), (200, json!({"ok": true})));
}

// ------------------------------------------------------------------ T-20

fn p95(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if v.is_empty() {
        return f64::NAN;
    }
    v[((v.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(v.len() - 1)]
}

fn p50(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if v.is_empty() {
        return f64::NAN;
    }
    v[v.len() / 2]
}

/// Tempo de processador (usuário + sistema) do processo, em segundos.
fn cpu_s(pid: u32) -> f64 {
    let t = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let depois = &t[t.rfind(')').unwrap() + 2..];
    let c: Vec<&str> = depois.split(' ').collect();
    // Campos 14 e 15 do stat(5); aqui contados a partir do 3º.
    let (u, s): (f64, f64) = (c[11].parse().unwrap(), c[12].parse().unwrap());
    // SAFETY: sysconf não tem pré-condição.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    (u + s) / hz
}

fn ms_desde_hora(hora: &str) -> f64 {
    let t =
        time::OffsetDateTime::parse(hora, &time::format_description::well_known::Rfc3339).unwrap();
    (time::OffsetDateTime::now_utc() - t).as_seconds_f64() * 1000.0
}

/// T-20 (S-46): orçamento de desempenho e memória, com o motor real e o
/// agente falso. Os números medidos vão à saída (`--nocapture`); os
/// critérios são os do caderno, sem folga.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "T-20: carga de 60 s com 20 sessões e 60 s parado; rodar com --ignored"]
async fn t20_orcamento_de_desempenho() {
    let mut m = Mesa::nova("t20", "[limites]\nescritas_por_minuto = 100000\n").await;
    m.politica(&format!(
        "pastas_permitidas = [{:?}]\nagentes_permitidos = [\"falso\"]\nmodos_permitidos = [\"pergunta_sempre\", \"aceita_edicoes\"]\nabrir_sem_limites_impostos = true\nteto_sessoes_acordadas = 24\n",
        m.projeto.display().to_string()
    ));
    m.roteiro("[[passo]]\nquando = \"carga\"\nacoes = [ { tipo = \"texto\", pedacos = 3000, intervalo_ms = 20 } ]\n[[passo]]\nquando = \"um\"\nacoes = [ { tipo = \"texto\", pedacos = 1 } ]\n");
    m.parear("ana").await;
    m.subir_motor().await;
    let pid = m.srv.filho.as_ref().unwrap().id().unwrap();
    // Parado, com um cliente conectado.
    let mut f = m.fluxo("/v1/fluxo", "ana", None).await;
    tokio::time::sleep(2 * S).await;
    let rss_parado = rss_kib(pid);
    // Processador parado (60 s, nó conectado e um cliente no fluxo), antes de
    // qualquer sessão. `T20_PARADO_S=600` mede os 10 minutos da S-46
    // (P-44); menos de 60 s não é aceito.
    let parado = Duration::from_secs(
        std::env::var("T20_PARADO_S")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60)
            .max(60),
    );
    let c0 = cpu_s(pid);
    let t0 = std::time::Instant::now();
    let mut no_parado = 0;
    while t0.elapsed() < parado {
        if f.proximo(parado - t0.elapsed()).await.is_some() {
            no_parado += 1;
        }
    }
    let cpu_parado = (cpu_s(pid) - c0) / t0.elapsed().as_secs_f64() * 100.0;
    // 20 sessões acordadas.
    let mut sessoes = Vec::new();
    for _ in 0..20 {
        sessoes.push(m.abrir("ana", json!({})).await);
    }
    // Primeiro pedaço: do POST de envio ao 1º `mensagem.pedaco` no fluxo.
    let mut primeiro = Vec::new();
    for s in &sessoes {
        let t0 = std::time::Instant::now();
        m.enviar("ana", s, "um").await;
        loop {
            let e = f.proximo(10 * S).await.expect("fluxo");
            if e.dados["sessao"] == s.as_str() && e.dados["nome"] == "mensagem.pedaco" {
                primeiro.push(t0.elapsed().as_secs_f64() * 1000.0);
                break;
            }
        }
        f.ate(10 * S, |e| {
            e.dados["sessao"] == s.as_str() && e.dados["nome"] == "turno.fim"
        })
        .await;
    }
    // Carga: 20 sessões, 1 pedaço a cada 20 ms por 60 s.
    // O envio não para no primeiro erro: o que não fechar fica medido.
    let mut envios_falhos = Vec::new();
    let mut esperados = 0;
    let t_carga = std::time::Instant::now();
    for s in &sessoes {
        let (st, r) = m
            .http(
                "POST",
                &format!("/v1/sessoes/{s}/enviar"),
                Some("ana"),
                Some(json!({"texto": "carga"})),
            )
            .await;
        if st == 200 {
            esperados += 1;
        } else {
            envios_falhos.push(format!("{st} {}", r["erro"]["codigo"]));
        }
    }
    let (porta, token) = (m.srv.porta_api, m.token("ana"));
    let leitor = tokio::spawn(async move {
        let mut atrasos = Vec::new();
        let mut fim = 0;
        let mut reconexoes = 0;
        while fim < esperados {
            let Some(e) = f.proximo(30 * S).await else {
                break;
            };
            if e.tipo == "reconectar" {
                // Como um cliente de verdade: volta de onde parou.
                reconexoes += 1;
                f = Fluxo::abrir(porta, "/v1/fluxo", &token, e.dados["desde_evento"].as_u64())
                    .await;
                continue;
            }
            if e.dados["nome"] == "mensagem.pedaco" {
                atrasos.push(ms_desde_hora(e.dados["hora"].as_str().unwrap()));
            } else if e.dados["nome"] == "turno.fim" {
                fim += 1;
            }
        }
        (atrasos, fim, f, reconexoes)
    });
    let mut quentes: std::collections::HashMap<&str, Vec<f64>> = std::collections::HashMap::new();
    let responder =
        json!({"sessao": sessoes[0], "turno": "t-x", "opcao": "o1", "resumo": "hmac-sha256:x"});
    while !leitor.is_finished() {
        for (nome, metodo, rota, corpo) in [
            ("listar sessões", "GET", "/v1/sessoes".to_owned(), None),
            (
                "listar permissões",
                "GET",
                "/v1/permissoes".to_owned(),
                None,
            ),
            (
                "responder permissão",
                "POST",
                "/v1/permissoes/p-x/responder".to_owned(),
                Some(responder.clone()),
            ),
        ] {
            let t0 = std::time::Instant::now();
            let (st, r) = m.http(metodo, &rota, Some("ana"), corpo).await;
            assert_eq!(st, 200, "{rota}: {r}");
            quentes
                .entry(nome)
                .or_default()
                .push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (mut atrasos, fins, mut f, reconexoes) = leitor.await.unwrap();
    let duracao_carga = t_carga.elapsed().as_secs_f64();
    let rss_carga = rss_kib(pid);
    // Histórico de 2.000 eventos.
    let mut historico = Vec::new();
    let mut lidos_hist = Vec::new();
    for s in &sessoes {
        let t0 = std::time::Instant::now();
        let (st, r) = m
            .http(
                "GET",
                &format!("/v1/sessoes/{s}/eventos?limite=2000"),
                Some("ana"),
                None,
            )
            .await;
        historico.push(t0.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(st, 200, "{r}");
        lidos_hist.push(r["eventos"].as_array().map(Vec::len).unwrap_or(0));
    }
    // Espera o tráfego acabar (até 10 s sem evento, no máximo 3 min).
    let mut atrasados = 0;
    let ate = std::time::Instant::now() + 180 * S;
    while std::time::Instant::now() < ate && f.proximo(10 * S).await.is_some() {
        atrasados += 1;
    }
    let n_atrasos = atrasos.len();
    let (a50, a95) = (p50(&mut atrasos), p95(&mut atrasos));
    let pp95 = p95(&mut primeiro);
    let h95 = p95(&mut historico);
    let mut q: Vec<(String, f64)> = quentes
        .iter_mut()
        .map(|(k, v)| (k.to_string(), p95(v)))
        .collect();
    q.sort_by(|a, b| a.0.cmp(&b.0));
    eprintln!(
        "T-20: envios da carga recusados {envios_falhos:?}; turnos terminados {fins}; {n_atrasos} pedaços em {duracao_carga:.1} s ({:.0}/s); RSS parado {} kB ({:.1} MiB), sob carga {} kB; atraso motor→SSE p50 {a50:.1} ms, p95 {a95:.1} ms ({n_atrasos} pedaços); primeiro pedaço p95 {pp95:.1} ms; rotas quentes p95 {q:?}; histórico de até 2.000 p95 {h95:.1} ms (eventos lidos por sessão: {lidos_hist:?}); processador parado {cpu_parado:.3}% de 1 núcleo ({no_parado} eventos durante o parado); o leitor reconectou {reconexoes} vez(es); {atrasados} eventos chegaram depois do fim da medição",
        n_atrasos as f64 / duracao_carga,
        rss_parado,
        rss_parado as f64 / 1024.0,
        rss_carga
    );
    assert!(
        envios_falhos.is_empty(),
        "envios recusados: {envios_falhos:?}"
    );
    assert_eq!(fins, 20, "nem todos os turnos terminaram");
    assert!(n_atrasos >= 20 * 3000, "pedaços no fluxo: {n_atrasos}");
    assert!(rss_parado <= 80 * 1024, "RSS parado {rss_parado} kB");
    assert!(a95 <= 100.0, "atraso motor→SSE p95 {a95:.1} ms");
    assert!(pp95 <= 300.0, "primeiro pedaço p95 {pp95:.1} ms");
    for (nome, v) in &q {
        assert!(*v <= 150.0, "{nome} p95 {v:.1} ms");
    }
    assert!(
        lidos_hist.iter().all(|n| *n == 2000),
        "histórico com menos de 2.000: {lidos_hist:?}"
    );
    assert!(h95 <= 150.0, "histórico p95 {h95:.1} ms");
    assert!(cpu_parado <= 0.5, "processador parado {cpu_parado:.3}%");
}
