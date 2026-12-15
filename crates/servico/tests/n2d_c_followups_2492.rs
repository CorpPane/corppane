//! Suíte de integração dedicada aos 3 follow-ups pré-produção da
//! (100% disjunta de `n2d_c1_agentes_contas.rs` e `n2d_c2_limites_failover.rs`):
//! 1. [MÉDIO] Bloqueio `409` em `POST /api/v1/sessoes/{s}/fila/soltar` (mantendo
//!    `fila/editar` e `fila/tirar` permitidos) + dreno automático da fila no nó
//!    (`fila.listar` -> `fila.tirar`, sem `sessao.parar`) em bloqueios `C10-07.9` e `turno.fim`.
//! 2. [BAIXO 1] Código `409 provedor.desligado_no_no` em `verificar_sessao_bloqueada_por_conta`
//!    (`POST /api/v1/sessoes/{s}/mensagens` e `POST /api/v1/sessoes/{s}/fila/soltar`).
//! 3. [BAIXO 2] `POST /conferir` e `POST /verificacao-concluida` pós-religamento de provedor
//!    mantêm o provedor `'ligado'`, não geram nova detecção `identidade_divergente` na auditoria,
//!    devolvem `422 conta.identidade_divergente` apontando `reautenticar` (sem "provedor desligado")
//!    e permitem `reautenticar` em seguida normalmente.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

mod z14_comum;

use serde_json::{Value, json};
use servico::agentes_contas::{
    marcar_provedor_desligado_no_no, processar_eventos_lote_no, registrar_conta_da_conversa,
};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use z14_comum::{abrir_dominio, emitir_desafio_em};

const ORIGEM_OK: &str = "https://tela.exemplo";
const TOK_ADM: &str = "tok-fu2492-adm-0123456789abcdef";
const TOK_ANA: &str = "tok-fu2492-ana-0123456789abcdef";
const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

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
    fn codigo(&self) -> String {
        self.json()["erro"]["codigo"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
    fn mensagem(&self) -> String {
        self.json()["erro"]["mensagem"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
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

async fn req_raw(
    porta: u16,
    metodo: &str,
    caminho: &str,
    tok: Option<&str>,
    origem_opt: Option<&str>,
    idem: Option<&str>,
    corpo: Option<&Value>,
) -> Resp {
    let corpo_str = corpo.map(|v| v.to_string()).unwrap_or_default();
    let dados = corpo_str.as_bytes();
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        dados.len()
    );
    if let Some(t) = tok {
        s.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(o) = origem_opt {
        s.push_str(&format!("Origin: {o}\r\n"));
    }
    if let Some(k) = idem {
        s.push_str(&format!("Idempotency-Key: {k}\r\n"));
    }
    if corpo.is_some() {
        s.push_str("Content-Type: application/json\r\n");
    }
    s.push_str("\r\n");
    let mut buf = s.into_bytes();
    buf.extend_from_slice(dados);

    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    c.write_all(&buf).await.unwrap();
    let mut resp = Vec::new();
    c.read_to_end(&mut resp).await.unwrap();
    let sep = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let cab = String::from_utf8_lossy(&resp[..sep]).into_owned();
    let status: u16 = cab
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let bruto = &resp[sep + 4..];
    let corpo_final = if cab
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        desfazer_chunked(bruto)
    } else {
        bruto.to_vec()
    };
    Resp {
        status,
        corpo: corpo_final,
    }
}

async fn req(porta: u16, metodo: &str, caminho: &str, tok: &str, corpo: Option<&Value>) -> Resp {
    req_raw(
        porta,
        metodo,
        caminho,
        Some(tok),
        Some(ORIGEM_OK),
        None,
        corpo,
    )
    .await
}

/// O dreno da fila roda numa tarefa própria (fora do worker de eventos do nó e da resposta HTTP):
/// os testes esperam o efeito no nó falso com prazo, em vez de supor que terminou no retorno.
async fn esperar_ate<F: Fn() -> bool>(desc: &str, f: F) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("tempo esgotado esperando: {desc}");
}

async fn contar_dreno_auditado(pool_ev: &sqlx::SqlitePool, conta_id: &str, esperado: i64) -> i64 {
    let mut n = 0i64;
    for _ in 0..500 {
        n = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agentes_contas_auditoria \
              WHERE conta_id = ?1 AND acao = 'fila_alterada' AND detalhe LIKE '%fila_bloqueada_drenada%'",
        )
        .bind(conta_id)
        .fetch_one(pool_ev)
        .await
        .unwrap();
        if n >= esperado {
            return n;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    n
}

fn mk_token(segredo: &str, pessoa: &str, papel: Papel) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(segredo)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

struct Ambiente {
    porta: u16,
    srv: Arc<Srv>,
    /// Z14: domínio real (C3), para as rotas de agente conferirem a prova da casa.
    nucleo: Arc<NucleoDominio>,
    pasta_trabalho: String,
    _dir: tempfile::TempDir,
}

impl Ambiente {
    async fn novo() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pasta_srv = dir.path().join("srv");
        let raiz = dir.path().join("areas");
        std::fs::create_dir_all(&pasta_srv).unwrap();
        std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let raiz = std::fs::canonicalize(&raiz).unwrap();
        let pasta_trabalho = raiz.join("trabalho").to_string_lossy().into_owned();

        let cfg = Config {
            pasta_dados: pasta_srv,
            endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            nome_publico: "localhost".to_owned(),
            endereco_publico: None,
            certificado: dir.path().join("srv.pem"),
            chave_tls: dir.path().join("srv.key"),
            endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            validade_conexao_s: 600,
            validade_codigo_s: 600,
            prazo_comando_s: 15,
            prazo_abrir_s: 30,
            token: vec![
                mk_token(TOK_ADM, "adm@exemplo.com", Papel::Administrador),
                mk_token(TOK_ANA, "ana@exemplo.com", Papel::Usuario),
            ],
            origens_permitidas: vec![ORIGEM_OK.to_owned()],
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
            area: vec![AreaConfig {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                descricao: String::new(),
                caminho: raiz.join("trabalho"),
                cor: "azul".to_owned(),
                arquivada: false,
                membros: vec!["adm@exemplo.com".to_owned(), "ana@exemplo.com".to_owned()],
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
        let pool = srv.banco.pool_nucleo();
        let agora = util::agora_unix();
        for (p, nome, papel) in [
            ("adm@exemplo.com", "Admin", "administrador"),
            ("ana@exemplo.com", "Ana", "usuario"),
        ] {
            sqlx::query(
                "INSERT INTO auth_contas \
                 (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
                 VALUES (?1, ?1, ?2, ?3, 'completo', 'local', 'ativa', ?4, ?5, ?5) \
                 ON CONFLICT(pessoa) DO NOTHING",
            )
            .bind(p)
            .bind(nome)
            .bind(papel)
            .bind(HASH_SENHA_DEMO)
            .bind(agora)
            .execute(pool)
            .await
            .unwrap();
        }

        // Z14: domínio real sobre os mesmos bancos: as rotas de agente conferem a prova no C3 dele.
        let nucleo = abrir_dominio(&srv, &["adm@exemplo.com", "ana@exemplo.com"]).await;
        let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = l.local_addr().unwrap().port();
        let ouv = servico::ouvinte::Ouvinte::claro(l).unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ouv, app.into_make_service_with_connect_info::<Par>()).await;
        });

        Self {
            porta,
            srv,
            nucleo,
            pasta_trabalho,
            _dir: dir,
        }
    }

    async fn registrar_no<F>(
        &self,
        no_id: &str,
        dono: &str,
        aut: &[&str],
        handler: F,
    ) -> Arc<Mutex<Vec<Value>>>
    where
        F: Fn(&str, &Value) -> Value + Send + Sync + 'static,
    {
        let agora_iso = util::agora();
        let agora = util::agora_unix();
        let imp = util::sha256_hex(format!("chave-{no_id}").as_bytes());
        self.srv
            .banco
            .gravar(
                NOS,
                no_id,
                &json!({
                    "no": no_id,
                    "chave_publica": "pub-demo",
                    "impressao_digital": imp,
                    "dono": dono,
                    "autorizados": aut,
                    "estado": "ativo",
                    "maquina": format!("maq-{no_id}"),
                    "usuario": dono.split('@').next().unwrap_or("u"),
                    "criado_em": agora_iso,
                }),
            )
            .unwrap();

        sqlx::query(
            "INSERT INTO nos_usuarios_so \
             (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
             VALUES (?1, ?2, ?3, 'linux', ?4, ?5) \
             ON CONFLICT(no_id) DO NOTHING",
        )
        .bind(no_id)
        .bind(dono)
        .bind(dono.split('@').next().unwrap_or("u"))
        .bind(&imp)
        .bind(agora)
        .execute(self.srv.banco.pool_nucleo())
        .await
        .unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let (_ftx, frx) = watch::channel(false);
        let con = Arc::new(Conexao {
            no: no_id.to_owned(),
            geracao: 1,
            saida: tx,
            pendentes: Default::default(),
            fechada: frx,
            compativel: true,
        });
        travar(&self.srv.conexoes).insert(no_id.to_owned(), con.clone());

        let log = Arc::new(Mutex::new(Vec::<Value>::new()));
        let log_c = log.clone();
        let con_c = con.clone();
        tokio::spawn(async move {
            let _keep = _ftx;
            while let Some(msg) = rx.recv().await {
                if let Saida::Texto(txt) = msg
                    && let Ok(v) = serde_json::from_str::<Value>(&txt)
                    && v["tipo"] == "comando"
                {
                    log_c.lock().unwrap().push(v.clone());
                    let id = v["id"].as_str().unwrap_or_default().to_owned();
                    let nome = v["nome"].as_str().unwrap_or_default();
                    let res = handler(nome, &v["dados"]);
                    let envelope = json!({
                        "v": 1,
                        "tipo": "resposta",
                        "id": id,
                        "ok": true,
                        "resultado": res,
                    });
                    if let Some(p) = travar(&con_c.pendentes).remove(&id) {
                        let _ = p.resposta.send(envelope);
                    }
                }
            }
        });
        log
    }

    async fn inserir_conta_ativa(
        &self,
        provedor: &str,
        dono: &str,
        apelido: &str,
        no_id: &str,
        perfil: &str,
        imp_srv: &str,
        imp_local: &str,
    ) -> String {
        let cid = format!(
            "ct_{}",
            &util::sha256_hex(util::novo_id("c").unwrap().as_bytes())[..20]
        );
        let agora = util::agora_unix();
        let dhash = util::sha256_hex(cid.as_bytes());
        let pool = self.srv.banco.pool_nucleo();
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, impressao_identidade, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              criada_por, desafio_tipo, desafio_hash, etag, criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', ?2, ?3, 'login_assinatura', '', ?4, 'dono', \
                     'ativa', 0, 'ativa', 'vigente', ?5, \
                     NULL, NULL, '', ?2, 'titular_reauth', ?6, ?7, ?8, ?8, ?8)",
        )
        .bind(&cid)
        .bind(dono)
        .bind(provedor)
        .bind(apelido)
        .bind(imp_srv)
        .bind(&dhash)
        .bind(format!("et_{}", &dhash[..12]))
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, impressao_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'login_conduzido', 'pronto', ?4, ?5, ?6, ?6, ?6)",
        )
        .bind(&cid)
        .bind(no_id)
        .bind(perfil)
        .bind(imp_local)
        .bind(dono)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();

        cid
    }

    async fn criar_sessao_vinculada(
        &self,
        sid: &str,
        no_id: &str,
        dono: &str,
        provedor: &str,
        conta_id: &str,
        perfil: &str,
    ) {
        self.srv
            .banco
            .gravar(
                SESSOES,
                sid,
                &json!({
                    "sessao": sid,
                    "no": no_id,
                    "dono_sessao": dono,
                    "pasta": self.pasta_trabalho,
                    "estado": "ocupada",
                    "agente": provedor,
                    "perfil": perfil,
                }),
            )
            .unwrap();
        registrar_conta_da_conversa(&self.srv, sid, dono, no_id, provedor, conta_id, "padrao")
            .await
            .unwrap();
    }

    /// Z14: desafio pelo caminho real do C3 (`z14_comum::emitir_desafio_em`); `resumo` é o
    /// `alvo` que a rota de agente monta.
    async fn emitir_desafio(
        &self,
        pessoa: &str,
        tipo: &str,
        acao_codigo: &str,
        resumo: &Value,
    ) -> String {
        emitir_desafio_em(&self.nucleo, pessoa, tipo, acao_codigo, resumo).await
    }
}

/// Follow-up — Teste 1 (MÉDIO + BAIXO 1):
/// `POST /api/v1/sessoes/{s}/fila/soltar` retorna `409` (`conta.identidade_divergente`,
/// `conta.isolamento_reprovado`, `provedor.desligado_no_no`) sem encaminhar `fila.soltar` ao nó,
/// enquanto `PATCH /fila/{item}` (`fila.editar`) e `DELETE /fila/{item}` (`fila.tirar`) seguem permitidos.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fu2492_1_fila_soltar_bloqueado_409_e_editar_tirar_permitidos() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    let cmds = amb
        .registrar_no(
            "no-fu1",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            |nome, dados| match nome {
                "fila.editar" => json!({ "item": dados["item"], "editado": true }),
                "fila.tirar" => json!({ "tirado": dados["item"] }),
                "fila.soltar" => json!({ "solto": true }),
                _ => json!({ "ok": true }),
            },
        )
        .await;

    let imp_srv = servico::agentes_url::impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "claude",
        "ana@exemplo.com",
    );
    let cid = amb
        .inserir_conta_ativa(
            "claude",
            "ana@exemplo.com",
            "Claude FU1",
            "no-fu1",
            "p-fu1",
            &imp_srv,
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .await;
    amb.criar_sessao_vinculada(
        "s-fu1",
        "no-fu1",
        "ana@exemplo.com",
        "claude",
        &cid,
        "p-fu1",
    )
    .await;

    // (a) Perfil em `erro/identidade_divergente` -> `fila/soltar` = 409 `conta.identidade_divergente`
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'erro', motivo_local = 'identidade_divergente' \
          WHERE conta_id = ?1 AND no_id = 'no-fu1'",
    )
    .bind(&cid)
    .execute(pool)
    .await
    .unwrap();

    let r_solt_id = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-fu1/fila/soltar",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_solt_id.status, 409, "{}", r_solt_id.texto());
    assert_eq!(r_solt_id.codigo(), "conta.identidade_divergente");

    // `fila/editar` (PATCH) e `fila/tirar` (DELETE) continuam liberados mesmo com perfil bloqueado!
    let r_edit = req(
        amb.porta,
        "PATCH",
        "/api/v1/sessoes/s-fu1/fila/it-001",
        TOK_ANA,
        Some(&json!({ "texto": "texto revisado" })),
    )
    .await;
    assert_eq!(
        r_edit.status,
        200,
        "fila/editar deve seguir permitido: {}",
        r_edit.texto()
    );

    let r_tirar = req(
        amb.porta,
        "DELETE",
        "/api/v1/sessoes/s-fu1/fila/it-001",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(
        r_tirar.status,
        200,
        "fila/tirar deve seguir permitido: {}",
        r_tirar.texto()
    );

    // (b) Perfil em `erro/isolamento_reprovado` -> `fila/soltar` = 409 `conta.isolamento_reprovado`
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'erro', motivo_local = 'isolamento_reprovado' \
          WHERE conta_id = ?1 AND no_id = 'no-fu1'",
    )
    .bind(&cid)
    .execute(pool)
    .await
    .unwrap();
    let r_solt_iso = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-fu1/fila/soltar",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_solt_iso.status, 409, "{}", r_solt_iso.texto());
    assert_eq!(r_solt_iso.codigo(), "conta.isolamento_reprovado");

    // (c) Perfil `pronto`, mas provedor desligado no nó -> `fila/soltar` = 409 `provedor.desligado_no_no`
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'pronto', motivo_local = '' \
          WHERE conta_id = ?1 AND no_id = 'no-fu1'",
    )
    .bind(&cid)
    .execute(pool)
    .await
    .unwrap();
    marcar_provedor_desligado_no_no(&amb.srv, "no-fu1", "claude", "identidade_divergente", agora)
        .await;

    let r_solt_prov = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-fu1/fila/soltar",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r_solt_prov.status, 409, "{}", r_solt_prov.texto());
    assert_eq!(
        r_solt_prov.codigo(),
        "provedor.desligado_no_no",
        "BAIXO 1: deve usar provedor.desligado_no_no: {}",
        r_solt_prov.texto()
    );
    assert_eq!(
        r_solt_prov.json()["erro"]["detalhes"]["motivo"],
        "identidade_divergente"
    );

    // Nenhum comando `fila.soltar` pode ter chegado ao nó em nenhum dos 3 cenários;
    // `fila.editar` e `fila.tirar` sim chegaram!
    let lista = cmds.lock().unwrap();
    assert!(
        !lista.iter().any(|c| c["nome"] == "fila.soltar"),
        "MÉDIO: 0 comandos fila.soltar podem chegar ao nó sob bloqueio: {lista:?}"
    );
    assert!(lista.iter().any(|c| c["nome"] == "fila.editar"));
    assert!(lista.iter().any(|c| c["nome"] == "fila.tirar"));
}

/// Follow-up — Teste 2 (MÉDIO):
/// Dreno automático de itens pendentes na fila do nó (`fila.listar` -> `fila.tirar`, SEM `sessao.parar`)
/// ao detectar `identidade_divergente`, ao receber `turno.fim` sob bloqueio e ao detectar `isolamento_reprovado`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fu2492_2_dreno_fila_no_no_em_bloqueio_c10_07_9_e_turno_fim() {
    let amb = Ambiente::novo().await;
    let pool_ev = amb.srv.banco.pool_eventos();

    // Fila simulada no nó falso para `s-fu2-ativa`.
    let fila_no = Arc::new(Mutex::new(vec![
        json!({ "item": "it-pend-1", "posicao": 1, "texto": "segundo turno pendente", "origem": "pessoa" }),
        json!({ "item": "it-pend-2", "posicao": 2, "texto": "terceiro turno pendente", "origem": "pessoa" }),
    ]));
    let fila_c = fila_no.clone();
    let conf_resp = Arc::new(Mutex::new(json!({
        "autenticado": true,
        "isolamento": "reprovado"
    })));
    let conf_c = conf_resp.clone();

    let cmds = amb
        .registrar_no(
            "no-fu2",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            move |nome, dados| match nome {
                "fila.listar" => {
                    let itens = fila_c.lock().unwrap().clone();
                    json!({ "fila": { "parada": false, "itens": itens } })
                }
                "fila.tirar" => {
                    let alvo = dados["item"].as_str().unwrap_or_default();
                    fila_c
                        .lock()
                        .unwrap()
                        .retain(|x| x["item"].as_str() != Some(alvo));
                    json!({ "tirado": alvo })
                }
                "perfil.conferir" => conf_c.lock().unwrap().clone(),
                _ => json!({ "ok": true }),
            },
        )
        .await;

    let imp_srv = servico::agentes_url::impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "claude",
        "ana@exemplo.com",
    );
    let cid = amb
        .inserir_conta_ativa(
            "claude",
            "ana@exemplo.com",
            "Claude FU2",
            "no-fu2",
            "p-fu2",
            &imp_srv,
            "2222222222222222222222222222222222222222222222222222222222222222",
        )
        .await;
    amb.criar_sessao_vinculada(
        "s-fu2-ativa",
        "no-fu2",
        "ana@exemplo.com",
        "claude",
        &cid,
        "p-fu2",
    )
    .await;

    // (a) Divergência de identidade via `conta.estado` dispara dreno (`fila.listar` + 2x `fila.tirar`),
    //     SEM enviar `sessao.parar` no turno em andamento!
    processar_eventos_lote_no(
        &amb.srv,
        "no-fu2",
        &[json!({
            "nome": "conta.estado",
            "sessao": "s-fu2-ativa",
            "dados": {
                "perfil": "p-fu2",
                "autenticado": true,
                "impressao": "9999999999999999999999999999999999999999999999999999999999999999"
            }
        })],
    )
    .await;

    esperar_ate(
        "MÉDIO: todos os 2 itens pendentes na fila do nó devem ter sido retirados",
        || fila_no.lock().unwrap().is_empty(),
    )
    .await;
    let aud_ag = contar_dreno_auditado(pool_ev, &cid, 1).await;
    {
        let lista = cmds.lock().unwrap();
        assert!(
            lista
                .iter()
                .any(|c| c["nome"] == "fila.listar" && c["dados"]["sessao"] == "s-fu2-ativa"),
            "deve enviar fila.listar: {lista:?}"
        );
        let tirados: Vec<&str> = lista
            .iter()
            .filter(|c| c["nome"] == "fila.tirar" && c["dados"]["sessao"] == "s-fu2-ativa")
            .filter_map(|c| c["dados"]["item"].as_str())
            .collect();
        assert_eq!(tirados, vec!["it-pend-1", "it-pend-2"]);
        assert!(
            !lista.iter().any(|c| c["nome"] == "sessao.parar"),
            "C10-07.9: não pode enviar sessao.parar no turno corrente!"
        );
    }
    assert_eq!(aud_ag, 1, "deve auditar dreno em agentes_contas_auditoria");
    let aud_srv = amb.srv.banco.auditoria().unwrap();
    assert!(
        aud_srv.iter().any(|r| {
            r["tipo"] == "agente_conta.fila_bloqueada_drenada"
                && r["sessao"] == "s-fu2-ativa"
                && r["itens_removidos"] == 2
        }),
        "deve auditar agente_conta.fila_bloqueada_drenada em servico_auditoria"
    );

    // (b) `turno.fim` em sessão vinculada a perfil bloqueado também drena item residual da fila sem `sessao.parar`.
    fila_no.lock().unwrap().push(json!({
        "item": "it-pend-3",
        "posicao": 1,
        "texto": "item residual antes de turno.fim",
        "origem": "pessoa"
    }));
    cmds.lock().unwrap().clear();
    processar_eventos_lote_no(
        &amb.srv,
        "no-fu2",
        &[json!({
            "nome": "turno.fim",
            "sessao": "s-fu2-ativa",
            "dados": { "motivo": "fim", "uso": { "entrada": 10, "saida": 5 } }
        })],
    )
    .await;
    esperar_ate(
        "MÉDIO: turno.fim sob bloqueio deve drenar it-pend-3",
        || fila_no.lock().unwrap().is_empty(),
    )
    .await;
    {
        let lista = cmds.lock().unwrap();
        assert!(
            lista
                .iter()
                .any(|c| c["nome"] == "fila.tirar" && c["dados"]["item"] == "it-pend-3"),
            "turno.fim deve enviar fila.tirar para it-pend-3: {lista:?}"
        );
        assert!(!lista.iter().any(|c| c["nome"] == "sessao.parar"));
    }

    // (c) `isolamento_reprovado` via `POST /conferir` também drena fila pendente sem `sessao.parar`!
    let imp_srv_codex = servico::agentes_url::impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "codex",
        "ana-codex@exemplo.com",
    );
    let cid_cx = amb
        .inserir_conta_ativa(
            "codex",
            "ana@exemplo.com",
            "Codex FU2",
            "no-fu2",
            "p-fu2-cx",
            &imp_srv_codex,
            "3333333333333333333333333333333333333333333333333333333333333333",
        )
        .await;
    amb.criar_sessao_vinculada(
        "s-fu2-cx",
        "no-fu2",
        "ana@exemplo.com",
        "codex",
        &cid_cx,
        "p-fu2-cx",
    )
    .await;
    fila_no.lock().unwrap().push(json!({
        "item": "it-iso-1",
        "posicao": 1,
        "texto": "item bloqueado por isolamento",
        "origem": "pessoa"
    }));
    cmds.lock().unwrap().clear();
    let r_iso = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid_cx}/conferir"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-fu2" })),
    )
    .await;
    assert_eq!(r_iso.status, 422, "{}", r_iso.texto());
    assert_eq!(r_iso.codigo(), "conta.isolamento_reprovado");
    esperar_ate("isolamento_reprovado deve drenar it-iso-1 da fila", || {
        fila_no.lock().unwrap().is_empty()
    })
    .await;
    assert!(
        !cmds
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.parar"),
        "isolamento_reprovado não pode cancelar turno em andamento"
    );
}

/// Follow-up — Teste 3 (BAIXO 1):
/// `POST /api/v1/sessoes/{s}/mensagens` com provedor desligado no nó retorna
/// `409 provedor.desligado_no_no` (não `conta.provedor_desligado`), sem despachar `sessao.enviar`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fu2492_3_mensagens_provedor_desligado_retorna_409_provedor_desligado_no_no() {
    let amb = Ambiente::novo().await;
    let agora = util::agora_unix();

    let cmds = amb
        .registrar_no(
            "no-fu3",
            "ana@exemplo.com",
            &["adm@exemplo.com"],
            |_n, _d| json!({ "ok": true }),
        )
        .await;

    let imp_srv = servico::agentes_url::impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "claude",
        "ana@exemplo.com",
    );
    let cid = amb
        .inserir_conta_ativa(
            "claude",
            "ana@exemplo.com",
            "Claude FU3",
            "no-fu3",
            "p-fu3",
            &imp_srv,
            "4444444444444444444444444444444444444444444444444444444444444444",
        )
        .await;
    amb.criar_sessao_vinculada(
        "s-fu3",
        "no-fu3",
        "ana@exemplo.com",
        "claude",
        &cid,
        "p-fu3",
    )
    .await;

    // Perfil segue `'pronto'`, mas provedor foi desligado no nó.
    marcar_provedor_desligado_no_no(&amb.srv, "no-fu3", "claude", "identidade_divergente", agora)
        .await;

    let r_msg = req(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-fu3/mensagens",
        TOK_ANA,
        Some(&json!({ "texto": "oi com provedor desligado" })),
    )
    .await;
    assert_eq!(r_msg.status, 409, "{}", r_msg.texto());
    assert_eq!(
        r_msg.codigo(),
        "provedor.desligado_no_no",
        "BAIXO 1: deve devolver provedor.desligado_no_no: {}",
        r_msg.texto()
    );
    assert_ne!(r_msg.codigo(), "conta.provedor_desligado");
    assert_eq!(
        r_msg.json()["erro"]["detalhes"]["motivo"],
        "identidade_divergente"
    );
    assert!(
        !cmds
            .lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.enviar"),
        "sessao.enviar não pode chegar ao nó quando provedor está desligado"
    );
}

/// Follow-up — Teste 4 (BAIXO 2):
/// Pós-religamento (`provar` + `liberar` Nível 3) -> `POST /conferir` e `POST /verificacao-concluida`:
/// - provedor permanece `'ligado'` (não desliga de novo);
/// - auditoria NÃO recebe nova entrada `acao = 'identidade_divergente'`;
/// - resposta é `422 conta.identidade_divergente` apontando `reautenticar` (SEM dizer "provedor desligado");
/// - detalhe da auditoria é `bloqueio_existente_requer_reautenticar` sem cache `202`;
/// - `reautenticar` em seguida funciona normalmente e restaura o perfil para `'pronto'`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fu2492_4_pos_religamento_conferir_e_verificacao_concluida_honestos_e_reautenticar_ok() {
    let amb = Ambiente::novo().await;
    let pool = amb.srv.banco.pool_nucleo();
    let pool_ev = amb.srv.banco.pool_eventos();

    let imp_certa = "5555555555555555555555555555555555555555555555555555555555555555";
    let imp_errada = "6666666666666666666666666666666666666666666666666666666666666666";
    let resp_conf = Arc::new(Mutex::new(json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "intruso@externo.invalid",
        "impressao": imp_errada
    })));
    // Hook opcional para simular corrida de `erro/identidade_divergente` durante `perfil.conferir` em `/verificacao-concluida`.
    let marcar_durante_conf: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let rc_c = resp_conf.clone();
    let md_c = marcar_durante_conf.clone();
    let pool_cb = pool.clone();

    let _cmds = amb
        .registrar_no("no-fu4", "ana@exemplo.com", &["adm@exemplo.com"], move |nome, _dados| {
            if nome == "perfil.conferir" {
                if let Some(cid_corrida) = md_c.lock().unwrap().take() {
                    let p = pool_cb.clone();
                    tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current().block_on(async move {
                            let _ = sqlx::query(
                                "UPDATE agentes_contas_perfis \
                                    SET estado_local = 'erro', motivo_local = 'identidade_divergente' \
                                  WHERE conta_id = ?1 AND no_id = 'no-fu4'",
                            )
                            .bind(&cid_corrida)
                            .execute(&p)
                            .await;
                        });
                    });
                }
                return rc_c.lock().unwrap().clone();
            }
            json!({ "ok": true })
        })
        .await;

    let imp_srv = servico::agentes_url::impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "claude",
        "ana@exemplo.com",
    );
    let cid = amb
        .inserir_conta_ativa(
            "claude",
            "ana@exemplo.com",
            "Claude FU4",
            "no-fu4",
            "p-fu4",
            &imp_srv,
            imp_certa,
        )
        .await;

    // 1. Primeira conferência acusa divergência real -> bloqueia perfil e desliga provedor.
    let r_div = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid}/conferir"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-fu4" })),
    )
    .await;
    assert_eq!(r_div.status, 422, "{}", r_div.texto());
    assert_eq!(r_div.codigo(), "conta.identidade_divergente");
    let aud_div_antes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria WHERE acao = 'identidade_divergente'",
    )
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(aud_div_antes, 1);

    // 2. Religa o provedor (`provar` pela dona do nó + `liberar` por admin Nível 3).
    *resp_conf.lock().unwrap() = json!({ "autenticado": true, "isolamento": "ok" });
    let d_prov = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.provedor_provar",
            &json!({ "provedor": "claude", "no_id": "no-fu4" }),
        )
        .await;
    let r_prov = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/provar",
        TOK_ANA,
        Some(&json!({ "no_id": "no-fu4", "desafio_id": d_prov })),
    )
    .await;
    assert_eq!(r_prov.status, 202, "{}", r_prov.texto());

    let d_lib = amb
        .emitir_desafio(
            "adm@exemplo.com",
            "admin_nivel3",
            "agente_conta.provedor_liberar",
            &json!({ "provedor": "claude", "no_id": "no-fu4" }),
        )
        .await;
    let r_lib = req(
        amb.porta,
        "POST",
        "/api/v1/config/agentes/provedores/claude/liberar",
        TOK_ADM,
        Some(&json!({ "no_id": "no-fu4", "desafio_id": d_lib })),
    )
    .await;
    assert_eq!(r_lib.status, 200, "{}", r_lib.texto());
    assert_eq!(r_lib.json()["estado"], "ligado");

    // 3. Pós-religamento -> `POST /conferir` devolve `422 conta.identidade_divergente` apontando
    //    `reautenticar`, SEM dizer "provedor desligado", mantendo provedor `'ligado'` e SEM nova
    //    entrada `acao = 'identidade_divergente'` na auditoria!
    let idem_pos = "idem-fu4-conferir-pos-relig-001";
    let r_conf_pos = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid}/conferir"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_pos),
        Some(&json!({ "no_id": "no-fu4" })),
    )
    .await;
    assert_eq!(r_conf_pos.status, 422, "{}", r_conf_pos.texto());
    assert_eq!(r_conf_pos.codigo(), "conta.identidade_divergente");
    let msg_conf = r_conf_pos.mensagem().to_ascii_lowercase();
    assert!(
        msg_conf.contains("reautent"),
        "BAIXO 2: mensagem deve apontar reautenticar: {msg_conf}"
    );
    assert!(
        !msg_conf.contains("provedor desligado"),
        "BAIXO 2: mensagem não pode dizer 'provedor desligado' quando provedor está ligado: {msg_conf}"
    );

    let est_prov_apos_conf: String = sqlx::query_scalar(
        "SELECT estado FROM agentes_provedores_nos WHERE no_id = 'no-fu4' AND provedor = 'claude'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        est_prov_apos_conf, "ligado",
        "BAIXO 2: /conferir pós-religamento não pode desligar o provedor novamente"
    );

    let aud_div_depois_conf: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria WHERE acao = 'identidade_divergente'",
    )
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(
        aud_div_depois_conf, aud_div_antes,
        "BAIXO 2: /conferir pós-religamento não pode gravar nova detecção identidade_divergente"
    );

    let aud_conf_bloq: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE conta_id = ?1 AND acao = 'perfil_conferido' \
            AND resultado = 'negado' AND codigo_erro = 'conta.identidade_divergente' \
            AND detalhe = 'bloqueio_existente_requer_reautenticar'",
    )
    .bind(&cid)
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(aud_conf_bloq, 1);

    // Sem cache `202` em `idempotencia_http` (replay com a mesma chave continua devolvendo 422).
    let r_conf_replay = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid}/conferir"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_pos),
        Some(&json!({ "no_id": "no-fu4" })),
    )
    .await;
    assert_eq!(r_conf_replay.status, 422, "{}", r_conf_replay.texto());

    // 4. Pós-religamento -> `POST /verificacao-concluida` sob bloqueio pré-existente de identidade
    //    divergente também mantém provedor `'ligado'`, não grava nova `identidade_divergente` e
    //    devolve `422 conta.identidade_divergente` apontando `reautenticar` (sem "provedor desligado").
    let imp_srv_v = servico::agentes_url::impressao_identidade(
        amb.srv.agentes.chave_identidade(),
        "claude",
        "ana-verif@exemplo.com",
    );
    let cid_v = amb
        .inserir_conta_ativa(
            "claude",
            "ana@exemplo.com",
            "Claude FU4 Verif",
            "no-fu4",
            "p-fu4-v",
            &imp_srv_v,
            "7777777777777777777777777777777777777777777777777777777777777777",
        )
        .await;
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'verificacao_pendente' \
          WHERE conta_id = ?1 AND no_id = 'no-fu4'",
    )
    .bind(&cid_v)
    .execute(pool)
    .await
    .unwrap();
    *marcar_durante_conf.lock().unwrap() = Some(cid_v.clone());

    let idem_ver = "idem-fu4-verif-pos-relig-001";
    let r_ver_pos = req_raw(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid_v}/verificacao-concluida"),
        Some(TOK_ANA),
        Some(ORIGEM_OK),
        Some(idem_ver),
        Some(&json!({ "no_id": "no-fu4" })),
    )
    .await;
    assert_eq!(r_ver_pos.status, 422, "{}", r_ver_pos.texto());
    assert_eq!(r_ver_pos.codigo(), "conta.identidade_divergente");
    let msg_ver = r_ver_pos.mensagem().to_ascii_lowercase();
    assert!(
        msg_ver.contains("reautent"),
        "BAIXO 2 (/verificacao-concluida): mensagem deve apontar reautenticar: {msg_ver}"
    );
    assert!(
        !msg_ver.contains("provedor desligado"),
        "BAIXO 2 (/verificacao-concluida): mensagem não pode dizer 'provedor desligado': {msg_ver}"
    );
    let est_prov_apos_ver: String = sqlx::query_scalar(
        "SELECT estado FROM agentes_provedores_nos WHERE no_id = 'no-fu4' AND provedor = 'claude'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_prov_apos_ver, "ligado");
    let aud_div_depois_ver: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria WHERE acao = 'identidade_divergente'",
    )
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(aud_div_depois_ver, aud_div_antes);
    let aud_ver_bloq: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria \
          WHERE conta_id = ?1 AND acao = 'verificacao_declarada' \
            AND resultado = 'negado' AND codigo_erro = 'conta.identidade_divergente' \
            AND detalhe = 'bloqueio_existente_requer_reautenticar'",
    )
    .bind(&cid_v)
    .fetch_one(pool_ev)
    .await
    .unwrap();
    assert_eq!(aud_ver_bloq, 1);

    // 5. `reautenticar` em `cid` em seguida funciona normalmente (provedor segue `'ligado'`) e restaura `'pronto'`!
    *resp_conf.lock().unwrap() = json!({
        "autenticado": true,
        "isolamento": "ok",
        "rotulo": "ana@exemplo.com",
        "impressao": imp_certa
    });
    let d_reauth = amb
        .emitir_desafio(
            "ana@exemplo.com",
            "titular_reauth",
            "agente_conta.reautenticar",
            &json!({ "conta_id": cid, "no_id": "no-fu4" }),
        )
        .await;
    let r_reauth = req(
        amb.porta,
        "POST",
        &format!("/api/v1/config/agentes/contas/{cid}/reautenticar"),
        TOK_ANA,
        Some(&json!({ "no_id": "no-fu4", "desafio_id": d_reauth })),
    )
    .await;
    assert_eq!(
        r_reauth.status,
        202,
        "BAIXO 2: reautenticar pós-religamento deve seguir funcionando: {}",
        r_reauth.texto()
    );
    let login_id = r_reauth.json()["login"]["login_id"]
        .as_str()
        .expect("login.login_id")
        .to_owned();
    processar_eventos_lote_no(
        &amb.srv,
        "no-fu4",
        &[json!({
            "nome": "perfil.login",
            "dados": {
                "login": login_id,
                "perfil": "p-fu4",
                "estado": "terminou_ok",
                "forma": "link_codigo_colado"
            }
        })],
    )
    .await;
    let (est_final, mot_final): (String, String) = sqlx::query_as(
        "SELECT estado_local, motivo_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = 'no-fu4'",
    )
    .bind(&cid)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(est_final, "pronto");
    assert_eq!(mot_final, "");
}
