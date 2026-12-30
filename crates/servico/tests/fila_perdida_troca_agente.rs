//! Fila perdida na troca de agente no limite (`nucleo-fila-perdida-na-troca-de-agente-20261228`).
//!
//! Quando uma conta bate no limite e a conversa troca para outro agente (ex.: Claude ->
//! Antigravity), a sessão antiga é fechada e outra sessão abre:
//!
//! 1. os itens que aguardavam na fila da sessão antiga vão no texto de abertura da nova sessão,
//!    na ordem e rotulados pela origem de cada um (`pessoa`, `colega`, `rotina`, `aplicativo`),
//!    tanto na troca automática quanto no `Soltar` pedido por alguém;
//! 2. o que não couber no limite de bytes do primeiro pedido fica dito no texto, com o número da
//!    mensagem e o `item` da fila, sem estourar o limite;
//! 3. dúvida `guardada` na sessão antiga passa a `entregue` quando a resposta foi levada na
//!    abertura, ou volta a `respondida` para ser entregue na sessão nova (onde vira `entregue` ou
//!    `guardada` na nova), nunca presa na sessão antiga fechada — inclusive na reconciliação do
//!    passo;
//! 4. em `POST /api/v1/sessoes/{s}/fila/soltar`, `Err(_)` após failover só responde `200 ok`
//!    quando a sessão foi substituída por outra; em troca de conta no mesmo agente, erro real do
//!    nó volta ao chamador.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::despachante::DespachanteEquipeSrv;
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::nucleo::passo::{RelatorioPasso, executar_passo_com_entrega};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const ORIGEM_OK: &str = "https://tela.exemplo";
const ANA: &str = "ana@exemplo.com";
const TOK_ANA: &str = "tok-fila-ana-0123456789abcdef";
const NO_ANA: &str = "no-fila-troca";
const MIN: i64 = 60_000;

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

async fn pedir(porta: u16, metodo: &str, caminho: &str, tok: &str, corpo: Option<&str>) -> Resp {
    let dados = corpo.unwrap_or("").as_bytes();
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_OK}\r\n",
        dados.len()
    );
    if metodo != "GET" {
        let idem = util::novo_id("idk").unwrap();
        s.push_str(&format!("Idempotency-Key: {idem}\r\n"));
    }
    if !dados.is_empty() {
        s.push_str("Content-Type: application/json\r\n");
    }
    s.push_str("\r\n");
    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    c.write_all(s.as_bytes()).await.unwrap();
    c.write_all(dados).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), c.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca_str = String::from_utf8_lossy(&buf[..i]);
    let mut linhas = cabeca_str.lines();
    let status = linhas
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut cabecalhos = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabecalhos.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let resto = buf.get(i + 4..).unwrap_or_default();
    let corpo = if cabecalhos
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Resp { status, corpo }
}

fn token_pessoa(t: &str, pessoa: &str) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel: Papel::Usuario,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

struct Amb {
    porta: u16,
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    pasta_trabalho: String,
    _dir: tempfile::TempDir,
}

impl Amb {
    async fn novo(texto_bytes: usize) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pasta_srv = dir.path().join("srv");
        std::fs::create_dir_all(&pasta_srv).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let raiz = dir.path().join("areas");
        std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
        let raiz = std::fs::canonicalize(&raiz).unwrap();
        let pasta_trabalho = raiz.join("trabalho").to_string_lossy().into_owned();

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
            token: vec![token_pessoa(TOK_ANA, ANA)],
            origens_permitidas: vec![ORIGEM_OK.to_owned()],
            limites: Limites {
                escritas_por_minuto: 500,
                aberturas_por_minuto: 200,
                texto_bytes,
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
        cfg_n2.motor_retomada = Some(desp);
        let seeds = srv.cfg.area.clone();
        let nucleo = NucleoDominio::abrir_com_bancos(
            cfg_n2,
            srv.banco.conjunto().clone(),
            &seeds,
            &[ANA.to_owned()],
        )
        .await
        .unwrap();

        let agora_s = util::agora_unix();
        let agora_ms = servico::nucleo::agora_ms();
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, criado_em, atualizado_em) \
             VALUES (?1, ?1, ?1, 'usuario', 'completo', 'ativa', 'oidc', ?2, ?2) \
             ON CONFLICT(pessoa) DO UPDATE SET papel = excluded.papel, escopo_acesso = 'completo', estado = 'ativa', origem_auth = 'oidc'",
        )
        .bind(ANA)
        .bind(agora_s)
        .execute(nucleo.pool_nucleo())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em) \
             VALUES (?1, ?1, 'ana', ?2, ?2) \
             ON CONFLICT(email) DO UPDATE SET usuario = excluded.usuario",
        )
        .bind(ANA)
        .bind(agora_ms)
        .execute(nucleo.pool_nucleo())
        .await
        .unwrap();
        sqlx::query(
            "INSERT OR IGNORE INTO nos_usuarios_so \
             (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
             VALUES (?1, ?2, 'ana', 'linux', 'fp-fila', ?3)",
        )
        .bind(NO_ANA)
        .bind(ANA)
        .bind(agora_s)
        .execute(nucleo.pool_nucleo())
        .await
        .unwrap();

        let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let porta = l.local_addr().unwrap().port();
        let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
        });

        Self {
            porta,
            srv,
            nucleo,
            pasta_trabalho,
            _dir: dir,
        }
    }

    async fn ligar_no(
        &self,
        handler: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<Value>>> {
        let reg = json!({
            "no": NO_ANA,
            "chave_publica": "kpub-fila-troca",
            "impressao_digital": util::sha256_hex(NO_ANA.as_bytes()),
            "dono": ANA,
            "autorizados": [],
            "estado": "ativo",
            "maquina": format!("maq-{NO_ANA}"),
            "usuario": "ana",
            "criado_em": util::agora(),
        });
        self.srv.banco.gravar(NOS, NO_ANA, &reg).unwrap();
        servico::agentes_contas::garantir_no_em_nos_usuarios_so(&self.srv, NO_ANA)
            .await
            .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (ftx, frx) = watch::channel(false);
        let con = Arc::new(Conexao {
            no: NO_ANA.to_owned(),
            geracao: 1,
            saida: tx,
            pendentes: Default::default(),
            fechada: frx,
            compativel: true,
        });
        travar(&self.srv.conexoes).insert(NO_ANA.to_owned(), con.clone());
        let cmds = Arc::new(Mutex::new(Vec::<Value>::new()));
        let cmds_bg = Arc::clone(&cmds);
        tokio::spawn(async move {
            let _manter = ftx;
            while let Some(msg) = rx.recv().await {
                let Saida::Texto(txt) = msg else { continue };
                let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                cmds_bg.lock().unwrap().push(v.clone());
                let id = v["id"].as_str().unwrap_or_default().to_owned();
                let nome = v["nome"].as_str().unwrap_or_default();
                let resp = handler(nome, &v["dados"]);
                let mut env = json!({"v": 1, "tipo": "resposta", "id": id});
                if let Some(o) = resp.as_object() {
                    for (k, val) in o {
                        env[k.as_str()] = val.clone();
                    }
                }
                if let Some(pend) = travar(&con.pendentes).remove(&id) {
                    let _ = pend.resposta.send(env);
                }
            }
        });
        cmds
    }

    async fn inserir_conta(&self, conta_id: &str, provedor: &str, apelido: &str, perfil: &str) {
        let pool = self.nucleo.pool_nucleo();
        let agora = util::agora_unix();
        let hash = util::sha256_hex(format!("teste.conta\0{conta_id}").as_bytes());
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', ?2, ?3, 'login_assinatura', ?4, 'dono', 'ativa', 0, 'ativa', '', 'vigente', \
                     NULL, NULL, '', 'a•••@exemplo.com', ?2, 'titular_reauth', ?5, 'etag-12345678', ?6, ?6, ?6)",
        )
        .bind(conta_id)
        .bind(ANA)
        .bind(provedor)
        .bind(apelido)
        .bind(&hash)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'importado_pasta', 'pronto', ?4, ?5, ?5)",
        )
        .bind(conta_id)
        .bind(NO_ANA)
        .bind(perfil)
        .bind(ANA)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
        servico::agentes_contas::garantir_linhas_cota_da_conta(pool, conta_id)
            .await
            .unwrap();
    }

    async fn configurar_failover_claude_para_antigravity(&self, conta_cl: &str, conta_agy: &str) {
        let pool = self.nucleo.pool_nucleo();
        let agora = util::agora_unix();
        self.inserir_conta(conta_cl, "claude", "cl-a", "p-cl-a")
            .await;
        self.inserir_conta(conta_agy, "antigravity", "agy-1", "p-agy-1")
            .await;
        sqlx::query(
            "INSERT INTO agentes_fila_config \
             (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, \
              aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
             VALUES (?1, 1, 0, 0, 'renova_primeiro', 'v1', ?2, 'etag-fila-1234', ?2) \
             ON CONFLICT(pessoa) DO UPDATE SET troca_automatica = 1",
        )
        .bind(ANA)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT OR REPLACE INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) \
             VALUES (?1, ?2, 1, 1)",
        )
        .bind(ANA)
        .bind(conta_cl)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE agentes_contas_perfis SET estado_local = 'sem_login', motivo_local = 'sem_login' \
              WHERE conta_id = ?1 AND no_id = ?2",
        )
        .bind(conta_cl)
        .bind(NO_ANA)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE agentes_contas SET estado_tecnico = 'login_vencido', estado_conta = 'login_vencido' \
              WHERE conta_id = ?1",
        )
        .bind(conta_cl)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn semear_sessao_e_conversa(
        &self,
        sessao: &str,
        conta_cl: &str,
        parada: bool,
        parada_por: Option<&str>,
        itens_fila: Value,
    ) -> i64 {
        let pool = self.nucleo.pool_nucleo();
        let agora_ms = servico::nucleo::agora_ms();
        let mut fila = json!({ "parada": parada, "itens": itens_fila });
        if let Some(m) = parada_por {
            fila["parada_por"] = json!(m);
        }
        let dados = json!({
            "sessao": sessao,
            "no": NO_ANA,
            "dono_sessao": ANA,
            "pasta": self.pasta_trabalho,
            "area": "trabalho",
            "estado": "parada_no_limite",
            "motivo": "falta_login",
            "agente": "claude",
            "modelo": "opus",
            "perfil": "p-cl-a",
            "fila": fila,
        });
        self.srv.banco.gravar(SESSOES, sessao, &dados).unwrap();
        servico::agentes_contas::registrar_conta_da_conversa(
            &self.srv, sessao, ANA, NO_ANA, "claude", conta_cl, "padrao",
        )
        .await
        .unwrap();
        sqlx::query_scalar(
            "INSERT INTO conversas \
             (email, titulo, area, area_trabalho, estado, agente, sessao, cwd, orquestrada, situacao, espera, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'trabalho', 'trabalho', 'ativa', 'claude', ?3, ?4, 1, 'esperando', 'dúvida', ?5, ?5) RETURNING id",
        )
        .bind(ANA)
        .bind(format!("Conversa {sessao}"))
        .bind(sessao)
        .bind(&self.pasta_trabalho)
        .bind(agora_ms)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn semear_duvida_guardada(
        &self,
        conv: i64,
        sessao: &str,
        item_fila: Option<&str>,
        resposta: &str,
        quando_ms: i64,
    ) -> i64 {
        let resultado = match item_fila {
            Some(i) => format!("guardada: fila parada · item {i} · sessão {sessao}"),
            None => format!("guardada: fila parada · sessão {sessao}"),
        };
        sqlx::query_scalar(
            "INSERT INTO duvidas (email, conversa_id, pergunta, estado, resposta, resposta_via, \
             respondida_em, criado_em, mandando_em, resultado) \
             VALUES (?1, ?2, 'Posso seguir?', 'guardada', ?3, 'tela', ?4, ?4, ?4, ?5) RETURNING id",
        )
        .bind(ANA)
        .bind(conv)
        .bind(resposta)
        .bind(quando_ms)
        .bind(&resultado)
        .fetch_one(self.nucleo.pool_nucleo())
        .await
        .unwrap()
    }

    async fn duvida(&self, id: i64) -> (String, Option<i64>, String) {
        sqlx::query_as("SELECT estado, entregue_em, resultado FROM duvidas WHERE id = ?1")
            .bind(id)
            .fetch_one(self.nucleo.pool_nucleo())
            .await
            .unwrap()
    }

    async fn sessao_da_conversa(&self, conv: i64) -> String {
        sqlx::query_scalar("SELECT sessao FROM conversas WHERE id = ?1")
            .bind(conv)
            .fetch_one(self.nucleo.pool_nucleo())
            .await
            .unwrap()
    }

    fn copia(&self, sessao: &str) -> Value {
        self.srv
            .banco
            .ler::<Value>(SESSOES, sessao)
            .unwrap()
            .expect("cópia da sessão")
    }
}

/// 1. Troca automática (Claude -> Antigravity) leva os 4 itens da fila na ordem exata, com a
///    origem de cada um (`pessoa`, `colega`, `rotina`, `aplicativo`), e fecha a dúvida guardada
///    cuja resposta seguiu na abertura.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn troca_automatica_com_fila_leva_quatro_origens_na_ordem_e_fecha_duvida_guardada() {
    let amb = Amb::novo(200_000).await;
    let seq = AtomicU64::new(0);
    let cmds = amb
        .ligar_no(move |nome, dados| match nome {
            "sessao.abrir" => {
                let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                json!({
                    "ok": true,
                    "resultado": {
                        "sessao": format!("s-agy-auto-{n}"),
                        "estado": "livre",
                        "agente": dados["agente"],
                        "perfil": dados["perfil"]
                    }
                })
            }
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;
    amb.configurar_failover_claude_para_antigravity("ct_fa_cl", "ct_fa_agy")
        .await;

    // Itens com `posicao` fora da ordem do array: a troca tem de respeitar a ordem da fila.
    let itens = json!([
        {
            "item": "i-col-2",
            "posicao": 2,
            "origem": "colega",
            "texto": "[MENSAGEM #106351 de @dev-nota] Conferido no banco."
        },
        {
            "item": "i-pes-1",
            "posicao": 1,
            "origem": "pessoa",
            "texto": "Resposta à dúvida #102833: Pode subir só o site\n[orquestrador · dúvida #102833]"
        },
        {
            "item": "i-app-4",
            "posicao": 4,
            "origem": "aplicativo",
            "texto": "Aviso do aplicativo sobre a fila."
        },
        {
            "item": "i-rot-3",
            "posicao": 3,
            "origem": "rotina",
            "texto": "Conferir latência 1 h depois.\n[orquestrador · agendado #551 · do agente]"
        }
    ]);
    let conv = amb
        .semear_sessao_e_conversa("s-orig-auto", "ct_fa_cl", true, Some("queda"), itens)
        .await;
    let agora_ms = servico::nucleo::agora_ms();
    let duv = amb
        .semear_duvida_guardada(
            conv,
            "s-orig-auto",
            Some("i-pes-1"),
            "Pode subir só o site",
            agora_ms,
        )
        .await;

    let _ = servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;

    let aberta = cmds
        .lock()
        .unwrap()
        .iter()
        .find(|c| c["nome"] == "sessao.abrir")
        .cloned()
        .expect("sessao.abrir no Antigravity");
    assert_eq!(aberta["dados"]["agente"], "antigravity");
    let texto = aberta["dados"]["primeiro_pedido"]["texto"]
        .as_str()
        .expect("texto de abertura");

    let p1 = texto
        .find("Fila 1/4 · origem: pessoa")
        .expect("item 1 pessoa");
    let p2 = texto
        .find("Fila 2/4 · origem: colega (não é palavra de uma pessoa)")
        .expect("item 2 colega");
    let p3 = texto
        .find("Fila 3/4 · origem: rotina (não é palavra de uma pessoa)")
        .expect("item 3 rotina");
    let p4 = texto
        .find("Fila 4/4 · origem: aplicativo (não é palavra de uma pessoa)")
        .expect("item 4 aplicativo");
    assert!(
        p1 < p2 && p2 < p3 && p3 < p4,
        "ordem da fila trocada:\n{texto}"
    );
    assert!(texto.contains("Pode subir só o site"), "{texto}");
    assert!(texto.contains("[MENSAGEM #106351 de @dev-nota]"), "{texto}");
    assert!(texto.contains("Conferir latência 1 h depois."), "{texto}");
    assert!(
        texto.contains("Aviso do aplicativo sobre a fila."),
        "{texto}"
    );

    let nova = amb.sessao_da_conversa(conv).await;
    assert_eq!(nova, "s-agy-auto-1");
    let copia_ant = amb.copia("s-orig-auto");
    assert_eq!(copia_ant["substituida_por"], "s-agy-auto-1");
    assert_eq!(copia_ant["estado"], "fechada");
    assert_eq!(copia_ant["fila_levada_na_troca"]["todos"], true);

    let (est, ent_em, res) = amb.duvida(duv).await;
    assert_eq!(
        est, "entregue",
        "dúvida levada na abertura tinha de fechar: res={res}"
    );
    assert!(ent_em.is_some());
    assert!(res.is_empty(), "{res}");
}

/// 2. No `Soltar` pedido por alguém (`POST /api/v1/sessoes/{s}/fila/soltar`) em sessão parada de
///    propósito no limite: troca de agente levando os 3 itens da fila na ordem com as origens,
///    fecha a dúvida guardada, devolve `substituida_por` e não manda `fila.soltar` à sessão morta.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn soltar_pedido_troca_de_agente_leva_fila_fecha_duvida_e_nao_solta_sessao_fechada() {
    let amb = Amb::novo(200_000).await;
    let seq = AtomicU64::new(0);
    let cmds = amb
        .ligar_no(move |nome, dados| match nome {
            "sessao.abrir" => {
                let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                json!({
                    "ok": true,
                    "resultado": {
                        "sessao": format!("s-agy-soltar-{n}"),
                        "estado": "livre",
                        "agente": dados["agente"],
                        "perfil": dados["perfil"]
                    }
                })
            }
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;
    amb.configurar_failover_claude_para_antigravity("ct_fs_cl", "ct_fs_agy")
        .await;

    let itens = json!([
        { "item": "i-s1", "posicao": 1, "origem": "pessoa", "texto": "Resposta à dúvida #102853: Sim" },
        { "item": "i-s2", "posicao": 2, "origem": "colega", "texto": "[REPASSE #106432] Parte do Bot" },
        { "item": "i-s3", "posicao": 3, "origem": "rotina", "texto": "Rotina agendada pendente" }
    ]);
    let conv = amb
        .semear_sessao_e_conversa("s-soltar-cross", "ct_fs_cl", true, Some("pessoa"), itens)
        .await;
    let duv = amb
        .semear_duvida_guardada(
            conv,
            "s-soltar-cross",
            Some("i-s1"),
            "Sim",
            servico::nucleo::agora_ms(),
        )
        .await;

    // Sozinha, a varredura respeita a parada de propósito (P-2).
    let _ = servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;
    assert_eq!(amb.sessao_da_conversa(conv).await, "s-soltar-cross");
    assert_eq!(amb.duvida(duv).await.0, "guardada");

    cmds.lock().unwrap().clear();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-soltar-cross/fila/soltar",
        TOK_ANA,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let j = r.json();
    assert_eq!(j["resultado"]["failover"], true, "{j}");
    assert_eq!(j["resultado"]["retomou"], true, "{j}");
    assert_eq!(j["resultado"]["substituida_por"], "s-agy-soltar-1", "{j}");

    let lista = cmds.lock().unwrap().clone();
    assert!(
        !lista
            .iter()
            .any(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "s-soltar-cross"),
        "não se manda fila.soltar à sessão antiga fechada: {lista:?}"
    );
    let aberta = lista
        .iter()
        .find(|c| c["nome"] == "sessao.abrir")
        .expect("sessao.abrir");
    let texto = aberta["dados"]["primeiro_pedido"]["texto"]
        .as_str()
        .unwrap();
    let p1 = texto.find("Fila 1/3 · origem: pessoa").unwrap();
    let p2 = texto
        .find("Fila 2/3 · origem: colega (não é palavra de uma pessoa)")
        .unwrap();
    let p3 = texto
        .find("Fila 3/3 · origem: rotina (não é palavra de uma pessoa)")
        .unwrap();
    assert!(p1 < p2 && p2 < p3, "{texto}");
    assert!(texto.contains("[REPASSE #106432] Parte do Bot"), "{texto}");
    assert_eq!(amb.duvida(duv).await.0, "entregue");
}

/// 3. Quando itens da fila não cabem no limite de bytes: a abertura cabe no teto, o texto avisa o
///    que não coube citando o número da mensagem e o `item`, e a dúvida guardada cuja resposta
///    não coube volta a `respondida` e é entregue na sessão nova (onde vira `guardada` na nova se
///    a fila dela estiver parada — nunca presa na sessão antiga fechada).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fila_que_nao_cabe_avisa_numero_da_mensagem_e_reentrega_duvida_na_sessao_nova() {
    let teto = 2_400usize;
    let amb = Amb::novo(teto).await;
    let seq = AtomicU64::new(0);
    let cmds = amb
        .ligar_no(move |nome, dados| match nome {
            "sessao.abrir" => {
                let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                json!({
                    "ok": true,
                    "resultado": {
                        "sessao": format!("s-agy-corte-{n}"),
                        "estado": "livre",
                        "agente": dados["agente"],
                        "perfil": dados["perfil"]
                    }
                })
            }
            "sessao.enviar" => json!({
                "ok": true,
                "resultado": {
                    "situacao": "na_fila",
                    "item": "i-nova-guardada",
                    "posicao": 1,
                    "motivo_espera": "parada"
                }
            }),
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;
    amb.configurar_failover_claude_para_antigravity("ct_fc_cl", "ct_fc_agy")
        .await;

    let r_cfg = pedir(
        amb.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"entrega_servidor":true}"#),
    )
    .await;
    assert_eq!(r_cfg.status, 200, "{}", r_cfg.texto());

    let itens = json!([
        {
            "item": "i-curto-1",
            "posicao": 1,
            "origem": "pessoa",
            "texto": "Mensagem curta que cabe."
        },
        {
            "item": "i-gig-2",
            "posicao": 2,
            "origem": "colega",
            "texto": format!("[MENSAGEM #106351 de @dev-nota] {}", "A".repeat(2_600))
        },
        {
            "item": "i-duv-3",
            "posicao": 3,
            "origem": "pessoa",
            "texto": format!(
                "Resposta à dúvida #102833: {}\n[orquestrador · dúvida #102833]",
                "B".repeat(2_600)
            )
        }
    ]);
    let conv = amb
        .semear_sessao_e_conversa("s-corte-old", "ct_fc_cl", true, Some("queda"), itens)
        .await;
    let agora_ms = servico::nucleo::agora_ms();
    let duv = amb
        .semear_duvida_guardada(
            conv,
            "s-corte-old",
            Some("i-duv-3"),
            "Liberar a saída",
            agora_ms,
        )
        .await;

    let _ = servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;

    let aberta = cmds
        .lock()
        .unwrap()
        .iter()
        .find(|c| c["nome"] == "sessao.abrir")
        .cloned()
        .expect("a abertura cabe no teto e não devolve 413");
    let texto = aberta["dados"]["primeiro_pedido"]["texto"]
        .as_str()
        .unwrap();
    assert!(
        texto.len() <= teto,
        "texto de abertura passou do teto ({} > {teto}):\n{texto}",
        texto.len()
    );
    assert!(texto.contains("Mensagem curta que cabe."), "{texto}");
    assert!(
        texto.contains("Mensagens da fila que não couberam"),
        "faltou o aviso do que não coube:\n{texto}"
    );
    assert!(
        texto.contains("mensagem #106351") && texto.contains("i-gig-2"),
        "faltou o número e o item da mensagem 2:\n{texto}"
    );
    assert!(
        texto.contains("dúvida #102833") && texto.contains("i-duv-3"),
        "faltou o número e o item da mensagem 3:\n{texto}"
    );

    // Como o item `i-duv-3` não coube, a dúvida não mente `entregue` nem fica presa na antiga:
    // voltou a `respondida` para o passo entregar na sessão nova.
    let (est_apos_troca, _, _) = amb.duvida(duv).await;
    assert_eq!(est_apos_troca, "respondida");

    // No passo seguinte, com a fila da sessão nova parada, a dúvida volta a `guardada`, agora na
    // sessão nova (`s-agy-corte-1`), nunca presa na antiga fechada.
    let rel: RelatorioPasso = executar_passo_com_entrega(&amb.nucleo, agora_ms + MIN, None).await;
    assert_eq!(rel.caixa_duvidas_guardadas, 1, "erros={:?}", rel.erros);
    let (est_final, _, res_final) = amb.duvida(duv).await;
    assert_eq!(est_final, "guardada");
    assert!(
        res_final.contains("s-agy-corte-1") && !res_final.contains("s-corte-old"),
        "a dúvida tinha de estar guardada na sessão nova: {res_final}"
    );
}

/// 4. Rede de segurança no passo (`reconciliar_duvidas_guardadas`): dúvida `guardada` em sessão
///    fechada e substituída (`substituida_por`) fecha como `entregue` quando `fila_levada_na_troca`
///    confirma o item, ou volta a `respondida` e é entregue na nova sessão quando não confirma;
///    sessão fechada SEM `substituida_por` continua intocada (P-2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passo_reconcilia_duvida_guardada_em_sessao_substituida_sem_quebrar_p2() {
    let amb = Amb::novo(200_000).await;
    let _cmds = amb
        .ligar_no(|nome, _| match nome {
            "sessao.enviar" => json!({
                "ok": true,
                "resultado": { "situacao": "entregue_agora", "item": "i-reentregue", "turno": "t-1" }
            }),
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;
    let r_cfg = pedir(
        amb.porta,
        "POST",
        "/api/orq/configurar",
        TOK_ANA,
        Some(r#"{"entrega_servidor":true}"#),
    )
    .await;
    assert_eq!(r_cfg.status, 200, "{}", r_cfg.texto());
    amb.inserir_conta("ct_rec_agy", "antigravity", "agy-rec", "p-agy-rec")
        .await;

    let agora_ms = servico::nucleo::agora_ms();
    let pool = amb.nucleo.pool_nucleo();

    // Caso A: sessão antiga fechada com `substituida_por = s-nova-a` e `fila_levada_na_troca`
    // incluindo `i-lev-a` -> reconcilia direto para `entregue`.
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-ant-a",
            &json!({
                "sessao": "s-ant-a",
                "no": NO_ANA,
                "dono_sessao": ANA,
                "estado": "fechada",
                "substituida_por": "s-nova-a",
                "fila_levada_na_troca": { "itens": ["i-lev-a"], "omitidos": [], "todos": true }
            }),
        )
        .unwrap();
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-nova-a",
            &json!({
                "sessao": "s-nova-a",
                "no": NO_ANA,
                "dono_sessao": ANA,
                "pasta": amb.pasta_trabalho,
                "area": "trabalho",
                "agente": "antigravity",
                "estado": "livre",
                "fila": { "parada": false, "itens": [] }
            }),
        )
        .unwrap();
    let conv_a: i64 = sqlx::query_scalar(
        "INSERT INTO conversas \
         (email, titulo, area, area_trabalho, estado, agente, sessao, cwd, orquestrada, situacao, criado_em, atualizado_em) \
         VALUES (?1, 'Conv A', 'trabalho', 'trabalho', 'ativa', 'antigravity', 's-nova-a', ?2, 1, 'trabalhando', ?3, ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(&amb.pasta_trabalho)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();
    let duv_a = amb
        .semear_duvida_guardada(conv_a, "s-ant-a", Some("i-lev-a"), "Ok A", agora_ms)
        .await;

    // Caso B: sessão antiga fechada com `substituida_por = s-nova-b`, SEM `fila_levada_na_troca`
    // -> passo 1 volta para `respondida`, passo 2 entrega na `s-nova-b` (`entregue`).
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-ant-b",
            &json!({
                "sessao": "s-ant-b",
                "no": NO_ANA,
                "dono_sessao": ANA,
                "estado": "fechada",
                "substituida_por": "s-nova-b"
            }),
        )
        .unwrap();
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-nova-b",
            &json!({
                "sessao": "s-nova-b",
                "no": NO_ANA,
                "dono_sessao": ANA,
                "pasta": amb.pasta_trabalho,
                "area": "trabalho",
                "agente": "antigravity",
                "estado": "livre",
                "fila": { "parada": false, "itens": [] }
            }),
        )
        .unwrap();
    servico::agentes_contas::registrar_conta_da_conversa(
        &amb.srv,
        "s-nova-b",
        ANA,
        NO_ANA,
        "antigravity",
        "ct_rec_agy",
        "contingencia",
    )
    .await
    .unwrap();
    let conv_b: i64 = sqlx::query_scalar(
        "INSERT INTO conversas \
         (email, titulo, area, area_trabalho, estado, agente, sessao, cwd, orquestrada, situacao, criado_em, atualizado_em) \
         VALUES (?1, 'Conv B', 'trabalho', 'trabalho', 'ativa', 'antigravity', 's-nova-b', ?2, 1, 'esperando', ?3, ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(&amb.pasta_trabalho)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();
    let duv_b = amb
        .semear_duvida_guardada(conv_b, "s-ant-b", Some("i-perdido-b"), "Ok B", agora_ms)
        .await;

    // Caso C (controle P-2): sessão fechada SEM `substituida_por` -> continua `guardada`.
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-ant-c",
            &json!({
                "sessao": "s-ant-c",
                "no": NO_ANA,
                "dono_sessao": ANA,
                "estado": "fechada"
            }),
        )
        .unwrap();
    let conv_c: i64 = sqlx::query_scalar(
        "INSERT INTO conversas \
         (email, titulo, area, area_trabalho, estado, agente, sessao, cwd, orquestrada, situacao, criado_em, atualizado_em) \
         VALUES (?1, 'Conv C', 'trabalho', 'trabalho', 'ativa', 'antigravity', 's-nova-c', ?2, 1, 'esperando', ?3, ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(&amb.pasta_trabalho)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();
    let duv_c = amb
        .semear_duvida_guardada(conv_c, "s-ant-c", Some("i-c"), "Ok C", agora_ms)
        .await;

    // Passo 1: reconcilia A (`entregue`), reabre B (`respondida`), deixa C (`guardada`).
    let rel1 = executar_passo_com_entrega(&amb.nucleo, agora_ms + MIN, None).await;
    assert_eq!(
        rel1.caixa_duvidas_reconciliadas, 2,
        "erros={:?}",
        rel1.erros
    );
    assert_eq!(amb.duvida(duv_a).await.0, "entregue");
    assert_eq!(amb.duvida(duv_b).await.0, "respondida");
    assert_eq!(amb.duvida(duv_c).await.0, "guardada");

    // Passo 2: entrega B na sessão nova `s-nova-b`.
    let rel2 = executar_passo_com_entrega(&amb.nucleo, agora_ms + 2 * MIN, None).await;
    assert_eq!(rel2.caixa_duvidas_entregues, 1, "erros={:?}", rel2.erros);
    assert_eq!(amb.duvida(duv_b).await.0, "entregue");
    assert_eq!(amb.duvida(duv_c).await.0, "guardada");
}

/// 5. Em `comando_fila` (`POST /api/v1/sessoes/{s}/fila/soltar`), quando o failover troca de
///    conta no MESMO agente (sessão NÃO substituída) e o `fila.soltar` pedido pela pessoa falha no
///    nó, o servidor devolve o erro real em vez de responder `200 ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn comando_fila_soltar_em_troca_mesmo_agente_devolve_erro_real_do_no() {
    let amb = Amb::novo(200_000).await;
    let _cmds = amb
        .ligar_no(|nome, dados| match nome {
            "sessao.trocar_perfil" => json!({ "ok": true, "resultado": { "ok": true } }),
            "fila.soltar" if dados.get("automatico") == Some(&json!(true)) => {
                json!({ "ok": true, "resultado": { "situacao": "parada" } })
            }
            "fila.soltar" => json!({
                "ok": false,
                "erro": {
                    "codigo": "agente.morreu",
                    "mensagem": "Agente caiu ao soltar a fila.",
                    "pode_repetir": true
                }
            }),
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;

    let pool = amb.nucleo.pool_nucleo();
    let agora = util::agora_unix();
    amb.inserir_conta("ct_ma_01", "claude", "cl-a", "p-ma-a")
        .await;
    amb.inserir_conta("ct_ma_02", "claude", "cl-b", "p-ma-b")
        .await;
    sqlx::query(
        "INSERT INTO agentes_fila_config \
         (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, \
          aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
         VALUES (?1, 1, 0, 0, 'renova_primeiro', 'v1', ?2, 'etag-ma-1234', ?2)",
    )
    .bind(ANA)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    for (pos, cid) in [(1i64, "ct_ma_01"), (2, "ct_ma_02")] {
        sqlx::query(
            "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra) VALUES (?1, ?2, ?3, 1)",
        )
        .bind(ANA)
        .bind(cid)
        .bind(pos)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "UPDATE agentes_contas_perfis SET estado_local = 'sem_login', motivo_local = 'sem_login' \
          WHERE conta_id = 'ct_ma_01' AND no_id = ?1",
    )
    .bind(NO_ANA)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agentes_contas SET estado_tecnico = 'login_vencido', estado_conta = 'login_vencido' \
          WHERE conta_id = 'ct_ma_01'",
    )
    .execute(pool)
    .await
    .unwrap();

    let _conv = amb
        .semear_sessao_e_conversa(
            "s-mesmo-ag",
            "ct_ma_01",
            true,
            Some("pessoa"),
            json!([{ "item": "i-m1", "posicao": 1, "origem": "pessoa", "texto": "Oi" }]),
        )
        .await;

    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes/s-mesmo-ag/fila/soltar",
        TOK_ANA,
        None,
    )
    .await;
    assert_ne!(
        r.status,
        200,
        "sem substituição de sessão, erro do nó no fila.soltar não pode virar 200 ok: {}",
        r.texto()
    );
    assert_eq!(r.json()["ok"], false, "{}", r.texto());
    assert_eq!(r.json()["erro"]["codigo"], "agente.morreu", "{}", r.texto());
}

/// 5. Chat interrompido por reinício do motor (`sessao.interrompida_por_reinicio`) continua sozinho:
///    - com fila vazia (inclusive sessão avulsa sem `agentes_contas` nem `conversas`), solta a fila
///      com `automatico: true` e manda `sessao.enviar` (`origem: "aplicativo"`, chave determinística)
///      pedindo para continuar de onde parou;
///    - com item já na fila (`itens: 1`), só solta a fila e não manda `sessao.enviar` duplicado;
///    - o evento `erro` com `sessao.interrompida_por_reinicio` acorda imediatamente `acordar_esperas`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retomada_automatica_apos_reinicio_do_motor_solta_fila_ou_continua_chat_sozinho() {
    let amb = Amb::novo(200_000).await;
    let cmds = amb
        .ligar_no(move |nome, dados| match nome {
            "fila.soltar" => {
                let sid = dados["sessao"].as_str().unwrap_or("");
                let itens = if sid == "s-reinicio-fila" { 1 } else { 0 };
                json!({ "ok": true, "resultado": { "situacao": "andando", "itens": itens } })
            }
            "sessao.enviar" => {
                json!({ "ok": true, "resultado": { "situacao": "iniciado", "turno": "t-ret-1" } })
            }
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;

    // 1) Evento `erro` (`sessao.interrompida_por_reinicio`) acorda o agendador na hora.
    let acordou = amb.srv.agentes.acordar_esperas.notified();
    tokio::pin!(acordou);
    acordou.as_mut().enable();
    servico::agentes_limites::ao_evento_erro(
        &amb.srv,
        NO_ANA,
        &json!({
            "nome": "erro",
            "sessao": "s-reinicio-vazia",
            "dados": {
                "codigo": "sessao.interrompida_por_reinicio",
                "mensagem": "O motor reiniciou com um turno aberto. Retome com fila.soltar ou sessao.enviar.",
                "pode_repetir": true
            }
        }),
    )
    .await;
    tokio::time::timeout(Duration::from_millis(200), acordou)
        .await
        .expect("ao_evento_erro deve acordar acordar_esperas");

    // 2) Sessão avulsa (sem `conversas` e sem `agentes_contas`) com fila vazia.
    let s_vazia = json!({
        "sessao": "s-reinicio-vazia",
        "no": NO_ANA,
        "dono_sessao": ANA,
        "pasta": amb.pasta_trabalho,
        "area": "trabalho",
        "estado": "erro",
        "interrompida": true,
        "agente": "claude",
        "perfil": "perfil-local",
        "ultimo_evento_id": 42,
        "fila": { "parada": true, "parada_por": "queda", "itens": [] },
        "ultimo_erro": {
            "codigo": "sessao.interrompida_por_reinicio",
            "mensagem": "O motor reiniciou com um turno aberto. Retome com fila.soltar ou sessao.enviar.",
            "pode_repetir": true
        }
    });
    amb.srv
        .banco
        .gravar(SESSOES, "s-reinicio-vazia", &s_vazia)
        .unwrap();

    // 3) Sessão com 1 item já esperando na fila.
    let s_fila = json!({
        "sessao": "s-reinicio-fila",
        "no": NO_ANA,
        "dono_sessao": ANA,
        "pasta": amb.pasta_trabalho,
        "area": "trabalho",
        "estado": "erro",
        "interrompida": true,
        "agente": "claude",
        "perfil": "perfil-local",
        "ultimo_evento_id": 43,
        "fila": {
            "parada": true,
            "parada_por": "queda",
            "itens": [{ "item": "i-1", "posicao": 1, "origem": "pessoa", "texto": "Passo 2" }]
        },
        "ultimo_erro": {
            "codigo": "sessao.interrompida_por_reinicio",
            "mensagem": "O motor reiniciou com um turno aberto. Retome com fila.soltar ou sessao.enviar.",
            "pode_repetir": true
        }
    });
    amb.srv
        .banco
        .gravar(SESSOES, "s-reinicio-fila", &s_fila)
        .unwrap();

    let (recuperadas, _, _) =
        servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;
    assert_eq!(recuperadas, 2);

    let lista = cmds.lock().unwrap().clone();
    let soltar_vazia = lista
        .iter()
        .find(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "s-reinicio-vazia")
        .expect("fila.soltar para s-reinicio-vazia");
    assert_eq!(soltar_vazia["dados"]["automatico"], true);

    let enviar_vazia = lista
        .iter()
        .find(|c| c["nome"] == "sessao.enviar" && c["dados"]["sessao"] == "s-reinicio-vazia")
        .expect("sessao.enviar de continuação para s-reinicio-vazia");
    assert_eq!(enviar_vazia["dados"]["origem"], "aplicativo");
    assert!(
        enviar_vazia["dados"]["texto"]
            .as_str()
            .unwrap_or("")
            .contains("O motor reiniciou"),
        "{enviar_vazia}"
    );
    assert!(
        enviar_vazia["chave"]
            .as_str()
            .is_some_and(|k| k.starts_with("reinicio-")),
        "chave determinística ausente: {enviar_vazia}"
    );

    assert!(
        lista
            .iter()
            .any(|c| c["nome"] == "fila.soltar" && c["dados"]["sessao"] == "s-reinicio-fila")
    );
    assert!(
        !lista
            .iter()
            .any(|c| c["nome"] == "sessao.enviar" && c["dados"]["sessao"] == "s-reinicio-fila"),
        "com item já na fila, não deve mandar sessao.enviar extra: {lista:?}"
    );
}

/// 6. Guardas de segurança da retomada após reinício do motor:
///    - nunca solta parada de propósito (`parada_por = "pessoa"`);
///    - ignora sessão antiga (> 30 min);
///    - respeita conversa parada manualmente (`situacao = 'parou'`) ou com dúvida aberta;
///    - aplica janela anti-laço de 3 tentativas em 30 min (não zera na reconexão do nó, só em
///      `limpar_tentadas_parada` após turno concluído).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retomada_automatica_apos_reinicio_respeita_guardas_e_anti_laco() {
    let amb = Amb::novo(200_000).await;
    let cmds = amb
        .ligar_no(move |nome, _dados| match nome {
            "fila.soltar" => {
                json!({ "ok": true, "resultado": { "situacao": "andando", "itens": 0 } })
            }
            "sessao.enviar" => {
                json!({ "ok": true, "resultado": { "situacao": "iniciado", "turno": "t-ok" } })
            }
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;

    let pool = amb.nucleo.pool_nucleo();
    let agora_s = util::agora_unix();
    let agora_ms = servico::nucleo::agora_ms();

    let montar = |sid: &str, parada_por: &str| {
        json!({
            "sessao": sid,
            "no": NO_ANA,
            "dono_sessao": ANA,
            "pasta": amb.pasta_trabalho,
            "area": "trabalho",
            "estado": "erro",
            "interrompida": true,
            "agente": "claude",
            "perfil": "perfil-local",
            "ultimo_evento_id": 99,
            "fila": { "parada": true, "parada_por": parada_por, "itens": [] },
            "ultimo_erro": {
                "codigo": "sessao.interrompida_por_reinicio",
                "mensagem": "O motor reiniciou com um turno aberto.",
                "pode_repetir": true
            }
        })
    };

    // a) Parada de propósito pela pessoa -> não retoma.
    amb.srv
        .banco
        .gravar(SESSOES, "s-rein-pessoa", &montar("s-rein-pessoa", "pessoa"))
        .unwrap();

    // b) Sessão histórica antiga (2 h atrás) -> não retoma.
    amb.srv
        .banco
        .gravar(SESSOES, "s-rein-antiga", &montar("s-rein-antiga", "queda"))
        .unwrap();
    sqlx::query("UPDATE servico_sessoes SET atualizado_em = ?1 WHERE sessao_id = 's-rein-antiga'")
        .bind(agora_s - 7_200)
        .execute(pool)
        .await
        .unwrap();

    // c) Conversa parada manualmente (`situacao = 'parou'`) -> não retoma.
    amb.srv
        .banco
        .gravar(SESSOES, "s-rein-parou", &montar("s-rein-parou", "queda"))
        .unwrap();
    sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, criado_em, atualizado_em, cwd) \
         VALUES (?1, 'claude', 's-rein-parou', 'Parada', 'trabalho', 'parou', 'ativa', ?2, ?2, ?3)",
    )
    .bind(ANA)
    .bind(agora_ms)
    .bind(&amb.pasta_trabalho)
    .execute(pool)
    .await
    .unwrap();

    // d) Conversa com dúvida aberta esperando resposta humana -> não retoma.
    amb.srv
        .banco
        .gravar(SESSOES, "s-rein-duv", &montar("s-rein-duv", "queda"))
        .unwrap();
    let conv_duv: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, criado_em, atualizado_em, cwd) \
         VALUES (?1, 'claude', 's-rein-duv', 'Dúvida', 'trabalho', 'esperando', 'ativa', ?2, ?2, ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(agora_ms)
    .bind(&amb.pasta_trabalho)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, pergunta, estado, criado_em) \
         VALUES (?1, ?2, 'Confirma?', 'aberta', ?3)",
    )
    .bind(ANA)
    .bind(conv_duv)
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    let (rec_bloqueadas, _, _) =
        servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;
    assert_eq!(rec_bloqueadas, 0);
    assert!(
        cmds.lock().unwrap().is_empty(),
        "{:?}",
        cmds.lock().unwrap()
    );

    // e) Anti-laço: 3 tentativas registradas sobrevivem a `limpar_recuperacao_paradas()` (reconexão),
    // bloqueando a 4ª; `limpar_tentadas_parada` (turno.fim) zera e libera de novo.
    amb.srv
        .banco
        .gravar(SESSOES, "s-rein-laco", &montar("s-rein-laco", "queda"))
        .unwrap();
    for _ in 0..3 {
        let _ = amb.srv.agentes.registrar_retomada_reinicio("s-rein-laco");
    }
    amb.srv.agentes.limpar_recuperacao_paradas();
    assert_eq!(
        amb.srv.agentes.estado_retomada_reinicio("s-rein-laco"),
        servico::agentes_contas::EstadoRetomadaReinicio::Esgotada
    );
    let (rec_esg, _, _) =
        servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;
    assert_eq!(rec_esg, 0);
    assert!(cmds.lock().unwrap().is_empty());

    amb.srv.agentes.limpar_tentadas_parada("s-rein-laco");
    assert_eq!(
        amb.srv.agentes.estado_retomada_reinicio("s-rein-laco"),
        servico::agentes_contas::EstadoRetomadaReinicio::Pronta
    );
    let (rec_pos_limpar, _, _) =
        servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;
    assert_eq!(rec_pos_limpar, 1);
    assert!(
        cmds.lock()
            .unwrap()
            .iter()
            .any(|c| c["nome"] == "sessao.enviar" && c["dados"]["sessao"] == "s-rein-laco")
    );
}

/// 7. Regressão `#103378` / `#105729`: quando a fila para por queda (`parada_por = "queda"`) em
///    erro transitório (`agente.falhou_ao_iniciar` / `agente.morreu` / `perfil.partida_ocupada`)
///    com itens aguardando na fila, a varredura solta automaticamente via `fila.soltar`
///    (`automatico: true`) sem injetar texto sintético — e respeita `parada_por = "pessoa"`,
///    fila vazia e conversa parada/arquivada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recuperacao_automatica_solta_fila_parada_por_queda_com_itens_em_falha_transitoria() {
    let amb = Amb::novo(200_000).await;
    let cmds = amb
        .ligar_no(move |nome, _dados| match nome {
            "fila.soltar" => {
                json!({ "ok": true, "resultado": { "retomou": true, "itens": 2 } })
            }
            "sessao.enviar" => {
                json!({ "ok": true, "resultado": { "situacao": "iniciado", "turno": "t-extra" } })
            }
            _ => json!({ "ok": true, "resultado": { "ok": true } }),
        })
        .await;

    let pool = amb.nucleo.pool_nucleo();
    let agora_ms = servico::nucleo::agora_ms();

    let montar = |sid: &str, parada_por: &str, codigo_erro: &str, itens: Value| {
        json!({
            "sessao": sid,
            "no": NO_ANA,
            "dono_sessao": ANA,
            "pasta": amb.pasta_trabalho,
            "area": "trabalho",
            "estado": "erro",
            "agente": "claude",
            "perfil": "perfil-local",
            "ultimo_evento_id": 42,
            "fila": { "parada": true, "parada_por": parada_por, "itens": itens },
            "ultimo_erro": {
                "codigo": codigo_erro,
                "mensagem": "Falha transitória ao iniciar agente.",
                "pode_repetir": true
            }
        })
    };

    let dois_itens = json!([
        { "origem": "colega", "texto": "Retorno #105895" },
        { "origem": "colega", "texto": "Retorno #105896" }
    ]);

    // 1) Elegível: queda + agente.falhou_ao_iniciar + 2 itens -> deve soltar automaticamente.
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-queda-itens-ok",
            &montar("s-queda-itens-ok", "queda", "agente.falhou_ao_iniciar", dois_itens.clone()),
        )
        .unwrap();

    // 2) Não elegível: parada de propósito pela pessoa (`parada_por = "pessoa"`).
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-queda-pessoa",
            &montar("s-queda-pessoa", "pessoa", "agente.falhou_ao_iniciar", dois_itens.clone()),
        )
        .unwrap();

    // 3) Não elegível: fila vazia (`itens = []`) -> não fabrica prompt sintético.
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-queda-vazia",
            &montar("s-queda-vazia", "queda", "agente.morreu", json!([])),
        )
        .unwrap();

    // 4) Não elegível: conversa ligada está com `situacao = 'parou'`.
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-queda-conv-parou",
            &montar("s-queda-conv-parou", "queda", "agente.morreu", dois_itens),
        )
        .unwrap();
    sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, criado_em, atualizado_em, cwd) \
         VALUES (?1, 'claude', 's-queda-conv-parou', 'Parada', 'trabalho', 'parou', 'ativa', ?2, ?2, ?3)",
    )
    .bind(ANA)
    .bind(agora_ms)
    .bind(&amb.pasta_trabalho)
    .execute(pool)
    .await
    .unwrap();

    let (recuperadas, _, _) =
        servico::agentes_limites::recuperar_sessoes_paradas_no_limite(&amb.srv).await;
    assert_eq!(recuperadas, 1, "só s-queda-itens-ok deve ser solta automaticamente");

    let lista = cmds.lock().unwrap().clone();
    assert!(
        lista.iter().any(|c| {
            c["nome"] == "fila.soltar"
                && c["dados"]["sessao"] == "s-queda-itens-ok"
                && c["dados"]["automatico"] == true
        }),
        "esperava fila.soltar automatico para s-queda-itens-ok: {lista:?}"
    );
    assert!(
        !lista.iter().any(|c| c["nome"] == "sessao.enviar"),
        "não deve injetar sessao.enviar sintético: {lista:?}"
    );
    for bloqueada in ["s-queda-pessoa", "s-queda-vazia", "s-queda-conv-parou"] {
        assert!(
            !lista.iter().any(|c| c["dados"]["sessao"] == bloqueada),
            "{bloqueada} não podia receber comando: {lista:?}"
        );
    }
}
