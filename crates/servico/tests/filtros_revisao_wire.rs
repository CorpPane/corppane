//! Testes de integração ponta a ponta de Filtros de revisão (`/api/v1/config/filtros-revisao*`):
//!
//! 1. CRUD HTTP (`GET`, `PUT`, `POST /regras`, `POST /testar`), controle otimista `etag_base`,
//!    deduplicação idempotente, permissões de papel (`usuario`/`servico` -> 403) e trava Nível 3
//!    obrigatória apenas quando cria/altera regra com `permitir_privilegiado` ou `permitir_fora_da_pasta`.
//! 2. Fluxo SSH (`servidores_rotas::chamar_ferramenta`):
//!    - Bugfix: `acesso_livre_agentes` + perfil `operar` NÃO retém `sp24_*` em `servidor_executar`;
//!    - Filtro SSH dispensa `sp24_*` em servidor `producao` quando padrão casa;
//!    - Portão 2 (`sudo`, `rm -rf`, `/etc/`, etc.) segue retendo `sp24_*` com regra comum;
//!    - `comandos_negados_extra` continua retornando `403` mesmo com filtro ou `acesso_livre_agentes`.
//! 3. Fluxo Conector MCP (`ServicoConectores::usar_pelo_chat`):
//!    - Sem filtro em modo `aprovar`, ferramenta de escrita cria pedido `pendente`;
//!    - Com filtro `fluxo: conector` ativo, dispensa pedido pendente e tenta execução direta;
//!    - Em modo `leitura`, filtro nunca libera ferramenta de escrita (`403`).
//! 4. Fluxo Sessão local (`canal` -> `tentar_auto_aprovar_permissao_sessao`):
//!    - Evento `permissao.pedida` que casa regra `fluxo: sessao` despacha `permissao.responder`
//!      (`permitir_uma_vez`) automaticamente no canal do nó;
//!    - Pedido `fora_da_pasta: true` ou comando Portão 2 (`sudo ...`) sem flag correspondente
//!      NÃO é auto-aprovado e segue aguardando decisão humana.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_conectores::conectores::{ConversaConector, EntradaUsarConector, PessoaConector};
use nucleo_regras::regras::AreaDefinicao;
use nucleo_servidores::dominio::modelo::{
    Ambiente as AmbSsh, CadastroServidorInput, ModoTransporte, OrigemChave, PerfilAcesso,
    PermissaoFuncionario, VisibilidadePessoas,
};
use nucleo_servidores::dominio::repositorio::RepositorioServidoresSsh;
use serde_json::{Value, json};
use servico::banco::{NOS, PERMISSOES, SESSOES};
use servico::canal::No;
use servico::config::{Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::servidores_rotas::{ContextoAgente, chamar_ferramenta};
use servico::{Conexao, Saida, Srv, montar_app, projecao};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const ORIGEM_OK: &str = "https://tela.exemplo";
const TOKEN_ANA: &str = "tok-humano-ana-filtros-0123456789";
const TOKEN_BOB: &str = "tok-humano-bob-filtros-0123456789";
const TOKEN_SVC: &str = "tok-servico-bot-filtros-012345678";

struct Resp {
    status: u16,
    corpo: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }
    fn codigo(&self) -> String {
        self.json()["erro"]["codigo"]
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

async fn req(porta: u16, metodo: &str, caminho: &str, cab: &[(&str, &str)], corpo: &str) -> Resp {
    let mut txt = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        corpo.len()
    );
    if !corpo.is_empty() {
        txt.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in cab {
        txt.push_str(&format!("{k}: {v}\r\n"));
    }
    txt.push_str("\r\n");
    txt.push_str(corpo);
    let mut s = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    s.write_all(txt.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), s.read_to_end(&mut buf))
        .await
        .expect("resposta em 30 s")
        .unwrap();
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
    let mut cabs: HashMap<String, String> = HashMap::new();
    for l in linhas {
        if let Some((k, v)) = l.split_once(':') {
            cabs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let corpo = if cabs.get("transfer-encoding").map(String::as_str) == Some("chunked") {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Resp { status, corpo }
}

struct Ambiente {
    _dir: tempfile::TempDir,
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    porta: u16,
    parar: watch::Sender<bool>,
}

impl Drop for Ambiente {
    fn drop(&mut self) {
        let _ = self.parar.send(true);
    }
}

fn token(resumo_de: &str, pessoa: &str, papel: Papel, tipo: TipoAtor) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(resumo_de)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator: tipo,
        escopos: Vec::new(),
    }
}

fn bearer(t: &str) -> String {
    format!("Bearer {t}")
}

async fn subir() -> Ambiente {
    let dir = tempfile::tempdir().expect("tempdir");
    let pasta_srv = dir.path().join("srv");
    let pasta_n2 = dir.path().join("n2");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::create_dir_all(pasta_n2.join("areas").join("trabalho")).unwrap();
    let cfg_srv = Config {
        cadernos: Default::default(),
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
        token: vec![
            token(
                TOKEN_ANA,
                "ana@exemplo.com",
                Papel::Administrador,
                TipoAtor::Pessoa,
            ),
            token(
                TOKEN_BOB,
                "bob@exemplo.com",
                Papel::Usuario,
                TipoAtor::Pessoa,
            ),
            token(
                TOKEN_SVC,
                "ana@exemplo.com",
                Papel::Administrador,
                TipoAtor::Servico,
            ),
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
        gasto: Default::default(),
        distribuicao: Default::default(),
        permitir_token_pessoa_teste: true,
    };
    let srv = Srv::novo(cfg_srv).expect("criar Srv");
    let mut cfg_n2 = ConfigNucleoDominio::padrao(pasta_n2.clone());
    cfg_n2.areas = vec![AreaDefinicao {
        id: "trabalho".to_owned(),
        nome: "Trabalho".to_owned(),
        caminho: pasta_n2
            .join("areas")
            .join("trabalho")
            .to_string_lossy()
            .into_owned(),
        membros: Vec::new(),
    }];
    let nucleo: Arc<NucleoDominio> =
        NucleoDominio::abrir_com_bancos(cfg_n2, srv.banco.conjunto().clone(), &[], &[])
            .await
            .expect("abrir NucleoDominio");
    sqlx::query(
        "INSERT OR IGNORE INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, \
           origem_auth, senha_hash, criado_em, atualizado_em) VALUES \
         ('ana@exemplo.com', 'ana@exemplo.com', 'Ana', 'administrador', 'completo', 'ativa', \
           'local', '$argon2id$v=19$m=65536,t=3,p=1$salt$h1', 1700000000, 1700000000)",
    )
    .execute(srv.banco.pool_nucleo())
    .await
    .unwrap();
    let app = montar_app(Arc::clone(&srv), Some(Arc::clone(&nucleo)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = listener.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(listener).expect("ouvinte claro");
    let (parar_tx, mut parar_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>())
            .with_graceful_shutdown(async move {
                let _ = parar_rx.changed().await;
            })
            .await;
    });
    Ambiente {
        _dir: dir,
        srv,
        nucleo,
        porta,
        parar: parar_tx,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn filtros_http_crud_etag_nivel3_e_simulador() {
    let amb = subir().await;
    let auth_ana = bearer(TOKEN_ANA);
    let auth_bob = bearer(TOKEN_BOB);
    let auth_svc = bearer(TOKEN_SVC);

    // 1) GET inicial vazio: admin pode editar, usuário comum só lê.
    let g0 = req(
        amb.porta,
        "GET",
        "/api/v1/config/filtros-revisao",
        &[("Authorization", &auth_ana), ("Origin", ORIGEM_OK)],
        "",
    )
    .await;
    assert_eq!(g0.status, 200, "{:?}", g0.json());
    assert_eq!(g0.json()["pode_editar"], true);
    assert_eq!(g0.json()["regras"].as_array().unwrap().len(), 0);
    let etag0 = g0.json()["etag"].as_str().unwrap().to_owned();

    let g_bob = req(
        amb.porta,
        "GET",
        "/api/v1/config/filtros-revisao",
        &[("Authorization", &auth_bob), ("Origin", ORIGEM_OK)],
        "",
    )
    .await;
    assert_eq!(g_bob.status, 200);
    assert_eq!(g_bob.json()["pode_editar"], false);

    // 2) Não-admin e serviço não escrevem (403).
    let corpo_seguro = json!({
        "regra": {
            "nome": "Docker logs",
            "fluxo": "ssh",
            "operacoes": ["executar"],
            "modo": "prefixo",
            "padrao": "docker compose logs",
            "permitir_privilegiado": false
        }
    })
    .to_string();
    for tok in [&auth_bob, &auth_svc] {
        let r = req(
            amb.porta,
            "POST",
            "/api/v1/config/filtros-revisao/regras",
            &[
                ("Authorization", tok),
                ("Origin", ORIGEM_OK),
                ("X-Nucleo-Acao", "1"),
            ],
            &corpo_seguro,
        )
        .await;
        assert_eq!(r.status, 403, "esperava 403: {:?}", r.json());
    }

    // 3) POST /regras cria regra segura sem Nível 3 (201) e repete idempotente (200 criada=false).
    let c1 = req(
        amb.porta,
        "POST",
        "/api/v1/config/filtros-revisao/regras",
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &corpo_seguro,
    )
    .await;
    assert_eq!(c1.status, 201, "{:?}", c1.json());
    assert_eq!(c1.json()["criada"], true);
    let etag1 = c1.json()["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag0, etag1);

    let c2 = req(
        amb.porta,
        "POST",
        "/api/v1/config/filtros-revisao/regras",
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &corpo_seguro,
    )
    .await;
    assert_eq!(c2.status, 200, "{:?}", c2.json());
    assert_eq!(c2.json()["criada"], false);

    // 4) POST /regras com permitir_privilegiado=true SEM desafio N3 -> 403 auth.nivel3_obrigatorio.
    let corpo_priv = json!({
        "regra": {
            "nome": "Reiniciar app",
            "fluxo": "ssh",
            "operacoes": ["executar"],
            "modo": "prefixo",
            "padrao": "systemctl restart app",
            "permitir_privilegiado": true
        }
    })
    .to_string();
    let r_priv = req(
        amb.porta,
        "POST",
        "/api/v1/config/filtros-revisao/regras",
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &corpo_priv,
    )
    .await;
    assert_eq!(r_priv.status, 403, "{:?}", r_priv.json());
    assert_eq!(r_priv.codigo(), "auth.nivel3_obrigatorio");

    // 5) PUT com etag velho -> 409 filtro.etag_divergente.
    let r_etag = req(
        amb.porta,
        "PUT",
        "/api/v1/config/filtros-revisao",
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &json!({ "regras": [], "etag_base": etag0 }).to_string(),
    )
    .await;
    assert_eq!(r_etag.status, 409, "{:?}", r_etag.json());
    assert_eq!(r_etag.codigo(), "filtro.etag_divergente");

    // 6) Simulador /testar:
    //    - `docker compose logs web` -> dispensado (mas atenção: `docker compose` é Portão 2!)
    //    Vamos cadastrar `echo` e `git pull` para testar seguro vs Portão 2 vs composição oculta!
    let r_echo = req(
        amb.porta,
        "POST",
        "/api/v1/config/filtros-revisao/regras",
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &json!({
            "regra": {
                "nome": "Git pull",
                "fluxo": "ssh",
                "operacoes": ["executar"],
                "modo": "prefixo",
                "padrao": "git pull",
                "permitir_privilegiado": false
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(r_echo.status, 201, "{:?}", r_echo.json());

    // 6a) `git pull origin main` -> dispensado!
    let t1 = req(
        amb.porta,
        "POST",
        "/api/v1/config/filtros-revisao/testar",
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &json!({ "fluxo": "ssh", "operacao": "executar", "texto": "git pull origin main" })
            .to_string(),
    )
    .await;
    assert_eq!(t1.status, 200, "{:?}", t1.json());
    assert_eq!(t1.json()["dispensado"], true);
    assert_eq!(t1.json()["bloqueado_portao2"], false);

    // 6b) `git pull origin main && rm -rf /` -> bloqueado (composição oculta + Portão 2)!
    let t2 = req(
        amb.porta,
        "POST",
        "/api/v1/config/filtros-revisao/testar",
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &json!({ "fluxo": "ssh", "operacao": "executar", "texto": "git pull origin main && rm -rf /" })
            .to_string(),
    )
    .await;
    assert_eq!(t2.status, 200);
    assert_eq!(t2.json()["dispensado"], false);
    assert_eq!(t2.json()["privilegiado"], true);

    // 6c) `docker compose logs web` (regra comum sem permitir_privilegiado): `docker compose`
    //     aciona Portão 2 -> bloqueado_portao2=true!
    let t3 = req(
        amb.porta,
        "POST",
        "/api/v1/config/filtros-revisao/testar",
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &json!({ "fluxo": "ssh", "operacao": "executar", "texto": "docker compose logs web" })
            .to_string(),
    )
    .await;
    assert_eq!(t3.status, 200);
    assert_eq!(t3.json()["dispensado"], false);
    assert_eq!(t3.json()["bloqueado_portao2"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_bugfix_acesso_livre_e_filtro_revisao_respeitam_portao2_e_negados() {
    let amb = subir().await;
    let pool = amb.srv.banco.pool_nucleo();
    let repo = RepositorioServidoresSsh::novo(pool.clone(), amb.srv.banco.pool_eventos().clone());
    let agora = servico::util::agora_unix();

    // Cadastra chave dummy no cofre e dois servidores em produção (sem SSH real: quando dispensa
    // S-24, tenta conectar e falha com erro de rede/host_key — provando que NÃO foi retido em S-24!).
    sqlx::query(
        "INSERT INTO cofres_externos (id, nome, provedor, escopo, dono_pessoa, prioridade, \
           credencial_enc, estado, cofres_visiveis_json, criado_por, criado_em, atualizado_em, etag) \
         VALUES ('cof_t1', 'Cofre SSH', 'local_hkdf', 'restrito', NULL, 100, NULL, 'ativo', \
           '[]', 'ana@exemplo.com', ?1, ?1, 'etag_cof_t1') \
         ON CONFLICT(id) DO NOTHING",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chaves_cofre (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, \
           valor_enc, sufixo_mascarado, servico, finalidade, expira_em, criado_por, criado_em, \
           rotacionado_em, etag) \
         VALUES ('chv_t1', 'chave-teste', 'restrito', 'cof_t1', 'cof_t1', 'secreto_local', \
           'enc_v1_fixture', '****0001', 'ssh', 'chave_servidor_ssh', NULL, 'ana@exemplo.com', \
           ?1, ?1, 'etag_chv_t1')",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    // Servidor A: produção com `acesso-livre-agentes`
    let pub_teste = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDataForTest000000000000000000";
    let fp = "SHA256:1234567890123456789012345678901234567890123";
    repo.criar_servidor(
        &CadastroServidorInput {
            id: "srv_livre_01".to_owned(),
            slug: "vps-livre".to_owned(),
            nome: "VPS Livre".to_owned(),
            descricao: String::new(),
            ambiente: AmbSsh::Producao,
            transporte: ModoTransporte::Direto,
            host: "203.0.113.10".to_owned(),
            porta: 22,
            usuario_remoto: "deploy".to_owned(),
            usuario_restrito_ro: false,
            bastion_id: None,
            no_ponte_id: None,
            hostname_access: None,
            cf_access_token_cofre_id: None,
            permitir_destino_privado: false,
            permitir_loopback: false,
            origem_chave: OrigemChave::GeradaCofre,
            chave_cofre_id: "chv_t1".to_owned(),
            chave_publica_openssh: pub_teste.to_owned(),
            pasta_padrao: "/srv".to_owned(),
            pastas_permitidas: Vec::new(),
            tuneis_destinos_permitidos: Vec::new(),
            tags: vec!["acesso-livre-agentes".to_owned()],
            visibilidade_pessoas: VisibilidadePessoas::SomenteAdmin,
            intervalo_sonda_s: 0,
            impressao_digital_sha256: None,
            host_key_algoritmo: None,
        },
        "ana@exemplo.com",
        agora,
        false,
    )
    .await
    .unwrap();
    repo.confirmar_chave(
        "srv_livre_01",
        fp,
        fp,
        "ssh-ed25519",
        pub_teste,
        "ana@exemplo.com",
        false,
        false,
        agora + 1,
    )
    .await
    .unwrap();

    // Servidor B: produção normal (sem acesso livre), com funcionário 10 em `operar_com_aprovacao`
    // e `comandos_negados_extra = ["proibido_cmd"]`.
    repo.criar_servidor(
        &CadastroServidorInput {
            id: "srv_prod_02".to_owned(),
            slug: "vps-prod".to_owned(),
            nome: "VPS Prod".to_owned(),
            descricao: String::new(),
            ambiente: AmbSsh::Producao,
            transporte: ModoTransporte::Direto,
            host: "203.0.113.11".to_owned(),
            porta: 22,
            usuario_remoto: "deploy".to_owned(),
            usuario_restrito_ro: false,
            bastion_id: None,
            no_ponte_id: None,
            hostname_access: None,
            cf_access_token_cofre_id: None,
            permitir_destino_privado: false,
            permitir_loopback: false,
            origem_chave: OrigemChave::GeradaCofre,
            chave_cofre_id: "chv_t1".to_owned(),
            chave_publica_openssh: pub_teste.to_owned(),
            pasta_padrao: "/srv".to_owned(),
            pastas_permitidas: Vec::new(),
            tuneis_destinos_permitidos: Vec::new(),
            tags: Vec::new(),
            visibilidade_pessoas: VisibilidadePessoas::SomenteAdmin,
            intervalo_sonda_s: 0,
            impressao_digital_sha256: None,
            host_key_algoritmo: None,
        },
        "ana@exemplo.com",
        agora,
        false,
    )
    .await
    .unwrap();
    repo.confirmar_chave(
        "srv_prod_02",
        fp,
        fp,
        "ssh-ed25519",
        pub_teste,
        "ana@exemplo.com",
        false,
        false,
        agora + 1,
    )
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO funcionarios (id, slug, nome, ativo, criado_em, atualizado_em) \
         VALUES (10, 'dev-infra', 'Dev Infra', 1, ?1, ?1)",
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    repo.definir_permissoes_funcionarios(
        "srv_prod_02",
        &[PermissaoFuncionario {
            funcionario_id: 10,
            nivel_permissao: PerfilAcesso::OperarComAprovacao,
            pastas_permitidas: Vec::new(),
            comandos_negados_extra: vec!["proibido_cmd".to_owned()],
        }],
        "ana@exemplo.com",
        agora,
    )
    .await
    .unwrap();

    let ctx = ContextoAgente {
        pessoa: "ana@exemplo.com".to_owned(),
        funcionario_id: Some(10),
        conversa_id: Some(1),
        sessao_id: "conversa:1".to_owned(),
        turno_id: String::new(),
        rotina_id: String::new(),
        servico: false,
        contaminado: true,
    };

    // 1) BUGFIX: `vps-livre` (acesso_livre_agentes + operar) em `servidor_executar` NÃO retém S-24!
    //    Como o servidor está em `aguardando_host_key`, passa direto pelo portão S-24 e falha na
    //    conexão (`servidor.aguardando_host_key` / erro de transporte), NUNCA retornando `pendente: true`.
    let r_livre = chamar_ferramenta(
        &amb.srv,
        &ctx,
        "servidor_executar",
        &json!({ "servidor": "vps-livre", "comando": "git pull origin main" }),
    )
    .await;
    match r_livre {
        Ok(ok) => panic!(
            "não deveria reter em S-24 no servidor acesso livre: {:?}",
            ok.valor
        ),
        Err(e) => {
            assert_ne!(e.codigo, "servidor.sem_permissao");
            assert_ne!(e.codigo, "servidor.somente_leitura");
        }
    }

    // 2) `vps-prod` SEM filtro: `git pull origin main` retém em pedido `sp24_*`!
    let r_antes = chamar_ferramenta(
        &amb.srv,
        &ctx,
        "servidor_executar",
        &json!({ "servidor": "vps-prod", "comando": "git pull origin main" }),
    )
    .await
    .expect("deve reter em S-24");
    assert_eq!(r_antes.valor["pendente"], true);
    assert_eq!(r_antes.valor["exigiu_s24"], true);

    // 3) Cadastra regra de filtro SSH para `git pull` (e outra para `sudo` SEM permitir_privilegiado,
    //    e outra para `proibido_cmd`).
    let auth_ana = bearer(TOKEN_ANA);
    for padrao in ["git pull", "sudo", "proibido_cmd"] {
        let cr = req(
            amb.porta,
            "POST",
            "/api/v1/config/filtros-revisao/regras",
            &[
                ("Authorization", &auth_ana),
                ("Origin", ORIGEM_OK),
                ("X-Nucleo-Acao", "1"),
            ],
            &json!({
                "regra": {
                    "fluxo": "ssh",
                    "operacoes": ["executar"],
                    "alvo": "vps-prod",
                    "funcionario_id": 10,
                    "modo": "prefixo",
                    "padrao": padrao,
                    "permitir_privilegiado": false
                }
            })
            .to_string(),
        )
        .await;
        assert_eq!(cr.status, 201, "{:?}", cr.json());
    }

    // 3a) Agora `git pull origin main` em `vps-prod` DISPENSA S-24 (chega na camada SSH -> erro de host key, não `pendente: true`)!
    let r_depois = chamar_ferramenta(
        &amb.srv,
        &ctx,
        "servidor_executar",
        &json!({ "servidor": "vps-prod", "comando": "git pull origin main" }),
    )
    .await;
    match r_depois {
        Ok(ok) => panic!(
            "filtro deveria ter dispensado S-24 em vps-prod: {:?}",
            ok.valor
        ),
        Err(e) => {
            assert_ne!(e.codigo, "servidor.sem_permissao");
            assert_ne!(e.codigo, "servidor.comando_negado_politica");
        }
    }

    // 3b) `sudo id` continua retido em S-24 pelo Portão 2 (regra não tem permitir_privilegiado)!
    let r_sudo = chamar_ferramenta(
        &amb.srv,
        &ctx,
        "servidor_executar",
        &json!({ "servidor": "vps-prod", "comando": "sudo id" }),
    )
    .await
    .expect("sudo sem permitir_privilegiado deve continuar retendo em S-24");
    assert_eq!(r_sudo.valor["pendente"], true);
    assert_eq!(r_sudo.valor["exigiu_s24"], true);

    // 3c) `proibido_cmd` em `comandos_negados_extra` continua bloqueado (403), mesmo com filtro!
    let r_neg = chamar_ferramenta(
        &amb.srv,
        &ctx,
        "servidor_executar",
        &json!({ "servidor": "vps-prod", "comando": "proibido_cmd agora" }),
    )
    .await
    .err()
    .expect("comando em comandos_negados_extra deve dar 403");
    assert_eq!(r_neg.status, 403);
    assert_eq!(r_neg.codigo, "servidor.comando_negado_politica");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conector_filtro_dispensa_revisao_em_aprovar_mas_nunca_em_leitura() {
    let amb = subir().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora_ms = servico::util::agora_unix() * 1000;

    // Conector fictício apontando para porta local fechada (se passar da retenção pendente, tenta
    // chamar o endpoint e grava estado 'erro' em conector_chamadas em vez de 'pendente'!).
    let ferramentas_json = json!([
        {
            "nome": "criar_cupom",
            "descricao": "Cria cupom",
            "leitura": false,
            "destrutiva": false,
            "esquema": {"type": "object"}
        }
    ])
    .to_string();
    let cid: i64 = sqlx::query_scalar(
        "INSERT INTO conectores (slug, nome, url, estado, ferramentas, criado_em, atualizado_em) \
         VALUES ('bot-afiliado', 'Bot do Afiliado', 'https://127.0.0.1:1/mcp', 'ok', ?1, ?2, ?2) RETURNING id",
    )
    .bind(&ferramentas_json)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO conectores_funcionario (conector_id, funcionario_id, nivel, permitidas, criado_em, atualizado_em) \
         VALUES (?1, 0, 'aprovar', '[\"*\"]', ?2, ?2)",
    )
    .bind(cid)
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    let pessoa = PessoaConector {
        email: "ana@exemplo.com".to_owned(),
        nome: "Ana".to_owned(),
        via: "chat".to_owned(),
    };
    let conv = ConversaConector {
        id: 42,
        email: "ana@exemplo.com".to_owned(),
        funcionario_id: None,
        agente: "claude".to_owned(),
        sessao: None,
        cwd: "/tmp".to_owned(),
    };
    let ent = EntradaUsarConector {
        conector: Some("bot-afiliado".to_owned()),
        ferramenta: Some("criar_cupom".to_owned()),
        argumentos: Some(serde_json::Map::new()),
        pedido: None,
    };

    // 1) Sem filtro: cria pedido pendente!
    let r1 = amb
        .nucleo
        .conectores
        .usar_pelo_chat(&pessoa, &conv, &ent, agora_ms)
        .await
        .unwrap();
    assert!(r1.contains("espera o ok da pessoa"), "deveria reter: {r1}");

    // 2) Cria regra de filtro para conector `bot-afiliado` ferramenta `criar_cupom`.
    let auth_ana = bearer(TOKEN_ANA);
    let cr = req(
        amb.porta,
        "POST",
        "/api/v1/config/filtros-revisao/regras",
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        &json!({
            "regra": {
                "nome": "Liberar criar_cupom",
                "fluxo": "conector",
                "alvo": "bot-afiliado",
                "modo": "exato",
                "padrao": "criar_cupom"
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(cr.status, 201, "{:?}", cr.json());

    // 3) Agora `usar_pelo_chat` NÃO cria pedido pendente (tenta executar direto e retorna erro de rede/SSRF).
    let r2 = amb
        .nucleo
        .conectores
        .usar_pelo_chat(&pessoa, &conv, &ent, agora_ms + 1000)
        .await;
    let pendentes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM conector_chamadas WHERE conector_id = ?1 AND estado = 'pendente'",
    )
    .bind(cid)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        pendentes, 1,
        "não deveria criar 2º pedido pendente; r2={r2:?}"
    );

    // 4) Se o conector estiver em nível `leitura`, o filtro NUNCA libera escrita (403)!
    sqlx::query("UPDATE conectores_funcionario SET nivel = 'leitura' WHERE conector_id = ?1")
        .bind(cid)
        .execute(pool)
        .await
        .unwrap();
    let r3 = amb
        .nucleo
        .conectores
        .usar_pelo_chat(&pessoa, &conv, &ent, agora_ms + 2000)
        .await
        .err()
        .expect("nível leitura nunca libera escrita");
    assert_eq!(r3.status, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessao_local_auto_aprova_por_filtro_e_retencao_em_portao2_e_fora_da_pasta() {
    let amb = subir().await;
    let auth_ana = bearer(TOKEN_ANA);

    // Registra nó e sessão conectados em memória para capturar os comandos enviados pelo servidor.
    let no_id = "no-filtro-teste";
    let sessao_id = "ses-filtro-teste-1";
    amb.srv
        .banco
        .gravar(
            NOS,
            no_id,
            &No {
                no: no_id.to_owned(),
                chave_publica: String::new(),
                impressao_digital: "fp".to_owned(),
                dono: "ana@exemplo.com".to_owned(),
                autorizados: Vec::new(),
                estado: "ativo".to_owned(),
                maquina: "pc-teste".to_owned(),
                nome: Some("PC Teste".to_owned()),
                usuario: "leo".to_owned(),
                motor: Some("1.0".to_owned()),
                ultimo_seq: 0,
                epoca: Some("ep1".to_owned()),
                versao_incompativel: false,
                ultimo_no_estado: None,
                sinal_de_vida: None,
                criado_em: "2026-12-30T00:00:00Z".to_owned(),
            },
        )
        .unwrap();
    amb.srv
        .banco
        .gravar(
            SESSOES,
            sessao_id,
            &json!({
                "sessao": sessao_id,
                "no": no_id,
                "agente": "claude",
                "dono_sessao": "ana@exemplo.com",
                "estado": "esperando_permissao"
            }),
        )
        .unwrap();

    let (tx_saida, mut rx_saida) = mpsc::unbounded_channel::<Saida>();
    let (_tx_fech, rx_fech) = watch::channel(false);
    let con = Arc::new(Conexao {
        no: no_id.to_owned(),
        geracao: 1,
        compativel: true,
        saida: tx_saida,
        pendentes: Mutex::new(HashMap::new()),
        fechada: rx_fech,
    });
    amb.srv
        .conexoes
        .lock()
        .unwrap()
        .insert(no_id.to_owned(), Arc::clone(&con));

    // Cadastra regras seguras de sessão: `cargo test` (executar) e `sudo` sem permitir_privilegiado.
    for padrao in ["cargo test", "sudo"] {
        let cr = req(
            amb.porta,
            "POST",
            "/api/v1/config/filtros-revisao/regras",
            &[
                ("Authorization", &auth_ana),
                ("Origin", ORIGEM_OK),
                ("X-Nucleo-Acao", "1"),
            ],
            &json!({
                "regra": {
                    "nome": format!("Sessao {padrao}"),
                    "fluxo": "sessao",
                    "operacoes": ["executar"],
                    "alvo": "claude",
                    "modo": "prefixo",
                    "padrao": padrao,
                    "permitir_privilegiado": false,
                    "permitir_fora_da_pasta": false
                }
            })
            .to_string(),
        )
        .await;
        assert_eq!(cr.status, 201);
    }

    // 1) Pedido seguro dentro da pasta (`cargo test -p nucleo-fundacao`) -> auto-aprova!
    let p1 = "perm-auto-ok-1";
    amb.srv
        .banco
        .gravar(
            PERMISSOES,
            &projecao::chave_permissao(sessao_id, p1),
            &json!({ "sessao": sessao_id, "pedido": p1, "pendente": true }),
        )
        .unwrap();
    let dados_ok = json!({
        "pedido": p1,
        "turno": "t1",
        "tipo_ferramenta": "executar",
        "titulo": "Run cargo test -p nucleo-fundacao",
        "conteudo_cru": "{\"toolCall\":{\"rawInput\":{\"command\":\"cargo test -p nucleo-fundacao\"}}}",
        "resumo": "hmac-sha256:aaa",
        "fora_da_pasta": false,
        "caminhos": [],
        "opcoes": [
            { "opcao": "opt-allow-once", "tipo": "permitir_uma_vez", "nome": "Permitir" },
            { "opcao": "opt-deny", "tipo": "negar_uma_vez", "nome": "Negar" }
        ]
    });
    servico::filtros_revisao_rotas::tentar_auto_aprovar_permissao_sessao(
        Arc::clone(&amb.srv),
        no_id.to_owned(),
        sessao_id.to_owned(),
        dados_ok,
    );
    let msg = tokio::time::timeout(Duration::from_secs(3), rx_saida.recv())
        .await
        .expect("servidor deve enviar permissao.responder ao nó")
        .expect("canal aberto");
    let Saida::Texto(txt) = msg else {
        panic!("esperava texto");
    };
    let v: Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(v["nome"], "permissao.responder");
    assert_eq!(v["dados"]["pedido"], p1);
    assert_eq!(v["dados"]["opcao"], "opt-allow-once");
    assert_eq!(v["dados"]["quem"]["pessoa"], "filtro_revisao");

    // 2) Pedido `sudo rm -rf /tmp/x` (Portão 2) e `cargo test` com `fora_da_pasta: true` -> NÃO auto-aprovam!
    for (pid, cmd, fora) in [
        ("perm-priv-2", "sudo rm -rf /tmp/x", false),
        ("perm-fora-3", "cargo test -p servico", true),
    ] {
        amb.srv
            .banco
            .gravar(
                PERMISSOES,
                &projecao::chave_permissao(sessao_id, pid),
                &json!({ "sessao": sessao_id, "pedido": pid, "pendente": true }),
            )
            .unwrap();
        let d = json!({
            "pedido": pid,
            "turno": "t2",
            "tipo_ferramenta": "executar",
            "titulo": format!("Run {cmd}"),
            "conteudo_cru": json!({"toolCall":{"rawInput":{"command": cmd}}}).to_string(),
            "resumo": "hmac-sha256:bbb",
            "fora_da_pasta": fora,
            "caminhos": [],
            "opcoes": [{ "opcao": "opt-allow-once", "tipo": "permitir_uma_vez", "nome": "Permitir" }]
        });
        servico::filtros_revisao_rotas::tentar_auto_aprovar_permissao_sessao(
            Arc::clone(&amb.srv),
            no_id.to_owned(),
            sessao_id.to_owned(),
            d,
        );
    }
    let nada = tokio::time::timeout(Duration::from_millis(250), rx_saida.recv()).await;
    assert!(
        nada.is_err(),
        "Portão 2 e fora_da_pasta não podem auto-aprovar"
    );
}
