//! Testes integrados da leva CorpPane 0.17.1 Frente C:
//! 1. Lembretes em conversas (inclusive modo sem texto): criação, listagem, remarcação,
//!    cancelamento, disparo pelo `passo` sem acordar o motor, sino deduplicado, SSE
//!    `sessao.lembrete`, subida ao topo de `GET /api/v1/sessoes`, marcação de não lida e
//!    recusas de segurança (não humano, outra pessoa, sem `X-Nucleo-Acao`).
//! 2. Passos únicos pós-atualização (`089-instalacao-passos.sql`, `passos_atualizacao`):
//!    idempotência `N-1 -> N` (1×), reexecução no-op, rollback em falha sem marcar aplicado.
//! 3. Aparência padrão da empresa no login (`090-aparencia-instancia.sql`, `c3_aparencia`):
//!    admin completo vs não-admin/serviço/`so_apps`, validação fechada das 10 paletas e matiz,
//!    `Idempotency-Key`, rota pública `GET /api/v1/publico/aparencia` com `ETag`/`304`, teste
//!    negativo de campos privados e `CSP_WEB` intacta.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use servico::api_v1::c3_aparencia::{MATIZ_PADRAO_GRADE, PALETAS_VERIFICADAS};
use servico::api_v1::passos_atualizacao::{
    FutPasso, PassoAtualizacao, PassoSql, executar_passos_pendentes, listar_passos_aplicados,
};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::nucleo::passo::{
    EntregaConversa, EnviadorConversa, FutEntrega, PedidoEntregaConversa,
    executar_passo_com_entrega,
};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app, util};
use sqlx::SqliteConnection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ORIGEM_OK: &str = "https://tela.exemplo";
const ANA: &str = "ana@exemplo.com";
const BIA: &str = "bia@exemplo.com";
const ADM: &str = "adm@exemplo.com";
const ADM_SO_APPS: &str = "adm-apps@exemplo.com";
const SVC_BOT: &str = "bot@exemplo.com";

const TOK_ANA: &str = "tok-0171c-ana-0123456789abcdef";
const TOK_BIA: &str = "tok-0171c-bia-0123456789abcdef";
const TOK_ADM: &str = "tok-0171c-adm-0123456789abcdef";
const TOK_ADM_SO_APPS: &str = "tok-0171c-admapps-0123456789ab";
const TOK_SVC: &str = "tok-0171c-svc-0123456789abcdef";

const S_ANTIGA: &str = "s-0171c-antiga";
const S_RECENTE: &str = "s-0171c-recente";
const S_SEM_CONVERSA: &str = "s-0171c-sem-conv";

struct Resp {
    status: u16,
    cabecalhos: HashMap<String, String>,
    corpo: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }

    fn h(&self, nome: &str) -> Option<&str> {
        self.cabecalhos
            .get(&nome.to_ascii_lowercase())
            .map(String::as_str)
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

async fn pedir(
    porta: u16,
    metodo: &str,
    caminho: &str,
    headers: &[(&str, &str)],
    corpo: Option<&str>,
) -> Resp {
    let dados = corpo.unwrap_or("").as_bytes();
    let mut s = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: {}\r\n",
        dados.len()
    );
    for (k, v) in headers {
        s.push_str(&format!("{k}: {v}\r\n"));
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
    Resp {
        status,
        cabecalhos,
        corpo,
    }
}

async fn abrir_fluxo(porta: u16, tok: &str, area: &str) -> (TcpStream, String) {
    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    let pedido = format!(
        "GET /api/v1/fluxo?area={area} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_OK}\r\n\r\n"
    );
    c.write_all(pedido.as_bytes()).await.unwrap();
    let mut lido = Vec::new();
    let mut tmp = [0u8; 2048];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !lido.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = c.read(&mut tmp).await.unwrap_or(0);
            assert!(n > 0, "fluxo fechou antes do cabeçalho");
            lido.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("cabeçalho do fluxo");
    let txt = String::from_utf8_lossy(&lido).into_owned();
    assert!(txt.starts_with("HTTP/1.1 200"), "fluxo {area}: {txt}");
    (c, txt)
}

async fn ler_fluxo(c: &mut TcpStream, ja: &mut String, alvo: &str, prazo: Duration) -> bool {
    let mut tmp = [0u8; 4096];
    tokio::time::timeout(prazo, async {
        loop {
            if ja.contains(alvo) {
                return true;
            }
            let n = c.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                return false;
            }
            ja.push_str(&String::from_utf8_lossy(&tmp[..n]));
        }
    })
    .await
    .unwrap_or(false)
}

fn eventos_sse(txt: &str, nome_evento: &str) -> Vec<Value> {
    let esperado = format!("event: {nome_evento}");
    let mut out = Vec::new();
    let mut no_evento = false;
    for l in txt.lines() {
        let l = l.trim_end_matches('\r');
        if l == esperado {
            no_evento = true;
        } else if let Some(d) = l.strip_prefix("data: ")
            && no_evento
        {
            if let Ok(v) = serde_json::from_str::<Value>(d) {
                out.push(v);
            }
            no_evento = false;
        } else if l.is_empty() {
            no_evento = false;
        }
    }
    out
}

fn token(t: &str, pessoa: &str, papel: Papel, tipo_ator: TipoAtor) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator,
        escopos: Vec::new(),
    }
}

fn area_cfg(id: &str, caminho: &Path, membros: &[&str]) -> AreaConfig {
    AreaConfig {
        id: id.to_owned(),
        nome: id.to_owned(),
        descricao: String::new(),
        caminho: caminho.to_path_buf(),
        cor: "azul".to_owned(),
        arquivada: false,
        membros: membros.iter().map(|s| (*s).to_owned()).collect(),
    }
}

struct EnviadorEspiao {
    chamadas: AtomicUsize,
}

impl EnviadorEspiao {
    fn novo() -> Self {
        Self {
            chamadas: AtomicUsize::new(0),
        }
    }
}

impl EnviadorConversa for EnviadorEspiao {
    fn entregar<'a>(&'a self, _pedido: &'a PedidoEntregaConversa) -> FutEntrega<'a> {
        Box::pin(async move {
            self.chamadas.fetch_add(1, Ordering::SeqCst);
            EntregaConversa::Aceita
        })
    }
}

struct Pilha {
    porta: u16,
    nucleo: Arc<NucleoDominio>,
    conversa_antiga: i64,
    _dir: tempfile::TempDir,
}

async fn subir() -> Pilha {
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
        token: vec![
            token(TOK_ANA, ANA, Papel::Usuario, TipoAtor::Pessoa),
            token(TOK_BIA, BIA, Papel::Usuario, TipoAtor::Pessoa),
            token(TOK_ADM, ADM, Papel::Administrador, TipoAtor::Pessoa),
            token(
                TOK_ADM_SO_APPS,
                ADM_SO_APPS,
                Papel::Administrador,
                TipoAtor::Pessoa,
            ),
            token(TOK_SVC, SVC_BOT, Papel::Administrador, TipoAtor::Servico),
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
        raiz_areas: Some(raiz.clone()),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![area_cfg(
            "trabalho",
            &raiz.join("trabalho"),
            &[ANA, BIA, ADM, SVC_BOT],
        )],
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
        &[
            ANA.to_owned(),
            BIA.to_owned(),
            ADM.to_owned(),
            ADM_SO_APPS.to_owned(),
            SVC_BOT.to_owned(),
        ],
    )
    .await
    .unwrap();

    // Semeia contas C3 para testar `papel == administrador` e `escopo_acesso == completo` vs `so_apps`.
    let agora_s = util::agora_unix();
    for (pessoa, papel, escopo) in [
        (ADM, "administrador", "completo"),
        (ADM_SO_APPS, "usuario", "so_apps"),
        (ANA, "usuario", "completo"),
        (BIA, "usuario", "completo"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, criado_em, atualizado_em) \
             VALUES (?1, ?1, ?1, ?2, ?3, 'ativa', 'oidc', ?4, ?4) \
             ON CONFLICT(pessoa) DO UPDATE SET papel = excluded.papel, escopo_acesso = excluded.escopo_acesso, estado = 'ativa', origem_auth = 'oidc'",
        )
        .bind(pessoa)
        .bind(papel)
        .bind(escopo)
        .bind(agora_s)
        .execute(nucleo.pool_nucleo())
        .await
        .unwrap();
    }

    srv.banco
        .gravar(
            NOS,
            "no-0171c",
            &json!({
                "no": "no-0171c", "chave_publica": "x", "impressao_digital": "x",
                "dono": ANA, "autorizados": [], "estado": "ativo",
                "maquina": "m", "usuario": "u", "criado_em": util::agora()
            }),
        )
        .unwrap();

    // S_ANTIGA tem ultima_atividade mais velha; S_RECENTE é mais recente.
    // Quando o lembrete da S_ANTIGA disparar, ela deve subir para o topo da lista!
    srv.banco
        .gravar(
            SESSOES,
            S_ANTIGA,
            &json!({
                "sessao": S_ANTIGA, "no": "no-0171c", "dono_sessao": ANA, "area": "trabalho",
                "titulo": "Revisar proposta comercial",
                "pasta": pasta, "agente": "claude", "perfil": "padrao", "estado": "ativa",
                "criada_em": "2026-01-01T10:00:00Z", "ultima_atividade": "2026-01-01T10:00:00Z"
            }),
        )
        .unwrap();
    srv.banco
        .gravar(
            SESSOES,
            S_RECENTE,
            &json!({
                "sessao": S_RECENTE, "no": "no-0171c", "dono_sessao": ANA, "area": "trabalho",
                "titulo": "Conversa mais recente",
                "pasta": pasta, "agente": "claude", "perfil": "padrao", "estado": "ativa",
                "criada_em": "2026-06-01T10:00:00Z", "ultima_atividade": "2026-06-01T10:00:00Z"
            }),
        )
        .unwrap();
    srv.banco
        .gravar(
            SESSOES,
            S_SEM_CONVERSA,
            &json!({
                "sessao": S_SEM_CONVERSA, "no": "no-0171c", "dono_sessao": ANA, "area": "trabalho",
                "titulo": "Sessão sem conversa prévia",
                "pasta": pasta, "agente": "claude", "perfil": "padrao", "estado": "ativa",
                "criada_em": "2026-02-01T10:00:00Z", "ultima_atividade": "2026-02-01T10:00:00Z"
            }),
        )
        .unwrap();

    let t = servico::nucleo::agora_ms();
    let conversa_antiga: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, ultima_atividade, criado_em, \
         atualizado_em) \
         VALUES (?, 'claude', ?, 'Revisar proposta comercial', 'trabalho', 'trabalho', 'ativa', 1, \
         ?, 'esperando', ?, 'app', ?, ?, ?) RETURNING id",
    )
    .bind(ANA)
    .bind(S_ANTIGA)
    .bind(&pasta)
    .bind(t)
    .bind(t)
    .bind(t)
    .bind(t)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .unwrap();

    let app = montar_app(srv.clone(), Some(nucleo.clone()));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });

    Pilha {
        porta,
        nucleo,
        conversa_antiga,
        _dir: dir,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lembrete_sem_texto_fluxo_completo_seguranca_sino_sse_e_ordenacao() {
    let pilha = subir().await;
    let p = pilha.porta;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let auth_bia = format!("Bearer {TOK_BIA}");
    let auth_svc = format!("Bearer {TOK_SVC}");

    let agora = servico::nucleo::agora_ms();
    let quando_futuro = agora + 10 * 60 * 1000;
    let quando_remarcado = agora + 15 * 60 * 1000;

    // 1. Recusas de segurança: sem login (401), serviço/não humano (403), outra pessoa (403), sem X-Nucleo-Acao (403).
    let r_unauth = pedir(
        p,
        "GET",
        &format!("/api/v1/sessoes/{S_ANTIGA}/lembretes"),
        &[],
        None,
    )
    .await;
    assert_eq!(r_unauth.status, 401);

    let r_svc = pedir(
        p,
        "POST",
        &format!("/api/v1/sessoes/{S_ANTIGA}/lembretes"),
        &[
            ("Authorization", &auth_svc),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        Some(&json!({ "quando": quando_futuro }).to_string()),
    )
    .await;
    assert_eq!(r_svc.status, 403, "ator não humano deve ser recusado");

    let r_bia = pedir(
        p,
        "POST",
        &format!("/api/v1/sessoes/{S_ANTIGA}/lembretes"),
        &[
            ("Authorization", &auth_bia),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        Some(&json!({ "quando": quando_futuro }).to_string()),
    )
    .await;
    assert_eq!(
        r_bia.status, 403,
        "outra pessoa não pode criar lembrete na sessão da Ana"
    );

    let r_sem_acao = pedir(
        p,
        "POST",
        &format!("/api/v1/sessoes/{S_ANTIGA}/lembretes"),
        &[("Authorization", &auth_ana), ("Origin", ORIGEM_OK)],
        Some(&json!({ "quando": quando_futuro }).to_string()),
    )
    .await;
    assert_eq!(
        r_sem_acao.status, 403,
        "mutação sem X-Nucleo-Acao: 1 deve ser recusada"
    );

    // 2. Ordem inicial em GET /api/v1/sessoes: S_RECENTE está antes de S_ANTIGA.
    let r_lista_0 = pedir(
        p,
        "GET",
        "/api/v1/sessoes",
        &[("Authorization", &auth_ana), ("Origin", ORIGEM_OK)],
        None,
    )
    .await;
    assert_eq!(r_lista_0.status, 200);
    let sessoes_0 = r_lista_0.json()["sessoes"].as_array().unwrap().clone();
    assert_eq!(sessoes_0[0]["sessao"], S_RECENTE);

    // 3. Criar lembrete sem texto na S_ANTIGA (omitindo texto).
    let r_criar = pedir(
        p,
        "POST",
        &format!("/api/v1/sessoes/{S_ANTIGA}/lembretes"),
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        Some(&json!({ "quando": quando_futuro }).to_string()),
    )
    .await;
    assert_eq!(r_criar.status, 201, "criar sem texto: {}", r_criar.json());
    let lemb = r_criar.json()["lembrete"].clone();
    let lid = lemb["id"].as_i64().unwrap();
    assert_eq!(lemb["sem_texto"], true);
    assert_eq!(lemb["texto_previa"], "");
    assert_eq!(lemb["quando_ms"], quando_futuro);
    assert!(lemb["quando"].as_str().unwrap().contains('T'));

    // 4. GET /lembretes + enriquecimento em GET /sessoes e GET /sessoes/{id}.
    let r_get = pedir(
        p,
        "GET",
        &format!("/api/v1/sessoes/{S_ANTIGA}/lembretes"),
        &[("Authorization", &auth_ana), ("Origin", ORIGEM_OK)],
        None,
    )
    .await;
    assert_eq!(r_get.status, 200);
    assert_eq!(r_get.json()["lembretes"].as_array().unwrap().len(), 1);

    let r_det = pedir(
        p,
        "GET",
        &format!("/api/v1/sessoes/{S_ANTIGA}"),
        &[("Authorization", &auth_ana), ("Origin", ORIGEM_OK)],
        None,
    )
    .await;
    assert_eq!(r_det.status, 200);
    assert_eq!(r_det.json()["sessao"]["orq"]["lembrete"]["id"], lid);
    assert_eq!(r_det.json()["sessao"]["orq"]["lembrete"]["sem_texto"], true);
    assert!(r_det.json()["sessao"]["orq"]["lembrado_em"].is_null());

    // 5. Remarcar horário e alterar texto -> voltar para sem texto.
    let r_patch_txt = pedir(
        p,
        "PATCH",
        &format!("/api/v1/sessoes/{S_ANTIGA}/lembretes/{lid}"),
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        Some(&json!({ "quando": quando_remarcado, "texto": "Cobrar aprovação" }).to_string()),
    )
    .await;
    assert_eq!(r_patch_txt.status, 200);
    assert_eq!(r_patch_txt.json()["lembrete"]["sem_texto"], false);
    assert_eq!(
        r_patch_txt.json()["lembrete"]["texto_previa"],
        "Cobrar aprovação"
    );

    let r_patch_limpo = pedir(
        p,
        "PATCH",
        &format!("/api/v1/sessoes/{S_ANTIGA}/lembretes/{lid}"),
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        Some(&json!({ "texto": "" }).to_string()),
    )
    .await;
    assert_eq!(r_patch_limpo.status, 200);
    assert_eq!(r_patch_limpo.json()["lembrete"]["sem_texto"], true);
    assert_eq!(r_patch_limpo.json()["lembrete"]["texto_previa"], "");

    // 6. Abre fluxos SSE de Ana e Bia na área `trabalho` e dispara no passo com enviador espião.
    let (mut sse_ana, mut buf_ana) = abrir_fluxo(p, TOK_ANA, "trabalho").await;
    let (mut sse_bia, mut buf_bia) = abrir_fluxo(p, TOK_BIA, "trabalho").await;

    let espiao = EnviadorEspiao::novo();
    let hora_disparo = quando_remarcado + 1_000;
    let rel = executar_passo_com_entrega(&pilha.nucleo, hora_disparo, Some(&espiao)).await;
    assert_eq!(rel.agendados_disparados, 1, "erros={:?}", rel.erros);
    assert_eq!(
        espiao.chamadas.load(Ordering::SeqCst),
        0,
        "lembrete sem texto NÃO pode acordar o motor/enviador"
    );

    // SSE: Ana recebe `sessao.lembrete`; Bia (outra pessoa na mesma área) não recebe.
    let recebeu_ana = ler_fluxo(
        &mut sse_ana,
        &mut buf_ana,
        "event: sessao.lembrete",
        Duration::from_secs(3),
    )
    .await;
    assert!(recebeu_ana, "Ana não recebeu sessao.lembrete: {buf_ana}");
    let _ = ler_fluxo(
        &mut sse_ana,
        &mut buf_ana,
        "\"conversa_id\"",
        Duration::from_secs(2),
    )
    .await;
    let evs_ana = eventos_sse(&buf_ana, "sessao.lembrete");
    assert_eq!(evs_ana.len(), 1, "eventos: {buf_ana}");
    let d_ana = &evs_ana[0]["dados"];
    assert_eq!(d_ana["sessao"], S_ANTIGA, "payload: {d_ana}");
    assert_eq!(d_ana["conversa_id"], pilha.conversa_antiga);
    assert_eq!(d_ana["lembrado_em"], hora_disparo);
    assert_eq!(d_ana["titulo"], "Revisar proposta comercial");

    let recebeu_bia = ler_fluxo(
        &mut sse_bia,
        &mut buf_bia,
        "event: sessao.lembrete",
        Duration::from_millis(350),
    )
    .await;
    assert!(
        !recebeu_bia,
        "Bia não deveria receber sessao.lembrete da Ana"
    );

    // Sino deduplicado em C6 (`agendado-entregue-<id>`).
    let chave_esperada = format!("agendado-entregue-{lid}");
    let mut achou_sino = false;
    for _ in 0..30 {
        let qtd: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM avisos_central WHERE chave_dedupe = ?1")
                .bind(&chave_esperada)
                .fetch_one(pilha.nucleo.pool_nucleo())
                .await
                .unwrap_or(0);
        if qtd == 1 {
            achou_sino = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(achou_sino, "sino {chave_esperada} não foi gravado no C6");

    // 7. Após o disparo: S_ANTIGA sobe ao topo de GET /api/v1/sessoes e fica marcada como não lida.
    let r_lista_1 = pedir(
        p,
        "GET",
        "/api/v1/sessoes",
        &[("Authorization", &auth_ana), ("Origin", ORIGEM_OK)],
        None,
    )
    .await;
    assert_eq!(r_lista_1.status, 200);
    let sessoes_1 = r_lista_1.json()["sessoes"].as_array().unwrap().clone();
    assert_eq!(
        sessoes_1[0]["sessao"], S_ANTIGA,
        "conversa lembrada deve subir ao topo"
    );
    assert_eq!(sessoes_1[0]["orq"]["lembrado_em"], hora_disparo);
    assert_eq!(sessoes_1[0]["orq"]["nao_lida"], true);
    assert_eq!(sessoes_1[0]["nao_lida"], true);
    assert!(sessoes_1[0]["orq"]["lembrete"].is_null());

    // Ao registrar leitura real via POST /api/v1/leituras (como faz o portal ao abrir ou
    // marcar como lida), conversas.visto_em é persistido no servidor e nao_lida volta a false
    // inclusive após um novo GET /api/v1/sessoes (F5).
    let r_lida = pedir(
        p,
        "POST",
        "/api/v1/leituras",
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        Some(
            &json!({
                "recurso_tipo": "sessao",
                "recurso_id": S_ANTIGA,
                "lido_ate": "g1:0",
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(
        r_lida.status,
        200,
        "leitura real: {}",
        String::from_utf8_lossy(&r_lida.corpo)
    );
    let visto_gravado: Option<i64> =
        sqlx::query_scalar("SELECT visto_em FROM conversas WHERE id = ?1")
            .bind(pilha.conversa_antiga)
            .fetch_one(pilha.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert!(
        visto_gravado.is_some_and(|v| v >= hora_disparo),
        "visto_em deve ser >= lembrado_em ({hora_disparo}), veio {visto_gravado:?}"
    );
    let r_det_visto = pedir(
        p,
        "GET",
        &format!("/api/v1/sessoes/{S_ANTIGA}"),
        &[("Authorization", &auth_ana), ("Origin", ORIGEM_OK)],
        None,
    )
    .await;
    assert_eq!(r_det_visto.json()["sessao"]["orq"]["nao_lida"], false);
    assert_eq!(r_det_visto.json()["sessao"]["nao_lida"], false);
    let r_lista_f5 = pedir(
        p,
        "GET",
        "/api/v1/sessoes",
        &[("Authorization", &auth_ana), ("Origin", ORIGEM_OK)],
        None,
    )
    .await;
    assert_eq!(r_lista_f5.status, 200);
    let item_f5 = r_lista_f5.json()["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["sessao"] == S_ANTIGA)
        .cloned()
        .expect("S_ANTIGA na listagem após F5");
    assert_eq!(item_f5["nao_lida"], false);
    assert_eq!(item_f5["orq"]["nao_lida"], false);

    // 8. Criar em sessão sem conversa prévia (aceitando ISO-8601 com fuso) e cancelar via DELETE.
    let quando_iso =
        time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(agora + 3_600_000) * 1_000_000)
            .unwrap()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
    let r_criar_2 = pedir(
        p,
        "POST",
        &format!("/api/v1/sessoes/{S_SEM_CONVERSA}/lembretes"),
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        Some(&json!({ "quando": quando_iso }).to_string()),
    )
    .await;
    assert_eq!(r_criar_2.status, 201);
    let lid2 = r_criar_2.json()["lembrete"]["id"].as_i64().unwrap();

    let r_del = pedir(
        p,
        "DELETE",
        &format!("/api/v1/sessoes/{S_SEM_CONVERSA}/lembretes/{lid2}"),
        &[
            ("Authorization", &auth_ana),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        None,
    )
    .await;
    assert_eq!(r_del.status, 200);
    assert_eq!(r_del.json()["cancelado"], lid2);

    let r_get_2 = pedir(
        p,
        "GET",
        &format!("/api/v1/sessoes/{S_SEM_CONVERSA}/lembretes"),
        &[("Authorization", &auth_ana), ("Origin", ORIGEM_OK)],
        None,
    )
    .await;
    assert_eq!(r_get_2.status, 200);
    assert!(r_get_2.json()["lembretes"].as_array().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passos_pos_atualizacao_idempotentes_no_banco_real() {
    struct PassoFalhaControlada {
        id: &'static str,
        contagem: AtomicUsize,
        falhar: AtomicBool,
    }
    impl PassoAtualizacao for PassoFalhaControlada {
        fn id(&self) -> &str {
            self.id
        }
        fn executar<'a>(&'a self, tx: &'a mut SqliteConnection) -> FutPasso<'a> {
            Box::pin(async move {
                self.contagem.fetch_add(1, Ordering::SeqCst);
                sqlx::query(
                    "INSERT INTO empresa_config (chave, valor, atualizado_em) \
                     VALUES ('passo_0171', 'aplicado', 1) \
                     ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor",
                )
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
                if self.falhar.load(Ordering::SeqCst) {
                    return Err("erro transitório simulado".to_owned());
                }
                Ok(())
            })
        }
    }

    let pilha = subir().await;
    let pool = pilha.nucleo.pool_nucleo();
    let passos_boot = listar_passos_aplicados(pool).await.unwrap();
    assert!(
        passos_boot
            .iter()
            .any(|p| p.passo_id == "0171.aparencia.garantir_padrao"),
        "bootstrap do NucleoDominio deve aplicar os passos pendentes: {passos_boot:?}"
    );
    let base_qtd = passos_boot.len();

    let p_sql = PassoSql {
        id: "0171.semente.aparencia",
        sql: "INSERT OR IGNORE INTO aparencia_instancia (id, paleta, matiz, atualizado_por, atualizado_em) \
              VALUES (1, 'grade', 268, 'sistema', 1)",
    };
    let p_ctrl = PassoFalhaControlada {
        id: "0171.config.padrao",
        contagem: AtomicUsize::new(0),
        falhar: AtomicBool::new(true),
    };
    let lista: [&dyn PassoAtualizacao; 2] = [&p_sql, &p_ctrl];

    // Falha no passo 2: passo 1 permanece aplicado, passo 2 sofre rollback e não marca aplicado.
    let err = executar_passos_pendentes(pool, "0.17.1", &lista)
        .await
        .expect_err("passo 2 deveria falhar");
    assert_eq!(err.passo_id, "0171.config.padrao");
    assert_eq!(
        listar_passos_aplicados(pool).await.unwrap().len(),
        base_qtd + 1
    );
    let gravado: Option<String> =
        sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = 'passo_0171'")
            .fetch_optional(pool)
            .await
            .unwrap();
    assert!(gravado.is_none());

    // Nova tentativa após correção: passo 1 é pulado e passo 2 aplica uma única vez.
    p_ctrl.falhar.store(false, Ordering::SeqCst);
    let r2 = executar_passos_pendentes(pool, "0.17.1", &lista)
        .await
        .unwrap();
    assert_eq!(r2.pulados, vec!["0171.semente.aparencia"]);
    assert_eq!(r2.aplicados, vec!["0171.config.padrao"]);

    // Terceira execução: completamente no-op.
    let r3 = executar_passos_pendentes(pool, "0.17.2", &lista)
        .await
        .unwrap();
    assert!(r3.aplicados.is_empty());
    assert_eq!(
        r3.pulados,
        vec!["0171.semente.aparencia", "0171.config.padrao"]
    );
    assert_eq!(p_ctrl.contagem.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c3_aparencia_admin_validacao_publica_sem_vazamento_e_csp_intacta() {
    let pilha = subir().await;
    let p = pilha.porta;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let auth_adm = format!("Bearer {TOK_ADM}");
    let auth_adm_apps = format!("Bearer {TOK_ADM_SO_APPS}");
    let auth_svc = format!("Bearer {TOK_SVC}");

    // 1. CSP_WEB intacta: style-src 'self', font-src 'self', zero 'unsafe-inline'.
    assert!(servico::web::CSP_WEB.contains("style-src 'self'"));
    assert!(servico::web::CSP_WEB.contains("font-src 'self'"));
    assert!(!servico::web::CSP_WEB.contains("unsafe-inline"));
    let r_home = pedir(p, "GET", "/", &[], None).await;
    assert_eq!(r_home.status, 200);
    assert_eq!(
        r_home.h("content-security-policy"),
        Some(servico::web::CSP_WEB)
    );

    // 2. GET /api/v1/publico/aparencia sem autenticação -> 200, Cache-Control: no-cache, ETag, zero metadado privado.
    let r_pub = pedir(p, "GET", "/api/v1/publico/aparencia", &[], None).await;
    assert_eq!(r_pub.status, 200);
    assert_eq!(
        r_pub.h("cache-control"),
        Some("no-cache"),
        "GET /api/v1/publico/aparencia deve preservar Cache-Control: no-cache"
    );
    let etag_1 = r_pub
        .h("etag")
        .expect("ETag ausente em /publico/aparencia")
        .to_owned();
    let j_pub = r_pub.json();
    let chaves: BTreeSet<&str> = j_pub
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        chaves,
        BTreeSet::from(["matiz", "ok", "paleta", "versao"]),
        "rota pública não pode expor campos além de ok/paleta/matiz/versao"
    );
    for proibido in [
        "pessoas",
        "areas",
        "versao_binario",
        "instalacao_id",
        "auth",
        "atualizado_por",
        "atualizado_em",
        "email",
    ] {
        assert!(
            j_pub.get(proibido).is_none(),
            "campo privado vazado na rota pública: {proibido}"
        );
    }
    assert_eq!(j_pub["ok"], true);
    assert_eq!(j_pub["paleta"], "grade");
    assert_eq!(j_pub["matiz"], MATIZ_PADRAO_GRADE);

    // If-None-Match devolve 304 Not Modified preservando Cache-Control: no-cache e ETag.
    let r_304 = pedir(
        p,
        "GET",
        "/api/v1/publico/aparencia",
        &[("If-None-Match", &etag_1)],
        None,
    )
    .await;
    assert_eq!(r_304.status, 304);
    assert_eq!(r_304.h("cache-control"), Some("no-cache"));
    assert_eq!(r_304.h("etag"), Some(etag_1.as_str()));

    // 3. GET /api/v1/config/aparencia exige autenticação (401 sem login, 200 autenticado + no-store).
    let r_cfg_unauth = pedir(p, "GET", "/api/v1/config/aparencia", &[], None).await;
    assert_eq!(r_cfg_unauth.status, 401);

    let r_cfg_ana = pedir(
        p,
        "GET",
        "/api/v1/config/aparencia",
        &[("Authorization", &auth_ana), ("Origin", ORIGEM_OK)],
        None,
    )
    .await;
    assert_eq!(r_cfg_ana.status, 200);
    assert_eq!(
        r_cfg_ana.h("cache-control"),
        Some("no-store"),
        "rotas autenticadas da API v1 devem manter Cache-Control: no-store"
    );
    assert_eq!(r_cfg_ana.json()["paleta"], "grade");
    assert_eq!(r_cfg_ana.json()["atualizado_em"], 0);

    // 4. PUT /api/v1/config/aparencia: não-admin, serviço e admin `so_apps` -> 403.
    for (nome, auth) in [
        ("usuario_comum", auth_ana.as_str()),
        ("servico", auth_svc.as_str()),
        ("admin_so_apps", auth_adm_apps.as_str()),
    ] {
        let r = pedir(
            p,
            "PUT",
            "/api/v1/config/aparencia",
            &[
                ("Authorization", auth),
                ("Origin", ORIGEM_OK),
                ("X-Nucleo-Acao", "1"),
                ("Idempotency-Key", "ap-denied-1"),
            ],
            Some(r#"{"paleta":"noturno"}"#),
        )
        .await;
        assert_eq!(r.status, 403, "{nome} não deveria alterar aparência");
    }

    // Sem X-Nucleo-Acao -> 403; sem Idempotency-Key -> 400.
    let r_sem_acao = pedir(
        p,
        "PUT",
        "/api/v1/config/aparencia",
        &[
            ("Authorization", &auth_adm),
            ("Origin", ORIGEM_OK),
            ("Idempotency-Key", "ap-sem-acao"),
        ],
        Some(r#"{"paleta":"noturno"}"#),
    )
    .await;
    assert_eq!(r_sem_acao.status, 403);

    let r_sem_idem = pedir(
        p,
        "PUT",
        "/api/v1/config/aparencia",
        &[
            ("Authorization", &auth_adm),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
        ],
        Some(r#"{"paleta":"noturno"}"#),
    )
    .await;
    assert_eq!(r_sem_idem.status, 400);

    // 5. Validações de paleta e matiz (400).
    for (caso, payload) in [
        ("paleta_desconhecida", r#"{"paleta":"arcoiris"}"#),
        ("matiz_nao_multiplo_5", r#"{"paleta":"grade","matiz":123}"#),
        ("matiz_fora_faixa", r#"{"paleta":"grade","matiz":360}"#),
        (
            "matiz_em_paleta_nomeada",
            r#"{"paleta":"solar","matiz":120}"#,
        ),
        (
            "campo_desconhecido",
            r#"{"paleta":"grade","fonte":"inter"}"#,
        ),
    ] {
        let chave = format!("ap-inv-{caso}");
        let r = pedir(
            p,
            "PUT",
            "/api/v1/config/aparencia",
            &[
                ("Authorization", &auth_adm),
                ("Origin", ORIGEM_OK),
                ("X-Nucleo-Acao", "1"),
                ("Idempotency-Key", &chave),
            ],
            Some(payload),
        )
        .await;
        assert_eq!(
            r.status,
            400,
            "caso {caso} deveria falhar com 400: {}",
            r.json()
        );
    }

    // 6. Todas as 10 paletas verificadas são aceitas pelo admin completo.
    for (idx, paleta) in PALETAS_VERIFICADAS.iter().enumerate() {
        let corpo = if *paleta == "grade" {
            json!({ "paleta": paleta, "matiz": 215 }).to_string()
        } else {
            json!({ "paleta": paleta }).to_string()
        };
        let chave = format!("ap-ok-{idx}");
        let r = pedir(
            p,
            "PUT",
            "/api/v1/config/aparencia",
            &[
                ("Authorization", &auth_adm),
                ("Origin", ORIGEM_OK),
                ("X-Nucleo-Acao", "1"),
                ("Idempotency-Key", &chave),
            ],
            Some(&corpo),
        )
        .await;
        assert_eq!(r.status, 200, "paleta {paleta} recusada: {}", r.json());
        assert_eq!(r.json()["paleta"], *paleta);
    }

    // 7. Salva `grade` + `matiz: 145`, confere idempotência (replay 200 e conflito 409) e reflexo público.
    let corpo_final = r#"{"paleta":"grade","matiz":145}"#;
    let r_put_1 = pedir(
        p,
        "PUT",
        "/api/v1/config/aparencia",
        &[
            ("Authorization", &auth_adm),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "ap-final-1"),
        ],
        Some(corpo_final),
    )
    .await;
    assert_eq!(r_put_1.status, 200);
    assert_eq!(r_put_1.json()["paleta"], "grade");
    assert_eq!(r_put_1.json()["matiz"], 145);
    let atualizado_em = r_put_1.json()["atualizado_em"].as_i64().unwrap();
    assert!(atualizado_em > 0);

    // Replay exato -> mesmo 200.
    let r_replay = pedir(
        p,
        "PUT",
        "/api/v1/config/aparencia",
        &[
            ("Authorization", &auth_adm),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "ap-final-1"),
        ],
        Some(corpo_final),
    )
    .await;
    assert_eq!(r_replay.status, 200);
    assert_eq!(r_replay.json()["atualizado_em"], atualizado_em);

    // Mesma chave com corpo diferente -> 409 contrato.conflito_idempotencia.
    let r_conflito = pedir(
        p,
        "PUT",
        "/api/v1/config/aparencia",
        &[
            ("Authorization", &auth_adm),
            ("Origin", ORIGEM_OK),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "ap-final-1"),
        ],
        Some(r#"{"paleta":"noturno"}"#),
    )
    .await;
    assert_eq!(r_conflito.status, 409);

    // Rota pública reflete `grade` + `145` e devolve ETag novo + Cache-Control: no-cache.
    let r_pub_2 = pedir(p, "GET", "/api/v1/publico/aparencia", &[], None).await;
    assert_eq!(r_pub_2.status, 200);
    assert_eq!(r_pub_2.h("cache-control"), Some("no-cache"));
    assert_eq!(r_pub_2.json()["paleta"], "grade");
    assert_eq!(r_pub_2.json()["matiz"], 145);
    let etag_2 = r_pub_2.h("etag").unwrap().to_owned();
    assert_ne!(
        etag_1, etag_2,
        "ETag público deve mudar ao atualizar aparência"
    );
}

/// Médio #8 (R2-Rust): subir `Srv`/`NucleoDominio` executa automaticamente
/// `PASSOS_POS_ATUALIZACAO` no bootstrap pós-migração, grava em `instalacao_passos_aplicados`
/// e permanece idempotente no 2º boot (sem reexecutar nem sobrescrever dados).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_nucleo_executa_passos_pos_atualizacao_idempotente_no_segundo_boot() {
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

    let montar_cfg = || Config {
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
        token: vec![token(TOK_ANA, ANA, Papel::Usuario, TipoAtor::Pessoa)],
        origens_permitidas: vec![ORIGEM_OK.to_owned()],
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
        area: vec![area_cfg("trabalho", &raiz.join("trabalho"), &[ANA])],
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

    // 1º boot: executa `PASSOS_POS_ATUALIZACAO` e grava em `instalacao_passos_aplicados`.
    let aplicado_em_boot_1: i64;
    {
        let srv1 = Srv::novo(montar_cfg()).unwrap();
        let cfg_n2 = ConfigNucleoDominio::da_config(&srv1.cfg);
        let seeds = srv1.cfg.area.clone();
        let nucleo1 = NucleoDominio::abrir_com_bancos(
            cfg_n2,
            srv1.banco.conjunto().clone(),
            &seeds,
            &[ANA.to_owned()],
        )
        .await
        .unwrap();
        let passos1 = listar_passos_aplicados(nucleo1.pool_nucleo())
            .await
            .unwrap();
        let p_ap = passos1
            .iter()
            .find(|p| p.passo_id == "0171.aparencia.garantir_padrao")
            .expect("passo 0171.aparencia.garantir_padrao não aplicado no 1º boot");
        assert_eq!(p_ap.versao, servico::c8_instalacao::VERSAO_BINARIO);
        assert!(p_ap.aplicado_em > 0);
        aplicado_em_boot_1 = p_ap.aplicado_em;

        // Confirma semente gravada e altera para `noturno` antes do 2º boot.
        let paleta_inicial: String =
            sqlx::query_scalar("SELECT paleta FROM aparencia_instancia WHERE id = 1")
                .fetch_one(nucleo1.pool_nucleo())
                .await
                .unwrap();
        assert_eq!(paleta_inicial, "grade");

        sqlx::query(
            "UPDATE aparencia_instancia SET paleta = 'noturno', matiz = NULL, atualizado_em = 999 WHERE id = 1",
        )
        .execute(nucleo1.pool_nucleo())
        .await
        .unwrap();
    }

    // Garante relógio distinto entre 1º e 2º boot para detectar qualquer regravação indevida.
    tokio::time::sleep(Duration::from_millis(5)).await;

    // 2º boot no mesmo `pasta_dados`: no-op completo e preservação da aparência personalizada.
    {
        let srv2 = Srv::novo(montar_cfg()).unwrap();
        let cfg_n2 = ConfigNucleoDominio::da_config(&srv2.cfg);
        let seeds = srv2.cfg.area.clone();
        let nucleo2 = NucleoDominio::abrir_com_bancos(
            cfg_n2,
            srv2.banco.conjunto().clone(),
            &seeds,
            &[ANA.to_owned()],
        )
        .await
        .unwrap();
        let passos2 = listar_passos_aplicados(nucleo2.pool_nucleo())
            .await
            .unwrap();
        let p_ap2 = passos2
            .iter()
            .find(|p| p.passo_id == "0171.aparencia.garantir_padrao")
            .expect("passo deve permanecer registrado no 2º boot");
        assert_eq!(
            p_ap2.aplicado_em, aplicado_em_boot_1,
            "2º boot não pode reexecutar nem regravar o passo já aplicado"
        );
        let paleta_pos: String =
            sqlx::query_scalar("SELECT paleta FROM aparencia_instancia WHERE id = 1")
                .fetch_one(nucleo2.pool_nucleo())
                .await
                .unwrap();
        assert_eq!(paleta_pos, "noturno");
    }
}

/// Baixo #10 (R2-Rust): 2 `POST /api/v1/sessoes/{sessao}/lembretes` simultâneos em sessão sem
/// linha prévia em `conversas` criam/reusam a conversa atomicamente sem erro `500` de `UNIQUE`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lembretes_dois_posts_concorrentes_sem_conversa_previa_sem_500() {
    let pilha = subir().await;
    let p = pilha.porta;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let agora = servico::nucleo::agora_ms();
    let caminho = format!("/api/v1/sessoes/{S_SEM_CONVERSA}/lembretes");
    let corpo1 = json!({ "quando": agora + 10 * 60 * 1000, "texto": "Lembrete A" }).to_string();
    let corpo2 = json!({ "quando": agora + 20 * 60 * 1000, "texto": "Lembrete B" }).to_string();

    let hdrs = [
        ("Authorization", auth_ana.as_str()),
        ("Origin", ORIGEM_OK),
        ("X-Nucleo-Acao", "1"),
    ];
    let (r1, r2) = tokio::join!(
        pedir(p, "POST", &caminho, &hdrs, Some(corpo1.as_str())),
        pedir(p, "POST", &caminho, &hdrs, Some(corpo2.as_str())),
    );
    assert_eq!(r1.status, 201, "POST concorrente 1 falhou: {}", r1.json());
    assert_eq!(r2.status, 201, "POST concorrente 2 falhou: {}", r2.json());
    assert_ne!(r1.json()["lembrete"]["id"], r2.json()["lembrete"]["id"]);

    let qtd_conv: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM conversas WHERE email = ?1 AND sessao = ?2")
            .bind(ANA)
            .bind(S_SEM_CONVERSA)
            .fetch_one(pilha.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(qtd_conv, 1);

    let r_get = pedir(
        p,
        "GET",
        &caminho,
        &[("Authorization", auth_ana.as_str()), ("Origin", ORIGEM_OK)],
        None,
    )
    .await;
    assert_eq!(r_get.status, 200);
    assert_eq!(r_get.json()["lembretes"].as_array().unwrap().len(), 2);
}
