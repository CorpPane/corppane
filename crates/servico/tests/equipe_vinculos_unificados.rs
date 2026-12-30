//! Integração real (SQLite `nucleo.db` + `GET /api/v1/sessoes` + `GET /api/v1/sessoes/{id}` + SSE):
//! garante que conversas iniciadas por `orq_falar` (`repasse`/`consulta`/`aviso`), `revisao`,
//! trocas na fila (`destino_conversa_id IS NULL`), migração de bastão (`conversas.mae_id`) e
//! troca cross-motor (`substituida_por` + `banco::migrar_filhas_tx`) sejam projetadas na mesma
//! árvore `equipe`, com paridade exata entre lista e detalhe, `orq.origem` preenchido e aviso
//! `equipe.atualizada` em tempo real para a raiz.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use servico::banco::{self, NOS, SESSOES};
use servico::config::{AreaConfig, Config, GastoConfig, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ORIGEM_OK: &str = "https://tela.exemplo";
const ANA: &str = "ana@exemplo.com";
const BIA: &str = "bia@exemplo.com";
const TOK_ANA: &str = "tok-vinc-ana-0123456789abcdef";
const NO_ANA: &str = "no-vinc-ana";

struct Pilha {
    porta: u16,
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    pasta: String,
    _dir: tempfile::TempDir,
}

fn token(t: &str, pessoa: &str) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel: Papel::Usuario,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

fn area(id: &str, caminho: &Path, membros: &[&str]) -> AreaConfig {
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

fn sessao(id: &str, dono: &str, pasta: &str, estado: &str, ts: &str) -> Value {
    json!({
        "sessao": id, "no": NO_ANA, "dono_sessao": dono, "estado": estado,
        "agente": "claude", "perfil": {"nome": "padrao", "tipo": "login_no_agente"},
        "pasta": pasta, "area": "trabalho",
        "modo": {"classe": "sem_permissao", "id": "bypassPermissions"},
        "modelo": "opus", "esforco": "max", "titulo": format!("Sessão {id}"),
        "fila": null, "turno": null, "motivo": null,
        "criada_em": "2026-12-30T09:00:00Z", "ultima_atividade": ts,
        "servidores_ferramentas": ["orquestrador"],
    })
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

async fn get_json(porta: u16, caminho: &str, tok: &str) -> (u16, Value) {
    let req = format!(
        "GET {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: 0\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_OK}\r\n\r\n"
    );
    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    c.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), c.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cab = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
    let status = cab
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let resto = buf.get(i + 4..).unwrap_or_default();
    let corpo = if cab.contains("transfer-encoding: chunked") {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    let v = serde_json::from_slice(&corpo).unwrap_or(Value::Null);
    (status, v)
}

async fn subir() -> Pilha {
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
        token: vec![token(TOK_ANA, ANA)],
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
        area: vec![area("trabalho", &raiz.join("trabalho"), &[ANA, BIA])],
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        instalacao: Default::default(),
        gasto: GastoConfig::default(),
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
        &[ANA.to_owned(), BIA.to_owned()],
    )
    .await
    .unwrap();
    srv.banco
        .gravar(
            NOS,
            NO_ANA,
            &json!({
                "no": NO_ANA, "chave_publica": "x", "impressao_digital": "x",
                "dono": ANA, "autorizados": [], "estado": "ativo",
                "maquina": "m", "usuario": "u", "criado_em": servico::util::agora()
            }),
        )
        .unwrap();
    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });
    Pilha {
        porta,
        srv,
        nucleo,
        pasta,
        _dir: dir,
    }
}

async fn inserir_func(p: &Pilha, slug: &str, nome: &str) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, cargo, papel, especialidade, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'Dev', 'especialista', '', ?3, ?3) RETURNING id",
    )
    .bind(slug)
    .bind(nome)
    .bind(t)
    .fetch_one(p.nucleo.pool_nucleo())
    .await
    .unwrap()
}

async fn inserir_conv(
    p: &Pilha,
    email: &str,
    sid: &str,
    titulo: &str,
    mae_id: Option<i64>,
    func_id: Option<i64>,
) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, ultima_atividade, criado_em, \
         atualizado_em, mae_id, funcionario_id) \
         VALUES (?1, 'claude', ?2, ?3, 'trabalho', 'trabalho', 'ativa', 1, ?4, 'trabalhando', \
         ?5, 'app', ?5, ?5, ?5, ?6, ?7) RETURNING id",
    )
    .bind(email)
    .bind(sid)
    .bind(titulo)
    .bind(&p.pasta)
    .bind(t)
    .bind(mae_id)
    .bind(func_id)
    .fetch_one(p.nucleo.pool_nucleo())
    .await
    .unwrap()
}

async fn inserir_troca(
    p: &Pilha,
    email: &str,
    tipo: &str,
    orig: i64,
    dest: Option<i64>,
    dest_func: i64,
    assunto: &str,
    estado: &str,
    parecer: &str,
) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, estado, parecer, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'msg', ?7, ?8, ?9, ?9) RETURNING id",
    )
    .bind(email)
    .bind(tipo)
    .bind(orig)
    .bind(dest_func)
    .bind(dest)
    .bind(assunto)
    .bind(estado)
    .bind(parecer)
    .bind(t)
    .fetch_one(p.nucleo.pool_nucleo())
    .await
    .unwrap()
}

#[tokio::test]
async fn falar_revisao_fila_e_failover_unificam_em_equipe_lista_detalhe_e_sse() {
    let p = subir().await;
    let f_chefe = inserir_func(&p, "chefe", "Chefe").await;
    let f_dev = inserir_func(&p, "dev-api", "Dev API").await;
    let f_rev = inserir_func(&p, "revisor", "Revisor").await;
    let f_infra = inserir_func(&p, "infra", "Infra").await;

    // Sessões SEM sessao_mae em servico_sessoes (cenário real de `orq_falar` e `revisao`)
    for (id, st, ts) in [
        ("s-raiz", "livre", "2026-12-30T10:00:00Z"),
        ("s-falar", "rodando", "2026-12-30T10:01:00Z"),
        ("s-rev", "esperando_permissao", "2026-12-30T10:02:00Z"),
        ("s-fail-new", "rodando", "2026-12-30T10:03:00Z"),
    ] {
        p.srv
            .banco
            .gravar(SESSOES, id, &sessao(id, ANA, &p.pasta, st, ts))
            .unwrap();
    }
    // Filha antiga que sofreu failover cross-motor -> substituida_por s-fail-new
    let mut s_old = sessao("s-fail-old", ANA, &p.pasta, "fechada", "2026-12-30T10:00:30Z");
    s_old["sessao_mae"] = json!("s-raiz");
    s_old["delegacao"] = json!({"tipo": "subchat", "slug": "infra", "assunto": "Ajuste DNS"});
    s_old["substituida_por"] = json!("s-fail-new");
    p.srv.banco.gravar(SESSOES, "s-fail-old", &s_old).unwrap();

    let c_raiz = inserir_conv(&p, ANA, "s-raiz", "Pedido Principal", None, Some(f_chefe)).await;
    let c_falar = inserir_conv(&p, ANA, "s-falar", "@dev-api · Criar rota", None, Some(f_dev)).await;
    let c_rev = inserir_conv(&p, ANA, "s-rev", "@revisor · Auditar rota", None, Some(f_rev)).await;

    // `orq_falar` (repasse) de raiz -> s-falar
    let t_rep = inserir_troca(
        &p,
        ANA,
        "repasse",
        c_raiz,
        Some(c_falar),
        f_dev,
        "Criar rota v1",
        "entregue",
        "",
    )
    .await;
    // `revisao` de s-falar -> s-rev (nível 2!)
    let t_rev = inserir_troca(
        &p,
        ANA,
        "revisao",
        c_falar,
        Some(c_rev),
        f_rev,
        "Auditar rota v1",
        "entregue",
        "ajustes",
    )
    .await;
    // Volta de s-falar para s-raiz NÃO pode criar ciclo
    inserir_troca(
        &p,
        ANA,
        "consulta",
        c_falar,
        Some(c_raiz),
        f_chefe,
        "Dúvida de volta",
        "entregue",
        "",
    )
    .await;
    // Troca ainda na fila (destino_conversa_id IS NULL)
    let t_fila = inserir_troca(
        &p,
        ANA,
        "consulta",
        c_raiz,
        None,
        f_infra,
        "Checar firewall",
        "enfileirada",
        "",
    )
    .await;

    // 1) GET /api/v1/sessoes (projeção em lote)
    let (st_lista, body_lista) = get_json(p.porta, "/api/v1/sessoes?area=trabalho", TOK_ANA).await;
    assert_eq!(st_lista, 200, "{body_lista}");
    let itens = body_lista["sessoes"].as_array().expect("sessoes array");
    let achar = |id: &str| -> Value {
        itens
            .iter()
            .find(|x| x["sessao"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("sessao {id} ausente em {body_lista}"))
    };

    let item_raiz = achar("s-raiz");
    let item_falar = achar("s-falar");
    let item_rev = achar("s-rev");

    // Paridade exata lista vs detalhe (`projetar_sessao_do_banco`)
    for (id, item) in [
        ("s-raiz", &item_raiz),
        ("s-falar", &item_falar),
        ("s-rev", &item_rev),
    ] {
        let eq_banco = servico::equipe::projetar_sessao_do_banco(&p.srv, ANA, id);
        assert_eq!(item["equipe"], json!(eq_banco), "paridade equipe de {id}");
        let (st_det, det) = get_json(p.porta, &format!("/api/v1/sessoes/{id}"), TOK_ANA).await;
        assert_eq!(st_det, 200);
        assert_eq!(det["sessao"]["equipe"], item["equipe"], "GET detalhe {id}");
    }

    // Raiz vê s-falar (repasse), s-rev (revisão nível 2), s-fail-new (substituta viva) e t_fila (enfileirada)
    let delegs = item_raiz["equipe"]["delegados"].as_array().unwrap();
    assert!(
        item_raiz["equipe"]["mae"].is_null(),
        "volta de s-falar não vira mãe da raiz"
    );
    let d_falar = delegs.iter().find(|d| d["sessao"] == "s-falar").expect("s-falar na raiz");
    assert_eq!(d_falar["tipo"], "repasse");
    assert_eq!(d_falar["papel"], "delegado");
    assert_eq!(d_falar["troca_id"], t_rep.to_string());
    assert_eq!(d_falar["estado"], "trabalhando");

    let d_rev = delegs.iter().find(|d| d["sessao"] == "s-rev").expect("s-rev nível 2 na raiz");
    assert_eq!(d_rev["nivel"], 2);
    assert_eq!(d_rev["tipo"], "revisao");
    assert_eq!(d_rev["papel"], "revisor");
    assert_eq!(d_rev["troca_id"], t_rev.to_string());
    assert_eq!(d_rev["parecer"], "ajustes");
    assert_eq!(d_rev["estado"], "esperando");

    assert!(
        !delegs.iter().any(|d| d["sessao"] == "s-fail-old"),
        "sessão substituída fechada não duplica"
    );
    let d_new = delegs.iter().find(|d| d["sessao"] == "s-fail-new").expect("s-fail-new na raiz");
    assert_eq!(d_new["assunto"], "Ajuste DNS");

    let d_fila = delegs
        .iter()
        .find(|d| d["troca_id"] == t_fila.to_string())
        .expect("troca enfileirada na raiz");
    assert!(d_fila["sessao"].is_null());
    assert_eq!(d_fila["estado"], "enfileirado");
    assert_eq!(d_fila["slug"], "infra");
    assert_eq!(item_raiz["equipe"]["resumo"]["enfileirados"], 1);

    // Raiz não ganha origem por causa da consulta de volta de s-falar
    assert!(
        item_raiz["orq"]["origem"].is_null(),
        "volta de s-falar não vira orq.origem da raiz: {}",
        item_raiz["orq"]
    );
    // Filha de `orq_falar` resolve `equipe.mae` e `orq.origem` para a raiz
    assert_eq!(item_falar["equipe"]["mae"]["sessao"], "s-raiz");
    assert_eq!(item_falar["orq"]["origem"]["tipo"], "conversa");
    assert_eq!(item_falar["orq"]["origem"]["id"], "s-raiz");
    assert_eq!(item_rev["equipe"]["mae"]["sessao"], "s-falar");
    assert_eq!(item_rev["orq"]["origem"]["tipo"], "conversa");
    assert_eq!(item_rev["orq"]["origem"]["id"], "s-falar");

    // 2) `notificar_atualizacao` na filha `s-rev` (ligada só por `trocas`) avisa `s-rev`, `s-falar` e `s-raiz`
    let mut rx = p.srv.avisos.subscribe();
    servico::equipe::notificar_atualizacao(&p.srv, ANA, "s-rev");
    let mut avisadas = Vec::new();
    while let Ok(av) = rx.try_recv() {
        if av.nome == "equipe.atualizada"
            && let Some(sid) = av.dados["sessao"].as_str()
        {
            avisadas.push(sid.to_owned());
        }
    }
    assert!(avisadas.contains(&"s-rev".to_owned()), "{avisadas:?}");
    assert!(avisadas.contains(&"s-falar".to_owned()), "{avisadas:?}");
    assert!(avisadas.contains(&"s-raiz".to_owned()), "{avisadas:?}");

    // 3) `banco::migrar_filhas_tx` migra vínculos de `servico_sessoes_filhas` e `sessao_mae` no failover da mãe
    p.srv
        .banco
        .gravar(
            SESSOES,
            "s-mae-nova",
            &sessao("s-mae-nova", ANA, &p.pasta, "rodando", "2026-12-30T10:05:00Z"),
        )
        .unwrap();
    let mut s_sub = sessao("s-sub-m", ANA, &p.pasta, "rodando", "2026-12-30T10:04:00Z");
    s_sub["sessao_mae"] = json!("s-raiz");
    p.srv.banco.gravar(SESSOES, "s-sub-m", &s_sub).unwrap();
    let migradas = p
        .srv
        .banco
        .transacao(|tx| banco::migrar_filhas_tx(tx, "s-raiz", "s-mae-nova"))
        .unwrap();
    assert!(migradas.contains(&"s-sub-m".to_owned()), "{migradas:?}");
    let sub_apos: Value = p.srv.banco.ler(SESSOES, "s-sub-m").unwrap().unwrap();
    assert_eq!(sub_apos["sessao_mae"], "s-mae-nova");
}
