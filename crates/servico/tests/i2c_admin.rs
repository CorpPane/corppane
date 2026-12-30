//! I-2c: C3 áreas (detalhe, membros e cascatas), backup e ajudante (`c3_admin.rs` + `areas.rs`).
//!
//! Escritos e não rodados (regra): a fatia Z roda tudo quando o cargo for liberado.
//!
//! - detalhe da área: membro vê sem a lista de membros, administrador vê tudo, `so_apps` e quem
//!   está fora recebem `403` sem oráculo, área inexistente dá `404` só para administrador;
//! - arquivar a área suspende a agenda dela (C6) e quem não é administrador deixa de vê-la;
//! - membro tirado pelo `PATCH` perde acesso na hora e a agenda dele na área é suspensa;
//! - membros exigem Nível 3 (Z6): sem `desafio_id`, `403 auth.nivel3_obrigatorio` sem efeito;
//! - A4: `PUT .../membros` com CAS por `etag_base` (= `etag_membros`): sem ele `400`; ele gira
//!   quando a lista muda (a `etag` da área não); velho dá `409 area.conflito_versao` com
//!   `detalhes.etag_atual` e nada muda; duas escritas da mesma base: uma `200` e outra `409`,
//!   sem membro sumir calado; a repetição com a mesma chave devolve a resposta guardada;
//! - A4b: `DELETE .../membros/{pessoa}` com `etag_base` opcional (velho → `409`; certo ou
//!   ausente → remoção atômica só daquela pessoa) e `etag_membros` novo na resposta;
//! - estado do ajudante sem soquete configurado: `200` com `ligado: false` (C0);
//! - backup: configurar e agora consomem o Nível 3 (sem prova `403 auth.nivel3_obrigatorio`, sem
//!   efeito; agora com prova e sem configuração `409 backup.nao_configurado`); restaurar e o
//!   ajudante (pacotes, isolamento) passam pelas travas de Nível 3 e param em `501
//!   servidor.nao_ligado` sem gastar a prova;
//! - leituras de backup e da trilha do ajudante: só administrador, sem credencial, paginadas;
//! - `backup_agendado = true` é aceito na subida (o executor roda no laço de manutenção).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::*;
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use serde_json::{Value, json};
use servico::c3_admin::ConfigC3Admin;

fn idem(chave: &str) -> (&'static str, String) {
    ("Idempotency-Key", chave.to_owned())
}

fn mut_adm(chave: &str) -> Vec<(&'static str, String)> {
    vec![bearer(TOK_ADM), origem(), acao(), idem(chave)]
}

async fn get(a: &Ambiente, tok: &str, caminho: &str) -> Resp {
    pedir(a.porta, "GET", caminho, &[bearer(tok), origem()], None).await
}

/// Garante `ana` em `auth_contas` (completa e ativa), para as cascatas do C6.
async fn garantir_ana(a: &Ambiente) {
    let hash = servico::sessao_web::derivar(SENHA).unwrap();
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT OR IGNORE INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'usuario', 'completo', 'ativa', 'local', ?1, ?2, ?2)",
    )
    .bind(&hash)
    .bind(agora)
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
}

/// Cria a área `proj` (adm e ana) pela rota de hoje: `trabalho` é a última ativa e não arquiva.
async fn criar_proj(a: &Ambiente) -> Value {
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/areas",
        &mut_adm("i2c-criar-proj-0001"),
        Some(
            &json!({
                "id": "proj",
                "nome": "Projeto",
                "membros": [
                    { "pessoa": "adm", "papel_area": "administrador" },
                    { "pessoa": "ana", "papel_area": "operador" }
                ]
            })
            .to_string(),
        ),
    )
    .await;
    assert!(
        r.status == 200 || r.status == 201,
        "criar proj: {} {}",
        r.status,
        String::from_utf8_lossy(&r.corpo)
    );
    r.json()
}

async fn item_agenda(a: &Ambiente, id: &str, pessoa: &str, area: &str) {
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT INTO agenda_itens (id, tipo, pessoa, area_id, slug, nome, cron_expr, criado_em, atualizado_em) \
         VALUES (?1, 'script', ?2, ?3, ?1, 'Item I-2c', '0 4 * * *', ?4, ?4)",
    )
    .bind(id)
    .bind(pessoa)
    .bind(area)
    .bind(agora)
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
}

async fn suspensa_por(a: &Ambiente, id: &str) -> String {
    sqlx::query_scalar::<_, String>("SELECT suspensa_por FROM agenda_itens WHERE id = ?1")
        .bind(id)
        .fetch_one(a.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

// ------------------------------------------------------------ GET /api/v1/areas/{id}

#[tokio::test]
async fn detalhe_area_membro_e_administrador() {
    let a = subir().await;

    let r = get(&a, TOK_ANA, "/api/v1/areas/trabalho").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let area = &r.json()["area"];
    assert_eq!(area["id"], "trabalho");
    assert!(area["membros_qtd"].as_u64().unwrap() >= 3);
    assert!(area.get("membros").is_none(), "membro comum não vê a lista");
    assert!(
        area.get("caminho").is_none(),
        "membro não vê o caminho no disco"
    );
    assert!(
        area.get("raizes_nos").is_none(),
        "membro não vê raízes de nós no disco"
    );

    let r = get(&a, TOK_ADM, "/api/v1/areas/trabalho").await;
    assert_eq!(r.status, 200);
    let area = &r.json()["area"];
    assert!(area["membros"].as_array().unwrap().len() >= 3);
    assert!(area.get("caminho").is_some());
    assert!(area["raizes_nos"].is_array());
}

#[tokio::test]
async fn areas_retorna_raizes_nos_so_para_admin() {
    let a = subir().await;
    let agora = servico::util::agora_unix();
    let caminho_srv = get(&a, TOK_ADM, "/api/v1/areas/trabalho").await.json()["area"]["caminho"]
        .as_str()
        .unwrap()
        .to_owned();

    // Liga dois nós à área `trabalho`: um com raiz igual à do servidor (não deve repetir)
    // e outro com raiz alternativa (ex.: contêiner em nó remoto).
    for (no_id, raiz_no) in [
        ("no-srv-igual", caminho_srv.as_str()),
        ("no-remoto-pc", "/workspaces/projeto-exemplo"),
    ] {
        sqlx::query(
            "INSERT INTO nos_usuarios_so \
             (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
             VALUES (?1, 'adm', 'adm', 'linux', ?2, ?3)",
        )
        .bind(no_id)
        .bind(format!("sha256:{no_id}"))
        .bind(agora)
        .execute(a.srv.banco.pool_nucleo())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nos_areas \
             (no_id, area_id, raiz_no, teto_sessoes, ligado_por, ligado_em, atualizado_em) \
             VALUES (?1, 'trabalho', ?2, NULL, 'adm', ?3, ?3)",
        )
        .bind(no_id)
        .bind(raiz_no)
        .bind(agora)
        .execute(a.srv.banco.pool_nucleo())
        .await
        .unwrap();
    }

    // Lista e detalhe para administrador: traz `raizes_nos` sem repetir `caminho`.
    let r_lista = get(&a, TOK_ADM, "/api/v1/areas").await;
    assert_eq!(r_lista.status, 200);
    let trabalho_lista = r_lista.json()["areas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "trabalho")
        .unwrap()
        .clone();
    assert_eq!(
        trabalho_lista["raizes_nos"],
        json!(["/workspaces/projeto-exemplo"])
    );

    let r_det = get(&a, TOK_ADM, "/api/v1/areas/trabalho").await;
    assert_eq!(r_det.status, 200);
    assert_eq!(
        r_det.json()["area"]["raizes_nos"],
        json!(["/workspaces/projeto-exemplo"])
    );

    // Membro comum não recebe `raizes_nos` nem `caminho` na lista nem no detalhe.
    let r_ana_lista = get(&a, TOK_ANA, "/api/v1/areas").await;
    assert_eq!(r_ana_lista.status, 200);
    let trabalho_ana = r_ana_lista.json()["areas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "trabalho")
        .unwrap()
        .clone();
    assert!(trabalho_ana.get("caminho").is_none());
    assert!(trabalho_ana.get("raizes_nos").is_none());

    let r_ana_det = get(&a, TOK_ANA, "/api/v1/areas/trabalho").await;
    assert_eq!(r_ana_det.status, 200);
    assert!(r_ana_det.json()["area"].get("raizes_nos").is_none());
}

#[tokio::test]
async fn arquivos_leitura_e_download_em_no_remoto_autorizado() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use servico::banco::NOS;
    use servico::{Conexao, Saida};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::sync::{mpsc, watch};

    let a = subir().await;
    garantir_ana(&a).await;
    let agora = servico::util::agora_unix();
    let no_id = "no-remoto-arq";
    let raiz_no = "/workspaces/projeto-exemplo";

    // Grava arquivo comum na VPS para provar precedência de `?no=` vs disco local.
    let cam_vps = get(&a, TOK_ADM, "/api/v1/areas/trabalho").await.json()["area"]["caminho"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::create_dir_all(std::path::Path::new(&cam_vps).join("docs")).unwrap();
    std::fs::write(
        std::path::Path::new(&cam_vps).join("docs/comum.md"),
        b"versao vps",
    )
    .unwrap();

    // Registra o nó remoto pertencente a `adm` (não autorizado para `ana`) e ligado à área `trabalho`.
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-teste-arq",
        "impressao_digital": servico::util::sha256_hex(no_id.as_bytes()),
        "dono": "adm",
        "autorizados": [],
        "estado": "ativo",
        "maquina": "pc-remoto",
        "usuario": "adm",
        "criado_em": servico::util::agora(),
        "ultimo_no_estado": {
            "revisao_contrato": 11,
            "recursos": ["area.arquivo_ler"],
        },
    });
    a.srv.banco.gravar(NOS, no_id, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(&a.srv, no_id)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO nos_areas \
         (no_id, area_id, raiz_no, teto_sessoes, ligado_por, ligado_em, atualizado_em) \
         VALUES (?1, 'trabalho', ?2, NULL, 'adm', ?3, ?3)",
    )
    .bind(no_id)
    .bind(raiz_no)
    .bind(agora)
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();

    let arquivos_no: Arc<HashMap<String, Vec<u8>>> = Arc::new(HashMap::from([
        (
            "operacao/estudo/ESTUDO.md".to_owned(),
            b"# Estudo no PC\nconteudo remoto".to_vec(),
        ),
        ("docs/comum.md".to_owned(), b"versao no remoto".to_vec()),
    ]));
    let chamadas: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (ftx, frx) = watch::channel(false);
    let con = Arc::new(Conexao {
        no: no_id.to_owned(),
        geracao: 1,
        saida: tx,
        pendentes: Default::default(),
        fechada: frx,
        compativel: true,
    });
    servico::travar(&a.srv.conexoes).insert(no_id.to_owned(), con.clone());
    let arquivos_c = arquivos_no.clone();
    let chamadas_c = chamadas.clone();
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            chamadas_c.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let dados = &v["dados"];
            let cam = dados["caminho"].as_str().unwrap_or_default();
            let inicio = dados["inicio"].as_u64().unwrap_or(0) as usize;
            let limite = dados["limite"].as_u64().unwrap_or(1024 * 1024) as usize;
            let envelope = if dados["raiz"].as_str() != Some(raiz_no) {
                json!({
                    "v": 1, "tipo": "resposta", "id": id, "ok": false,
                    "erro": { "codigo": "no_arquivo.fora_da_area", "mensagem": "raiz diferente", "pode_repetir": false }
                })
            } else if let Some(conteudo) = arquivos_c.get(cam) {
                let fim = inicio.saturating_add(limite).min(conteudo.len());
                let fatia = if inicio <= conteudo.len() {
                    &conteudo[inicio..fim]
                } else {
                    &[]
                };
                json!({
                    "v": 1, "tipo": "resposta", "id": id, "ok": true,
                    "resultado": {
                        "tamanho": conteudo.len(),
                        "modificado_ms": 1_798_605_000_000_i64,
                        "etag": "\"no-teste-etag\"",
                        "inicio": inicio,
                        "fim": fim,
                        "tem_mais": fim < conteudo.len(),
                        "dados_b64": URL_SAFE_NO_PAD.encode(fatia),
                    }
                })
            } else {
                json!({
                    "v": 1, "tipo": "resposta", "id": id, "ok": false,
                    "erro": { "codigo": "no_arquivo.nao_encontrado", "mensagem": "nao achou", "pode_repetir": false }
                })
            };
            if let Some(p) = servico::travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(envelope);
            }
        }
    });

    // 1) Fallback automático em /texto quando arquivo só existe no nó remoto.
    let r = get(
        &a,
        TOK_ADM,
        "/api/v1/areas/trabalho/arquivos/texto?caminho=operacao/estudo/ESTUDO.md",
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let j = r.json();
    assert_eq!(j["conteudo"], "# Estudo no PC\nconteudo remoto");
    assert_eq!(j["somente_leitura"], true);
    assert_eq!(j["origem_no"], no_id);

    // 2) Download integral, Range 206, If-None-Match 304 e HEAD em /conteudo no nó remoto.
    let r_dl = get(
        &a,
        TOK_ADM,
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=operacao/estudo/ESTUDO.md",
    )
    .await;
    assert_eq!(r_dl.status, 200);
    assert_eq!(r_dl.corpo, b"# Estudo no PC\nconteudo remoto");
    let r_range = pedir(
        a.porta,
        "GET",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=operacao/estudo/ESTUDO.md",
        &[bearer(TOK_ADM), origem(), ("Range", "bytes=0-6".into())],
        None,
    )
    .await;
    assert_eq!(r_range.status, 206);
    assert_eq!(r_range.corpo, b"# Estud");
    let r_304 = pedir(
        a.porta,
        "GET",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=operacao/estudo/ESTUDO.md",
        &[
            bearer(TOK_ADM),
            origem(),
            ("If-None-Match", "\"no-teste-etag\"".into()),
        ],
        None,
    )
    .await;
    assert_eq!(r_304.status, 304);
    let r_head = pedir(
        a.porta,
        "HEAD",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=operacao/estudo/ESTUDO.md",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r_head.status, 200);
    assert!(r_head.corpo.is_empty());

    // 3) Precedência: sem `?no=` lê VPS; com `?no=` lê versão viva do nó remoto.
    let r_vps = get(
        &a,
        TOK_ADM,
        "/api/v1/areas/trabalho/arquivos/texto?caminho=docs/comum.md",
    )
    .await;
    assert_eq!(r_vps.status, 200);
    assert_eq!(r_vps.json()["conteudo"], "versao vps");
    assert!(r_vps.json().get("origem_no").is_none());

    let r_no = get(
        &a,
        TOK_ADM,
        &format!("/api/v1/areas/trabalho/arquivos/texto?caminho=docs/comum.md&no={no_id}"),
    )
    .await;
    assert_eq!(r_no.status, 200);
    assert_eq!(r_no.json()["conteudo"], "versao no remoto");
    assert_eq!(r_no.json()["origem_no"], no_id);
    assert_eq!(r_no.json()["somente_leitura"], true);

    // 4) Segurança: `ana` (sem permissão no nó de `adm`) leva 403 com `?no=` e 404 sem `?no=`,
    // sem disparar nenhuma chamada ao nó; item sensível PS-A6 também bloqueia antes do nó.
    let chamadas_antes = chamadas.lock().unwrap().len();
    let r_ana_no = get(
        &a,
        TOK_ANA,
        &format!(
            "/api/v1/areas/trabalho/arquivos/texto?caminho=operacao/estudo/ESTUDO.md&no={no_id}"
        ),
    )
    .await;
    assert_eq!(r_ana_no.status, 403);
    let r_ana_fb = get(
        &a,
        TOK_ANA,
        "/api/v1/areas/trabalho/arquivos/texto?caminho=operacao/estudo/ESTUDO.md",
    )
    .await;
    assert_eq!(r_ana_fb.status, 404);
    let r_sens = get(
        &a,
        TOK_ADM,
        &format!("/api/v1/areas/trabalho/arquivos/texto?caminho=.secrets/a.env&no={no_id}"),
    )
    .await;
    assert_eq!(r_sens.status, 403);
    assert_eq!(r_sens.codigo(), "arquivo.trancado");
    assert_eq!(
        chamadas.lock().unwrap().len(),
        chamadas_antes,
        "recusas de autorização e PS-A6 nunca encostam no nó remoto"
    );
}

#[tokio::test]
async fn detalhe_area_sem_oraculo() {
    let a = subir().await;

    // Área inexistente: 403 para quem não é administrador (igual a área alheia), 404 para admin.
    let r = get(&a, TOK_ANA, "/api/v1/areas/nao-existe").await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.proibido");
    let r = get(&a, TOK_ADM, "/api/v1/areas/nao-existe").await;
    assert_eq!(r.status, 404);

    // so_apps: 403 pelo C3, antes de olhar a área.
    let r = get(&a, TOK_SO_APPS, "/api/v1/areas/trabalho").await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "acesso.somente_apps");

    // Serviço fora de areas_membros.
    let r = get(&a, TOK_SVC, "/api/v1/areas/trabalho").await;
    assert_eq!(r.status, 403);

    // Sem credencial.
    let r = pedir(a.porta, "GET", "/api/v1/areas/trabalho", &[origem()], None).await;
    assert_eq!(r.status, 401);
}

// ------------------------------------------------------------ cascatas em areas.rs

#[tokio::test]
async fn arquivar_area_suspende_agenda_e_esconde_de_membro() {
    let a = subir().await;
    garantir_ana(&a).await;
    criar_proj(&a).await;
    item_agenda(&a, "it-i2c-arq-0001", "adm", "proj").await;

    let r = get(&a, TOK_ANA, "/api/v1/areas/proj").await;
    assert_eq!(r.status, 200);

    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/areas/proj/arquivar",
        &mut_adm("i2c-arquivar-0001"),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let cascata = &r.json()["cascata"];
    assert_eq!(cascata["pendencias"], json!([]), "{cascata}");
    assert_eq!(cascata["agenda"]["itens_suspensos"], 1);
    assert_eq!(suspensa_por(&a, "it-i2c-arq-0001").await, "area_arquivada");

    // Membro comum: área arquivada é igual a área alheia. Administrador continua vendo.
    let r = get(&a, TOK_ANA, "/api/v1/areas/proj").await;
    assert_eq!(r.status, 403);
    let r = get(&a, TOK_ADM, "/api/v1/areas/proj").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["area"]["arquivada"], true);

    // Desarquivar responde com a cascata do C6 (o que ela reativa depende do titular).
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/areas/proj/desarquivar",
        &mut_adm("i2c-desarquivar-0001"),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert!(r.json()["cascata"]["pendencias"].is_array());
}

#[tokio::test]
async fn membro_removido_perde_acesso_na_hora() {
    let a = subir().await;
    garantir_ana(&a).await;
    let criada = criar_proj(&a).await;
    item_agenda(&a, "it-i2c-mem-0001", "ana", "proj").await;

    let r = get(&a, TOK_ANA, "/api/v1/areas/proj").await;
    assert_eq!(r.status, 200);
    let etag = r.json()["area"]["etag"]
        .as_str()
        .or_else(|| criada["area"]["etag"].as_str())
        .unwrap()
        .to_owned();

    let r = pedir(
        a.porta,
        "PATCH",
        "/api/v1/areas/proj",
        &mut_adm("i2c-patch-0001"),
        Some(
            &json!({
                "etag_base": etag,
                "membros": [{ "pessoa": "adm", "papel_area": "administrador" }]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let cascata = &r.json()["cascata"];
    assert_eq!(cascata["pendencias"], json!([]), "{cascata}");
    assert!(cascata["fluxos_derrubados"].as_u64().unwrap() >= 1);

    let r = get(&a, TOK_ANA, "/api/v1/areas/proj").await;
    assert_eq!(r.status, 403, "membro removido perde acesso na hora");
    assert_eq!(suspensa_por(&a, "it-i2c-mem-0001").await, "sem_acesso_area");
}

// ------------------------------------------------------------ membros (Nível 3)

#[tokio::test]
async fn membros_exigem_nivel3_e_travas() {
    let a = subir().await;
    let etag_membros =
        get(&a, TOK_ADM, "/api/v1/areas/trabalho").await.json()["area"]["etag_membros"]
            .as_str()
            .unwrap()
            .to_owned();
    let corpo = json!({
        "etag_base": etag_membros,
        "membros": [{ "pessoa": "bob", "papel_area": "operador" }]
    })
    .to_string();

    // Membro comum: 403.
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &[
            bearer(TOK_ANA),
            origem(),
            acao(),
            idem("i2c-membros-ana-01"),
        ],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403);

    // Sem X-Nucleo-Acao: 403.
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &[bearer(TOK_ADM), origem(), idem("i2c-membros-sem-acao")],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403);

    // Sem Idempotency-Key: 400.
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 400);

    // Papel fora do conjunto fechado: 400.
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &mut_adm("i2c-membros-papel-ruim"),
        Some(
            &json!({
                "etag_base": etag_membros,
                "membros": [{ "pessoa": "bob", "papel_area": "admin" }]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 400);

    // A4: sem `etag_base` (o corpo de antes da A4): 400, nada muda.
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &mut_adm("i2c-membros-sem-etag"),
        Some(&json!({ "membros": [{ "pessoa": "bob", "papel_area": "operador" }] }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.codigo(), "contrato.campo_invalido");

    // so_apps não entra em área: 409.
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &mut_adm("i2c-membros-soapps"),
        Some(
            &json!({
                "etag_base": etag_membros,
                "membros": [{ "pessoa": "soapps", "papel_area": "operador" }]
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "area.so_apps_proibido");

    // Tudo certo, mas sem `desafio_id`: para no Nível 3, sem efeito.
    let antes = get(&a, TOK_ADM, "/api/v1/areas/trabalho").await.json()["area"]["membros"].clone();
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &mut_adm("i2c-membros-ok-0001"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    let depois = get(&a, TOK_ADM, "/api/v1/areas/trabalho").await.json()["area"]["membros"].clone();
    assert_eq!(antes, depois, "recusa sem efeito");

    // DELETE: área inexistente 404, membro inexistente 404, membro real para no Nível 3.
    let r = pedir(
        a.porta,
        "DELETE",
        "/api/v1/areas/nao-existe/membros/bob",
        &mut_adm("i2c-del-area-404"),
        None,
    )
    .await;
    assert_eq!(r.status, 404);
    let r = pedir(
        a.porta,
        "DELETE",
        "/api/v1/areas/trabalho/membros/ninguem",
        &mut_adm("i2c-del-membro-404"),
        None,
    )
    .await;
    assert_eq!(r.status, 404);
    let r = pedir(
        a.porta,
        "DELETE",
        "/api/v1/areas/trabalho/membros/bob",
        &mut_adm("i2c-del-bob-0001"),
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    let r = get(&a, TOK_BOB, "/api/v1/areas/trabalho").await;
    assert_eq!(r.status, 200, "bob continua membro");
}

// ------------------------------------------------------------ membros: CAS (A4)

/// Cria um desafio `admin_nivel3` de `adm` para `acao_codigo` e `alvo`; devolve o id.
async fn desafio_n3(a: &Ambiente, acao_codigo: &str, alvo: Value) -> String {
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/auth/nivel3/desafios",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&json!({ "acao_codigo": acao_codigo, "alvo": alvo }).to_string()),
    )
    .await;
    assert_eq!(
        r.status,
        200,
        "criar desafio n3: {}",
        String::from_utf8_lossy(&r.corpo)
    );
    r.json()["desafio_id"].as_str().unwrap().to_owned()
}

/// Confirma o desafio `id` de `adm` como o `/confirmar` faz depois da Passkey (cópia do
/// `confirmar_n3` de `i2a_pessoas.rs`).
async fn confirmar_n3(a: &Ambiente, id: &str) {
    let (acao_codigo, resumo): (String, String) =
        sqlx::query_as("SELECT acao_codigo, resumo_canonico_json FROM auth_desafios WHERE id = ?1")
            .bind(id)
            .fetch_one(a.srv.banco.pool_nucleo())
            .await
            .expect("desafio gravado");
    let conta = EstadoContaAuth {
        pessoa: "adm".to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel: PapelContaS4::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    };
    let agora = servico::util::agora_unix();
    let d = a
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: &acao_codigo,
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: agora,
            },
        )
        .await
        .expect("confirmar desafio");
    servico::i2_comum::guardar_confirmacao(&a.nucleo, &d, agora).expect("guardar confirmação");
}

/// Corpo do `PUT .../membros` de `trabalho` com `etag_base` e um desafio de Nível 3 já
/// confirmado para exatamente este corpo.
async fn corpo_membros_n3(a: &Ambiente, etag_base: &str, membros: Value) -> String {
    let d = desafio_n3(
        a,
        "areas.membros_definir",
        json!({ "etag_base": etag_base, "membros": membros, "area": "trabalho" }),
    )
    .await;
    confirmar_n3(a, &d).await;
    json!({ "etag_base": etag_base, "membros": membros, "desafio_id": d }).to_string()
}

/// `GET /api/v1/areas/trabalho` do administrador: (`etag` da área, `etag_membros`, membros).
async fn membros_trabalho(a: &Ambiente) -> (String, String, Value) {
    let r = get(a, TOK_ADM, "/api/v1/areas/trabalho").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let area = r.json()["area"].clone();
    (
        area["etag"].as_str().unwrap().to_owned(),
        area["etag_membros"].as_str().unwrap().to_owned(),
        area["membros"].clone(),
    )
}

fn pessoas_e_papeis(membros: &Value) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = membros
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["pessoa"].as_str().unwrap().to_owned(),
                m["papel_area"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn membros_cas_etag_gira_velho_da_409_e_replay_devolve_o_guardado() {
    let a = subir().await;
    garantir_ana(&a).await;
    let (etag_area0, e0, m0) = membros_trabalho(&a).await;
    assert!(
        pessoas_e_papeis(&m0).iter().any(|(p, _)| p == "bob"),
        "{m0}"
    );
    // A lista de `GET /areas` traz o mesmo `etag_membros` para o administrador.
    let r = get(&a, TOK_ADM, "/api/v1/areas").await;
    let lista = r.json()["areas"].clone();
    let t = lista
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "trabalho")
        .unwrap()
        .clone();
    assert_eq!(t["etag_membros"], json!(e0), "{t}");
    // Membro comum não recebe `etag_membros` (nem a lista).
    let r = get(&a, TOK_ANA, "/api/v1/areas/trabalho").await;
    assert!(r.json()["area"].get("etag_membros").is_none());

    // 1) Bob passa a somente_leitura: 200 com etag novo, igual ao de GET; a etag da área fica.
    let nova = json!([
        { "pessoa": "adm", "papel_area": "administrador" },
        { "pessoa": "ana", "papel_area": "operador" },
        { "pessoa": "bob", "papel_area": "somente_leitura" }
    ]);
    let corpo1 = corpo_membros_n3(&a, &e0, nova.clone()).await;
    let r1 = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &mut_adm("i2c-a4-cas-0001"),
        Some(&corpo1),
    )
    .await;
    assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.corpo));
    let e1 = r1.json()["etag_membros"].as_str().unwrap().to_owned();
    assert_ne!(e1, e0, "etag_membros gira quando a lista muda");
    let (etag_area1, e1_get, m1) = membros_trabalho(&a).await;
    assert_eq!(e1_get, e1);
    assert_eq!(
        etag_area1, etag_area0,
        "a etag da área (PATCH) não muda com os membros"
    );
    assert_eq!(pessoas_e_papeis(&m1), pessoas_e_papeis(&nova));

    // 2) PUT com o etag velho: 409 tipado com o atual, nada muda, a prova nem é pedida.
    let velha = json!([{ "pessoa": "adm", "papel_area": "administrador" }]);
    let corpo_velho =
        json!({ "etag_base": e0, "membros": velha, "desafio_id": "nao-chega-a-ser-lido" })
            .to_string();
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &mut_adm("i2c-a4-cas-velho"),
        Some(&corpo_velho),
    )
    .await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.codigo(), "area.conflito_versao");
    assert_eq!(r.json()["erro"]["detalhes"]["etag_atual"], json!(e1));
    let (_, e_depois, m_depois) = membros_trabalho(&a).await;
    assert_eq!(e_depois, e1);
    assert_eq!(
        pessoas_e_papeis(&m_depois),
        pessoas_e_papeis(&m1),
        "409 sem efeito"
    );
    let r = get(&a, TOK_BOB, "/api/v1/areas/trabalho").await;
    assert_eq!(r.status, 200, "bob continua membro");

    // 3) Replay: mesma chave e mesmo corpo devolvem a resposta guardada (o etag_base dela já
    // é velho, mas o fecho idempotente responde antes do CAS).
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &mut_adm("i2c-a4-cas-0001"),
        Some(&corpo1),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json(), r1.json(), "replay devolve o guardado");
    let (_, e_replay, _) = membros_trabalho(&a).await;
    assert_eq!(e_replay, e1, "replay não grava de novo");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn membros_cas_duas_escritas_concorrentes_uma_vence_outra_409() {
    let a = subir().await;
    garantir_ana(&a).await;
    let (_, e0, m0) = membros_trabalho(&a).await;

    // Aba A tira bob; aba B rebaixa ana. As duas leram a mesma lista (e0).
    let lista_a = json!([
        { "pessoa": "adm", "papel_area": "administrador" },
        { "pessoa": "ana", "papel_area": "operador" }
    ]);
    let lista_b = json!([
        { "pessoa": "adm", "papel_area": "administrador" },
        { "pessoa": "ana", "papel_area": "somente_leitura" },
        { "pessoa": "bob", "papel_area": "operador" }
    ]);
    let corpo_a = corpo_membros_n3(&a, &e0, lista_a.clone()).await;
    let corpo_b = corpo_membros_n3(&a, &e0, lista_b.clone()).await;
    let cab_a = mut_adm("i2c-a4-conc-a");
    let cab_b = mut_adm("i2c-a4-conc-b");
    let (ra, rb) = tokio::join!(
        pedir(
            a.porta,
            "PUT",
            "/api/v1/areas/trabalho/membros",
            &cab_a,
            Some(&corpo_a)
        ),
        pedir(
            a.porta,
            "PUT",
            "/api/v1/areas/trabalho/membros",
            &cab_b,
            Some(&corpo_b)
        ),
    );
    // Não depende de escalonamento: cada resposta é 200 ou 409 (o 409 vem do CAS antecipado se
    // uma terminou antes da outra começar, ou da transação do C3 se cruzaram); as duas 200 é
    // perda calada, as duas 409 é ninguém gravar com a base certa.
    for r in [&ra, &rb] {
        assert!(
            r.status == 200 || r.status == 409,
            "{}: {}",
            r.status,
            String::from_utf8_lossy(&r.corpo)
        );
        if r.status == 409 {
            assert_eq!(r.codigo(), "area.conflito_versao");
        }
    }
    assert!(
        !(ra.status == 200 && rb.status == 200),
        "duas 200 da mesma base: uma apagou a outra calada"
    );
    assert!(
        ra.status == 200 || rb.status == 200,
        "duas 409: ninguém gravou com a base certa"
    );
    let (vence, perde, lista_vence) = if ra.status == 200 {
        (&ra, &rb, &lista_a)
    } else {
        (&rb, &ra, &lista_b)
    };
    let e1 = vence.json()["etag_membros"].as_str().unwrap().to_owned();
    assert_eq!(perde.json()["erro"]["detalhes"]["etag_atual"], json!(e1));

    // Invariantes: o estado final é a lista de quem venceu; nenhum membro some sem estar fora
    // dela, e nada da perdedora entrou pela metade.
    let (_, e_final, m_final) = membros_trabalho(&a).await;
    assert_eq!(e_final, e1);
    let final_ = pessoas_e_papeis(&m_final);
    assert_eq!(final_, pessoas_e_papeis(lista_vence));
    for (p, _) in pessoas_e_papeis(&m0) {
        let na_vencedora = pessoas_e_papeis(lista_vence).iter().any(|(q, _)| *q == p);
        let no_final = final_.iter().any(|(q, _)| *q == p);
        assert_eq!(
            na_vencedora, no_final,
            "{p} sumiu ou ficou fora da lista vencedora"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn membros_delete_cas_opcional_e_atomico() {
    let a = subir().await;
    garantir_ana(&a).await;
    let (_, e0, _) = membros_trabalho(&a).await;

    // Muda a lista (bob vira somente_leitura) para e0 ficar velha.
    let nova = json!([
        { "pessoa": "adm", "papel_area": "administrador" },
        { "pessoa": "ana", "papel_area": "operador" },
        { "pessoa": "bob", "papel_area": "somente_leitura" }
    ]);
    let corpo = corpo_membros_n3(&a, &e0, nova).await;
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/areas/trabalho/membros",
        &mut_adm("i2c-a4b-del-put"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let e1 = r.json()["etag_membros"].as_str().unwrap().to_owned();

    // DELETE com etag velho: 409 antes da prova, nada muda.
    let r = pedir(
        a.porta,
        "DELETE",
        "/api/v1/areas/trabalho/membros/bob",
        &mut_adm("i2c-a4b-del-velho"),
        Some(&json!({ "etag_base": e0, "desafio_id": "nao-chega-a-ser-lido" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.codigo(), "area.conflito_versao");
    assert_eq!(r.json()["erro"]["detalhes"]["etag_atual"], json!(e1));
    let (_, e_depois, _) = membros_trabalho(&a).await;
    assert_eq!(e_depois, e1, "409 sem efeito");

    // Campo fora do contrato: 400.
    let r = pedir(
        a.porta,
        "DELETE",
        "/api/v1/areas/trabalho/membros/bob",
        &mut_adm("i2c-a4b-del-campo"),
        Some(&json!({ "etag": e1 }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.corpo));

    // DELETE com etag certo: 200, bob sai, a resposta traz o etag novo (o de GET).
    let d = desafio_n3(
        &a,
        "areas.membro_remover",
        json!({ "area": "trabalho", "pessoa": "bob" }),
    )
    .await;
    confirmar_n3(&a, &d).await;
    let r = pedir(
        a.porta,
        "DELETE",
        "/api/v1/areas/trabalho/membros/bob",
        &mut_adm("i2c-a4b-del-ok"),
        Some(&json!({ "etag_base": e1, "desafio_id": d }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let e2 = r.json()["etag_membros"].as_str().unwrap().to_owned();
    let (_, e_get, m2) = membros_trabalho(&a).await;
    assert_eq!(e_get, e2);
    assert_ne!(e2, e1);
    assert!(!pessoas_e_papeis(&m2).iter().any(|(p, _)| p == "bob"));
    assert!(pessoas_e_papeis(&m2).iter().any(|(p, _)| p == "ana"));
    let r = get(&a, TOK_BOB, "/api/v1/areas/trabalho").await;
    assert_eq!(r.status, 403, "bob perdeu acesso");

    // DELETE sem etag: remoção pontual de ana (os outros ficam).
    let d = desafio_n3(
        &a,
        "areas.membro_remover",
        json!({ "area": "trabalho", "pessoa": "ana" }),
    )
    .await;
    confirmar_n3(&a, &d).await;
    let r = pedir(
        a.porta,
        "DELETE",
        "/api/v1/areas/trabalho/membros/ana",
        &mut_adm("i2c-a4b-del-sem-etag"),
        Some(&json!({ "desafio_id": d }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let (_, _, m3) = membros_trabalho(&a).await;
    let m3 = pessoas_e_papeis(&m3);
    assert!(!m3.iter().any(|(p, _)| p == "ana"));
    assert!(m3.iter().any(|(p, _)| p == "adm"), "{m3:?}");
}

// ------------------------------------------------------------ backup

#[tokio::test]
async fn backup_leitura_so_admin_e_sem_credencial() {
    let a = subir().await;
    let pool = a.srv.banco.pool_nucleo();
    for (id, em, estado) in [
        ("bk-i2c-000000001", 10_i64, "ok"),
        ("bk-i2c-000000002", 20_i64, "rodando"),
    ] {
        sqlx::query(
            "INSERT INTO backup_execucoes (backup_id, tipo, estado, iniciado_por, iniciado_em) \
             VALUES (?1, 'manual', ?2, 'adm', ?3)",
        )
        .bind(id)
        .bind(estado)
        .bind(em)
        .execute(pool)
        .await
        .unwrap();
    }

    let r = get(&a, TOK_ANA, "/api/v1/config/backup").await;
    assert_eq!(r.status, 403);
    let r = get(&a, TOK_SVC, "/api/v1/config/backup").await;
    assert_eq!(r.status, 403);

    let r = get(&a, TOK_ADM, "/api/v1/config/backup").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let v = r.json();
    assert_eq!(v["configurado"], false);
    assert_eq!(v["agendado"], false);
    assert_eq!(v["em_andamento"], true);
    assert_eq!(v["execucoes"].as_array().unwrap().len(), 2);
    assert_eq!(v["ultima_execucao"]["backup_id"], "bk-i2c-000000002");
    let txt = String::from_utf8_lossy(&r.corpo);
    assert!(!txt.contains("credenciais"));
    assert!(!txt.contains("secret_access_key"));
}

#[tokio::test]
async fn backup_mutacoes_exigem_nivel3() {
    let a = subir().await;

    // Restaurar: membro 403, entrada inválida 400, entrada certa para no Nível 3.
    let ok = json!({
        "backup_id": "bk-i2c-000000001",
        "chave_backup": "chave-de-teste-nao-secreta",
        "confirmar_substituicao": true
    })
    .to_string();
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/backup/restaurar",
        &[bearer(TOK_ANA), origem(), acao(), idem("i2c-rest-ana-0001")],
        Some(&ok),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/backup/restaurar",
        &mut_adm("i2c-rest-sem-conf-01"),
        Some(
            &json!({
                "backup_id": "bk-i2c-000000001",
                "chave_backup": "chave-de-teste-nao-secreta",
                "confirmar_substituicao": false
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/backup/restaurar",
        &mut_adm("i2c-rest-id-ruim-01"),
        Some(
            &json!({
                "backup_id": "x",
                "chave_backup": "chave-de-teste-nao-secreta",
                "confirmar_substituicao": true
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/backup/restaurar",
        &mut_adm("i2c-rest-ok-000001"),
        Some(&ok),
    )
    .await;
    assert_eq!(r.status, 501);
    assert_eq!(r.codigo(), "servidor.nao_ligado");
    assert!(
        !String::from_utf8_lossy(&r.corpo).contains("chave-de-teste"),
        "a chave de backup nunca volta na resposta"
    );

    // Agora: sem prova para no Nível 3; com prova e sem configuração, 409 (nada roda).
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/backup/agora",
        &mut_adm("i2c-agora-000001"),
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    let d = desafio_n3(&a, "backup.agora", json!({})).await;
    confirmar_n3(&a, &d).await;
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/backup/agora",
        &mut_adm("i2c-agora-000002"),
        Some(&json!({ "desafio_id": d }).to_string()),
    )
    .await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.codigo(), "backup.nao_configurado");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM backup_execucoes")
        .fetch_one(a.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(n, 0, "nenhuma execução reservada");

    // Configurar: endpoint inseguro 400; entrada certa para no Nível 3.
    let cfg = |endpoint: &str| {
        json!({
            "endpoint_url": endpoint,
            "bucket": "bk-i2c",
            "bucket_privado": true,
            "access_key_id": "id-de-teste",
            "secret_access_key": "segredo-de-teste"
        })
        .to_string()
    };
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/config/backup",
        &mut_adm("i2c-cfg-http-00001"),
        Some(&cfg("http://127.0.0.1:9000")),
    )
    .await;
    assert_eq!(r.status, 400);
    assert!(!String::from_utf8_lossy(&r.corpo).contains("segredo-de-teste"));
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/config/backup",
        &mut_adm("i2c-cfg-ok-000001"),
        Some(&cfg("https://conta.r2.cloudflarestorage.com")),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert!(!String::from_utf8_lossy(&r.corpo).contains("segredo-de-teste"));
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/config/backup",
        &mut_adm("i2c-cfg-cron-00001"),
        Some(
            &json!({
                "endpoint_url": "https://conta.r2.cloudflarestorage.com",
                "bucket": "bk-i2c",
                "bucket_privado": true,
                "access_key_id": "id-de-teste",
                "secret_access_key": "segredo-de-teste",
                "horario_cron": "toda hora"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(r.codigo(), "backup.horario_invalido");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM backup_config")
        .fetch_one(a.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(n, 0, "nada gravado sem prova");
}

#[test]
fn backup_agendado_aceito_na_subida() {
    assert!(ConfigC3Admin::default().conferir().is_ok());
    let ligado = ConfigC3Admin {
        backup_agendado: true,
        ..ConfigC3Admin::default()
    };
    assert!(ligado.conferir().is_ok());
}

// ------------------------------------------------------------ ajudante

#[tokio::test]
async fn ajudante_estado_e_acoes_nao_ligados() {
    let a = subir().await;

    let r = get(&a, TOK_ANA, "/api/v1/config/ajudante/estado").await;
    assert_eq!(r.status, 403);
    // C0: sem soquete configurado, 200 com `ligado: false` (o resto em `c0_ajudante.rs`).
    let r = get(&a, TOK_ADM, "/api/v1/config/ajudante/estado").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["ligado"], false);
    assert_eq!(r.json()["motivo"], "nao_configurado");

    // Pacotes: nome inválido 400; pedido certo para no Nível 3 (o ajudante ausente daria 503
    // depois dele, mas o Nível 3 vem antes e falha fechado).
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/ajudante/pacotes",
        &mut_adm("i2c-pac-ruim-00001"),
        Some(&json!({ "pacotes": ["-rf"] }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/ajudante/pacotes",
        &mut_adm("i2c-pac-ok-000001"),
        Some(&json!({ "pacotes": ["ripgrep"] }).to_string()),
    )
    .await;
    assert_eq!(r.status, 501);

    // Isolamento: modo fora do contrato 400; pedido certo para no Nível 3.
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/ajudante/isolamento/conferir",
        &mut_adm("i2c-iso-ruim-00001"),
        Some(&json!({ "modo": "desligar" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/ajudante/isolamento/conferir",
        &mut_adm("i2c-iso-ok-000001"),
        Some(&json!({ "modo": "verificar" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 501);
    let r = pedir(
        a.porta,
        "POST",
        "/api/v1/config/ajudante/isolamento/conferir",
        &[bearer(TOK_BOB), origem(), acao(), idem("i2c-iso-bob-00001")],
        Some(&json!({ "modo": "verificar" }).to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn ajudante_operacoes_paginadas() {
    let a = subir().await;
    let pool = a.srv.banco.pool_nucleo();
    for (id, em) in [
        ("op-i2c-0000000000001", 5_i64),
        ("op-i2c-0000000000002", 5_i64),
        ("op-i2c-0000000000003", 7_i64),
    ] {
        sqlx::query(
            "INSERT INTO ajudante_operacoes \
             (id_operacao, origem_autorizacao, acao, solicitante_pessoa, alvo, criado_em) \
             VALUES (?1, 'admin_sessao', 'rede_ler', 'adm', 'estado', ?2)",
        )
        .bind(id)
        .bind(em)
        .execute(pool)
        .await
        .unwrap();
    }

    let r = get(&a, TOK_ANA, "/api/v1/config/ajudante/operacoes").await;
    assert_eq!(r.status, 403);
    let r = get(&a, TOK_ADM, "/api/v1/config/ajudante/operacoes?limite=0").await;
    assert_eq!(r.status, 400);
    let r = get(&a, TOK_ADM, "/api/v1/config/ajudante/operacoes?cursor=lixo").await;
    assert_eq!(r.status, 400);

    let r = get(&a, TOK_ADM, "/api/v1/config/ajudante/operacoes?limite=2").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    let v = r.json();
    let itens = v["itens"].as_array().unwrap();
    assert_eq!(itens.len(), 2);
    assert_eq!(itens[0]["id_operacao"], "op-i2c-0000000000003");
    assert_eq!(itens[1]["id_operacao"], "op-i2c-0000000000002");
    assert!(itens[0].get("desafio_n3_hash").is_none());
    let cursor = v["proximo_cursor"].as_str().unwrap().to_owned();

    let r = get(
        &a,
        TOK_ADM,
        &format!("/api/v1/config/ajudante/operacoes?limite=2&cursor={cursor}"),
    )
    .await;
    assert_eq!(r.status, 200);
    let v = r.json();
    let itens = v["itens"].as_array().unwrap();
    assert_eq!(itens.len(), 1);
    assert_eq!(itens[0]["id_operacao"], "op-i2c-0000000000001");
    assert!(v["proximo_cursor"].is_null());
}

#[tokio::test]
async fn backup_configurar_canonicaliza_endpoint_e_apara_campos_no_desafio() {
    let a = subir().await;
    let alvo = json!({
        "endpoint_url": "HTTPS://CONTA.R2.CLOUDFLARESTORAGE.COM:443/",
        "bucket": "  bk-i2c-canon  ",
        "prefixo": "  pasta/sub  ",
        "retencao": null,
        "horario_cron": "  0 4 * * *  "
    });
    let d = desafio_n3(&a, "backup.configurar", alvo).await;

    let resumo_json: String =
        sqlx::query_scalar("SELECT resumo_canonico_json FROM auth_desafios WHERE id = ?1")
            .bind(&d)
            .fetch_one(a.srv.banco.pool_nucleo())
            .await
            .unwrap();
    let resumo: Value = serde_json::from_str(&resumo_json).unwrap();
    assert_eq!(
        resumo["alvo"]["endpoint_url"],
        "https://conta.r2.cloudflarestorage.com"
    );
    assert_eq!(resumo["alvo"]["bucket"], "bk-i2c-canon");
    assert_eq!(resumo["alvo"]["prefixo"], "pasta/sub");
    assert_eq!(resumo["alvo"]["horario_cron"], "0 4 * * *");

    confirmar_n3(&a, &d).await;
    let r = pedir(
        a.porta,
        "PUT",
        "/api/v1/config/backup",
        &mut_adm("i2c-cfg-canon-000001"),
        Some(
            &json!({
                "endpoint_url": "HTTPS://CONTA.R2.CLOUDFLARESTORAGE.COM:443/",
                "bucket": "  bk-i2c-canon  ",
                "prefixo": "  pasta/sub  ",
                "bucket_privado": true,
                "access_key_id": "id-de-teste",
                "secret_access_key": "segredo-de-teste",
                "horario_cron": "  0 4 * * *  ",
                "desafio_id": d
            })
            .to_string(),
        ),
    )
    .await;
    // Passou pela conferência de alvo Nível 3 (para apenas na sonda/servidor R2).
    assert!(
        matches!(r.status, 501 | 502),
        "status={} {}",
        r.status,
        String::from_utf8_lossy(&r.corpo)
    );
    assert!(
        matches!(
            r.codigo().as_str(),
            "servidor.nao_ligado" | "backup.sonda_r2_falhou"
        ),
        "codigo={}",
        r.codigo()
    );
}
