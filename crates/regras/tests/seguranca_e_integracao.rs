#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_fundacao::esquema::{ConjuntoBancos, abrir_conjunto_bancos};
use nucleo_regras::fluxo::{
    ConversaDados, aba_precisa_colisoes_escopo, calcular_colisoes_escopo, trecho_do_pedido,
};
use nucleo_regras::regras::{
    AreaDefinicao, ConfigRegras, EntradaConferirModo, EntradaConfig, EntradaCriarItem,
    EntradaMudarConversa, EntradaResponderDuvida, OpcoesEstado, ResultadoEntregaItem,
    ServicoRegras, sem_marcas_orq,
};
use sqlx::{Row, SqlitePool};

const BASE_T: i64 = 1_800_000_000_000;
const MIN: i64 = 60_000;

fn pessoa_tela(email: &str, nome: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: nome.to_owned(),
        usuario: nome.to_ascii_lowercase(),
        via: "tela".to_owned(),
        eh_ponte: false,
    }
}

fn cfg_teste() -> ConfigRegras {
    ConfigRegras {
        area_casa: "trabalho".to_owned(),
        areas: vec![AreaDefinicao {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            caminho: "/tmp/trabalho".to_owned(),
            membros: vec!["ana".to_owned(), "bia".to_owned()],
        }],
        pasta_agente: PathBuf::from("/tmp/orq-regras-seg-agente"),
        opcoes_conta_json: None,
    }
}

async fn criar_servico() -> (tempfile::TempDir, ConjuntoBancos, ServicoRegras) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bancos = abrir_conjunto_bancos(tmp.path())
        .await
        .expect("abrir conjunto bancos");
    let svc = ServicoRegras::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        cfg_teste(),
        None,
    );
    (tmp, bancos, svc)
}

async fn inserir_conversa(
    nucleo: &SqlitePool,
    email: &str,
    sessao: &str,
    titulo: &str,
    t: i64,
) -> i64 {
    sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', ?, ?, 'geral', 'trabalho', 'ativa', 1, 'trabalhando', ?, ?, ?) \
         RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(titulo)
    .bind(t)
    .bind(t)
    .bind(t)
    .fetch_one(nucleo)
    .await
    .expect("inserir conv")
    .try_get("id")
    .expect("id")
}

// ── 1. Anti-IDOR em vistas, dúvidas, entregas, lotes e itens ───────────────────────────────────

#[tokio::test]
async fn anti_idor_vistas_duvidas_entregas_e_lotes() {
    let (_tmp, bancos, svc) = criar_servico().await;
    let nucleo = &bancos.nucleo.pool;
    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    let bia = pessoa_tela("bia@exemplo.com", "Bia");
    svc.tocar_pessoa(&ana, BASE_T).await.expect("ana");
    svc.tocar_pessoa(&bia, BASE_T).await.expect("bia");

    let sess_ana = "aaaa0001-1111-4111-8111-111111111111";
    let c_ana = inserir_conversa(
        nucleo,
        &ana.email,
        sess_ana,
        "Segredo comercial da Ana",
        BASE_T,
    )
    .await;

    // Bia nao consegue marcar conversa da Ana como vista
    let vistas_bia = svc
        .marcar_conversas_vistas(&bia, &[c_ana], BASE_T + 1_000)
        .await
        .expect("vistas bia");
    assert_eq!(vistas_bia, 0);
    let visto_ana: Option<i64> = sqlx::query("SELECT visto_em FROM conversas WHERE id = ?")
        .bind(c_ana)
        .fetch_one(nucleo)
        .await
        .expect("sel")
        .try_get("visto_em")
        .expect("col");
    assert!(visto_ana.is_none());

    // Duvida da Ana: Bia nao responde, nao descarta, nao reabre
    let ana_chat = PessoaAgenda {
        via: "chat".to_owned(),
        ..ana.clone()
    };
    let d_ana = svc
        .perguntar_pelo_chat(
            &ana_chat,
            sess_ana,
            "Confirma margem?",
            &[],
            None,
            BASE_T + 2_000,
        )
        .await
        .expect("duvida ana");

    assert!(
        svc.responder_duvida(
            &bia,
            d_ana,
            &EntradaResponderDuvida {
                resposta: "sim".to_owned(),
                ..Default::default()
            },
            BASE_T + 3_000,
        )
        .await
        .is_err()
    );
    assert!(
        svc.descartar_duvida(&bia, d_ana, BASE_T + 3_000)
            .await
            .is_err()
    );
    assert!(
        svc.reabrir_duvida(&bia, d_ana, BASE_T + 3_000)
            .await
            .is_err()
    );

    // Entrega da Ana: Bia nao aprova lote nem manda subida
    let e_ana: i64 = sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
         sobe, estado, criado_em, atualizado_em) \
         VALUES (?, ?, 'faturamento', 'faturamento', 'fix/x', ?, 'muda', 'prod', 'release', 'pronta', ?, ?) \
         RETURNING id",
    )
    .bind(&ana.email)
    .bind(c_ana)
    .bind("a".repeat(40))
    .bind(BASE_T)
    .bind(BASE_T)
    .fetch_one(nucleo)
    .await
    .expect("e_ana")
    .try_get("id")
    .expect("id");

    assert!(
        svc.aprovar_lote(&bia, &[e_ana], false, BASE_T + 4_000)
            .await
            .is_err()
    );
    assert!(
        svc.mandar_subida(&bia, e_ana, false, BASE_T + 4_000)
            .await
            .is_err()
    );

    // Item da Ana: Bia nao entrega
    let it_ana = svc
        .criar_item(
            &ana,
            &EntradaCriarItem {
                texto: "Item privado Ana".to_owned(),
                conversa: Some(c_ana),
                ..Default::default()
            },
            false,
            BASE_T + 5_000,
        )
        .await
        .expect("item ana");
    assert!(
        svc.entregar(&bia, it_ana.id, false, false, None, BASE_T + 6_000)
            .await
            .is_err()
    );
}

// ── 2. Rollback atômico em `aprovar_lote` (R21) ─────────────────────────────────────────────────

#[tokio::test]
async fn aprovar_lote_rollback_atomico_quando_produto_ocupado_ou_conflito() {
    let (_tmp, bancos, svc) = criar_servico().await;
    let nucleo = &bancos.nucleo.pool;
    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    svc.tocar_pessoa(&ana, BASE_T).await.expect("ana");

    let cid = inserir_conversa(
        nucleo,
        &ana.email,
        "bbbb0001-1111-4111-8111-111111111111",
        "Deploy",
        BASE_T,
    )
    .await;

    let mut ids = Vec::new();
    for (idx, br) in ["fix/1", "fix/2", "fix/3"].iter().enumerate() {
        let estado = if idx == 2 { "subindo" } else { "pronta" };
        let eid: i64 = sqlx::query(
            "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
             sobe, estado, criado_em, atualizado_em) \
             VALUES (?, ?, 'checkout', 'checkout', ?, ?, 'm', 'prod', 'release', ?, ?, ?) \
             RETURNING id",
        )
        .bind(&ana.email)
        .bind(cid)
        .bind(br)
        .bind(format!("{:040x}", idx + 1))
        .bind(estado)
        .bind(BASE_T - 10 * MIN)
        .bind(BASE_T - 10 * MIN)
        .fetch_one(nucleo)
        .await
        .expect("ent")
        .try_get("id")
        .expect("id");
        ids.push(eid);
    }

    // Produto 'checkout' ja tem ids[2] em estado 'subindo': aprovar [ids[0], ids[1]] deve falhar
    // com 409 sem criar lote e sem alterar ids[0] ou ids[1].
    let err = svc
        .aprovar_lote(&ana, &[ids[0], ids[1]], false, BASE_T)
        .await
        .expect_err("deve recusar produto ocupado");
    assert_eq!(err.status, 409);

    let lotes_qtd: i64 = sqlx::query("SELECT COUNT(*) AS n FROM lotes")
        .fetch_one(nucleo)
        .await
        .expect("cnt")
        .try_get("n")
        .expect("n");
    assert_eq!(lotes_qtd, 0, "nenhum lote orfao pode sobrar apos rollback");

    for eid in [ids[0], ids[1]] {
        let est: String = sqlx::query("SELECT estado FROM entregas WHERE id = ?")
            .bind(eid)
            .fetch_one(nucleo)
            .await
            .expect("sel")
            .try_get("estado")
            .expect("col");
        assert_eq!(est, "pronta");
    }
}

// ── 3. CAS antes de efeitos colaterais em `entregar` (R12) e `marcar_entregue` (R13) ────────────

#[tokio::test]
async fn entregar_cas_antes_efeitos_e_marcar_entregue_nunca_ressuscita_cancelado() {
    let (_tmp, bancos, svc) = criar_servico().await;
    let nucleo = &bancos.nucleo.pool;
    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    svc.tocar_pessoa(&ana, BASE_T).await.expect("ana");

    let cid = inserir_conversa(
        nucleo,
        &ana.email,
        "cccc0001-1111-4111-8111-111111111111",
        "Infra",
        BASE_T,
    )
    .await;

    let criado = svc
        .criar_item(
            &ana,
            &EntradaCriarItem {
                texto: "Ajustar indice SQL".to_owned(),
                conversa: Some(cid),
                ..Default::default()
            },
            false,
            BASE_T,
        )
        .await
        .expect("criar");

    // Duas chamadas concorrentes sobre o mesmo item: exatamente 1 vence o CAS
    let (r1, r2) = tokio::join!(
        svc.entregar(&ana, criado.id, false, false, None, BASE_T + 2_000),
        svc.entregar(&ana, criado.id, false, false, None, BASE_T + 2_000),
    );
    let abrir_qtd = [&r1, &r2]
        .iter()
        .filter(|r| matches!(r, Ok(ResultadoEntregaItem::Abrir { .. })))
        .count();
    assert_eq!(
        abrir_qtd, 1,
        "exatamente 1 entrega pode vencer o CAS: {r1:?} vs {r2:?}"
    );

    // Chamada subsequente sem forcar devolve 409 sem mutacoes
    let err2 = svc
        .entregar(&ana, criado.id, false, false, None, BASE_T + 2_500)
        .await
        .expect_err("ja entregando");
    assert_eq!(err2.status, 409);

    // Se o item for cancelado no meio, marcar_entregue NAO pode ressuscitar
    sqlx::query("UPDATE itens SET estado = 'cancelado' WHERE id = ?")
        .bind(criado.id)
        .execute(nucleo)
        .await
        .expect("cancelar");
    let res_marcar = svc
        .marcar_entregue(&ana, criado.id, None, BASE_T + 3_000)
        .await
        .expect("marcar cancelado");
    assert!(!res_marcar);
    let est_final: String = sqlx::query("SELECT estado FROM itens WHERE id = ?")
        .bind(criado.id)
        .fetch_one(nucleo)
        .await
        .expect("sel")
        .try_get("estado")
        .expect("col");
    assert_eq!(est_final, "cancelado");
}

// ── 4. S01 leitura pura em `estado()` + S02 backfill `conv_do_pedido` > 400 conversas ───────────

#[tokio::test]
async fn estado_leitura_pura_s01_e_backfill_s02_alem_de_400_conversas() {
    let (_tmp, bancos, svc) = criar_servico().await;
    let nucleo = &bancos.nucleo.pool;
    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    svc.tocar_pessoa(&ana, BASE_T - 100_000).await.expect("ana");

    // Cria 1 conversa muito antiga vinculada a um item recente + 405 conversas mais novas
    let cid_antiga = inserir_conversa(
        nucleo,
        &ana.email,
        "dddd0000-1111-4111-8111-111111111111",
        "Conversa antiga do item",
        BASE_T - 10_000_000,
    )
    .await;
    let it_id: i64 = sqlx::query(
        "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, \
         criado_em, decidido_em, entregue_em) \
         VALUES (?, 'Pedido em conversa antiga', 'trabalho', 'entregue', 'existente', ?, ?, ?, ?) \
         RETURNING id",
    )
    .bind(&ana.email)
    .bind(cid_antiga)
    .bind(BASE_T - 10 * MIN)
    .bind(BASE_T - 10 * MIN)
    .bind(BASE_T - 9 * MIN)
    .fetch_one(nucleo)
    .await
    .expect("item")
    .try_get("id")
    .expect("id");

    let mut tx = nucleo.begin().await.expect("tx");
    for i in 1..=405i64 {
        sqlx::query(
            "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
             orquestrada, situacao, ultima_atividade, criado_em, atualizado_em) \
             VALUES (?, 'claude', ?, ?, 'geral', 'trabalho', 'ativa', 1, 'concluida', ?, ?, ?)",
        )
        .bind(&ana.email)
        .bind(format!("dddd{i:04}-1111-4111-8111-111111111111"))
        .bind(format!("Conv recente {i}"))
        .bind(BASE_T - 406 + i)
        .bind(BASE_T - 406 + i)
        .bind(BASE_T - 406 + i)
        .execute(&mut *tx)
        .await
        .expect("ins 405");
    }
    tx.commit().await.expect("commit");

    let visto_antes: i64 = sqlx::query("SELECT visto_em FROM pessoas WHERE email = ?")
        .bind(&ana.email)
        .fetch_one(nucleo)
        .await
        .expect("visto antes")
        .try_get("visto_em")
        .expect("col");

    // S01: estado() nao pode mutar pessoas.visto_em
    let st = svc
        .estado(&ana, &OpcoesEstado::default(), BASE_T)
        .await
        .expect("estado");
    let visto_depois: i64 = sqlx::query("SELECT visto_em FROM pessoas WHERE email = ?")
        .bind(&ana.email)
        .fetch_one(nucleo)
        .await
        .expect("visto depois")
        .try_get("visto_em")
        .expect("col");
    assert_eq!(
        visto_antes, visto_depois,
        "S01: estado() deve ser leitura pura"
    );

    // S02: embora cid_antiga esteja fora das 400 conversas mais recentes, o backfill garante o item
    assert!(st.conversas.len() <= 400);
    assert!(!st.conversas.iter().any(|c| c.id == cid_antiga));
    let it_row = st
        .itens
        .iter()
        .find(|x| x.id == it_id)
        .expect("item presente");
    assert_eq!(it_row.conversa_id, Some(cid_antiga));
    assert_eq!(
        it_row.conversa_titulo.as_deref(),
        Some("Conversa antiga do item"),
        "S02: backfill deve hidratar o titulo/fluxo da conversa alem do limite de 400"
    );
}

// ── 5. S12: colisões de escopo com redação estrangeira, BFS de ancestrais e skip `?aba=` ───────

#[tokio::test]
async fn colisoes_escopo_s12_redacao_estrangeira_ancestrais_teto_e_skip_aba() {
    assert!(aba_precisa_colisoes_escopo(""));
    assert!(aba_precisa_colisoes_escopo("caixa"));
    assert!(aba_precisa_colisoes_escopo("conversas"));
    assert!(aba_precisa_colisoes_escopo("desktop"));
    assert!(!aba_precisa_colisoes_escopo("duvidas"));
    assert!(!aba_precisa_colisoes_escopo("subir"));
    assert!(!aba_precisa_colisoes_escopo("agendados"));

    let (_tmp, bancos, svc) = criar_servico().await;
    let nucleo = &bancos.nucleo.pool;
    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    let bia = pessoa_tela("bia@exemplo.com", "Bia");
    svc.tocar_pessoa(&ana, BASE_T).await.expect("ana");
    svc.tocar_pessoa(&bia, BASE_T).await.expect("bia");

    let c_ana = inserir_conversa(
        nucleo,
        &ana.email,
        "eeee0001-1111-4111-8111-111111111111",
        "Refactor auth Ana",
        BASE_T,
    )
    .await;
    // Filha da c_ana no mesmo arquivo -> NAO deve colidir (BFS exclui ancestrais/filhas)
    let c_filha = inserir_conversa(
        nucleo,
        &ana.email,
        "eeee0002-1111-4111-8111-111111111111",
        "Subchat da Ana",
        BASE_T,
    )
    .await;
    sqlx::query("UPDATE conversas SET mae_id = ? WHERE id = ?")
        .bind(c_ana)
        .bind(c_filha)
        .execute(nucleo)
        .await
        .expect("mae_id");

    // Conversa da Bia tocando o mesmo arquivo: titulo da Bia NAO pode vazar para a Ana
    let c_bia = inserir_conversa(
        nucleo,
        &bia.email,
        "eeee0003-1111-4111-8111-111111111111",
        "CONFIDENCIAL salario diretoria",
        BASE_T,
    )
    .await;

    let escopo_json = format!(r#"{{"arquivos":["src/auth.rs"],"recursos":[],"em":{BASE_T}}}"#);
    for cid in [c_ana, c_filha, c_bia] {
        sqlx::query("UPDATE conversas SET escopo = ? WHERE id = ?")
            .bind(&escopo_json)
            .bind(cid)
            .execute(nucleo)
            .await
            .expect("set escopo");
    }

    // Com ?aba=duvidas: pula o calculo de colisoes (colisoes_calculadas = false)
    let st_duv = svc
        .estado(
            &ana,
            &OpcoesEstado {
                aba: "duvidas".to_owned(),
                ..Default::default()
            },
            BASE_T,
        )
        .await
        .expect("estado duvidas");
    assert!(!st_duv.colisoes_calculadas);

    // Com ?aba=conversas: calcula colisoes, exclui filha e redige titulo estrangeiro da Bia
    let st_hoje = svc
        .estado(
            &ana,
            &OpcoesEstado {
                aba: "conversas".to_owned(),
                ..Default::default()
            },
            BASE_T,
        )
        .await
        .expect("estado conversas");
    assert!(st_hoje.colisoes_calculadas);
    let row_ana = st_hoje
        .conversas
        .iter()
        .find(|c| c.id == c_ana)
        .expect("row ana");
    let esc = row_ana.escopo.as_ref().expect("escopo na tela");
    assert_eq!(
        esc.colisoes.len(),
        1,
        "deve ignorar c_filha e apontar apenas c_bia"
    );
    assert_eq!(esc.colisoes[0].conversa, c_bia);
    assert!(esc.colisoes[0].alheia);
    assert!(
        !esc.colisoes[0].titulo.contains("CONFIDENCIAL"),
        "titulo estrangeiro vazou: {}",
        esc.colisoes[0].titulo
    );
    assert_eq!(esc.colisoes[0].titulo, "conversa de Bia");

    // Verifica tambem teto de 5 colisoes por conversa diretamente em calcular_colisoes_escopo
    let mut muitas = Vec::new();
    for i in 1..=8i64 {
        muitas.push(ConversaDados {
            id: i,
            email: "ana@exemplo.com".to_owned(),
            agente: "claude".to_owned(),
            sessao: Some(format!("ffff{i:04}-1111-4111-8111-111111111111")),
            titulo: format!("Conv {i}"),
            area: "geral".to_owned(),
            area_trabalho: "trabalho".to_owned(),
            situacao: "trabalhando".to_owned(),
            estado: "ativa".to_owned(),
            orquestrada: true,
            cwd: "/tmp/trabalho".to_owned(),
            ultima_atividade: Some(BASE_T),
            criado_em: BASE_T,
            atualizado_em: BASE_T,
            escopo: escopo_json.clone(),
            ..Default::default()
        });
    }
    let nomes = HashMap::from([("ana@exemplo.com".to_owned(), "Ana".to_owned())]);
    let pais: HashMap<i64, Vec<i64>> = HashMap::new();
    let aut = HashSet::from(["ana@exemplo.com".to_owned()]);
    let cols = calcular_colisoes_escopo(
        "ana@exemplo.com",
        "trabalho",
        &aut,
        &muitas,
        &pais,
        &nomes,
        BASE_T,
    );
    assert_eq!(
        cols.get(&1).map(|e| e.colisoes.len()),
        Some(5),
        "teto de 5 colisoes/conversa"
    );
}

// ── 6. UTF-8 multibyte / emoji + guarda estática anti `Row::get(` ───────────────────────────────

#[test]
fn utf8_multibyte_sem_panic_e_zero_row_get_em_src() {
    let texto = "Olá 🚀 coração 日本語 café ção 😀 teste longo com emojis 🔥🔥🔥";
    for n in 0..=40 {
        let out = trecho_do_pedido(texto, n);
        assert!(out.is_char_boundary(out.len()));
    }

    let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for ent in std::fs::read_dir(&src_dir).expect("read_dir src") {
        let p = ent.expect("entry").path();
        if p.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let body = std::fs::read_to_string(&p).expect("read src");
        assert!(
            !body.contains("row.get(") && !body.contains("r.get("),
            "uso proibido de sqlx::Row::get em {}",
            p.display()
        );
    }
}

// ── 7. Fase 0A (tela_com_login) em configurar/aprovar_lote/voltar_lote + teto RAM modo_fora ────

#[tokio::test]
async fn autorizacao_fase0a_e_teto_ram_modo_fora() {
    let (_tmp, bancos, svc) = criar_servico().await;
    let nucleo = &bancos.nucleo.pool;
    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    let ana_chat = PessoaAgenda {
        via: "chat".to_owned(),
        ..ana.clone()
    };
    let ana_ponte = PessoaAgenda {
        eh_ponte: true,
        ..ana.clone()
    };
    svc.tocar_pessoa(&ana, BASE_T).await.expect("ana");

    // Chat e ponte NAO podem alterar preferencias nem aprovar/voltar lotes
    assert_eq!(
        svc.configurar(
            &ana_chat,
            &EntradaConfig {
                subida_auto: Some("todas".to_owned()),
                ..Default::default()
            },
            BASE_T,
        )
        .await
        .expect_err("chat configurar")
        .status,
        403
    );
    assert_eq!(
        svc.configurar(
            &ana_ponte,
            &EntradaConfig {
                permissao: Some("bypass".to_owned()),
                ..Default::default()
            },
            BASE_T,
        )
        .await
        .expect_err("ponte configurar")
        .status,
        403
    );

    let cid = inserir_conversa(
        nucleo,
        &ana.email,
        "99990001-1111-4111-8111-111111111111",
        "Subida",
        BASE_T,
    )
    .await;
    let eid: i64 = sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
         sobe, estado, criado_em, atualizado_em) \
         VALUES (?, ?, 'prod', 'prod', 'fix/a', ?, 'm', 'prod', 'release', 'pronta', ?, ?) \
         RETURNING id",
    )
    .bind(&ana.email)
    .bind(cid)
    .bind("a".repeat(40))
    .bind(BASE_T)
    .bind(BASE_T)
    .fetch_one(nucleo)
    .await
    .expect("e")
    .try_get("id")
    .expect("id");

    assert_eq!(
        svc.aprovar_lote(&ana_chat, &[eid], false, BASE_T)
            .await
            .expect_err("chat aprovar_lote")
            .status,
        403
    );
    assert_eq!(
        svc.aprovar_lote(&ana_ponte, &[eid], false, BASE_T)
            .await
            .expect_err("ponte aprovar_lote")
            .status,
        403
    );
    assert_eq!(
        svc.aprovar_lote(&ana, &[eid], true, BASE_T)
            .await
            .expect_err("tela auto=true")
            .status,
        403
    );
    assert_eq!(
        svc.voltar_lote(&ana_chat, 1, BASE_T)
            .await
            .expect_err("chat voltar_lote")
            .status,
        403
    );

    // Teto RAM de modo_fora (256 entradas): inserir 300 emails despeja os mais antigos
    let pedidos = vec!["bypassPermissions".to_owned()];
    for i in 0..300i64 {
        let em = format!("u{i}@exemplo.com");
        let _ = svc
            .conferir_modo(&EntradaConferirModo {
                email: &em,
                pedidos: &pedidos,
                agente: "claude",
                modo_nasceu: Some("default"),
                alvo: "conv",
                existente: false,
                t: BASE_T + i,
            })
            .await
            .expect("conferir_modo");
    }
    assert!(
        svc.modo_fora_de("u0@exemplo.com", BASE_T + 300).is_none(),
        "entrada mais antiga deve ter sido despejada pelo teto de 256"
    );
    assert!(
        svc.modo_fora_de("u299@exemplo.com", BASE_T + 300).is_some(),
        "entrada mais recente deve permanecer"
    );
}

// ── 8. Bloco 1: IDOR cross-área em estado, definir_area_pessoa e S12 ────────────────

#[tokio::test]
async fn bloco1_idor_cross_area_estado_definir_area_e_s12() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bancos = abrir_conjunto_bancos(tmp.path())
        .await
        .expect("abrir conjunto");
    let cfg = ConfigRegras {
        area_casa: "trabalho".to_owned(),
        areas: vec![
            AreaDefinicao {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                caminho: "/tmp/trabalho".to_owned(),
                membros: vec!["ana".to_owned(), "bia".to_owned()],
            },
            AreaDefinicao {
                id: "financeiro".to_owned(),
                nome: "Financeiro".to_owned(),
                caminho: "/tmp/financeiro".to_owned(),
                membros: vec!["bia".to_owned()],
            },
        ],
        pasta_agente: PathBuf::from("/tmp/orq-regras-seg-b1"),
        opcoes_conta_json: None,
    };
    let svc = ServicoRegras::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        cfg,
        None,
    );
    let nucleo = &bancos.nucleo.pool;

    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    let bia = pessoa_tela("bia@exemplo.com", "Bia");
    let carlos = pessoa_tela("carlos@exemplo.com", "Carlos"); // fora de todas as areas
    svc.tocar_pessoa(&ana, BASE_T).await.expect("ana");
    svc.tocar_pessoa(&bia, BASE_T).await.expect("bia");
    svc.tocar_pessoa(&carlos, BASE_T).await.expect("carlos");

    // 1) definir_area_pessoa: Ana nao pertence a financeiro -> 403; Bia pertence -> Ok
    assert_eq!(
        svc.definir_area_pessoa(&ana, "financeiro", BASE_T)
            .await
            .expect_err("ana nao pertence a financeiro")
            .status,
        403
    );
    assert_eq!(
        svc.definir_area_pessoa(&ana, "inexistente", BASE_T)
            .await
            .expect_err("area inexistente")
            .status,
        403
    );
    svc.definir_area_pessoa(&bia, "financeiro", BASE_T)
        .await
        .expect("bia pertence a financeiro");

    let esc_json = format!(r#"{{"arquivos":["src/saldo.rs"],"recursos":[],"em":{BASE_T}}}"#);

    // 2) Insere 210 conversas com escopo na area 'financeiro' (da Bia) para tentar starvation do LIMIT 200
    let mut tx = nucleo.begin().await.expect("tx");
    for i in 1..=210i64 {
        sqlx::query(
            "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
             orquestrada, situacao, escopo, ultima_atividade, criado_em, atualizado_em) \
             VALUES (?, 'claude', ?, ?, 'fin', 'financeiro', 'ativa', 1, 'trabalhando', ?, ?, ?, ?)",
        )
        .bind(&bia.email)
        .bind(format!("f100{i:04}-1111-4111-8111-111111111111"))
        .bind(format!("Segredo financeiro {i}"))
        .bind(&esc_json)
        .bind(BASE_T + 10_000 + i)
        .bind(BASE_T + 10_000 + i)
        .bind(BASE_T + 10_000 + i)
        .execute(&mut *tx)
        .await
        .expect("ins fin");
    }
    tx.commit().await.expect("commit");

    // Conversas de Ana e Bia na area 'trabalho' com o mesmo arquivo
    let c_ana_trab = inserir_conversa(
        nucleo,
        &ana.email,
        "a1000001-1111-4111-8111-111111111111",
        "Trabalho Ana",
        BASE_T,
    )
    .await;
    let c_bia_trab = inserir_conversa(
        nucleo,
        &bia.email,
        "b1000001-1111-4111-8111-111111111111",
        "SIGILO Bia",
        BASE_T,
    )
    .await;
    let c_carlos = inserir_conversa(
        nucleo,
        &carlos.email,
        "c1000001-1111-4111-8111-111111111111",
        "Isolada Carlos",
        BASE_T,
    )
    .await;
    for cid in [c_ana_trab, c_bia_trab, c_carlos] {
        sqlx::query("UPDATE conversas SET escopo = ? WHERE id = ?")
            .bind(&esc_json)
            .bind(cid)
            .execute(nucleo)
            .await
            .expect("escopo");
    }

    // 3) Ana pede area_pedida = 'financeiro': cai para 'trabalho' (nao vaza financeiro) e S12 NAO sofre starvation!
    let st_ana = svc
        .estado(
            &ana,
            &OpcoesEstado {
                area_pedida: Some("financeiro".to_owned()),
                aba: "conversas".to_owned(),
                ..Default::default()
            },
            BASE_T + 20_000,
        )
        .await
        .expect("estado ana");
    assert_eq!(st_ana.area, "trabalho");
    assert!(
        !st_ana
            .conversas
            .iter()
            .any(|c| c.titulo.contains("Segredo financeiro")),
        "Ana nao pode ver conversas de financeiro"
    );
    let row_ana = st_ana
        .conversas
        .iter()
        .find(|c| c.id == c_ana_trab)
        .expect("conv ana");
    let esc_ana = row_ana.escopo.as_ref().expect("escopo ana");
    assert_eq!(
        esc_ana.colisoes.len(),
        1,
        "210 escopos em financeiro nao podem causar starvation do LIMIT 200 em trabalho"
    );
    assert_eq!(esc_ana.colisoes[0].conversa, c_bia_trab);
    assert_eq!(esc_ana.colisoes[0].titulo, "conversa de Bia");

    // 4) Carlos (fora de todas as areas) pede 'financeiro' ou 'trabalho': ve apenas a propria conversa e 0 colisoes alheias
    let st_carlos = svc
        .estado(
            &carlos,
            &OpcoesEstado {
                area_pedida: Some("financeiro".to_owned()),
                aba: "conversas".to_owned(),
                ..Default::default()
            },
            BASE_T + 20_000,
        )
        .await
        .expect("estado carlos");
    assert_eq!(st_carlos.area, "trabalho");
    assert_eq!(st_carlos.conversas.len(), 1);
    assert_eq!(st_carlos.conversas[0].id, c_carlos);
    assert!(
        st_carlos.conversas[0]
            .escopo
            .as_ref()
            .expect("esc carlos")
            .colisoes
            .is_empty(),
        "usuario fora da area nao pode ver colisoes nem escopos de terceiros"
    );

    // 5) calcular_colisoes_escopo direto: conversa de usuario nao autorizado nao entra no mapa de saida
    let conv_ana_d = ConversaDados {
        id: 10,
        email: ana.email.clone(),
        estado: "ativa".to_owned(),
        situacao: "trabalhando".to_owned(),
        area_trabalho: "trabalho".to_owned(),
        escopo: esc_json.clone(),
        ultima_atividade: Some(BASE_T),
        atualizado_em: BASE_T,
        ..Default::default()
    };
    let conv_intruder = ConversaDados {
        id: 20,
        email: carlos.email.clone(),
        estado: "ativa".to_owned(),
        situacao: "trabalhando".to_owned(),
        area_trabalho: "trabalho".to_owned(),
        escopo: esc_json,
        ultima_atividade: Some(BASE_T),
        atualizado_em: BASE_T,
        ..Default::default()
    };
    let aut = HashSet::from([ana.email.clone()]);
    let out = calcular_colisoes_escopo(
        &ana.email,
        "trabalho",
        &aut,
        &[conv_ana_d, conv_intruder],
        &HashMap::new(),
        &HashMap::new(),
        BASE_T,
    );
    assert!(out.contains_key(&10));
    assert!(
        !out.contains_key(&20),
        "conversa nao autorizada nao pode sair em out"
    );
    assert!(out[&10].colisoes.is_empty());
}

// ── 9. Bloco 2: Fase 0A (tela_com_login / !eh_ponte) em todas mutações humanas ──────────

#[tokio::test]
async fn bloco2_fase0a_tela_com_login_em_todas_mutacoes_humanas() {
    let (_tmp, bancos, svc) = criar_servico().await;
    let nucleo = &bancos.nucleo.pool;
    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    let ana_chat = PessoaAgenda {
        via: "chat".to_owned(),
        ..ana.clone()
    };
    let ana_ponte = PessoaAgenda {
        eh_ponte: true,
        ..ana.clone()
    };
    svc.tocar_pessoa(&ana, BASE_T).await.expect("ana");

    let sess = "b2000001-1111-4111-8111-111111111111";
    let cid = inserir_conversa(nucleo, &ana.email, sess, "Frente B2", BASE_T).await;

    // 1) criar_item: ponte (eh_ponte=true) recebe autoridade='app', nunca 'pessoa'
    let it_ponte = svc
        .criar_item(
            &ana_ponte,
            &EntradaCriarItem {
                texto: "Item via ponte".to_owned(),
                ..Default::default()
            },
            true,
            BASE_T,
        )
        .await
        .expect("criar ponte");
    let aut_ponte: String = sqlx::query("SELECT autoridade FROM itens WHERE id = ?")
        .bind(it_ponte.id)
        .fetch_one(nucleo)
        .await
        .expect("sel")
        .try_get("autoridade")
        .expect("col");
    assert_eq!(aut_ponte, "app");

    let it_tela = svc
        .criar_item(
            &ana,
            &EntradaCriarItem {
                texto: "Item via tela real".to_owned(),
                ..Default::default()
            },
            true,
            BASE_T + 1_000,
        )
        .await
        .expect("criar tela");
    let aut_tela: String = sqlx::query("SELECT autoridade FROM itens WHERE id = ?")
        .bind(it_tela.id)
        .fetch_one(nucleo)
        .await
        .expect("sel")
        .try_get("autoridade")
        .expect("col");
    assert_eq!(aut_tela, "pessoa");

    let duv_id = svc
        .perguntar_pelo_chat(&ana_chat, sess, "Prosseguir?", &[], None, BASE_T + 2_000)
        .await
        .expect("duv");

    // 2) Todas as 9 mutacoes humanas devem retornar 403 tanto para chat quanto para eh_ponte=true
    for quem in [&ana_chat, &ana_ponte] {
        assert_eq!(
            svc.responder_duvida(
                quem,
                duv_id,
                &EntradaResponderDuvida {
                    resposta: "sim".to_owned(),
                    ..Default::default()
                },
                BASE_T + 3_000,
            )
            .await
            .expect_err("responder_duvida")
            .status,
            403
        );
        assert_eq!(
            svc.reabrir_duvida(quem, duv_id, BASE_T + 3_000)
                .await
                .expect_err("reabrir_duvida")
                .status,
            403
        );
        assert_eq!(
            svc.descartar_duvida(quem, duv_id, BASE_T + 3_000)
                .await
                .expect_err("descartar_duvida")
                .status,
            403
        );
        assert_eq!(
            svc.mudar_conversa(quem, cid, &EntradaMudarConversa::default(), BASE_T + 3_000)
                .await
                .expect_err("mudar_conversa")
                .status,
            403
        );
        assert_eq!(
            svc.marcar_conversas_vistas(quem, &[cid], BASE_T + 3_000)
                .await
                .expect_err("marcar_conversas_vistas")
                .status,
            403
        );
        assert_eq!(
            svc.definir_area_pessoa(quem, "trabalho", BASE_T + 3_000)
                .await
                .expect_err("definir_area_pessoa")
                .status,
            403
        );
        assert_eq!(
            svc.escolher_destino_conversa(quem, it_tela.id, cid, BASE_T + 3_000)
                .await
                .expect_err("escolher_destino_conversa")
                .status,
            403
        );
        assert_eq!(
            svc.escolher_destino_nova(quem, it_tela.id, "infra", "Nova", BASE_T + 3_000)
                .await
                .expect_err("escolher_destino_nova")
                .status,
            403
        );
        assert_eq!(
            svc.rotear_de_novo(quem, it_tela.id, BASE_T + 3_000)
                .await
                .expect_err("rotear_de_novo")
                .status,
            403
        );
    }
}

// ── 10. Bloco 3: CAS antes de reabrir_destino, atomicidade, dúvidas e lote WHERE ───────

#[tokio::test]
async fn bloco3_cas_entregar_antes_reabrir_transacoes_duvidas_e_lote_where() {
    let (_tmp, bancos, svc) = criar_servico().await;
    let nucleo = &bancos.nucleo.pool;
    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    svc.tocar_pessoa(&ana, BASE_T).await.expect("ana");

    // 1) Conversa arquivada sem sessao + item decidido -> duas chamadas concorrentes de entregar()
    //    O CAS ocorre ANTES de reabrir_destino: exatamente 1 vence e apenas 1 nova conversa nasce!
    let c_arq: i64 = sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', NULL, 'Antiga morta', 'infra', 'trabalho', 'arquivada', 1, '', ?, ?, ?) \
         RETURNING id",
    )
    .bind(&ana.email)
    .bind(BASE_T - 10 * MIN)
    .bind(BASE_T - 10 * MIN)
    .bind(BASE_T - 10 * MIN)
    .fetch_one(nucleo)
    .await
    .expect("c_arq")
    .try_get("id")
    .expect("id");

    let it_id: i64 = sqlx::query(
        "INSERT INTO itens (email, texto, area, area_trabalho, estado, destino, conversa_id, \
         origem, autoridade, criado_em, decidido_em) \
         VALUES (?, 'Reabrir sem duplicar', 'infra', 'trabalho', 'decidido', 'nova', ?, 'manual', 'pessoa', ?, ?) \
         RETURNING id",
    )
    .bind(&ana.email)
    .bind(c_arq)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 5 * MIN)
    .fetch_one(nucleo)
    .await
    .expect("it_id")
    .try_get("id")
    .expect("id");

    let (r1, r2) = tokio::join!(
        svc.entregar(&ana, it_id, false, false, None, BASE_T),
        svc.entregar(&ana, it_id, false, false, None, BASE_T),
    );
    let novas_qtd = [&r1, &r2]
        .iter()
        .filter(|r| matches!(r, Ok(ResultadoEntregaItem::Nova { .. })))
        .count();
    assert_eq!(
        novas_qtd, 1,
        "exatamente 1 chamada pode vencer: {r1:?} vs {r2:?}"
    );

    let convs_nascendo: i64 =
        sqlx::query("SELECT COUNT(*) AS n FROM conversas WHERE estado = 'nascendo'")
            .fetch_one(nucleo)
            .await
            .expect("cnt")
            .try_get("n")
            .expect("n");
    assert_eq!(
        convs_nascendo, 1,
        "CAS antes de reabrir_destino deve impedir duplicacao concorrente de conversa"
    );

    // 2) destino_sumiu concorrente sobre item entregue: CAS atomico garante 1 unica nova conversa
    let c_viva = inserir_conversa(
        nucleo,
        &ana.email,
        "b3000001-1111-4111-8111-111111111111",
        "Sumiu no agente",
        BASE_T,
    )
    .await;
    let it_ent: i64 = sqlx::query(
        "INSERT INTO itens (email, texto, area, area_trabalho, estado, destino, conversa_id, \
         origem, autoridade, criado_em, decidido_em, entregue_em) \
         VALUES (?, 'Item entregue sumido', 'infra', 'trabalho', 'entregue', 'existente', ?, 'manual', 'pessoa', ?, ?, ?) \
         RETURNING id",
    )
    .bind(&ana.email)
    .bind(c_viva)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 4 * MIN)
    .fetch_one(nucleo)
    .await
    .expect("it_ent")
    .try_get("id")
    .expect("id");

    let (d1, d2) = tokio::join!(
        svc.destino_sumiu(&ana, it_ent, true, BASE_T + 1_000),
        svc.destino_sumiu(&ana, it_ent, true, BASE_T + 1_000),
    );
    let nao_vazios = [&d1, &d2]
        .iter()
        .filter(|r| r.as_ref().is_ok_and(|v| !v.is_empty()))
        .count();
    assert_eq!(
        nao_vazios, 1,
        "destino_sumiu concorrente so pode reabrir uma vez: {d1:?} vs {d2:?}"
    );

    // 3) aprovar_lote: se entrega ja tem lote != NULL no banco, o UPDATE transacional falha e faz rollback
    let e_com_lote: i64 = sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
         sobe, estado, lote, criado_em, atualizado_em) \
         VALUES (?, ?, 'billing', 'billing', 'fix/l', ?, 'm', 'prod', 'release', 'pronta', 999, ?, ?) \
         RETURNING id",
    )
    .bind(&ana.email)
    .bind(c_viva)
    .bind("f".repeat(40))
    .bind(BASE_T - 10 * MIN)
    .bind(BASE_T - 10 * MIN)
    .fetch_one(nucleo)
    .await
    .expect("e_com_lote")
    .try_get("id")
    .expect("id");
    let err_lote = svc
        .aprovar_lote(&ana, &[e_com_lote], false, BASE_T + 2_000)
        .await
        .expect_err("lote IS NULL no WHERE deve barrar");
    assert_eq!(err_lote.status, 409);
    let lotes_criados: i64 = sqlx::query("SELECT COUNT(*) AS n FROM lotes")
        .fetch_one(nucleo)
        .await
        .expect("lotes")
        .try_get("n")
        .expect("n");
    assert_eq!(
        lotes_criados, 0,
        "rollback deve eliminar o lote criado na transacao"
    );
}

// ── 11. Bloco 4: Complexidade linear O(N) em `sem_marcas_orq` ───────────────────────────

#[test]
fn bloco4_sem_marcas_orq_linear_20k_sem_fechamento() {
    assert_eq!(
        sem_marcas_orq("Oi [orquestrador #42] tudo   bem [orquestrador · entrega #7] !"),
        "Oi tudo bem !"
    );

    let adversarial = "[orquestrador".repeat(20_000);
    let ini = Instant::now();
    let res = sem_marcas_orq(&adversarial);
    let dur = ini.elapsed();
    assert_eq!(res.len(), adversarial.len());
    assert!(
        dur.as_millis() < 250,
        "sem_marcas_orq deve ser O(N) em 20k blocos sem ']', levou {} ms",
        dur.as_millis()
    );
}

#[tokio::test]
async fn descartar_item_erro_arquiva_conversa_nascendo_para_retomada_e_bloqueia_estados_vivos() {
    let (_tmp, bancos, svc) = criar_servico().await;
    let nucleo = &bancos.nucleo.pool;
    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    let bia = pessoa_tela("bia@exemplo.com", "Bia");
    svc.tocar_pessoa(&ana, BASE_T).await.expect("ana");
    svc.tocar_pessoa(&bia, BASE_T).await.expect("bia");

    let c_nasc: i64 = sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', NULL, 'Falhou ao nascer', 'infra', 'trabalho', 'nascendo', 1, '', ?, ?, ?) \
         RETURNING id",
    )
    .bind(&ana.email)
    .bind(BASE_T)
    .bind(BASE_T)
    .bind(BASE_T)
    .fetch_one(nucleo)
    .await
    .expect("c_nasc")
    .try_get("id")
    .expect("id");

    let it_err: i64 = sqlx::query(
        "INSERT INTO itens (email, texto, area, area_trabalho, estado, destino, conversa_id, erro, motivo, \
         origem, autoridade, criado_em, decidido_em) \
         VALUES (?, 'Mensagem quebrada', 'infra', 'trabalho', 'erro', 'nova', ?, 'Erro 500 do nó', 'Tentei antes', 'manual', 'pessoa', ?, ?) \
         RETURNING id",
    )
    .bind(&ana.email)
    .bind(c_nasc)
    .bind(BASE_T)
    .bind(BASE_T)
    .fetch_one(nucleo)
    .await
    .expect("it_err")
    .try_get("id")
    .expect("id");

    sqlx::query("UPDATE conversas SET item_origem = ? WHERE id = ?")
        .bind(it_err)
        .bind(c_nasc)
        .execute(nucleo)
        .await
        .expect("item_origem");

    sqlx::query(
        "INSERT INTO retomadas (email, conversa_id, item_id, estado, tentativas, ultimo_erro, \
         criado_em, atualizado_em) \
         VALUES (?, ?, ?, 'pendente', 2, 'falha anterior', ?, ?)",
    )
    .bind(&ana.email)
    .bind(c_nasc)
    .bind(it_err)
    .bind(BASE_T)
    .bind(BASE_T)
    .execute(nucleo)
    .await
    .expect("retomada");

    // 1. Chamador sem tela autenticada e outro usuário não descartam.
    let ana_ponte = PessoaAgenda {
        eh_ponte: true,
        ..ana.clone()
    };
    assert_eq!(
        svc.descartar_item(&ana_ponte, it_err, BASE_T + 1_000)
            .await
            .expect_err("sem tela")
            .status,
        403
    );
    assert_eq!(
        svc.descartar_item(&bia, it_err, BASE_T + 1_000)
            .await
            .expect_err("idor")
            .status,
        404
    );

    // 2. Descarta o item em erro: vai para cancelado, limpa erro, preserva detalhe no motivo,
    //    para retomadas e arquiva conversa nascendo órfã. Sem erro -> 2ª chamada idempotente.
    svc.descartar_item(&ana, it_err, BASE_T + 2_000)
        .await
        .expect("descartar ok");
    svc.descartar_item(&ana, it_err, BASE_T + 2_500)
        .await
        .expect("idempotente em cancelado");

    let (est, err_txt, mot): (String, String, String) =
        sqlx::query_as("SELECT estado, erro, motivo FROM itens WHERE id = ?")
            .bind(it_err)
            .fetch_one(nucleo)
            .await
            .expect("item depois");
    assert_eq!(est, "cancelado");
    assert_eq!(err_txt, "");
    assert!(mot.contains("Descartado na caixa pela pessoa."));
    assert!(mot.contains("Erro 500 do nó"));

    let est_ret: String = sqlx::query_scalar("SELECT estado FROM retomadas WHERE item_id = ?")
        .bind(it_err)
        .fetch_one(nucleo)
        .await
        .expect("retomada depois");
    assert_eq!(est_ret, "parada");

    let est_conv: String = sqlx::query_scalar("SELECT estado FROM conversas WHERE id = ?")
        .bind(c_nasc)
        .fetch_one(nucleo)
        .await
        .expect("conv depois");
    assert_eq!(est_conv, "arquivada");

    // 3. Item em pendente ou entregue é recusado com 409.
    let it_pend: i64 = sqlx::query(
        "INSERT INTO itens (email, texto, area, area_trabalho, estado, origem, autoridade, criado_em) \
         VALUES (?, 'Ainda rodando', 'infra', 'trabalho', 'pendente', 'manual', 'pessoa', ?) \
         RETURNING id",
    )
    .bind(&ana.email)
    .bind(BASE_T)
    .fetch_one(nucleo)
    .await
    .expect("it_pend")
    .try_get("id")
    .expect("id");
    assert_eq!(
        svc.descartar_item(&ana, it_pend, BASE_T + 3_000)
            .await
            .expect_err("pendente 409")
            .status,
        409
    );
}

#[tokio::test]
async fn rotear_de_novo_e_descartar_aceitam_decidido_em_retentativa_e_rejeitam_entregando() {
    let (_tmp, bancos, svc) = criar_servico().await;
    let nucleo = &bancos.nucleo.pool;
    let ana = pessoa_tela("ana@exemplo.com", "Ana");
    svc.tocar_pessoa(&ana, BASE_T).await.expect("ana");

    // 1. Item em `decidido` com erro transitório (backoff) + conversa `nascendo` órfã:
    //    rotear_de_novo deve reabrir para `pendente` e arquivar a conversa órfã.
    let c_nasc: i64 = sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'deepseek', NULL, 'Sem censura', 'empresa/sem-censura', 'trabalho', 'nascendo', \
                 1, '', ?, ?, ?) RETURNING id",
    )
    .bind(&ana.email)
    .bind(BASE_T)
    .bind(BASE_T)
    .bind(BASE_T)
    .fetch_one(nucleo)
    .await
    .expect("c_nasc")
    .try_get("id")
    .expect("id");

    let it_dec: i64 = sqlx::query(
        "INSERT INTO itens (email, texto, area, area_trabalho, estado, destino, conversa_id, erro, \
         origem, autoridade, criado_em, decidido_em) \
         VALUES (?, 'Reenviar tarefa', 'empresa/sem-censura', 'trabalho', 'decidido', 'nova', ?, \
                 'Nenhuma conta elegível', 'manual', 'pessoa', ?, ?) RETURNING id",
    )
    .bind(&ana.email)
    .bind(c_nasc)
    .bind(BASE_T)
    .bind(BASE_T)
    .fetch_one(nucleo)
    .await
    .expect("it_dec")
    .try_get("id")
    .expect("id");

    sqlx::query("UPDATE conversas SET item_origem = ? WHERE id = ?")
        .bind(it_dec)
        .bind(c_nasc)
        .execute(nucleo)
        .await
        .expect("vincular item_origem");

    svc.rotear_de_novo(&ana, it_dec, BASE_T + 1_000)
        .await
        .expect("rotear_de_novo em decidido");

    let (est, err_txt, dest, cid): (String, String, Option<String>, Option<i64>) =
        sqlx::query_as("SELECT estado, erro, destino, conversa_id FROM itens WHERE id = ?")
            .bind(it_dec)
            .fetch_one(nucleo)
            .await
            .expect("item reaberto");
    assert_eq!(est, "pendente");
    assert_eq!(err_txt, "");
    assert_eq!(dest, None);
    assert_eq!(cid, None);

    let est_conv: String = sqlx::query_scalar("SELECT estado FROM conversas WHERE id = ?")
        .bind(c_nasc)
        .fetch_one(nucleo)
        .await
        .expect("conv arquivada");
    assert_eq!(est_conv, "arquivada");

    // 2. Item em `entregando` ou `entregue` é recusado com 409 e mensagem clara.
    sqlx::query("UPDATE itens SET estado = 'entregando' WHERE id = ?")
        .bind(it_dec)
        .execute(nucleo)
        .await
        .expect("entregando");
    let err_entregando = svc
        .rotear_de_novo(&ana, it_dec, BASE_T + 2_000)
        .await
        .expect_err("entregando 409");
    assert_eq!(err_entregando.status, 409);
    assert!(err_entregando.mensagem.contains("rotear de novo"));

    sqlx::query("UPDATE itens SET estado = 'entregue' WHERE id = ?")
        .bind(it_dec)
        .execute(nucleo)
        .await
        .expect("entregue");
    let err_entregue = svc
        .rotear_de_novo(&ana, it_dec, BASE_T + 3_000)
        .await
        .expect_err("entregue 409");
    assert_eq!(err_entregue.status, 409);
    assert!(err_entregue.mensagem.contains("rotear de novo"));

    // 3. `descartar_item` aceita `decidido` com erro (retentativa travada) e recusa `decidido` sem erro.
    let it_dec_ok: i64 = sqlx::query(
        "INSERT INTO itens (email, texto, area, area_trabalho, estado, erro, origem, autoridade, criado_em) \
         VALUES (?, 'Sem erro', 'infra', 'trabalho', 'decidido', '', 'manual', 'pessoa', ?) RETURNING id",
    )
    .bind(&ana.email)
    .bind(BASE_T)
    .fetch_one(nucleo)
    .await
    .expect("it_dec_ok")
    .try_get("id")
    .expect("id");
    assert_eq!(
        svc.descartar_item(&ana, it_dec_ok, BASE_T + 4_000)
            .await
            .expect_err("decidido sem erro 409")
            .status,
        409
    );

    sqlx::query("UPDATE itens SET erro = 'Nenhuma conta elegível' WHERE id = ?")
        .bind(it_dec_ok)
        .execute(nucleo)
        .await
        .expect("colocar erro");
    svc.descartar_item(&ana, it_dec_ok, BASE_T + 5_000)
        .await
        .expect("descartar decidido com erro");
    let est_desc: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?")
        .bind(it_dec_ok)
        .fetch_one(nucleo)
        .await
        .expect("estado descartado");
    assert_eq!(est_desc, "cancelado");
}
