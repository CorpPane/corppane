//! Suíte de equivalência comportamental N/N contra os 220 casos gravados dos 5 módulos TS da Onda 1
//! (`oraculos/{escopo,eventos,tarefas,anexos,drive}.cases.jsonl`) e cobertura dos 49 cenários
//! comportamentais das 5 suítes originais (`escopo`, `eventos`, `tarefas`, `anexos`, `drive`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nucleo_arquivos_eventos::anexos::{
    Anexo, CategoriaAnexo, EntradaAnexoDuvida, MAX_ANEXO_DUVIDA, TitularAnexo, achar_anexos,
    bloco_anexos, cabecalhos_do_anexo, categoria_do_anexo, extrair_anexos_de_texto,
    gravar_anexo_stream, limpar_anexos, nome_anexo, pasta_anexos, resolver_anexos_para_duvida,
    resumir_anexos, tamanho_legivel as tamanho_legivel_anexo, tipo_do_anexo,
};
use nucleo_arquivos_eventos::drive::{
    OpcoesDrive, QuemDrive, ServicoDrive, ViaDrive, cabecalhos_do_conteudo, caminho_seguro,
    diff_linhas, eh_texto, em_linhas, tamanho_legivel as tamanho_legivel_drive,
};
use nucleo_arquivos_eventos::escopo::{
    Colisao, ConversaEscopo, Escopo, EscopoGuardado, OndeEscopo, OrigemEscopo, colisao_entre,
    colisoes_ativas_no_banco, declarar_escopo, escopo_que_vale, ler_escopo, ler_escopo_de_entrada,
    ler_padroes, normalizar_padrao, normalizar_recurso, padroes_batem, soltar_escopo,
    texto_da_colisao, texto_do_escopo,
};
use nucleo_arquivos_eventos::eventos::{
    CATALOGO, CursorRegistroEventos, MAX_DISPAROS_HORA, OrigemEvento, ServicoEventos, achatar,
    bate, entrega_no_filtro, filtro_bate, ler_filtro, padrao_valido, rotina_acorda_para_evento,
};
use nucleo_arquivos_eventos::tarefas::{
    AreaTarefa, EntradaAnotarTarefa, EntradaCriarTarefa, GerenciadorTarefas, OndeTarefa,
    PEDIDO_VELHO_MS, PessoaTarefa, ReciboTarefa, RetratoTarefas, StatusTarefa, Tarefa,
    id_do_titulo, sem_opcao, texto_fazer,
};
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::TempDir;

type Res = Result<(), Box<dyn std::error::Error>>;

fn pasta_oraculos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("oraculos")
}

fn ler_jsonl<T: for<'de> Deserialize<'de>>(
    nome: &str,
) -> Result<Vec<T>, Box<dyn std::error::Error>> {
    let conteudo = fs::read_to_string(pasta_oraculos().join(nome))?;
    let mut out = Vec::new();
    for linha in conteudo.lines().filter(|l| !l.trim().is_empty()) {
        out.push(serde_json::from_str::<T>(linha)?);
    }
    Ok(out)
}

fn pessoa_padrao() -> PessoaTarefa {
    PessoaTarefa {
        email: "ana@empresa.local".to_owned(),
        nome: "Ana Souza".to_owned(),
        usuario: Some("ana".to_owned()),
        via: "tela".to_owned(),
    }
}

fn area_padrao() -> AreaTarefa {
    AreaTarefa {
        id: "trabalho".to_owned(),
        caminho: "/srv/area/trabalho".to_owned(),
    }
}

fn quem_padrao(via: ViaDrive) -> QuemDrive {
    QuemDrive {
        email: "ana@empresa.local".to_owned(),
        via,
        funcionario_id: None,
        conversa_id: None,
    }
}

fn tarefa_exemplo(id: &str, titulo: &str, status: StatusTarefa) -> Tarefa {
    Tarefa {
        id: id.to_owned(),
        titulo: titulo.to_owned(),
        status,
        prioridade: Some(2),
        espera: false,
        pede: None,
        objetivo: Some("Objetivo da tarefa".to_owned()),
        escopo: None,
        autorizacao: None,
        nota: None,
        bloqueio: None,
        owner: None,
        agente: None,
        criada: Some(1_700_000_000_000),
        atualizada: Some(1_700_000_000_000),
        concluida: None,
        evidencia: None,
        testes: None,
        onde: OndeTarefa::Vps,
        historico: Vec::new(),
    }
}

fn retrato_exemplo(tarefas: Vec<Tarefa>, em: i64) -> RetratoTarefas {
    RetratoTarefas {
        tipo: "tarefas".to_owned(),
        em,
        area: Some("/srv/area/trabalho".to_owned()),
        erro: None,
        tarefas,
        concluidas: Vec::new(),
        concluidas_total: 0,
        ilegiveis: 0,
        recebido: em,
        de: Some("ana".to_owned()),
    }
}

// ── 1. Oráculos TS: escopo (75/75) + cenários DB ────────────────────────────────────────────

#[test]
fn oraculos_ts_escopo() -> Res {
    let casos: Vec<Value> = ler_jsonl("escopo.cases.jsonl")?;
    assert_eq!(casos.len(), 75);

    for (idx, c) in casos.iter().enumerate() {
        let fn_nome = c["fn"].as_str().ok_or("fn ausente")?;
        match fn_nome {
            "normalizar_padrao" => {
                let cru = c["cru"].as_str().ok_or("cru")?;
                let onde = OndeEscopo {
                    raiz: c["raiz"].as_str(),
                    cwd: c["cwd"].as_str(),
                };
                let esperado = c["saida"].as_str().map(str::to_owned);
                assert_eq!(
                    normalizar_padrao(cru, onde),
                    esperado,
                    "escopo caso #{idx} normalizar_padrao({cru:?})"
                );
            }
            "normalizar_recurso" => {
                let cru = c["cru"].as_str().ok_or("cru")?;
                let esperado = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(normalizar_recurso(cru), esperado, "escopo caso #{idx}");
            }
            "padroes_batem" => {
                let a = c["a"].as_str().ok_or("a")?;
                let b = c["b"].as_str().ok_or("b")?;
                let esp = c["saida"].as_bool().ok_or("saida")?;
                let sim = c["simetrico"].as_bool().ok_or("simetrico")?;
                assert_eq!(padroes_batem(a, b), esp, "padroes_batem({a:?}, {b:?})");
                assert_eq!(padroes_batem(b, a), sim, "simetrico({b:?}, {a:?})");
            }
            "ler_escopo_de_entrada" => {
                let raiz = c["raiz"].as_str();
                let res = ler_escopo_de_entrada(
                    &[
                        "apps/servico/a.ts".to_owned(),
                        "./apps/servico/a.ts".to_owned(),
                        "../escape.ts".to_owned(),
                        "*".to_owned(),
                        "apps/servico/b/".to_owned(),
                    ],
                    &[
                        "  Deploy:Prod ".to_owned(),
                        "deploy:prod".to_owned(),
                        "  ".to_owned(),
                        "banco sqlite".to_owned(),
                    ],
                    OndeEscopo { raiz, cwd: None },
                );
                let esp = &c["saida"];
                assert_eq!(json!(res.arquivos), esp["arquivos"]);
                assert_eq!(json!(res.recursos), esp["recursos"]);
                assert_eq!(json!(res.recusados), esp["recusados"]);
            }
            "colisao_e_texto" => {
                let a: Escopo = serde_json::from_value(c["a"].clone())?;
                let b: Escopo = serde_json::from_value(c["b"].clone())?;
                let col = colisao_entre(&a, &b);
                if c["colisao"].is_null() {
                    assert!(col.is_none());
                } else {
                    let esp_col: Colisao = serde_json::from_value(c["colisao"].clone())?;
                    let obtido = col.ok_or("esperava colisão")?;
                    assert_eq!(obtido, esp_col);
                    assert_eq!(
                        Some(texto_da_colisao(&obtido)),
                        c["texto"].as_str().map(str::to_owned)
                    );
                }
                assert_eq!(
                    texto_do_escopo(&a),
                    c["textoEscopoA"].as_str().ok_or("textoEscopoA")?
                );
            }
            "ler_escopo" => {
                let obtido = ler_escopo(c["json"].as_str());
                if c["saida"].is_null() {
                    assert!(obtido.is_none(), "escopo caso #{idx}");
                } else {
                    let esp: EscopoGuardado = serde_json::from_value(c["saida"].clone())?;
                    assert_eq!(obtido, Some(esp), "escopo caso #{idx}");
                }
            }
            "ler_padroes" => {
                let obtido = ler_padroes(c["json"].as_str());
                let esp: Vec<String> = serde_json::from_value(c["saida"].clone())?;
                assert_eq!(obtido, esp, "escopo caso #{idx}");
            }
            "escopo_que_vale" => {
                let conv = ConversaEscopo {
                    estado: c["estado"].as_str().ok_or("estado")?,
                    situacao: c["situacao"].as_str().ok_or("situacao")?,
                    escopo: c["escopo"].as_str().ok_or("escopo")?,
                    ultima_atividade: c["ultimaAtividade"].as_i64(),
                    atualizado_em: c["atualizadoEm"].as_i64().ok_or("atualizadoEm")?,
                };
                let t = c["t"].as_i64().ok_or("t")?;
                let obtido = escopo_que_vale(&conv, t);
                if c["saida"].is_null() {
                    assert!(obtido.is_none(), "escopo caso #{idx}");
                } else {
                    let esp: EscopoGuardado = serde_json::from_value(c["saida"].clone())?;
                    assert_eq!(obtido, Some(esp), "escopo caso #{idx}");
                }
            }
            outro => return Err(format!("fn desconhecida em escopo: {outro}").into()),
        }
    }
    Ok(())
}

#[tokio::test]
async fn escopo_persistencia_colisoes_e_ancestral_no_banco() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let pool = &bancos.nucleo.pool;
    let agora = 1_764_300_000_000i64;

    // 3 conversas: mãe (1), filha (2) da mãe (1), irmã paralela (3)
    for (id, titulo, mae) in [
        (1i64, "Mãe", None::<i64>),
        (2, "Filha", Some(1)),
        (3, "Paralela", None),
    ] {
        sqlx::query(
            "INSERT INTO conversas (id, email, titulo, cwd, estado, situacao, \
             ultima_atividade, atualizado_em, criado_em, mae_id, area_trabalho) \
             VALUES (?, 'ana@empresa.local', ?, '/srv/area/trabalho', 'ativa', 'trabalhando', ?, ?, ?, ?, 'trabalho')",
        )
        .bind(id)
        .bind(titulo)
        .bind(agora)
        .bind(agora)
        .bind(agora)
        .bind(mae)
        .execute(pool)
        .await?;
    }

    let esc_a = Escopo {
        arquivos: vec!["crates/servico/**".to_owned()],
        recursos: vec!["deploy:prod".to_owned()],
    };
    let onde = OndeEscopo {
        raiz: Some("/srv/area/trabalho"),
        cwd: None,
    };
    declarar_escopo(
        pool,
        1,
        &esc_a.arquivos,
        &esc_a.recursos,
        onde.clone(),
        OrigemEscopo::Conversa,
        agora,
    )
    .await?;
    declarar_escopo(
        pool,
        3,
        &esc_a.arquivos,
        &esc_a.recursos,
        onde,
        OrigemEscopo::Abrir,
        agora,
    )
    .await?;

    // Conversa 2 é filha de 1: ignora própria (2) e ancestral (1), colide apenas com 3
    let ignorar: HashSet<i64> = [1, 2].into_iter().collect();
    let cols = colisoes_ativas_no_banco(pool, "trabalho", &esc_a, &ignorar, agora + 1000).await?;
    assert_eq!(cols.len(), 1);
    assert_eq!(cols[0].conversa_id, 3);
    assert_eq!(cols[0].colisao.recursos, vec!["deploy:prod"]);

    // Soltar escopo de 3 zera colisão
    soltar_escopo(pool, 3, agora + 2000).await?;
    let cols_depois =
        colisoes_ativas_no_banco(pool, "trabalho", &esc_a, &ignorar, agora + 3000).await?;
    assert!(cols_depois.is_empty());

    bancos.fechar().await;
    Ok(())
}

// ── 2. Oráculos TS: eventos (35/35) + cenários split eventos.db + 3 eventos faltantes ───────

#[test]
fn oraculos_ts_eventos() -> Res {
    let casos: Vec<Value> = ler_jsonl("eventos.cases.jsonl")?;
    assert_eq!(casos.len(), 35);

    for (idx, c) in casos.iter().enumerate() {
        match c["fn"].as_str().ok_or("fn")? {
            "padrao_valido" => {
                let p = c["padrao"].as_str().ok_or("padrao")?;
                let esp = c["saida"].as_bool().ok_or("saida")?;
                assert_eq!(padrao_valido(p), esp, "eventos caso #{idx} ({p:?})");
            }
            "bate" => {
                let p = c["padrao"].as_str().ok_or("padrao")?;
                let n = c["nome"].as_str().ok_or("nome")?;
                let esp = c["saida"].as_bool().ok_or("saida")?;
                assert_eq!(bate(p, n), esp, "eventos caso #{idx}");
            }
            "achatar" => {
                let obtido = Value::Object(achatar(&c["cru"]));
                assert_eq!(obtido, c["saida"], "eventos caso #{idx}");
            }
            "filtro" => {
                let json_s = c["json"].as_str().ok_or("json")?;
                let dados_map = c["dados"].as_object().cloned().unwrap_or_default();
                let esp_ler: BTreeMap<String, String> = serde_json::from_value(c["ler"].clone())?;
                assert_eq!(ler_filtro(json_s), esp_ler, "ler_filtro caso #{idx}");
                assert_eq!(
                    filtro_bate(json_s, &dados_map),
                    c["bate"].as_bool().ok_or("bate")?,
                    "filtro_bate caso #{idx}"
                );
            }
            "catalogo_ts" => {
                let nomes_ts: Vec<String> = serde_json::from_value(c["nomes"].clone())?;
                for n in &nomes_ts {
                    assert!(
                        CATALOGO.iter().any(|e| e.nome == n),
                        "evento TS ausente no catálogo Rust: {n}"
                    );
                }
                // Os 3 eventos descobertos na segunda passada também devem constar no catálogo Rust
                for novo in [
                    "rotina.suspensa",
                    "computador.site_criado",
                    "computador.cookies_importados",
                ] {
                    assert!(
                        CATALOGO.iter().any(|e| e.nome == novo),
                        "novo evento obrigatório ausente: {novo}"
                    );
                }
                assert_eq!(CATALOGO.len(), nomes_ts.len() + 3);
            }
            outro => return Err(format!("fn desconhecida em eventos: {outro}").into()),
        }
    }
    Ok(())
}

#[tokio::test]
async fn eventos_split_db_rotinas_autolaco_cooldown_teto_ouvintes_e_limpeza() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let mut svc = ServicoEventos::novo(bancos.nucleo.pool.clone(), bancos.eventos.pool.clone());
    let agora = 1_764_300_000_000i64;
    let email = "ana@empresa.local";

    // Registra ouvinte
    let ouvinte_chamadas = Arc::new(AtomicUsize::new(0));
    let c_clone = Arc::clone(&ouvinte_chamadas);
    svc.ouvir(Arc::new(move |_ev| {
        let c = Arc::clone(&c_clone);
        Box::pin(async move {
            c.fetch_add(1, Ordering::SeqCst);
            1
        })
    }));

    // Cria conversa 10 e rotina por evento associada à conversa 10 + rotina em conversa 20
    for cid in [10i64, 20] {
        sqlx::query(
            "INSERT INTO conversas (id, email, titulo, cwd, estado, situacao, atualizado_em, criado_em) \
             VALUES (?, ?, 'Conv', '/srv/area/trabalho', 'ativa', 'trabalhando', ?, ?)",
        )
        .bind(cid)
        .bind(email)
        .bind(agora)
        .bind(agora)
        .execute(&bancos.nucleo.pool)
        .await?;
    }

    // Rotina 1 (conversa 10): evento entrega.*, filtro produto=painel, espera 10 min
    sqlx::query(
        "INSERT INTO agendados (id, email, conversa_id, texto, quando, repetir, estado, criado_em, \
         atualizado_em, evento, evento_filtro, evento_espera_min) \
         VALUES (1, ?, 10, 'Verificar', ?, 0, 'armado', ?, ?, 'entrega.*', '{\"produto\":\"painel\"}', 10)",
    )
    .bind(email)
    .bind(agora + 999_999)
    .bind(agora)
    .bind(agora)
    .execute(&bancos.nucleo.pool)
    .await?;

    // Rotina 2 (conversa 20): evento entrega.aprovada, sem espera
    sqlx::query(
        "INSERT INTO agendados (id, email, conversa_id, texto, quando, repetir, estado, criado_em, \
         atualizado_em, evento, evento_filtro, evento_espera_min) \
         VALUES (2, ?, 20, 'Subir', ?, 0, 'armado', ?, ?, 'entrega.aprovada', '{}', 0)",
    )
    .bind(email)
    .bind(agora + 999_999)
    .bind(agora)
    .bind(agora)
    .execute(&bancos.nucleo.pool)
    .await?;

    // 1) Autolaço: evento vindo da conversa 10 NÃO deve disparar rotina 1 (mesma conversa), mas dispara rotina 2 + ouvinte
    let ev1 = svc
        .emitir(
            email,
            "entrega.aprovada",
            &json!({"produto": "painel", "ramo": "feat-x"}),
            Some(10),
            OrigemEvento::App,
            agora,
        )
        .await?
        .ok_or("esperava evento emitido")?;
    assert_eq!(ev1.nome, "entrega.aprovada");
    assert_eq!(ouvinte_chamadas.load(Ordering::SeqCst), 1);

    // Verifica que evento foi gravado em eventos.db (e não em nucleo.db)
    let qtd_ev_db: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos")
        .fetch_one(&bancos.eventos.pool)
        .await?;
    assert_eq!(qtd_ev_db, 1);

    // Rotina 1 permanece 'armado' (autolaço bloqueado); rotina 2 vira 'agendado' com quando <= agora
    let est1: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = 1")
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    let est2: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = 2")
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(est1, "armado");
    assert_eq!(est2, "agendado");

    // 2) Agora dispara vindo de fora da conversa 10 -> acorda rotina 1
    svc.emitir(
        email,
        "entrega.aprovada",
        &json!({"produto": "painel"}),
        None,
        OrigemEvento::App,
        agora + 1000,
    )
    .await?;
    let est1_apos: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = 1")
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(est1_apos, "agendado");

    // Rearma rotina 1 como se já tivesse rodado em agora+1000 e testa cooldown (evento_espera_min = 10)
    sqlx::query("UPDATE agendados SET estado = 'armado', quando = ?, ultimo_em = ? WHERE id = 1")
        .bind(agora + 999_999)
        .bind(agora + 1000)
        .execute(&bancos.nucleo.pool)
        .await?;

    // 3) Emissão dentro da janela de cooldown -> incrementa evento_pulados e mantém 'armado'
    svc.emitir(
        email,
        "entrega.aprovada",
        &json!({"produto": "painel"}),
        None,
        OrigemEvento::App,
        agora + 2000,
    )
    .await?;
    let pulados: i64 = sqlx::query_scalar("SELECT evento_pulados FROM agendados WHERE id = 1")
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(pulados, 1);

    // 4) Teto de MAX_DISPAROS_HORA (12) no registro de eventos.db bloqueia novo disparo
    sqlx::query(
        "UPDATE agendados SET estado = 'armado', quando = ?, ultimo_em = NULL WHERE id = 2",
    )
    .bind(agora + 999_999)
    .execute(&bancos.nucleo.pool)
    .await?;
    for i in 0..MAX_DISPAROS_HORA {
        sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
             VALUES (?, 'app', 'agendado-mandado', '2', '', ?)",
        )
        .bind(email)
        .bind(agora + 5_000 + i)
        .execute(&bancos.eventos.pool)
        .await?;
    }
    svc.emitir(
        email,
        "entrega.aprovada",
        &json!({"produto": "painel"}),
        None,
        OrigemEvento::App,
        agora + 10_000,
    )
    .await?;
    let est2_apos_teto: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = 2")
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(est2_apos_teto, "armado");

    // 5) emitir_externo recusa nome com caracteres inválidos e prefixa externo.* nos válidos;
    //    os 3 novos eventos descobertos na Entrega B são emitidos normalmente
    assert!(
        svc.emitir_externo(email, "nome invalido!", &json!({}), agora + 11_000)
            .await
            .is_err()
    );
    let ev_ext = svc
        .emitir_externo(email, "pedido-novo", &json!({"valor": 99}), agora + 11_000)
        .await?;
    assert_eq!(ev_ext.nome, "externo.pedido-novo");
    assert_eq!(ev_ext.origem, "externo");

    let ev_susp = svc
        .emitir(
            email,
            "rotina.suspensa",
            &json!({"rotina": "r1", "falhas": 3}),
            None,
            OrigemEvento::App,
            agora + 11_500,
        )
        .await?
        .ok_or("esperava rotina.suspensa")?;
    assert_eq!(ev_susp.nome, "rotina.suspensa");

    // 6) da_acao traduz registro para evento (computador.site_criado + computador.cookies_importados)
    svc.da_acao(
        email,
        "computador-site-criar",
        "site-a",
        "criado",
        agora + 12_000,
    )
    .await?;
    svc.da_acao(
        email,
        "computador-cookies",
        "pc-1",
        "12 cookies",
        agora + 12_500,
    )
    .await?;
    let recentes = svc.listar_recentes(email, 20).await?;
    assert!(recentes.iter().any(|e| e.nome == "computador.site_criado"));
    assert!(
        recentes
            .iter()
            .any(|e| e.nome == "computador.cookies_importados")
    );
    assert!(recentes.iter().any(|e| e.nome == "rotina.suspensa"));

    // 7) resumo e limpar (remove eventos com mais de 7 dias)
    let res = svc.resumo(email).await?;
    assert!(res.ultimo >= 5);
    assert_eq!(res.em, agora + 12_500);
    let removidos = svc.limpar(agora + 8 * 86_400_000, true).await?;
    assert!(removidos >= 5);

    bancos.fechar().await;
    Ok(())
}

#[tokio::test]
async fn eventos_traducao_retirada_substituta_e_emitir_do_registro_idempotente() -> Res {
    // 1) Matching puro: entrega retirada acorda quem esperava `entrega.no_ar` daquela entrega
    //    específica, mas não acorda quem filtrava só por produto.
    assert_eq!(entrega_no_filtro(r#"{"entrega":"2069"}"#), Some(2069));
    assert_eq!(entrega_no_filtro(r#"{"entrega":905}"#), Some(905));
    assert_eq!(entrega_no_filtro(r#"{"entrega":"20*"}"#), None);
    assert_eq!(entrega_no_filtro(r#"{"produto":"corppane"}"#), None);

    let dados_ret = achatar(&json!({
        "entrega": 2069,
        "produto": "corppane",
        "branch": "fix/cota",
    }));
    assert!(rotina_acorda_para_evento(
        "entrega.no_ar",
        r#"{"entrega":"2069"}"#,
        "entrega.retirada",
        &dados_ret,
    ));
    assert!(!rotina_acorda_para_evento(
        "entrega.no_ar",
        r#"{"entrega":"2070"}"#,
        "entrega.retirada",
        &dados_ret,
    ));
    assert!(!rotina_acorda_para_evento(
        "entrega.no_ar",
        r#"{"produto":"corppane"}"#,
        "entrega.retirada",
        &dados_ret,
    ));

    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let mut svc = ServicoEventos::novo(bancos.nucleo.pool.clone(), bancos.eventos.pool.clone());
    let ouvinte_chamadas = Arc::new(AtomicUsize::new(0));
    let ouv_clone = Arc::clone(&ouvinte_chamadas);
    svc.ouvir(Arc::new(move |_ev| {
        let c = Arc::clone(&ouv_clone);
        Box::pin(async move {
            c.fetch_add(1, Ordering::SeqCst);
            1
        })
    }));

    let email = "ana@empresa.local";
    let agora = 1_798_240_000_000i64;
    let chave_cursor = "eventos_registro_cursor_teste";

    // Entrega antiga retirada (#2069) + substituta já no ar (#2179) no mesmo produto/branch
    sqlx::query(
        "INSERT INTO entregas (id, email, conversa_id, produto, repo, branch, sha, muda, alvo, estado, criado_em, atualizado_em) \
         VALUES (2069, ?, 10, 'corppane', 'projetos/orquestrador-nucleo', 'fix/cota', '573ee659aaaa', 'muda', 'srv', 'retirada', ?, ?)",
    )
    .bind(email)
    .bind(agora)
    .bind(agora)
    .execute(&bancos.nucleo.pool)
    .await?;
    sqlx::query(
        "INSERT INTO entregas (id, email, conversa_id, produto, repo, branch, sha, muda, alvo, estado, criado_em, atualizado_em) \
         VALUES (2179, ?, 20, 'corppane', 'projetos/orquestrador-nucleo', 'fix/cota', '830c43babbbb', 'muda', 'srv', 'no_ar', ?, ?)",
    )
    .bind(email)
    .bind(agora + 10)
    .bind(agora + 10)
    .execute(&bancos.nucleo.pool)
    .await?;

    // Ação `subida-release` sem alvo (mudança de config em regras.rs) é ignorada
    let sem_alvo = svc.traduzir_acao(email, "subida-release", "", "ligada").await?;
    assert!(sem_alvo.is_empty());

    // `entrega-dispensar` traduz para `entrega.retirada` enriquecido com `substituta`
    let ret = svc
        .traduzir_acao(email, "entrega-dispensar", "2069", "corppane · fix/cota")
        .await?;
    assert_eq!(ret.len(), 1);
    assert_eq!(ret[0].nome, "entrega.retirada");
    assert_eq!(ret[0].dados["substituta"], json!(2179));
    assert_eq!(ret[0].dados["substituta_estado"], json!("no_ar"));

    // Arma duas rotinas: rotina 101 espera entrega #2069 (acorda); rotina 102 filtra só por produto (fica armada)
    sqlx::query(
        "INSERT INTO agendados (id, email, conversa_id, texto, quando, repetir, estado, criado_em, \
         atualizado_em, evento, evento_filtro, evento_espera_min) \
         VALUES (101, ?, 10, 'Conferir 2069', ?, 0, 'armado', ?, ?, 'entrega.no_ar', '{\"entrega\":\"2069\"}', 0)",
    )
    .bind(email)
    .bind(agora)
    .bind(agora)
    .bind(agora)
    .execute(&bancos.nucleo.pool)
    .await?;
    sqlx::query(
        "INSERT INTO agendados (id, email, conversa_id, texto, quando, repetir, estado, criado_em, \
         atualizado_em, evento, evento_filtro, evento_espera_min) \
         VALUES (102, ?, 30, 'Qualquer corppane', ?, 0, 'armado', ?, ?, 'entrega.no_ar', '{\"produto\":\"corppane\"}', 0)",
    )
    .bind(email)
    .bind(agora)
    .bind(agora)
    .bind(agora)
    .execute(&bancos.nucleo.pool)
    .await?;

    // Simula queda entre eventos.db e nucleo.db: evento já existe com `registro_id = 500` e `disparos = 0`,
    // mas o cursor ainda está em 499 e a rotina 101 segue armada.
    sqlx::query(
        "INSERT INTO servico_meta (chave, valor_json, atualizado_em) VALUES (?1, ?2, ?3)",
    )
    .bind(chave_cursor)
    .bind(serde_json::to_string(&CursorRegistroEventos {
        ultimo_id: 499,
        agendado_id_desde: 0,
    })?)
    .bind(agora / 1_000)
    .execute(&bancos.nucleo.pool)
    .await?;
    let mut dados_pre = achatar(&ret[0].dados);
    dados_pre.insert("registro_id".to_owned(), Value::from(500));
    let ev_pre_id: i64 = sqlx::query_scalar(
        "INSERT INTO eventos (email, nome, dados, origem, conversa_id, disparos, em) \
         VALUES (?, 'entrega.retirada', ?, 'app', NULL, 0, ?) RETURNING id",
    )
    .bind(email)
    .bind(Value::Object(dados_pre).to_string())
    .bind(agora)
    .fetch_one(&bancos.eventos.pool)
    .await?;

    // Retomada processa registro #500: reutiliza `ev_pre_id` (sem duplicar em `eventos`),
    // acorda rotina 101 com `entrega.retirada` e avança cursor atomicamente para 500.
    let emitidos = svc
        .emitir_do_registro(chave_cursor, 500, 0, email, &ret, agora + 100)
        .await?;
    assert_eq!(emitidos.len(), 1);
    assert_eq!(emitidos[0].id, ev_pre_id);
    assert_eq!(ouvinte_chamadas.load(Ordering::SeqCst), 1);

    let total_ev: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos")
        .fetch_one(&bancos.eventos.pool)
        .await?;
    assert_eq!(total_ev, 1, "retomada não pode duplicar linha em eventos");

    let (est_101, dados_101): (String, String) =
        sqlx::query_as("SELECT estado, evento_dados FROM agendados WHERE id = 101")
            .fetch_one(&bancos.nucleo.pool)
            .await?;
    let est_102: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = 102")
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(est_101, "agendado");
    assert!(dados_101.contains("entrega.retirada"));
    assert!(dados_101.contains("\"substituta\":2179"));
    assert_eq!(est_102, "armado", "rotina genérica por produto não acorda na retirada");

    // Releitura do mesmo registro #500 (com cursor em 500) é no-op
    let repetido = svc
        .emitir_do_registro(chave_cursor, 500, 0, email, &ret, agora + 200)
        .await?;
    assert!(repetido.is_empty());
    assert_eq!(ouvinte_chamadas.load(Ordering::SeqCst), 1);

    // Mesmo retrocedendo cursor manualmente e rearmando rotina 101, dedup por `registro_id`
    // com `disparos > 0` em `eventos.db` impede disparo duplicado.
    sqlx::query("UPDATE agendados SET estado = 'armado', evento_dados = '' WHERE id = 101")
        .execute(&bancos.nucleo.pool)
        .await?;
    sqlx::query("UPDATE servico_meta SET valor_json = ?1 WHERE chave = ?2")
        .bind(serde_json::to_string(&CursorRegistroEventos {
            ultimo_id: 499,
            agendado_id_desde: 0,
        })?)
        .bind(chave_cursor)
        .execute(&bancos.nucleo.pool)
        .await?;
    let repetido_pos_reset = svc
        .emitir_do_registro(chave_cursor, 500, 0, email, &ret, agora + 300)
        .await?;
    assert!(repetido_pos_reset.is_empty());
    let est_101_apos: String = sqlx::query_scalar("SELECT estado FROM agendados WHERE id = 101")
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(est_101_apos, "armado");
    assert_eq!(ouvinte_chamadas.load(Ordering::SeqCst), 1);

    bancos.fechar().await;
    Ok(())
}

// ── 3. Oráculos TS: tarefas (11/11) + ciclo completo da fila ────────────────────────────────

#[test]
fn oraculos_ts_tarefas() -> Res {
    let casos: Vec<Value> = ler_jsonl("tarefas.cases.jsonl")?;
    assert_eq!(casos.len(), 11);

    for (idx, c) in casos.iter().enumerate() {
        match c["fn"].as_str().ok_or("fn")? {
            "id_do_titulo" => {
                let titulo = c["titulo"].as_str().ok_or("titulo")?;
                let agora = c["agora"].as_i64().ok_or("agora")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(id_do_titulo(titulo, agora), esp, "tarefas caso #{idx}");
            }
            "texto_fazer" => {
                let t = &c["tarefa"];
                let obtido = texto_fazer(
                    t["id"].as_str().ok_or("id")?,
                    t["titulo"].as_str().ok_or("titulo")?,
                    t["status"].as_str().ok_or("status")?,
                    c["extra"].as_str(),
                );
                assert_eq!(
                    obtido,
                    c["saida"].as_str().ok_or("saida")?,
                    "tarefas caso #{idx}"
                );
            }
            outro => return Err(format!("fn desconhecida em tarefas: {outro}").into()),
        }
    }
    assert_eq!(sem_opcao("--flag perigosa"), "—flag perigosa");
    assert_eq!(sem_opcao("-normal"), "-normal");
    Ok(())
}

#[tokio::test]
async fn recibo_com_registro_que_falha_ainda_cria_o_item_na_caixa() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let ger = GerenciadorTarefas::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        OndeTarefa::Vps,
    )?;
    let p = pessoa_padrao();
    let area = area_padrao();
    let agora = 1_764_300_000_000i64;
    ger.importar_retrato(
        retrato_exemplo(
            vec![tarefa_exemplo(
                "base-20261128",
                "Base",
                StatusTarefa::Prontas,
            )],
            agora,
        ),
        Some(&area.id),
        "ana",
        agora,
    )?;
    let (ped_id, _id) = ger
        .criar(
            &p,
            &area,
            EntradaCriarTarefa {
                titulo: "Com caixa".to_owned(),
                objetivo: "Criar e mandar fazer".to_owned(),
                proxima: None,
                escopo: None,
                autorizacao: None,
                prioridade: None,
                id: None,
                fazer: true,
                texto: None,
            },
            agora + 10,
        )
        .await?;

    // O INSERT no registro do eventos.db passa a falhar.
    sqlx::query(
        "CREATE TRIGGER registro_falha BEFORE INSERT ON registro BEGIN SELECT RAISE(ABORT, 'eventos.db fora'); END",
    )
    .execute(&bancos.eventos.pool)
    .await?;
    let recibo = ReciboTarefa {
        tipo: "recibo-tarefa".to_owned(),
        pedido: ped_id.clone(),
        ok: true,
        status: Some("prontas".to_owned()),
        erro: None,
        aviso: None,
    };
    let chamadas = AtomicUsize::new(0);
    let primeiro = ger
        .aplicar_recibo(&recibo, agora + 20, |_e, _a, _t, _c| {
            chamadas.fetch_add(1, Ordering::SeqCst);
            async { Ok(77) }
        })
        .await;
    assert_eq!(primeiro.err().map(|e| e.status), Some(500));

    // O executor reenvia o recibo com o eventos.db de volta.
    sqlx::query("DROP TRIGGER registro_falha")
        .execute(&bancos.eventos.pool)
        .await?;
    let reenvio = ger
        .aplicar_recibo(&recibo, agora + 30, |_e, _a, _t, _c| {
            chamadas.fetch_add(1, Ordering::SeqCst);
            async { Ok(78) }
        })
        .await?;
    assert!(!reenvio, "o reenvio de um recibo já aplicado é no-op");
    assert_eq!(
        chamadas.load(Ordering::SeqCst),
        1,
        "o item da Caixa tem que ser criado uma vez"
    );
    let lista = ger.lista(&p, &area, agora + 40).await?;
    let ped = lista
        .pedidos
        .iter()
        .find(|x| x.id == ped_id)
        .ok_or("pedido ausente")?;
    assert_eq!(ped.estado, "feito");
    assert_eq!(ped.item, Some(77));
    Ok(())
}

#[tokio::test]
async fn tarefas_ciclo_retrato_criar_recibo_fazer_anotar_desbloquear_cancelar_e_teto() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let ger = GerenciadorTarefas::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        OndeTarefa::Vps,
    )?;
    let p = pessoa_padrao();
    let area = area_padrao();
    let agora = 1_764_300_000_000i64;

    // Retrato inválido é rejeitado
    let mut ret_ruim = retrato_exemplo(vec![], agora);
    ret_ruim.tipo = "outro".to_owned();
    assert!(
        ger.importar_retrato(ret_ruim, Some(&area.id), "ana", agora)
            .is_err()
    );

    // Importa retrato com 4 tarefas (pronta, em-andamento, bloqueada, pc-only)
    let mut t_pronta = tarefa_exemplo(
        "arrumar-fila-20261128",
        "Arrumar fila @equipe-ops",
        StatusTarefa::Prontas,
    );
    t_pronta.espera = true;
    let mut t_and = tarefa_exemplo("em-curso-20261128", "Em curso", StatusTarefa::EmAndamento);
    t_and.owner = Some("bot-1".to_owned());
    let t_bloq = tarefa_exemplo("travada-20261128", "Travada", StatusTarefa::Bloqueadas);
    let mut t_pc = tarefa_exemplo("so-no-pc-20261128", "Rodar no PC", StatusTarefa::Prontas);
    t_pc.onde = OndeTarefa::Pc;

    ger.importar_retrato(
        retrato_exemplo(vec![t_pronta, t_and, t_bloq, t_pc], agora),
        Some(&area.id),
        "ana",
        agora,
    )?;

    let resumo = ger.resumo(&p, &area.id);
    assert!(resumo.ligada);
    assert_eq!(resumo.abertas, 4);
    assert_eq!(resumo.esperando, 1);

    // 1) Criar com título repetido gera sufixo -2; id manual duplicado devolve 409
    let (_ped1, id1) = ger
        .criar(
            &p,
            &area,
            EntradaCriarTarefa {
                titulo: "Nova frente".to_owned(),
                objetivo: "Entregar módulo".to_owned(),
                proxima: None,
                escopo: None,
                autorizacao: None,
                prioridade: Some(1),
                id: None,
                fazer: true,
                texto: Some("Priorize testes".to_owned()),
            },
            agora,
        )
        .await?;
    let (ped2, id2) = ger
        .criar(
            &p,
            &area,
            EntradaCriarTarefa {
                titulo: "Nova frente".to_owned(),
                objetivo: "Segunda via".to_owned(),
                proxima: None,
                escopo: None,
                autorizacao: None,
                prioridade: Some(2),
                id: None,
                fazer: false,
                texto: None,
            },
            agora + 10,
        )
        .await?;
    assert_eq!(id2, format!("{id1}-2"));

    let err_dup = ger
        .criar(
            &p,
            &area,
            EntradaCriarTarefa {
                titulo: "Dup".to_owned(),
                objetivo: "Dup".to_owned(),
                proxima: None,
                escopo: None,
                autorizacao: None,
                prioridade: None,
                id: Some(id1.clone()),
                fazer: false,
                texto: None,
            },
            agora + 20,
        )
        .await;
    assert_eq!(err_dup.err().map(|e| e.status), Some(409));

    // 2) Criar + fazer só cria item na Caixa ao aplicar recibo ok, preservando autoridade (como_pessoa = true)
    let lista_antes = ger.lista(&p, &area, agora + 30).await?;
    let ped1_id = lista_antes
        .pedidos
        .iter()
        .find(|x| x.tarefa == id1)
        .ok_or("pedido 1 ausente")?
        .id
        .clone();
    let mut autoridade_recebida = false;
    let aplicou = ger
        .aplicar_recibo(
            &ReciboTarefa {
                tipo: "recibo-tarefa".to_owned(),
                pedido: ped1_id.clone(),
                ok: true,
                status: Some("prontas".to_owned()),
                erro: None,
                aviso: None,
            },
            agora + 40,
            |_email, _aid, texto, como_pessoa| {
                autoridade_recebida = como_pessoa;
                async move {
                    assert!(texto.contains("Priorize testes"));
                    Ok(77)
                }
            },
        )
        .await?;
    assert!(aplicou);
    assert!(autoridade_recebida);

    // 3) fazer em tarefa em-andamento -> 409; em tarefa onde=pc na VPS -> 409; em tarefa pronta -> ok com @slug
    let err_and = ger
        .fazer(
            &p,
            &area,
            "em-curso-20261128",
            None,
            None,
            agora + 50,
            |_, _| async { Ok(1) },
        )
        .await;
    assert_eq!(err_and.err().map(|e| e.status), Some(409));

    let err_pc = ger
        .fazer(
            &p,
            &area,
            "so-no-pc-20261128",
            None,
            None,
            agora + 55,
            |_, _| async { Ok(1) },
        )
        .await;
    assert_eq!(err_pc.err().map(|e| e.status), Some(409));

    let mut texto_enviado = String::new();
    let item_id = ger
        .fazer(
            &p,
            &area,
            "arrumar-fila-20261128",
            Some("Ajustar hoje"),
            None,
            agora + 60,
            |txt, _fid| {
                texto_enviado = txt;
                async { Ok(88) }
            },
        )
        .await?;
    assert_eq!(item_id, 88);
    assert!(texto_enviado.starts_with("@equipe-ops "));

    // 4) anotar sanitizando `--` e alterando prioridade; desbloquear só em bloqueadas
    let _ped_an = ger
        .anotar(
            &p,
            &area,
            "arrumar-fila-20261128",
            EntradaAnotarTarefa {
                nota: Some("--nao-eh-flag".to_owned()),
                prioridade: Some(1),
            },
            agora + 70,
        )
        .await?;
    let _ped_des = ger
        .desbloquear(&p, &area, "travada-20261128", "Liberada agora", agora + 80)
        .await?;
    assert_eq!(
        ger.desbloquear(&p, &area, "arrumar-fila-20261128", "x", agora + 85)
            .await
            .err()
            .map(|e| e.status),
        Some(409)
    );

    // 5) cancelar pedido pendente antes de 10 min falha (409); após 10 min cancela
    assert_eq!(
        ger.cancelar(&p, &area, &ped2, agora + 1000)
            .err()
            .map(|e| e.status),
        Some(409)
    );
    ger.cancelar(&p, &area, &ped2, agora + PEDIDO_VELHO_MS + 1000)?;

    // 6) Teto de 20 pendentes devolve 429
    let p_cheio = PessoaTarefa {
        email: "lotado@empresa.local".to_owned(),
        nome: "Lotado".to_owned(),
        usuario: Some("lotado".to_owned()),
        via: "tela".to_owned(),
    };
    for i in 0..20 {
        ger.anotar(
            &p_cheio,
            &area,
            "arrumar-fila-20261128",
            EntradaAnotarTarefa {
                nota: Some(format!("Nota {i}")),
                prioridade: None,
            },
            agora + 2000 + i,
        )
        .await?;
    }
    let err_teto = ger
        .anotar(
            &p_cheio,
            &area,
            "arrumar-fila-20261128",
            EntradaAnotarTarefa {
                nota: Some("Estouro".to_owned()),
                prioridade: None,
            },
            agora + 3000,
        )
        .await;
    assert_eq!(err_teto.err().map(|e| e.status), Some(429));

    bancos.fechar().await;
    Ok(())
}

// ── 4. Oráculos TS: anexos (48/48) + streaming, limpeza e dúvidas ───────────────────────────

#[test]
fn oraculos_ts_anexos() -> Res {
    let casos: Vec<Value> = ler_jsonl("anexos.cases.jsonl")?;
    assert_eq!(casos.len(), 48);

    for (idx, c) in casos.iter().enumerate() {
        match c["fn"].as_str().ok_or("fn")? {
            "nome_anexo" => {
                let ent = c["entrada"].as_str().ok_or("entrada")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(nome_anexo(ent), esp, "anexos caso #{idx}");
            }
            "tamanho_legivel" => {
                let b = c["bytes"].as_u64().ok_or("bytes")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(tamanho_legivel_anexo(b), esp, "anexos caso #{idx}");
            }
            "tipo_categoria_cabecalhos" => {
                let nome = c["nome"].as_str().ok_or("nome")?;
                let inf = c["informado"].as_str();
                let tipo = tipo_do_anexo(nome, inf);
                assert_eq!(tipo, c["tipo"].as_str().ok_or("tipo")?, "tipo caso #{idx}");
                let cat = categoria_do_anexo(&tipo);
                let esp_cat: CategoriaAnexo = serde_json::from_value(c["categoria"].clone())?;
                assert_eq!(cat, esp_cat, "categoria caso #{idx}");
                let cab = cabecalhos_do_anexo(nome, inf.unwrap_or(""), false);
                assert_eq!(
                    cab.tipo,
                    c["cabecalhos"]["tipo"].as_str().ok_or("cab tipo")?
                );
                let esp_map: BTreeMap<String, String> =
                    serde_json::from_value(c["cabecalhos"]["cabecalhos"].clone())?;
                assert_eq!(cab.cabecalhos, esp_map, "cabecalhos caso #{idx}");
            }
            "cabecalhos_direto" => {
                let nome = c["nome"].as_str().ok_or("nome")?;
                let tipo = c["tipo"].as_str().ok_or("tipo")?;
                let cab = cabecalhos_do_anexo(nome, tipo, false);
                assert_eq!(cab.tipo, c["saida"]["tipo"].as_str().ok_or("tipo")?);
                let esp_map: BTreeMap<String, String> =
                    serde_json::from_value(c["saida"]["cabecalhos"].clone())?;
                assert_eq!(cab.cabecalhos, esp_map, "cabecalhos_direto caso #{idx}");
            }
            outro => return Err(format!("fn desconhecida em anexos: {outro}").into()),
        }
    }
    Ok(())
}

#[test]
fn anexos_streaming_limpeza_duvidas_e_extracao() -> Res {
    let dir = TempDir::new()?;
    let titular = TitularAnexo {
        email: "ana@empresa.local".to_owned(),
        usuario: Some("ana".to_owned()),
    };
    let pasta = pasta_anexos(dir.path(), &titular);
    let agora = 1_764_300_000_000i64; // 2025-11-28

    // 1) Gravação streaming + verificação de 413 com limpeza de .parcial-*
    let gravado = gravar_anexo_stream(
        Cursor::new(b"conteudo-ok".to_vec()),
        &pasta,
        "relatorio.txt",
        agora,
        1024,
    )?;
    assert_eq!(gravado.tamanho, 11);

    let err_413 = gravar_anexo_stream(
        Cursor::new(vec![b'x'; 200]),
        &pasta,
        "grande.bin",
        agora,
        100,
    );
    assert_eq!(err_413.err().map(|e| e.status), Some(413));
    // Nenhum .parcial-* sobrando no diretório do dia
    let dia_dir = pasta.join(gravado.id.split('/').next().ok_or("dia")?);
    for ent in fs::read_dir(&dia_dir)? {
        let nome = ent?.file_name().to_string_lossy().into_owned();
        assert!(!nome.starts_with(".parcial-"), "parcial vazado: {nome}");
    }

    // 2) achar_anexos + bloco_anexos + extrair_anexos_de_texto
    let lista = achar_anexos(&pasta, std::slice::from_ref(&gravado.id))?;
    assert_eq!(lista.len(), 1);
    let bloco = bloco_anexos(&lista);
    assert!(bloco.contains("<anexos-sessao>"));
    let extraidos = extrair_anexos_de_texto(&bloco, dir.path(), &titular);
    assert_eq!(extraidos.len(), 1);
    assert_eq!(extraidos[0].nome, "relatorio.txt");
    assert!(
        !extraidos[0]
            .url
            .contains(dir.path().to_string_lossy().as_ref())
    );

    // 3) resolver_anexos_para_duvida (via id de anexo + via caminho no Drive) + resumir_anexos sem vazar disco
    let drive_atual = dir.path().join("drive").join("atual");
    fs::create_dir_all(&drive_atual)?;
    let arq_drive = drive_atual.join("evidencia.png");
    fs::write(&arq_drive, b"\x89PNG\r\n\x1a\n1234")?;

    let resolvidos = resolver_anexos_para_duvida(
        dir.path(),
        &titular,
        &[
            EntradaAnexoDuvida {
                id: Some(gravado.id.clone()),
                caminho: None,
                nome: None,
                legenda: Some("Log principal".to_owned()),
            },
            EntradaAnexoDuvida {
                id: None,
                caminho: Some(arq_drive.to_string_lossy().into_owned()),
                nome: Some("print.png".to_owned()),
                legenda: None,
            },
        ],
        false,
        agora,
    )?;
    assert_eq!(resolvidos.len(), 2);
    let json_anexos = serde_json::to_string(&resolvidos)?;
    let resumo = resumir_anexos(&json_anexos, "/api/v1/duvidas/1/anexos");
    assert_eq!(resumo.len(), 2);
    assert_eq!(resumo[0].url, "/api/v1/duvidas/1/anexos/0");
    assert_eq!(resumo[1].categoria, CategoriaAnexo::Imagem);
    let resumo_json = serde_json::to_string(&resumo)?;
    assert!(!resumo_json.contains(dir.path().to_string_lossy().as_ref()));

    // 4) limpar_anexos apaga dias > 30d e mantém recentes
    let dia_velho = pasta.join("2020-01-01");
    fs::create_dir_all(&dia_velho)?;
    fs::write(dia_velho.join("a1b2c3d4-velho.txt"), b"velho")?;
    limpar_anexos(dir.path(), agora);
    assert!(!dia_velho.exists());
    assert!(pasta.join(&gravado.id).exists());
    assert_eq!(MAX_ANEXO_DUVIDA, 25 * 1024 * 1024);

    // Sem usuário Linux usa hash p-<sha12>
    let sem_u = TitularAnexo {
        email: "convidado@empresa.local".to_owned(),
        usuario: None,
    };
    let p_hash = pasta_anexos(dir.path(), &sem_u);
    let sub = p_hash.file_name().and_then(|s| s.to_str()).ok_or("sub")?;
    assert!(sub.starts_with("p-") && sub.len() == 14);
    assert!(
        Anexo {
            nome: "x.txt".to_owned(),
            tamanho: 1,
            caminho: PathBuf::from("/tmp/x.txt"),
            tipo: None,
            legenda: None,
        }
        .tamanho
            == 1
    );
    Ok(())
}

// ── 5. Oráculos TS: drive (51/51) + 17 cenários completos + ZIP ─────────────────────────────

#[test]
fn oraculos_ts_drive() -> Res {
    let casos: Vec<Value> = ler_jsonl("drive.cases.jsonl")?;
    assert_eq!(casos.len(), 51);

    for (idx, c) in casos.iter().enumerate() {
        match c["fn"].as_str().ok_or("fn")? {
            "caminho_seguro" => {
                let ent = c["entrada"].as_str().ok_or("entrada")?;
                let esp = c["saida"].as_str().map(str::to_owned);
                assert_eq!(caminho_seguro(ent, 400), esp, "drive caso #{idx} ({ent:?})");
            }
            "eh_texto" => {
                let tipo = c["tipo"].as_str().ok_or("tipo")?;
                let esp = c["saida"].as_bool().ok_or("saida")?;
                assert_eq!(eh_texto(tipo), esp, "drive eh_texto caso #{idx} ({tipo:?})");
            }
            "tamanho_legivel" => {
                let b = c["bytes"].as_u64().ok_or("bytes")?;
                let esp = c["saida"].as_str().ok_or("saida")?;
                assert_eq!(tamanho_legivel_drive(b), esp, "drive tamanho caso #{idx}");
            }
            "cabecalhos_do_conteudo" => {
                let nome = c["nome"].as_str().ok_or("nome")?;
                let tipo = c["tipo"].as_str().ok_or("tipo")?;
                let baixar = c["baixar"].as_bool().ok_or("baixar")?;
                let cab = cabecalhos_do_conteudo(nome, tipo, baixar);
                assert_eq!(cab.tipo, c["saida"]["tipo"].as_str().ok_or("tipo")?);
                let esp_map: BTreeMap<String, String> =
                    serde_json::from_value(c["saida"]["cabecalhos"].clone())?;
                assert_eq!(cab.cabecalhos, esp_map, "drive cabecalhos caso #{idx}");
            }
            "diff_linhas" => {
                let a = em_linhas(c["a"].as_str().ok_or("a")?);
                let b = em_linhas(c["b"].as_str().ok_or("b")?);
                let obtido = diff_linhas(&a, &b, 3);
                let obtido_val = serde_json::to_value(&obtido)?;
                assert_eq!(obtido_val, c["saida"], "drive diff_linhas caso #{idx}");
            }
            outro => return Err(format!("fn desconhecida em drive: {outro}").into()),
        }
    }
    Ok(())
}

#[tokio::test]
async fn drive_ciclo_completo_versoes_varredura_poda_cota_busca_diff_e_zip() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let eventos = Arc::new(ServicoEventos::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
    ));
    let opc = OpcoesDrive {
        limite_bytes: 500_000,
        max_arquivo: 200_000,
        max_versoes: 3,
    };
    let drive = ServicoDrive::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Some(eventos),
        opc,
    )?;

    let agora = 1_764_300_000_000i64;
    let quem_tela = quem_padrao(ViaDrive::Tela);
    let quem_chat = QuemDrive {
        email: "ana@empresa.local".to_owned(),
        via: ViaDrive::Chat,
        funcionario_id: None,
        conversa_id: Some(99),
    };

    // Insere pessoa e conversa privada no nucleo.db para testar privacidade de título em detalhe()
    sqlx::query(
        "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em) \
         VALUES ('ana@empresa.local', 'Ana Souza', 'ana', ?, ?)",
    )
    .bind(agora)
    .bind(agora)
    .execute(&bancos.nucleo.pool)
    .await?;
    sqlx::query(
        "INSERT INTO conversas (id, email, titulo, cwd, estado, situacao, atualizado_em, criado_em) \
         VALUES (99, 'ana@empresa.local', 'Conversa Secreta', '/srv/area/trabalho', 'ativa', 'trabalhando', ?, ?)",
    )
    .bind(agora)
    .bind(agora)
    .execute(&bancos.nucleo.pool)
    .await?;

    // 1) Salvar v1, dedup igual, v2, v3, v4 -> poda v1 (max_versoes = 3)
    let r1 = drive
        .salvar_bytes(
            &quem_chat,
            "relatorios/café.md",
            b"linha 1\nlinha 2\n",
            "v1",
            Some(0),
            agora,
        )
        .await?;
    assert_eq!(r1.versao, 1);
    assert!(!r1.igual);

    let r1_dup = drive
        .salvar_bytes(
            &quem_tela,
            "relatorios/café.md",
            b"linha 1\nlinha 2\n",
            "igual",
            Some(1),
            agora + 100,
        )
        .await?;
    assert!(r1_dup.igual);
    assert_eq!(r1_dup.versao, 1);

    // base=0 em arquivo existente -> 409
    assert_eq!(
        drive
            .salvar_bytes(
                &quem_tela,
                "relatorios/café.md",
                b"x",
                "",
                Some(0),
                agora + 150
            )
            .await
            .err()
            .map(|e| e.status),
        Some(409)
    );

    let r2 = drive
        .salvar_bytes(
            &quem_tela,
            "relatorios/café.md",
            b"linha 1\nlinha 2 edit\nlinha 3\n",
            "v2",
            Some(1),
            agora + 200,
        )
        .await?;
    assert_eq!(r2.versao, 2);

    // 2) Diff entre v1 e v2 + ler_texto
    let (de, para, diff) = drive.diff(r1.id, 1, Some(2)).await?;
    assert_eq!((de, para), (1, 2));
    assert_eq!(diff.mais, 2);
    assert_eq!(diff.menos, 1);

    let txt = drive.ler_texto(r1.id, Some(2)).await?;
    assert_eq!(txt.versao, 2);
    assert!(!txt.cortado);
    assert!(txt.texto.contains("linha 2 edit"));

    // 3) Poda de versões: criar v3 e v4 remove arquivo da v1 -> restaurar v1 devolve 410
    drive
        .salvar_bytes(
            &quem_tela,
            "relatorios/café.md",
            b"v3\n",
            "v3",
            Some(2),
            agora + 300,
        )
        .await?;
    drive
        .salvar_bytes(
            &quem_tela,
            "relatorios/café.md",
            b"v4\n",
            "v4",
            Some(3),
            agora + 400,
        )
        .await?;
    let err_410 = drive.restaurar(&quem_tela, r1.id, 1, "", agora + 500).await;
    assert_eq!(err_410.err().map(|e| e.status), Some(410));

    // Restaurar v2 cria v5
    let rest = drive
        .restaurar(&quem_tela, r1.id, 2, "volta v2", agora + 600)
        .await?;
    assert_eq!(rest.versao, 5);
    assert_eq!(rest.de, 2);

    // 4) Privacidade de título de conversa em detalhe()
    let det_dono = drive.detalhe("ana@empresa.local", r1.id).await?;
    let v1_dono = det_dono.versoes.iter().find(|v| v.n == 1).ok_or("v1")?;
    assert_eq!(v1_dono.conversa_titulo, "Conversa Secreta");
    let det_outro = drive.detalhe("outro@empresa.local", r1.id).await?;
    let v1_outro = det_outro.versoes.iter().find(|v| v.n == 1).ok_or("v1")?;
    assert!(v1_outro.conversa_titulo.is_empty());

    // 5) Busca sem acento em listar() ("cafe" acha "café.md")
    let busca = drive.listar("", "cafe", false).await?;
    assert_eq!(busca.arquivos.len(), 1);
    assert_eq!(busca.arquivos[0].caminho, "relatorios/café.md");

    // 6) Mover preserva histórico e atualiza tipo; apagar manda pra lixeira; recuperar restaura
    let mov = drive
        .mover(&quem_tela, r1.id, "docs/cafe.txt", agora + 800)
        .await?;
    assert_eq!(mov.caminho, "docs/cafe.txt");
    let ap = drive.apagar(&quem_tela, r1.id, agora + 900).await?;
    assert_eq!(ap.caminho, "docs/cafe.txt");
    let lix = drive.listar("", "", true).await?;
    assert_eq!(lix.arquivos.len(), 1);
    drive.recuperar(&quem_tela, r1.id, agora + 1000).await?;
    assert!(drive.raiz().join("docs/cafe.txt").exists());

    // 7) Alteração externa + conflito base 409 preserva edição externa como nova versão antes de recusar
    let disco = drive.raiz().join("docs/cafe.txt");
    fs::write(&disco, b"edicao externa\n")?;
    let err_conflito = drive
        .salvar_bytes(
            &quem_tela,
            "docs/cafe.txt",
            b"edicao concorrente\n",
            "conflito",
            Some(5),
            agora + 5000,
        )
        .await;
    assert_eq!(err_conflito.err().map(|e| e.status), Some(409));
    let txt_ext = drive.ler_texto(r1.id, None).await?;
    assert_eq!(txt_ext.versao, 6);
    assert_eq!(txt_ext.texto, "edicao externa\n");

    // 8) Varredura descobre arquivo externo assentado e ignora arquivo escondido
    let ext_novo = drive.raiz().join("docs/externo.txt");
    fs::write(&ext_novo, b"criado fora")?;
    fs::write(drive.raiz().join("docs/.escondido"), b"ignorar")?;
    let var = drive.varrer(agora + 60_000).await?;
    assert_eq!(var.novos, 1);

    // 9) registrar() adota versão feita pela pasta há menos de 15 min
    let reg = drive
        .registrar(
            &quem_chat,
            "docs/externo.txt",
            "adotado pelo chat",
            agora + 65_000,
        )
        .await?;
    assert!(reg.adotada);
    assert_eq!(reg.versao, 1);

    // 10) Arquivo binário recusa ler_texto com 415
    let bin = drive
        .salvar_bytes(
            &quem_tela,
            "docs/foto.png",
            b"\x89PNG\r\n\x1a\n",
            "",
            None,
            agora + 70_000,
        )
        .await?;
    assert_eq!(
        drive.ler_texto(bin.id, None).await.err().map(|e| e.status),
        Some(415)
    );

    // 11) Compactação ZIP da pasta docs via nucleo_fundacao::zip
    let zip_bytes = drive.compactar_pasta_zip("docs")?;
    assert!(zip_bytes.starts_with(b"PK\x03\x04"));
    assert!(zip_bytes.len() > 60);

    // 12) Limpeza de lixeira > 30 dias
    drive.apagar(&quem_tela, bin.id, agora + 71_000).await?;
    let limpos = drive.limpar(agora + 32 * 86_400_000).await?;
    assert_eq!(limpos, 1);

    // Confere que eventos do drive foram parar em eventos.db
    let qtd_ev_drive: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM eventos WHERE nome LIKE 'drive.%'")
            .fetch_one(&bancos.eventos.pool)
            .await?;
    assert!(qtd_ev_drive >= 4);

    // Sem resíduos em .tmp
    assert!(fs::read_dir(drive.pasta_tmp())?.next().is_none());

    // Verifica que resumo funciona
    let res = drive.resumo().await?;
    assert!(res.arquivos >= 2);
    assert!(Path::new(drive.raiz()).exists());

    bancos.fechar().await;
    Ok(())
}
