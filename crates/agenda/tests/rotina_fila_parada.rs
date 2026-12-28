//! Testes da tarefa `nucleo-rotina-fila-parada-abre-conversa-nova-20261228`:
//! - Conversa fixa com fila parada de propósito (`servico_sessoes.dados_json`: `fila.parada = true`
//!   sem `parada_por = 'queda'` e sem espera de limite) conta como arquivada: abre conversa nova
//!   com o mesmo texto, funcionário, modelo, esforço e área, fixa a nova e não solta nem altera a
//!   antiga;
//! - O resumo da execução registra `conversa #X com a fila parada; abri outra` uma única vez;
//! - Fila parada por queda (`parada_por = 'queda'`) e conversa esperando limite mantêm a conversa
//!   fixa;
//! - Conversa solta, conversa arquivada, sessão sem cópia e erro na leitura de `servico_sessoes`
//!   (JSON inválido ou tabela ausente) seguem o comportamento seguro sem derrubar a rotina;
//! - Idempotência: nunca duas conversas novas para a mesma execução, inclusive com reentrega ou
//!   queda no meio.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_agenda::agendados::{
    AvisoSinoAgenda, FutAgenda, HostAgendados, PedidoItemAgenda, PessoaAgenda,
};
use nucleo_agenda::rotina_aprovacao::OpcoesChaveAprovacao;
use nucleo_agenda::rotinas_so::{
    EntradaCriarRotina, HostRotinasSo, ReciboRotina, ServicoRotinasSo,
};
use nucleo_arquivos_eventos::eventos::ServicoEventos;
use nucleo_fundacao::esquema::{ConjuntoBancos, abrir_conjunto_bancos};
use serde_json::json;
use sqlx::SqlitePool;

type Res = Result<(), Box<dyn std::error::Error>>;

fn pessoa_tela(email: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: "Leo".to_owned(),
        via: "tela".to_owned(),
        usuario: "leo".to_owned(),
        eh_ponte: false,
    }
}

struct HostGravador {
    pool: SqlitePool,
    raiz_area: String,
    seq_item: AtomicI64,
    seq_conv: AtomicI64,
    pedidos: Mutex<Vec<PedidoItemAgenda>>,
    criar_item_e_conversa_no_banco: bool,
}

impl HostGravador {
    fn novo(
        pool: SqlitePool,
        raiz_area: String,
        criar_item_e_conversa_no_banco: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            pool,
            raiz_area,
            seq_item: AtomicI64::new(10_000),
            seq_conv: AtomicI64::new(200_000),
            pedidos: Mutex::new(Vec::new()),
            criar_item_e_conversa_no_banco,
        })
    }

    fn pedidos(&self) -> Vec<PedidoItemAgenda> {
        self.pedidos.lock().unwrap().clone()
    }
}

impl HostAgendados for HostGravador {
    fn criar_item<'a>(
        &'a self,
        pessoa: &'a PessoaAgenda,
        pedido: PedidoItemAgenda,
    ) -> FutAgenda<'a, (i64, String)> {
        let item_id = self.seq_item.fetch_add(1, Ordering::SeqCst);
        let criar_db = self.criar_item_e_conversa_no_banco;
        let conv_nova = self.seq_conv.fetch_add(1, Ordering::SeqCst);
        let pool = self.pool.clone();
        let email = pessoa.email.clone();
        let texto = pedido.texto.clone();
        let conv_alvo = pedido.conversa_id;
        let area = pedido
            .area_trabalho
            .clone()
            .unwrap_or_else(|| "trabalho".to_owned());
        let func_id = pedido.funcionario_id;
        self.pedidos.lock().unwrap().push(pedido);

        Box::pin(async move {
            if criar_db {
                let cid_final = match conv_alvo {
                    Some(c) => c,
                    None => {
                        let sess = format!("sessao-nova-{conv_nova}");
                        sqlx::query(
                            "INSERT INTO conversas \
                             (id, email, titulo, agente, sessao, cwd, estado, area_trabalho, funcionario_id, orquestrada, criado_em, atualizado_em) \
                             VALUES (?, ?, 'Conversa nova da rotina', 'claude', ?, '/tmp', 'ativa', ?, ?, 1, 1000, 1000)",
                        )
                        .bind(conv_nova)
                        .bind(&email)
                        .bind(&sess)
                        .bind(&area)
                        .bind(func_id)
                        .execute(&pool)
                        .await
                        .unwrap();
                        conv_nova
                    }
                };
                sqlx::query(
                    "INSERT INTO itens \
                     (id, email, texto, estado, destino, conversa_id, area_trabalho, funcionario_id, origem, autoridade, criado_em) \
                     VALUES (?, ?, ?, 'decidido', ?, ?, ?, ?, 'rotina', 'app', 1000)",
                )
                .bind(item_id)
                .bind(&email)
                .bind(&texto)
                .bind(if conv_alvo.is_some() { "existente" } else { "nova" })
                .bind(cid_final)
                .bind(&area)
                .bind(func_id)
                .execute(&pool)
                .await
                .unwrap();
            }
            Ok((item_id, texto))
        })
    }

    fn avisar_sino(&self, _aviso: AvisoSinoAgenda) {}
}

impl HostRotinasSo for HostGravador {
    fn criar_item<'a>(
        &'a self,
        pessoa: &'a PessoaAgenda,
        pedido: PedidoItemAgenda,
    ) -> FutAgenda<'a, (i64, String)> {
        HostAgendados::criar_item(self, pessoa, pedido)
    }

    fn pasta_da_area(&self, _area: &str) -> String {
        self.raiz_area.clone()
    }
}

async fn setup(
    prefixo: &str,
    criar_db: bool,
) -> Result<
    (
        tempfile::TempDir,
        ConjuntoBancos,
        Arc<HostGravador>,
        ServicoRotinasSo,
    ),
    Box<dyn std::error::Error>,
> {
    let tmp = tempfile::Builder::new().prefix(prefixo).tempdir()?;
    let bancos = abrir_conjunto_bancos(tmp.path()).await?;
    let area = tmp.path().join("area");
    fs::create_dir_all(&area)?;
    let host = HostGravador::novo(
        bancos.nucleo.pool.clone(),
        area.to_string_lossy().to_string(),
        criar_db,
    );
    let eventos = Arc::new(ServicoEventos::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
    ));
    let svc = ServicoRotinasSo::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Some(eventos),
        tmp.path().join("dados"),
        OpcoesChaveAprovacao::default(),
        host.clone(),
    );
    sqlx::query(
        "INSERT OR REPLACE INTO pessoas (email, nome, usuario, criado_em, visto_em) \
         VALUES ('leo@exemplo.com', 'Leo', 'leo', 1000, 1000)",
    )
    .execute(&bancos.nucleo.pool)
    .await?;
    Ok((tmp, bancos, host, svc))
}

async fn inserir_conversa(
    pool: &SqlitePool,
    id: i64,
    email: &str,
    sessao: &str,
    estado: &str,
) -> Res {
    sqlx::query(
        "INSERT INTO conversas \
         (id, email, titulo, agente, sessao, cwd, estado, area_trabalho, orquestrada, criado_em, atualizado_em) \
         VALUES (?, ?, 'Curadoria comercial', 'claude', ?, '/tmp', ?, 'trabalho', 1, 1000, 1000)",
    )
    .bind(id)
    .bind(email)
    .bind(sessao)
    .bind(estado)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_sessao(
    pool: &SqlitePool,
    sessao_id: &str,
    estado: &str,
    dados_json: &str,
) -> Res {
    sqlx::query(
        "INSERT OR REPLACE INTO servico_sessoes \
         (sessao_id, no_id, dono_sessao, area_id, estado, dados_json, atualizado_em) \
         VALUES (?, 'no-1', 'leo', 'trabalho', ?, ?, 1000)",
    )
    .bind(sessao_id)
    .bind(estado)
    .bind(dados_json)
    .execute(pool)
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn criar_rotina_agente(
    svc: &ServicoRotinasSo,
    p: &PessoaAgenda,
    slug: &str,
    conversa_id: Option<i64>,
    funcionario_id: Option<i64>,
    modelo: Option<&str>,
    esforco: Option<&str>,
    gate_cmd: &str,
    t0: i64,
) -> Result<i64, Box<dyn std::error::Error>> {
    let (id, _, _, _) = svc
        .criar(
            p,
            &EntradaCriarRotina {
                slug: Some(slug.to_owned()),
                nome: format!("Rotina {slug}"),
                modo: "agente".to_owned(),
                cron: "0 9,16 * * *".to_owned(),
                fuso: Some("America/Sao_Paulo".to_owned()),
                ligada: Some(true),
                gate_cmd: gate_cmd.to_owned(),
                prompt: "Curadoria diaria de quedas reais.".to_owned(),
                funcionario_id,
                modelo: modelo.map(str::to_owned),
                esforco: esforco.map(str::to_owned),
                conversa_id,
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            "trabalho",
            t0,
        )
        .await?;
    Ok(id)
}

#[tokio::test]
async fn fila_parada_de_proposito_abre_conversa_nova_fixa_e_avisa_uma_vez() -> Res {
    let (_tmp, bancos, host, svc) = setup("fila-parada-proposito", true).await?;
    let pool = &bancos.nucleo.pool;
    let p = pessoa_tela("leo@exemplo.com");
    let t0 = 1_798_400_000_000i64;

    sqlx::query(
        "INSERT INTO funcionarios (id, slug, nome, papel, criado_em, atualizado_em) \
         VALUES (7, 'curador', 'Curador', 'especialista', 1000, 1000)",
    )
    .execute(pool)
    .await?;

    // Formato real da conversa #104323 no banco: fila.parada = true, motivo_espera = "parada", sem parada_por.
    let sess_104323 = "45165509-b712-40a9-8d85-ec7e0b8c165c";
    inserir_conversa(pool, 104323, &p.email, sess_104323, "ativa").await?;
    let dados_real = json!({
        "sessao": sess_104323,
        "estado": "livre",
        "fila": {
            "parada": true,
            "motivo_espera": "parada",
            "itens": [
                { "origem": "rotina", "item": "it-1", "posicao": 1, "texto": "pendente" }
            ]
        }
    })
    .to_string();
    inserir_sessao(pool, sess_104323, "livre", &dados_real).await?;

    let rot_id = criar_rotina_agente(
        &svc,
        &p,
        "curadoria-quedas-110",
        Some(104323),
        Some(7),
        Some("opus"),
        Some("high"),
        "",
        t0,
    )
    .await?;

    // 1ª execução: deve detectar fila parada de propósito e abrir conversa nova.
    svc.disparar_manual(&p, rot_id, t0 + 1_000).await?;

    let pedidos = host.pedidos();
    assert_eq!(pedidos.len(), 1);
    let ped1 = &pedidos[0];
    assert_eq!(
        ped1.conversa_id, None,
        "fila parada de propósito deve abrir conversa nova em vez de empilhar na #104323"
    );
    assert!(ped1.texto.contains("Curadoria diaria de quedas reais."));
    assert_eq!(ped1.funcionario_id, Some(7));
    assert_eq!(ped1.modelo_tarefa, "opus");
    assert_eq!(ped1.esforco_tarefa, "high");
    assert_eq!(ped1.area_trabalho.as_deref(), Some("trabalho"));

    // Conversa antiga NÃO pode ser solta, mexida nem apagada.
    let (est_ant,): (String,) =
        sqlx::query_as("SELECT estado FROM conversas WHERE id = 104323")
            .fetch_one(pool)
            .await?;
    assert_eq!(est_ant, "ativa");
    let (dados_pos,): (String,) =
        sqlx::query_as("SELECT dados_json FROM servico_sessoes WHERE sessao_id = ?")
            .bind(sess_104323)
            .fetch_one(pool)
            .await?;
    assert_eq!(dados_pos, dados_real);

    // Resumo e execução registram o aviso exato.
    let rot_pos = svc.uma_rotina(&p.email, rot_id).await?;
    assert!(
        rot_pos
            .ultimo_resumo
            .contains("conversa #104323 com a fila parada; abri outra"),
        "resumo deveria informar troca de conversa, veio: {}",
        rot_pos.ultimo_resumo
    );
    let execs = svc.listar_execucoes(&p.email, rot_id, 5).await?;
    assert_eq!(execs.len(), 1);
    assert!(
        execs[0]
            .cauda_log
            .contains("conversa #104323 com a fila parada; abri outra"),
        "cauda_log deveria informar troca de conversa, veio: {}",
        execs[0].cauda_log
    );

    // Passo garante fixação da nova conversa caso ainda não estivesse fixada.
    svc.passo(t0 + 2_000).await?;
    let rot_fix = svc.uma_rotina(&p.email, rot_id).await?;
    let nova_cid = rot_fix
        .conversa_id
        .expect("rotina deve fixar a conversa nova");
    assert_ne!(nova_cid, 104323);

    // 2ª execução: segue na nova conversa e NÃO repete o aviso de fila parada.
    svc.disparar_manual(&p, rot_id, t0 + 3_000).await?;
    let pedidos2 = host.pedidos();
    assert_eq!(pedidos2.len(), 2);
    assert_eq!(pedidos2[1].conversa_id, Some(nova_cid));
    let rot_2 = svc.uma_rotina(&p.email, rot_id).await?;
    assert!(
        !rot_2.ultimo_resumo.contains("com a fila parada"),
        "aviso não deve se repetir na 2ª rodada: {}",
        rot_2.ultimo_resumo
    );

    // Também cobre parada_por = "pessoa" e parada_por = "laco".
    for (idx, motivo) in ["pessoa", "laco"].into_iter().enumerate() {
        let cid = 104_500 + idx as i64;
        let sid = format!("sess-{motivo}");
        inserir_conversa(pool, cid, &p.email, &sid, "ativa").await?;
        inserir_sessao(
            pool,
            &sid,
            "livre",
            &json!({ "fila": { "parada": true, "parada_por": motivo, "itens": [] } }).to_string(),
        )
        .await?;
        let rid = criar_rotina_agente(
            &svc,
            &p,
            &format!("rot-{motivo}"),
            Some(cid),
            None,
            None,
            None,
            "",
            t0 + 10_000 + idx as i64,
        )
        .await?;
        svc.disparar_manual(&p, rid, t0 + 20_000 + idx as i64)
            .await?;
        let ultimo = host.pedidos().pop().unwrap();
        assert_eq!(
            ultimo.conversa_id, None,
            "parada_por={motivo} deve abrir conversa nova"
        );
    }

    Ok(())
}

#[tokio::test]
async fn fila_parada_por_queda_e_espera_no_limite_mantem_conversa_fixa() -> Res {
    let (_tmp, bancos, host, svc) = setup("fila-queda-limite", false).await?;
    let pool = &bancos.nucleo.pool;
    let p = pessoa_tela("leo@exemplo.com");
    let t0 = 1_798_400_000_000i64;

    // 1. Parada por queda (`parada_por = 'queda'`): próximo envio solta a fila -> mantém conversa fixa.
    inserir_conversa(pool, 101, &p.email, "sess-queda", "ativa").await?;
    inserir_sessao(
        pool,
        "sess-queda",
        "erro",
        &json!({ "estado": "erro", "fila": { "parada": true, "parada_por": "queda", "itens": [] } })
            .to_string(),
    )
    .await?;
    let r_queda = criar_rotina_agente(&svc, &p, "rot-queda", Some(101), None, None, None, "", t0)
        .await?;
    svc.disparar_manual(&p, r_queda, t0 + 1_000).await?;
    assert_eq!(host.pedidos()[0].conversa_id, Some(101));
    assert!(
        !svc.uma_rotina(&p.email, r_queda)
            .await?
            .ultimo_resumo
            .contains("fila parada")
    );

    // 2. Conversa esperando o fim do limite (`parada: false, motivo_espera: "limite"`): mantém conversa fixa.
    inserir_conversa(pool, 102, &p.email, "sess-lim-1", "ativa").await?;
    inserir_sessao(
        pool,
        "sess-lim-1",
        "parada_no_limite",
        &json!({ "estado": "parada_no_limite", "fila": { "parada": false, "motivo_espera": "limite", "itens": [] } })
            .to_string(),
    )
    .await?;
    let r_lim1 =
        criar_rotina_agente(&svc, &p, "rot-lim-1", Some(102), None, None, None, "", t0 + 2_000)
            .await?;
    svc.disparar_manual(&p, r_lim1, t0 + 3_000).await?;
    assert_eq!(host.pedidos()[1].conversa_id, Some(102));

    // 3. Conversa em espera de limite mesmo com `fila.parada = true, motivo_espera = "limite"`: mantém fixa.
    inserir_conversa(pool, 103, &p.email, "sess-lim-2", "ativa").await?;
    inserir_sessao(
        pool,
        "sess-lim-2",
        "parada_no_limite",
        &json!({ "estado": "parada_no_limite", "fila": { "parada": true, "motivo_espera": "limite", "itens": [] } })
            .to_string(),
    )
    .await?;
    let r_lim2 =
        criar_rotina_agente(&svc, &p, "rot-lim-2", Some(103), None, None, None, "", t0 + 4_000)
            .await?;
    svc.disparar_manual(&p, r_lim2, t0 + 5_000).await?;
    assert_eq!(host.pedidos()[2].conversa_id, Some(103));

    Ok(())
}

#[tokio::test]
async fn conversa_solta_arquivada_sessao_sem_copia_e_defeito_leitura() -> Res {
    let (_tmp, bancos, host, svc) = setup("fila-casos-base", false).await?;
    let pool = &bancos.nucleo.pool;
    let p = pessoa_tela("leo@exemplo.com");
    let t0 = 1_798_400_000_000i64;

    // 1. Conversa solta (`fila.parada = false`): mantém conversa fixa.
    inserir_conversa(pool, 201, &p.email, "sess-solta", "ativa").await?;
    inserir_sessao(
        pool,
        "sess-solta",
        "livre",
        &json!({ "estado": "livre", "fila": { "parada": false, "itens": [] } }).to_string(),
    )
    .await?;
    let r_solta =
        criar_rotina_agente(&svc, &p, "rot-solta", Some(201), None, None, None, "", t0).await?;
    svc.disparar_manual(&p, r_solta, t0 + 1_000).await?;
    assert_eq!(host.pedidos()[0].conversa_id, Some(201));

    // 2. Conversa arquivada: abre nova, sem mensagem de fila parada.
    inserir_conversa(pool, 202, &p.email, "sess-arq", "arquivada").await?;
    let r_arq =
        criar_rotina_agente(&svc, &p, "rot-arq", Some(202), None, None, None, "", t0 + 2_000)
            .await?;
    svc.disparar_manual(&p, r_arq, t0 + 3_000).await?;
    assert_eq!(host.pedidos()[1].conversa_id, None);
    assert!(
        !svc.uma_rotina(&p.email, r_arq)
            .await?
            .ultimo_resumo
            .contains("fila parada")
    );

    // 3. Sessão sem cópia em `servico_sessoes`: mantém conversa fixa.
    inserir_conversa(pool, 203, &p.email, "sess-sem-copia", "ativa").await?;
    let r_sem = criar_rotina_agente(
        &svc,
        &p,
        "rot-sem-copia",
        Some(203),
        None,
        None,
        None,
        "",
        t0 + 4_000,
    )
    .await?;
    svc.disparar_manual(&p, r_sem, t0 + 5_000).await?;
    assert_eq!(host.pedidos()[2].conversa_id, Some(203));

    // 4. Defeito de propósito #1: JSON malformado em `servico_sessoes.dados_json` -> segue como hoje.
    inserir_conversa(pool, 204, &p.email, "sess-json-ruim", "ativa").await?;
    inserir_sessao(pool, "sess-json-ruim", "livre", "{nao-eh-json").await?;
    let r_json = criar_rotina_agente(
        &svc,
        &p,
        "rot-json-ruim",
        Some(204),
        None,
        None,
        None,
        "",
        t0 + 6_000,
    )
    .await?;
    svc.disparar_manual(&p, r_json, t0 + 7_000).await?;
    assert_eq!(host.pedidos()[3].conversa_id, Some(204));

    // 5. Defeito de propósito #2: leitura SQL em `servico_sessoes` falha (tabela ausente) ->
    //    não impede a rotina, segue entregando na conversa fixa.
    inserir_conversa(pool, 205, &p.email, "sess-sql-erro", "ativa").await?;
    let r_sql = criar_rotina_agente(
        &svc,
        &p,
        "rot-sql-erro",
        Some(205),
        None,
        None,
        None,
        "",
        t0 + 8_000,
    )
    .await?;
    sqlx::query("DROP TABLE servico_sessoes")
        .execute(pool)
        .await?;
    svc.disparar_manual(&p, r_sql, t0 + 9_000).await?;
    assert_eq!(host.pedidos()[4].conversa_id, Some(205));

    Ok(())
}

#[tokio::test]
async fn nunca_duas_conversas_novas_para_mesma_execucao_nem_em_queda_no_meio() -> Res {
    let (_tmp, bancos, host, svc) = setup("fila-idempotencia", true).await?;
    let pool = &bancos.nucleo.pool;
    let p = pessoa_tela("leo@exemplo.com");
    let t0 = 1_798_400_000_000i64;

    inserir_conversa(pool, 301, &p.email, "sess-parada-301", "ativa").await?;
    inserir_sessao(
        pool,
        "sess-parada-301",
        "livre",
        &json!({ "estado": "livre", "fila": { "parada": true, "parada_por": "pessoa", "itens": [] } })
            .to_string(),
    )
    .await?;

    let rot_id = criar_rotina_agente(
        &svc,
        &p,
        "rot-gate-parada",
        Some(301),
        None,
        None,
        None,
        "echo tem-novidade",
        t0,
    )
    .await?;

    // Simula execução já aberta pelo gate (`estado = 'rodando'`) cuja resposta `abrir_agente`
    // chega duas vezes (reentrega após queda antes de apagar recibo).
    let chave_1 = "exec-chave-1";
    sqlx::query(
        "INSERT INTO rotinas_execucoes \
         (rotina_id, email, chave, origem, gatilho, estado, inicio, autoridade, cauda_log) \
         VALUES (?, ?, ?, 'cron', '', 'rodando', ?, 'app', '')",
    )
    .bind(rot_id)
    .bind(&p.email)
    .bind(chave_1)
    .bind(t0 + 100)
    .execute(pool)
    .await?;
    sqlx::query("UPDATE rotinas_so SET rodando_desde = ?, execucao_atual = ? WHERE id = ?")
        .bind(t0 + 100)
        .bind(chave_1)
        .bind(rot_id)
        .execute(pool)
        .await?;

    let recibo = ReciboRotina {
        fase: "fim".to_owned(),
        chave: chave_1.to_owned(),
        rotina_id: rot_id,
        inicio: t0 + 100,
        fim: Some(t0 + 500),
        estado: Some("abrir_agente".to_owned()),
        codigo: Some(0),
        saida_gate: Some("novidade-1".to_owned()),
        cauda_log: None,
    };

    svc.importar_recibo(&p, &recibo, t0 + 600).await?;
    svc.importar_recibo(&p, &recibo, t0 + 700).await?;

    assert_eq!(
        host.pedidos().len(),
        1,
        "reentrega do recibo da mesma execução jamais pode criar 2ª conversa nova"
    );
    assert_eq!(host.pedidos()[0].conversa_id, None);
    let rot_pos = svc.uma_rotina(&p.email, rot_id).await?;
    assert!(
        rot_pos
            .ultimo_resumo
            .contains("conversa #301 com a fila parada; abri outra"),
        "resumo: {}",
        rot_pos.ultimo_resumo
    );

    // Simula queda exatamente no meio da entrega (após reivindicar `estado = 'entregando'`):
    // reentrega com a mesma chave não pode abrir uma 2ª conversa nova.
    let chave_2 = "exec-chave-queda-meio";
    sqlx::query("UPDATE rotinas_so SET conversa_id = 301 WHERE id = ?")
        .bind(rot_id)
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO rotinas_execucoes \
         (rotina_id, email, chave, origem, gatilho, estado, inicio, autoridade, cauda_log) \
         VALUES (?, ?, ?, 'cron', '', 'entregando', ?, 'app', '')",
    )
    .bind(rot_id)
    .bind(&p.email)
    .bind(chave_2)
    .bind(t0 + 2_000)
    .execute(pool)
    .await?;

    let recibo_2 = ReciboRotina {
        fase: "fim".to_owned(),
        chave: chave_2.to_owned(),
        rotina_id: rot_id,
        inicio: t0 + 2_000,
        fim: Some(t0 + 2_200),
        estado: Some("abrir_agente".to_owned()),
        codigo: Some(0),
        saida_gate: Some("novidade-2".to_owned()),
        cauda_log: None,
    };
    svc.importar_recibo(&p, &recibo_2, t0 + 2_300).await?;
    assert_eq!(
        host.pedidos().len(),
        1,
        "execução interrompida no meio (estado=entregando) não pode gerar segunda conversa"
    );

    // Após 10 min, o passo() recupera o registro órfão em `entregando` (marca `falhou` e destrava
    // a rotina) e uma reentrega tardia da mesma chave continua sem abrir 2ª conversa.
    sqlx::query("UPDATE rotinas_so SET proxima_em = NULL, rodando_desde = ?, execucao_atual = ? WHERE id = ?")
        .bind(t0 + 2_000)
        .bind(chave_2)
        .bind(rot_id)
        .execute(pool)
        .await?;
    svc.passo(t0 + 15 * 60_000).await?;
    let est_orfao: String =
        sqlx::query_scalar("SELECT estado FROM rotinas_execucoes WHERE chave = ?")
            .bind(chave_2)
            .fetch_one(pool)
            .await?;
    assert_eq!(est_orfao, "falhou");
    let rot_rec = svc.uma_rotina(&p.email, rot_id).await?;
    assert_eq!(rot_rec.rodando_desde, None);
    assert!(rot_rec.execucao_atual.is_empty());
    svc.importar_recibo(&p, &recibo_2, t0 + 15 * 60_000 + 500).await?;
    assert_eq!(
        host.pedidos().len(),
        1,
        "reentrega após recuperação do órfão também não pode gerar 2ª conversa"
    );

    // Confirma que no banco existe exatamente 1 conversa nova criada para chave_1 (além da 301).
    let qtd_novas: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM conversas WHERE email = ? AND id != 301")
            .bind(&p.email)
            .fetch_one(pool)
            .await?;
    assert_eq!(qtd_novas, 1);

    Ok(())
}
