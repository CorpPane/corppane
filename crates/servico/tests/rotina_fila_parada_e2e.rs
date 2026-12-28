//! Prova E2E da tarefa `nucleo-rotina-fila-parada-abre-conversa-nova-20261228` com o host real
//! (`HostAgendaReal` + `ServicoRegras`) e o roteador ligado (`roteador_vivo = true`):
//! mesmo numa rotina sem funcionário, modelo nem esforço fixos (como a rotina 110 do Leo),
//! quando a conversa fixa está com a fila parada de propósito, o pedido nasce imediatamente
//! destinado a uma **conversa nova** (`destino = 'nova'`, `conversa_id != conversa_antiga`)
//! sem passar pelo roteador (evitando que o roteador devolva o pedido para a mesma conversa
//! presa), fixa a nova conversa na rotina e deixa a antiga intocada.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::subir;
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_agenda::rotinas_so::EntradaCriarRotina;
use serde_json::json;
use sqlx::Row;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotina_sem_modelo_com_fila_parada_abre_conversa_nova_mesmo_com_roteador_vivo() {
    let amb = subir().await;
    let pool = amb.nucleo.pool_nucleo();
    let email = "adm@exemplo.invalid";
    let t0 = servico::i2_comum::agora_ms();

    // Liga a flag do roteador vivo exatamente como em produção.
    amb.nucleo.marcar_loop_roteador(true);

    // Garante pessoa com usuário local configurado e identidade vinculada à área (requisito do roteamento/disparo).
    sqlx::query(
        "INSERT OR REPLACE INTO pessoas (email, nome, usuario, criado_em, visto_em) \
         VALUES (?1, 'Adm', 'adm', ?2, ?2)",
    )
    .bind(email)
    .bind(t0)
    .execute(pool)
    .await
    .expect("inserir pessoa");
    amb.nucleo
        .areas_srv
        .registrar_identidade("adm", email, Some("adm"), t0)
        .await
        .expect("registrar identidade adm");

    let p_tela = PessoaAgenda {
        email: email.to_owned(),
        nome: "Adm".to_owned(),
        via: "tela".to_owned(),
        usuario: "adm".to_owned(),
        eh_ponte: false,
    };

    // Conversa #104323 ativa com fila parada de propósito no formato real de `servico_sessoes`.
    let sess_antiga = "45165509-b712-40a9-8d85-ec7e0b8c165c";
    sqlx::query(
        "INSERT INTO conversas \
         (id, email, titulo, area, agente, sessao, cwd, estado, area_trabalho, orquestrada, criado_em, atualizado_em) \
         VALUES (104323, ?1, 'Curadoria comercial de quedas reais', 'curadoria/quedas', 'claude', ?2, '/tmp', 'ativa', 'trabalho', 1, ?3, ?3)",
    )
    .bind(email)
    .bind(sess_antiga)
    .bind(t0)
    .execute(pool)
    .await
    .expect("inserir conversa 104323");

    let dados_sessao = json!({
        "sessao": sess_antiga,
        "estado": "livre",
        "fila": {
            "parada": true,
            "motivo_espera": "parada",
            "itens": [
                { "origem": "rotina", "item": "it-antigo", "posicao": 1, "texto": "guardado" }
            ]
        }
    })
    .to_string();
    sqlx::query(
        "INSERT INTO servico_sessoes \
         (sessao_id, no_id, dono_sessao, area_id, estado, dados_json, atualizado_em) \
         VALUES (?1, 'no-1', 'adm', 'trabalho', 'livre', ?2, ?3)",
    )
    .bind(sess_antiga)
    .bind(&dados_sessao)
    .bind(t0)
    .execute(pool)
    .await
    .expect("inserir servico_sessoes");

    // Rotina 110: agente sem funcionario_id, sem modelo e sem esforço, presa na #104323.
    let (rot_id, _, _, _) = amb
        .nucleo
        .rotinas_so
        .criar(
            &p_tela,
            &EntradaCriarRotina {
                slug: Some("curadoria-quedas-reais-e2e".to_owned()),
                nome: "Curadoria diária de quedas reais".to_owned(),
                modo: "agente".to_owned(),
                cron: "0 9,16 * * *".to_owned(),
                fuso: Some("America/Sao_Paulo".to_owned()),
                ligada: Some(true),
                prompt: "Curadoria comercial de quedas reais usando HP + Feed + Achados.".to_owned(),
                conversa_id: Some(104323),
                area_trabalho: Some("trabalho".to_owned()),
                ..Default::default()
            },
            "trabalho",
            t0 + 100,
        )
        .await
        .expect("criar rotina");

    // 1º disparo: com a fila parada, precisa abrir uma conversa nova na hora (sem mandar pro roteador).
    let disp1 = amb
        .nucleo
        .rotinas_so
        .disparar_manual(&p_tela, rot_id, t0 + 1_000)
        .await
        .expect("disparar rotina");
    assert_ne!(
        disp1.via, "recusada_area",
        "disparo 1 não pode ser recusado por área"
    );

    let rot = amb
        .nucleo
        .rotinas_so
        .uma_rotina(email, rot_id)
        .await
        .expect("ler rotina");
    let item_id = rot.item_id.expect("item_id preenchido");

    let row_item = sqlx::query(
        "SELECT estado, destino, conversa_id, area_trabalho, origem FROM itens WHERE id = ?1",
    )
    .bind(item_id)
    .fetch_one(pool)
    .await
    .expect("ler item criado");
    let item_estado: String = row_item.try_get("estado").unwrap();
    let item_destino: String = row_item.try_get("destino").unwrap();
    let item_cid: Option<i64> = row_item.try_get("conversa_id").unwrap();
    let item_area: String = row_item.try_get("area_trabalho").unwrap();
    let item_origem: String = row_item.try_get("origem").unwrap();

    assert_eq!(
        item_estado, "decidido",
        "item deve sair já destinado para conversa nova sem depender do roteador"
    );
    assert_eq!(item_destino, "nova");
    let nova_cid = item_cid.expect("nova conversa deve já existir no item");
    assert_ne!(
        nova_cid, 104323,
        "pedido jamais pode voltar para a conversa #104323 com fila parada"
    );
    assert_eq!(item_area, "trabalho");
    assert_eq!(item_origem, "rotina");
    assert!(
        rot.ultimo_resumo
            .contains("conversa #104323 com a fila parada; abri outra"),
        "resumo: {}",
        rot.ultimo_resumo
    );

    // Garante fixação da nova conversa na rotina.
    amb.nucleo
        .rotinas_so
        .passo(t0 + 2_000)
        .await
        .expect("passo rotinas_so");
    let rot_fix = amb
        .nucleo
        .rotinas_so
        .uma_rotina(email, rot_id)
        .await
        .expect("reler rotina");
    assert_eq!(rot_fix.conversa_id, Some(nova_cid));

    // Conversa antiga #104323 e sua sessão permanecem intocadas.
    let (est_ant,): (String,) =
        sqlx::query_as("SELECT estado FROM conversas WHERE id = 104323")
            .fetch_one(pool)
            .await
            .expect("ler conversa antiga");
    assert_eq!(est_ant, "ativa");
    let (dados_ant,): (String,) =
        sqlx::query_as("SELECT dados_json FROM servico_sessoes WHERE sessao_id = ?1")
            .bind(sess_antiga)
            .fetch_one(pool)
            .await
            .expect("ler servico_sessoes antiga");
    assert_eq!(dados_ant, dados_sessao);

    // 2º disparo: segue na nova conversa e não repete o aviso.
    let disp2 = amb
        .nucleo
        .rotinas_so
        .disparar_manual(&p_tela, rot_id, t0 + 3_000)
        .await
        .expect("segundo disparo");
    assert_ne!(
        disp2.via, "recusada_area",
        "disparo 2 não pode ser recusado por área"
    );
    let rot_2 = amb
        .nucleo
        .rotinas_so
        .uma_rotina(email, rot_id)
        .await
        .expect("ler rotina pos 2o disparo");
    let item2_id = rot_2.item_id.expect("item2_id");
    assert_ne!(item2_id, item_id);
    let item2_cid: Option<i64> =
        sqlx::query_scalar("SELECT conversa_id FROM itens WHERE id = ?1")
            .bind(item2_id)
            .fetch_one(pool)
            .await
            .expect("ler item2");
    assert_eq!(item2_cid, Some(nova_cid));
    assert!(
        !rot_2.ultimo_resumo.contains("com a fila parada"),
        "aviso não deve se repetir: {}",
        rot_2.ultimo_resumo
    );
}
