//! Testes de aceite fim a fim do anfitrião persistente por sessão (ADR-001)
//! e da hibernação segura com lease de presença (ADR-002).
//!
//! Todos os cenários rodam o binário `motor` real (com padrão de produção
//! `anfitriao_persistente = true`, omitido do `config.toml`), o subcomando
//! `motor anfitriao` destacado e o `motor-agente-falso`.

mod banco;

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use banco::Ambiente;
use serde_json::{Value, json};

const S: Duration = Duration::from_secs(1);

fn config_anfitriao(extra: &str) -> String {
    format!(
        "prazo_permissao_s = 30\n\
         prazo_parada_apos_cancelar_s = 1\n\
         reconexao_inicial_s = 0.2\n\
         reconexao_teto_s = 2\n\
         sinal_de_vida_s = 3600\n\
         {extra}"
    )
}

fn seq(e: &Value) -> u64 {
    e["seq"].as_u64().unwrap_or(0)
}

/// 1. Religada graciosa (SIGTERM) no meio do turno: o anfitrião e o agente
/// seguem vivos com os mesmos PIDs, sem repetir `initialize`/`session/*`,
/// o turno termina sem perda e o turno seguinte funciona (remapeamento JSON-RPC).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t01_religa_graciosa_no_meio_do_turno_conclui_sem_repetir_setup() {
    let mut a = Ambiente::novo("anf-t01").await;
    a.config_local(&config_anfitriao(""));
    a.roteiro(
        r#"
[[passo]]
quando = "meio-do-turno"
acoes = [
  { tipo = "texto", texto = "antes-da-religada" },
  { tipo = "esperar", ms = 1600 },
  { tipo = "editar_arquivo", caminho = "sobreviveu.txt", conteudo = "turno-continuou", pedir = false },
  { tipo = "texto", texto = "depois-da-religada" }
]

[[passo]]
quando = "segundo-turno"
acoes = [
  { tipo = "texto", texto = "resposta-do-segundo-turno" }
]
"#,
    );
    a.subir().await;

    // Padrão de produção: `anfitriao_persistente = true`.
    let st = a.ler("no.estado", json!({})).await;
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["resultado"]["anfitriao_persistente"], true, "{st}");

    let s = a.abrir(json!({})).await;

    // Descritor 0600 presente e sem segredo de API (M-43).
    let desc_path = a.pastas().descritor_anfitriao(&s);
    let meta = std::fs::metadata(&desc_path).expect("descritor existe");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let desc_txt = std::fs::read_to_string(&desc_path).expect("ler descritor");
    assert!(
        !desc_txt.contains(&a.chave_api),
        "chave de API vazou no descritor"
    );
    let desc_antes = a.descritor_anfitriao(&s).expect("descritor válido");
    assert!(motor::anfitriao::e_anfitriao_da_sessao(
        desc_antes.pid_anfitriao,
        &s
    ));

    let r1 = a.enviar(&s, "meio-do-turno").await;
    let turno1 = r1["turno"].as_str().unwrap().to_owned();

    // Espera o primeiro pedaço chegar, depois religa o `motor` no meio do turno.
    a.evento(10 * S, "antes-da-religada", |e| {
        e["nome"] == "mensagem.pedaco"
            && e["sessao"] == s
            && e["dados"]["texto"] == "antes-da-religada"
    })
    .await;

    a.parar_motor_gracioso().await;
    // Mesmo com o `motor` parado, o anfitrião e o agente seguem de pé.
    assert!(motor::anfitriao::e_anfitriao_da_sessao(
        desc_antes.pid_anfitriao,
        &s
    ));
    assert!(motor::processo::e_da_sessao(desc_antes.pid_agente, &s));

    a.subir().await;

    // O turno original termina limpo com o texto produzido após a religada.
    let fim1 = a.fim_de_turno(&s, &turno1).await;
    assert_eq!(fim1["dados"]["motivo"], "fim", "{fim1}");

    let pedacos: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco" && e["turno"] == turno1)
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        pedacos,
        vec!["antes-da-religada", "depois-da-religada"],
        "sem perda nem duplicata de pedaços"
    );
    assert_eq!(
        std::fs::read_to_string(a.projeto.join("sobreviveu.txt")).unwrap(),
        "turno-continuou"
    );
    assert!(
        a.eventos_de(&s)
            .iter()
            .all(|e| e["dados"]["codigo"] != "sessao.interrompida_por_reinicio"),
        "não deve interromper turno com anfitrião vivo"
    );

    // Mesmo anfitrião, mesmo agente e setup não foi repetido.
    let desc_depois = a.descritor_anfitriao(&s).expect("descritor mantido");
    assert_eq!(desc_depois.pid_anfitriao, desc_antes.pid_anfitriao);
    assert_eq!(desc_depois.pid_agente, desc_antes.pid_agente);
    assert_eq!(desc_depois.host_ns, desc_antes.host_ns);
    assert_eq!(a.agente_recebeu("initialize").len(), 1);
    assert_eq!(a.agente_recebeu("session/new").len(), 1);
    assert!(a.agente_recebeu("session/resume").is_empty());
    assert!(a.agente_recebeu("session/load").is_empty());
    assert_eq!(a.agente_recebeu("session/prompt").len(), 1);

    // Segundo turno no anfitrião adotado comprova remapeamento monotônico de IDs JSON-RPC.
    let r2 = a.enviar(&s, "segundo-turno").await;
    let turno2 = r2["turno"].as_str().unwrap().to_owned();
    let fim2 = a.fim_de_turno(&s, &turno2).await;
    assert_eq!(fim2["dados"]["motivo"], "fim", "{fim2}");
    a.evento(5 * S, "resposta-do-segundo-turno", |e| {
        e["nome"] == "mensagem.pedaco"
            && e["turno"] == turno2
            && e["dados"]["texto"] == "resposta-do-segundo-turno"
    })
    .await;
    assert_eq!(a.agente_recebeu("initialize").len(), 1);
    assert_eq!(a.agente_recebeu("session/prompt").len(), 2);

    a.sequencia_sem_buraco();
}

/// 2. Queda abrupta (SIGKILL) no meio do turno com o turno terminando enquanto
/// o `motor` está fora do ar: ao voltar, drena o diário sem perda nem duplicata
/// e executa o item que já estava na fila após confirmar ACK pós-durabilidade.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t02_queda_sigkill_com_fim_durante_queda_drena_diario_e_anda_fila() {
    let mut a = Ambiente::novo("anf-t02").await;
    a.config_local(&config_anfitriao(""));
    a.roteiro(
        r#"
[[passo]]
quando = "queda-no-meio"
acoes = [
  { tipo = "texto", texto = "antes-sigkill" },
  { tipo = "esperar_arquivo", caminho = "soltar-turno" },
  { tipo = "texto", texto = "durante-queda-1" },
  { tipo = "texto", texto = "durante-queda-2" }
]

[[passo]]
quando = "item-enfileirado"
acoes = [
  { tipo = "texto", texto = "fila-andou-apos-volta" }
]
"#,
    );
    a.subir().await;

    let s = a.abrir(json!({})).await;
    let r1 = a.enviar(&s, "queda-no-meio").await;
    let turno1 = r1["turno"].as_str().unwrap().to_owned();

    // Enfileira o segundo pedido antes da queda.
    let r2 = a.enviar(&s, "item-enfileirado").await;
    assert_eq!(r2["situacao"], "na_fila", "{r2}");

    a.evento(10 * S, "antes-sigkill", |e| {
        e["nome"] == "mensagem.pedaco"
            && e["turno"] == turno1
            && e["dados"]["texto"] == "antes-sigkill"
    })
    .await;

    // Queda abrupta (SIGKILL): só então o turno 1 anda e termina, sem motor.
    a.matar_motor().await;
    std::fs::write(a.projeto.join("soltar-turno"), "").expect("soltar o turno");
    let diario = a.pastas().diario_anfitriao(&s);
    a.esperar(15 * S, "turno 1 terminou sem motor", || {
        std::fs::read_to_string(&diario).is_ok_and(|t| t.contains("\"prompt_fim\""))
    })
    .await;

    a.subir().await;

    // Turno 1 chega completo do diário do anfitrião (sem duplicar `turno.fim`).
    let fim1 = a.fim_de_turno(&s, &turno1).await;
    assert_eq!(fim1["dados"]["motivo"], "fim", "{fim1}");

    // E o item da fila roda automaticamente depois do ACK durável do turno 1.
    let ev2 = a
        .evento(15 * S, "fila-andou-apos-volta", |e| {
            e["nome"] == "mensagem.pedaco"
                && e["sessao"] == s
                && e["dados"]["texto"] == "fila-andou-apos-volta"
        })
        .await;
    let turno2 = ev2["turno"].as_str().unwrap().to_owned();
    assert_ne!(turno2, turno1);
    let fim2 = a.fim_de_turno(&s, &turno2).await;
    assert_eq!(fim2["dados"]["motivo"], "fim", "{fim2}");

    let fins_t1 = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "turno.fim" && e["turno"] == turno1)
        .count();
    assert_eq!(fins_t1, 1, "turno.fim não pode duplicar");

    let pedacos_t1: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco" && e["turno"] == turno1)
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        pedacos_t1,
        vec!["antes-sigkill", "durante-queda-1", "durante-queda-2"]
    );
    assert_eq!(a.agente_recebeu("initialize").len(), 1);
    assert_eq!(a.agente_recebeu("session/new").len(), 1);
    assert_eq!(a.agente_recebeu("session/prompt").len(), 2);

    a.sequencia_sem_buraco();
}

/// 3. Permissão pendente (`session/request_permission`) sobrevive à religada
/// do motor sem duplicar `permissao.pedida`; aprovar após a volta solta o
/// agente com o ID JSON-RPC original e conclui o turno.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t03_permissao_pendente_sobrevive_a_religada_e_aprova_depois() {
    let mut a = Ambiente::novo("anf-t03").await;
    a.config_local(&config_anfitriao(""));
    a.roteiro(
        r#"
[[passo]]
quando = "precisa-aprovar"
acoes = [
  { tipo = "editar_arquivo", caminho = "aprovado-pos-religada.txt", conteudo = "ok-pos-religada", pedir = true },
  { tipo = "texto", texto = "concluido-apos-aprovacao" }
]
"#,
    );
    a.subir().await;

    let s = a.abrir(json!({})).await;
    let r = a.enviar(&s, "precisa-aprovar").await;
    let turno = r["turno"].as_str().unwrap().to_owned();

    let ped = a
        .evento(10 * S, "permissao.pedida", |e| {
            e["nome"] == "permissao.pedida" && e["sessao"] == s && e["turno"] == turno
        })
        .await;
    let pedido_id = ped["dados"]["pedido"].as_str().unwrap().to_owned();
    let resumo = ped["dados"]["resumo"].as_str().unwrap().to_owned();
    let opcao_allow = ped["dados"]["opcoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tipo"] == "permitir_uma_vez")
        .unwrap()["opcao"]
        .as_str()
        .unwrap()
        .to_owned();

    // Religa o motor enquanto a permissão está pendente.
    a.parar_motor_gracioso().await;
    a.subir().await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Nenhuma permissão encerrada por reinício e nenhum pedido duplicado.
    let pedidas = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "permissao.pedida")
        .count();
    assert_eq!(pedidas, 1, "permissao.pedida não pode duplicar após adoção");
    assert!(
        a.eventos_de(&s)
            .iter()
            .all(|e| e["nome"] != "permissao.encerrada"),
        "permissão pendente não deve ser encerrada por reinício"
    );

    // Responde a permissão DEPOIS da religada.
    let resp = a
        .cmd(
            "permissao.responder",
            json!({
                "sessao": s,
                "turno": turno,
                "pedido": pedido_id,
                "resumo": resumo,
                "opcao": opcao_allow,
                "quem": {"pessoa": "leo"},
            }),
        )
        .await;
    assert_eq!(resp["ok"], true, "{resp}");
    assert_eq!(resp["resultado"]["situacao"], "aceita", "{resp}");

    let fim = a.fim_de_turno(&s, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "fim", "{fim}");
    assert_eq!(
        std::fs::read_to_string(a.projeto.join("aprovado-pos-religada.txt")).unwrap(),
        "ok-pos-religada"
    );
    a.evento(5 * S, "concluido-apos-aprovacao", |e| {
        e["nome"] == "mensagem.pedaco"
            && e["turno"] == turno
            && e["dados"]["texto"] == "concluido-apos-aprovacao"
    })
    .await;

    a.sequencia_sem_buraco();
}

/// 4. Morte do próprio anfitrião aciona o fallback clássico `M-58`
/// (`sessao.interrompida_por_reinicio`, fila parada) e `sessao.fechar`
/// encerra o anfitrião e limpa descritor, soquete e diário.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t04_morte_do_anfitriao_cai_no_fallback_m58_e_fechar_limpa_anfitriao() {
    let mut a = Ambiente::novo("anf-t04").await;
    a.config_local(&config_anfitriao(""));
    a.roteiro(
        r#"
[[passo]]
quando = "longo"
acoes = [
  { tipo = "texto", texto = "comecou" },
  { tipo = "esperar", ms = 15000 }
]
"#,
    );
    a.subir().await;

    // Parte A: anfitrião morre enquanto o motor está fora -> fallback M-58 limpo.
    let s1 = a.abrir(json!({})).await;
    let r1 = a.enviar(&s1, "longo").await;
    let turno1 = r1["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "comecou", |e| {
        e["nome"] == "mensagem.pedaco" && e["turno"] == turno1
    })
    .await;

    a.parar_motor_gracioso().await;
    a.matar_anfitriao(&s1);
    tokio::time::sleep(Duration::from_millis(150)).await;
    a.subir().await;

    a.evento(10 * S, "erro interrompida_por_reinicio", |e| {
        e["nome"] == "erro"
            && e["sessao"] == s1
            && e["dados"]["codigo"] == "sessao.interrompida_por_reinicio"
    })
    .await;
    let est1 = a
        .evento(10 * S, "sessao.estado erro interrompida", |e| {
            e["nome"] == "sessao.estado"
                && e["sessao"] == s1
                && e["dados"]["estado"] == "erro"
                && e["dados"]["interrompida"] == true
        })
        .await;
    assert_eq!(est1["dados"]["interrompida"], true);
    assert!(
        a.descritor_anfitriao(&s1).is_none(),
        "descritor morto deve ser removido no fallback M-58"
    );

    // Parte B: fechamento explícito encerra anfitrião e apaga artefatos.
    let s2 = a.abrir(json!({})).await;
    let desc2 = a.descritor_anfitriao(&s2).expect("descritor de s2");
    assert!(motor::anfitriao::e_anfitriao_da_sessao(
        desc2.pid_anfitriao,
        &s2
    ));

    let fechar = a.cmd("sessao.fechar", json!({"sessao": s2})).await;
    assert_eq!(fechar["ok"], true, "{fechar}");
    a.esperar(5 * S, "anfitrião de s2 encerrado", || {
        !motor::anfitriao::e_anfitriao_da_sessao(desc2.pid_anfitriao, &s2)
            && !motor::processo::e_da_sessao(desc2.pid_agente, &s2)
    })
    .await;
    assert!(!a.pastas().descritor_anfitriao(&s2).exists());
    assert!(!a.pastas().soquete_anfitriao(&s2).exists());
    assert!(!a.pastas().diario_anfitriao(&s2).exists());

    a.sequencia_sem_buraco();
}

/// 5. Hibernação segura (ADR-002):
/// - `sessao.presenca { observando: true }` impede hibernação;
/// - `observando: false` hiberna, grava `hibernada_em` e encerra anfitrião/agente;
/// - leituras (`sessao.listar`, `sessao.historico`, `no.estado`) não acordam;
/// - `sessao.enviar` acorda automaticamente via `session/resume` e limpa `hibernada_em`;
/// - nunca hiberna com permissão pendente;
/// - nunca hiberna quando o agente não suporta `resume` nem `load`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t05_hibernacao_segura_presenca_e_guardas() {
    let mut a = Ambiente::novo("anf-t05").await;
    a.config_local(&config_anfitriao(
        "dormir_apos_s = 60\n\
         prazo_presenca_s = 3\n\
         hibernar_sem_observador_apos_s = 1\n",
    ));
    a.roteiro(
        r#"
[[passo]]
quando = "acordar-trabalho"
acoes = [
  { tipo = "texto", texto = "acordou-com-sucesso" }
]

[[passo]]
quando = "travar-permissao"
acoes = [
  { tipo = "editar_arquivo", caminho = "bloqueia-hibernacao.txt", conteudo = "x", pedir = true }
]
"#,
    );
    a.subir().await;

    let s1 = a.abrir(json!({})).await;
    let desc1 = a.descritor_anfitriao(&s1).expect("anfitrião s1");

    // 5.1: observador ativo impede hibernação mesmo após passar 1 s.
    let p_on = a
        .ler(
            "sessao.presenca",
            json!({"sessao": s1, "observando": true, "prazo_s": 4}),
        )
        .await;
    assert_eq!(p_on["ok"], true, "{p_on}");
    assert_eq!(p_on["resultado"]["observando"], true);
    tokio::time::sleep(Duration::from_millis(1400)).await;
    assert!(
        motor::anfitriao::e_anfitriao_da_sessao(desc1.pid_anfitriao, &s1),
        "não pode hibernar enquanto há observador"
    );

    // 5.2: observador sai (prazo de 1 s já venceu) -> hiberna na hora.
    let p_off = a
        .ler(
            "sessao.presenca",
            json!({"sessao": s1, "observando": false}),
        )
        .await;
    assert_eq!(p_off["ok"], true, "{p_off}");
    assert_eq!(p_off["resultado"]["hibernou"], true, "{p_off}");
    assert_eq!(p_off["resultado"]["estado"], "dormindo", "{p_off}");

    let ev_hib = a
        .evento(5 * S, "sessao.estado dormindo ociosidade", |e| {
            e["nome"] == "sessao.estado"
                && e["sessao"] == s1
                && e["dados"]["estado"] == "dormindo"
                && e["dados"]["motivo"] == "ociosidade"
        })
        .await;
    assert!(
        ev_hib["dados"]["hibernada_em"].is_string(),
        "deve registrar hibernada_em: {ev_hib}"
    );
    a.esperar(5 * S, "anfitrião hibernado encerrado", || {
        !motor::anfitriao::e_anfitriao_da_sessao(desc1.pid_anfitriao, &s1)
            && !motor::processo::e_da_sessao(desc1.pid_agente, &s1)
    })
    .await;

    // 5.3: consultas de leitura não acordam sessão hibernada.
    let lst = a.ler("sessao.listar", json!({})).await;
    let item1 = lst["resultado"]["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == s1)
        .unwrap();
    assert_eq!(item1["estado"], "dormindo");
    assert!(item1["hibernada_em"].is_string(), "{item1}");
    let _ = a.ler("sessao.historico", json!({"sessao": s1})).await;
    let _ = a.ler("fila.listar", json!({"sessao": s1})).await;
    let st = a.ler("no.estado", json!({})).await;
    assert_eq!(st["resultado"]["sessoes_acordadas"], 0, "{st}");

    // 5.4: novo trabalho acorda automaticamente e limpa `hibernada_em`.
    let r_ac = a.enviar(&s1, "acordar-trabalho").await;
    let ev_ac = a
        .evento(15 * S, "acordou-com-sucesso", |e| {
            e["nome"] == "mensagem.pedaco"
                && e["sessao"] == s1
                && e["dados"]["texto"] == "acordou-com-sucesso"
        })
        .await;
    let t_ac = ev_ac["turno"].as_str().unwrap().to_owned();
    let _ = r_ac;
    a.fim_de_turno(&s1, &t_ac).await;

    let lst_pos = a.ler("sessao.listar", json!({})).await;
    let item1_pos = lst_pos["resultado"]["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == s1)
        .unwrap();
    assert_eq!(item1_pos["estado"], "livre");
    assert!(
        item1_pos.get("hibernada_em").is_none() || item1_pos["hibernada_em"].is_null(),
        "hibernada_em deve limpar ao acordar: {item1_pos}"
    );
    assert!(
        !a.agente_recebeu("session/resume").is_empty(),
        "deve acordar via session/resume"
    );

    // 5.5: permissão pendente bloqueia hibernação absolutamente.
    let _ = a.enviar(&s1, "travar-permissao").await;
    let ped = a
        .evento(10 * S, "permissao pendente bloqueia hibernacao", |e| {
            e["nome"] == "permissao.pedida" && e["sessao"] == s1
        })
        .await;
    let desc1_vivo = a.descritor_anfitriao(&s1).expect("anfitrião vivo");
    let p_neg = a
        .ler(
            "sessao.presenca",
            json!({"sessao": s1, "observando": false, "hibernar_se_ociosa": true}),
        )
        .await;
    assert_eq!(p_neg["ok"], true, "{p_neg}");
    assert_eq!(p_neg["resultado"]["hibernou"], false, "{p_neg}");
    tokio::time::sleep(Duration::from_millis(1400)).await;
    assert!(
        motor::anfitriao::e_anfitriao_da_sessao(desc1_vivo.pid_anfitriao, &s1),
        "nunca hiberna com permissão pendente"
    );
    assert!(
        a.eventos_de(&s1)
            .iter()
            .filter(|e| seq(e) > seq(&ped))
            .all(|e| !(e["nome"] == "sessao.estado" && e["dados"]["estado"] == "dormindo")),
        "não pode emitir dormindo com permissão pendente"
    );
    let _ = a.cmd("sessao.fechar", json!({"sessao": s1})).await;

    // 5.6: agente sem `session/resume` nem `loadSession` NUNCA hiberna.
    a.roteiro("sem_resume = true\nsem_load = true\n");
    let s2 = a.abrir(json!({})).await;
    let desc2 = a.descritor_anfitriao(&s2).expect("anfitrião s2");
    tokio::time::sleep(Duration::from_millis(1400)).await;
    let p_sem = a
        .ler(
            "sessao.presenca",
            json!({"sessao": s2, "observando": false, "hibernar_se_ociosa": true}),
        )
        .await;
    assert_eq!(p_sem["ok"], true, "{p_sem}");
    assert_eq!(p_sem["resultado"]["hibernou"], false, "{p_sem}");
    assert_eq!(p_sem["resultado"]["estado"], "livre", "{p_sem}");
    assert!(
        motor::anfitriao::e_anfitriao_da_sessao(desc2.pid_anfitriao, &s2),
        "agente sem retomada nativa não pode hibernar"
    );

    a.sequencia_sem_buraco();
}

/// 6. Regressão (· R1): turno maior que `teto_diario_anfitriao_bytes`
/// conclui sem perda nem `no.armazenamento_cheio` quando o `motor` está conectado
/// e confirmando (`ack`), e o arquivo de diário em disco é compactado/truncado.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t06_turno_maior_que_teto_diario_conclui_sem_perda_quando_motor_confirma() {
    let mut a = Ambiente::novo("anf-t06").await;
    // Teto mínimo de 1 MiB; enviaremos 401 pedaços de 4 KiB (~1,72 MiB JSONL).
    a.config_local(&config_anfitriao("teto_diario_anfitriao_bytes = 1048576\n"));
    let bloco = "x".repeat(4096);
    a.roteiro(&format!(
        r#"
[[passo]]
quando = "grande"
acoes = [
  {{ tipo = "texto", pedacos = 401, texto = "{bloco}" }}
]
"#
    ));
    a.subir().await;

    let s = a.abrir(json!({})).await;
    let r = a.enviar(&s, "grande").await;
    let turno = r["turno"].as_str().unwrap().to_owned();

    let fim = a.fim_de_turno(&s, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "fim", "{fim}");

    let pedacos = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco" && e["turno"] == turno)
        .count();
    assert_eq!(pedacos, 401, "todos os 401 pedaços devem chegar sem perda");

    let erros: Vec<Value> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "erro")
        .collect();
    assert!(
        erros.is_empty(),
        "não deve emitir erro de diário: {erros:?}"
    );

    // Após os ACKs drenarem, o diário em disco volta a 0 bytes.
    let diario = a.pastas().diario_anfitriao(&s);
    a.esperar(5 * S, "diário truncado após ACK", || {
        std::fs::metadata(&diario)
            .map(|m| m.len() == 0)
            .unwrap_or(false)
    })
    .await;

    a.sequencia_sem_buraco();
}

/// 7. Regressão (· R2): se o `motor` cair antes de o `turno.inicio`
/// ficar durável no `redb` (deixando o anfitrião vivo com turno ativo que o `redb`
/// não conhece), a retomada cancela e encerra o anfitrião descompassado com aviso
/// explícito, sem travar a sessão em `"rodando"` nem misturar pedaços no turno seguinte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t07_anfitriao_com_turno_desconhecido_do_redb_nao_trava_sessao() {
    let mut a = Ambiente::novo("anf-t07").await;
    a.config_local(&config_anfitriao(""));
    a.roteiro(
        r#"
[[passo]]
quando = "turno-perdido"
acoes = [
  { tipo = "texto", texto = "t1-comecou" },
  { tipo = "esperar", ms = 4000 },
  { tipo = "texto", texto = "t1-terminou" }
]

[[passo]]
quando = "turno-novo"
acoes = [
  { tipo = "texto", texto = "t2-ok" }
]
"#,
    );
    a.subir().await;

    let s = a.abrir(json!({})).await;
    let desc_antes = a.descritor_anfitriao(&s).expect("descritor antes");

    // Grava cópia do `redb` ANTES do turno T1 (sessão livre, `d.turno = None`).
    a.parar_motor_gracioso().await;
    let seq_backup = a.srv.estado().ultimo_seq;
    let backup = a.dir.join("redb-antes-t1.redb");
    std::fs::copy(a.pastas().armazenamento(), &backup).expect("copiar redb");

    a.subir().await;

    // Dispara T1 no anfitrião e espera confirmação de que T1 está rodando no agente.
    let r1 = a.enviar(&s, "turno-perdido").await;
    let turno1 = r1["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "t1-comecou", |e| {
        e["nome"] == "mensagem.pedaco"
            && e["turno"] == turno1
            && e["dados"]["texto"] == "t1-comecou"
    })
    .await;

    // Mata o motor e restaura o `redb` pré-T1 (simula queda antes da durabilidade).
    a.matar_motor().await;
    assert!(motor::anfitriao::e_anfitriao_da_sessao(
        desc_antes.pid_anfitriao,
        &s
    ));
    std::fs::copy(&backup, a.pastas().armazenamento()).expect("restaurar redb");
    {
        let mut st = a.srv.estado();
        st.ultimo_seq = seq_backup;
        st.eventos.retain(|e| seq(e) <= seq_backup);
    }

    // Volta o motor: detecta o descompasso, encerra o anfitrião e avisa.
    a.subir().await;
    a.evento(10 * S, "aviso anfitriao_descompassado", |e| {
        e["nome"] == "aviso"
            && e["sessao"] == s
            && e["dados"]["detalhes"]["motivo"] == "anfitriao_descompassado"
    })
    .await;
    a.esperar(5 * S, "anfitrião descompassado encerrado", || {
        !motor::anfitriao::e_anfitriao_da_sessao(desc_antes.pid_anfitriao, &s)
    })
    .await;

    // Próximo envio acorda um novo anfitrião limpo e conclui sem misturar pedaços de T1.
    let r2 = a.enviar(&s, "turno-novo").await;
    let ev_t2 = a
        .evento(15 * S, "t2-ok", |e| {
            e["nome"] == "mensagem.pedaco" && e["sessao"] == s && e["dados"]["texto"] == "t2-ok"
        })
        .await;
    let turno2 = ev_t2["turno"].as_str().unwrap().to_owned();
    let _ = r2;
    let fim2 = a.fim_de_turno(&s, &turno2).await;
    assert_eq!(fim2["dados"]["motivo"], "fim", "{fim2}");

    let pedacos_t2: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco" && e["turno"] == turno2)
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(pedacos_t2, vec!["t2-ok"]);
    a.sequencia_sem_buraco();
}

/// 8. Regressão: anfitrião sem controlador encerra sozinho após
/// `prazo_orfao_anfitriao_s` quando ocioso, mas não derruba um turno ainda em
/// andamento (só inicia o prazo depois que o turno termina).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t08_anfitriao_orfao_sem_controlador_encerra_no_prazo() {
    let mut a = Ambiente::novo("anf-t08").await;
    a.config_local(&config_anfitriao("prazo_orfao_anfitriao_s = 1\n"));
    a.roteiro(
        r#"
[[passo]]
quando = "turno-2s"
acoes = [
  { tipo = "texto", texto = "rodando-orfao" },
  { tipo = "esperar", ms = 1600 },
  { tipo = "texto", texto = "terminou-orfao" }
]
"#,
    );
    a.subir().await;

    // Parte A: sessão ociosa -> motor para -> anfitrião e agente encerram após 1 s.
    let s1 = a.abrir(json!({})).await;
    let desc1 = a.descritor_anfitriao(&s1).expect("descritor s1");
    assert!(motor::anfitriao::e_anfitriao_da_sessao(
        desc1.pid_anfitriao,
        &s1
    ));

    a.parar_motor_gracioso().await;
    a.esperar(6 * S, "anfitrião ocioso órfão encerra sozinho", || {
        !motor::anfitriao::e_anfitriao_da_sessao(desc1.pid_anfitriao, &s1)
            && !motor::processo::e_da_sessao(desc1.pid_agente, &s1)
    })
    .await;
    assert!(!a.pastas().descritor_anfitriao(&s1).exists());
    assert!(!a.pastas().soquete_anfitriao(&s1).exists());
    assert!(!a.pastas().diario_anfitriao(&s1).exists());

    // Parte B: turno em andamento NÃO é morto pelo prazo de órfão; o anfitrião
    // espera o turno terminar e só então encerra após `prazo_orfao_anfitriao_s`.
    a.subir().await;
    let s2 = a.abrir(json!({})).await;
    let desc2 = a.descritor_anfitriao(&s2).expect("descritor s2");
    let r2 = a.enviar(&s2, "turno-2s").await;
    let turno2 = r2["turno"].as_str().unwrap().to_owned();
    a.evento(10 * S, "rodando-orfao", |e| {
        e["nome"] == "mensagem.pedaco"
            && e["turno"] == turno2
            && e["dados"]["texto"] == "rodando-orfao"
    })
    .await;

    a.parar_motor_gracioso().await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        motor::anfitriao::e_anfitriao_da_sessao(desc2.pid_anfitriao, &s2),
        "turno em andamento não pode ser morto pelo prazo de órfão"
    );

    a.esperar(
        6 * S,
        "anfitrião encerra após fim do turno sem controlador",
        || {
            !motor::anfitriao::e_anfitriao_da_sessao(desc2.pid_anfitriao, &s2)
                && !motor::processo::e_da_sessao(desc2.pid_agente, &s2)
        },
    )
    .await;
    assert!(!a.pastas().descritor_anfitriao(&s2).exists());
}

/// 9. Regressão: trocar de modo não quebra a adoção do anfitrião
/// (`IdentidadeDono` contém só campos imutáveis), e quando há `IncompativelVivo`
/// `fila.soltar`/`acordar` falha fechado sem sobrescrever o soquete nem subir concorrente.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t09_troca_de_modo_nao_quebra_adocao_e_falha_fechada_bloqueia_concorrente() {
    let mut a = Ambiente::novo("anf-t09").await;
    a.config_local(&config_anfitriao(""));
    a.roteiro(
        r#"
[[passo]]
quando = "pos-troca"
acoes = [
  { tipo = "texto", texto = "ok-pos-troca" }
]
"#,
    );
    a.subir().await;

    // Parte A: troca de modo via `sessao.definir` + religada mantém o mesmo anfitrião.
    let s1 = a.abrir(json!({})).await;
    let desc1 = a.descritor_anfitriao(&s1).expect("descritor s1");
    let def = a
        .cmd(
            "sessao.definir",
            json!({"sessao": s1, "modo": {"classe": "aceita_edicoes"}}),
        )
        .await;
    assert_eq!(def["ok"], true, "{def}");

    a.parar_motor_gracioso().await;
    a.subir().await;

    let desc1_pos = a.descritor_anfitriao(&s1).expect("descritor s1 mantido");
    assert_eq!(desc1_pos.pid_anfitriao, desc1.pid_anfitriao);
    assert_eq!(desc1_pos.pid_agente, desc1.pid_agente);
    assert_eq!(desc1_pos.host_ns, desc1.host_ns);

    let lst = a.ler("sessao.listar", json!({})).await;
    let item1 = lst["resultado"]["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == s1)
        .unwrap();
    assert_eq!(item1["estado"], "livre", "{item1}");
    assert_eq!(item1["modo"]["id"], "edits", "{item1}");

    let r1 = a.enviar(&s1, "pos-troca").await;
    let t1 = r1["turno"].as_str().unwrap().to_owned();
    let fim1 = a.fim_de_turno(&s1, &t1).await;
    assert_eq!(fim1["dados"]["motivo"], "fim", "{fim1}");

    // Parte B: `IncompativelVivo` falha fechado e `fila.soltar` NÃO sobe 2º anfitrião.
    let s2 = a.abrir(json!({})).await;
    let desc2 = a.descritor_anfitriao(&s2).expect("descritor s2");
    a.parar_motor_gracioso().await;

    // Adultera `host_ns` no descritor mantendo o anfitrião original vivo.
    let mut desc2_alt = desc2.clone();
    desc2_alt.host_ns = "00000000000000000000000000000000".into();
    let bytes = serde_json::to_vec(&desc2_alt).expect("serializar");
    motor::caminhos::gravar_privado(&a.pastas().descritor_anfitriao(&s2), &bytes)
        .expect("gravar descritor adulterado");

    a.subir().await;
    a.evento(10 * S, "erro IncompativelVivo", |e| {
        e["nome"] == "erro"
            && e["sessao"] == s2
            && e["dados"]["codigo"] == "agente.falhou_ao_iniciar"
    })
    .await;
    assert!(
        motor::anfitriao::e_anfitriao_da_sessao(desc2.pid_anfitriao, &s2),
        "anfitrião original não pode ser morto na falha fechada"
    );

    // Enfileira e tenta `fila.soltar`: `acordar` deve recusar sem lançar concorrente.
    let env2 = a.enviar(&s2, "pos-troca").await;
    assert_eq!(env2["situacao"], "na_fila", "{env2}");
    let seq_antes_soltar = a.eventos_de(&s2).last().map(seq).unwrap_or(0);
    let sol = a.cmd("fila.soltar", json!({"sessao": s2})).await;
    assert_eq!(sol["ok"], true, "{sol}");

    a.evento(10 * S, "bloqueio de concorrente no acordar", |e| {
        seq(e) > seq_antes_soltar
            && e["nome"] == "erro"
            && e["sessao"] == s2
            && e["dados"]["codigo"] == "agente.falhou_ao_iniciar"
    })
    .await;
    // O anfitrião original continua intacto e nenhum novo substituiu o descritor.
    assert!(motor::anfitriao::e_anfitriao_da_sessao(
        desc2.pid_anfitriao,
        &s2
    ));
    let desc2_atual = a
        .descritor_anfitriao(&s2)
        .expect("descritor ainda presente");
    assert_eq!(desc2_atual.pid_anfitriao, desc2.pid_anfitriao);
    assert_eq!(desc2_atual.host_ns, "00000000000000000000000000000000");

    // Limpeza explícita do anfitrião original ao fim do teste.
    motor::anfitriao::encerrar_por_descritor(&a.pastas(), &desc2);
    a.sequencia_sem_buraco();
}

/// 10. Regressão (rodada 2, médio): o disco enche antes do fim do
/// turno. O `turno.fim` não fica gravado, então o ACK do evento não pode sair:
/// ele é cumulativo, e o anfitrião descartaria o `PromptFim` do diário. Com o
/// motor derrubado (SIGKILL) ainda com o disco cheio e o espaço de volta, o
/// anfitrião devolve o fim do turno e nada se perde: sem `anfitriao_descompassado`,
/// sem turno interrompido, e a sessão segue atendendo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_disco_cheio_no_fim_do_turno_segura_o_ack_e_sobrevive_a_queda() {
    let (mut a, gatilho) = ambiente_com_falha_disco("anf-t10").await;
    a.roteiro(ROTEIRO_DISCO_CHEIO);
    a.subir().await;

    let s = a.abrir(json!({})).await;
    let diario = a.pastas().diario_anfitriao(&s);
    let desc = a.descritor_anfitriao(&s).expect("descritor");
    let turno = a.enviar(&s, "fim-cheio").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    esperar_pedaco(&a, &s, &turno, "antes-do-cheio").await;
    esperar_diario_vazio(&a, &diario).await;

    // Disco cheio antes do fim do turno (o agente fecha em ~2,5 s). Antes, deixa a
    // confirmação do servidor ao pedaço assentar: ela grava no armazenamento, e
    // com o disco já cheio cancelaria o turno (M-72).
    tokio::time::sleep(Duration::from_millis(500)).await;
    std::fs::write(&gatilho, b"").unwrap();
    a.esperar(15 * S, "motor sem espaço", || {
        a.log().contains("sem espaço")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        fins_do_turno(&a, &s, &turno).is_empty(),
        "turno.fim saiu sem ficar gravado"
    );
    assert!(
        std::fs::metadata(&diario).is_ok_and(|m| m.len() > 0),
        "ACK com o disco cheio: o anfitrião descartou o fim do turno não gravado\n{}",
        a.log()
    );

    // Derruba o motor com o disco ainda cheio e libera o espaço.
    a.matar_motor().await;
    assert!(motor::anfitriao::e_anfitriao_da_sessao(
        desc.pid_anfitriao,
        &s
    ));
    std::fs::remove_file(&gatilho).unwrap();
    a.subir().await;

    let fim = a.fim_de_turno(&s, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "fim", "{fim}");
    conferir_turno_unico_sem_interrupcao(&a, &s, &turno).await;

    // A sessão segue atendendo, e o ACK andou (diário vazio de novo).
    let r2 = a.enviar(&s, "depois").await;
    let t2 = r2["turno"].as_str().unwrap().to_owned();
    assert_eq!(a.fim_de_turno(&s, &t2).await["dados"]["motivo"], "fim");
    esperar_diario_vazio(&a, &diario).await;
    a.sequencia_sem_buraco();
}

/// 11. Variante sem queda: com o disco de volta, o motor regrava o estado inteiro
/// (o `turno.fim` retido sai), e só então confirma o anfitrião.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t11_disco_cheio_no_fim_do_turno_solta_o_ack_quando_o_disco_volta() {
    let (mut a, gatilho) = ambiente_com_falha_disco("anf-t11").await;
    a.roteiro(ROTEIRO_DISCO_CHEIO);
    a.subir().await;

    let s = a.abrir(json!({})).await;
    let diario = a.pastas().diario_anfitriao(&s);
    let turno = a.enviar(&s, "fim-cheio").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    esperar_pedaco(&a, &s, &turno, "antes-do-cheio").await;
    esperar_diario_vazio(&a, &diario).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    std::fs::write(&gatilho, b"").unwrap();
    a.esperar(15 * S, "motor sem espaço", || {
        a.log().contains("sem espaço")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(fins_do_turno(&a, &s, &turno).is_empty());
    assert!(std::fs::metadata(&diario).is_ok_and(|m| m.len() > 0));

    // O disco volta com o motor de pé: regrava e confirma.
    std::fs::remove_file(&gatilho).unwrap();
    let fim = a.fim_de_turno(&s, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "fim", "{fim}");
    conferir_turno_unico_sem_interrupcao(&a, &s, &turno).await;
    esperar_diario_vazio(&a, &diario).await;

    let r2 = a.enviar(&s, "depois").await;
    let t2 = r2["turno"].as_str().unwrap().to_owned();
    assert_eq!(a.fim_de_turno(&s, &t2).await["dados"]["motivo"], "fim");
    a.sequencia_sem_buraco();
}

/// Turno que enche o diário do anfitrião (teto de 1 MiB) muito depois do primeiro
/// pedaço: o motor sai com folga antes do fim. Pedaços de 32 KiB, para o teto
/// vir em poucas leituras mesmo com a máquina carregada.
fn roteiro_que_enche_o_diario() -> String {
    format!(
        r#"
[[passo]]
quando = "muito"
acoes = [
  {{ tipo = "texto", texto = "comecou" }},
  {{ tipo = "texto", pedacos = 600, intervalo_ms = 15, texto = "{}" }}
]
"#,
        "x".repeat(32 * 1024)
    )
}

/// Abre a sessão, manda o turno que enche o diário e para o motor de vez no meio
/// dele. Devolve sessão, turno e descritor.
async fn turno_sem_motor(
    a: &mut Ambiente,
) -> (String, String, motor::anfitriao::DescritorAnfitriao) {
    a.roteiro(&roteiro_que_enche_o_diario());
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let desc = a.descritor_anfitriao(&s).expect("descritor");
    let turno = a.enviar(&s, "muito").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    esperar_pedaco(a, &s, &turno, "comecou").await;
    a.parar_motor_gracioso().await;
    (s, turno, desc)
}

/// O diário chegou ao teto e parou de crescer: o agente está parado na escrita.
async fn esperar_diario_parado_no_teto(diario: &std::path::Path) {
    let tamanho = || std::fs::metadata(diario).map(|m| m.len()).unwrap_or(0);
    let prazo = Instant::now() + 90 * S;
    loop {
        let antes = tamanho();
        tokio::time::sleep(2 * S).await;
        if antes >= 1_048_576 && tamanho() == antes {
            return;
        }
        assert!(
            Instant::now() < prazo,
            "o diário não parou no teto: {} bytes",
            tamanho()
        );
    }
}

/// 12. Regressão (rodada 2, baixo): motor parado de vez durante um
/// turno que enche o diário. A contrapressão deixa o agente parado na escrita da
/// própria saída e o turno nunca termina: o prazo de órfão vale também para esse
/// estado, e o anfitrião encerra o agente e sai.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t12_anfitriao_travado_com_diario_cheio_sem_motor_encerra_no_prazo() {
    let mut a = Ambiente::novo("anf-t12").await;
    a.config_local(&config_anfitriao(
        "teto_diario_anfitriao_bytes = 1048576\nprazo_orfao_anfitriao_s = 1\n",
    ));
    let (s, _turno, desc) = turno_sem_motor(&mut a).await;
    // O turno não cabe no diário: sem motor, só o prazo de órfão o encerra.
    a.esperar(
        60 * S,
        "anfitrião e agente encerram no prazo de órfão",
        || {
            !motor::anfitriao::e_anfitriao_da_sessao(desc.pid_anfitriao, &s)
                && !motor::processo::e_da_sessao(desc.pid_agente, &s)
        },
    )
    .await;
    assert!(!a.pastas().descritor_anfitriao(&s).exists());
    assert!(!a.pastas().diario_anfitriao(&s).exists());
}

/// 13. Regressão (rodada 2, baixo): o motor volta com
/// `anfitriao_persistente = false` e há um anfitrião vivo de versão que ele não
/// conhece (descritor v2). Falha fechada: o processo, o descritor, o soquete e o
/// diário ficam intactos, a sessão volta em erro e nenhum agente sobe por cima.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t13_modo_direto_com_anfitriao_incompativel_vivo_preserva_o_anfitriao() {
    let mut a = Ambiente::novo("anf-t13").await;
    a.config_local(&config_anfitriao(""));
    a.roteiro(
        "[[passo]]\nquando = \"qualquer\"\nacoes = [ { tipo = \"texto\", texto = \"ok\" } ]\n",
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let desc = a.descritor_anfitriao(&s).expect("descritor");

    a.matar_motor().await;
    let mut alt = desc.clone();
    alt.versao = 2;
    motor::caminhos::gravar_privado(
        &a.pastas().descritor_anfitriao(&s),
        &serde_json::to_vec(&alt).expect("serializar"),
    )
    .expect("gravar descritor v2");
    a.config_local(&config_anfitriao("anfitriao_persistente = false\n"));
    // As pastas efêmeras da sessão (M-47) que o agente do anfitrião usa.
    let pasta_sessao = a.pastas().pastas_da_sessao(&s);
    std::fs::create_dir_all(&pasta_sessao).expect("pasta da sessão");
    let sentinela = pasta_sessao.join("em-uso.txt");
    std::fs::write(&sentinela, "em uso").expect("sentinela");

    a.subir().await;
    let erro = a
        .evento(15 * S, "erro com anfitrião vivo", |e| {
            e["nome"] == "erro"
                && e["sessao"] == s
                && e["dados"]["codigo"] == "agente.falhou_ao_iniciar"
        })
        .await;
    assert!(
        !a.eventos_de(&s)
            .iter()
            .any(|e| e["nome"] == "erro"
                && e["dados"]["codigo"] == "sessao.interrompida_por_reinicio"),
        "{erro}"
    );
    let intacto = |a: &Ambiente| {
        motor::anfitriao::e_anfitriao_da_sessao(desc.pid_anfitriao, &s)
            && motor::processo::e_da_sessao(desc.pid_agente, &s)
            && a.pastas().descritor_anfitriao(&s).exists()
            && a.pastas().soquete_anfitriao(&s).exists()
            && a.pastas().diario_anfitriao(&s).exists()
            && sentinela.exists()
    };
    assert!(
        intacto(&a),
        "anfitrião incompatível perdeu processo ou artefato\n{}",
        a.log()
    );

    // Nada sobe por cima: o pedido espera na fila e o `fila.soltar` é recusado
    // pela guarda (a sessão segue em erro).
    let lst = a.ler("sessao.listar", json!({})).await;
    let item = lst["resultado"]["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == s)
        .unwrap()
        .clone();
    assert_eq!(item["estado"], "erro", "{item}");
    let seq_antes = a.eventos_de(&s).last().map(seq).unwrap_or(0);
    let env = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "qualquer", "origem": "pessoa"}),
        )
        .await;
    assert_eq!(env["ok"], true, "{env}");
    let sol = a.cmd("fila.soltar", json!({"sessao": s})).await;
    assert_eq!(sol["ok"], true, "{sol}");
    a.evento(15 * S, "fila.soltar recusado pela guarda", |e| {
        seq(e) > seq_antes
            && e["nome"] == "erro"
            && e["sessao"] == s
            && e["dados"]["codigo"] == "agente.falhou_ao_iniciar"
    })
    .await;
    assert!(intacto(&a));
    assert_eq!(
        a.agente_recebeu("initialize").len(),
        1,
        "um segundo agente subiu por cima do anfitrião vivo"
    );

    // Nem fechar a sessão nem a saída do motor apagam as pastas (ou matam o
    // agente) por baixo do anfitrião que este motor não adotou.
    let fec = a.cmd("sessao.fechar", json!({"sessao": s})).await;
    assert_eq!(fec["ok"], true, "{fec}");
    assert!(intacto(&a), "fechar a sessão mexeu no anfitrião vivo");
    a.parar_motor_gracioso().await;
    assert!(intacto(&a), "a saída do motor mexeu no anfitrião vivo");
    motor::anfitriao::encerrar_por_descritor(&a.pastas(), &desc);
    assert!(!pasta_sessao.exists());
    a.sequencia_sem_buraco();
}

/// 14. Regressão (rodada 2, baixo): o agente morre (SIGKILL) com a
/// leitura dele parada pela contrapressão e sem motor. O anfitrião confere o
/// processo (sem zumbi), lê o resto da saída, registra o fim do agente no diário
/// e, na volta do motor, o turno fecha em vez de ficar rodando para sempre.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t14_agente_morto_com_diario_cheio_sem_motor_vira_fim_de_turno_na_volta() {
    let mut a = Ambiente::novo("anf-t14").await;
    a.config_local(&config_anfitriao(
        "teto_diario_anfitriao_bytes = 1048576\nprazo_orfao_anfitriao_s = 120\n",
    ));
    let (s, turno, desc) = turno_sem_motor(&mut a).await;
    let diario = a.pastas().diario_anfitriao(&s);
    esperar_diario_parado_no_teto(&diario).await;
    // SAFETY: SIGKILL no agente deste teste.
    unsafe {
        libc::kill(desc.pid_agente, libc::SIGKILL);
    }
    a.esperar(30 * S, "agente morto recolhido e no diário", || {
        !std::path::Path::new(&format!("/proc/{}", desc.pid_agente)).exists()
            && std::fs::read_to_string(&diario).is_ok_and(|t| t.contains("\"agente_fechou\""))
    })
    .await;
    assert!(
        motor::anfitriao::e_anfitriao_da_sessao(desc.pid_anfitriao, &s),
        "o anfitrião guarda o fim do agente até o motor voltar"
    );

    a.subir().await;
    let fim = a.fim_de_turno(&s, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "cancelado", "{fim}");
    a.evento(15 * S, "agente morreu", |e| {
        e["nome"] == "erro" && e["sessao"] == s && e["dados"]["codigo"] == "agente.morreu"
    })
    .await;
    assert_eq!(fins_do_turno(&a, &s, &turno).len(), 1);
    a.esperar(15 * S, "anfitrião encerra com o agente morto", || {
        !motor::anfitriao::e_anfitriao_da_sessao(desc.pid_anfitriao, &s)
    })
    .await;
    assert!(!a.pastas().descritor_anfitriao(&s).exists());
    a.sequencia_sem_buraco();
}

/// 15. Religada graciosa (SIGTERM) no meio de um turno que fala sem parar, três
/// vezes. Na saída, as tarefas do motor acabam uma a uma: a que lê o soquete do
/// anfitrião acaba com o ator da sessão ainda de pé, que via o canal fechar e
/// encerrava o anfitrião como se o agente tivesse caído. O anfitrião e o agente
/// seguem com os mesmos PIDs, e nenhum pedaço some nem se repete. O ritmo importa:
/// numa rajada sem intervalo a fila do ator nunca esvazia e o canal fechado não
/// chega a ser visto.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t15_religada_graciosa_no_meio_do_fluxo_preserva_o_anfitriao() {
    const TOTAL: usize = 1_500;
    let mut a = Ambiente::novo("anf-t15").await;
    a.config_local(&config_anfitriao(""));
    a.roteiro(&format!(
        "[[passo]]\nquando = \"rajada\"\nacoes = [ {{ tipo = \"texto\", pedacos = {TOTAL}, intervalo_ms = 8 }} ]\n"
    ));
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let desc = a.descritor_anfitriao(&s).expect("descritor");
    let turno = a.enviar(&s, "rajada").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    let pedacos = |a: &Ambiente| -> Vec<String> {
        a.eventos_de(&s)
            .into_iter()
            .filter(|e| e["nome"] == "mensagem.pedaco" && e["turno"] == turno)
            .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
            .collect()
    };
    for volta in 1..=3 {
        let base = pedacos(&a).len();
        a.esperar(60 * S, "turno falando", || pedacos(&a).len() >= base + 60)
            .await;
        a.parar_motor_gracioso().await;
        assert!(
            motor::anfitriao::e_anfitriao_da_sessao(desc.pid_anfitriao, &s)
                && motor::processo::e_da_sessao(desc.pid_agente, &s)
                && a.pastas().descritor_anfitriao(&s).exists(),
            "volta {volta}: a saída do motor encerrou o anfitrião"
        );
        a.subir().await;
    }
    let fim = a
        .evento(120 * S, "turno.fim", |e| {
            e["nome"] == "turno.fim" && e["sessao"] == s && e["turno"] == turno
        })
        .await;
    assert_eq!(fim["dados"]["motivo"], "fim", "{fim}");
    let recebidos = pedacos(&a);
    let esperados: Vec<String> = (1..=TOTAL).map(|n| format!("#{n:04} ")).collect();
    assert_eq!(recebidos.len(), esperados.len());
    assert!(
        recebidos == esperados,
        "pedaço perdido, repetido ou fora de ordem"
    );
    assert_eq!(fins_do_turno(&a, &s, &turno).len(), 1);
    assert_eq!(a.agente_recebeu("initialize").len(), 1);
    assert_eq!(a.agente_recebeu("session/prompt").len(), 1);
    a.sequencia_sem_buraco();
}

/// 16. Agente que morre com o anfitrião sem controlador e o diário folgado. O fim
/// do `stderr` dele não pode prender o laço do anfitrião, que giraria sem conferir
/// prazo nenhum: ele registra o fim do agente, espera o prazo e sai.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_agente_morto_sem_motor_encerra_o_anfitriao_no_prazo() {
    let mut a = Ambiente::novo("anf-t16").await;
    a.config_local(&config_anfitriao("prazo_orfao_anfitriao_s = 2\n"));
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let desc = a.descritor_anfitriao(&s).expect("descritor");
    a.parar_motor_gracioso().await;
    assert!(motor::processo::e_da_sessao(desc.pid_agente, &s));
    // SAFETY: SIGKILL no agente deste teste.
    unsafe {
        libc::kill(desc.pid_agente, libc::SIGKILL);
    }
    a.esperar(30 * S, "anfitrião do agente morto sai no prazo", || {
        !motor::anfitriao::e_anfitriao_da_sessao(desc.pid_anfitriao, &s)
    })
    .await;
    assert!(!a.pastas().descritor_anfitriao(&s).exists());
    assert!(!a.pastas().diario_anfitriao(&s).exists());
    assert!(!a.pastas().soquete_anfitriao(&s).exists());
}

/// 17. M-74 atravessa a religada: a chamada negada antes da queda do motor (SIGKILL)
/// e que avança com ele fora cancela o turno na volta. O que foi negado no turno vem
/// dos pedidos gravados, e não da memória que caiu com o motor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t17_chamada_negada_antes_da_religada_que_avanca_cancela_o_turno() {
    let mut a = Ambiente::novo("anf-t17").await;
    a.config_local(&config_anfitriao(""));
    a.roteiro(
        "modo_inicial = \"ask\"\n[[passo]]\nquando = \"teimoso\"\nacoes = [ { tipo = \"editar_arquivo\", caminho = \"teimoso.txt\", conteudo = \"x\", mesmo_negado = true, atraso_ms = 4000 }, { tipo = \"esperar\", ms = 30000 } ]\n",
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let turno = a.enviar(&s, "seja teimoso").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    let ped = a
        .evento(15 * S, "permissao.pedida", |e| {
            e["nome"] == "permissao.pedida" && e["sessao"] == s && e["turno"] == turno
        })
        .await;
    let negar = ped["dados"]["opcoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tipo"] == "negar_uma_vez")
        .unwrap()["opcao"]
        .clone();
    let resp = a
        .cmd(
            "permissao.responder",
            json!({
                "sessao": s,
                "turno": turno,
                "pedido": ped["dados"]["pedido"],
                "resumo": ped["dados"]["resumo"],
                "opcao": negar,
                "quem": {"pessoa": "leo"},
            }),
        )
        .await;
    assert_eq!(resp["resultado"]["situacao"], "aceita", "{resp}");
    let avancou = a.projeto.join("teimoso.txt");
    a.matar_motor().await;
    assert!(!avancou.exists(), "avançou antes da queda do motor");
    a.esperar(30 * S, "chamada negada avança sem motor", || {
        avancou.exists()
    })
    .await;

    a.subir().await;
    a.evento(15 * S, "chamada negada avançou", |e| {
        e["nome"] == "erro"
            && e["sessao"] == s
            && e["dados"]["codigo"] == "sessao.chamada_negada_avancou"
    })
    .await;
    let fim = a.fim_de_turno(&s, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "cancelado", "{fim}");
    assert!(!a.agente_recebeu("session/cancel").is_empty());
    a.sequencia_sem_buraco();
}

/// 18. M-74 atravessa a religada: turno cancelado antes da queda do motor (SIGKILL) com
/// um agente que ignora o cancelamento. A adoção repete o `session/cancel` e o prazo, e
/// a árvore do agente é encerrada mesmo assim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t18_cancelamento_antes_da_religada_encerra_a_arvore_no_prazo() {
    let mut a = Ambiente::novo("anf-t18").await;
    a.config_local(&config_anfitriao("").replace(
        "prazo_parada_apos_cancelar_s = 1",
        "prazo_parada_apos_cancelar_s = 6",
    ));
    a.roteiro(
        "ignorar_cancelamento = true\n[[passo]]\nquando = \"teimoso\"\nacoes = [ { tipo = \"texto\", texto = \"comecou\" }, { tipo = \"esperar\", ms = 60000 } ]\n",
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let desc = a.descritor_anfitriao(&s).expect("descritor");
    let turno = a.enviar(&s, "seja teimoso").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    esperar_pedaco(&a, &s, &turno, "comecou").await;
    // O `sessao.parar` só responde no fim do turno: manda sem esperar.
    let chave = a.chave();
    let msg = json!({"v": 1, "tipo": "comando", "id": "t18-parar", "nome": "sessao.parar",
        "chave": chave, "dados": {"sessao": s}});
    let tx = a.srv.estado().saida.clone().expect("conectado");
    tx.send(msg.to_string()).unwrap();
    a.esperar(15 * S, "cancelamento no agente", || {
        !a.agente_recebeu("session/cancel").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    a.matar_motor().await;
    assert!(motor::processo::e_da_sessao(desc.pid_agente, &s));

    a.subir().await;
    a.evento(30 * S, "cancelamento sem resposta", |e| {
        e["nome"] == "erro"
            && e["sessao"] == s
            && e["dados"]["codigo"] == "sessao.cancelamento_sem_resposta"
    })
    .await;
    let fim = a.fim_de_turno(&s, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "cancelado", "{fim}");
    a.esperar(10 * S, "árvore e anfitrião encerrados", || {
        !motor::processo::e_da_sessao(desc.pid_agente, &s)
            && !motor::anfitriao::e_anfitriao_da_sessao(desc.pid_anfitriao, &s)
    })
    .await;
    assert_eq!(fins_do_turno(&a, &s, &turno).len(), 1);
    a.sequencia_sem_buraco();
}

/// 19. Religada do motor que apaga a pasta de execução (`RuntimeDirectory` sem
/// `RuntimeDirectoryPreserve`, em 15/12): o soquete some e nenhum motor
/// volta a se anexar. Com permissão pendente ou turno rodando, o prazo de órfão
/// nunca começava e o anfitrião ficava vivo por horas, travando a sessão em
/// "anfitrião vivo inacessível". Agora ele encerra a árvore e sai em segundos, e
/// não apaga o que outro pôs no caminho do soquete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t19_anfitriao_sem_soquete_e_sem_motor_encerra_mesmo_com_turno_aberto() {
    let mut a = Ambiente::novo("anf-t19").await;
    a.config_local(&config_anfitriao("prazo_orfao_anfitriao_s = 120\n"));
    a.roteiro(
        r#"
[[passo]]
quando = "pede-licenca"
acoes = [
  { tipo = "editar_arquivo", caminho = "t19.txt", conteudo = "nunca", pedir = true },
  { tipo = "texto", texto = "nao-chega" }
]

[[passo]]
quando = "demorado"
acoes = [
  { tipo = "texto", texto = "comecou" },
  { tipo = "esperar", ms = 60000 }
]
"#,
    );

    // Parte A: permissão pendente, motor fora e soquete apagado.
    a.subir().await;
    let s1 = a.abrir(json!({})).await;
    let desc1 = a.descritor_anfitriao(&s1).expect("descritor s1");
    let turno1 = a.enviar(&s1, "pede-licenca").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    a.evento(10 * S, "permissao.pedida", |e| {
        e["nome"] == "permissao.pedida" && e["sessao"] == s1 && e["turno"] == turno1
    })
    .await;
    a.parar_motor_gracioso().await;
    // Com o soquete no lugar, a permissão aberta segura o anfitrião (prazo de 120 s).
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(motor::anfitriao::e_anfitriao_da_sessao(
        desc1.pid_anfitriao,
        &s1
    ));
    std::fs::remove_file(a.pastas().soquete_anfitriao(&s1)).expect("apagar soquete");
    a.esperar(
        25 * S,
        "anfitrião sem soquete encerra com a permissão aberta",
        || {
            !motor::anfitriao::e_anfitriao_da_sessao(desc1.pid_anfitriao, &s1)
                && !motor::processo::e_da_sessao(desc1.pid_agente, &s1)
        },
    )
    .await;
    assert!(!a.pastas().descritor_anfitriao(&s1).exists());
    assert!(!a.pastas().diario_anfitriao(&s1).exists());

    // Parte B: turno rodando e outro arquivo no caminho do soquete. O anfitrião
    // sai, apaga o descritor e o diário dele e deixa o arquivo alheio.
    a.subir().await;
    let s2 = a.abrir(json!({})).await;
    let desc2 = a.descritor_anfitriao(&s2).expect("descritor s2");
    let turno2 = a.enviar(&s2, "demorado").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    esperar_pedaco(&a, &s2, &turno2, "comecou").await;
    a.parar_motor_gracioso().await;
    let sock2 = a.pastas().soquete_anfitriao(&s2);
    std::fs::remove_file(&sock2).expect("apagar soquete s2");
    std::fs::write(&sock2, b"de outro").expect("arquivo alheio");
    a.esperar(
        25 * S,
        "anfitrião com o soquete trocado encerra no turno",
        || {
            !motor::anfitriao::e_anfitriao_da_sessao(desc2.pid_anfitriao, &s2)
                && !motor::processo::e_da_sessao(desc2.pid_agente, &s2)
        },
    )
    .await;
    assert_eq!(
        std::fs::read(&sock2).expect("arquivo alheio fica"),
        b"de outro"
    );
    assert!(!a.pastas().descritor_anfitriao(&s2).exists());
    assert!(!a.pastas().diario_anfitriao(&s2).exists());
}

/// 20. (Leo): a adoção acha o soquete sumido e o anfitrião da sessão ainda vivo (o
/// de uma versão que não sai sozinho, ou antes de ele perceber). Antes, a sessão ia a erro com
/// "anfitrião vivo inacessível" e a conversa recusava subir até alguém matar o processo à mão.
/// Agora a adoção encerra o órfão (marca da sessão conferida) e devolve `Morto` na hora.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t20_adocao_sem_soquete_encerra_o_orfao_e_libera_a_sessao() {
    let mut a = Ambiente::novo("anf-t20").await;
    a.config_local(&config_anfitriao(""));
    a.roteiro(
        "[[passo]]\nquando = \"qualquer\"\nacoes = [ { tipo = \"texto\", texto = \"ok\" } ]\n",
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let desc = a.descritor_anfitriao(&s).expect("descritor");
    a.matar_motor().await;

    std::fs::remove_file(a.pastas().soquete_anfitriao(&s)).expect("apagar soquete");
    assert!(motor::anfitriao::e_anfitriao_da_sessao(
        desc.pid_anfitriao,
        &s
    ));
    let inicio = Instant::now();
    let r = motor::anfitriao::adotar(&a.pastas(), &desc.dono, Some(desc.host_ns.as_str()), 0).await;
    assert!(
        matches!(r, motor::anfitriao::ResultadoAdocao::Morto),
        "a adoção não liberou a sessão"
    );
    // Com o prazo de órfão padrão (600 s), o anfitrião só desiste sozinho depois de duas
    // conferências do tick, 2,5 s no mínimo: aqui quem encerra é a adoção.
    assert!(inicio.elapsed() < 2 * S, "{:?}", inicio.elapsed());
    a.esperar(5 * S, "órfão e agente encerrados", || {
        !motor::anfitriao::e_anfitriao_da_sessao(desc.pid_anfitriao, &s)
            && !motor::processo::e_da_sessao(desc.pid_agente, &s)
    })
    .await;
    assert!(!a.pastas().descritor_anfitriao(&s).exists());
    assert!(!a.pastas().diario_anfitriao(&s).exists());
}

// ---- auxiliares dos testes da rodada 2 ----

/// Roteiro em que o turno "fim-cheio" escreve um pedaço e fecha ~2,5 s depois.
const ROTEIRO_DISCO_CHEIO: &str = r#"
[[passo]]
quando = "fim-cheio"
acoes = [
  { tipo = "texto", texto = "antes-do-cheio" },
  { tipo = "esperar", ms = 2500 }
]

[[passo]]
quando = "depois"
acoes = [
  { tipo = "texto", texto = "voltou" }
]
"#;

/// Motor com a `falha-disco` carregada: enquanto o arquivo-gatilho existir, toda
/// escrita no `armazenamento.redb` falha com `ENOSPC`.
async fn ambiente_com_falha_disco(nome: &str) -> (Ambiente, std::path::PathBuf) {
    let mut a = Ambiente::novo(nome).await;
    let gatilho = a.dir.join("disco-cheio");
    a.env_extra.push((
        "LD_PRELOAD".into(),
        banco::falha_disco().display().to_string(),
    ));
    a.env_extra
        .push(("FALHA_DISCO_GATILHO".into(), gatilho.display().to_string()));
    a.config_local(&config_anfitriao(""));
    (a, gatilho)
}

async fn esperar_pedaco(a: &Ambiente, s: &str, turno: &str, texto: &str) {
    a.evento(15 * S, texto, |e| {
        e["nome"] == "mensagem.pedaco"
            && e["sessao"] == s
            && e["turno"] == turno
            && e["dados"]["texto"] == texto
    })
    .await;
}

/// O anfitrião confirmado até o fim (diário truncado a 0 bytes).
async fn esperar_diario_vazio(a: &Ambiente, diario: &std::path::Path) {
    a.esperar(10 * S, "diário do anfitrião vazio", || {
        std::fs::metadata(diario)
            .map(|m| m.len() == 0)
            .unwrap_or(true)
    })
    .await;
}

fn fins_do_turno(a: &Ambiente, s: &str, turno: &str) -> Vec<Value> {
    a.eventos_de(s)
        .into_iter()
        .filter(|e| e["nome"] == "turno.fim" && e["turno"] == turno)
        .collect()
}

/// Um só `turno.fim`, e nada de interrupção, descompasso nem erro da sessão.
async fn conferir_turno_unico_sem_interrupcao(a: &Ambiente, s: &str, turno: &str) {
    tokio::time::sleep(Duration::from_millis(800)).await;
    let fins = fins_do_turno(a, s, turno);
    assert_eq!(fins.len(), 1, "turno.fim em dobro: {fins:?}");
    let ruins: Vec<Value> = a
        .eventos_de(s)
        .into_iter()
        .filter(|e| {
            e["dados"]["codigo"] == "sessao.interrompida_por_reinicio"
                || e["dados"]["detalhes"]["motivo"] == "anfitriao_descompassado"
                || (e["nome"] == "sessao.estado" && e["dados"]["estado"] == "erro")
        })
        .collect();
    assert!(ruins.is_empty(), "turno tratado como perdido: {ruins:?}");
    let lst = a.ler("sessao.listar", json!({})).await;
    let item = lst["resultado"]["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["sessao"] == s)
        .unwrap()
        .clone();
    assert_eq!(item["estado"], "livre", "{item}");
}
