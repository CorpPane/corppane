//! Testes de integração das 6 lacunas §5.8A + Contrato rev 5 + Unix Socket S-17
//! (`nucleo-n2-motor-lacunas-58a-e-agentes-20261128`, Lote 1).

mod banco;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use banco::*;
use motor::contrato;
use motor::processo;
use motor::unix_socket::{self, ConfigUnixSocket, ErroUnix, ServidorUnix};
use serde_json::{Value, json};

const S: Duration = Duration::from_secs(1);

/// CONV-16, 17: `furar_fila`, fallback limpo de `entrar_ja` quando o agente não
/// suporta injeção mid-turn, e anti-starvation (promove item `normal` após 3 furos).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conv16_17_furar_fila_fallback_e_anti_starvation() {
    let mut a = Ambiente::novo("conv16-17").await;
    a.roteiro(
        r#"
modo_inicial = "ask"
[[passo]]
quando = "lento"
acoes = [ { tipo = "esperar_arquivo", caminho = "soltar-lento" }, { tipo = "texto", texto = "fim-lento" } ]
[[passo]]
quando = "normal-1"
acoes = [ { tipo = "texto", texto = "resp-normal-1" } ]
[[passo]]
quando = "furo-1"
acoes = [ { tipo = "texto", texto = "resp-furo-1" } ]
[[passo]]
quando = "furo-2"
acoes = [ { tipo = "texto", texto = "resp-furo-2" } ]
[[passo]]
quando = "furo-3"
acoes = [ { tipo = "texto", texto = "resp-furo-3" } ]
[[passo]]
quando = "entrar-fallback"
acoes = [ { tipo = "texto", texto = "resp-entrar-fallback" } ]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;

    // 1. Inicia turno lento ocupando a sessão
    let r0 = a.enviar(&s, "lento").await;
    assert_eq!(r0["situacao"], "entregue_agora");

    // 2. Enfileira um normal primeiro, depois 3 furar_fila e 1 entrar_ja (que faz fallback)
    let rn = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "normal-1", "origem": "pessoa", "prioridade": "normal"}),
        )
        .await;
    assert_eq!(rn["ok"], true, "{rn}");
    assert_eq!(rn["resultado"]["situacao"], "na_fila");
    assert_eq!(rn["resultado"]["posicao"], 1);

    for (i, nome) in ["furo-1", "furo-2", "furo-3"].into_iter().enumerate() {
        let rf = a
            .cmd(
                "sessao.enviar",
                json!({"sessao": s, "texto": nome, "origem": "pessoa", "prioridade": "furar_fila"}),
            )
            .await;
        assert_eq!(rf["ok"], true, "{rf}");
        assert_eq!(rf["resultado"]["situacao"], "na_fila");
        assert_eq!(rf["resultado"]["posicao"], i + 1);
        assert_eq!(rf["resultado"]["prioridade"], "furar_fila");
    }

    // entrar_ja sem suporte mid-turn na tabela do agente falso -> fallback limpo para furar_fila
    let re = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "entrar-fallback", "origem": "pessoa", "prioridade": "entrar_ja"}),
        )
        .await;
    assert_eq!(re["ok"], true, "{re}");
    assert_eq!(re["resultado"]["situacao"], "na_fila");
    assert_eq!(re["resultado"]["prioridade"], "furar_fila");
    assert_eq!(re["resultado"]["fallback_de"], "entrar_ja");
    assert_eq!(re["resultado"]["posicao"], 4);

    // Com os cinco na fila, o turno lento termina: a ordem não depende de quanto
    // cada comando levou (com uma janela fixa de 500 ms, oscilava sob carga).
    std::fs::write(a.projeto.join("soltar-lento"), "").expect("soltar o turno lento");

    // Espera os 6 turnos terminarem (lento + 3 furos + normal-1 promovido + entrar-fallback)
    a.esperar(15 * S, "6 turnos encerrados", || {
        a.eventos_de(&s)
            .iter()
            .filter(|e| e["nome"] == "turno.fim")
            .count()
            == 6
    })
    .await;

    let ordem: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "turno.inicio")
        .filter_map(|e| e["dados"]["pedido"]["texto"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        ordem,
        vec![
            "lento",
            "furo-1",
            "furo-2",
            "furo-3",
            // Anti-starvation: após 3 prioritários consecutivos, normal-1 entra antes do 4º furo!
            "normal-1",
            "entrar-fallback",
        ]
    );
    a.sequencia_sem_buraco();
}

/// CONV-16: `entrar_ja` injeta no turno ativo sem cancelar quando o agente anuncia
/// suporte a `_session/steering` (`_meta.steering.supported = true`, como Claude ACP >= 0.112).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conv16_entrar_ja_injeta_mid_turn_sem_cancelar() {
    let mut a = Ambiente::novo("conv16-mid").await;

    a.roteiro(
        r#"
modo_inicial = "ask"
suporta_steering = true
[[passo]]
quando = "turno-ativo"
acoes = [ { tipo = "esperar_arquivo", caminho = "soltar-turno" }, { tipo = "texto", texto = "concluiu-turno-ativo" } ]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;

    let r0 = a.enviar(&s, "turno-ativo").await;
    let turno_ativo = r0["turno"].as_str().expect("turno").to_owned();

    let rinj = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "ajuste-urgente", "origem": "pessoa", "prioridade": "entrar_ja"}),
        )
        .await;
    assert_eq!(rinj["ok"], true, "{rinj}");
    assert_eq!(rinj["resultado"]["situacao"], "entregue_agora");
    assert_eq!(rinj["resultado"]["turno"], turno_ativo);
    assert_eq!(rinj["resultado"]["prioridade"], "entrar_ja");
    assert_eq!(rinj["resultado"]["injetado"], true);
    // A injeção chegou via `_session/steering` com `idleBehavior = "promptRequired"`.
    a.esperar(15 * S, "injeção via steering no agente", || {
        a.registro_agente().iter().any(|r| {
            r["tipo"] == "steering_recebido"
                && r["dados"]["texto"] == "ajuste-urgente"
                && r["dados"]["idleBehavior"] == "promptRequired"
        })
    })
    .await;
    std::fs::write(a.projeto.join("soltar-turno"), "").expect("soltar o turno ativo");

    let fim = a.fim_de_turno(&s, &turno_ativo).await;
    assert_eq!(
        fim["dados"]["motivo"], "fim",
        "turno ativo não pode ser cancelado por entrar_ja"
    );

    let textos: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco")
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect();
    assert!(
        textos
            .iter()
            .any(|t| t.contains("[entrar_ja:ajuste-urgente]")),
        "{textos:?}"
    );
    assert!(
        textos.iter().any(|t| t.contains("concluiu-turno-ativo")),
        "{textos:?}"
    );
    assert!(
        a.registro_agente()
            .iter()
            .any(|r| r["tipo"] == "entrar_ja_recebido"),
        "agente deve registrar injeção mid-turn"
    );
    a.sequencia_sem_buraco();
}

/// Regressão #105315: `fila.promover` em agente com `_meta.steering.supported = true`
/// injeta via `_session/steering` (resposta imediata, sem esperar fim do turno, sem 502,
/// sem duplicar o envio quando o turno ativo termina).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fila_promover_usa_steering_sem_travar_nem_duplicar() {
    let mut a = Ambiente::novo("promover-steering").await;
    a.roteiro(
        r#"
modo_inicial = "ask"
suporta_steering = true
prompt_enfileira_no_agente = true
[[passo]]
quando = "turno-ativo"
acoes = [ { tipo = "esperar_arquivo", caminho = "soltar-turno" }, { tipo = "texto", texto = "fim-turno-1" } ]
[[passo]]
quando = "resolver-github"
acoes = [ { tipo = "texto", texto = "turno-duplicado-indevido" } ]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;

    let r0 = a.enviar(&s, "turno-ativo").await;
    let turno_ativo = r0["turno"].as_str().expect("turno").to_owned();

    let rf = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "resolver-github", "origem": "pessoa"}),
        )
        .await;
    assert_eq!(rf["ok"], true, "{rf}");
    assert_eq!(rf["resultado"]["situacao"], "na_fila");
    let item = rf["resultado"]["item"].as_str().expect("item").to_owned();

    let rp = a
        .cmd("fila.promover", json!({"sessao": s, "item": item}))
        .await;
    assert_eq!(rp["ok"], true, "{rp}");
    assert_eq!(rp["resultado"]["situacao"], "entregue_agora");
    assert_eq!(rp["resultado"]["turno"], turno_ativo);
    assert_eq!(rp["resultado"]["prioridade"], "entrar_ja");
    assert_eq!(rp["resultado"]["injetado"], true);

    std::fs::write(a.projeto.join("soltar-turno"), "").expect("soltar turno ativo");
    let fim = a.fim_de_turno(&s, &turno_ativo).await;
    assert_eq!(fim["dados"]["motivo"], "fim");

    let fila = a.cmd("fila.listar", json!({"sessao": s})).await;
    assert_eq!(
        fila["resultado"]["fila"]["itens"].as_array().unwrap().len(),
        0
    );
    assert!(
        !a.registro_agente()
            .iter()
            .any(|r| r["tipo"] == "violacao_motor"),
        "não pode enviar session/prompt concorrente: {:?}",
        a.registro_agente()
    );
    let textos: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco")
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect();
    assert!(
        textos
            .iter()
            .any(|t| t.contains("[entrar_ja:resolver-github]"))
    );
    assert!(
        !textos
            .iter()
            .any(|t| t.contains("turno-duplicado-indevido")),
        "item promovido por steering não pode ser reenviado como novo turno: {textos:?}"
    );
    a.sequencia_sem_buraco();
}

/// Regressão #105315: agente ACP v1 com `fatos_medidos.aceita_pedido_com_turno_rodando = true`
/// (M-21: fila própria em memória) mas SEM `_meta.steering.supported` NÃO pode receber segundo
/// `session/prompt` concorrente — `fila.promover` cai imediatamente em `furar_fila`, sem
/// estourar prazo de 10 s (`no.interno`/HTTP 502) e sem duplicar a entrega.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fila_promover_fato_m21_sem_steering_recai_para_furar_fila_sem_502() {
    let mut a = Ambiente::novo("promover-m21-sem-steering").await;
    let tab_path = a.config.join("motor/agentes.toml");
    let mut tab = std::fs::read_to_string(&tab_path).expect("agentes.toml");
    tab.push_str("\n[agente.fatos_medidos]\naceita_pedido_com_turno_rodando = true\n");
    std::fs::write(&tab_path, tab).expect("gravar agentes.toml");
    std::fs::set_permissions(&tab_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    a.roteiro(
        r#"
modo_inicial = "ask"
prompt_enfileira_no_agente = true
[[passo]]
quando = "turno-1"
acoes = [ { tipo = "esperar_arquivo", caminho = "soltar-1" }, { tipo = "texto", texto = "ok-1" } ]
[[passo]]
quando = "item-normal"
acoes = [ { tipo = "texto", texto = "ok-normal" } ]
[[passo]]
quando = "item-promovido"
acoes = [ { tipo = "texto", texto = "ok-promovido" } ]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;

    let r0 = a.enviar(&s, "turno-1").await;
    let t1 = r0["turno"].as_str().expect("t1").to_owned();

    let _ = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "item-normal", "origem": "pessoa"}),
        )
        .await;
    let r2 = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "item-promovido", "origem": "pessoa"}),
        )
        .await;
    let item_prom = r2["resultado"]["item"].as_str().expect("item").to_owned();

    let rp = a
        .cmd("fila.promover", json!({"sessao": s, "item": item_prom}))
        .await;
    assert_eq!(rp["ok"], true, "{rp}");
    assert_eq!(rp["resultado"]["situacao"], "na_fila");
    assert_eq!(rp["resultado"]["posicao"], 1);
    assert_eq!(rp["resultado"]["prioridade"], "furar_fila");
    assert_eq!(rp["resultado"]["fallback_de"], "entrar_ja");

    std::fs::write(a.projeto.join("soltar-1"), "").expect("soltar turno 1");
    let _ = a.fim_de_turno(&s, &t1).await;

    a.esperar(15 * S, "dois turnos da fila concluídos", || {
        a.eventos_de(&s)
            .iter()
            .filter(|e| e["nome"] == "turno.fim")
            .count()
            >= 3
    })
    .await;

    let inicios: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "turno.inicio")
        .filter_map(|e| e["dados"]["pedido"]["texto"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(inicios, vec!["turno-1", "item-promovido", "item-normal"]);
    assert!(
        !a.registro_agente()
            .iter()
            .any(|r| r["tipo"] == "violacao_motor"),
        "não pode enviar session/prompt concorrente em agente só M-21: {:?}",
        a.registro_agente()
    );
    a.sequencia_sem_buraco();
}

/// Regressão #105315: quando `_session/steering` responde `outcome: "promptRequired"`
/// (corrida com o fim do turno no agente), `fila.promover` cai limpo em `furar_fila`
/// sem erro e executa o item exatamente uma vez no próximo turno.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fila_promover_steering_prompt_required_recai_para_furar_fila() {
    let mut a = Ambiente::novo("promover-steering-pr").await;
    a.roteiro(
        r#"
modo_inicial = "ask"
suporta_steering = true
steering_prompt_required = true
[[passo]]
quando = "turno-1"
acoes = [ { tipo = "esperar_arquivo", caminho = "soltar-1" }, { tipo = "texto", texto = "ok-1" } ]
[[passo]]
quando = "item-corrida"
acoes = [ { tipo = "texto", texto = "ok-corrida" } ]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;

    let r0 = a.enviar(&s, "turno-1").await;
    let t1 = r0["turno"].as_str().expect("t1").to_owned();

    let r1 = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "item-corrida", "origem": "pessoa"}),
        )
        .await;
    let item_id = r1["resultado"]["item"].as_str().expect("item").to_owned();

    let rp = a
        .cmd("fila.promover", json!({"sessao": s, "item": item_id}))
        .await;
    assert_eq!(rp["ok"], true, "{rp}");
    assert_eq!(rp["resultado"]["situacao"], "na_fila");
    assert_eq!(rp["resultado"]["posicao"], 1);
    assert_eq!(rp["resultado"]["prioridade"], "furar_fila");
    assert_eq!(rp["resultado"]["fallback_de"], "entrar_ja");

    std::fs::write(a.projeto.join("soltar-1"), "").expect("soltar turno 1");
    let _ = a.fim_de_turno(&s, &t1).await;

    a.esperar(15 * S, "item-corrida concluído após fallback", || {
        a.eventos_de(&s)
            .iter()
            .filter(|e| e["nome"] == "turno.fim")
            .count()
            >= 2
    })
    .await;

    let inicios: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "turno.inicio")
        .filter_map(|e| e["dados"]["pedido"]["texto"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(inicios, vec!["turno-1", "item-corrida"]);
    a.sequencia_sem_buraco();
}

/// CONV-50: pergunta estruturada de formulário (escolha única + validação estrita +
/// anti-replay + timeout), distinta de `permissao.pedida`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conv50_pergunta_estruturada_validacao_antireplay_e_timeout() {
    let mut a = Ambiente::novo("conv50").await;
    a.roteiro(
        r#"
modo_inicial = "ask"
[[passo]]
quando = "perguntar"
acoes = [
  { tipo = "pedir_pergunta", pergunta = "form-env-1", titulo = "Qual ambiente?", tipo_pergunta = "escolha_unica", opcoes = [
    { id = "homolog", rotulo = "Homologação" },
    { id = "prod", rotulo = "Produção" }
  ] },
  { tipo = "pedir_pergunta", pergunta = "form-timeout-1", titulo = "Confirma rápido?", tipo_pergunta = "texto_livre", prazo_ms = 200 },
  { tipo = "texto", texto = "perguntas-enviadas" }
]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let t = a.enviar(&s, "perguntar").await["turno"]
        .as_str()
        .expect("turno")
        .to_owned();
    let _ = a.fim_de_turno(&s, &t).await;

    let p1 = a
        .evento(10 * S, "pergunta.pedida form-env-1", |e| {
            e["nome"] == "pergunta.pedida"
                && e["sessao"] == s
                && e["dados"]["pergunta"] == "form-env-1"
        })
        .await;
    assert_eq!(p1["dados"]["tipo"], "escolha_unica");
    assert!(
        a.eventos_de(&s)
            .iter()
            .all(|e| e["nome"] != "permissao.pedida"),
        "pergunta estruturada deve ser distinta de permissao.pedida"
    );

    // 1. Opção inválida deve ser recusada com pergunta.invalida
    let r_bad = a
        .cmd(
            "pergunta.responder",
            json!({"sessao": s, "pergunta": "form-env-1", "opcoes": ["nao-existe"], "quem": {"pessoa": "leo"}}),
        )
        .await;
    assert_eq!(r_bad["ok"], false);
    assert_eq!(r_bad["erro"]["codigo"], contrato::PERGUNTA_INVALIDA.codigo);

    // 2. Resposta válida é aceita e emite pergunta.respondida
    let r_ok = a
        .cmd(
            "pergunta.responder",
            json!({"sessao": s, "pergunta": "form-env-1", "opcoes": ["homolog"], "quem": {"pessoa": "leo"}}),
        )
        .await;
    assert_eq!(r_ok["ok"], true, "{r_ok}");
    assert_eq!(r_ok["resultado"]["situacao"], "aceita");

    let ev_resp = a
        .evento(5 * S, "pergunta.respondida form-env-1", |e| {
            e["nome"] == "pergunta.respondida" && e["dados"]["pergunta"] == "form-env-1"
        })
        .await;
    assert_eq!(ev_resp["dados"]["motivo"], "respondida");
    assert_eq!(ev_resp["dados"]["opcoes"], json!(["homolog"]));

    // 3. Anti-replay: tentar responder de novo o mesmo ID falha com pergunta.invalida
    let r_replay = a
        .cmd(
            "pergunta.responder",
            json!({"sessao": s, "pergunta": "form-env-1", "opcoes": ["prod"], "quem": {"pessoa": "leo"}}),
        )
        .await;
    assert_eq!(r_replay["ok"], false);
    assert_eq!(
        r_replay["erro"]["codigo"],
        contrato::PERGUNTA_INVALIDA.codigo
    );

    // 4. Timeout automático da segunda pergunta (`prazo_ms = 200`)
    let ev_venc = a
        .evento(5 * S, "pergunta.respondida vencida", |e| {
            e["nome"] == "pergunta.respondida"
                && e["dados"]["pergunta"] == "form-timeout-1"
                && e["dados"]["motivo"] == "vencida"
        })
        .await;
    assert_eq!(ev_venc["dados"]["motivo"], "vencida");
    a.sequencia_sem_buraco();
}

/// CONV-30: `sessao.trocar_perfil` troca o perfil na sessão aberta, reinicia apenas o
/// processo filho com a nova credencial (sem vazar antiga em eventos/logs) e mantém o histórico.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conv30_trocar_perfil_preserva_historico_e_isola_credenciais() {
    let mut a = Ambiente::novo("conv30").await;
    let chave_nova = "sk-falsa-perfil-novo-9876543210abcdef";
    let r_perf = a.rodar(
        &["perfil", "criar", "perfil-b", "--agente", "falso"],
        Some(chave_nova),
    );
    assert!(
        r_perf.status.success(),
        "{}",
        String::from_utf8_lossy(&r_perf.stderr)
    );
    let r_outro = a.rodar(
        &["perfil", "criar", "perfil-claude", "--agente", "claude"],
        Some("sk-ant-outro-123456"),
    );
    assert!(r_outro.status.success());

    a.roteiro(
        r#"
modo_inicial = "ask"
[[passo]]
quando = "turno-um"
acoes = [ { tipo = "texto", texto = "historico-preservado-t1" } ]
[[passo]]
quando = "turno-dois"
acoes = [ { tipo = "ecoar_ambiente", variaveis = ["FALSO_CONFIG_DIR"] } ]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let t1 = a.enviar(&s, "turno-um").await["turno"]
        .as_str()
        .expect("t1")
        .to_owned();
    let _ = a.fim_de_turno(&s, &t1).await;

    // Recusa perfil inexistente e perfil de outro agente
    let r_inex = a
        .cmd(
            "sessao.trocar_perfil",
            json!({"sessao": s, "perfil": "nao-existe"}),
        )
        .await;
    assert_eq!(r_inex["ok"], false);
    assert_eq!(
        r_inex["erro"]["codigo"],
        contrato::PERFIL_NAO_ENCONTRADO.codigo
    );

    let r_outro_ag = a
        .cmd(
            "sessao.trocar_perfil",
            json!({"sessao": s, "perfil": "perfil-claude"}),
        )
        .await;
    assert_eq!(r_outro_ag["ok"], false);
    assert_eq!(
        r_outro_ag["erro"]["codigo"],
        contrato::PERFIL_TIPO_NAO_ACEITO.codigo
    );

    // Troca válida para perfil-b
    let r_ok = a
        .cmd(
            "sessao.trocar_perfil",
            json!({"sessao": s, "perfil": "perfil-b"}),
        )
        .await;
    assert_eq!(r_ok["ok"], true, "{r_ok}");
    assert_eq!(r_ok["resultado"]["perfil_anterior"], "teste");
    assert_eq!(r_ok["resultado"]["perfil_novo"], "perfil-b");
    assert_eq!(r_ok["resultado"]["reiniciou_processo"], true);

    let ev_troca = a
        .evento(5 * S, "sessao.perfil_trocado", |e| {
            e["nome"] == "sessao.perfil_trocado" && e["sessao"] == s
        })
        .await;
    assert_eq!(ev_troca["dados"]["perfil_novo"], "perfil-b");

    // Executa turno 2 já no novo processo com a pasta de config do perfil-b
    let t2 = a.enviar(&s, "turno-dois").await["turno"]
        .as_str()
        .expect("t2")
        .to_owned();
    let _ = a.fim_de_turno(&s, &t2).await;

    let hist = a.ler("sessao.historico", json!({"sessao": s})).await;
    let evs = hist["resultado"]["eventos"].as_array().expect("eventos");
    let textos_hist: String = evs
        .iter()
        .filter(|e| e["nome"] == "mensagem.pedaco")
        .filter_map(|e| e["dados"]["texto"].as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        textos_hist.contains("historico-preservado-t1"),
        "histórico do turno 1 perdido: {textos_hist}"
    );
    assert!(
        textos_hist.contains("perfil-b"),
        "novo processo deve usar config do perfil-b: {textos_hist}"
    );

    // Dois processos filhos com PIDs e hashes de credencial distintos
    let inicios: Vec<Value> = a
        .registro_agente()
        .into_iter()
        .filter(|r| r["tipo"] == "inicio")
        .collect();
    assert_eq!(
        inicios.len(),
        2,
        "esperados 2 processos filhos (antes e depois da troca)"
    );
    assert_ne!(inicios[0]["pid"], inicios[1]["pid"]);
    assert_ne!(
        inicios[0]["dados"]["sha256_credencial"],
        inicios[1]["dados"]["sha256_credencial"]
    );

    // Nenhuma credencial vazada no log do motor nem nos eventos
    let log = a.log();
    assert!(!log.contains(&a.chave_api), "chave antiga vazou no log");
    assert!(!log.contains(chave_nova), "chave nova vazou no log");
    let ev_dump = serde_json::to_string(&a.eventos_de(&s)).expect("json");
    assert!(
        !ev_dump.contains(&a.chave_api),
        "chave antiga vazou nos eventos"
    );
    assert!(
        !ev_dump.contains(chave_nova),
        "chave nova vazou nos eventos"
    );
    a.sequencia_sem_buraco();
}

/// CONV-88, 90: trabalho em 2º plano (teto duro 6 h, bloqueio de ociosidade e de
/// reinício gracioso, parada explícita do usuário prevalece) + atividade espontânea
/// pós-resposta sem corrida nem estado `parada` sobrescrevendo novo turno.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conv88_90_segundo_plano_e_agente_espontaneo_pos_resposta() {
    let mut a = Ambiente::novo("conv88-90").await;
    a.config_local(
        "prazo_permissao_s = 10\nprazo_parada_apos_cancelar_s = 2\ndormir_apos_s = 1\nsinal_de_vida_s = 60\n",
    );
    a.roteiro(
        r#"
modo_inicial = "ask"
[[passo]]
quando = "disparar-espontaneo"
acoes = [
  { tipo = "texto", texto = "resposta-principal" },
  { tipo = "espontaneo_apos_fim", atraso_ms = 80, texto = "mensagem-espontanea-pos-fim" }
]
[[passo]]
quando = "turno-seguinte"
acoes = [ { tipo = "texto", texto = "ok-sem-corrida" } ]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;

    // 1. Teto duro de 6 h (21.600 s): rejeita 21.601 s
    let r_teto = a
        .cmd(
            "sessao.segundo_plano",
            json!({"sessao": s, "ativo": true, "duracao_s": 21_601}),
        )
        .await;
    assert_eq!(r_teto["ok"], false);
    assert_eq!(
        r_teto["erro"]["codigo"],
        contrato::SEGUNDO_PLANO_TETO.codigo
    );

    // 2. Liga 2º plano: impede dormir e sinaliza bloqueio de reinício gracioso no `no.estado`
    let r_on = a
        .cmd(
            "sessao.segundo_plano",
            json!({"sessao": s, "ativo": true, "duracao_s": 3600, "motivo": "build longa", "origem": "rotina"}),
        )
        .await;
    assert_eq!(r_on["ok"], true, "{r_on}");
    assert_eq!(r_on["resultado"]["ativo"], true);
    assert_eq!(r_on["resultado"]["teto_s"], 21_600);

    let st_no = a.ler("no.estado", json!({})).await;
    assert_eq!(st_no["resultado"]["segundo_plano_ativos"], 1);
    assert_eq!(st_no["resultado"]["bloqueia_reinicio_gracioso"], true);

    // Espera 1,6s (> dormir_apos=1s) e comprova que a sessão NÃO dormiu
    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert!(
        a.eventos_de(&s)
            .iter()
            .all(|e| !(e["nome"] == "sessao.estado" && e["dados"]["estado"] == "dormindo")),
        "sessão em 2º plano não pode dormir por ociosidade"
    );

    // 3. CONV-90: agente emite mensagem espontânea após `turno.fim` sem sobrescrever estado nem travar novo turno
    let t1 = a.enviar(&s, "disparar-espontaneo").await["turno"]
        .as_str()
        .expect("t1")
        .to_owned();
    let _ = a.fim_de_turno(&s, &t1).await;

    let ev_esp = a
        .evento(5 * S, "mensagem espontanea pos-fim", |e| {
            e["nome"] == "mensagem.pedaco"
                && e["sessao"] == s
                && e["dados"]["texto"] == "mensagem-espontanea-pos-fim"
        })
        .await;
    assert_eq!(ev_esp["dados"]["espontaneo"], true);
    assert!(
        ev_esp["turno"].is_null(),
        "evento espontâneo pós-fim não pertence ao turno encerrado"
    );

    // Novo turno imediatamente após a atividade espontânea funciona sem corrida
    let t2 = a.enviar(&s, "turno-seguinte").await["turno"]
        .as_str()
        .expect("t2")
        .to_owned();
    let fim2 = a.fim_de_turno(&s, &t2).await;
    assert_eq!(fim2["dados"]["motivo"], "fim");

    // 4. Parada explícita do usuário (`sessao.parar`) sempre prevalece e desliga 2º plano
    let r_parar = a.cmd("sessao.parar", json!({"sessao": s})).await;
    assert_eq!(r_parar["ok"], true, "{r_parar}");
    let st_no2 = a.ler("no.estado", json!({})).await;
    assert_eq!(st_no2["resultado"]["segundo_plano_ativos"], 0);
    assert_eq!(st_no2["resultado"]["bloqueia_reinicio_gracioso"], false);

    // Agora sem 2º plano, a sessão volta a dormir normalmente após dormir_apos
    let dormiu = a
        .evento(5 * S, "sessao dormiu apos parar", |e| {
            e["nome"] == "sessao.estado" && e["sessao"] == s && e["dados"]["estado"] == "dormindo"
        })
        .await;
    assert_eq!(dormiu["dados"]["estado"], "dormindo");
    a.sequencia_sem_buraco();
}

/// REC-23 (revisão 02/12/2026): tabela M-61 e ambiente spawnado do processo filho recebem
/// retenção longa (3650 dias), limpeza desligada e janela ativa de auto-compactação (400k),
/// sem fixar DISABLE_AUTO_COMPACT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rec23_retencao_longa_no_ambiente_spawnado() {
    let tab = motor::agentes::Tabela::embutida();
    let claude = tab.entrada("claude", "0.112.0").expect("claude na tabela");
    assert_eq!(claude.retencao.dias, 3650);
    assert!(!claude.retencao.desligar_auto_compactacao);
    assert_eq!(
        claude.retencao.janela_auto_compactacao_tokens,
        Some(400_000)
    );
    assert!(claude.retencao.desligar_limpeza_automatica);
    assert_eq!(
        claude
            .ambiente
            .fixar
            .get("CLAUDE_CODE_CLEANUP_PERIOD_DAYS")
            .map(String::as_str),
        Some("3650")
    );
    assert_eq!(
        claude
            .ambiente
            .fixar
            .get("CLAUDE_CODE_AUTO_COMPACT_WINDOW")
            .map(String::as_str),
        Some("400000")
    );
    assert!(!claude.ambiente.fixar.contains_key("DISABLE_AUTO_COMPACT"));
    assert!(
        !claude
            .ambiente
            .fixar
            .contains_key("CLAUDE_CODE_DISABLE_AUTO_COMPACT")
    );

    let mut a = Ambiente::novo("rec23").await;
    a.roteiro(
        r#"
modo_inicial = "ask"
[[passo]]
quando = "checar-rec23"
acoes = [
  { tipo = "ecoar_ambiente", variaveis = [
    "CLAUDE_CODE_CLEANUP_PERIOD_DAYS",
    "CLAUDE_CODE_AUTO_COMPACT_WINDOW",
    "CLAUDE_CODE_DISABLE_AUTO_COMPACT",
    "DISABLE_AUTO_COMPACT",
    "DISABLE_HISTORY_CLEANUP"
  ] }
]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let t = a.enviar(&s, "checar-rec23").await["turno"]
        .as_str()
        .expect("t")
        .to_owned();
    let _ = a.fim_de_turno(&s, &t).await;

    let texto: String = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco")
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect::<Vec<_>>()
        .join("");
    let pares = pares_do_eco(&texto);
    assert_eq!(
        pares
            .get("CLAUDE_CODE_CLEANUP_PERIOD_DAYS")
            .map(String::as_str),
        Some("3650"),
        "{texto}"
    );
    assert_eq!(
        pares
            .get("CLAUDE_CODE_AUTO_COMPACT_WINDOW")
            .map(String::as_str),
        Some("400000"),
        "{texto}"
    );
    assert_eq!(
        pares.get("DISABLE_HISTORY_CLEANUP").map(String::as_str),
        Some("1"),
        "{texto}"
    );
    assert_ne!(
        pares.get("DISABLE_AUTO_COMPACT").map(String::as_str),
        Some("1"),
        "auto-compactação não deve estar desligada por padrão: {texto}"
    );
    assert_ne!(
        pares
            .get("CLAUDE_CODE_DISABLE_AUTO_COMPACT")
            .map(String::as_str),
        Some("1"),
        "{texto}"
    );
}

/// SEG-06: hierarquia real de `oom_score_adj` no Linux (`motor <= agente (+200) < filho (+600)`)
/// e degradação graciosa sem erro fatal quando o kernel recusa (`-1000` sem CAP_SYS_RESOURCE).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn seg06_hierarquia_oom_score_adj_linux_real() {
    let meu_pid = std::process::id() as i32;
    let oom_motor = processo::ler_oom_score_adj(meu_pid).expect("ler oom do motor");

    let sessao = format!("seg06-{}", std::process::id());
    let amb = amb_com_marca(Some(&sessao));
    let mut filho = processo::subir(
        Path::new("/bin/sh"),
        &["-c".into(), "sleep 20 & sleep 20".into()],
        Path::new("/"),
        amb,
        false,
    )
    .expect("subir processo de teste");
    let pid_agente = filho.id().expect("pid") as i32;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let (lider_ok, filhos_ok) = processo::aplicar_oom_hierarquia(pid_agente, &sessao);
    assert!(
        lider_ok,
        "ajuste positivo (+200) no líder deve funcionar no Linux sem root"
    );
    assert!(
        filhos_ok >= 1,
        "ao menos 1 processo filho deve receber +600"
    );

    let oom_agente = processo::ler_oom_score_adj(pid_agente).expect("oom agente");
    assert_eq!(oom_agente, motor::padroes::OOM_ADJ_AGENTE);
    assert!(
        oom_motor <= oom_agente,
        "motor ({oom_motor}) <= agente ({oom_agente})"
    );

    let procs = processo::processos_da_sessao(pid_agente);
    let ooms_filhos: Vec<i32> = procs
        .iter()
        .copied()
        .filter(|p| *p != pid_agente)
        .filter_map(|p| processo::ler_oom_score_adj(p).ok())
        .collect();
    assert!(
        ooms_filhos.contains(&motor::padroes::OOM_ADJ_FILHO_COMANDO),
        "filhos devem receber oom_score_adj={} (visto: {ooms_filhos:?})",
        motor::padroes::OOM_ADJ_FILHO_COMANDO
    );
    assert!(oom_agente < motor::padroes::OOM_ADJ_FILHO_COMANDO);

    // Degradação graciosa: sem root, tentar -1000 não derruba (retorna Ok(false));
    // se rodando como root, retornaria Ok(true) — ambos são Ok.
    let deg = processo::aplicar_oom_score_adj_gracioso(pid_agente, -1000);
    assert!(deg.is_ok(), "EPERM deve degradar graciosamente: {deg:?}");

    // Entrada inválida fora de -1000..=1000 retorna Err
    assert!(processo::aplicar_oom_score_adj_gracioso(pid_agente, 1001).is_err());

    processo::matar_arvore(pid_agente);
    let _ = filho.wait().await;
}

/// S-17: transporte Unix domain socket com `0o700`/`0o600`, `SO_PEERCRED`,
/// framing de contrato com teto de quadro, anti-symlink e `SUN_LEN`.
#[cfg(unix)]
#[tokio::test]
async fn s17_transporte_unix_socket_integrado() {
    let dir = PathBuf::from(format!("/tmp/ms17-int-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sock = dir.join("canal.sock");

    let cfg = ConfigUnixSocket::padrao_local(&sock)
        .expect("cfg")
        .com_teto_quadro(2048);
    let srv = ServidorUnix::vincular(cfg.clone()).expect("vincular");

    assert_eq!(
        std::fs::symlink_metadata(&dir)
            .expect("dir")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(&sock)
            .expect("sock")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let srv_handle = tokio::spawn(async move {
        let mut canal = srv.aceitar().await.expect("aceitar");
        assert_eq!(canal.peer().uid, unix_socket::euid_atual().expect("uid"));
        let req = canal.receber_mensagem().await.expect("recv").expect("cmd");
        let resp = contrato::Mensagem::Resposta {
            v: 1,
            id: match req {
                contrato::Mensagem::Comando { id, .. } => id,
                _ => "x".into(),
            },
            ok: true,
            repetida: false,
            resultado: Some(json!({"revisao": contrato::REVISAO_CONTRATO})),
            erro: None,
        };
        canal.enviar_mensagem(&resp).await.expect("send");
        canal.fechar().await.expect("close");
    });

    let mut cli = unix_socket::conectar(&cfg).await.expect("conectar");
    cli.enviar_mensagem(&contrato::Mensagem::Comando {
        v: 1,
        id: "u-1".into(),
        nome: "no.estado".into(),
        chave: None,
        dados: json!({}),
    })
    .await
    .expect("enviar");
    let resp = cli.receber_mensagem().await.expect("resp").expect("msg");
    match resp {
        contrato::Mensagem::Resposta {
            id, ok, resultado, ..
        } => {
            assert_eq!(id, "u-1");
            assert!(ok);
            assert_eq!(
                resultado.expect("res")["revisao"],
                contrato::REVISAO_CONTRATO
            );
        }
        outro => panic!("esperava Resposta, veio {outro:?}"),
    }
    cli.fechar().await.expect("fechar");
    srv_handle.await.expect("join");

    // Fail-closed: lista vazia de UIDs recusa qualquer peer
    let sock_vazio = dir.join("vazio.sock");
    let cfg_vazio = ConfigUnixSocket::padrao_local(&sock_vazio)
        .expect("cfg")
        .com_uids_permitidos(vec![]);
    let srv_vazio = ServidorUnix::vincular(cfg_vazio).expect("bind");
    let h2 = tokio::spawn(async move { srv_vazio.aceitar().await });
    let cfg_cli2 = ConfigUnixSocket::padrao_local(&sock_vazio).expect("cfg");
    let _ = unix_socket::conectar(&cfg_cli2).await;
    assert!(matches!(
        h2.await.expect("join"),
        Err(ErroUnix::UidNaoAutorizado { .. })
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Auditoria do Lote 1: regressões dos 4 blocos.
// ---------------------------------------------------------------------------

/// Ambiente do processo de teste, com ou sem a marca `MOTOR_SESSAO`.
fn amb_com_marca(sessao: Option<&str>) -> processo::AmbienteAgente {
    let mut vars: BTreeMap<OsString, OsString> = std::env::vars_os()
        .filter(|(k, _)| k != "MOTOR_SESSAO")
        .collect();
    if let Some(s) = sessao {
        vars.insert("MOTOR_SESSAO".into(), s.into());
    }
    processo::AmbienteAgente {
        vars,
        segredo: None,
    }
}

fn tem_marca(pid: i32, sessao: &str) -> bool {
    let marca = format!("MOTOR_SESSAO={sessao}");
    std::fs::read(format!("/proc/{pid}/environ"))
        .is_ok_and(|b| b.split(|x| *x == 0).any(|v| v == marca.as_bytes()))
}

fn morto_ou_zumbi(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| {
        s.rsplit_once(')')
            .is_some_and(|(_, r)| r.trim_start().starts_with('Z'))
    })
}

/// Espera até `f` valer para os processos da sessão Unix `lider` (até 10 s).
async fn esperar_arvore(lider: i32, f: impl Fn(&[i32]) -> bool) -> Vec<i32> {
    for _ in 0..200 {
        let v = processo::processos_da_sessao(lider);
        if f(&v) {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    processo::processos_da_sessao(lider)
}

fn pares_do_eco(texto: &str) -> BTreeMap<String, String> {
    texto
        .split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// Bloco 1 (S-17): começado um quadro, o resto tem prazo (cabeçalho pela
/// metade, corpo parado com 16 MiB anunciados, escrita sem leitor) e o canal
/// fica quebrado; corpo cortado com EOF falha logo; conexão ociosa não tem
/// prazo; quadro maior que a reserva inicial chega inteiro; o diretório e os
/// pais que faltavam nascem 0o700.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s17_prazo_por_quadro_leitura_aos_poucos_e_diretorio_0700() {
    use tokio::io::AsyncWriteExt;

    let base = PathBuf::from(format!("/tmp/ms17-aud-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let dir = base.join("a").join("b");
    let sock = dir.join("c.sock");
    let prazo = Duration::from_millis(400);
    let cfg = ConfigUnixSocket::padrao_local(&sock)
        .expect("cfg")
        .com_timeout_quadro(prazo);
    assert_eq!(cfg.timeout_quadro, prazo);
    assert_eq!(
        ConfigUnixSocket::padrao_local(&sock)
            .expect("cfg")
            .timeout_quadro,
        unix_socket::TIMEOUT_QUADRO_PADRAO
    );
    let srv = Arc::new(ServidorUnix::vincular(cfg.clone()).expect("vincular"));
    for d in [base.clone(), base.join("a"), dir.clone()] {
        assert_eq!(
            std::fs::symlink_metadata(&d)
                .expect("dir")
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "{} não nasceu 0o700",
            d.display()
        );
    }

    // 1. Ocioso por mais que o prazo antes do primeiro byte: não cai.
    let s1 = tokio::spawn({
        let srv = srv.clone();
        async move {
            let mut c = srv.aceitar().await.expect("aceitar");
            let v = c.receber_valor().await.map_err(|e| e.to_string());
            (v, c.quebrado())
        }
    });
    let mut cli = unix_socket::conectar(&cfg).await.expect("conectar");
    tokio::time::sleep(prazo * 2).await;
    cli.enviar_valor(&json!({"oi": 1})).await.expect("enviar");
    let (v, quebrado) = s1.await.expect("join");
    assert_eq!(v.expect("ocioso estourou o prazo"), Some(json!({"oi": 1})));
    assert!(!quebrado);
    drop(cli);

    // 2. Cabeçalho pela metade e parado: prazo, canal quebrado, e a próxima
    // leitura nem tenta.
    let s2 = tokio::spawn({
        let srv = srv.clone();
        async move {
            let mut c = srv.aceitar().await.expect("aceitar");
            let t0 = std::time::Instant::now();
            let r = c.receber_valor().await;
            let dt = t0.elapsed();
            let depois = c.receber_valor().await;
            (
                matches!(r, Err(ErroUnix::PrazoEsgotado { .. })),
                dt,
                c.quebrado(),
                matches!(depois, Err(ErroUnix::CanalQuebrado)),
            )
        }
    });
    let mut cru = tokio::net::UnixStream::connect(&sock)
        .await
        .expect("connect");
    cru.write_all(&[0, 0]).await.expect("meio cabeçalho");
    let (estourou, dt, quebrado, depois) = s2.await.expect("join");
    assert!(estourou, "cabeçalho parado não estourou o prazo");
    assert!(
        dt >= prazo.saturating_sub(Duration::from_millis(20)),
        "{dt:?}"
    );
    assert!(dt < Duration::from_secs(10), "{dt:?}");
    assert!(quebrado && depois);
    drop(cru);

    // 3. Cabeçalho de 16 MiB com 10 bytes de corpo, e parado: prazo.
    let s3 = tokio::spawn({
        let srv = srv.clone();
        async move {
            let mut c = srv.aceitar().await.expect("aceitar");
            let r = c.receber_valor().await;
            (
                matches!(r, Err(ErroUnix::PrazoEsgotado { .. })),
                c.quebrado(),
            )
        }
    });
    let mut cru = tokio::net::UnixStream::connect(&sock)
        .await
        .expect("connect");
    let anunciado = u32::try_from(unix_socket::TETO_QUADRO_MAXIMO).expect("u32");
    cru.write_all(&anunciado.to_be_bytes())
        .await
        .expect("cabeçalho");
    cru.write_all(b"{\"a\":12345")
        .await
        .expect("começo do corpo");
    let (estourou, quebrado) = s3.await.expect("join");
    assert!(estourou && quebrado, "corpo parado não estourou o prazo");
    drop(cru);

    // 4. Corpo cortado com EOF: erro já, sem esperar o prazo.
    let s4 = tokio::spawn({
        let srv = srv.clone();
        async move {
            let mut c = srv.aceitar().await.expect("aceitar");
            let r = c.receber_valor().await;
            (
                matches!(&r, Err(ErroUnix::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                c.quebrado(),
            )
        }
    });
    let mut cru = tokio::net::UnixStream::connect(&sock)
        .await
        .expect("connect");
    cru.write_all(&1000u32.to_be_bytes())
        .await
        .expect("cabeçalho");
    cru.write_all(&[b'x'; 10]).await.expect("começo do corpo");
    cru.shutdown().await.expect("shutdown");
    let (eof, quebrado) = s4.await.expect("join");
    assert!(eof && quebrado, "corpo cortado não deu UnexpectedEof");
    drop(cru);

    // 5. Quadro maior que a reserva inicial chega inteiro.
    let grande = json!({"texto": "x".repeat(5 * unix_socket::CAPACIDADE_INICIAL_QUADRO)});
    let s5 = tokio::spawn({
        let srv = srv.clone();
        async move {
            let mut c = srv.aceitar().await.expect("aceitar");
            c.receber_valor().await.map_err(|e| e.to_string())
        }
    });
    let mut cli = unix_socket::conectar(&cfg).await.expect("conectar");
    cli.enviar_valor(&grande).await.expect("enviar grande");
    assert_eq!(
        s5.await.expect("join").expect("receber grande"),
        Some(grande)
    );
    drop(cli);

    // 6. Escrita para quem não lê: prazo na escrita, canal quebrado. O par segura
    // a conexão até o resultado sair: com uma janela fixa, só montar os 8 MiB
    // (depuração, sob carga) passava dela e a escrita dava outro erro.
    let (soltar, solto) = tokio::sync::oneshot::channel::<()>();
    let s6 = tokio::spawn({
        let srv = srv.clone();
        async move {
            let c = srv.aceitar().await.expect("aceitar");
            let _ = solto.await;
            drop(c);
        }
    });
    let mut cli = unix_socket::conectar(&cfg).await.expect("conectar");
    let enorme = json!({"texto": "y".repeat(8 * 1024 * 1024)});
    let r = cli.enviar_valor(&enorme).await;
    assert!(matches!(r, Err(ErroUnix::PrazoEsgotado { .. })), "{r:?}");
    assert!(cli.quebrado());
    assert!(matches!(
        cli.enviar_valor(&json!({"b": 1})).await,
        Err(ErroUnix::CanalQuebrado)
    ));
    let _ = soltar.send(());
    s6.await.expect("join");
    drop(cli);

    drop(srv);
    let _ = std::fs::remove_dir_all(&base);
}

/// Bloco 2 (SEG-06): o próprio motor e processo que não é da sessão (PID
/// reaproveitado por outro processo, ou de outra sessão) nunca recebem
/// ajuste; dentro da sessão, filho que tirou a marca do ambiente também não.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seg06_so_ajusta_processo_da_sessao_e_nunca_o_motor() {
    let eu = std::process::id() as i32;
    let oom_eu = processo::ler_oom_score_adj(eu).expect("oom do motor");

    // 1. O próprio motor: recusado em todos os caminhos e sem mudança.
    assert_eq!(processo::aplicar_oom_hierarquia(eu, "qualquer"), (false, 0));
    assert!(processo::aplicar_oom_score_adj_gracioso(eu, 500).is_err());
    assert!(processo::aplicar_oom_score_adj_da_sessao(eu, "qualquer", 500).is_err());
    assert_eq!(processo::ler_oom_score_adj(eu).expect("oom"), oom_eu);

    // 2. Processo sem a marca (o PID foi reaproveitado por outro) e processo
    // de outra sessão: nada muda na árvore deles.
    let sessao = format!("seg06-dono-{}", std::process::id());
    for amb in [amb_com_marca(None), amb_com_marca(Some("outra-sessao"))] {
        let mut f = processo::subir(
            Path::new("/bin/sh"),
            &["-c".into(), "sleep 20 & sleep 20 & wait".into()],
            Path::new("/"),
            amb,
            false,
        )
        .expect("subir");
        let pid = f.id().expect("pid") as i32;
        let arvore = esperar_arvore(pid, |v| v.len() >= 3).await;
        let antes: Vec<(i32, i32)> = arvore
            .iter()
            .filter_map(|p| processo::ler_oom_score_adj(*p).ok().map(|o| (*p, o)))
            .collect();
        assert_eq!(processo::aplicar_oom_hierarquia(pid, &sessao), (false, 0));
        for (p, o) in antes {
            assert_eq!(
                processo::ler_oom_score_adj(p).expect("oom"),
                o,
                "processo alheio {p} foi ajustado"
            );
        }
        processo::matar_arvore(pid);
        let _ = f.wait().await;
    }

    // 3. Sessão certa, com um filho que tirou a marca do próprio ambiente.
    let mut f = processo::subir(
        Path::new("/bin/sh"),
        &[
            "-c".into(),
            "env -u MOTOR_SESSAO sleep 20 & sleep 20 & wait".into(),
        ],
        Path::new("/"),
        amb_com_marca(Some(&sessao)),
        false,
    )
    .expect("subir");
    let pid = f.id().expect("pid") as i32;
    let arvore = esperar_arvore(pid, |v| {
        let filhos: Vec<i32> = v.iter().copied().filter(|p| *p != pid).collect();
        filhos.iter().any(|p| !tem_marca(*p, &sessao))
            && filhos.iter().any(|p| tem_marca(*p, &sessao))
    })
    .await;
    let sem_marca: Vec<(i32, i32)> = arvore
        .iter()
        .copied()
        .filter(|p| *p != pid && !tem_marca(*p, &sessao))
        .filter_map(|p| processo::ler_oom_score_adj(p).ok().map(|o| (p, o)))
        .collect();
    assert!(
        !sem_marca.is_empty(),
        "o filho sem marca não apareceu: {arvore:?}"
    );
    let (lider_ok, filhos) = processo::aplicar_oom_hierarquia(pid, &sessao);
    assert!(lider_ok, "o líder da sessão não foi ajustado");
    assert!(filhos >= 1, "nenhum filho com a marca foi ajustado");
    assert_eq!(
        processo::ler_oom_score_adj(pid).expect("oom"),
        motor::padroes::OOM_ADJ_AGENTE
    );
    for (p, o) in sem_marca {
        assert_eq!(
            processo::ler_oom_score_adj(p).expect("oom"),
            o,
            "filho sem a marca {p} foi ajustado"
        );
    }
    for p in processo::processos_da_sessao(pid) {
        if p != pid && tem_marca(p, &sessao) {
            assert_eq!(
                processo::ler_oom_score_adj(p).expect("oom"),
                motor::padroes::OOM_ADJ_FILHO_COMANDO
            );
        }
    }
    assert_eq!(processo::ler_oom_score_adj(eu).expect("oom"), oom_eu);
    processo::matar_arvore(pid);
    let _ = f.wait().await;
}

/// Bloco 3 (CONV-30): com a política inválida a troca é recusada antes de
/// derrubar o agente; se o agente novo não sobe depois de derrubado o antigo,
/// a sessão fica no perfil anterior, sem processo e `dormindo` (memória,
/// `redb` e servidor iguais), e o próximo pedido acorda no perfil anterior.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conv30_troca_que_falha_deixa_sessao_coerente_no_perfil_anterior() {
    let mut a = Ambiente::novo("conv30-falha").await;
    let r = a.rodar(
        &["perfil", "criar", "perfil-sem-login", "--agente", "falso"],
        Some("sk-falsa-perfil-sem-login-0123456789abcdef"),
    );
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    // O agente falso exige login no agente: só a pasta do perfil "teste" tem.
    let pasta_teste = a.dados.join("motor/perfis/teste/config");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&pasta_teste)
        .expect("pasta do perfil");
    std::fs::write(pasta_teste.join("login-falso"), "x").expect("login do perfil teste");
    a.roteiro(
        r#"
exige_login = true
modo_inicial = "ask"
[[passo]]
quando = "turno-um"
acoes = [ { tipo = "texto", texto = "t1-ok" } ]
[[passo]]
quando = "turno-dois"
acoes = [ { tipo = "ecoar_ambiente", variaveis = ["FALSO_CONFIG_DIR"] } ]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let t1 = a.enviar(&s, "turno-um").await["turno"]
        .as_str()
        .expect("t1")
        .to_owned();
    let _ = a.fim_de_turno(&s, &t1).await;
    let inicios = |a: &Ambiente| -> Vec<Value> {
        a.registro_agente()
            .into_iter()
            .filter(|r| r["tipo"] == "inicio")
            .collect()
    };
    assert_eq!(inicios(&a).len(), 1);

    // 1. Política inválida: recusada antes de derrubar o agente que funciona.
    let politica = std::fs::read_to_string(a.arquivo_politica()).expect("política");
    a.politica("isto não é toml [[[");
    let r_pol = a
        .cmd(
            "sessao.trocar_perfil",
            json!({"sessao": s, "perfil": "perfil-sem-login"}),
        )
        .await;
    assert_eq!(r_pol["ok"], false, "{r_pol}");
    assert_eq!(
        r_pol["erro"]["codigo"],
        contrato::POLITICA_AUSENTE.codigo,
        "{r_pol}"
    );
    assert_eq!(
        inicios(&a).len(),
        1,
        "o agente foi reiniciado com a política inválida"
    );
    let pid_vivo = inicios(&a)[0]["pid"].as_i64().expect("pid") as i32;
    assert!(
        !morto_ou_zumbi(pid_vivo),
        "o agente caiu com a troca recusada"
    );
    a.politica(&politica);

    // 2. Perfil sem login: o agente antigo cai e o novo não abre a sessão.
    let r = a
        .cmd(
            "sessao.trocar_perfil",
            json!({"sessao": s, "perfil": "perfil-sem-login"}),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(
        r["erro"]["codigo"],
        contrato::PERFIL_SEM_LOGIN.codigo,
        "{r}"
    );
    assert_eq!(r["erro"]["detalhes"]["perfil_mantido"], "teste", "{r}");
    assert_eq!(r["erro"]["detalhes"]["estado"], "dormindo", "{r}");
    let ev = a
        .evento(5 * S, "sessao.estado dormindo", |e| {
            e["nome"] == "sessao.estado" && e["sessao"] == s && e["dados"]["estado"] == "dormindo"
        })
        .await;
    assert_eq!(ev["dados"]["motivo"], "troca_de_perfil_falhou");
    assert!(
        a.eventos_de(&s)
            .iter()
            .all(|e| e["nome"] != "sessao.perfil_trocado"),
        "troca que falhou não pode anunciar perfil trocado"
    );
    // O gravado conta o mesmo que a memória: perfil anterior, dormindo.
    let lst = a.ler("sessao.listar", json!({})).await;
    let item = lst["resultado"]["sessoes"]
        .as_array()
        .expect("sessões")
        .iter()
        .find(|x| x["sessao"] == s)
        .cloned()
        .expect("sessão na lista");
    assert_eq!(item["perfil"], "teste", "{item}");
    assert_eq!(item["estado"], "dormindo", "{item}");
    // Nenhum processo de agente ficou de pé.
    let pids: Vec<i32> = inicios(&a)
        .iter()
        .filter_map(|r| r["pid"].as_i64())
        .map(|p| p as i32)
        .collect();
    assert_eq!(pids.len(), 2, "esperados o agente antigo e o que não abriu");
    a.esperar(5 * S, "agentes encerrados", || {
        pids.iter().all(|p| morto_ou_zumbi(*p))
    })
    .await;

    // 3. O próximo pedido acorda a sessão no perfil anterior.
    let r2 = a.enviar(&s, "turno-dois").await;
    let t2 = match r2["turno"].as_str() {
        Some(t) => t.to_owned(),
        None => a
            .evento(20 * S, "turno-dois começou", |e| {
                e["nome"] == "turno.inicio"
                    && e["sessao"] == s
                    && e["dados"]["pedido"]["texto"] == "turno-dois"
            })
            .await["turno"]
            .as_str()
            .expect("turno")
            .to_owned(),
    };
    let fim2 = a.fim_de_turno(&s, &t2).await;
    assert_eq!(fim2["dados"]["motivo"], "fim", "{fim2}");
    let eco: String = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco" && e["turno"] == t2.as_str())
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect();
    let pares = pares_do_eco(&eco);
    assert!(
        pares
            .get("FALSO_CONFIG_DIR")
            .is_some_and(|d| d.ends_with("/perfis/teste/config")),
        "não acordou no perfil anterior: {eco}"
    );
    assert_eq!(inicios(&a).len(), 3);
    a.sequencia_sem_buraco();
}

/// Bloco 4.1 (CONV-88): o teto de 6 h vale pelo relógio monotônico quando o de
/// parede volta, e o 2º plano gravado volta limitado ao teto.
#[test]
fn conv88_teto_monotonico_e_retomada_limitada() {
    use motor::sessao::{cabe_no_teto_segundo_plano, retomar_segundo_plano};
    use tokio::time::Instant;
    let h = |n: u64| Duration::from_secs(n * 3600);
    let ms = |d: Duration| u64::try_from(d.as_millis()).expect("ms");
    let agora_ms = 1_800_000_000_000u64;
    let inicio = Instant::now();

    // Relógio de parede voltou: diz que só passou 1 minuto desde o início,
    // mas no monotônico já passaram 5 h 59 min.
    let agora = inicio + h(5) + Duration::from_secs(59 * 60);
    let iniciado_ms = agora_ms - 60_000;
    assert!(
        cabe_no_teto_segundo_plano(iniciado_ms, agora_ms, inicio, agora, h(1)).is_err(),
        "1 h a mais passaria das 6 h reais"
    );
    assert!(
        cabe_no_teto_segundo_plano(
            iniciado_ms,
            agora_ms,
            inicio,
            agora,
            Duration::from_secs(30)
        )
        .is_ok()
    );
    // 6 h reais já corridas: nem 1 segundo a mais.
    assert!(
        cabe_no_teto_segundo_plano(
            iniciado_ms,
            agora_ms,
            inicio,
            inicio + h(6),
            Duration::from_secs(1)
        )
        .is_err()
    );
    // Duração absurda não estoura conta nenhuma.
    assert!(cabe_no_teto_segundo_plano(agora_ms, agora_ms, inicio, inicio, Duration::MAX).is_err());
    // E o relógio de parede, sozinho, também barra.
    assert!(
        cabe_no_teto_segundo_plano(agora_ms - ms(h(5)), agora_ms, inicio, inicio, h(2)).is_err()
    );

    // Retomada: `expira_ms` adulterado (100 h) volta limitado ao teto.
    let base = contrato::EstadoSegundoPlano {
        ativo: true,
        iniciado_em: None,
        expira_em: None,
        iniciado_ms: 0,
        expira_ms: agora_ms + ms(h(100)),
        teto_s: contrato::TETO_SEGUNDO_PLANO_SEGS,
        motivo: None,
        origem: None,
    };
    let t0 = Instant::now();
    let mut sp = base.clone();
    let (ate, ini) = retomar_segundo_plano(&mut sp, agora_ms, t0).expect("ativo");
    assert_eq!(ate, t0 + h(6));
    assert_eq!(ini, t0);
    assert_eq!(
        sp.expira_ms,
        agora_ms + ms(h(6)),
        "expira_ms gravado acompanha"
    );
    assert!(sp.expira_em.is_some());

    // Começou há 5 h: falta no máximo 1 h, e o início monotônico vem 5 h antes.
    let mut sp = contrato::EstadoSegundoPlano {
        iniciado_ms: agora_ms - ms(h(5)),
        ..base.clone()
    };
    let t1 = t0 + h(10);
    let (ate, ini) = retomar_segundo_plano(&mut sp, agora_ms, t1).expect("ativo");
    assert_eq!(ate, t1 + h(1));
    assert_eq!(ini, t1 - h(5));

    // Começou há 7 h: nada a correr, fica desligado.
    let mut sp = contrato::EstadoSegundoPlano {
        iniciado_ms: agora_ms - ms(h(7)),
        ..base.clone()
    };
    assert!(retomar_segundo_plano(&mut sp, agora_ms, t1).is_none());
    assert!(!sp.ativo);
    assert_eq!(sp.motivo.as_deref(), Some("teto_atingido"));
}

/// Bloco 4.2 (CONV-50): definição acima dos tetos (descrição, rótulo e
/// descrição da opção) ou texto livre com opções não entra; passou do teto de
/// pendentes, vira `aviso`; resposta com tipo errado é recusada (não
/// ignorada); o texto livre sai e fica gravado mascarado.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conv50_tetos_tipos_estritos_e_texto_mascarado() {
    let mut a = Ambiente::novo("conv50-aud").await;
    let teto = motor::padroes::TETO_PERGUNTAS_PENDENTES;
    let mut acoes = vec![
        format!(
            r#"{{ tipo = "pedir_pergunta", pergunta = "desc-longa", titulo = "T", tipo_pergunta = "escolha_unica", descricao = "{}", opcoes = [ {{ id = "a", rotulo = "A" }} ] }}"#,
            "d".repeat(contrato::TETO_DESCRICAO_PERGUNTA_CHARS + 1)
        ),
        format!(
            r#"{{ tipo = "pedir_pergunta", pergunta = "rotulo-longo", titulo = "T", tipo_pergunta = "escolha_unica", opcoes = [ {{ id = "a", rotulo = "{}" }} ] }}"#,
            "r".repeat(contrato::TETO_ROTULO_OPCAO_CHARS + 1)
        ),
        format!(
            r#"{{ tipo = "pedir_pergunta", pergunta = "opdesc-longa", titulo = "T", tipo_pergunta = "escolha_unica", opcoes = [ {{ id = "a", rotulo = "A", descricao = "{}" }} ] }}"#,
            "o".repeat(contrato::TETO_DESCRICAO_OPCAO_CHARS + 1)
        ),
        r#"{ tipo = "pedir_pergunta", pergunta = "livre-com-opcoes", titulo = "T", tipo_pergunta = "texto_livre", opcoes = [ { id = "a", rotulo = "A" } ] }"#.to_owned(),
        format!(
            r#"{{ tipo = "pedir_pergunta", pergunta = "no-teto-de-descricao", titulo = "T", tipo_pergunta = "escolha_unica", descricao = "{}", opcoes = [ {{ id = "a", rotulo = "{}" }} ] }}"#,
            "é".repeat(contrato::TETO_DESCRICAO_PERGUNTA_CHARS),
            "ç".repeat(contrato::TETO_ROTULO_OPCAO_CHARS)
        ),
        r#"{ tipo = "pedir_pergunta", pergunta = "livre-1", titulo = "Motivo?", tipo_pergunta = "texto_livre" }"#.to_owned(),
    ];
    for i in 3..=teto {
        acoes.push(format!(
            r#"{{ tipo = "pedir_pergunta", pergunta = "esc-{i:02}", titulo = "T{i}", tipo_pergunta = "escolha_unica", opcoes = [ {{ id = "a", rotulo = "A" }} ] }}"#
        ));
    }
    acoes.push(r#"{ tipo = "pedir_pergunta", pergunta = "passou-do-teto", titulo = "T", tipo_pergunta = "escolha_unica", opcoes = [ { id = "a", rotulo = "A" } ] }"#.to_owned());
    acoes.push(r#"{ tipo = "texto", texto = "perguntas-enviadas" }"#.to_owned());
    a.roteiro(&format!(
        "modo_inicial = \"ask\"\n[[passo]]\nquando = \"perguntar\"\nacoes = [\n{}\n]\n",
        acoes.join(",\n")
    ));
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let t = a.enviar(&s, "perguntar").await["turno"]
        .as_str()
        .expect("turno")
        .to_owned();
    let _ = a.fim_de_turno(&s, &t).await;

    let aviso = a
        .evento(10 * S, "aviso teto_atingido", |e| {
            e["nome"] == "aviso" && e["sessao"] == s && e["dados"]["tipo"] == "teto_atingido"
        })
        .await;
    assert_eq!(aviso["dados"]["de"], "motor");
    assert_eq!(aviso["dados"]["detalhes"]["pergunta"], "passou-do-teto");
    assert_eq!(aviso["dados"]["detalhes"]["teto"], teto);
    let pedidas: Vec<String> = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "pergunta.pedida")
        .filter_map(|e| e["dados"]["pergunta"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(pedidas.len(), teto, "{pedidas:?}");
    for fora in [
        "desc-longa",
        "rotulo-longo",
        "opdesc-longa",
        "livre-com-opcoes",
        "passou-do-teto",
    ] {
        assert!(
            !pedidas.iter().any(|p| p == fora),
            "{fora} entrou: {pedidas:?}"
        );
    }
    assert!(pedidas.iter().any(|p| p == "no-teto-de-descricao"));
    assert!(pedidas.iter().any(|p| p == "livre-1"));

    // Tipos errados: recusados com o campo, e a pergunta segue pendente.
    for (dados, campo) in [
        (json!({"opcoes": [1]}), "/opcoes"),
        (json!({"opcoes": ["a", null]}), "/opcoes"),
        (json!({"opcoes": "a"}), "/opcoes"),
        (json!({"texto": 42}), "/texto"),
    ] {
        let mut d = json!({"sessao": s, "pergunta": "esc-03", "quem": {"pessoa": "leo"}});
        for (k, v) in dados.as_object().expect("obj") {
            d[k] = v.clone();
        }
        let r = a.cmd("pergunta.responder", d).await;
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["erro"]["codigo"], contrato::CAMPO_INVALIDO.codigo, "{r}");
        assert_eq!(r["erro"]["detalhes"]["campo"], campo, "{r}");
    }
    let r_ok = a
        .cmd(
            "pergunta.responder",
            json!({"sessao": s, "pergunta": "esc-03", "opcoes": ["a"], "quem": {"pessoa": "leo"}}),
        )
        .await;
    assert_eq!(r_ok["ok"], true, "{r_ok}");

    // Texto livre com a chave do perfil: sai e fica gravado mascarado.
    let r_txt = a
        .cmd(
            "pergunta.responder",
            json!({"sessao": s, "pergunta": "livre-1", "texto": format!("motivo: {}", a.chave_api), "quem": {"pessoa": "leo"}}),
        )
        .await;
    assert_eq!(r_txt["ok"], true, "{r_txt}");
    let ev = a
        .evento(5 * S, "pergunta.respondida livre-1", |e| {
            e["nome"] == "pergunta.respondida" && e["dados"]["pergunta"] == "livre-1"
        })
        .await;
    let txt = ev["dados"]["texto"].as_str().expect("texto");
    assert!(!txt.contains(&a.chave_api), "a chave saiu no evento: {txt}");
    assert!(txt.starts_with("motivo: "), "{txt}");
    assert!(txt.contains(motor::mascara::MARCA_CREDENCIAL), "{txt}");
    let hist = a.ler("sessao.historico", json!({"sessao": s})).await;
    assert!(
        !hist.to_string().contains(&a.chave_api),
        "a chave ficou no histórico"
    );
    a.sequencia_sem_buraco();
}

/// Blocos 4.1 e 4.2 (CONV-88, CONV-50), de ponta a ponta: com o disco cheio,
/// `sessao.segundo_plano` e `pergunta.responder` são recusados sem deixar
/// rastro; quando o disco volta, o 2º plano segue desligado (também na marca
/// do nó), nenhum evento dele sai, e a pergunta segue pendente e aceita a
/// resposta. Por esse caminho o núcleo recusa antes da sessão (o registro do
/// comando fecha o lote na hora, M-17); o desfazer dentro da sessão, quando a
/// gravação dela falha, é provado em `sessao::testes`.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conv88_50_disco_cheio_recusa_sem_deixar_rastro() {
    let mut a = Ambiente::novo("aud-disco").await;
    let gatilho = a.dir.join("disco-cheio");
    a.env_extra
        .push(("LD_PRELOAD".into(), falha_disco().display().to_string()));
    a.env_extra
        .push(("FALHA_DISCO_GATILHO".into(), gatilho.display().to_string()));
    a.roteiro(
        r#"
modo_inicial = "ask"
[[passo]]
quando = "perguntar"
acoes = [
  { tipo = "pedir_pergunta", pergunta = "rb-1", titulo = "Qual?", tipo_pergunta = "escolha_unica", opcoes = [ { id = "x", rotulo = "X" } ] },
  { tipo = "texto", texto = "ok" }
]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let t = a.enviar(&s, "perguntar").await["turno"]
        .as_str()
        .expect("turno")
        .to_owned();
    let _ = a.fim_de_turno(&s, &t).await;
    let _ = a
        .evento(10 * S, "pergunta.pedida rb-1", |e| {
            e["nome"] == "pergunta.pedida" && e["dados"]["pergunta"] == "rb-1"
        })
        .await;

    let voltas = |a: &Ambiente| {
        a.eventos()
            .iter()
            .filter(|e| e["nome"] == "erro" && e["dados"]["codigo"] == "no.armazenamento_cheio")
            .count()
    };

    // Episódio 1: liga o 2º plano com o disco cheio.
    std::fs::write(&gatilho, b"").expect("gatilho");
    let r_sp = a
        .cmd(
            "sessao.segundo_plano",
            json!({"sessao": s, "ativo": true, "duracao_s": 600}),
        )
        .await;
    assert_eq!(r_sp["ok"], false, "{r_sp}");
    assert_eq!(r_sp["erro"]["codigo"], "no.armazenamento_cheio", "{r_sp}");
    std::fs::remove_file(&gatilho).expect("tirar gatilho");
    a.esperar(15 * S, "disco de volta (1)", || voltas(&a) >= 1)
        .await;
    let st = a.ler("no.estado", json!({})).await;
    assert_eq!(st["resultado"]["segundo_plano_ativos"], 0, "{st}");
    assert_eq!(st["resultado"]["bloqueia_reinicio_gracioso"], false, "{st}");
    let lst = a.ler("sessao.listar", json!({})).await;
    let item = lst["resultado"]["sessoes"]
        .as_array()
        .expect("sessões")
        .iter()
        .find(|x| x["sessao"] == s)
        .cloned()
        .expect("sessão");
    assert!(item.get("segundo_plano").is_none(), "{item}");

    // Episódio 2: responde a pergunta com o disco cheio.
    let resposta =
        json!({"sessao": s, "pergunta": "rb-1", "opcoes": ["x"], "quem": {"pessoa": "leo"}});
    std::fs::write(&gatilho, b"").expect("gatilho");
    let r_q = a.cmd("pergunta.responder", resposta.clone()).await;
    assert_eq!(r_q["ok"], false, "{r_q}");
    assert_eq!(r_q["erro"]["codigo"], "no.armazenamento_cheio", "{r_q}");
    std::fs::remove_file(&gatilho).expect("tirar gatilho");
    a.esperar(15 * S, "disco de volta (2)", || voltas(&a) >= 2)
        .await;

    // A pergunta segue pendente e aceita a resposta de novo.
    let r_q2 = a.cmd("pergunta.responder", resposta).await;
    assert_eq!(r_q2["ok"], true, "{r_q2}");
    let _ = a
        .evento(5 * S, "pergunta.respondida rb-1", |e| {
            e["nome"] == "pergunta.respondida" && e["dados"]["pergunta"] == "rb-1"
        })
        .await;
    // Nada do que foi desfeito saiu: nenhum 2º plano, uma resposta só.
    let evs = a.eventos_de(&s);
    assert!(
        evs.iter().all(|e| e["nome"] != "sessao.segundo_plano"),
        "o 2º plano desfeito saiu depois do disco voltar"
    );
    assert_eq!(
        evs.iter()
            .filter(|e| e["nome"] == "pergunta.respondida" && e["dados"]["pergunta"] == "rb-1")
            .count(),
        1
    );
    a.sequencia_sem_buraco();
}

/// Bloco 4.3 (REC-23): a retenção longa e a janela de auto-compactação valem por cima
/// do que o agente herdaria do ambiente do motor (`DISABLE_HISTORY_CLEANUP=0`,
/// `DISABLE_AUTO_COMPACT=1`, 7 dias de limpeza).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rec23_retencao_vence_o_ambiente_herdado_do_motor() {
    let mut a = Ambiente::novo("rec23-herdado").await;
    for (k, v) in [
        ("DISABLE_HISTORY_CLEANUP", "0"),
        ("CLAUDE_CODE_CLEANUP_PERIOD_DAYS", "7"),
        ("DISABLE_AUTO_COMPACT", "1"),
        ("CLAUDE_CODE_DISABLE_AUTO_COMPACT", "1"),
        ("CLAUDE_CODE_AUTO_COMPACT_WINDOW", "999999"),
    ] {
        a.env_extra.push((k.into(), v.into()));
    }
    a.roteiro(
        r#"
modo_inicial = "ask"
[[passo]]
quando = "checar-rec23"
acoes = [
  { tipo = "ecoar_ambiente", variaveis = [
    "CLAUDE_CODE_CLEANUP_PERIOD_DAYS",
    "CLAUDE_CODE_AUTO_COMPACT_WINDOW",
    "CLAUDE_CODE_DISABLE_AUTO_COMPACT",
    "DISABLE_AUTO_COMPACT",
    "DISABLE_HISTORY_CLEANUP"
  ] }
]
"#,
    );
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let t = a.enviar(&s, "checar-rec23").await["turno"]
        .as_str()
        .expect("t")
        .to_owned();
    let _ = a.fim_de_turno(&s, &t).await;
    let eco: String = a
        .eventos_de(&s)
        .into_iter()
        .filter(|e| e["nome"] == "mensagem.pedaco")
        .filter_map(|e| e["dados"]["texto"].as_str().map(str::to_owned))
        .collect();
    let pares = pares_do_eco(&eco);
    let dias = motor::padroes::RETENCAO_HISTORICO_DIAS.to_string();
    let janela = motor::padroes::JANELA_AUTO_COMPACTACAO_TOKENS.to_string();
    assert_eq!(
        pares.get("CLAUDE_CODE_CLEANUP_PERIOD_DAYS"),
        Some(&dias),
        "{eco}"
    );
    assert_eq!(
        pares.get("CLAUDE_CODE_AUTO_COMPACT_WINDOW"),
        Some(&janela),
        "{eco}"
    );
    assert_eq!(
        pares.get("DISABLE_HISTORY_CLEANUP").map(String::as_str),
        Some("1"),
        "{eco}"
    );
    for k in ["CLAUDE_CODE_DISABLE_AUTO_COMPACT", "DISABLE_AUTO_COMPACT"] {
        assert_ne!(pares.get(k).map(String::as_str), Some("1"), "{k}: {eco}");
    }
}
