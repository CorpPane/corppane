//! Lembrete que a própria conversa deixou (dúvida #102989), no motor de verdade com o agente
//! falso. Agente sem `rotinas_suportadas` recusa pedido de origem `rotina` (C12-04.3); a única
//! passagem é o `sessao.enviar` de origem `rotina` com `lembrete_proprio: true`, e só em
//! agente com `lembrete_proprio_suportado` na tabela. Contrato: `docs/contrato.md`, seção 4.3.
//!
//! Cada teste roda o executável `motor` numa pasta temporária própria, com a tabela local
//! reescrita para dar ao agente falso as capacidades do caso.

mod banco;

use std::time::Duration;

use banco::*;
use serde_json::{Value, json};

const S: Duration = Duration::from_secs(1);

/// Como o Antigravity: não roda rotina e recebe o lembrete da própria conversa.
const SEM_ROTINA_COM_A_MARCA: &str =
    "rotinas_suportadas = false\nlembrete_proprio_suportado = true\n";
/// Como codex, gemini, grok e deepseek: não roda rotina e não tem a marca.
const SEM_ROTINA_SEM_A_MARCA: &str = "rotinas_suportadas = false\n";
/// Como o Claude: roda rotina e não tem a marca.
const COM_ROTINA_SEM_A_MARCA: &str = "rotinas_suportadas = true\n";

const TEXTO_LEMBRETE: &str = "LEMBRETE-PROPRIO confira a fila que ficou esperando";
const MARCA_ROTINA: &str = "[origem: rotina. Não é palavra de uma pessoa.]";

/// Passo que derruba o agente quando o teste manda (como nos testes da fila parada, P-2).
const ROTEIRO_QUEDA: &str = r#"
[[passo]]
quando = "morra"
acoes = [ { tipo = "esperar_arquivo", caminho = "pode-morrer" }, { tipo = "morrer" } ]
"#;

/// Dá ao agente falso da tabela local as capacidades do caso. Chamar antes de `subir`.
fn capacidades(a: &Ambiente, bloco: &str) {
    let arq = a.config.join("motor/agentes.toml");
    let base = std::fs::read_to_string(&arq).expect("tabela local do ambiente");
    assert_eq!(
        base.matches("[[agente]]").count(),
        1,
        "a tabela local tem uma entrada só"
    );
    assert!(
        !base.contains("[agente.capacidades]"),
        "a tabela local já traz capacidades: o teste não pode escrever duas vezes"
    );
    let _ = std::fs::remove_file(&arq);
    std::fs::write(&arq, format!("{base}[agente.capacidades]\n{bloco}")).unwrap();
    std::fs::set_permissions(&arq, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

/// `CONFIG_PADRAO` com a sessão indo dormir depois de 1 s parada.
fn config_dorme_logo() -> String {
    format!("{CONFIG_PADRAO}dormir_apos_s = 1\n")
}

/// `sessao.enviar` de origem `rotina`, com o campo `lembrete_proprio` que o caso pede.
async fn enviar_rotina(a: &mut Ambiente, sessao: &str, texto: &str, campo: Option<Value>) -> Value {
    let mut d = json!({"sessao": sessao, "texto": texto, "origem": "rotina"});
    if let Some(v) = campo {
        d["lembrete_proprio"] = v;
    }
    a.cmd("sessao.enviar", d).await
}

/// A recusa de rotina de sempre (C12-04.3): código, recurso e agente.
#[track_caller]
fn recusada_como_rotina(r: &Value, caso: &str) {
    assert_eq!(r["ok"], false, "{caso}: tinha de ser recusado: {r}");
    assert_eq!(
        r["erro"]["codigo"], "agente.recurso_nao_suportado",
        "{caso}: {r}"
    );
    assert_eq!(r["erro"]["detalhes"]["recurso"], "rotinas", "{caso}: {r}");
    assert_eq!(r["erro"]["detalhes"]["agente"], "falso", "{caso}: {r}");
}

/// Quantas vezes o processo do agente falso subiu.
fn partidas_do_agente(a: &Ambiente) -> usize {
    a.registro_agente()
        .iter()
        .filter(|r| r["tipo"] == "inicio")
        .count()
}

fn inicios_de_turno(a: &Ambiente, sessao: &str) -> Vec<Value> {
    a.eventos_de(sessao)
        .into_iter()
        .filter(|e| e["nome"] == "turno.inicio")
        .collect()
}

async fn sessao_listada(a: &Ambiente, sessao: &str) -> Value {
    let l = a.ler("sessao.listar", json!({})).await;
    l["resultado"]["sessoes"]
        .as_array()
        .unwrap_or_else(|| panic!("sessao.listar sem lista: {l}"))
        .iter()
        .find(|x| x["sessao"] == sessao)
        .unwrap_or_else(|| panic!("sessão {sessao} fora da lista: {l}"))
        .clone()
}

/// Espera a sessão dormir e o processo do agente sumir.
async fn dormir(a: &Ambiente, sessao: &str) {
    a.evento(8 * S, "sessão dormindo", |e| {
        e["nome"] == "sessao.estado" && e["sessao"] == sessao && e["dados"]["estado"] == "dormindo"
    })
    .await;
    let pids: Vec<i64> = a
        .registro_agente()
        .iter()
        .filter(|r| r["tipo"] == "inicio")
        .filter_map(|r| r["pid"].as_i64())
        .collect();
    assert!(!pids.is_empty(), "o agente subiu ao abrir a sessão");
    a.esperar(5 * S, "processo do agente sumir", || {
        pids.iter().all(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .map_or(true, |st| st.contains(") Z"))
        })
    })
    .await;
    assert_eq!(sessao_listada(a, sessao).await["estado"], "dormindo");
}

/// Espera o turno do item começar e acabar; devolve o `turno.inicio`.
async fn turno_do_item(a: &Ambiente, sessao: &str, item: &str) -> Value {
    let ini = a
        .evento(15 * S, "turno.inicio do item", |e| {
            e["nome"] == "turno.inicio" && e["sessao"] == sessao && e["dados"]["item"] == item
        })
        .await;
    a.fim_de_turno(sessao, ini["turno"].as_str().unwrap()).await;
    ini
}

/// O último `session/prompt` que o agente recebeu é o lembrete, com a marca de rotina.
#[track_caller]
fn ultimo_pedido_e_o_lembrete(a: &Ambiente) {
    let p = a.agente_recebeu("session/prompt");
    let u = p.last().expect("o agente recebeu um pedido");
    assert_eq!(u["params"]["_meta"]["origem"], "rotina", "{u}");
    assert_eq!(u["params"]["prompt"][0]["text"], MARCA_ROTINA, "{u}");
    assert_eq!(u["params"]["prompt"][1]["text"], TEXTO_LEMBRETE, "{u}");
}

/// Agente como o Antigravity. A rotina segue recusada na abertura e no envio; o campo só vale
/// no `sessao.enviar`, com a origem `rotina` e o booleano `true`; e o lembrete chega ao agente
/// dizendo que não é palavra de uma pessoa.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lembrete_proprio_entra_so_no_envio_com_o_booleano_true() {
    let mut a = Ambiente::novo("lemb-marca").await;
    capacidades(&a, SEM_ROTINA_COM_A_MARCA);
    a.subir().await;

    // 1. Na abertura o campo não tem efeito, dentro ou fora de `primeiro_pedido`: a rotina é
    //    recusada antes de subir qualquer processo.
    let partidas = partidas_do_agente(&a);
    for (caso, extra) in [
        ("abertura sem o campo", json!({})),
        (
            "abertura com o campo fora",
            json!({"lembrete_proprio": true}),
        ),
    ] {
        for no_pedido in [false, true] {
            let mut d = json!({
                "agente": "falso",
                "perfil": "teste",
                "pasta": a.projeto,
                "modo": {"classe": "pergunta_sempre"},
                "primeiro_pedido": {"texto": TEXTO_LEMBRETE, "origem": "rotina"},
            });
            if let Value::Object(o) = &extra {
                for (k, v) in o {
                    d[k.as_str()] = v.clone();
                }
            }
            if no_pedido {
                d["primeiro_pedido"]["lembrete_proprio"] = json!(true);
            }
            let r = a.cmd("sessao.abrir", d).await;
            recusada_como_rotina(&r, &format!("{caso}, no primeiro pedido: {no_pedido}"));
        }
    }
    assert_eq!(
        partidas_do_agente(&a),
        partidas,
        "abertura recusada não sobe o agente"
    );
    assert!(
        a.ler("sessao.listar", json!({})).await["resultado"]["sessoes"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "abertura recusada não deixa sessão"
    );

    // 2. No envio, rotina sem o campo é recusada como sempre; e só o booleano `true` vale.
    let s = a.abrir(json!({})).await;
    for (caso, campo) in [
        ("sem o campo", None),
        ("false", Some(json!(false))),
        ("nulo", Some(Value::Null)),
        ("texto true", Some(json!("true"))),
        ("texto sim", Some(json!("sim"))),
        ("número 1", Some(json!(1))),
        ("lista", Some(json!([true]))),
        ("objeto", Some(json!({"valor": true}))),
    ] {
        let r = enviar_rotina(&mut a, &s, "rotina que não é lembrete", campo).await;
        recusada_como_rotina(&r, caso);
    }
    assert!(
        a.agente_recebeu("session/prompt").is_empty(),
        "pedido recusado não chega ao agente"
    );
    assert!(inicios_de_turno(&a, &s).is_empty(), "nenhum turno começou");
    let f = a.ler("fila.listar", json!({"sessao": s})).await;
    assert_eq!(
        f["resultado"]["fila"]["itens"].as_array().map(Vec::len),
        Some(0),
        "pedido recusado não entra na fila: {f}"
    );

    // 3. A lista de origens não cresceu: não existe origem `lembrete`.
    let r = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": TEXTO_LEMBRETE, "origem": "lembrete", "lembrete_proprio": true}),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "contrato.campo_invalido", "{r}");
    assert_eq!(r["erro"]["detalhes"]["campo"], "/origem", "{r}");

    // 4. Rotina com `lembrete_proprio: true`: entra, vira turno e chega ao agente com a marca.
    let r = enviar_rotina(&mut a, &s, TEXTO_LEMBRETE, Some(json!(true))).await;
    assert_eq!(r["ok"], true, "o lembrete da própria conversa entra: {r}");
    assert_eq!(r["resultado"]["situacao"], "entregue_agora", "{r}");
    let item = r["resultado"]["item"].as_str().unwrap().to_owned();
    let ini = turno_do_item(&a, &s, &item).await;
    assert_eq!(ini["dados"]["origem"], "rotina", "{ini}");
    assert_eq!(a.agente_recebeu("session/prompt").len(), 1);
    ultimo_pedido_e_o_lembrete(&a);

    // 5. Com outra origem o campo não muda nada: `colega` entra como `colega`.
    let r = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "recado de colega", "origem": "colega", "lembrete_proprio": true}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    let item = r["resultado"]["item"].as_str().unwrap().to_owned();
    let ini = turno_do_item(&a, &s, &item).await;
    assert_eq!(ini["dados"]["origem"], "colega", "{ini}");
    let p = a.agente_recebeu("session/prompt");
    assert_eq!(p.len(), 2);
    assert_eq!(p[1]["params"]["_meta"]["origem"], "colega", "{}", p[1]);
    assert_eq!(
        p[1]["params"]["prompt"][0]["text"],
        "[origem: colega. Não é palavra de uma pessoa.]"
    );

    // 6. Depois do lembrete a rotina segue recusada: aceitar um não abre a porta.
    let r = enviar_rotina(&mut a, &s, "rotina depois do lembrete", None).await;
    recusada_como_rotina(&r, "rotina depois do lembrete");
    assert_eq!(a.agente_recebeu("session/prompt").len(), 2);
}

/// Agente sem a marca (como codex, gemini, grok e deepseek): o lembrete segue recusado, com o
/// agente de pé.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sem_a_marca_o_lembrete_segue_recusado_com_o_agente_de_pe() {
    let mut a = Ambiente::novo("lemb-sem-marca").await;
    capacidades(&a, SEM_ROTINA_SEM_A_MARCA);
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let r = enviar_rotina(&mut a, &s, TEXTO_LEMBRETE, Some(json!(true))).await;
    recusada_como_rotina(&r, "agente sem a marca, de pé");
    let r = enviar_rotina(&mut a, &s, TEXTO_LEMBRETE, None).await;
    recusada_como_rotina(&r, "agente sem a marca, sem o campo");
    assert!(a.agente_recebeu("session/prompt").is_empty());
    assert!(inicios_de_turno(&a, &s).is_empty());
    // A sessão segue boa: pedido de pessoa entra.
    let r = a.enviar(&s, "oi").await;
    a.fim_de_turno(&s, r["turno"].as_str().unwrap()).await;
    assert_eq!(a.agente_recebeu("session/prompt").len(), 1);
}

/// Agente sem a marca, com a sessão dormindo: sem agente de pé o motor confere a tabela, e
/// sem a marca a recusa vale. A sessão não acorda e o processo não sobe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sem_a_marca_o_lembrete_segue_recusado_com_a_sessao_dormindo() {
    let mut a = Ambiente::novo("lemb-sem-marca-dorme").await;
    capacidades(&a, SEM_ROTINA_SEM_A_MARCA);
    a.config_local(&config_dorme_logo());
    a.subir().await;
    let s = a.abrir(json!({})).await;
    dormir(&a, &s).await;
    let partidas = partidas_do_agente(&a);
    let r = enviar_rotina(&mut a, &s, TEXTO_LEMBRETE, Some(json!(true))).await;
    recusada_como_rotina(&r, "agente sem a marca, dormindo");
    assert_eq!(sessao_listada(&a, &s).await["estado"], "dormindo");
    assert_eq!(
        partidas_do_agente(&a),
        partidas,
        "pedido recusado não acorda o agente"
    );
    assert!(a.agente_recebeu("session/prompt").is_empty());
}

/// Agente que roda rotina (como o Claude): nada muda. A rotina entra na abertura e no envio,
/// com o campo ou sem ele, e chega com a mesma marca.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agente_que_roda_rotina_nao_muda_com_o_campo() {
    let mut a = Ambiente::novo("lemb-com-rotina").await;
    capacidades(&a, COM_ROTINA_SEM_A_MARCA);
    a.subir().await;
    let s = a
        .abrir(json!({"primeiro_pedido": {"texto": "rotina na abertura", "origem": "rotina"}}))
        .await;
    let ini = a
        .evento(15 * S, "turno da abertura", |e| {
            e["nome"] == "turno.inicio" && e["sessao"] == s
        })
        .await;
    assert_eq!(ini["dados"]["origem"], "rotina", "{ini}");
    a.fim_de_turno(&s, ini["turno"].as_str().unwrap()).await;
    for (i, campo) in [None, Some(json!(true)), Some(json!("true"))]
        .into_iter()
        .enumerate()
    {
        let r = enviar_rotina(&mut a, &s, TEXTO_LEMBRETE, campo.clone()).await;
        assert_eq!(r["ok"], true, "campo {campo:?}: {r}");
        let item = r["resultado"]["item"].as_str().unwrap().to_owned();
        let ini = turno_do_item(&a, &s, &item).await;
        assert_eq!(ini["dados"]["origem"], "rotina", "{ini}");
        assert_eq!(a.agente_recebeu("session/prompt").len(), i + 2);
        ultimo_pedido_e_o_lembrete(&a);
    }
}

/// Com a conversa dormindo, que é como ela costuma estar na hora do lembrete: a rotina sem o
/// campo é recusada e a sessão segue dormindo; o lembrete entra, o agente sobe de novo, retoma
/// a sessão e recebe o pedido.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lembrete_proprio_acorda_a_sessao_dormindo() {
    let mut a = Ambiente::novo("lemb-dormindo").await;
    capacidades(&a, SEM_ROTINA_COM_A_MARCA);
    a.config_local(&config_dorme_logo());
    a.subir().await;
    let s = a.abrir(json!({})).await;
    dormir(&a, &s).await;
    let partidas = partidas_do_agente(&a);

    let r = enviar_rotina(&mut a, &s, "rotina com a sessão dormindo", None).await;
    recusada_como_rotina(&r, "rotina, sessão dormindo");
    let r = enviar_rotina(&mut a, &s, "rotina com texto no campo", Some(json!("true"))).await;
    recusada_como_rotina(&r, "campo em texto, sessão dormindo");
    assert_eq!(sessao_listada(&a, &s).await["estado"], "dormindo");
    assert_eq!(
        partidas_do_agente(&a),
        partidas,
        "recusa não acorda o agente"
    );

    let r = enviar_rotina(&mut a, &s, TEXTO_LEMBRETE, Some(json!(true))).await;
    assert_eq!(r["ok"], true, "o lembrete entra com a sessão dormindo: {r}");
    let item = r["resultado"]["item"].as_str().unwrap().to_owned();
    let ini = turno_do_item(&a, &s, &item).await;
    assert_eq!(ini["dados"]["origem"], "rotina", "{ini}");
    assert_eq!(
        partidas_do_agente(&a),
        partidas + 1,
        "o agente subiu de novo para atender o lembrete"
    );
    assert!(
        !a.agente_recebeu("session/resume").is_empty()
            || !a.agente_recebeu("session/load").is_empty(),
        "não retomou a sessão no agente"
    );
    assert_eq!(a.agente_recebeu("session/prompt").len(), 1);
    ultimo_pedido_e_o_lembrete(&a);
}

/// Com a conversa em `erro` (o agente caiu no meio de um turno): a rotina sem o campo é
/// recusada e não mexe na fila parada; o lembrete entra, reabre o agente (P-2) e vira turno.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lembrete_proprio_reabre_a_sessao_em_erro() {
    let mut a = Ambiente::novo("lemb-erro").await;
    capacidades(&a, SEM_ROTINA_COM_A_MARCA);
    a.roteiro(ROTEIRO_QUEDA);
    a.subir().await;
    let s = a.abrir(json!({})).await;
    let t1 = a.enviar(&s, "morra no meio").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::write(a.projeto.join("pode-morrer"), "").unwrap();
    a.evento(20 * S, "queda do agente", |e| {
        e["nome"] == "erro" && e["sessao"] == s && e["dados"]["codigo"] == "agente.morreu"
    })
    .await;
    assert_eq!(
        a.fim_de_turno(&s, &t1).await["dados"]["motivo"],
        "cancelado"
    );
    let antes = sessao_listada(&a, &s).await;
    assert_eq!(antes["estado"], "erro", "{antes}");
    assert_eq!(antes["fila"]["parada_por"], "queda", "{antes}");
    let partidas = partidas_do_agente(&a);

    let r = enviar_rotina(&mut a, &s, "rotina com a sessão em erro", None).await;
    recusada_como_rotina(&r, "rotina, sessão em erro");
    let depois = sessao_listada(&a, &s).await;
    assert_eq!(
        depois["estado"], "erro",
        "recusa não muda a sessão: {depois}"
    );
    assert_eq!(depois["fila"]["parada_por"], "queda", "{depois}");
    assert_eq!(
        partidas_do_agente(&a),
        partidas,
        "recusa não reabre o agente"
    );

    let r = enviar_rotina(&mut a, &s, TEXTO_LEMBRETE, Some(json!(true))).await;
    assert_eq!(r["ok"], true, "o lembrete entra com a sessão em erro: {r}");
    let item = r["resultado"]["item"].as_str().unwrap().to_owned();
    let ini = turno_do_item(&a, &s, &item).await;
    assert_eq!(ini["dados"]["origem"], "rotina", "{ini}");
    assert_eq!(
        partidas_do_agente(&a),
        partidas + 1,
        "o lembrete reabriu o agente"
    );
    ultimo_pedido_e_o_lembrete(&a);
    let fim = sessao_listada(&a, &s).await;
    assert_ne!(fim["estado"], "erro", "a sessão saiu do erro: {fim}");
    assert_ne!(fim["fila"]["parada"], true, "a fila voltou a andar: {fim}");
}
