//! Leo: "sem permissão" em todo agente. Agente sem esse modo no ACP ganha, pela tabela
//! (`modo_sem_permissao_pelo_motor`), um modo da classe `sem_permissao` que roda no modo base
//! do agente; o motor aprova sozinho todo pedido de permissão dessa sessão, sem fila para a
//! pessoa. Ao trocar para esse modo, o pedido que já esperava a pessoa também é aprovado.

mod banco;

use std::time::Duration;

use motor::sessao::REGRA_SEM_PERMISSAO;
use serde_json::{Value, json};

type Res = Result<(), Box<dyn std::error::Error>>;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn motor_aprova_sozinho_no_modo_sem_permissao_feito_pela_tabela() -> Res {
    let mut a = banco::Ambiente::novo("sem_perm_motor").await;

    // O agente falso anuncia ask/edits/yolo; a tabela só conhece `ask` e declara `livre`
    // (classe sem_permissao) como modo do motor sobre `ask`, como o antigravity sobre `default`.
    let tabela = format!(
        r#"versao_tabela = 1
[[agente]]
id = "falso"
nome = "Agente falso (teste #5814)"
fornecedor = "testes"
pacote = "local"
executavel = {exe:?}
versao_minima = "0.0.0"
versao_maxima_exclusiva = "1.0.0"
protocolo_acp = 1
[agente.credenciais]
tipos = ["chave_api"]
login_no_agente_permitido = false
chave_api_variavel = "CHAVE_FALSA"
pasta_config_variavel = "FALSO_CONFIG_DIR"
[agente.ambiente]
remover = ["CHAVE_FALSA"]
[agente.ambiente.fixar]
AGENTE_FALSO_ROTEIRO = {rot:?}
AGENTE_FALSO_REGISTRO = {reg:?}
[agente.sessao]
opcoes_meta = ""
opcoes_sem_modo_sem_permissao = {{}}
modo_sem_permissao_pelo_motor = {{ id = "livre", base = "ask", nome = "Sem permissão" }}
[agente.modos]
ask = "pergunta_sempre"
livre = "sem_permissao"
"#,
        exe = banco::agente_falso().display().to_string(),
        rot = a.roteiro.display().to_string(),
        reg = a.registro_agente.display().to_string(),
    );
    let arq_tabela = a.config.join("motor/agentes.toml");
    std::fs::write(&arq_tabela, tabela)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&arq_tabela, std::fs::Permissions::from_mode(0o600))?;
    }
    a.politica(&format!(
        r#"
pastas_permitidas = [{:?}]
agentes_permitidos = ["falso"]
modos_permitidos = ["pergunta_sempre", "sem_permissao"]
abrir_sem_limites_impostos = true
teto_sessoes_acordadas = 4
"#,
        a.projeto.display().to_string()
    ));
    a.roteiro(
        r#"modo_inicial = "ask"
[[passo]]
quando = "gravar um"
acoes = [ { tipo = "editar_arquivo", caminho = "um.txt", conteudo = "um\n" }, { tipo = "texto", pedacos = 1 } ]
[[passo]]
quando = "gravar dois"
acoes = [ { tipo = "editar_arquivo", caminho = "dois.txt", conteudo = "dois\n" }, { tipo = "texto", pedacos = 1 } ]
"#,
    );
    a.subir().await;

    let sessao = a
        .abrir(json!({ "modo": { "classe": "sem_permissao" } }))
        .await;
    let um = a.projeto.join("um.txt");
    let dois = a.projeto.join("dois.txt");

    // 1) No modo do motor, o pedido de edição é aprovado pelo motor, sem esperar a pessoa.
    let r = a.enviar(&sessao, "gravar um").await;
    let turno = r["turno"].as_str().ok_or("turno 1 ausente")?.to_owned();
    let fim = a.fim_de_turno(&sessao, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "fim");
    assert_eq!(std::fs::read_to_string(&um)?, "um\n");
    let evs = a.eventos_de(&sessao);
    let enc = evs
        .iter()
        .find(|e| e["nome"] == "permissao.encerrada" && e["dados"]["regra"] == REGRA_SEM_PERMISSAO)
        .ok_or("esperado permissao.encerrada aprovada pelo motor")?;
    assert_eq!(enc["dados"]["quem"], "motor");
    assert_eq!(enc["dados"]["motivo"], "respondida");
    assert_eq!(enc["dados"]["tipo_opcao"], "permitir_uma_vez");
    assert!(
        !evs.iter()
            .any(|e| e["nome"] == "sessao.estado" && e["dados"]["estado"] == "esperando_permissao"),
        "no modo sem permissão a sessão não espera a pessoa"
    );
    // O modo `livre` nunca vai ao agente: para ele a sessão segue em `ask`.
    let registro = std::fs::read_to_string(&a.registro_agente).unwrap_or_default();
    assert!(
        !registro.contains("\"livre\""),
        "o id do modo do motor não pode ir ao agente: {registro}"
    );

    // 2) Em pergunta_sempre, o pedido espera a pessoa.
    let r = a
        .cmd(
            "sessao.definir",
            json!({ "sessao": sessao, "modo": { "classe": "pergunta_sempre" } }),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    let r = a.enviar(&sessao, "gravar dois").await;
    let turno = r["turno"].as_str().ok_or("turno 2 ausente")?.to_owned();
    let pedida = a
        .evento(Duration::from_secs(10), "pedido do turno 2", |e| {
            e["nome"] == "permissao.pedida" && e["sessao"] == sessao && e["dados"]["turno"] == turno
        })
        .await;
    let pedido = pedida["dados"]["pedido"]
        .as_str()
        .ok_or("pedido ausente")?
        .to_owned();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let encerrado = |evs: &[Value]| {
        evs.iter()
            .find(|e| e["nome"] == "permissao.encerrada" && e["dados"]["pedido"] == pedido)
            .cloned()
    };
    assert!(
        encerrado(&a.eventos_de(&sessao)).is_none(),
        "em pergunta_sempre o motor não aprova sozinho"
    );
    assert!(!dois.exists(), "nada gravado sem aprovação");

    // 3) Trocar para sem permissão aprova o pedido que esperava a pessoa.
    let r = a
        .cmd(
            "sessao.definir",
            json!({ "sessao": sessao, "modo": { "classe": "sem_permissao" } }),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["modo"]["id"], "livre", "{r}");
    let fim = a.fim_de_turno(&sessao, &turno).await;
    assert_eq!(fim["dados"]["motivo"], "fim");
    assert_eq!(std::fs::read_to_string(&dois)?, "dois\n");
    let enc = encerrado(&a.eventos_de(&sessao)).ok_or("pedido 2 não foi encerrado")?;
    assert_eq!(enc["dados"]["quem"], "motor");
    assert_eq!(enc["dados"]["motivo"], "respondida");
    Ok(())
}
