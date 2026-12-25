#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_fundacao::esquema::{ConjuntoBancos, abrir_conjunto_bancos};
use nucleo_regras::conclusao::{
    AvisoSino, ContextoConferir, ConversaConclusao, FutConclusao, OpcoesConclusao, OrigemConclusao,
    PortaSino, avaliar_turno_sem_resumo, calcular_conferir_em, notificar_conclusao_se_elegivel,
    pendencia_para_esperar_no_atualizar, rebaixar_pendencia_no_turno_fim,
};
use nucleo_regras::fluxo::{
    ContextoEsperaPorTi, ConversaDados, TrocaDados, avaliar_reabertura_conversa, aviso_do_modo,
    calcular_estado_delegado, espera_por_ti, modos_da_permissao, permissao_de, trecho_do_pedido,
};
use nucleo_regras::regras::{
    AreaDefinicao, CasoDuvidaRotina, ConfigRegras, DecisaoRoteadorPayload, EntradaAtualizarChat,
    EntradaConferirModo, EntradaConfig, EntradaCriarItem, EntradaDecisao, EntradaDuvidasRotina,
    EntradaLigarNascida, EntradaReciboDuvida, EntradaResponderDuvida, OpcoesEstado,
    ResultadoEntregaItem, ServicoRegras,
};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

const BASE_T: i64 = 1_800_000_000_000;
const MIN: i64 = 60_000;

struct SinoMemoria {
    avisos: Arc<Mutex<Vec<AvisoSino>>>,
}

impl SinoMemoria {
    fn novo() -> (Arc<Self>, Arc<Mutex<Vec<AvisoSino>>>) {
        let avisos = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(Self {
                avisos: Arc::clone(&avisos),
            }),
            avisos,
        )
    }
}

impl PortaSino for SinoMemoria {
    fn avisar<'a>(&'a self, aviso: AvisoSino) -> FutConclusao<'a, ()> {
        let lista = Arc::clone(&self.avisos);
        Box::pin(async move {
            if let Ok(mut g) = lista.lock() {
                g.push(aviso);
            }
        })
    }
}

fn pessoa_tela(email: &str, nome: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: nome.to_owned(),
        usuario: nome.to_ascii_lowercase(),
        via: "tela".to_owned(),
        eh_ponte: false,
    }
}

fn pessoa_chat(email: &str, nome: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: nome.to_owned(),
        usuario: nome.to_ascii_lowercase(),
        via: "chat".to_owned(),
        eh_ponte: false,
    }
}

fn pessoa_servidor(email: &str, nome: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: nome.to_owned(),
        usuario: nome.to_ascii_lowercase(),
        via: "servidor".to_owned(),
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
        pasta_agente: PathBuf::from("/tmp/orq-regras-teste-agente"),
        opcoes_conta_json: None,
    }
}

async fn criar_servico(
    sino: Option<Arc<dyn PortaSino>>,
) -> (tempfile::TempDir, ConjuntoBancos, ServicoRegras) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bancos = abrir_conjunto_bancos(tmp.path())
        .await
        .expect("abrir conjunto bancos");
    let svc = ServicoRegras::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        cfg_teste(),
        sino,
    );
    (tmp, bancos, svc)
}

fn caminho_oraculos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("oraculos")
        .join("regras.cases.jsonl")
}

fn conv_padrao(id: i64, email: &str) -> ConversaDados {
    ConversaDados {
        id,
        email: email.to_owned(),
        agente: "claude".to_owned(),
        sessao: Some(format!("11111111-{id:04}-4111-8111-111111111111")),
        titulo: format!("Conv {id}"),
        area: "geral".to_owned(),
        area_trabalho: "trabalho".to_owned(),
        situacao: "trabalhando".to_owned(),
        estado: "ativa".to_owned(),
        orquestrada: true,
        cwd: "/tmp/trabalho".to_owned(),
        ultima_atividade: Some(BASE_T - 5_000),
        criado_em: BASE_T - 60_000,
        atualizado_em: BASE_T - 5_000,
        ..Default::default()
    }
}

fn json_para_conv_conclusao(v: &Value) -> ConversaConclusao {
    ConversaConclusao {
        id: v["id"].as_i64().unwrap_or(0),
        email: v["email"].as_str().unwrap_or("").to_owned(),
        agente: v["agente"].as_str().unwrap_or("claude").to_owned(),
        titulo: v["titulo"].as_str().unwrap_or("").to_owned(),
        area: v["area"].as_str().unwrap_or("").to_owned(),
        resumo: v["resumo"].as_str().unwrap_or("").to_owned(),
        resumo_em: v["resumoEm"].as_i64(),
        situacao: v["situacao"].as_str().unwrap_or("").to_owned(),
        situacao_em: v["situacaoEm"].as_i64(),
        situacao_de: v["situacaoDe"].as_str().unwrap_or("").to_owned(),
        espera: v["espera"].as_str().unwrap_or("").to_owned(),
        estado: v["estado"].as_str().unwrap_or("ativa").to_owned(),
        orquestrada: v["orquestrada"].as_bool().unwrap_or(false),
        inicio: v["inicio"].as_str().unwrap_or("").to_owned(),
        visto_em: v["vistoEm"].as_i64(),
        parou_em: v["parouEm"].as_i64(),
        pessoa_em: v["pessoaEm"].as_i64(),
        pede_subir: v["pedeSubir"].as_str().unwrap_or("").to_owned(),
        limite: v["limite"].as_str().unwrap_or("").to_owned(),
        rodando: v["rodando"].as_i64().unwrap_or(0),
        mae_id: v["maeId"].as_i64(),
        funcionario_id: v["funcionarioId"].as_i64(),
        sem_resumo_em: v["semResumoEm"].as_i64(),
    }
}

fn json_para_troca(v: &Value) -> TrocaDados {
    TrocaDados {
        id: v["id"].as_i64().unwrap_or(0),
        email: v["email"].as_str().unwrap_or("").to_owned(),
        tipo: v["tipo"].as_str().unwrap_or("").to_owned(),
        origem_conversa_id: v["origemConversaId"].as_i64(),
        origem_funcionario_id: v["origemFuncionarioId"].as_i64(),
        destino_funcionario_id: v["destinoFuncionarioId"].as_i64().unwrap_or(0),
        destino_conversa_id: v["destinoConversaId"].as_i64(),
        assunto: v["assunto"].as_str().unwrap_or("").to_owned(),
        estado: v["estado"].as_str().unwrap_or("").to_owned(),
        parecer: v["parecer"].as_str().unwrap_or("").to_owned(),
        resposta: v["respostaPrefixo"].as_str().unwrap_or("").to_owned(),
        criado_em: v["criadoEm"].as_i64().unwrap_or(0),
        atualizado_em: v["atualizadoEm"].as_i64().unwrap_or(0),
        fim_em: v["fimEm"].as_i64(),
        entrega_id: None,
        fila_dados: String::new(),
    }
}

fn json_para_conv_dados(v: &Value) -> ConversaDados {
    ConversaDados {
        id: v["id"].as_i64().unwrap_or(0),
        email: v["email"].as_str().unwrap_or("").to_owned(),
        agente: v["agente"].as_str().unwrap_or("claude").to_owned(),
        sessao: v["sessao"].as_str().map(str::to_owned),
        titulo: v["titulo"].as_str().unwrap_or("").to_owned(),
        area: v["area"].as_str().unwrap_or("").to_owned(),
        area_trabalho: v["areaTrabalho"].as_str().unwrap_or("trabalho").to_owned(),
        resumo: v["resumo"].as_str().unwrap_or("").to_owned(),
        resumo_em: v["resumoEm"].as_i64(),
        situacao: v["situacao"].as_str().unwrap_or("").to_owned(),
        situacao_em: v["situacaoEm"].as_i64(),
        situacao_de: v["situacaoDe"].as_str().unwrap_or("").to_owned(),
        espera: v["espera"].as_str().unwrap_or("").to_owned(),
        estado: v["estado"].as_str().unwrap_or("ativa").to_owned(),
        orquestrada: v["orquestrada"].as_bool().unwrap_or(true),
        cwd: v["cwd"].as_str().unwrap_or("/tmp").to_owned(),
        inicio: v["inicio"].as_str().unwrap_or("").to_owned(),
        ultima_atividade: v["ultimaAtividade"].as_i64(),
        criado_em: v["criadoEm"].as_i64().unwrap_or(0),
        atualizado_em: v["atualizadoEm"].as_i64().unwrap_or(0),
        item_origem: v["itemOrigem"].as_i64(),
        visto_em: v["vistoEm"].as_i64(),
        parou_em: v["parouEm"].as_i64(),
        pessoa_em: v["pessoaEm"].as_i64(),
        pede_subir: v["pedeSubir"].as_str().unwrap_or("").to_owned(),
        limite: v["limite"].as_str().unwrap_or("").to_owned(),
        rodando: v["rodando"].as_i64().unwrap_or(0),
        escopo: v["escopo"].as_str().unwrap_or("").to_owned(),
        mae_id: v["maeId"].as_i64(),
        funcionario_id: v["funcionarioId"].as_i64(),
        startup_id: v["startupId"].as_i64(),
        sem_resumo_em: v["semResumoEm"].as_i64(),
        sessoes_antes: v["sessoesAntes"].as_str().unwrap_or("").to_owned(),
        ..Default::default()
    }
}

async fn inserir_conversa_sql(
    nucleo: &SqlitePool,
    email: &str,
    sessao: Option<&str>,
    titulo: &str,
    situacao: &str,
    t: i64,
) -> i64 {
    let row = sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', ?, ?, 'geral', 'trabalho', 'ativa', 1, ?, ?, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(titulo)
    .bind(situacao)
    .bind(t)
    .bind(t)
    .bind(t)
    .fetch_one(nucleo)
    .await
    .expect("inserir conversa");
    row.try_get::<i64, _>("id").expect("id")
}

async fn carregar_conv_conclusao(nucleo: &SqlitePool, id: i64) -> ConversaConclusao {
    let r = sqlx::query(
        "SELECT id, email, agente, titulo, area, resumo, resumo_em, situacao, \
         situacao_em, situacao_de, espera, estado, orquestrada, inicio, visto_em, parou_em, \
         pessoa_em, pede_subir, limite, rodando, mae_id, funcionario_id, sem_resumo_em \
         FROM conversas WHERE id = ?",
    )
    .bind(id)
    .fetch_one(nucleo)
    .await
    .expect("ler conversa");
    ConversaConclusao {
        id: r.try_get("id").expect("id"),
        email: r.try_get("email").expect("email"),
        agente: r.try_get("agente").expect("agente"),
        titulo: r.try_get("titulo").expect("titulo"),
        area: r.try_get("area").expect("area"),
        resumo: r.try_get("resumo").expect("resumo"),
        resumo_em: r.try_get("resumo_em").expect("resumo_em"),
        situacao: r.try_get("situacao").expect("situacao"),
        situacao_em: r.try_get("situacao_em").expect("situacao_em"),
        situacao_de: r.try_get("situacao_de").expect("situacao_de"),
        espera: r.try_get("espera").expect("espera"),
        estado: r.try_get("estado").expect("estado"),
        orquestrada: r.try_get::<i64, _>("orquestrada").expect("orq") != 0,
        inicio: r.try_get("inicio").expect("inicio"),
        visto_em: r.try_get("visto_em").expect("visto_em"),
        parou_em: r.try_get("parou_em").expect("parou_em"),
        pessoa_em: r.try_get("pessoa_em").expect("pessoa_em"),
        pede_subir: r.try_get("pede_subir").expect("pede_subir"),
        limite: r.try_get("limite").expect("limite"),
        rodando: r.try_get("rodando").expect("rodando"),
        mae_id: r.try_get("mae_id").expect("mae_id"),
        funcionario_id: r.try_get("funcionario_id").expect("funcionario_id"),
        sem_resumo_em: r.try_get("sem_resumo_em").expect("sem_resumo_em"),
    }
}

// ── 1. Replay integral dos 89 oráculos TS de `oraculos/regras.cases.jsonl` ──────────────────────

#[tokio::test]
async fn replay_89_oraculos_ts_onda9() {
    let raw = std::fs::read_to_string(caminho_oraculos()).expect("ler oraculos/regras.cases.jsonl");
    let casos: Vec<Value> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parsear caso jsonl"))
        .collect();
    assert_eq!(
        casos.len(),
        89,
        "esperados exatamente 89 oraculos da Onda 9"
    );

    let mut contados: HashMap<String, usize> = HashMap::new();

    let (_tmp, bancos, svc) = criar_servico(None).await;
    let nucleo = &bancos.nucleo.pool;
    let eu = pessoa_tela("ana@exemplo.com", "Ana");
    svc.tocar_pessoa(&eu, BASE_T).await.expect("tocar pessoa");
    let func_col_id: i64 = sqlx::query(
        "INSERT INTO funcionarios (slug, nome, cargo, ativo, criado_em, atualizado_em) \
         VALUES ('eng-col', 'Eng Col', 'Eng', 1, ?, ?) RETURNING id",
    )
    .bind(BASE_T)
    .bind(BASE_T)
    .fetch_one(nucleo)
    .await
    .expect("inserir func")
    .try_get("id")
    .expect("id");

    let mut fluxo_casos: Vec<(String, i64, Value)> = Vec::new();
    let mut seq = 0i64;

    for caso in &casos {
        let fn_nome = caso["fn"].as_str().expect("fn").to_owned();
        *contados.entry(fn_nome.clone()).or_insert(0) += 1;
        let inp = &caso["input"];
        let exp = &caso["expected"];

        match fn_nome.as_str() {
            "trechoDoPedido" => {
                let texto = inp["texto"].as_str().expect("texto");
                let n = inp["n"].as_u64().expect("n") as usize;
                let obtido = trecho_do_pedido(texto, n);
                assert_eq!(obtido, exp.as_str().expect("exp"), "trechoDoPedido {inp}");
            }
            "permissaoDe" => {
                let v = inp["v"].as_str();
                let obtido = permissao_de(v);
                assert_eq!(obtido, exp.as_str().expect("exp"), "permissaoDe {inp}");
            }
            "modosDaPermissao" => {
                let v = inp["v"].as_str();
                let obtido = modos_da_permissao(v);
                let esperado: Vec<String> = exp
                    .as_array()
                    .expect("arr")
                    .iter()
                    .map(|x| x.as_str().expect("s").to_owned())
                    .collect();
                assert_eq!(obtido, esperado, "modosDaPermissao {inp}");
            }
            "avisoDoModo" => {
                let perm = inp["perm"].as_str();
                let agente = inp["agente"].as_str().expect("agente");
                let nasceu = inp["nasceu"].as_str();
                let existente = inp["existente"].as_bool().expect("existente");
                let modos = modos_da_permissao(perm);
                let aviso = aviso_do_modo(&modos, agente, nasceu, existente);
                let low = aviso.to_ascii_lowercase();
                assert_eq!(
                    !aviso.is_empty(),
                    exp["temAviso"].as_bool().expect("b"),
                    "avisoDoModo {inp}"
                );
                assert_eq!(
                    low.contains("antes da atualização"),
                    exp["temAntesAtualizacao"].as_bool().expect("b"),
                    "avisoDoModo antes {inp} => {aviso}"
                );
                assert_eq!(
                    low.contains("sem perguntar"),
                    exp["temSemPerguntar"].as_bool().expect("b"),
                    "avisoDoModo sem_perguntar {inp} => {aviso}"
                );
                assert_eq!(
                    low.contains("não foi aplicado") || low.contains("nao foi aplicado"),
                    exp["temNaoAplicado"].as_bool().expect("b"),
                    "avisoDoModo nao_aplicou {inp} => {aviso}"
                );
            }
            "calcularConferirEm" => {
                let c = json_para_conv_conclusao(&inp["c"]);
                let cx = &inp["ctx"];
                let mut av_map = HashMap::new();
                if let Some(arr) = cx["avisoConcluidaEm"].as_array() {
                    for par in arr {
                        let k = par[0].as_i64().expect("k");
                        let v = par[1].as_i64().expect("v");
                        av_map.insert(k, v);
                    }
                }
                let ctx = ContextoConferir {
                    email_pessoa: cx["emailPessoa"].as_str().expect("email"),
                    aviso_concluida_em: &av_map,
                    eh_release: cx["ehRelease"].as_bool().expect("b"),
                    espera_por_ti: cx["esperaPorTi"].as_bool().expect("b"),
                    na_subida: cx["naSubida"].as_bool().expect("b"),
                    com_duvida: cx["comDuvida"].as_bool().expect("b"),
                    indo: cx["indo"].as_bool().expect("b"),
                };
                let obtido = calcular_conferir_em(&c, &ctx);
                assert_eq!(obtido, exp.as_i64(), "calcularConferirEm {}", inp["nome"]);
            }
            "calcularEstadoDelegado" => {
                let tr = json_para_troca(&inp["tr"]);
                let cd = if inp["cd"].is_null() {
                    None
                } else {
                    Some(json_para_conv_dados(&inp["cd"]))
                };
                let tem_filho = inp["temFilho"].as_bool().expect("temFilho");
                let agora = inp["agora"].as_i64().expect("agora");
                let obtido = calcular_estado_delegado(Some(&tr), cd.as_ref(), agora, tem_filho);
                let obtido_str = serde_json::to_value(obtido).expect("ser");
                assert_eq!(
                    obtido_str.as_str().expect("str"),
                    exp.as_str().expect("exp"),
                    "calcularEstadoDelegado {}",
                    inp["nome"]
                );
            }
            "montarFluxoItem" => {
                seq += 1;
                let nome = inp["nome"].as_str().expect("nome").to_owned();
                let conv_extra = &inp["convExtra"];
                let item_extra = &inp["itemExtra"];
                let extras = &inp["extras"];

                let mut conv_id: Option<i64> = None;
                if !conv_extra.is_null() {
                    let sessao = format!("11111111-{seq:04}-4111-8111-111111111111");
                    let situacao = conv_extra["situacao"].as_str().unwrap_or("trabalhando");
                    let situacao_em = conv_extra["situacaoEm"].as_i64();
                    let situacao_de = conv_extra["situacaoDe"].as_str().unwrap_or("");
                    let espera = conv_extra["espera"].as_str().unwrap_or("");
                    let ultima_atividade = conv_extra["ultimaAtividade"]
                        .as_i64()
                        .unwrap_or(BASE_T - 50 * MIN);
                    let parou_em = conv_extra["parouEm"].as_i64();
                    let limite = conv_extra["limite"].as_str().unwrap_or("");

                    let cid: i64 = sqlx::query(
                        "INSERT INTO conversas (email, agente, sessao, titulo, estado, orquestrada, \
                         area_trabalho, situacao, situacao_em, situacao_de, espera, ultima_atividade, \
                         parou_em, limite, criado_em, atualizado_em) \
                         VALUES (?, 'claude', ?, ?, 'ativa', 1, 'trabalho', ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                         RETURNING id",
                    )
                    .bind(&eu.email)
                    .bind(&sessao)
                    .bind(format!("C {nome}"))
                    .bind(situacao)
                    .bind(situacao_em)
                    .bind(situacao_de)
                    .bind(espera)
                    .bind(ultima_atividade)
                    .bind(parou_em)
                    .bind(limite)
                    .bind(BASE_T - 51 * MIN)
                    .bind(BASE_T - 50 * MIN)
                    .fetch_one(nucleo)
                    .await
                    .expect("inserir conv cenario")
                    .try_get("id")
                    .expect("id");
                    conv_id = Some(cid);
                }

                let estado_it = item_extra["estado"].as_str().unwrap_or("entregue");
                let erro_it = item_extra["erro"].as_str().unwrap_or("");
                let destino_it = if item_extra.get("destino").is_some() {
                    item_extra["destino"].as_str()
                } else {
                    Some("nova")
                };
                let conv_it = if item_extra.get("conversaId").is_some() {
                    item_extra["conversaId"].as_i64()
                } else {
                    conv_id
                };
                let criado_it = item_extra["criadoEm"].as_i64().unwrap_or(BASE_T - 51 * MIN);
                let decidido_it = if item_extra.get("decididoEm").is_some() {
                    item_extra["decididoEm"].as_i64()
                } else {
                    Some(BASE_T - 51 * MIN + 1000)
                };
                let entregue_it = if item_extra.get("entregueEm").is_some() {
                    item_extra["entregueEm"].as_i64()
                } else {
                    Some(BASE_T - 50 * MIN)
                };

                let it_id: i64 = sqlx::query(
                    "INSERT INTO itens (email, texto, area_trabalho, estado, erro, destino, \
                     conversa_id, criado_em, decidido_em, entregue_em) \
                     VALUES (?, ?, 'trabalho', ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                )
                .bind(&eu.email)
                .bind(format!("Pedido {nome}"))
                .bind(estado_it)
                .bind(erro_it)
                .bind(destino_it)
                .bind(conv_it)
                .bind(criado_it)
                .bind(decidido_it)
                .bind(entregue_it)
                .fetch_one(nucleo)
                .await
                .expect("inserir item cenario")
                .try_get("id")
                .expect("id");

                if let Some(cid) = conv_id {
                    if let Some(ent) = extras.get("entrega").filter(|v| !v.is_null()) {
                        let est_e = ent["estado"].as_str().unwrap_or("pronta");
                        let rev_e = ent["revisaoEstado"].as_str().unwrap_or("");
                        let mand_e = ent["mandadaEm"].as_i64();
                        sqlx::query(
                            "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, \
                             muda, alvo, estado, revisao_estado, mandada_em, criado_em, atualizado_em) \
                             VALUES (?, ?, 'app', 'app', 'fix/a', ?, 'x', 'x', ?, ?, ?, ?, ?)",
                        )
                        .bind(&eu.email)
                        .bind(cid)
                        .bind("a".repeat(40))
                        .bind(est_e)
                        .bind(rev_e)
                        .bind(mand_e)
                        .bind(BASE_T - 40 * MIN)
                        .bind(BASE_T - 30 * MIN)
                        .execute(nucleo)
                        .await
                        .expect("inserir entrega");
                    }
                    if extras.get("duvida").is_some_and(|v| !v.is_null()) {
                        sqlx::query(
                            "INSERT INTO duvidas (email, conversa_id, pergunta, estado, criado_em) \
                             VALUES (?, ?, 'Confirma?', 'aberta', ?)",
                        )
                        .bind(&eu.email)
                        .bind(cid)
                        .bind(BASE_T - 40 * MIN)
                        .execute(nucleo)
                        .await
                        .expect("inserir duvida");
                    }
                    if extras.get("troca").is_some_and(|v| !v.is_null()) {
                        sqlx::query(
                            "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
                             assunto, mensagem, estado, criado_em, atualizado_em) \
                             VALUES (?, 'consulta', ?, ?, 'Checar', 'oi', 'entregue', ?, ?)",
                        )
                        .bind(&eu.email)
                        .bind(cid)
                        .bind(func_col_id)
                        .bind(BASE_T - 5 * MIN)
                        .bind(BASE_T - 3 * MIN)
                        .execute(nucleo)
                        .await
                        .expect("inserir troca");
                    }
                    if extras.get("retomada").is_some_and(|v| !v.is_null()) {
                        sqlx::query(
                            "INSERT INTO retomadas (email, item_id, conversa_id, motivo, estado, \
                             tentativas, max_tentativas, ultimo_erro, ultima_tentativa_em, criado_em, atualizado_em) \
                             VALUES (?, ?, ?, 'sem_sinal', 'esgotada', 2, 2, 'Parou', ?, ?, ?)",
                        )
                        .bind(&eu.email)
                        .bind(it_id)
                        .bind(cid)
                        .bind(BASE_T - 5 * MIN)
                        .bind(BASE_T - 60 * MIN)
                        .bind(BASE_T - 5 * MIN)
                        .execute(nucleo)
                        .await
                        .expect("inserir retomada");
                    }
                    if extras["proxItem"].as_bool().unwrap_or(false) {
                        sqlx::query(
                            "INSERT INTO itens (email, texto, area_trabalho, estado, destino, \
                             conversa_id, criado_em, decidido_em, entregue_em) \
                             VALUES (?, ?, 'trabalho', 'entregue', 'existente', ?, ?, ?, ?)",
                        )
                        .bind(&eu.email)
                        .bind(format!("Prox {nome}"))
                        .bind(cid)
                        .bind(BASE_T - 10 * MIN)
                        .bind(BASE_T - 10 * MIN)
                        .bind(BASE_T - 10 * MIN)
                        .execute(nucleo)
                        .await
                        .expect("inserir proxItem");
                    }
                }
                fluxo_casos.push((nome, it_id, exp.clone()));
            }
            outro => panic!("fn desconhecida no jsonl: {outro}"),
        }
    }

    let estado = svc
        .estado(&eu, &OpcoesEstado::default(), BASE_T)
        .await
        .expect("estado()");
    for (nome, it_id, exp) in fluxo_casos {
        let row = estado
            .itens
            .iter()
            .find(|x| x.id == it_id)
            .unwrap_or_else(|| panic!("item {nome} ({it_id}) ausente em estado()"));
        assert_eq!(
            row.fluxo.fase,
            exp["fase"].as_str().expect("fase"),
            "{nome}: fase"
        );
        assert_eq!(
            row.fluxo.adiado,
            exp["adiado"].as_bool().expect("adiado"),
            "{nome}: adiado"
        );
        assert_eq!(
            row.fluxo.motivo_parou,
            exp["motivoParou"].as_str().expect("motivoParou"),
            "{nome}: motivoParou"
        );
        assert_eq!(
            row.fluxo.problema,
            exp["problema"].as_bool().expect("problema"),
            "{nome}: problema"
        );
        assert_eq!(
            row.fluxo.entregando_travado,
            exp["entregandoTravado"]
                .as_bool()
                .expect("entregandoTravado"),
            "{nome}: entregandoTravado"
        );
        let ult = row.fluxo.etapas.last();
        assert_eq!(
            ult.map(|e| e.estado.as_str()),
            exp["ultimaEtapaEstado"].as_str(),
            "{nome}: ultimaEtapaEstado"
        );
        assert_eq!(
            ult.map(|e| e.rotulo.as_str()),
            exp["ultimaEtapaRotulo"].as_str(),
            "{nome}: ultimaEtapaRotulo"
        );
    }

    assert_eq!(contados.get("trechoDoPedido").copied(), Some(6));
    assert_eq!(contados.get("permissaoDe").copied(), Some(8));
    assert_eq!(contados.get("modosDaPermissao").copied(), Some(8));
    assert_eq!(contados.get("avisoDoModo").copied(), Some(11));
    assert_eq!(contados.get("calcularConferirEm").copied(), Some(18));
    assert_eq!(contados.get("calcularEstadoDelegado").copied(), Some(14));
    assert_eq!(contados.get("montarFluxoItem").copied(), Some(24));
}

// ── 2. Cobertura comportamental de `conclusao.test.ts` (10 cenários) ────────────────────────────

#[tokio::test]
async fn conclusao_atualizar_sino_idempotente_visto_e_reabertura() {
    let (sino, avisos) = SinoMemoria::novo();
    let (_tmp, bancos, svc) = criar_servico(Some(sino.clone())).await;
    let nucleo = &bancos.nucleo.pool;
    let eventos = &bancos.eventos.pool;
    let eu = pessoa_tela("ana@exemplo.com", "Ana");
    let chat = pessoa_chat("ana@exemplo.com", "Ana");
    svc.tocar_pessoa(&eu, BASE_T).await.expect("pessoa");

    let sessao = "11111111-1111-4111-8111-111111111111";
    let cid = inserir_conversa_sql(
        nucleo,
        &eu.email,
        Some(sessao),
        "Tabela de precos",
        "trabalhando",
        BASE_T - 10 * MIN,
    )
    .await;
    sqlx::query(
        "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, \
         origem, autoridade, criado_em, decidido_em, entregue_em) \
         VALUES (?, 'Gera a tabela', 'trabalho', 'entregue', 'nova', ?, 'manual', 'pessoa', ?, ?, ?)",
    )
    .bind(&eu.email)
    .bind(cid)
    .bind(BASE_T - 10 * MIN)
    .bind(BASE_T - 10 * MIN)
    .bind(BASE_T - 9 * MIN)
    .execute(nucleo)
    .await
    .expect("item");

    // 1) atualizar_pelo_chat com concluida dispara sino nao-grave e aparece em conferir
    let upd = svc
        .atualizar_pelo_chat(
            &chat,
            sessao,
            &EntradaAtualizarChat {
                resumo: "Planilha fechada e conferida.".to_owned(),
                situacao: "concluida".to_owned(),
                espera: None,
                area: None,
                item: None,
            },
            BASE_T,
        )
        .await
        .expect("atualizar");
    assert_eq!(upd.situacao, "concluida");
    assert!(!upd.convertida_de_concluida);
    {
        let g = avisos.lock().expect("lock");
        assert_eq!(g.len(), 1);
        assert!(!g[0].grave);
        assert_eq!(g[0].caminho, "/por-ti/entregaveis");
    }

    let est1 = svc
        .estado(&eu, &OpcoesEstado::default(), BASE_T + 1_000)
        .await
        .expect("estado");
    let c1 = est1.conversas.iter().find(|c| c.id == cid).expect("conv");
    assert!(c1.conferir_em.is_some());

    // 2) Segunda chamada no mesmo gatilho e idempotente (nao duplica sino)
    let _ = svc
        .atualizar_pelo_chat(
            &chat,
            sessao,
            &EntradaAtualizarChat {
                resumo: "Planilha fechada e conferida novamente.".to_owned(),
                situacao: "concluida".to_owned(),
                espera: None,
                area: None,
                item: None,
            },
            BASE_T + 5_000,
        )
        .await
        .expect("atualizar 2");
    assert_eq!(avisos.lock().expect("lock").len(), 1);

    // 3) marcar_conversas_vistas tira da lista de conferir
    let vistas = svc
        .marcar_conversas_vistas(&eu, &[cid], BASE_T + 10_000)
        .await
        .expect("vistas");
    assert_eq!(vistas, 1);
    let est2 = svc
        .estado(&eu, &OpcoesEstado::default(), BASE_T + 11_000)
        .await
        .expect("estado 2");
    let c2 = est2.conversas.iter().find(|c| c.id == cid).expect("conv");
    assert!(c2.conferir_em.is_none());

    // 4) Novo pedido manual na mesma conversa reabre ciclo de notificacao
    sqlx::query(
        "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, \
         origem, autoridade, criado_em, decidido_em, entregue_em) \
         VALUES (?, 'Adiciona coluna extra', 'trabalho', 'entregue', 'existente', ?, 'manual', 'pessoa', ?, ?, ?)",
    )
    .bind(&eu.email)
    .bind(cid)
    .bind(BASE_T + 20_000)
    .bind(BASE_T + 20_000)
    .bind(BASE_T + 21_000)
    .execute(nucleo)
    .await
    .expect("item 2");

    let conv_rec = carregar_conv_conclusao(nucleo, cid).await;
    let av3 = notificar_conclusao_se_elegivel(
        nucleo,
        eventos,
        sino.as_ref(),
        &conv_rec,
        &OpcoesConclusao {
            via: "chat".to_owned(),
            origem: OrigemConclusao::Atualizar,
            resumo: Some("Coluna extra pronta.".to_owned()),
            texto_final: None,
        },
        BASE_T + 30_000,
    )
    .await
    .expect("notificar 3");
    assert!(av3);
    assert_eq!(avisos.lock().expect("lock").len(), 2);
}

#[tokio::test]
async fn conclusao_turno_fim_fallback_filtros_ruido_e_pendencia() {
    let (sino, avisos) = SinoMemoria::novo();
    let (_tmp, bancos, svc) = criar_servico(Some(sino.clone())).await;
    let nucleo = &bancos.nucleo.pool;
    let eventos = &bancos.eventos.pool;
    let eu = pessoa_tela("ana@exemplo.com", "Ana");
    svc.tocar_pessoa(&eu, BASE_T).await.expect("pessoa");

    // A) Fallback turno_fim: texto >= 20 chars sem pergunta avisa; pergunta ou curto nao avisa
    let cid = inserir_conversa_sql(
        nucleo,
        &eu.email,
        Some("22222222-1111-4111-8111-111111111111"),
        "Relatorio mensal",
        "",
        BASE_T - 5 * MIN,
    )
    .await;
    sqlx::query(
        "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, \
         origem, autoridade, criado_em, decidido_em, entregue_em) \
         VALUES (?, 'Faz relatorio', 'trabalho', 'entregue', 'nova', ?, 'manual', 'pessoa', ?, ?, ?)",
    )
    .bind(&eu.email)
    .bind(cid)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 4 * MIN)
    .execute(nucleo)
    .await
    .expect("item");

    let c = carregar_conv_conclusao(nucleo, cid).await;
    assert!(
        !notificar_conclusao_se_elegivel(
            nucleo,
            eventos,
            sino.as_ref(),
            &c,
            &OpcoesConclusao {
                via: "servidor".to_owned(),
                origem: OrigemConclusao::TurnoFim,
                resumo: None,
                texto_final: Some("Pronto.".to_owned()),
            },
            BASE_T,
        )
        .await
        .expect("curto")
    );
    assert!(
        !notificar_conclusao_se_elegivel(
            nucleo,
            eventos,
            sino.as_ref(),
            &c,
            &OpcoesConclusao {
                via: "servidor".to_owned(),
                origem: OrigemConclusao::TurnoFim,
                resumo: None,
                texto_final: Some(
                    "Terminei a primeira parte. Quer que eu continue para o proximo mes?"
                        .to_owned()
                ),
            },
            BASE_T + 1_000,
        )
        .await
        .expect("pergunta")
    );
    assert!(
        notificar_conclusao_se_elegivel(
            nucleo,
            eventos,
            sino.as_ref(),
            &c,
            &OpcoesConclusao {
                via: "servidor".to_owned(),
                origem: OrigemConclusao::TurnoFim,
                resumo: None,
                texto_final: Some(
                    "Relatorio mensal consolidado e salvo na pasta de entregas.".to_owned()
                ),
            },
            BASE_T + 2_000,
        )
        .await
        .expect("ok")
    );
    assert_eq!(avisos.lock().expect("lock").len(), 1);
    let est_fb = svc
        .estado(&eu, &OpcoesEstado::default(), BASE_T + 3_000)
        .await
        .expect("estado fallback");
    let c_fb = est_fb
        .conversas
        .iter()
        .find(|x| x.id == cid)
        .expect("conv fallback");
    assert!(c_fb.conferir);
    assert_eq!(
        c_fb.resumo,
        "Relatorio mensal consolidado e salvo na pasta de entregas."
    );
    let mudar_visto: nucleo_regras::regras::EntradaMudarConversa =
        serde_json::from_str(r#"{"visto":true}"#).expect("EntradaMudarConversa visto parcial");
    assert!(mudar_visto.visto && !mudar_visto.concluir);

    // B) Ruido bloqueado: conversa de rotina nao notifica
    let cid_rot = inserir_conversa_sql(
        nucleo,
        &eu.email,
        Some("22222222-2222-4111-8111-111111111111"),
        "Rotina diaria",
        "concluida",
        BASE_T - 5 * MIN,
    )
    .await;
    sqlx::query(
        "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, \
         origem, autoridade, criado_em, decidido_em, entregue_em) \
         VALUES (?, 'Checar fila', 'trabalho', 'entregue', 'nova', ?, 'rotina', 'app', ?, ?, ?)",
    )
    .bind(&eu.email)
    .bind(cid_rot)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 4 * MIN)
    .execute(nucleo)
    .await
    .expect("item rotina");
    let c_rot = carregar_conv_conclusao(nucleo, cid_rot).await;
    assert!(
        !notificar_conclusao_se_elegivel(
            nucleo,
            eventos,
            sino.as_ref(),
            &c_rot,
            &OpcoesConclusao {
                via: "chat".to_owned(),
                origem: OrigemConclusao::Atualizar,
                resumo: Some("Tudo conferido pela rotina.".to_owned()),
                texto_final: None,
            },
            BASE_T + 3_000,
        )
        .await
        .expect("rotina")
    );

    // C) pendencia_para_esperar_no_atualizar: entrega pronta <= 15min forca esperando
    let cid_ent = inserir_conversa_sql(
        nucleo,
        &eu.email,
        Some("22222222-3333-4111-8111-111111111111"),
        "Feature pronta",
        "trabalhando",
        BASE_T - 5 * MIN,
    )
    .await;
    sqlx::query(
        "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, \
         origem, autoridade, criado_em, decidido_em, entregue_em) \
         VALUES (?, 'Implementa feature', 'trabalho', 'entregue', 'nova', ?, 'manual', 'pessoa', ?, ?, ?)",
    )
    .bind(&eu.email)
    .bind(cid_ent)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 4 * MIN)
    .execute(nucleo)
    .await
    .expect("item ent");
    sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
         estado, criado_em, atualizado_em) \
         VALUES (?, ?, 'painel', 'painel', 'feat/x', ?, 'muda x', 'prod', 'pronta', ?, ?)",
    )
    .bind(&eu.email)
    .bind(cid_ent)
    .bind("b".repeat(40))
    .bind(BASE_T - 2 * MIN)
    .bind(BASE_T - 2 * MIN)
    .execute(nucleo)
    .await
    .expect("entrega");
    let c_ent = carregar_conv_conclusao(nucleo, cid_ent).await;
    let pend = pendencia_para_esperar_no_atualizar(nucleo, &c_ent, "Tudo pronto.", "", BASE_T)
        .await
        .expect("pendencia")
        .expect("deve detectar entrega pronta");
    assert!(pend.espera.contains("Aprovar a subida"));

    // D) rebaixar_pendencia_no_turno_fim: texto final pedindo aprovacao da pessoa rebaixa p/ esperando
    let cid_reb = inserir_conversa_sql(
        nucleo,
        &eu.email,
        Some("22222222-4444-4111-8111-111111111111"),
        "Subida pendente",
        "concluida",
        BASE_T - 5 * MIN,
    )
    .await;
    sqlx::query(
        "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, \
         origem, autoridade, criado_em, decidido_em, entregue_em) \
         VALUES (?, 'Prepara deploy', 'trabalho', 'entregue', 'nova', ?, 'manual', 'pessoa', ?, ?, ?)",
    )
    .bind(&eu.email)
    .bind(cid_reb)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 4 * MIN)
    .execute(nucleo)
    .await
    .expect("item reb");
    let c_reb = carregar_conv_conclusao(nucleo, cid_reb).await;
    let rebaixou = rebaixar_pendencia_no_turno_fim(
        nucleo,
        eventos,
        &c_reb,
        "Branch validado; aguardando sua aprovação para subir em produção.",
        BASE_T + 4_000,
    )
    .await
    .expect("rebaixar");
    assert!(rebaixou);
    let c_reb_dep = carregar_conv_conclusao(nucleo, cid_reb).await;
    assert_eq!(c_reb_dep.situacao, "esperando");
    assert_eq!(c_reb_dep.situacao_de, "app");
}

// ── 3. Cobertura comportamental de `sem-resumo.test.ts` (4 cenários) ────────────────────────────

#[tokio::test]
async fn sem_resumo_ciclo_completo_duvida_filtros_e_gancho() {
    let (_tmp, bancos, svc) = criar_servico(None).await;
    let nucleo = &bancos.nucleo.pool;
    let eventos = &bancos.eventos.pool;
    let eu = pessoa_tela("ana@exemplo.com", "Ana");
    let chat = pessoa_chat("ana@exemplo.com", "Ana");
    svc.tocar_pessoa(&eu, BASE_T).await.expect("pessoa");

    let sessao = "33333333-1111-4111-8111-111111111111";
    let cid = inserir_conversa_sql(
        nucleo,
        &eu.email,
        Some(sessao),
        "Chat sem resumo",
        "trabalhando",
        BASE_T - 10 * MIN,
    )
    .await;

    // 1) Sem envio do app -> nao marca
    let c0 = carregar_conv_conclusao(nucleo, cid).await;
    assert!(
        !avaliar_turno_sem_resumo(nucleo, eventos, &c0, "turno_fim", BASE_T)
            .await
            .expect("sem envio")
    );

    // 2) Com pedido entregue -> marca sem_resumo_em e anota turno-sem-resumo; idempotente
    sqlx::query(
        "INSERT INTO itens (email, texto, area_trabalho, estado, destino, conversa_id, \
         origem, autoridade, criado_em, decidido_em, entregue_em) \
         VALUES (?, 'Analisa log', 'trabalho', 'entregue', 'nova', ?, 'manual', 'pessoa', ?, ?, ?)",
    )
    .bind(&eu.email)
    .bind(cid)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 5 * MIN)
    .bind(BASE_T - 4 * MIN)
    .execute(nucleo)
    .await
    .expect("item");

    let c1 = carregar_conv_conclusao(nucleo, cid).await;
    assert!(
        avaliar_turno_sem_resumo(nucleo, eventos, &c1, "turno_fim", BASE_T)
            .await
            .expect("marca")
    );
    let c1b = carregar_conv_conclusao(nucleo, cid).await;
    assert_eq!(c1b.sem_resumo_em, Some(BASE_T));
    // Idempotente no segundo turno_fim sem novo gatilho
    assert!(
        !avaliar_turno_sem_resumo(nucleo, eventos, &c1b, "turno_fim", BASE_T + 1_000)
            .await
            .expect("idem")
    );

    // atualizar_pelo_chat limpa sem_resumo_em
    svc.atualizar_pelo_chat(
        &chat,
        sessao,
        &EntradaAtualizarChat {
            resumo: "Logs analisados.".to_owned(),
            situacao: "trabalhando".to_owned(),
            espera: None,
            area: None,
            item: None,
        },
        BASE_T + 2_000,
    )
    .await
    .expect("atualizar");
    let c2 = carregar_conv_conclusao(nucleo, cid).await;
    assert!(c2.sem_resumo_em.is_none());

    // 3) Resposta de duvida entregue exige novo resumo depois de entregue_em
    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, pergunta, estado, resposta, resposta_via, \
         criado_em, respondida_em, entregue_em) \
         VALUES (?, ?, 'Qual porta?', 'entregue', '8080', 'tela', ?, ?, ?)",
    )
    .bind(&eu.email)
    .bind(cid)
    .bind(BASE_T + 3_000)
    .bind(BASE_T + 3_500)
    .bind(BASE_T + 4_000)
    .execute(nucleo)
    .await
    .expect("duvida");
    let c3 = carregar_conv_conclusao(nucleo, cid).await;
    assert!(
        avaliar_turno_sem_resumo(nucleo, eventos, &c3, "turno_fim", BASE_T + 5_000)
            .await
            .expect("pos duvida")
    );

    // 4) Com evento "limite" ou limite preenchido nao julga sem resumo
    sqlx::query(
        "UPDATE conversas SET limite = '{\"tipo\":\"conta\"}', sem_resumo_em = NULL WHERE id = ?",
    )
    .bind(cid)
    .execute(nucleo)
    .await
    .expect("limite");
    let c4 = carregar_conv_conclusao(nucleo, cid).await;
    assert!(
        !avaliar_turno_sem_resumo(nucleo, eventos, &c4, "limite", BASE_T + 6_000)
            .await
            .expect("limite")
    );

    // 5) configurar gancho_turno limpa gancho_estado
    sqlx::query("UPDATE pessoas SET gancho_estado = 'falhou' WHERE email = ?")
        .bind(&eu.email)
        .execute(nucleo)
        .await
        .expect("gancho_estado");
    let p_cfg = svc
        .configurar(
            &eu,
            &EntradaConfig {
                gancho_turno: Some(true),
                ..Default::default()
            },
            BASE_T + 7_000,
        )
        .await
        .expect("configurar gancho");
    assert!(p_cfg.gancho_turno);
    assert!(p_cfg.gancho_estado.is_empty());
}

// ── 4. Cobertura comportamental de `regras.test.ts` (R08..R25 + Por ti) ─────────────────────────

#[tokio::test]
async fn regras_configurar_candidatas_criar_destinar_adiado_e_entregar() {
    let (_tmp, bancos, svc) = criar_servico(None).await;
    let nucleo = &bancos.nucleo.pool;
    let eu = pessoa_tela("ana@exemplo.com", "Ana");
    svc.tocar_pessoa(&eu, BASE_T).await.expect("pessoa");

    // R09: configurar subida_auto seta subida_auto_em ao ligar e limpa ao desligar
    let p1 = svc
        .configurar(
            &eu,
            &EntradaConfig {
                subida_auto: Some("todas".to_owned()),
                permissao: Some("bypass".to_owned()),
                auto_retomar: Some(false),
                revisao_auto: Some("risco".to_owned()),
                ..Default::default()
            },
            BASE_T + 1_000,
        )
        .await
        .expect("configurar ligar");
    assert_eq!(p1.subida_auto, "todas");
    assert_eq!(p1.subida_auto_em, Some(BASE_T + 1_000));
    assert_eq!(p1.permissao, "bypass");
    assert!(!p1.auto_retomar);
    assert_eq!(p1.revisao_auto, "risco");

    let p2 = svc
        .configurar(
            &eu,
            &EntradaConfig {
                subida_auto: Some(String::new()),
                ..Default::default()
            },
            BASE_T + 2_000,
        )
        .await
        .expect("configurar desligar");
    assert!(p2.subida_auto.is_empty());
    assert!(p2.subida_auto_em.is_none());

    // R08: conferir_modo registra e limpa desencontro
    let modos = modos_da_permissao(Some("bypass"));
    let av_fora = svc
        .conferir_modo(&EntradaConferirModo {
            email: &eu.email,
            pedidos: &modos,
            agente: "claude",
            modo_nasceu: Some("default"),
            alvo: "conv #1",
            existente: false,
            t: BASE_T + 3_000,
        })
        .await
        .expect("conferir_modo fora");
    assert!(!av_fora.is_empty());
    assert!(svc.modo_fora_de(&eu.email, BASE_T + 3_500).is_some());

    let av_ok = svc
        .conferir_modo(&EntradaConferirModo {
            email: &eu.email,
            pedidos: &modos,
            agente: "claude",
            modo_nasceu: Some("bypassPermissions"),
            alvo: "conv #1",
            existente: false,
            t: BASE_T + 4_000,
        })
        .await
        .expect("conferir_modo ok");
    assert!(av_ok.is_empty());
    assert!(svc.modo_fora_de(&eu.email, BASE_T + 4_500).is_none());

    // R10: candidatas exclui conversa com inicio "/release"
    let c_normal = inserir_conversa_sql(
        nucleo,
        &eu.email,
        Some("44444444-1111-4111-8111-111111111111"),
        "Backend API",
        "trabalhando",
        BASE_T + 5_000,
    )
    .await;
    let c_rel = inserir_conversa_sql(
        nucleo,
        &eu.email,
        Some("44444444-2222-4111-8111-111111111111"),
        "Release prod",
        "trabalhando",
        BASE_T + 6_000,
    )
    .await;
    sqlx::query("UPDATE conversas SET area = 'pagamentos/release' WHERE id = ?")
        .bind(c_rel)
        .execute(nucleo)
        .await
        .expect("area release");
    let cands = svc
        .candidatas(&p2, "trabalho", None, BASE_T + 7_000)
        .await
        .expect("candidatas");
    assert!(cands.iter().any(|c| c.id == c_normal));
    assert!(!cands.iter().any(|c| c.id == c_rel));

    // R05 + R11: criar_item -> aplicar_decisao(adiado) -> aplicar_decisao(ok) -> entregar -> marcar_entregue
    let criado = svc
        .criar_item(
            &eu,
            &EntradaCriarItem {
                texto: "Corrigir cache do worker".to_owned(),
                ..Default::default()
            },
            true,
            BASE_T + 10_000,
        )
        .await
        .expect("criar_item");
    assert_eq!(criado.area, "trabalho");

    svc.aplicar_decisao(
        &p2,
        &EntradaDecisao {
            item: criado.id,
            ok: false,
            adiado: true,
            volta: Some(BASE_T + 120_000),
            erro: Some("contas no limite".to_owned()),
            duracao_ms: Some(120),
            decisao: None,
        },
        BASE_T + 11_000,
    )
    .await
    .expect("adiar");
    let st_ad = svc
        .estado(&eu, &OpcoesEstado::default(), BASE_T + 11_500)
        .await
        .expect("estado adiado");
    let it_ad = st_ad.itens.iter().find(|x| x.id == criado.id).expect("it");
    assert_eq!(it_ad.estado, "pendente");
    assert!(it_ad.erro.contains("contas no limite"));

    svc.aplicar_decisao(
        &p2,
        &EntradaDecisao {
            item: criado.id,
            ok: true,
            adiado: false,
            volta: None,
            erro: None,
            duracao_ms: Some(400),
            decisao: Some(DecisaoRoteadorPayload {
                destino: "existente".to_owned(),
                conversa: Some(c_normal),
                area: "infra".to_owned(),
                titulo: "Backend API".to_owned(),
                motivo: "Mesma frente".to_owned(),
                funcionario_slug: None,
                especialidade: None,
                colega_secundario: None,
            }),
        },
        BASE_T + 12_000,
    )
    .await
    .expect("decidir");

    // R12 + R13: entregar -> marcar_entregue + R25 item_ja_entregue
    let res_ent = svc
        .entregar(&eu, criado.id, false, false, None, BASE_T + 13_000)
        .await
        .expect("entregar");
    match res_ent {
        ResultadoEntregaItem::Abrir {
            conversa, sessao, ..
        } => {
            assert_eq!(conversa, c_normal);
            assert_eq!(sessao, "44444444-1111-4111-8111-111111111111");
        }
        outro => panic!("esperava Abrir, veio {outro:?}"),
    }
    assert!(
        svc.marcar_entregue(&eu, criado.id, None, BASE_T + 14_000)
            .await
            .expect("marcar_entregue")
    );
    assert!(
        svc.item_ja_entregue(&eu, criado.id)
            .await
            .expect("item_ja_entregue")
    );

    // R14: destino_sumiu move item entregue/decidido para nova conversa sem sessao
    let movidos = svc
        .destino_sumiu(&eu, criado.id, true, BASE_T + 19_000)
        .await
        .expect("destino_sumiu");
    assert!(movidos.contains(&criado.id));
    let st_pos = svc
        .estado(&eu, &OpcoesEstado::default(), BASE_T + 20_000)
        .await
        .expect("estado");
    let it_pos = st_pos.itens.iter().find(|x| x.id == criado.id).expect("it");
    assert_eq!(it_pos.estado, "decidido");
    assert_ne!(it_pos.conversa_id, Some(c_normal));
}

#[tokio::test]
async fn regras_duvidas_rotina_subidas_lotes_fila_servidor_e_r25() {
    let (_tmp, bancos, svc) = criar_servico(None).await;
    let nucleo = &bancos.nucleo.pool;
    let eu = pessoa_tela("ana@exemplo.com", "Ana");
    let chat = pessoa_chat("ana@exemplo.com", "Ana");
    let srv = pessoa_servidor("ana@exemplo.com", "Ana");
    let pes_linha = svc.tocar_pessoa(&eu, BASE_T).await.expect("pessoa");

    let sessao = "55555555-1111-4111-8111-111111111111";
    let cid = inserir_conversa_sql(
        nucleo,
        &eu.email,
        Some(sessao),
        "Worker pagamentos",
        "trabalhando",
        BASE_T - 20 * MIN,
    )
    .await;

    // R18: perguntar_pelo_chat -> responder -> entregar_duvida -> duvida_entregue + R25
    let d1 = svc
        .perguntar_pelo_chat(
            &chat,
            sessao,
            "Pode trocar o timeout para 30s?",
            &["Sim".to_owned(), "Nao".to_owned()],
            None,
            BASE_T,
        )
        .await
        .expect("perguntar");
    let r_resp = svc
        .responder_duvida(
            &eu,
            d1,
            &EntradaResponderDuvida {
                resposta: "Sim".to_owned(),
                opcao: Some(0),
                jeito: None,
            },
            BASE_T + 1_000,
        )
        .await
        .expect("responder");
    assert!(r_resp.ok);
    let ord_duv = svc
        .entregar_duvida(&srv, d1, false, BASE_T + 1_500)
        .await
        .expect("entregar_duvida");
    assert!(ord_duv.texto.contains("Sim"));
    svc.duvida_entregue(&srv, d1, BASE_T + 2_000)
        .await
        .expect("duvida_entregue");
    assert!(
        svc.duvida_ja_entregue(&eu, d1)
            .await
            .expect("duvida_ja_entregue")
    );

    // R18: duvida de rotina modo='executar' + recibo
    svc.aplicar_duvidas_de_rotina(
        &pes_linha,
        &EntradaDuvidasRotina {
            origem: "fiscal-catalogo".to_owned(),
            area_trabalho: "trabalho".to_owned(),
            executor: true,
            abertas: vec![CasoDuvidaRotina {
                chave: "sku-42".to_owned(),
                titulo: "Mesclar SKU 42".to_owned(),
                pergunta: "Mesclar SKU 42 com SKU 99?".to_owned(),
                opcoes: vec!["Mesclar".to_owned(), "Ignorar".to_owned()],
                contexto: "Mesmo EAN".to_owned(),
                livre: String::new(),
                dados: json!({"sku": 42}),
            }],
        },
        BASE_T + 3_000,
    )
    .await
    .expect("rotina duvidas");

    let d_rot: i64 = sqlx::query("SELECT id FROM duvidas WHERE origem = 'fiscal-catalogo'")
        .fetch_one(nucleo)
        .await
        .expect("d_rot")
        .try_get("id")
        .expect("id");

    // Divergencia ops[opcao] != resposta -> 409
    let err_div = svc
        .responder_duvida(
            &eu,
            d_rot,
            &EntradaResponderDuvida {
                resposta: "Texto adulterado".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            BASE_T + 3_500,
        )
        .await
        .expect_err("divergencia opcao");
    assert_eq!(err_div.status, 409);

    let r_exec = svc
        .responder_duvida(
            &eu,
            d_rot,
            &EntradaResponderDuvida {
                resposta: "Mesclar".to_owned(),
                opcao: Some(0),
                jeito: Some("executar".to_owned()),
            },
            BASE_T + 4_000,
        )
        .await
        .expect("responder rotina");
    assert!(r_exec.executor);
    svc.aplicar_recibo_duvida(
        &pes_linha,
        &EntradaReciboDuvida {
            duvida: d_rot,
            em: BASE_T + 4_500,
            ok: true,
            texto: "Mesclado com sucesso.".to_owned(),
        },
        BASE_T + 4_500,
    )
    .await
    .expect("recibo");

    // R20 + R21: entregas -> aprovar_lote -> mandar_lote -> R25 lote_ja_subindo -> voltar_lote
    let e1: i64 = sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
         sobe, estado, criado_em, atualizado_em) \
         VALUES (?, ?, 'pagamentos', 'pagamentos', 'fix/a', ?, 'a', 'prod', 'release', 'pronta', ?, ?) \
         RETURNING id",
    )
    .bind(&eu.email)
    .bind(cid)
    .bind("c".repeat(40))
    .bind(BASE_T - 10 * MIN)
    .bind(BASE_T - 10 * MIN)
    .fetch_one(nucleo)
    .await
    .expect("e1")
    .try_get("id")
    .expect("id");
    let e2: i64 = sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
         sobe, estado, criado_em, atualizado_em) \
         VALUES (?, ?, 'pagamentos', 'pagamentos', 'fix/b', ?, 'b', 'prod', 'release', 'pronta', ?, ?) \
         RETURNING id",
    )
    .bind(&eu.email)
    .bind(cid)
    .bind("d".repeat(40))
    .bind(BASE_T - 10 * MIN)
    .bind(BASE_T - 10 * MIN)
    .fetch_one(nucleo)
    .await
    .expect("e2")
    .try_get("id")
    .expect("id");

    let lote_id = svc
        .aprovar_lote(&eu, &[e1, e2], false, BASE_T + 5_000)
        .await
        .expect("aprovar_lote");

    // Entrega individual via dona aprovada + lote aprovado aparecem em R22 fila_do_servidor
    let e3: i64 = sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
         sobe, estado, aprovada_em, criado_em, atualizado_em) \
         VALUES (?, ?, 'outro', 'outro', 'fix/c', ?, 'c', 'prod', 'dona', 'aprovada', ?, ?, ?) \
         RETURNING id",
    )
    .bind(&eu.email)
    .bind(cid)
    .bind("e".repeat(40))
    .bind(BASE_T + 5_500)
    .bind(BASE_T - 10 * MIN)
    .bind(BASE_T + 5_500)
    .fetch_one(nucleo)
    .await
    .expect("e3")
    .try_get("id")
    .expect("id");

    let fila = svc
        .fila_do_servidor(BASE_T + 5_800)
        .await
        .expect("fila_do_servidor");
    assert_eq!(fila.len(), 1);
    assert!(fila[0].entregas.contains(&e3));
    assert!(fila[0].lotes.contains(&lote_id));

    let ordem_lote = svc
        .mandar_lote(&srv, lote_id, false, BASE_T + 6_000)
        .await
        .expect("mandar_lote");
    assert_eq!(ordem_lote.produto, "pagamentos");
    assert!(ordem_lote.texto.contains("fix/a"));
    assert!(ordem_lote.texto.contains("fix/b"));
    assert!(
        svc.lote_ja_subindo(&eu, lote_id)
            .await
            .expect("lote_ja_subindo")
    );
    assert_eq!(
        svc.voltar_lote(&srv, lote_id, BASE_T + 7_000)
            .await
            .expect("voltar_lote"),
        2
    );

    let ord_sub = svc
        .mandar_subida(&srv, e3, false, BASE_T + 10_000)
        .await
        .expect("mandar_subida");
    assert!(ord_sub.texto.contains("fix/c"));
    assert!(
        svc.entrega_ja_subindo(&eu, e3)
            .await
            .expect("entrega_ja_subindo")
    );
    assert!(
        svc.subida_voltou(&srv, e3, BASE_T + 11_000)
            .await
            .expect("subida_voltou")
    );

    // R25: agendado_ja_mandado + ligar_nascida
    let ag_id: i64 = sqlx::query(
        "INSERT INTO agendados (email, conversa_id, texto, area_trabalho, quando, estado, \
         criado_em, atualizado_em) VALUES (?, ?, 'Checar', 'trabalho', ?, 'mandado', ?, ?) \
         RETURNING id",
    )
    .bind(&eu.email)
    .bind(cid)
    .bind(BASE_T)
    .bind(BASE_T)
    .bind(BASE_T)
    .fetch_one(nucleo)
    .await
    .expect("ag")
    .try_get("id")
    .expect("id");
    assert!(
        svc.agendado_ja_mandado(&eu, ag_id)
            .await
            .expect("agendado_ja_mandado")
    );

    let c_nasc: i64 = sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', NULL, 'Sem sessao', 'geral', 'trabalho', 'ativa', 1, 'trabalhando', ?, ?, ?) \
         RETURNING id",
    )
    .bind(&eu.email)
    .bind(BASE_T - 20 * MIN)
    .bind(BASE_T - 20 * MIN)
    .bind(BASE_T - 20 * MIN)
    .fetch_one(nucleo)
    .await
    .expect("c_nasc")
    .try_get("id")
    .expect("id");
    let ligada = svc
        .ligar_nascida(
            &eu,
            &EntradaLigarNascida {
                conversa_id: c_nasc,
                agente: "claude",
                sessao: "66666666-1111-4111-8111-111111111111",
                cwd: Some("/tmp/trabalho"),
                titulo: Some("Nasceu"),
                modelo: Some("claude:sonnet"),
                t: BASE_T + 12_000,
            },
        )
        .await
        .expect("ligar_nascida");
    assert_eq!(ligada, Some(c_nasc));

    // R15: avaliar_reabertura_conversa (regra pura preservada sem retrato em disco)
    let r_pes = avaliar_reabertura_conversa(
        "esperando",
        Some(BASE_T - 10_000),
        Some(BASE_T - 5_000),
        None,
        None,
        false,
        BASE_T,
    );
    assert!(r_pes.limpar_situacao);

    let r_conc_viva = avaliar_reabertura_conversa(
        "concluida",
        Some(BASE_T - 10 * MIN),
        None,
        Some(BASE_T - 2 * MIN),
        None,
        true,
        BASE_T,
    );
    assert!(r_conc_viva.limpar_situacao);
    assert!(r_conc_viva.limpar_parou_em_por_viva);

    let r_nao_limpa = avaliar_reabertura_conversa(
        "esperando",
        Some(BASE_T - 10 * MIN),
        None,
        Some(BASE_T - 2 * MIN),
        Some(BASE_T - 2 * MIN),
        true,
        BASE_T,
    );
    assert!(!r_nao_limpa.limpar_situacao);
    assert!(!r_nao_limpa.limpar_parou_em_por_viva);
}

#[test]
fn por_ti_regressoes_506_565_779_e_473() {
    let slugs = HashSet::from(["dev-back".to_owned(), "revisor".to_owned()]);
    let mk_ctx = |subiu: bool| ContextoEsperaPorTi {
        email_pessoa: "ana@exemplo.com",
        agora: BASE_T,
        eh_release: false,
        eh_interna: false,
        subiu,
        esperando_colega: false,
        agendada: false,
        slugs_funcionarios: &slugs,
    };

    // : agente marcando situacao='esperando' esperando @colega NAO entra em "Por ti"
    let mut c506 = conv_padrao(506, "ana@exemplo.com");
    c506.situacao = "esperando".to_owned();
    c506.situacao_em = Some(BASE_T - 1_000);
    c506.espera = "Aguardando retorno de @dev-back".to_owned();
    assert!(!espera_por_ti(&c506, &mk_ctx(false)));

    // : conversa que ja subiu nao fica em "Por ti"
    let mut c565 = conv_padrao(565, "ana@exemplo.com");
    c565.situacao = "esperando".to_owned();
    c565.situacao_em = Some(BASE_T - 1_000);
    c565.espera = "Aprovar subida".to_owned();
    assert!(!espera_por_ti(&c565, &mk_ctx(true)));

    // : espera por pessoa com situacao_em < visto_em ja foi vista -> false
    let mut c779 = conv_padrao(779, "ana@exemplo.com");
    c779.situacao = "esperando".to_owned();
    c779.situacao_em = Some(BASE_T - 10_000);
    c779.visto_em = Some(BASE_T - 5_000);
    c779.espera = "Confirmar valor".to_owned();
    assert!(!espera_por_ti(&c779, &mk_ctx(false)));

    // : trabalhando parado ha > 3 min sem rodando em fundo com pedido aberto -> volta pra "Por ti"
    let mut c473 = conv_padrao(473, "ana@exemplo.com");
    c473.situacao = "trabalhando".to_owned();
    c473.situacao_de = "agente".to_owned();
    c473.situacao_em = Some(BASE_T - 10 * MIN);
    c473.parou_em = Some(BASE_T - 5 * MIN);
    c473.pede = "Quer que eu aplique a migration?".to_owned();
    assert!(espera_por_ti(&c473, &mk_ctx(false)));
}
