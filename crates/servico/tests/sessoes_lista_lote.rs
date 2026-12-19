//! #105059: `GET /api/v1/sessoes` montada em lote.
//!
//! A lista relia cada sessão da página três vezes e ainda ia ao banco pelo nó, pelas filhas,
//! pelas permissões e pela base semanal de cada item, tudo pela ponte síncrona
//! (`block_in_place`): umas dez idas por item, perto de 2 000 por pedido com 200 itens. Com o
//! serviço no teto de CPU ela passava de 100 s e a borda devolvia `524`. Estes testes prendem a
//! troca pela leitura em lote:
//!
//! - cada item da lista é igual ao que a projeção de uma sessão só devolve
//!   (`equipe::projetar_sessao_do_banco`, `gasto::projetar_sessao_lista`,
//!   `Banco::pendentes_da_sessao`), aos campos da rota do Caderno 1 e à situação da conversa do
//!   detalhe da sessão, com árvore de até quatro níveis, nó sem acesso, filha de outro dono,
//!   área derivada, área que a pessoa não vê e sessão anterior ao `gasto_estado`;
//! - as travessias da ponte por pedido são as mesmas com 1 ou com 200 itens;
//! - filtros, ordem, paginação e isolamento por dono não mudaram;
//! - `comandos` (o grosso de cada sessão gravada) não entra na resposta.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use servico::banco::{NOS, PERMISSOES, SESSOES};
use servico::config::{AreaConfig, Config, GastoConfig, Limites, Papel, TipoAtor, Token};
use servico::gasto::TabelaPrecos;
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::projecao::chave_permissao;
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ORIGEM_OK: &str = "https://tela.exemplo";
const ANA: &str = "ana@exemplo.com";
const BIA: &str = "bia@exemplo.com";
const TOK_ANA: &str = "tok-lote-ana-0123456789abcdef";
const TOK_BIA: &str = "tok-lote-bia-0123456789abcdef";

/// Nó da Ana.
const NO_ANA: &str = "no-lote-ana";
/// Nó da Bia em que a Ana é autorizada.
const NO_COMP: &str = "no-lote-comp";
/// Nó da Bia sem a Ana: sessão da Ana nele aparece na lista, mas sem equipe nem gasto (S-22).
const NO_FECHADO: &str = "no-lote-fechado";

/// Texto que só existe dentro de `comandos`.
const MARCA_COMANDOS: &str = "MARCA-COMANDOS-NAO-VAZA";
/// Sessões soltas da Ana em `trabalho` (sem mãe nem filhas).
const SOLTAS: usize = 48;
/// Tudo o que a Ana tem em `trabalho`: as soltas, as duas do empate, a sem rótulo que cai na
/// área padrão, a do nó sem acesso e as 13 da árvore, da órfã e do ciclo.
const EM_TRABALHO: usize = SOLTAS + 2 + 1 + 1 + 13;

struct Resp {
    status: u16,
    corpo: Vec<u8>,
}
impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.corpo).unwrap_or(Value::Null)
    }
    fn texto(&self) -> String {
        String::from_utf8_lossy(&self.corpo).into_owned()
    }
}

fn desfazer_chunked(mut r: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = r.windows(2).position(|w| w == b"\r\n") {
        let n = usize::from_str_radix(String::from_utf8_lossy(&r[..i]).trim(), 16).unwrap_or(0);
        r = &r[i + 2..];
        if n == 0 || r.len() < n {
            break;
        }
        out.extend_from_slice(&r[..n]);
        r = &r[n..];
        r = r.strip_prefix(b"\r\n").unwrap_or(r);
    }
    out
}

async fn req(porta: u16, caminho: &str, tok: &str) -> Resp {
    let s = format!(
        "GET {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\nContent-Length: 0\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_OK}\r\n\r\n"
    );
    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    c.write_all(s.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), c.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
    let status = cabeca
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let resto = buf.get(i + 4..).unwrap_or_default();
    let corpo = if cabeca.contains("transfer-encoding: chunked") {
        desfazer_chunked(resto)
    } else {
        resto.to_vec()
    };
    Resp { status, corpo }
}

fn token(t: &str, pessoa: &str) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel: Papel::Usuario,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

fn area(id: &str, caminho: &Path, membros: &[&str]) -> AreaConfig {
    AreaConfig {
        id: id.to_owned(),
        nome: id.to_owned(),
        descricao: String::new(),
        caminho: caminho.to_path_buf(),
        cor: "azul".to_owned(),
        arquivada: false,
        membros: membros.iter().map(|s| (*s).to_owned()).collect(),
    }
}

/// A lista de comandos do agente como o motor a manda: repetida inteira em cada sessão e
/// responsável pela maior parte do que fica gravado (aqui, perto de 12 KiB).
fn comandos_pesados() -> Value {
    let lista: Vec<Value> = (0..64)
        .map(|i| {
            json!({
                "nome": format!("/comando-{i}"),
                "descricao": format!("{MARCA_COMANDOS} {i}: {}", "descrição longa ".repeat(8)),
                "entrada": {"dica": "argumentos do comando"},
            })
        })
        .collect();
    json!(lista)
}

/// Sessão como o serviço a grava (`projecao::sessao_nova` + `sessao.info`).
fn sessao(
    id: &str,
    no: &str,
    dono: &str,
    area: Option<&str>,
    pasta: &str,
    atividade: &str,
) -> Value {
    let mut s = json!({
        "sessao": id, "no": no, "dono_sessao": dono, "estado": "livre",
        "agente": "claude", "perfil": {"nome": "padrao", "tipo": "login_no_agente"},
        "pasta": pasta, "modo": {"classe": "sem_permissao", "id": "bypassPermissions"},
        "modelo": "opus", "esforco": "max", "titulo": format!("Conversa {id}"),
        "fila": null, "turno": null, "motivo": null,
        "criada_em": "2026-12-19T09:00:00Z", "ultima_atividade": atividade,
        "servidores_ferramentas": ["orquestrador"],
        "comandos": comandos_pesados(),
    });
    if let Some(a) = area {
        s["area"] = json!(a);
    }
    s
}

fn com_mae(mut s: Value, mae: &str, delegacao: Value) -> Value {
    s["sessao_mae"] = json!(mae);
    s["delegacao"] = delegacao;
    s
}

/// Aplica eventos de gasto pela mesma função do serviço, para o `gasto_estado` ser o real.
fn com_gasto(mut s: Value, eventos: &[(&str, Value)]) -> Value {
    for (nome, dados) in eventos {
        let _ = servico::gasto::aplicar_evento_sessao(&mut s, nome, dados, dados["turno"].as_str());
    }
    s
}

struct Pilha {
    porta: u16,
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    pasta_trabalho: String,
    _dir: tempfile::TempDir,
}

fn gravar_sessao(srv: &Srv, s: &Value) {
    srv.banco
        .gravar(SESSOES, s["sessao"].as_str().unwrap(), s)
        .unwrap();
}

fn gravar_permissao(srv: &Srv, sessao: &str, pedido: &str, dados: Value) {
    srv.banco
        .gravar(PERMISSOES, &chave_permissao(sessao, pedido), &dados)
        .unwrap();
}

async fn conversa(p: &Pilha, sessao: &str, situacao: &str, mae: Option<i64>) -> i64 {
    let t = servico::nucleo::agora_ms();
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, ultima_atividade, criado_em, \
         atualizado_em, mae_id) \
         VALUES (?, 'claude', ?, ?, 'trabalho', 'trabalho', 'ativa', 1, ?, ?, ?, 'app', ?, ?, ?, ?) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(sessao)
    .bind(format!("Conversa de {sessao}"))
    .bind(&p.pasta_trabalho)
    .bind(situacao)
    .bind(t)
    .bind(t)
    .bind(t)
    .bind(t)
    .bind(mae)
    .fetch_one(p.nucleo.pool_nucleo())
    .await
    .unwrap()
}

async fn evento(p: &Pilha, id: i64, no: &str, sessao: &str, nome: &str, dados: Value) {
    let env = json!({"no": no, "sessao": sessao, "nome": nome, "dados": dados}).to_string();
    sqlx::query(
        "INSERT INTO eventos_consumo (seq_global, evento_id, sessao_id, no_id, area_id, pessoa, \
         nome, hora, envelope_json, tamanho_bytes, criado_em) \
         VALUES (?1, ?1, ?2, ?3, 'trabalho', ?4, ?5, '2026-12-19T10:00:00Z', ?6, ?7, ?8)",
    )
    .bind(id)
    .bind(sessao)
    .bind(no)
    .bind(ANA)
    .bind(nome)
    .bind(&env)
    .bind(env.len() as i64)
    .bind(1_760_000_000_000i64)
    .execute(p.srv.banco.pool_eventos())
    .await
    .unwrap();
}

/// Servidor de pé com as áreas `trabalho` (ana, bia), `fin` (ana) e `rh` (só bia), três nós e as
/// sessões descritas no cabeçalho do arquivo.
async fn subir() -> Pilha {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    for a in ["trabalho", "fin", "rh"] {
        std::fs::create_dir_all(raiz.join(a)).unwrap();
    }
    let raiz = std::fs::canonicalize(&raiz).unwrap();
    let pasta = raiz.join("trabalho").to_string_lossy().into_owned();
    let pasta_fin = raiz.join("fin").to_string_lossy().into_owned();
    let pasta_rh = raiz.join("rh").to_string_lossy().into_owned();
    let cfg = Config {
        pasta_dados: pasta_srv.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta_srv.join("dummy.crt"),
        chave_tls: pasta_srv.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 15,
        prazo_abrir_s: 30,
        token: vec![token(TOK_ANA, ANA), token(TOK_BIA, BIA)],
        origens_permitidas: vec![ORIGEM_OK.to_owned()],
        limites: Limites::default(),
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: Vec::new(),
        introspeccao_resumo: None,
        validade_credencial_s: 600,
        retencao: Retencao::default(),
        pasta_ativos: None,
        raiz_areas: Some(raiz.clone()),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![
            area("trabalho", &raiz.join("trabalho"), &[ANA, BIA]),
            area("fin", &raiz.join("fin"), &[ANA]),
            area("rh", &raiz.join("rh"), &[BIA]),
        ],
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        instalacao: Default::default(),
        // Com base semanal, `gasto.semanal_20x` entra em todo item que a pessoa vê.
        gasto: GastoConfig {
            semanal_20x_usd: Some(2100.0),
        },
        distribuicao: Default::default(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
    };
    let srv = Srv::novo(cfg).unwrap();
    let cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    let seeds = srv.cfg.area.clone();
    let nucleo = NucleoDominio::abrir_com_bancos(
        cfg_n2,
        srv.banco.conjunto().clone(),
        &seeds,
        &[ANA.to_owned(), BIA.to_owned()],
    )
    .await
    .unwrap();

    for (no, dono, autorizados) in [
        (NO_ANA, ANA, json!([])),
        (NO_COMP, BIA, json!([ANA])),
        (NO_FECHADO, BIA, json!([])),
    ] {
        srv.banco
            .gravar(
                NOS,
                no,
                &json!({
                    "no": no, "chave_publica": "x", "impressao_digital": "x",
                    "dono": dono, "autorizados": autorizados, "estado": "ativo",
                    "maquina": "m", "usuario": "u", "criado_em": servico::util::agora()
                }),
            )
            .unwrap();
    }

    // Sessões soltas da Ana em `trabalho`, com horas distintas (algumas com fração e fuso).
    for i in 0..SOLTAS {
        let id = format!("s-lote-solta-{i:02}");
        let atividade = match i % 3 {
            0 => format!("2026-12-19T10:{i:02}:00Z"),
            1 => format!("2026-12-19T10:{i:02}:00.250Z"),
            _ => format!("2026-12-19T07:{i:02}:00-03:00"),
        };
        let mut s = sessao(&id, NO_ANA, ANA, Some("trabalho"), &pasta, &atividade);
        match i % 6 {
            1 => s["estado"] = json!("rodando"),
            2 => s["estado"] = json!("fechada"),
            3 => s["fila"] = json!({"itens": [{"id": "a"}, {"id": "b"}]}),
            4 => s["contexto"] = json!({"usado": 1234 + i, "janela": 200_000}),
            _ => {}
        }
        if i % 4 == 0 {
            // Custo informado pelo agente.
            s = com_gasto(
                s,
                &[
                    ("uso", json!({"custo": {"valor": "0.25", "moeda": "USD"}})),
                    (
                        "turno.fim",
                        json!({"turno": "t1", "motivo": "fim",
                            "tokens": {"entrada": 2000, "saida": 1000, "cache_lida": 9000, "total": 12000}}),
                    ),
                ],
            );
        } else if i % 4 == 1 {
            // Sem custo informado: estimado pela tabela de preços.
            s = com_gasto(
                s,
                &[(
                    "turno.fim",
                    json!({"turno": "t1", "motivo": "fim",
                        "tokens": {"entrada": 500_000, "saida": 100_000, "total": 600_000}}),
                )],
            );
        } else if i % 4 == 2 {
            // Modelo sem preço: o turno fica `sem preço` e a lista reavalia com a tabela viva.
            s["modelo"] = json!("modelo-que-ninguem-conhece");
            s = com_gasto(
                s,
                &[(
                    "turno.fim",
                    json!({"turno": "t1", "motivo": "fim",
                        "tokens": {"entrada": 3000, "saida": 1000, "total": 4000}}),
                )],
            );
        } else if i % 8 == 3 {
            // Sessão anterior ao `gasto_estado`: só o último fim de turno.
            s["ultimo_turno_fim"] = json!({"turno": "t0", "motivo": "fim",
                "tokens": {"entrada": 800, "saida": 200, "total": 1000}});
        }
        if i == 5 {
            // Primeiro pedido vindo do aplicativo: é a origem da conversa em `orq`.
            s["primeiro_pedido"] = json!({"situacao": "enviado", "origem": "aplicativo"});
        }
        if i == 6 {
            // Modo herdado gravado na sessão: vai no item mesmo sem conversa.
            s["modo_herdado"] = json!(true);
            s["modo_herdado_de"] = json!({"sessao": "s-lote-mae", "classe": "sem_permissao", "id": "bypassPermissions"});
        }
        gravar_sessao(&srv, &s);
    }
    // Mesma hora em duas sessões: o identificador desempata.
    for id in ["s-lote-empate-a", "s-lote-empate-b"] {
        gravar_sessao(
            &srv,
            &sessao(
                id,
                NO_ANA,
                ANA,
                Some("trabalho"),
                &pasta,
                "2026-12-19T11:30:00Z",
            ),
        );
    }
    // Sem rótulo de área: pela pasta (`fin`) e, sem pasta de área nenhuma, a área padrão.
    gravar_sessao(
        &srv,
        &sessao(
            "s-lote-sem-rotulo-fin",
            NO_ANA,
            ANA,
            None,
            &pasta_fin,
            "2026-12-19T11:31:00Z",
        ),
    );
    gravar_sessao(
        &srv,
        &sessao(
            "s-lote-sem-rotulo-padrao",
            NO_ANA,
            ANA,
            None,
            "/fora/de/tudo",
            "2026-12-19T11:32:00Z",
        ),
    );
    gravar_sessao(
        &srv,
        &sessao(
            "s-lote-fin",
            NO_COMP,
            ANA,
            Some("fin"),
            &pasta_fin,
            "2026-12-19T11:33:00Z",
        ),
    );
    // Nó sem acesso: está na lista (S-23 é o dono), mas sem equipe nem gasto (S-22).
    gravar_sessao(
        &srv,
        &com_gasto(
            sessao(
                "s-lote-no-fechado",
                NO_FECHADO,
                ANA,
                Some("trabalho"),
                &pasta,
                "2026-12-19T11:34:00Z",
            ),
            &[("uso", json!({"custo": {"valor": "9.00", "moeda": "USD"}}))],
        ),
    );

    // Árvore principal: mãe, filhas de todo tipo, neta, bisneta e trineta (além da profundidade 3).
    let subchat = |slug: &str, assunto: &str| json!({"tipo": "subchat", "papel": "subchat", "slug": slug, "assunto": assunto});
    gravar_sessao(
        &srv,
        &com_gasto(
            sessao(
                "s-lote-mae",
                NO_ANA,
                ANA,
                Some("trabalho"),
                &pasta,
                "2026-12-19T12:00:00Z",
            ),
            &[("uso", json!({"custo": {"valor": "1.00", "moeda": "USD"}}))],
        ),
    );
    let mut f1 = com_mae(
        sessao(
            "s-lote-f1",
            NO_ANA,
            ANA,
            Some("trabalho"),
            &pasta,
            "2026-12-19T12:01:00Z",
        ),
        "s-lote-mae",
        subchat("dev", "Parte A"),
    );
    f1["estado"] = json!("rodando");
    gravar_sessao(
        &srv,
        &com_gasto(
            f1,
            &[("uso", json!({"custo": {"valor": "0.50", "moeda": "USD"}}))],
        ),
    );
    let mut f2 = com_mae(
        sessao(
            "s-lote-f2",
            NO_COMP,
            ANA,
            Some("trabalho"),
            &pasta,
            "2026-12-19T12:02:00Z",
        ),
        "s-lote-mae",
        json!({"tipo": "revisao", "papel": "revisor", "slug": "rev", "parecer": "ajustes"}),
    );
    f2["estado"] = json!("fechada");
    gravar_sessao(&srv, &f2);
    let mut f3 = com_mae(
        sessao(
            "s-lote-f3",
            NO_ANA,
            ANA,
            Some("trabalho"),
            &pasta,
            "2026-12-19T12:03:00Z",
        ),
        "s-lote-mae",
        json!({"tipo": "aviso", "papel": "delegado"}),
    );
    f3["ultimo_turno_fim"] = json!({"turno": "t9", "motivo": "fim"});
    gravar_sessao(&srv, &f3);
    // Tentativa em erro superada por outra mais nova, do mesmo slug, papel e assunto.
    let mut f4 = com_mae(
        sessao(
            "s-lote-f4-erro",
            NO_ANA,
            ANA,
            Some("trabalho"),
            &pasta,
            "2026-12-19T12:04:00Z",
        ),
        "s-lote-mae",
        subchat("ops", "Parte B"),
    );
    f4["estado"] = json!("erro");
    f4["criada_em"] = json!("2026-12-19T09:10:00Z");
    gravar_sessao(&srv, &f4);
    let mut f5 = com_mae(
        sessao(
            "s-lote-f5-nova",
            NO_ANA,
            ANA,
            Some("trabalho"),
            &pasta,
            "2026-12-19T12:05:00Z",
        ),
        "s-lote-mae",
        subchat("ops", "Parte B"),
    );
    f5["criada_em"] = json!("2026-12-19T09:20:00Z");
    f5["fila"] = json!({"itens": [{"id": "x"}]});
    gravar_sessao(&srv, &f5);
    // Filha em área que a Ana não vê: entra na equipe (dono e nó), não no gasto (área).
    gravar_sessao(
        &srv,
        &com_gasto(
            com_mae(
                sessao(
                    "s-lote-f6-rh",
                    NO_ANA,
                    ANA,
                    Some("rh"),
                    &pasta_rh,
                    "2026-12-19T12:06:00Z",
                ),
                "s-lote-mae",
                subchat("rh", "Parte C"),
            ),
            &[("uso", json!({"custo": {"valor": "7.00", "moeda": "USD"}}))],
        ),
    );
    // Filha de outro dono e filha da Ana em nó sem acesso: fora da equipe e do gasto.
    gravar_sessao(
        &srv,
        &com_gasto(
            com_mae(
                sessao(
                    "s-lote-f7-bia",
                    NO_COMP,
                    BIA,
                    Some("trabalho"),
                    &pasta,
                    "2026-12-19T12:07:00Z",
                ),
                "s-lote-mae",
                subchat("bia", "Parte D"),
            ),
            &[("uso", json!({"custo": {"valor": "3.00", "moeda": "USD"}}))],
        ),
    );
    gravar_sessao(
        &srv,
        &com_mae(
            sessao(
                "s-lote-f8-fechado",
                NO_FECHADO,
                ANA,
                Some("trabalho"),
                &pasta,
                "2026-12-19T12:08:00Z",
            ),
            "s-lote-mae",
            subchat("fechado", "Parte E"),
        ),
    );
    let mut n1 = com_mae(
        sessao(
            "s-lote-n1",
            NO_ANA,
            ANA,
            Some("trabalho"),
            &pasta,
            "2026-12-19T12:09:00Z",
        ),
        "s-lote-f1",
        json!({"tipo": "consulta", "papel": "delegado", "slug": "qa", "assunto": "Dúvida"}),
    );
    n1["estado"] = json!("esperando_permissao");
    gravar_sessao(
        &srv,
        &com_gasto(
            n1,
            &[("uso", json!({"custo": {"valor": "0.20", "moeda": "USD"}}))],
        ),
    );
    gravar_sessao(
        &srv,
        &com_mae(
            sessao(
                "s-lote-b1",
                NO_ANA,
                ANA,
                Some("trabalho"),
                &pasta,
                "2026-12-19T12:10:00Z",
            ),
            "s-lote-n1",
            subchat("fundo", "Nível 3"),
        ),
    );
    gravar_sessao(
        &srv,
        &com_mae(
            sessao(
                "s-lote-t1",
                NO_ANA,
                ANA,
                Some("trabalho"),
                &pasta,
                "2026-12-19T12:11:00Z",
            ),
            "s-lote-b1",
            subchat("fundo4", "Nível 4"),
        ),
    );
    // Mãe que não existe e ciclo de duas sessões.
    gravar_sessao(
        &srv,
        &com_mae(
            sessao(
                "s-lote-orfa",
                NO_ANA,
                ANA,
                Some("trabalho"),
                &pasta,
                "2026-12-19T12:12:00Z",
            ),
            "s-lote-nao-existe",
            subchat("orfa", "Sem mãe"),
        ),
    );
    for (id, mae) in [
        ("s-lote-ciclo-a", "s-lote-ciclo-b"),
        ("s-lote-ciclo-b", "s-lote-ciclo-a"),
    ] {
        gravar_sessao(
            &srv,
            &com_mae(
                sessao(
                    id,
                    NO_ANA,
                    ANA,
                    Some("trabalho"),
                    &pasta,
                    "2026-12-19T12:13:00Z",
                ),
                mae,
                subchat("ciclo", "Volta"),
            ),
        );
    }
    // Sessões da Bia (uma delas com filha): nunca aparecem para a Ana.
    for i in 0..3 {
        gravar_sessao(
            &srv,
            &sessao(
                &format!("s-lote-bia-{i}"),
                NO_COMP,
                BIA,
                Some("trabalho"),
                &pasta,
                "2026-12-19T12:20:00Z",
            ),
        );
    }
    gravar_sessao(
        &srv,
        &com_mae(
            sessao(
                "s-lote-bia-filha",
                NO_COMP,
                BIA,
                Some("trabalho"),
                &pasta,
                "2026-12-19T12:21:00Z",
            ),
            "s-lote-bia-0",
            subchat("bia2", "Da Bia"),
        ),
    );

    // Permissões: pendentes, encerradas, `pendente` que não é `true` e sessão de outro dono.
    let perm = |sessao: &str, pedido: &str, pendente: Value| json!({"sessao": sessao, "no": NO_ANA, "pedido": pedido, "pendente": pendente, "titulo": "Rodar comando"});
    gravar_permissao(
        &srv,
        "s-lote-solta-00",
        "p1",
        perm("s-lote-solta-00", "p1", json!(true)),
    );
    gravar_permissao(
        &srv,
        "s-lote-solta-00",
        "p2",
        perm("s-lote-solta-00", "p2", json!(false)),
    );
    gravar_permissao(
        &srv,
        "s-lote-solta-01",
        "p1",
        perm("s-lote-solta-01", "p1", json!(1)),
    );
    gravar_permissao(
        &srv,
        "s-lote-solta-01",
        "p2",
        perm("s-lote-solta-01", "p2", json!("true")),
    );
    gravar_permissao(
        &srv,
        "s-lote-mae",
        "p1",
        perm("s-lote-mae", "p1", json!(true)),
    );
    for pedido in ["p1", "p2", "p3"] {
        gravar_permissao(
            &srv,
            "s-lote-n1",
            pedido,
            perm("s-lote-n1", pedido, json!(true)),
        );
    }
    gravar_permissao(
        &srv,
        "s-lote-f3",
        "p1",
        perm("s-lote-f3", "p1", json!(true)),
    );
    gravar_permissao(
        &srv,
        "s-lote-f7-bia",
        "p1",
        perm("s-lote-f7-bia", "p1", json!(true)),
    );
    gravar_permissao(
        &srv,
        "s-lote-no-fechado",
        "p1",
        perm("s-lote-no-fechado", "p1", json!(true)),
    );

    let app = montar_app(srv.clone(), Some(nucleo.clone()));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });
    let p = Pilha {
        porta,
        srv,
        nucleo,
        pasta_trabalho: pasta,
        _dir: dir,
    };

    // Progresso e conversas do Orquestrador das sessões da árvore (o que a equipe mostra).
    evento(
        &p,
        9001,
        NO_ANA,
        "s-lote-f1",
        "plano",
        json!({"passos": [
        {"titulo": "Ler o código", "estado": "concluido"},
        {"titulo": "Escrever o teste", "estado": "em_andamento"},
        {"titulo": "Entregar", "estado": "pendente"}]}),
    )
    .await;
    evento(
        &p,
        9002,
        NO_ANA,
        "s-lote-n1",
        "ferramenta",
        json!({"titulo": "Rodando a suíte", "tipo": "executar"}),
    )
    .await;
    // Evento de outro nó para a mesma sessão: não vale.
    evento(
        &p,
        9003,
        NO_COMP,
        "s-lote-b1",
        "plano",
        json!({"passos": [{"titulo": "Não é daqui", "estado": "em_andamento"}]}),
    )
    .await;
    let c_mae = conversa(&p, "s-lote-mae", "trabalhando", None).await;
    let c_f1 = conversa(&p, "s-lote-f1", "esperando", Some(c_mae)).await;
    let c_n1 = conversa(&p, "s-lote-n1", "trabalhando", Some(c_f1)).await;
    conversa(&p, "s-lote-solta-05", "esperando", None).await;
    // A mãe espera resposta da filha, e a filha da neta.
    for (origem, destino) in [(c_mae, c_f1), (c_f1, c_n1)] {
        sqlx::query(
            "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
             destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
             VALUES (?1, 'subchat', ?2, 0, ?3, 'Parte A', 'Faz e devolve', 'entregue', ?4, ?4)",
        )
        .bind(ANA)
        .bind(origem)
        .bind(destino)
        .bind(servico::nucleo::agora_ms())
        .execute(p.nucleo.pool_nucleo())
        .await
        .unwrap();
    }
    p
}

fn ids(v: &Value) -> Vec<String> {
    v["sessoes"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(|s| s["sessao"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn item<'a>(v: &'a Value, sid: &str) -> &'a Value {
    v["sessoes"]
        .as_array()
        .and_then(|l| l.iter().find(|s| s["sessao"] == sid))
        .unwrap_or_else(|| panic!("sessão {sid} na lista"))
}

fn instante(s: &Value) -> i128 {
    time::OffsetDateTime::parse(
        s["ultima_atividade"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap()
    .unix_timestamp_nanos()
}

/// A referência de um item: a projeção de uma sessão só, pelas funções que a lista usava antes
/// (e que o detalhe e os avisos seguem usando), mais os campos crus da rota do Caderno 1.
fn conferir_item(p: &Pilha, pessoa: &str, tabela: &TabelaPrecos, item: &Value, crua: &Value) {
    let sid = item["sessao"].as_str().unwrap();
    let equipe = servico::equipe::projetar_sessao_do_banco(&p.srv, pessoa, sid);
    assert_eq!(item["equipe"], json!(equipe), "equipe de {sid}");
    let gasto = servico::gasto::projetar_sessao_lista(&p.srv, pessoa, sid, tabela);
    assert_eq!(item["gasto"], json!(gasto), "gasto de {sid}");
    let pendentes = p.srv.banco.pendentes_da_sessao(sid).unwrap();
    assert_eq!(
        item["permissoes_pendentes"],
        json!(pendentes),
        "permissões de {sid}"
    );

    for k in [
        "no",
        "agente",
        "perfil",
        "pasta",
        "estado",
        "modo",
        "criada_em",
        "ultima_atividade",
    ] {
        assert_eq!(item[k], crua[k], "{k} de {sid}");
    }
    for k in ["area", "titulo", "modelo", "esforco", "contexto"] {
        assert_eq!(
            item[k],
            crua.get(k).cloned().unwrap_or(Value::Null),
            "{k} de {sid}"
        );
    }
    assert_eq!(
        item["interrompida"],
        crua.get("interrompida").cloned().unwrap_or(json!(false)),
        "interrompida de {sid}"
    );
    let fila = crua["fila"]["itens"].as_array().map_or(0, Vec::len);
    assert_eq!(item["itens_na_fila"], json!(fila), "fila de {sid}");
    assert!(item.get("comandos").is_none(), "comandos em {sid}");
}

/// Confere uma consulta inteira contra a rota do Caderno 1 (mesmos filtros) e a projeção de uma
/// sessão só. Devolve os identificadores na ordem da resposta.
async fn conferir_lista(
    p: &Pilha,
    tok: &str,
    pessoa: &str,
    consulta_v1: &str,
    consulta_c1: &str,
) -> Vec<String> {
    let r = req(
        p.porta,
        &format!("/api/v1/sessoes?limite=200{consulta_v1}"),
        tok,
    )
    .await;
    assert_eq!(r.status, 200, "{consulta_v1}: {}", r.texto());
    assert!(
        !r.texto().contains(MARCA_COMANDOS),
        "{consulta_v1}: `comandos` vazou na lista"
    );
    let v = r.json();
    assert!(
        v["proximo_cursor"].is_null(),
        "{consulta_v1}: tudo cabe em 200"
    );
    let c1 = req(p.porta, &format!("/v1/sessoes?{consulta_c1}"), tok).await;
    assert_eq!(c1.status, 200, "{consulta_c1}: {}", c1.texto());
    let cruas: HashMap<String, Value> = c1.json()["sessoes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["sessao"].as_str().unwrap().to_owned(), s.clone()))
        .collect();

    let lista = ids(&v);
    let vistos: BTreeSet<&String> = lista.iter().collect();
    assert_eq!(vistos.len(), lista.len(), "{consulta_v1}: sessão repetida");
    assert_eq!(
        vistos,
        cruas.keys().collect::<BTreeSet<_>>(),
        "{consulta_v1}: as mesmas sessões da rota do Caderno 1"
    );
    // Atividade mais recente primeiro; na mesma hora, o identificador maior primeiro.
    let itens = v["sessoes"].as_array().unwrap();
    for par in itens.windows(2) {
        let (a, b) = (&par[0], &par[1]);
        let chave = |s: &Value| (instante(s), s["sessao"].as_str().unwrap().to_owned());
        assert!(
            chave(a) > chave(b),
            "{consulta_v1}: ordem entre {} e {}",
            a["sessao"],
            b["sessao"]
        );
    }
    let tabela = TabelaPrecos::carregar_do_banco(p.nucleo.pool_nucleo()).await;
    for it in itens {
        let sid = it["sessao"].as_str().unwrap();
        conferir_item(p, pessoa, &tabela, it, &cruas[sid]);
    }
    lista
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lista_em_lote_e_igual_a_projecao_de_uma_sessao_so() {
    let p = subir().await;

    // A área toda: sessões soltas, empates, a sem rótulo que cai na área padrão, a do nó sem
    // acesso e a árvore inteira (menos a filha que está em `rh` e a da Bia).
    let trabalho = conferir_lista(&p, TOK_ANA, ANA, "&area=trabalho", "area=trabalho").await;
    assert_eq!(trabalho.len(), EM_TRABALHO, "{trabalho:?}");
    for sid in [
        "s-lote-sem-rotulo-padrao",
        "s-lote-no-fechado",
        "s-lote-t1",
        "s-lote-ciclo-a",
    ] {
        assert!(trabalho.iter().any(|x| x == sid), "{sid} em trabalho");
    }
    for sid in [
        "s-lote-f6-rh",
        "s-lote-f7-bia",
        "s-lote-bia-0",
        "s-lote-fin",
        "s-lote-sem-rotulo-fin",
    ] {
        assert!(!trabalho.iter().any(|x| x == sid), "{sid} fora de trabalho");
    }
    assert_eq!(
        &trabalho[..2],
        ["s-lote-ciclo-b", "s-lote-ciclo-a"],
        "empate pelo identificador"
    );

    // Sem área: só o que é de área que a Ana vê (`rh` fica fora, `fin` entra).
    let todas = conferir_lista(&p, TOK_ANA, ANA, "", "").await;
    assert_eq!(todas.len(), trabalho.len() + 2, "{todas:?}");
    assert!(!todas.iter().any(|x| x == "s-lote-f6-rh"));

    let fin = conferir_lista(&p, TOK_ANA, ANA, "&area=fin", "area=fin").await;
    assert_eq!(fin, ["s-lote-fin", "s-lote-sem-rotulo-fin"]);

    // Filtros: `estado` (v1.1) é o `estados` do Caderno 1; `no`, `agente` e `pasta` passam iguais.
    let estados = conferir_lista(
        &p,
        TOK_ANA,
        ANA,
        "&area=trabalho&estado=rodando,esperando_permissao",
        "area=trabalho&estados=rodando,esperando_permissao",
    )
    .await;
    assert_eq!(estados.len(), SOLTAS / 6 + 2, "{estados:?}");
    let no_comp = conferir_lista(&p, TOK_ANA, ANA, "&no=no-lote-comp", "no=no-lote-comp").await;
    assert_eq!(no_comp, ["s-lote-f2", "s-lote-fin"]);
    let pasta = p.pasta_trabalho.replace('/', "%2F");
    let por_pasta = conferir_lista(
        &p,
        TOK_ANA,
        ANA,
        &format!("&agente=claude&pasta={pasta}"),
        &format!("agente=claude&pasta={pasta}"),
    )
    .await;
    assert_eq!(
        por_pasta.len(),
        trabalho.len() - 1,
        "tudo de trabalho menos a sem rótulo"
    );
    assert!(
        conferir_lista(&p, TOK_ANA, ANA, "&agente=outro", "agente=outro")
            .await
            .is_empty()
    );

    // A Bia vê só as dela (inclusive a filha da árvore da Ana, sem a árvore).
    let mut bia = conferir_lista(&p, TOK_BIA, BIA, "&area=trabalho", "area=trabalho").await;
    bia.sort();
    assert_eq!(
        bia,
        [
            "s-lote-bia-0",
            "s-lote-bia-1",
            "s-lote-bia-2",
            "s-lote-bia-filha",
            "s-lote-f7-bia"
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn arvore_permissoes_e_gasto_saem_certos_na_lista() {
    let p = subir().await;
    let r = req(p.porta, "/api/v1/sessoes?limite=200&area=trabalho", TOK_ANA).await;
    assert_eq!(r.status, 200, "{}", r.texto());
    let v = r.json();

    // Mãe: as filhas que a Ana vê (a de `rh` entra na equipe; a da Bia e a do nó fechado, não),
    // com a neta e a bisneta; a trineta passa da profundidade 3.
    let mae = item(&v, "s-lote-mae");
    let delegados: BTreeSet<&str> = mae["equipe"]["delegados"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["sessao"].as_str())
        .collect();
    assert_eq!(
        delegados,
        BTreeSet::from([
            "s-lote-f1",
            "s-lote-f2",
            "s-lote-f3",
            "s-lote-f4-erro",
            "s-lote-f5-nova",
            "s-lote-f6-rh",
            "s-lote-n1",
            "s-lote-b1",
        ]),
        "{}",
        mae["equipe"]
    );
    assert!(mae["equipe"]["mae"].is_null());
    assert_eq!(mae["permissoes_pendentes"], 1);
    let delegado = |eq: &Value, sid: &str| -> Value {
        eq["delegados"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["sessao"] == sid)
            .cloned()
            .unwrap_or_else(|| panic!("{sid} entre os delegados: {eq}"))
    };
    let f1 = delegado(&mae["equipe"], "s-lote-f1");
    assert_eq!(f1["estado"], "trabalhando", "{f1}");
    assert_eq!(
        f1["plano_titulo"], "Escrever o teste",
        "o plano vem do último evento: {f1}"
    );
    assert_eq!(
        f1["esperando_resposta"].as_array().map(Vec::len),
        Some(1),
        "{f1}"
    );
    let n1 = delegado(&mae["equipe"], "s-lote-n1");
    assert_eq!(n1["estado"], "esperando", "{n1}");
    assert_eq!(n1["nivel"], 2, "{n1}");
    assert_eq!(delegado(&mae["equipe"], "s-lote-b1")["nivel"], 3);
    assert_eq!(delegado(&mae["equipe"], "s-lote-f4-erro")["superada"], true);
    assert_eq!(
        delegado(&mae["equipe"], "s-lote-f3")["estado"],
        "esperando",
        "permissão pendente"
    );
    assert_eq!(
        mae["equipe"]["esperando_resposta"].as_array().map(Vec::len),
        Some(1)
    );
    // Gasto da árvore: a própria (1,00) + f1 (0,50) + n1 (0,20); `rh`, Bia e nó fechado ficam fora.
    assert_eq!(
        mae["gasto"]["proprio"]["custo_micros"], 1_000_000,
        "{}",
        mae["gasto"]
    );
    assert_eq!(
        mae["gasto"]["total"]["custo_micros"], 1_700_000,
        "{}",
        mae["gasto"]
    );
    assert_eq!(
        mae["gasto"]["semanal_20x"]["usd"], 2100.0,
        "{}",
        mae["gasto"]
    );

    // Filha: a mãe no topo, a neta e a bisneta abaixo, e agora a trineta cabe (nível 3 dela).
    let f1 = item(&v, "s-lote-f1");
    assert_eq!(
        f1["equipe"]["mae"]["sessao"], "s-lote-mae",
        "{}",
        f1["equipe"]
    );
    let abaixo: BTreeSet<&str> = f1["equipe"]["delegados"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["sessao"].as_str())
        .collect();
    assert_eq!(
        abaixo,
        BTreeSet::from(["s-lote-n1", "s-lote-b1", "s-lote-t1"])
    );
    assert_eq!(item(&v, "s-lote-n1")["permissoes_pendentes"], 3);

    // Sessão solta: sem equipe, permissões só as que estão `pendente: true`.
    let solta = item(&v, "s-lote-solta-00");
    assert!(solta["equipe"]["mae"].is_null());
    assert_eq!(solta["equipe"]["delegados"], json!([]));
    assert_eq!(solta["equipe"]["resumo"]["total"], 0);
    assert_eq!(solta["permissoes_pendentes"], 1);
    assert_eq!(
        solta["gasto"]["proprio"]["custo_micros"], 250_000,
        "{}",
        solta["gasto"]
    );
    assert_eq!(
        item(&v, "s-lote-solta-01")["permissoes_pendentes"],
        0,
        "`1` e \"true\" não contam"
    );
    assert_eq!(item(&v, "s-lote-solta-03")["itens_na_fila"], 2);
    assert_eq!(item(&v, "s-lote-solta-05")["orq"]["situacao"], "esperando");
    assert!(
        item(&v, "s-lote-solta-06")["orq"].is_null(),
        "sessão sem conversa"
    );
    // A origem do pedido e o modo herdado estão gravados na sessão: a lista os lê do retrato em
    // lote, e o detalhe, do banco. Os dois têm de dizer o mesmo.
    assert_eq!(
        item(&v, "s-lote-solta-05")["orq"]["origem"]["tipo"],
        "app",
        "{}",
        item(&v, "s-lote-solta-05")["orq"]
    );
    assert_eq!(
        item(&v, "s-lote-solta-06")["modo_herdado_de"]["sessao"],
        "s-lote-mae"
    );
    for sid in [
        "s-lote-mae",
        "s-lote-f1",
        "s-lote-n1",
        "s-lote-solta-05",
        "s-lote-solta-06",
        "s-lote-solta-07",
    ] {
        let d = req(p.porta, &format!("/api/v1/sessoes/{sid}"), TOK_ANA).await;
        assert_eq!(d.status, 200, "{sid}: {}", d.texto());
        let d = d.json();
        let it = item(&v, sid);
        for k in ["orq", "funcionario", "modo_herdado_de", "trocou_por_limite"] {
            assert_eq!(it.get(k), d["sessao"].get(k), "{k} de {sid}");
        }
    }

    // Nó sem acesso: na lista, com as permissões dela, sem equipe, gasto zerado e sem base semanal.
    let fechado = item(&v, "s-lote-no-fechado");
    assert_eq!(fechado["permissoes_pendentes"], 1);
    assert_eq!(
        fechado["gasto"]["proprio"]["custo_micros"], 0,
        "{}",
        fechado["gasto"]
    );
    assert!(
        fechado["gasto"].get("semanal_20x").is_none(),
        "{}",
        fechado["gasto"]
    );
    // Órfã e ciclo não derrubam a lista.
    assert!(item(&v, "s-lote-orfa")["equipe"]["mae"].is_null());
    assert_eq!(
        item(&v, "s-lote-ciclo-a")["equipe"]["mae"]["sessao"],
        "s-lote-ciclo-b"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paginas_cobrem_a_lista_inteira_na_mesma_ordem() {
    let p = subir().await;
    let inteira = ids(
        &req(p.porta, "/api/v1/sessoes?limite=200&area=trabalho", TOK_ANA)
            .await
            .json(),
    );
    let mut juntas: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..40 {
        let caminho = match &cursor {
            Some(c) => format!("/api/v1/sessoes?limite=7&area=trabalho&cursor={c}"),
            None => "/api/v1/sessoes?limite=7&area=trabalho".to_owned(),
        };
        let r = req(p.porta, &caminho, TOK_ANA).await;
        assert_eq!(r.status, 200, "{}", r.texto());
        let v = r.json();
        let pagina = ids(&v);
        assert!(pagina.len() <= 7 && !pagina.is_empty(), "{pagina:?}");
        juntas.extend(pagina);
        match v["proximo_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    assert_eq!(juntas, inteira);

    // Recusas de sempre.
    for caminho in [
        "/api/v1/sessoes?limite=0",
        "/api/v1/sessoes?limite=201",
        "/api/v1/sessoes?limite=abc",
        "/api/v1/sessoes?cursor=%21%21",
    ] {
        assert_eq!(
            req(p.porta, caminho, TOK_ANA).await.status,
            400,
            "{caminho}"
        );
    }
    // Área que a pessoa não vê ou que não existe: a mesma recusa da rota do Caderno 1.
    for a in ["rh", "nao-existe"] {
        let v1 = req(p.porta, &format!("/api/v1/sessoes?area={a}"), TOK_ANA).await;
        let c1 = req(p.porta, &format!("/v1/sessoes?area={a}"), TOK_ANA).await;
        assert!(v1.status == 403 || v1.status == 404, "{a}: {}", v1.texto());
        assert_eq!(v1.status, c1.status, "{a}");
        assert_eq!(
            v1.json()["erro"]["codigo"],
            c1.json()["erro"]["codigo"],
            "{a}"
        );
    }
}

/// O que segurou a lista em produção: uma ida síncrona ao banco por leitura, por item. Com a
/// lista em lote, o pedido atravessa a ponte o mesmo número de vezes com 1 ou com 200 itens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn travessias_da_ponte_nao_crescem_com_a_pagina() {
    let p = subir().await;
    let medir = |caminho: &'static str| {
        let p = &p;
        async move {
            // Algumas vezes, e vale a menor: outra tarefa do serviço pode cruzar a ponte no meio.
            let mut menor = u64::MAX;
            let mut itens = 0;
            for _ in 0..3 {
                let antes = p.srv.banco.travessias_da_ponte();
                let r = req(p.porta, caminho, TOK_ANA).await;
                let depois = p.srv.banco.travessias_da_ponte();
                assert_eq!(r.status, 200, "{}", r.texto());
                itens = ids(&r.json()).len();
                menor = menor.min(depois - antes);
            }
            (menor, itens)
        }
    };
    let (com_um, n_um) = medir("/api/v1/sessoes?limite=1&area=trabalho").await;
    let (com_todos, n_todos) = medir("/api/v1/sessoes?limite=200&area=trabalho").await;
    assert_eq!(n_um, 1);
    assert_eq!(n_todos, EM_TRABALHO, "a área inteira, com a árvore");
    assert_eq!(
        com_todos, com_um,
        "a lista de {n_todos} itens atravessou a ponte {com_todos} vezes; a de 1 item, {com_um}"
    );
    assert!(com_um <= 8, "travessias por pedido: {com_um}");

    // Para comparar: a projeção de uma sessão só, item a item (o que a lista fazia), atravessa
    // a ponte várias vezes por item.
    let tabela = TabelaPrecos::carregar_do_banco(p.nucleo.pool_nucleo()).await;
    let lista = ids(
        &req(p.porta, "/api/v1/sessoes?limite=200&area=trabalho", TOK_ANA)
            .await
            .json(),
    );
    let antes = p.srv.banco.travessias_da_ponte();
    for sid in &lista {
        let _ = p.srv.banco.pendentes_da_sessao(sid);
        let _ = servico::equipe::projetar_sessao_do_banco(&p.srv, ANA, sid);
        let _ = servico::gasto::projetar_sessao_lista(&p.srv, ANA, sid, &tabela);
    }
    let por_item = p.srv.banco.travessias_da_ponte() - antes;
    assert!(
        por_item >= 7 * lista.len() as u64,
        "a projeção item a item atravessa a ponte ao menos 7 vezes por sessão: {por_item} em {}",
        lista.len()
    );
}
