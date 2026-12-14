//! `servico operar legado sincronizar --origem <snapshot .db> [--incluir-vivos] [--ensaiar] --json`
//! (fatia 1): traz para o banco vivo do CorpPane o que o Orquestrador antigo
//! criou ou mudou depois do `migrar-legado` de 10/12, e pode rodar quantas vezes for preciso até o
//! corte. Roda dentro do servidor, pelo soquete do operador local (`operador_local.rs`).
//!
//! Tabelas desta fatia, nesta ordem: `conversas`, `itens`, `entregas`, `trocas`, `duvidas`,
//! `agendados`, `retomadas`.
//!
//! ## Origem
//!
//! Um snapshot do `orquestrador.db` antigo (`sqlite3 -readonly … "VACUUM INTO '…'"`), aberto só
//! para leitura (`mode=ro`, `immutable=1`). Arquivo com `-wal` ao lado é recusado: é o banco vivo,
//! não um snapshot.
//!
//! ## Ids (mapa `legado_mapa`, migração 104)
//!
//! Cada linha do antigo ganha uma entrada `(tabela, id_antigo) → id_novo`, decidida uma vez só:
//!
//! 1. **Adotada:** o CorpPane já tem a linha com o mesmo id, o mesmo `email` e o mesmo
//!    `criado_em` (veio do `migrar-legado` de 10/12). `id_novo = id_antigo`.
//! 2. **Importada no mesmo número:** o id está livre no CorpPane. `id_novo = id_antigo`, para que
//!    "" escrito em mensagem, wiki ou memória continue apontando para a mesma conversa.
//! 3. **Importada deslocada:** o id já é de outra linha do CorpPane (as conversas –3675 e
//!    os itens –4499 que o CorpPane criou sozinho). `id_novo = id_antigo + 100000`
//!    ([`DESLOCAMENTO_ID`]); se também estiver ocupado, soma de novo. O relatório lista os pares.
//!
//! Toda chave estrangeira de dentro da fatia passa pelo mapa (`conversa_id`, `item_id`,
//! `mae_id`, `item_origem`, `origem_conversa_id`, `destino_conversa_id`, `entrega_id`), e também
//! as referências dentro de JSON (`trocas.cadeia` `"conv-N"`, `agendados.evento_filtro`
//! `entrega`/`conversa`/`duvida`). Chave para fora da fatia (`funcionario_id`, `startup_id`,
//! `revisor_id`, `lote`) fica com o número do antigo, como no `migrar-legado` (identidade), até a
//! fatia que sincronizar aquela tabela. Chave que já não tinha alvo no antigo também fica como
//! está (contada em `fk_orfa_no_antigo`).
//!
//! ## Linhas vivas
//!
//! Enquanto o antigo está no ar, uma linha em estado que o CorpPane executaria (item pendente,
//! agendado armado, entrega aprovada, troca aberta, dúvida aberta, retomada ativa) **não entra**:
//! o CorpPane dispararia em paralelo com o antigo. Ela fica `pulada` com o motivo
//! `vivo_no_antigo` (e o estado, em `vivos_por_estado`) e entra sozinha na rodada em que chegar a
//! um estado final. Na rodada do corte, com o antigo parado, `--incluir-vivos` traz todas como
//! estão. A coluna `conversas.rodando` (turno do processo do antigo) entra sempre como `0`.
//!
//! ## Regra de conflito (fusão de três vias por coluna)
//!
//! O mapa guarda, por coluna, o resumo do valor que a sincronização deixou combinado na última
//! rodada (`base`). Em cada rodada, para cada coluna da linha já mapeada:
//!
//! - o antigo não mudou (desejado = base): nada;
//! - o antigo mudou e o CorpPane não (atual = base): grava o valor do antigo (`atualizada`);
//! - o antigo mudou e o CorpPane já tem o mesmo valor: só a base anda;
//! - **os dois mudaram: fica o valor do CorpPane** e a coluna entra em `conflitos` (uma vez por
//!   mudança do antigo; a base anda para não repetir o aviso na rodada seguinte).
//!
//! Na adoção (primeira vez que uma linha do 10/12 é vista) não há base: coluna diferente entre os
//! dois vai para quem mexeu por último, pela marca de tempo da tabela (`atualizado_em`, ou o maior
//! entre `entregue_em`/`decidido_em`/`respondida_em`…); empate fica com o antigo. Quando o
//! CorpPane ganha, as colunas diferentes entram em `conflitos`.
//!
//! Linha mapeada que sumiu do CorpPane (apagada lá) não volta: `pulada`, `apagada_no_corppane`.
//!
//! ## Gravação
//!
//! Tudo numa transação (`BEGIN IMMEDIATE`). `--ensaiar` faz tudo e desfaz no fim (o relatório é o
//! que a rodada faria). Rodada que não muda nada não escreve nada (nem a linha de
//! `legado_sincronizacoes`); a que muda grava o relatório lá.
//!
//! ## Relatório
//!
//! Por tabela: `antigo` (linhas no snapshot) = `importada` + `adotada` + `atualizada` +
//! `sem_mudanca` + `pulada` (conferido em `confere`), com `motivos` dos pulos, `conflitos`,
//! colunas do antigo sem lugar no CorpPane (`colunas_sem_destino`, com quantas linhas tinham
//! valor), `ids_deslocados` e as contagens de chaves pendentes e órfãs.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{Connection, SqlitePool};

/// Soma ao id do antigo quando o mesmo número já é de outra linha do CorpPane.
pub const DESLOCAMENTO_ID: i64 = 100_000;
/// Quantos exemplos de conflito o relatório traz por tabela.
const MAX_EXEMPLOS: usize = 50;
/// Linhas por `SELECT … WHERE id IN (…)` (abaixo do teto de variáveis do SQLite).
const LOTE_IDS: usize = 500;

/// Opções de uma rodada.
#[derive(Debug, Clone)]
pub struct OpcoesSincronizar {
    pub origem: PathBuf,
    pub ensaiar: bool,
    pub incluir_vivos: bool,
    /// Quem pediu (vai para `legado_sincronizacoes`).
    pub pessoa: String,
}

/// Chave estrangeira de uma tabela.
struct Fk {
    coluna: &'static str,
    alvo: &'static str,
    obrigatoria: bool,
}

/// Como uma tabela da fatia se sincroniza.
struct Espec {
    nome: &'static str,
    fks: &'static [Fk],
    /// Estados finais: fora deles, a linha é viva (não entra sem `--incluir-vivos`).
    /// `None`: a tabela não tem linha viva.
    finais: Option<&'static [&'static str]>,
    /// Colunas de tempo que dizem quem mexeu por último (maior delas), para a adoção.
    marca: &'static [&'static str],
}

const fn fk(coluna: &'static str, alvo: &'static str, obrigatoria: bool) -> Fk {
    Fk {
        coluna,
        alvo,
        obrigatoria,
    }
}

const TABELAS: &[Espec] = &[
    Espec {
        nome: "conversas",
        fks: &[
            fk("item_origem", "itens", false),
            fk("mae_id", "conversas", false),
        ],
        finais: None,
        marca: &["atualizado_em", "ultima_atividade"],
    },
    Espec {
        nome: "itens",
        fks: &[fk("conversa_id", "conversas", false)],
        finais: Some(&["entregue", "cancelado", "erro"]),
        marca: &["entregue_em", "decidido_em", "criado_em"],
    },
    Espec {
        nome: "entregas",
        fks: &[fk("conversa_id", "conversas", true)],
        finais: Some(&[
            "no_ar",
            "retirada",
            "falhou",
            "suprimido",
            "recusada",
            "cancelada",
        ]),
        marca: &["atualizado_em"],
    },
    Espec {
        nome: "trocas",
        fks: &[
            fk("origem_conversa_id", "conversas", false),
            fk("destino_conversa_id", "conversas", false),
            fk("entrega_id", "entregas", false),
        ],
        finais: Some(&["devolvida", "erro", "cancelada", "descartada"]),
        marca: &["atualizado_em"],
    },
    Espec {
        nome: "duvidas",
        fks: &[
            fk("conversa_id", "conversas", true),
            fk("item_id", "itens", false),
        ],
        finais: Some(&["entregue", "descartada"]),
        marca: &["entregue_em", "respondida_em", "mandando_em", "criado_em"],
    },
    Espec {
        nome: "agendados",
        fks: &[
            fk("conversa_id", "conversas", false),
            fk("item_id", "itens", false),
        ],
        finais: Some(&["mandado", "cancelado"]),
        marca: &["atualizado_em"],
    },
    Espec {
        nome: "retomadas",
        fks: &[
            fk("item_id", "itens", true),
            fk("conversa_id", "conversas", true),
        ],
        finais: Some(&["esgotada", "ja_terminou", "parada", "resolvida"]),
        marca: &["atualizado_em"],
    },
];

/// Colunas do antigo com outro nome no CorpPane.
fn nome_no_destino(coluna: &str) -> &str {
    match coluna {
        "area_ratoeira" => "area_trabalho",
        c => c,
    }
}

/// O que a rodada faz com uma linha do antigo.
#[derive(Debug, Clone)]
enum Acao {
    /// Já está no mapa: fusão de três vias contra a base.
    Mapeada {
        id_novo: i64,
        base: Map<String, Value>,
    },
    /// Mesma linha do `migrar-legado`: entra no mapa com o id dela.
    Adotar {
        id_novo: i64,
    },
    /// Linha nova: `INSERT` com este id.
    Importar {
        id_novo: i64,
    },
    Pular {
        motivo: String,
    },
}

/// Linha leve do antigo para a decisão de ids.
struct Leve {
    id: i64,
    email: String,
    criado_em: Option<i64>,
    estado: String,
}

#[derive(Default)]
struct RelTabela {
    antigo: u64,
    importada: u64,
    adotada: u64,
    atualizada: u64,
    sem_mudanca: u64,
    pulada: u64,
    motivos: BTreeMap<String, u64>,
    vivos_por_estado: BTreeMap<String, u64>,
    colunas_atualizadas: BTreeMap<String, u64>,
    linhas_com_conflito: u64,
    conflitos_por_coluna: BTreeMap<String, u64>,
    exemplos_conflito: Vec<Value>,
    colunas_sem_destino: BTreeMap<String, u64>,
    ids_deslocados: Vec<(i64, i64)>,
    fk_pendente: BTreeMap<String, u64>,
    fk_orfa_no_antigo: BTreeMap<String, u64>,
    avisos: BTreeMap<String, u64>,
    escritas: u64,
}

impl RelTabela {
    fn pular(&mut self, motivo: &str) {
        self.pulada += 1;
        *self.motivos.entry(motivo.to_owned()).or_default() += 1;
    }

    fn json(&self) -> Value {
        let soma = self.importada + self.adotada + self.atualizada + self.sem_mudanca + self.pulada;
        json!({
            "antigo": self.antigo,
            "importada": self.importada,
            "adotada": self.adotada,
            "atualizada": self.atualizada,
            "sem_mudanca": self.sem_mudanca,
            "pulada": self.pulada,
            "confere": soma == self.antigo,
            "motivos": self.motivos,
            "vivos_por_estado": self.vivos_por_estado,
            "colunas_atualizadas": self.colunas_atualizadas,
            "conflitos": {
                "linhas": self.linhas_com_conflito,
                "por_coluna": self.conflitos_por_coluna,
                "exemplos": self.exemplos_conflito,
            },
            "colunas_sem_destino": self.colunas_sem_destino,
            "ids_deslocados": self.ids_deslocados.iter().map(|(a, n)| json!([a, n])).collect::<Vec<_>>(),
            "fk_pendente": self.fk_pendente,
            "fk_orfa_no_antigo": self.fk_orfa_no_antigo,
            "avisos": self.avisos,
            "escritas": self.escritas,
        })
    }
}

fn erro_sql(contexto: &str) -> impl Fn(sqlx::Error) -> String + '_ {
    move |e| format!("{contexto}: {e}")
}

/// Resumo de um valor (16 hex do sha256 do JSON).
fn resumo(v: &Value) -> String {
    let texto = v.to_string();
    Sha256::digest(texto.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn identificador_ok(nome: &str) -> bool {
    !nome.is_empty()
        && nome
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

async fn colunas(conn: &mut SqliteConnection, tabela: &str) -> Result<Vec<String>, String> {
    let nomes: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info(?1)")
        .bind(tabela)
        .fetch_all(&mut *conn)
        .await
        .map_err(erro_sql("ler colunas"))?;
    for n in &nomes {
        if !identificador_ok(n) {
            return Err(format!("coluna com nome inesperado em {tabela}: {n}"));
        }
    }
    Ok(nomes)
}

/// `json_object('c1', "c1", …)` das colunas dadas.
fn expr_json(cols: &[String]) -> String {
    let partes: Vec<String> = cols.iter().map(|c| format!("'{c}', \"{c}\"")).collect();
    format!("json_object({})", partes.join(", "))
}

fn como_i64(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn marca_de(linha: &Map<String, Value>, colunas: &[&str]) -> i64 {
    colunas
        .iter()
        .filter_map(|c| como_i64(linha.get(*c)))
        .max()
        .unwrap_or(0)
}

fn bind_valor<'q>(
    q: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
    v: &Value,
) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
    match v {
        Value::Null => q.bind(None::<i64>),
        Value::Bool(b) => q.bind(i64::from(*b)),
        Value::Number(n) => match n.as_i64() {
            Some(i) => q.bind(i),
            None => q.bind(n.as_f64()),
        },
        Value::String(s) => q.bind(s.clone()),
        outro => q.bind(outro.to_string()),
    }
}

/// Lê as linhas de `tabela` como objetos JSON (texto), por id.
async fn ler_linhas(
    conn: &mut SqliteConnection,
    tabela: &str,
    cols: &[String],
    ids: Option<&[i64]>,
) -> Result<HashMap<i64, String>, String> {
    let expr = expr_json(cols);
    let mut saida = HashMap::new();
    match ids {
        None => {
            let sql = format!("SELECT id, {expr} FROM \"{tabela}\"");
            let linhas: Vec<(i64, String)> = sqlx::query_as(&sql)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| format!("ler {tabela}: {e}"))?;
            saida.extend(linhas);
        }
        Some(ids) => {
            for lote in ids.chunks(LOTE_IDS) {
                let marcas = vec!["?"; lote.len()].join(",");
                let sql = format!("SELECT id, {expr} FROM \"{tabela}\" WHERE id IN ({marcas})");
                let mut q = sqlx::query_as::<_, (i64, String)>(&sql);
                for id in lote {
                    q = q.bind(*id);
                }
                let linhas = q
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| format!("ler {tabela}: {e}"))?;
                saida.extend(linhas);
            }
        }
    }
    Ok(saida)
}

fn objeto(texto: &str, tabela: &str) -> Result<Map<String, Value>, String> {
    match serde_json::from_str::<Value>(texto) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(format!("linha ilegível em {tabela}")),
    }
}

/// Abre o snapshot do antigo só para leitura. Recusa link, o que não é arquivo e banco com `-wal`
/// ao lado (banco vivo).
async fn abrir_origem(origem: &Path) -> Result<SqliteConnection, String> {
    let meta = std::fs::symlink_metadata(origem)
        .map_err(|e| format!("origem {}: {e}", origem.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "origem {} tem de ser um arquivo SQLite regular (não link)",
            origem.display()
        ));
    }
    let mut wal = origem.as_os_str().to_owned();
    wal.push("-wal");
    if Path::new(&wal).exists() {
        return Err(format!(
            "origem {} tem -wal ao lado: é banco vivo; use um snapshot (sqlite3 -readonly <db> \"VACUUM INTO '<arquivo>'\")",
            origem.display()
        ));
    }
    let opcoes = SqliteConnectOptions::new()
        .filename(origem)
        .read_only(true)
        .immutable(true)
        .create_if_missing(false);
    SqliteConnection::connect_with(&opcoes)
        .await
        .map_err(|e| format!("abrir origem {}: {e}", origem.display()))
}

/// Uma tabela já lida do antigo (antes de abrir a transação no CorpPane).
struct Origem {
    /// Colunas do antigo.
    cols: Vec<String>,
    leves: Vec<Leve>,
    /// Linha inteira (objeto JSON em texto), por id.
    linhas: HashMap<i64, String>,
}

async fn ler_origem(conn: &mut SqliteConnection) -> Result<HashMap<&'static str, Origem>, String> {
    let mut saida = HashMap::new();
    for e in TABELAS {
        let cols = colunas(conn, e.nome).await?;
        if cols.is_empty() {
            return Err(format!("origem sem a tabela {}", e.nome));
        }
        for obrig in ["id", "email", "criado_em"] {
            if !cols.iter().any(|c| c == obrig) {
                return Err(format!("origem: {} sem a coluna {obrig}", e.nome));
            }
        }
        let tem_estado = cols.iter().any(|c| c == "estado");
        let sql = format!(
            "SELECT id, email, criado_em, {} FROM \"{}\" ORDER BY id",
            if tem_estado { "estado" } else { "''" },
            e.nome
        );
        let leves: Vec<(i64, String, Option<i64>, Option<String>)> = sqlx::query_as(&sql)
            .fetch_all(&mut *conn)
            .await
            .map_err(|er| format!("ler {} da origem: {er}", e.nome))?;
        let leves = leves
            .into_iter()
            .map(|(id, email, criado_em, estado)| Leve {
                id,
                email,
                criado_em,
                estado: estado.unwrap_or_default(),
            })
            .collect();
        let linhas = ler_linhas(conn, e.nome, &cols, None).await?;
        saida.insert(
            e.nome,
            Origem {
                cols,
                leves,
                linhas,
            },
        );
    }
    Ok(saida)
}

/// Executa uma rodada. Devolve o relatório.
pub async fn sincronizar(
    pool: &SqlitePool,
    op: &OpcoesSincronizar,
    agora_ms: i64,
) -> Result<Value, String> {
    let mut conn_origem = abrir_origem(&op.origem).await?;
    let origem = ler_origem(&mut conn_origem).await;
    let _ = conn_origem.close().await;
    let origem = origem?;

    let mut conn = pool
        .acquire()
        .await
        .map_err(erro_sql("conexão do núcleo"))?;
    let mut tx = Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
        .await
        .map_err(erro_sql("abrir transação"))?;
    let r = rodada(&mut tx, &origem, op, agora_ms).await;
    match r {
        Ok((relatorio, escritas)) => {
            if op.ensaiar || escritas == 0 {
                tx.rollback().await.map_err(erro_sql("desfazer"))?;
            } else {
                sqlx::query(
                    "INSERT INTO legado_sincronizacoes \
                     (origem, incluir_vivos, pessoa, relatorio, iniciado_em, terminado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .bind(op.origem.display().to_string())
                .bind(i64::from(op.incluir_vivos))
                .bind(&op.pessoa)
                .bind(relatorio.to_string())
                .bind(agora_ms)
                .bind(crate::nucleo::estado::agora_ms())
                .execute(&mut *tx)
                .await
                .map_err(erro_sql("gravar a rodada"))?;
                tx.commit().await.map_err(erro_sql("confirmar"))?;
            }
            Ok(relatorio)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// Mapa já gravado: tabela → id antigo → (id novo, base).
type MapaGravado = HashMap<String, HashMap<i64, (i64, Map<String, Value>)>>;

async fn ler_mapa(conn: &mut SqliteConnection) -> Result<MapaGravado, String> {
    let linhas: Vec<(String, i64, i64, String)> =
        sqlx::query_as("SELECT tabela, id_antigo, id_novo, base FROM legado_mapa")
            .fetch_all(&mut *conn)
            .await
            .map_err(erro_sql("ler legado_mapa"))?;
    let mut m: MapaGravado = HashMap::new();
    for (t, a, n, base) in linhas {
        let base = match serde_json::from_str::<Value>(&base) {
            Ok(Value::Object(o)) => o,
            _ => Map::new(),
        };
        m.entry(t).or_default().insert(a, (n, base));
    }
    Ok(m)
}

async fn rodada(
    conn: &mut SqliteConnection,
    origem: &HashMap<&'static str, Origem>,
    op: &OpcoesSincronizar,
    agora_ms: i64,
) -> Result<(Value, u64), String> {
    let mapa = ler_mapa(conn).await?;
    let vazio = HashMap::new();

    // ---- Fase A: o id novo de cada linha do antigo, para todas as tabelas, antes de gravar.
    let mut acoes: HashMap<&'static str, Vec<(i64, Acao)>> = HashMap::new();
    // Ids que valem para remapear chave estrangeira (linhas que existem ou vão existir no
    // CorpPane nesta rodada).
    let mut ids: HashMap<&'static str, HashMap<i64, i64>> = HashMap::new();
    let mut rels: BTreeMap<&'static str, RelTabela> = BTreeMap::new();
    for e in TABELAS {
        let Some(org) = origem.get(e.nome) else {
            return Err(format!("origem sem {}", e.nome));
        };
        let rel = rels.entry(e.nome).or_default();
        let gravado = mapa.get(e.nome).unwrap_or(&vazio);
        let destino: Vec<(i64, String, Option<i64>)> =
            sqlx::query_as(&format!("SELECT id, email, criado_em FROM \"{}\"", e.nome))
                .fetch_all(&mut *conn)
                .await
                .map_err(|er| format!("ler {} do núcleo: {er}", e.nome))?;
        let destino: HashMap<i64, (String, Option<i64>)> = destino
            .into_iter()
            .map(|(id, email, c)| (id, (email, c)))
            .collect();
        let mut usados: HashSet<i64> = destino.keys().copied().collect();
        let novos_gravados: HashSet<i64> = gravado.values().map(|(n, _)| *n).collect();
        usados.extend(novos_gravados.iter().copied());
        let ids_t = ids.entry(e.nome).or_default();
        let mut lista = Vec::with_capacity(org.leves.len());
        for l in &org.leves {
            rel.antigo += 1;
            let vivo = !op.incluir_vivos
                && e.finais
                    .is_some_and(|finais| !finais.contains(&l.estado.as_str()));
            let acao = if let Some((n, base)) = gravado.get(&l.id) {
                if !destino.contains_key(n) {
                    Acao::Pular {
                        motivo: "apagada_no_corppane".to_owned(),
                    }
                } else {
                    ids_t.insert(l.id, *n);
                    if vivo {
                        Acao::Pular {
                            motivo: "vivo_no_antigo".to_owned(),
                        }
                    } else {
                        Acao::Mapeada {
                            id_novo: *n,
                            base: base.clone(),
                        }
                    }
                }
            } else if destino
                .get(&l.id)
                .is_some_and(|(email, c)| *email == l.email && *c == l.criado_em)
                && !novos_gravados.contains(&l.id)
            {
                // A mesma linha do `migrar-legado`: vale para as chaves mesmo se viva.
                ids_t.insert(l.id, l.id);
                if vivo {
                    Acao::Pular {
                        motivo: "vivo_no_antigo".to_owned(),
                    }
                } else {
                    Acao::Adotar { id_novo: l.id }
                }
            } else if vivo {
                Acao::Pular {
                    motivo: "vivo_no_antigo".to_owned(),
                }
            } else {
                let mut n = l.id;
                while usados.contains(&n) {
                    n = n.saturating_add(DESLOCAMENTO_ID);
                }
                usados.insert(n);
                if n != l.id {
                    rel.ids_deslocados.push((l.id, n));
                }
                ids_t.insert(l.id, n);
                Acao::Importar { id_novo: n }
            };
            if vivo {
                *rel.vivos_por_estado.entry(l.estado.clone()).or_default() += 1;
            }
            lista.push((l.id, acao));
        }
        acoes.insert(e.nome, lista);
    }

    // Ids do antigo por tabela (para separar chave pendente de chave órfã).
    let existe_no_antigo: HashMap<&'static str, HashSet<i64>> = origem
        .iter()
        .map(|(t, o)| (*t, o.leves.iter().map(|l| l.id).collect()))
        .collect();

    // ---- Fase B: grava tabela por tabela.
    let mut escritas_total = 0u64;
    for e in TABELAS {
        let (Some(org), Some(lista)) = (origem.get(e.nome), acoes.get(e.nome)) else {
            continue;
        };
        let mut rel = rels.remove(e.nome).unwrap_or_default();
        let cols_destino = colunas(conn, e.nome).await?;
        let destino_set: HashSet<&str> = cols_destino.iter().map(String::as_str).collect();
        // Colunas do antigo que têm lugar no CorpPane (já com o nome de lá), menos o id.
        let mut cols_comuns: Vec<(String, String)> = Vec::new();
        let mut sem_destino: Vec<String> = Vec::new();
        for c in &org.cols {
            if c == "id" {
                continue;
            }
            let d = nome_no_destino(c);
            if destino_set.contains(d) {
                cols_comuns.push((c.clone(), d.to_owned()));
            } else {
                sem_destino.push(c.clone());
            }
        }
        let cols_alvo: Vec<String> = cols_comuns.iter().map(|(_, d)| d.clone()).collect();
        let mut cols_leitura = vec!["id".to_owned()];
        cols_leitura.extend(cols_alvo.iter().cloned());

        // Linhas atuais do CorpPane que a rodada compara (mapeadas e adotadas).
        let ids_comparar: Vec<i64> = lista
            .iter()
            .filter_map(|(_, a)| match a {
                Acao::Mapeada { id_novo, .. } | Acao::Adotar { id_novo } => Some(*id_novo),
                _ => None,
            })
            .collect();
        let atuais = ler_linhas(conn, e.nome, &cols_leitura, Some(ids_comparar.as_slice())).await?;

        // Sessões já usadas no CorpPane (conversas: UNIQUE(email, sessao)).
        let mut sessoes: HashMap<(String, String), i64> = HashMap::new();
        if e.nome == "conversas" {
            let s: Vec<(i64, String, String)> =
                sqlx::query_as("SELECT id, email, sessao FROM conversas WHERE sessao IS NOT NULL")
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(erro_sql("ler sessões"))?;
            sessoes = s.into_iter().map(|(id, em, se)| ((em, se), id)).collect();
        }
        // Retomadas: UNIQUE(item_id).
        let mut retomada_do_item: HashMap<i64, i64> = HashMap::new();
        if e.nome == "retomadas" {
            let s: Vec<(i64, i64)> = sqlx::query_as("SELECT id, item_id FROM retomadas")
                .fetch_all(&mut *conn)
                .await
                .map_err(erro_sql("ler retomadas"))?;
            retomada_do_item = s.into_iter().map(|(id, item)| (item, id)).collect();
        }

        for (id_antigo, acao) in lista {
            let Some(texto) = org.linhas.get(id_antigo) else {
                rel.pular("sumiu_da_origem");
                continue;
            };
            let antiga = objeto(texto, e.nome)?;
            for c in &sem_destino {
                let v = antiga.get(c).unwrap_or(&Value::Null);
                let vazio = matches!(v, Value::Null)
                    || v.as_str()
                        .is_some_and(|s| s.is_empty() || s == "[]" || s == "{}");
                if !vazio {
                    *rel.colunas_sem_destino.entry(c.clone()).or_default() += 1;
                }
            }
            let id_novo = match acao {
                Acao::Pular { motivo } => {
                    rel.pular(motivo);
                    continue;
                }
                Acao::Mapeada { id_novo, .. }
                | Acao::Adotar { id_novo }
                | Acao::Importar { id_novo } => *id_novo,
            };
            // Linha desejada no CorpPane.
            let mut desejada: Map<String, Value> = Map::new();
            for (o, d) in &cols_comuns {
                desejada.insert(d.clone(), antiga.get(o).cloned().unwrap_or(Value::Null));
            }
            let mut pular_por: Option<String> = None;
            for f in e.fks {
                let Some(v) = desejada.get(f.coluna) else {
                    continue;
                };
                let Some(velho) = como_i64(Some(v)) else {
                    continue;
                };
                let mapa_alvo = ids.get(f.alvo);
                if let Some(novo) = mapa_alvo.and_then(|m| m.get(&velho)) {
                    desejada.insert(f.coluna.to_owned(), json!(novo));
                } else if existe_no_antigo
                    .get(f.alvo)
                    .is_some_and(|s| s.contains(&velho))
                {
                    // O alvo existe no antigo mas não entrou (vivo ou apagado no CorpPane).
                    *rel.fk_pendente.entry(f.coluna.to_owned()).or_default() += 1;
                    if f.obrigatoria {
                        pular_por = Some(format!("fk_pendente:{}", f.coluna));
                    } else {
                        desejada.insert(f.coluna.to_owned(), Value::Null);
                    }
                } else {
                    *rel.fk_orfa_no_antigo
                        .entry(f.coluna.to_owned())
                        .or_default() += 1;
                }
            }
            if let Some(m) = pular_por {
                rel.pular(&m);
                continue;
            }
            remapear_json(e.nome, &mut desejada, &ids);
            if e.nome == "conversas" {
                desejada.insert("rodando".to_owned(), json!(0));
                desejada.insert("rodando_desde".to_owned(), Value::Null);
                desejada.retain(|k, _| destino_set.contains(k.as_str()));
                // Sessão já usada por outra conversa do CorpPane: entra sem sessão.
                let email = desejada
                    .get("email")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if let Some(s) = desejada.get("sessao").and_then(Value::as_str) {
                    let chave = (email, s.to_owned());
                    match sessoes.get(&chave).copied() {
                        Some(outra) if outra != id_novo => {
                            desejada.insert("sessao".to_owned(), Value::Null);
                            *rel.avisos
                                .entry("sessao_de_outra_conversa".to_owned())
                                .or_default() += 1;
                        }
                        _ => {
                            sessoes.insert(chave, id_novo);
                        }
                    }
                }
            }
            if e.nome == "retomadas"
                && let Some(item) = como_i64(desejada.get("item_id"))
                && retomada_do_item.get(&item).is_some_and(|r| *r != id_novo)
            {
                rel.pular("retomada_do_item_ja_existe");
                continue;
            }
            let desejada_resumo: Map<String, Value> = desejada
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(resumo(v))))
                .collect();

            match acao {
                Acao::Importar { .. } => {
                    inserir(conn, e.nome, id_novo, &desejada).await?;
                    gravar_mapa(
                        conn,
                        e.nome,
                        *id_antigo,
                        id_novo,
                        "importada",
                        &desejada_resumo,
                        agora_ms,
                        true,
                    )
                    .await?;
                    if e.nome == "retomadas"
                        && let Some(item) = como_i64(desejada.get("item_id"))
                    {
                        retomada_do_item.insert(item, id_novo);
                    }
                    rel.importada += 1;
                    rel.escritas += 1;
                }
                Acao::Adotar { .. } => {
                    let Some(atual) = atuais.get(&id_novo) else {
                        rel.pular("apagada_no_corppane");
                        continue;
                    };
                    let atual = objeto(atual, e.nome)?;
                    let diferentes: Vec<&String> = desejada
                        .iter()
                        .filter(|(k, v)| atual.get(*k).map(resumo) != Some(resumo(v)))
                        .map(|(k, _)| k)
                        .collect();
                    let corppane_ganha = !diferentes.is_empty()
                        && marca_de(&atual, e.marca) > marca_de(&desejada, e.marca);
                    if corppane_ganha {
                        anotar_conflito(&mut rel, *id_antigo, id_novo, &diferentes, "adocao");
                    } else if !diferentes.is_empty() {
                        let mudar: Map<String, Value> = diferentes
                            .iter()
                            .filter_map(|k| desejada.get(*k).map(|v| ((*k).clone(), v.clone())))
                            .collect();
                        atualizar(conn, e.nome, id_novo, &mudar).await?;
                        for k in mudar.keys() {
                            *rel.colunas_atualizadas.entry(k.clone()).or_default() += 1;
                        }
                    }
                    gravar_mapa(
                        conn,
                        e.nome,
                        *id_antigo,
                        id_novo,
                        "adotada",
                        &desejada_resumo,
                        agora_ms,
                        true,
                    )
                    .await?;
                    rel.adotada += 1;
                    rel.escritas += 1;
                }
                Acao::Mapeada { base, .. } => {
                    let Some(atual) = atuais.get(&id_novo) else {
                        rel.pular("apagada_no_corppane");
                        continue;
                    };
                    let atual = objeto(atual, e.nome)?;
                    let mut mudar = Map::new();
                    let mut conflito: Vec<&String> = Vec::new();
                    let mut base_nova = base.clone();
                    let mut base_mudou = false;
                    for (k, v) in &desejada {
                        let h_desejado = resumo(v);
                        let h_atual = atual.get(k).map(resumo).unwrap_or_default();
                        let h_base = match base.get(k).and_then(Value::as_str) {
                            Some(h) => h.to_owned(),
                            // Coluna que a base não conhece (esquema cresceu): conta como intocada.
                            None => h_atual.clone(),
                        };
                        if h_desejado == h_base {
                            continue;
                        }
                        if h_atual == h_base {
                            mudar.insert(k.clone(), v.clone());
                        } else if h_atual != h_desejado {
                            conflito.push(k);
                        }
                        base_nova.insert(k.clone(), Value::String(h_desejado));
                        base_mudou = true;
                    }
                    if !conflito.is_empty() {
                        anotar_conflito(&mut rel, *id_antigo, id_novo, &conflito, "corppane_mudou");
                    }
                    if !mudar.is_empty() {
                        atualizar(conn, e.nome, id_novo, &mudar).await?;
                        for k in mudar.keys() {
                            *rel.colunas_atualizadas.entry(k.clone()).or_default() += 1;
                        }
                        rel.atualizada += 1;
                    } else {
                        rel.sem_mudanca += 1;
                    }
                    if base_mudou {
                        gravar_mapa(
                            conn, e.nome, *id_antigo, id_novo, "", &base_nova, agora_ms, false,
                        )
                        .await?;
                        rel.escritas += 1;
                    }
                }
                Acao::Pular { .. } => {}
            }
        }
        escritas_total += rel.escritas;
        rels.insert(e.nome, rel);
    }

    let tabelas: Map<String, Value> = rels
        .iter()
        .map(|(t, r)| ((*t).to_owned(), r.json()))
        .collect();
    let confere = rels
        .values()
        .all(|r| r.importada + r.adotada + r.atualizada + r.sem_mudanca + r.pulada == r.antigo);
    Ok((
        json!({
            "ok": true,
            "ensaio": op.ensaiar,
            "origem": op.origem.display().to_string(),
            "incluir_vivos": op.incluir_vivos,
            "deslocamento_id": DESLOCAMENTO_ID,
            "escritas": escritas_total,
            "confere": confere,
            "tabelas": tabelas,
        }),
        escritas_total,
    ))
}

fn anotar_conflito(
    rel: &mut RelTabela,
    id_antigo: i64,
    id_novo: i64,
    colunas: &[&String],
    motivo: &str,
) {
    rel.linhas_com_conflito += 1;
    for c in colunas {
        *rel.conflitos_por_coluna.entry((*c).clone()).or_default() += 1;
    }
    if rel.exemplos_conflito.len() < MAX_EXEMPLOS {
        rel.exemplos_conflito.push(json!({
            "id_antigo": id_antigo,
            "id_novo": id_novo,
            "colunas": colunas,
            "motivo": motivo,
        }));
    }
}

/// Referências a ids dentro de colunas JSON.
fn remapear_json(
    tabela: &str,
    linha: &mut Map<String, Value>,
    ids: &HashMap<&'static str, HashMap<i64, i64>>,
) {
    let novo = |alvo: &str, velho: i64| ids.get(alvo).and_then(|m| m.get(&velho)).copied();
    match tabela {
        "trocas" => {
            let Some(Value::String(texto)) = linha.get("cadeia") else {
                return;
            };
            let Ok(Value::Array(itens)) = serde_json::from_str::<Value>(texto) else {
                return;
            };
            let mut mudou = false;
            let itens: Vec<Value> = itens
                .into_iter()
                .map(|v| {
                    if let Some(n) = v
                        .as_str()
                        .and_then(|s| s.strip_prefix("conv-"))
                        .and_then(|s| s.parse::<i64>().ok())
                        && let Some(m) = novo("conversas", n)
                        && m != n
                    {
                        mudou = true;
                        return Value::String(format!("conv-{m}"));
                    }
                    v
                })
                .collect();
            if mudou {
                linha.insert(
                    "cadeia".to_owned(),
                    Value::String(Value::Array(itens).to_string()),
                );
            }
        }
        "agendados" => {
            let Some(Value::String(texto)) = linha.get("evento_filtro") else {
                return;
            };
            let Ok(Value::Object(mut filtro)) = serde_json::from_str::<Value>(texto) else {
                return;
            };
            let mut mudou = false;
            for (chave, alvo) in [
                ("entrega", "entregas"),
                ("conversa", "conversas"),
                ("duvida", "duvidas"),
            ] {
                let Some(v) = filtro.get(chave) else { continue };
                let Some(n) = como_i64(Some(v)) else { continue };
                if let Some(m) = novo(alvo, n)
                    && m != n
                {
                    let trocado = if v.is_string() {
                        Value::String(m.to_string())
                    } else {
                        json!(m)
                    };
                    filtro.insert(chave.to_owned(), trocado);
                    mudou = true;
                }
            }
            if mudou {
                linha.insert(
                    "evento_filtro".to_owned(),
                    Value::String(Value::Object(filtro).to_string()),
                );
            }
        }
        _ => {}
    }
}

async fn inserir(
    conn: &mut SqliteConnection,
    tabela: &str,
    id: i64,
    linha: &Map<String, Value>,
) -> Result<(), String> {
    let cols: Vec<&String> = linha.keys().collect();
    let nomes: Vec<String> = cols.iter().map(|c| format!("\"{c}\"")).collect();
    let marcas: Vec<String> = (0..=cols.len()).map(|i| format!("?{}", i + 1)).collect();
    let sql = format!(
        "INSERT INTO \"{tabela}\" (id, {}) VALUES ({})",
        nomes.join(", "),
        marcas.join(", ")
    );
    let mut q = sqlx::query(&sql).bind(id);
    for c in &cols {
        q = bind_valor(q, linha.get(*c).unwrap_or(&Value::Null));
    }
    q.execute(&mut *conn)
        .await
        .map_err(|e| format!("inserir {tabela} #{id}: {e}"))?;
    Ok(())
}

async fn atualizar(
    conn: &mut SqliteConnection,
    tabela: &str,
    id: i64,
    mudar: &Map<String, Value>,
) -> Result<(), String> {
    if mudar.is_empty() {
        return Ok(());
    }
    let cols: Vec<&String> = mudar.keys().collect();
    let sets: Vec<String> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| format!("\"{c}\" = ?{}", i + 2))
        .collect();
    let sql = format!("UPDATE \"{tabela}\" SET {} WHERE id = ?1", sets.join(", "));
    let mut q = sqlx::query(&sql).bind(id);
    for c in &cols {
        q = bind_valor(q, mudar.get(*c).unwrap_or(&Value::Null));
    }
    q.execute(&mut *conn)
        .await
        .map_err(|e| format!("atualizar {tabela} #{id}: {e}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn gravar_mapa(
    conn: &mut SqliteConnection,
    tabela: &str,
    id_antigo: i64,
    id_novo: i64,
    como: &str,
    base: &Map<String, Value>,
    agora_ms: i64,
    nova: bool,
) -> Result<(), String> {
    let base = Value::Object(base.clone()).to_string();
    let r = if nova {
        sqlx::query(
            "INSERT INTO legado_mapa (tabela, id_antigo, id_novo, como, base, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        )
        .bind(tabela)
        .bind(id_antigo)
        .bind(id_novo)
        .bind(como)
        .bind(base)
        .bind(agora_ms)
        .execute(&mut *conn)
        .await
    } else {
        sqlx::query(
            "UPDATE legado_mapa SET base = ?3, atualizado_em = ?4 WHERE tabela = ?1 AND id_antigo = ?2",
        )
        .bind(tabela)
        .bind(id_antigo)
        .bind(base)
        .bind(agora_ms)
        .execute(&mut *conn)
        .await
    };
    r.map_err(|e| format!("gravar legado_mapa {tabela} #{id_antigo}: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod testes;
