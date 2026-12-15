//! `servico operar legado sincronizar --origem <snapshot .db> [--midia <pasta>]
//! [--transcricoes <pasta>] [--incluir-vivos] [--ensaiar] --json`: traz
//! para o CorpPane o que o Orquestrador antigo criou ou mudou depois do `migrar-legado` de 10/12, e
//! pode rodar quantas vezes for preciso até o corte. Roda dentro do servidor, pelo soquete do
//! operador local (`operador_local.rs`).
//!
//! ## Tabelas, por fatia (a ordem de [`TABELAS`])
//!
//! - **Fatia 1:** `conversas`, `itens`, `entregas`, `trocas`, `duvidas`, `agendados`, `retomadas`.
//! - **Fatia 2:** `startups`, `setores`, `funcionarios`, `lotes`, `memorias`,
//!   `rotinas_execucoes`, `empresa_config`, `benchmarks`, `wiki_projetos`, `wiki_fontes`,
//!   `wiki_paginas`, `wiki_revisoes`, `wiki_ingestoes`, `drive_arquivos`, `drive_versoes`,
//!   `envios` (→ `legado_envios`, satélite da 107: o 10/12 descartou a tabela), e no `eventos.db`
//!   `eventos` e `registro`. Arquivos (`--midia`): `anexos/`, `ponte-arquivos/`, `drive/`,
//!   `wiki/`, `chrome/` ([`arquivos`]).
//! - **Fatia 3:** `desktop_nos`, `desktop_tarefas`, `desktop_sessoes`,
//!   `desktop_sessao_mensagens`, `chrome_sessoes`, `chrome_comandos`, e as transcrições das
//!   conversas (`--transcricoes`) como anexo só leitura em `legado/transcricoes/<conversa>/`.
//!
//! Tabela do antigo fora da lista sai no relatório em `fora`, com o número de linhas e o motivo
//! (nada fica de fora calado).
//!
//! ## Origem
//!
//! Um snapshot do `orquestrador.db` antigo (`sqlite3 -readonly … "VACUUM INTO '…'"`), aberto só
//! para leitura (`mode=ro`, `immutable=1`). Arquivo com `-wal` ao lado é recusado: é o banco vivo,
//! não um snapshot. As pastas `--midia` (cópia da pasta de dados do antigo) e `--transcricoes`
//! também só são lidas.
//!
//! ## Ids (mapa `legado_mapa`, migração 104)
//!
//! Cada linha do antigo ganha uma entrada `(tabela, id_antigo) → id_novo`, decidida uma vez só:
//!
//! 1. **Adotada:** o CorpPane já tem a mesma linha: mesmo id (ou o id deslocado de uma rodada que
//!    caiu no meio) com a mesma identidade (`email` e `criado_em`, ou a da tabela em
//!    [`Espec::ident`]), ou a mesma chave única (`slug`, `caminho`, `(arquivo_id, n)`…, já com as
//!    chaves estrangeiras no número novo). Tabela de chave natural (`empresa_config`,
//!    `benchmarks`) adota pela chave, e o mapa guarda o `rowid` dos dois lados.
//! 2. **Importada no mesmo número:** o id está livre no CorpPane. `id_novo = id_antigo`, para que
//!    "" escrito em mensagem, wiki ou memória continue apontando para a mesma linha.
//! 3. **Importada deslocada:** o id já é de outra linha do CorpPane. `id_novo = id_antigo +
//!    100000` ([`DESLOCAMENTO_ID`]); se também estiver ocupado, soma de novo.
//!
//! Toda chave estrangeira entre tabelas sincronizadas passa pelo mapa (lista em [`TABELAS`]), e
//! também as referências dentro de JSON (`trocas.cadeia` `"conv-N"`, `agendados.evento_filtro`).
//! Chave para tabela que não se sincroniza (`rotinas_execucoes.rotina_id`, `envios.ref`) fica com
//! o número do antigo, como no `migrar-legado`. Chave que já não tinha alvo no antigo também fica
//! como está (contada em `fk_orfa_no_antigo`).
//!
//! ## Linhas vivas
//!
//! Enquanto o antigo está no ar, uma linha em estado que o CorpPane executaria (item pendente,
//! agendado armado, entrega aprovada, troca aberta, dúvida aberta, retomada ativa, ingestão da
//! wiki na fila, tarefa do PC pendente, comando do Chrome pendente, rotina rodando, lote em
//! testes) **não entra**: fica `pulada` com o motivo `vivo_no_antigo` e entra sozinha na rodada
//! em que chegar a um estado final. Na rodada do corte, com o antigo parado, `--incluir-vivos`
//! traz todas como estão. `conversas.rodando` entra sempre `0`.
//!
//! ## Regra de conflito (fusão de três vias por coluna)
//!
//! O mapa guarda, por coluna, o resumo do valor que a sincronização deixou combinado na última
//! rodada (`base`). Em cada rodada, para cada coluna da linha já mapeada: o antigo não mudou,
//! nada; o antigo mudou e o CorpPane não, grava o do antigo; os dois mudaram para o mesmo valor,
//! só a base anda; **os dois mudaram, fica o do CorpPane** e a coluna entra em `conflitos`, uma vez
//! por mudança do antigo. Na adoção (sem base), coluna diferente vai para quem mexeu por último
//! ([`Espec::marca`]); empate fica com o antigo.
//!
//! Tabelas só de acréscimo (`registro`, que o CorpPane protege com gatilho) não guardam base:
//! linha mapeada é `sem_mudanca`. Linha mapeada que sumiu do CorpPane não volta
//! (`apagada_no_corppane`). Linha que o CorpPane recusa (gatilho, `UNIQUE`, `CHECK`) fica
//! `pulada` com `recusada_no_destino` e a mensagem em `recusas`; quem apontava para ela vê a chave
//! como pendente.
//!
//! ## Só leitura e o que nunca se copia
//!
//! - `desktop_nos` e `chrome_sessoes`: o token, a chave pública, o consentimento e o estado do
//!   CorpPane nunca são trocados pelos do antigo ([`Espec::protegidas`]); nó ou sessão que só
//!   existe no antigo entra **revogado**, sem token que autentique: é histórico das tarefas, das
//!   mensagens e dos comandos.
//! - `desktop_pareamentos`, `chrome_pareamentos` (código de uso único) e `nuvem_chaves` (segredo)
//!   não se copiam; `rotinas_so` é da `servico agenda importar`.
//! - `legado_envios` e `legado_anexos` só são escritos por esta sincronização.
//!
//! ## Gravação
//!
//! Tudo numa transação por banco (`BEGIN IMMEDIATE` no `nucleo.db` e no `eventos.db`); o
//! `eventos.db` confirma primeiro, e uma rodada que caia entre os dois readota as linhas dele na
//! seguinte (identidade no id ou no id deslocado). `--ensaiar` faz tudo e desfaz no fim, sem
//! copiar arquivo. Rodada que não muda nada não escreve nada; a que muda grava o relatório em
//! `legado_sincronizacoes` e reconstrói os índices de busca (`busca.db`). Os arquivos se copiam
//! antes da transação (o núcleo não fica travado durante a cópia) e só entram em `legado_anexos`
//! dentro dela.
//!
//! ## Relatório
//!
//! Por tabela: `antigo` (linhas no snapshot) = `importada` + `adotada` + `atualizada` +
//! `sem_mudanca` + `pulada` (conferido em `confere`), com `motivos`, `conflitos`, colunas do
//! antigo sem lugar no CorpPane, colunas protegidas, `ids_deslocados`, chaves pendentes e órfãs e
//! `recusas`. Por tipo de arquivo, a mesma conta em `arquivos`. Tabelas do antigo não cobertas em
//! `fora`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

mod arquivos;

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
/// Quantos deslocamentos se procuram na readoção de uma linha que uma rodada interrompida gravou.
const MAX_DESLOCAMENTOS: i64 = 4;

/// Opções de uma rodada.
#[derive(Debug, Clone)]
pub struct OpcoesSincronizar {
    pub origem: PathBuf,
    pub ensaiar: bool,
    pub incluir_vivos: bool,
    /// Quem pediu (vai para `legado_sincronizacoes`).
    pub pessoa: String,
    /// `eventos.db` (tabelas `eventos` e `registro`). Sem ele, essas duas ficam `puladas`.
    pub eventos: Option<SqlitePool>,
    /// `busca.db`: os índices FTS se reconstroem depois da rodada que gravou.
    pub busca: Option<SqlitePool>,
    /// Pasta de dados do núcleo (`<pasta_dados>/nucleo-n2`), destino dos arquivos.
    pub pasta_dados: Option<PathBuf>,
    /// Cópia da pasta de dados do antigo (`anexos/`, `ponte-arquivos/`, `drive/`, `wiki/`,
    /// `chrome/`), legível pelo serviço.
    pub midia: Option<PathBuf>,
    /// Cópia das pastas de transcrição dos agentes (qualquer estrutura: a conversa sai do nome da
    /// sessão num dos componentes do caminho).
    pub transcricoes: Option<PathBuf>,
    /// Pasta de dados do antigo (como ele a via): o prefixo dos caminhos absolutos em
    /// `itens.anexos` e `duvidas.anexos`, reescrito para a pasta de dados do núcleo quando os
    /// arquivos vêm junto (`--midia`). Sem ele, os caminhos ficam como estão.
    pub dados_antigo: Option<String>,
}

impl OpcoesSincronizar {
    /// Só o banco do núcleo, sem `eventos.db`, busca nem arquivos (o mínimo da fatia 1).
    pub fn nova(origem: PathBuf, pessoa: &str) -> Self {
        Self {
            origem,
            ensaiar: false,
            incluir_vivos: false,
            pessoa: pessoa.to_owned(),
            eventos: None,
            busca: None,
            pasta_dados: None,
            midia: None,
            transcricoes: None,
            dados_antigo: None,
        }
    }
}

/// Banco do CorpPane onde mora a tabela.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Banco {
    Nucleo,
    Eventos,
}

/// Chave estrangeira de uma tabela.
struct Fk {
    coluna: &'static str,
    alvo: &'static str,
    obrigatoria: bool,
}

/// Quando uma linha está viva (o CorpPane a executaria em paralelo com o antigo).
enum Vivas {
    Nenhuma,
    /// Fora destes valores da coluna, a linha é viva.
    Finais(&'static str, &'static [&'static str]),
    /// Nestes valores da coluna, a linha é viva.
    Vivos(&'static str, &'static [&'static str]),
}

impl Vivas {
    fn coluna(&self) -> Option<&'static str> {
        match self {
            Vivas::Nenhuma => None,
            Vivas::Finais(c, _) | Vivas::Vivos(c, _) => Some(c),
        }
    }

    fn viva(&self, estado: &str) -> bool {
        match self {
            Vivas::Nenhuma => false,
            Vivas::Finais(_, f) => !f.contains(&estado),
            Vivas::Vivos(_, v) => v.contains(&estado),
        }
    }
}

/// Como uma tabela se sincroniza.
struct Espec {
    /// Nome no antigo (e no mapa).
    nome: &'static str,
    /// Nome no CorpPane.
    destino: &'static str,
    banco: Banco,
    /// Chave natural (tabela sem id inteiro): o `rowid` faz o papel do id dos dois lados.
    chave_natural: Option<&'static str>,
    /// Colunas que dizem que é a mesma linha no mesmo id (adoção do 10/12).
    ident: &'static [&'static str],
    /// Chaves únicas do CorpPane: linha do antigo com a mesma chave adota a do CorpPane.
    unicas: &'static [&'static [&'static str]],
    fks: &'static [Fk],
    vivas: Vivas,
    /// Colunas de tempo que dizem quem mexeu por último (maior delas), para a adoção.
    marca: &'static [&'static str],
    /// Só acréscimo: linha mapeada não se compara (nem guarda base).
    imutavel: bool,
    /// Colunas que a sincronização nunca grava por cima (credencial e estado do CorpPane).
    protegidas: &'static [&'static str],
}

const fn fk(coluna: &'static str, alvo: &'static str, obrigatoria: bool) -> Fk {
    Fk {
        coluna,
        alvo,
        obrigatoria,
    }
}

/// A forma padrão: tabela do núcleo, com id, identidade `email` + `criado_em`, marca
/// `atualizado_em`.
const fn tabela(nome: &'static str) -> Espec {
    Espec {
        nome,
        destino: nome,
        banco: Banco::Nucleo,
        chave_natural: None,
        ident: &["email", "criado_em"],
        unicas: &[],
        fks: &[],
        vivas: Vivas::Nenhuma,
        marca: &["atualizado_em"],
        imutavel: false,
        protegidas: &[],
    }
}

const TOKENS_DESKTOP: &[&str] = &[
    "token_hash",
    "token_dica",
    "token_anterior_hash",
    "token_anterior_ate",
    "token_criado_em",
    "token_expira_em",
    "pub_pc",
    "estado",
    "auth_sync",
    "auth_sync_em",
    "auth_consentido_em",
    "auth_resumo",
];
const TOKENS_CHROME: &[&str] = &["token_hash", "token_dica", "estado", "modo"];

/// As tabelas, pais antes dos filhos (a chave única de um filho usa o id novo do pai).
const TABELAS: &[Espec] = &[
    // ---- Fatia 2 (base da equipe: as da fatia 1 apontam para elas).
    Espec {
        ident: &["slug", "criado_em"],
        unicas: &[&["slug"]],
        ..tabela("startups")
    },
    Espec {
        ident: &["slug", "criado_em"],
        unicas: &[&["slug", "startup_id"]],
        fks: &[fk("startup_id", "startups", false)],
        ..tabela("setores")
    },
    Espec {
        ident: &["slug", "criado_em"],
        unicas: &[&["slug"]],
        fks: &[
            fk("startup_id", "startups", false),
            fk("setor_id", "setores", false),
            fk("revisor_id", "funcionarios", false),
            fk("conversa_padrao_id", "conversas", false),
        ],
        ..tabela("funcionarios")
    },
    Espec {
        vivas: Vivas::Vivos("etapa", &["testes"]),
        marca: &["etapa_em", "mandado_em", "criado_em"],
        ..tabela("lotes")
    },
    // ---- Fatia 1.
    Espec {
        fks: &[
            fk("item_origem", "itens", false),
            fk("mae_id", "conversas", false),
            fk("funcionario_id", "funcionarios", false),
            fk("startup_id", "startups", false),
        ],
        marca: &["atualizado_em", "ultima_atividade"],
        ..tabela("conversas")
    },
    Espec {
        fks: &[
            fk("conversa_id", "conversas", false),
            fk("funcionario_id", "funcionarios", false),
            fk("startup_id", "startups", false),
        ],
        vivas: Vivas::Finais("estado", &["entregue", "cancelado", "erro"]),
        marca: &["entregue_em", "decidido_em", "criado_em"],
        ..tabela("itens")
    },
    Espec {
        fks: &[
            fk("conversa_id", "conversas", true),
            fk("lote", "lotes", false),
            fk("revisor_id", "funcionarios", false),
        ],
        vivas: Vivas::Finais(
            "estado",
            &[
                "no_ar",
                "retirada",
                "falhou",
                "suprimido",
                "recusada",
                "cancelada",
            ],
        ),
        ..tabela("entregas")
    },
    Espec {
        fks: &[
            fk("origem_conversa_id", "conversas", false),
            fk("destino_conversa_id", "conversas", false),
            fk("entrega_id", "entregas", false),
            fk("origem_funcionario_id", "funcionarios", false),
            fk("destino_funcionario_id", "funcionarios", false),
        ],
        vivas: Vivas::Finais("estado", &["devolvida", "erro", "cancelada", "descartada"]),
        ..tabela("trocas")
    },
    Espec {
        fks: &[
            fk("conversa_id", "conversas", true),
            fk("item_id", "itens", false),
        ],
        vivas: Vivas::Finais("estado", &["entregue", "descartada"]),
        marca: &["entregue_em", "respondida_em", "mandando_em", "criado_em"],
        ..tabela("duvidas")
    },
    Espec {
        fks: &[
            fk("conversa_id", "conversas", false),
            fk("item_id", "itens", false),
            fk("funcionario_id", "funcionarios", false),
        ],
        vivas: Vivas::Finais("estado", &["mandado", "cancelado"]),
        ..tabela("agendados")
    },
    Espec {
        fks: &[
            fk("item_id", "itens", true),
            fk("conversa_id", "conversas", true),
        ],
        vivas: Vivas::Finais(
            "estado",
            &["esgotada", "ja_terminou", "parada", "resolvida"],
        ),
        ..tabela("retomadas")
    },
    // ---- Fatia 2.
    Espec {
        ident: &["criado_em", "titulo"],
        fks: &[
            fk("conflita_com", "memorias", false),
            fk("fonte_conversa_id", "conversas", false),
        ],
        ..tabela("memorias")
    },
    Espec {
        ident: &["email", "chave"],
        unicas: &[&["chave"]],
        fks: &[
            fk("conversa_id", "conversas", false),
            fk("item_id", "itens", false),
        ],
        vivas: Vivas::Vivos("estado", &["rodando"]),
        marca: &["fim", "inicio"],
        ..tabela("rotinas_execucoes")
    },
    Espec {
        chave_natural: Some("chave"),
        ident: &["chave"],
        ..tabela("empresa_config")
    },
    Espec {
        chave_natural: Some("especialidade"),
        ident: &["especialidade"],
        ..tabela("benchmarks")
    },
    Espec {
        ident: &["slug", "criado_em"],
        unicas: &[&["slug"]],
        ..tabela("wiki_projetos")
    },
    Espec {
        ident: &["caminho", "criado_em"],
        unicas: &[&["projeto_id", "caminho"]],
        fks: &[
            fk("projeto_id", "wiki_projetos", true),
            fk("item_caixa_id", "itens", false),
            fk("conversa_id", "conversas", false),
        ],
        vivas: Vivas::Vivos("estado", &["pendente", "na_fila", "ingerindo"]),
        ..tabela("wiki_fontes")
    },
    Espec {
        ident: &["caminho", "criado_em"],
        unicas: &[&["projeto_id", "caminho"]],
        fks: &[fk("projeto_id", "wiki_projetos", true)],
        ..tabela("wiki_paginas")
    },
    Espec {
        ident: &["titulo", "criado_em"],
        fks: &[fk("projeto_id", "wiki_projetos", true)],
        marca: &["resolvido_em", "criado_em"],
        ..tabela("wiki_revisoes")
    },
    Espec {
        ident: &["caminho_fonte", "criado_em"],
        fks: &[
            fk("projeto_id", "wiki_projetos", true),
            fk("fonte_id", "wiki_fontes", true),
            fk("item_caixa_id", "itens", false),
        ],
        vivas: Vivas::Vivos("estado", &["na_fila", "analisando", "gerando"]),
        marca: &["fim_em", "iniciado_em", "criado_em"],
        ..tabela("wiki_ingestoes")
    },
    Espec {
        ident: &["caminho", "criado_em"],
        unicas: &[&["caminho"]],
        ..tabela("drive_arquivos")
    },
    Espec {
        ident: &["n", "sha", "criado_em"],
        unicas: &[&["arquivo_id", "n"]],
        fks: &[
            fk("arquivo_id", "drive_arquivos", true),
            fk("funcionario_id", "funcionarios", false),
            fk("conversa_id", "conversas", false),
        ],
        marca: &["criado_em"],
        ..tabela("drive_versoes")
    },
    Espec {
        destino: "legado_envios",
        fks: &[fk("conversa_id", "conversas", true)],
        marca: &["conferido_em", "mandado_em", "criado_em"],
        ..tabela("envios")
    },
    Espec {
        banco: Banco::Eventos,
        ident: &["email", "em", "nome"],
        fks: &[fk("conversa_id", "conversas", false)],
        marca: &["em"],
        ..tabela("eventos")
    },
    Espec {
        banco: Banco::Eventos,
        ident: &["email", "em", "acao"],
        marca: &["em"],
        imutavel: true,
        ..tabela("registro")
    },
    // ---- Fatia 3.
    Espec {
        ident: &["slug", "criado_em"],
        unicas: &[&["slug"]],
        protegidas: TOKENS_DESKTOP,
        ..tabela("desktop_nos")
    },
    Espec {
        fks: &[
            fk("no_id", "desktop_nos", true),
            fk("conversa_id", "conversas", false),
            fk("funcionario_id", "funcionarios", false),
        ],
        vivas: Vivas::Finais(
            "estado",
            &[
                "concluida",
                "falhou",
                "cancelada",
                "erro",
                "vencida",
                "expirada",
            ],
        ),
        marca: &["fim_em", "iniciado_em", "criado_em"],
        ..tabela("desktop_tarefas")
    },
    Espec {
        unicas: &[&["no_id", "sessao_local_id"]],
        fks: &[
            fk("no_id", "desktop_nos", true),
            fk("remoto_tarefa_id", "desktop_tarefas", false),
        ],
        marca: &["sincronizado_em", "atualizado_em"],
        ..tabela("desktop_sessoes")
    },
    Espec {
        unicas: &[&["sessao_id", "msg_local_id"]],
        fks: &[
            fk("sessao_id", "desktop_sessoes", true),
            fk("no_id", "desktop_nos", true),
        ],
        marca: &["criado_em"],
        ..tabela("desktop_sessao_mensagens")
    },
    Espec {
        ident: &["slug", "criado_em"],
        unicas: &[&["slug"]],
        fks: &[fk("ajuda_conversa_id", "conversas", false)],
        protegidas: TOKENS_CHROME,
        ..tabela("chrome_sessoes")
    },
    Espec {
        fks: &[
            fk("sessao_id", "chrome_sessoes", true),
            fk("conversa_id", "conversas", false),
        ],
        vivas: Vivas::Finais("estado", &["ok", "erro", "vencido", "cancelado"]),
        marca: &["fim_em", "criado_em"],
        ..tabela("chrome_comandos")
    },
];

/// Tabelas do antigo que esta sincronização não traz, e por quê.
const FORA: &[(&str, &str)] = &[
    (
        "rotinas_so",
        "rotinas: `servico agenda importar` (agenda_itens), não esta sincronização",
    ),
    (
        "desktop_pareamentos",
        "código de pareamento de uso único: não se copia",
    ),
    (
        "chrome_pareamentos",
        "código de pareamento de uso único: não se copia",
    ),
    ("nuvem_chaves", "segredo: não se copia"),
    ("nuvem_logins", "sessão de login de terceiro: não se copia"),
    ("nuvem_sessoes", "sessão de login de terceiro: não se copia"),
    (
        "coletas",
        "retrato do cron roteador, descartado no migrar-legado",
    ),
    (
        "pessoas",
        "conta: `servico conta definir`, não esta sincronização",
    ),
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
    /// Mesma linha do CorpPane: entra no mapa com o id dela.
    Adotar {
        id_novo: i64,
    },
    /// Linha nova: `INSERT` com este id (`None`: chave natural, o `rowid` sai do `INSERT`).
    Importar {
        id_novo: Option<i64>,
    },
    Pular {
        motivo: String,
    },
}

/// Linha leve do antigo para a decisão de ids.
struct Leve {
    id: i64,
    ident: String,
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
    colunas_protegidas: Vec<String>,
    ids_deslocados: Vec<(i64, i64)>,
    adotadas_por_chave: BTreeMap<String, u64>,
    fk_pendente: BTreeMap<String, u64>,
    fk_orfa_no_antigo: BTreeMap<String, u64>,
    recusas: BTreeMap<String, u64>,
    avisos: BTreeMap<String, u64>,
    escritas: u64,
}

impl RelTabela {
    fn pular(&mut self, motivo: &str) {
        self.pulada += 1;
        *self.motivos.entry(motivo.to_owned()).or_default() += 1;
    }

    fn confere(&self) -> bool {
        self.importada + self.adotada + self.atualizada + self.sem_mudanca + self.pulada
            == self.antigo
    }

    fn json(&self) -> Value {
        json!({
            "antigo": self.antigo,
            "importada": self.importada,
            "adotada": self.adotada,
            "atualizada": self.atualizada,
            "sem_mudanca": self.sem_mudanca,
            "pulada": self.pulada,
            "confere": self.confere(),
            "motivos": self.motivos,
            "vivos_por_estado": self.vivos_por_estado,
            "colunas_atualizadas": self.colunas_atualizadas,
            "conflitos": {
                "linhas": self.linhas_com_conflito,
                "por_coluna": self.conflitos_por_coluna,
                "exemplos": self.exemplos_conflito,
            },
            "colunas_sem_destino": self.colunas_sem_destino,
            "colunas_protegidas": self.colunas_protegidas,
            "ids_deslocados": self.ids_deslocados.iter().map(|(a, n)| json!([a, n])).collect::<Vec<_>>(),
            "adotadas_por_chave": self.adotadas_por_chave,
            "fk_pendente": self.fk_pendente,
            "fk_orfa_no_antigo": self.fk_orfa_no_antigo,
            "recusas": self.recusas,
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

/// Os valores das colunas, como texto JSON de um array (comparável entre os dois bancos).
fn chave_de(linha: &Map<String, Value>, cols: &[&str]) -> String {
    Value::Array(
        cols.iter()
            .map(|c| linha.get(*c).cloned().unwrap_or(Value::Null))
            .collect(),
    )
    .to_string()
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

/// Coluna que faz o papel do id: `id`, ou `rowid` na tabela de chave natural.
fn col_id(e: &Espec) -> &'static str {
    if e.chave_natural.is_some() {
        "rowid"
    } else {
        "id"
    }
}

/// Lê as linhas de `tabela` como objetos JSON (texto), por id (ou `rowid`).
async fn ler_linhas(
    conn: &mut SqliteConnection,
    tabela: &str,
    id_col: &str,
    cols: &[String],
    ids: Option<&[i64]>,
) -> Result<HashMap<i64, String>, String> {
    let expr = expr_json(cols);
    let mut saida = HashMap::new();
    match ids {
        None => {
            let sql = format!("SELECT {id_col}, {expr} FROM \"{tabela}\"");
            let linhas: Vec<(i64, String)> = sqlx::query_as(&sql)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| format!("ler {tabela}: {e}"))?;
            saida.extend(linhas);
        }
        Some(ids) => {
            for lote in ids.chunks(LOTE_IDS) {
                let marcas = vec!["?"; lote.len()].join(",");
                let sql = format!(
                    "SELECT {id_col}, {expr} FROM \"{tabela}\" WHERE {id_col} IN ({marcas})"
                );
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

/// O snapshot lido: as tabelas sincronizadas e as outras (nome → linhas).
struct Snapshot {
    tabelas: HashMap<&'static str, Origem>,
    outras: BTreeMap<String, i64>,
}

async fn ler_origem(conn: &mut SqliteConnection) -> Result<Snapshot, String> {
    let mut tabelas = HashMap::new();
    for e in TABELAS {
        let cols = colunas(conn, e.nome).await?;
        if cols.is_empty() {
            return Err(format!("origem sem a tabela {}", e.nome));
        }
        let mut obrig: Vec<&str> = e.ident.to_vec();
        if let Some(c) = e.chave_natural {
            obrig.push(c);
        } else {
            obrig.push("id");
        }
        for o in obrig {
            if !cols.iter().any(|c| c == o) {
                return Err(format!("origem: {} sem a coluna {o}", e.nome));
            }
        }
        let linhas = ler_linhas(conn, e.nome, col_id(e), &cols, None).await?;
        let col_estado = e.vivas.coluna().filter(|c| cols.iter().any(|x| x == c));
        let mut leves = Vec::with_capacity(linhas.len());
        for (id, texto) in &linhas {
            let o = objeto(texto, e.nome)?;
            leves.push(Leve {
                id: *id,
                ident: chave_de(&o, e.ident),
                estado: col_estado
                    .and_then(|c| o.get(c))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
        leves.sort_by_key(|l| l.id);
        tabelas.insert(
            e.nome,
            Origem {
                cols,
                leves,
                linhas,
            },
        );
    }
    let nomes: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
         AND name NOT LIKE '%\\_fts%' ESCAPE '\\' AND name NOT LIKE '\\_\\_%' ESCAPE '\\' ORDER BY name",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(erro_sql("listar tabelas da origem"))?;
    let mut outras = BTreeMap::new();
    for n in nomes {
        if TABELAS.iter().any(|e| e.nome == n) || !identificador_ok(&n) {
            continue;
        }
        let q: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM \"{n}\""))
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| format!("contar {n} na origem: {e}"))?;
        outras.insert(n, q);
    }
    Ok(Snapshot { tabelas, outras })
}

fn relatorio_fora(outras: &BTreeMap<String, i64>) -> Value {
    let m: Map<String, Value> = outras
        .iter()
        .map(|(n, q)| {
            let motivo = FORA
                .iter()
                .find(|(t, _)| t == n)
                .map(|(_, m)| *m)
                .unwrap_or("sem regra nesta sincronização");
            (n.clone(), json!({"linhas": q, "motivo": motivo}))
        })
        .collect();
    Value::Object(m)
}

/// Executa uma rodada. Devolve o relatório.
pub async fn sincronizar(
    pool: &SqlitePool,
    op: &OpcoesSincronizar,
    agora_ms: i64,
) -> Result<Value, String> {
    let mut conn_origem = abrir_origem(&op.origem).await?;
    let snap = ler_origem(&mut conn_origem).await;
    let _ = conn_origem.close().await;
    let snap = snap?;

    // Arquivos: decididos e copiados antes da transação, com os ids de uma fase A sem trava.
    let plano_arquivos = match (
        &op.pasta_dados,
        op.midia.is_some() || op.transcricoes.is_some(),
    ) {
        (Some(dados), true) => {
            let mut c = pool
                .acquire()
                .await
                .map_err(erro_sql("conexão do núcleo"))?;
            let mut ce = match &op.eventos {
                Some(p) => Some(p.acquire().await.map_err(erro_sql("conexão de eventos"))?),
                None => None,
            };
            let mapa = ler_mapa(&mut c).await?;
            let a = fase_a(&mut c, ce.as_deref_mut(), &snap, &mapa, op).await?;
            let gravados = arquivos::ler_gravados(&mut c).await?;
            drop(ce);
            drop(c);
            let ent = arquivos::Entrada {
                midia: op.midia.clone(),
                transcricoes: op.transcricoes.clone(),
                pasta_dados: dados.clone(),
                ids_drive: a.ids.get("drive_arquivos").cloned().unwrap_or_default(),
                sessoes: sessoes_das_conversas(&snap, &a.ids),
                gravados,
                ensaiar: op.ensaiar,
                agora_ms,
            };
            Some(
                tokio::task::spawn_blocking(move || arquivos::planejar_e_copiar(ent))
                    .await
                    .map_err(|e| format!("cópia dos arquivos: {e}"))??,
            )
        }
        _ => None,
    };

    let mut conn = pool
        .acquire()
        .await
        .map_err(erro_sql("conexão do núcleo"))?;
    let mut conn_ev = match &op.eventos {
        Some(p) => Some(p.acquire().await.map_err(erro_sql("conexão de eventos"))?),
        None => None,
    };
    let mut tx = Connection::begin_with(&mut *conn, "BEGIN IMMEDIATE")
        .await
        .map_err(erro_sql("abrir transação"))?;
    let mut tx_ev = match conn_ev.as_deref_mut() {
        Some(c) => Some(
            Connection::begin_with(c, "BEGIN IMMEDIATE")
                .await
                .map_err(erro_sql("abrir transação em eventos"))?,
        ),
        None => None,
    };
    let r = rodada(
        &mut tx,
        tx_ev.as_deref_mut(),
        &snap,
        plano_arquivos.as_ref(),
        op,
        agora_ms,
    )
    .await;
    match r {
        Ok((mut relatorio, escritas)) => {
            if op.ensaiar || escritas == 0 {
                if let Some(t) = tx_ev {
                    t.rollback().await.map_err(erro_sql("desfazer eventos"))?;
                }
                tx.rollback().await.map_err(erro_sql("desfazer"))?;
                return Ok(relatorio);
            }
            // O eventos.db primeiro: se o núcleo cair depois, a rodada seguinte readota.
            if let Some(t) = tx_ev {
                t.commit().await.map_err(erro_sql("confirmar eventos"))?;
            }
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
            drop(conn);
            if let Some(b) = &op.busca {
                let busca = match nucleo_fundacao::esquema::reconstruir_busca(pool, b).await {
                    Ok(r) => json!({
                        "ok": true,
                        "memorias": r.memorias,
                        "wiki_paginas": r.wiki_paginas,
                        "conversas": r.conversas,
                    }),
                    Err(e) => json!({"ok": false, "erro": e.to_string()}),
                };
                relatorio["busca"] = busca;
            }
            Ok(relatorio)
        }
        Err(e) => {
            if let Some(t) = tx_ev {
                let _ = t.rollback().await;
            }
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// Sessão de agente → (id antigo, id novo) da conversa (para achar as transcrições).
fn sessoes_das_conversas(
    snap: &Snapshot,
    ids: &HashMap<&'static str, HashMap<i64, i64>>,
) -> HashMap<String, (i64, i64)> {
    let mut m = HashMap::new();
    let (Some(org), Some(mapa)) = (snap.tabelas.get("conversas"), ids.get("conversas")) else {
        return m;
    };
    for (id, texto) in &org.linhas {
        let Ok(Value::Object(o)) = serde_json::from_str::<Value>(texto) else {
            continue;
        };
        if let (Some(s), Some(novo)) = (o.get("sessao").and_then(Value::as_str), mapa.get(id))
            && arquivos::sessao_valida(s)
        {
            m.insert(s.to_owned(), (*id, *novo));
        }
    }
    m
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

/// Resultado da fase A: o que fazer com cada linha e o id novo de cada uma.
struct FaseA {
    acoes: HashMap<&'static str, Vec<(i64, Acao)>>,
    /// Ids que valem para remapear chave estrangeira (linhas que existem ou vão existir no
    /// CorpPane nesta rodada).
    ids: HashMap<&'static str, HashMap<i64, i64>>,
    rels: BTreeMap<&'static str, RelTabela>,
}

/// Valor de uma chave única do antigo, com as chaves estrangeiras já no número novo.
fn chave_unica_do_antigo(
    e: &Espec,
    linha: &Map<String, Value>,
    cols: &[&str],
    ids: &HashMap<&'static str, HashMap<i64, i64>>,
) -> String {
    let mut m = Map::new();
    for c in cols {
        let mut v = linha.get(*c).cloned().unwrap_or(Value::Null);
        if let Some(f) = e.fks.iter().find(|f| f.coluna == *c)
            && let Some(velho) = como_i64(Some(&v))
            && let Some(novo) = ids.get(f.alvo).and_then(|t| t.get(&velho))
        {
            v = json!(novo);
        }
        m.insert((*c).to_owned(), v);
    }
    chave_de(&m, cols)
}

/// Fase A: o id novo de cada linha do antigo, para todas as tabelas, sem gravar nada.
async fn fase_a(
    nuc: &mut SqliteConnection,
    mut evt: Option<&mut SqliteConnection>,
    snap: &Snapshot,
    mapa: &MapaGravado,
    op: &OpcoesSincronizar,
) -> Result<FaseA, String> {
    let vazio = HashMap::new();
    let mut acoes: HashMap<&'static str, Vec<(i64, Acao)>> = HashMap::new();
    let mut ids: HashMap<&'static str, HashMap<i64, i64>> = HashMap::new();
    let mut rels: BTreeMap<&'static str, RelTabela> = BTreeMap::new();
    for e in TABELAS {
        let Some(org) = snap.tabelas.get(e.nome) else {
            return Err(format!("origem sem {}", e.nome));
        };
        let mut rel = RelTabela::default();
        let dest: &mut SqliteConnection = match e.banco {
            Banco::Nucleo => &mut *nuc,
            Banco::Eventos => match evt.as_deref_mut() {
                Some(c) => c,
                None => {
                    let lista = org
                        .leves
                        .iter()
                        .map(|l| {
                            (
                                l.id,
                                Acao::Pular {
                                    motivo: "sem_eventos_db".to_owned(),
                                },
                            )
                        })
                        .collect();
                    rel.antigo = org.leves.len() as u64;
                    acoes.insert(e.nome, lista);
                    rels.insert(e.nome, rel);
                    continue;
                }
            },
        };
        let gravado = mapa.get(e.nome).unwrap_or(&vazio);
        let id_col = col_id(e);
        let mut cols_ident: Vec<String> = e.ident.iter().map(|c| (*c).to_owned()).collect();
        for u in e.unicas {
            for c in *u {
                if !cols_ident.iter().any(|x| x == c) {
                    cols_ident.push((*c).to_owned());
                }
            }
        }
        let destino_linhas = ler_linhas(dest, e.destino, id_col, &cols_ident, None).await?;
        let mut destino: HashMap<i64, String> = HashMap::with_capacity(destino_linhas.len());
        let mut unicas_dest: Vec<HashMap<String, i64>> = vec![HashMap::new(); e.unicas.len()];
        for (id, texto) in &destino_linhas {
            let o = objeto(texto, e.destino)?;
            destino.insert(*id, chave_de(&o, e.ident));
            for (i, u) in e.unicas.iter().enumerate() {
                unicas_dest[i].insert(chave_de(&o, u), *id);
            }
        }
        // Chave natural: a própria chave é a única.
        let mut natural_dest: HashMap<String, i64> = HashMap::new();
        if e.chave_natural.is_some() {
            natural_dest = destino.iter().map(|(id, k)| (k.clone(), *id)).collect();
        }
        let novos_gravados: HashSet<i64> = gravado.values().map(|(n, _)| *n).collect();
        let mut usados: HashSet<i64> = destino.keys().copied().collect();
        usados.extend(novos_gravados.iter().copied());
        let mut adotados: HashSet<i64> = HashSet::new();
        let mut ids_t: HashMap<i64, i64> = HashMap::new();
        let mut lista = Vec::with_capacity(org.leves.len());
        for l in &org.leves {
            rel.antigo += 1;
            let vivo = !op.incluir_vivos && e.vivas.viva(&l.estado);
            // A linha do CorpPane que é esta mesma, se houver (e ainda não for de outra).
            let livre = |c: &i64, adotados: &HashSet<i64>| {
                !novos_gravados.contains(c) && !adotados.contains(c)
            };
            let mut adotavel: Option<(i64, &'static str)> = None;
            if !gravado.contains_key(&l.id) {
                if e.chave_natural.is_some() {
                    adotavel = natural_dest
                        .get(&l.ident)
                        .filter(|c| livre(c, &adotados))
                        .map(|c| (*c, "chave_natural"));
                } else {
                    for k in 0..MAX_DESLOCAMENTOS {
                        let c = l.id.saturating_add(k.saturating_mul(DESLOCAMENTO_ID));
                        if destino.get(&c) == Some(&l.ident) && livre(&c, &adotados) {
                            adotavel = Some((c, "identidade"));
                            break;
                        }
                    }
                    if adotavel.is_none() && !e.unicas.is_empty() {
                        let linha = org
                            .linhas
                            .get(&l.id)
                            .map(|t| objeto(t, e.nome))
                            .transpose()?
                            .unwrap_or_default();
                        for (i, u) in e.unicas.iter().enumerate() {
                            let k = chave_unica_do_antigo(e, &linha, u, &ids);
                            if let Some(c) = unicas_dest[i].get(&k).filter(|c| livre(c, &adotados))
                            {
                                adotavel = Some((*c, "chave_unica"));
                                break;
                            }
                        }
                    }
                }
            }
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
            } else if let Some((c, como)) = adotavel {
                // A mesma linha do CorpPane: vale para as chaves mesmo se viva.
                ids_t.insert(l.id, c);
                adotados.insert(c);
                if vivo {
                    Acao::Pular {
                        motivo: "vivo_no_antigo".to_owned(),
                    }
                } else {
                    if c != l.id && e.chave_natural.is_none() {
                        rel.ids_deslocados.push((l.id, c));
                    }
                    *rel.adotadas_por_chave.entry(como.to_owned()).or_default() += 1;
                    Acao::Adotar { id_novo: c }
                }
            } else if vivo {
                Acao::Pular {
                    motivo: "vivo_no_antigo".to_owned(),
                }
            } else if e.chave_natural.is_some() {
                Acao::Importar { id_novo: None }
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
                Acao::Importar { id_novo: Some(n) }
            };
            if vivo {
                *rel.vivos_por_estado.entry(l.estado.clone()).or_default() += 1;
            }
            lista.push((l.id, acao));
        }
        ids.insert(e.nome, ids_t);
        acoes.insert(e.nome, lista);
        rels.insert(e.nome, rel);
    }
    Ok(FaseA { acoes, ids, rels })
}

/// Uma escrita no mapa, feita depois da tabela (o destino pode ser outro banco).
struct OpMapa {
    id_antigo: i64,
    id_novo: i64,
    como: &'static str,
    base: Map<String, Value>,
    nova: bool,
}

/// Escrita que o destino recusou por regra (gatilho, `UNIQUE`, `CHECK`, `NOT NULL`): a linha
/// fica pulada; o resto é erro da rodada.
enum Falha {
    Recusada(String),
    Erro(String),
}

fn falha(contexto: String, e: sqlx::Error) -> Falha {
    let restricao = e
        .as_database_error()
        .and_then(|d| d.code())
        .and_then(|c| c.parse::<i64>().ok())
        .is_some_and(|c| c & 0xff == 19);
    if restricao {
        let msg = e
            .as_database_error()
            .map(|d| d.message().to_owned())
            .unwrap_or_default();
        Falha::Recusada(msg.chars().take(120).collect())
    } else {
        Falha::Erro(format!("{contexto}: {e}"))
    }
}

/// Reescreve o prefixo da pasta de dados do antigo nos caminhos de anexo.
fn reescrever_caminhos(
    tabela: &str,
    linha: &mut Map<String, Value>,
    prefixos: Option<&(String, String)>,
) {
    let Some((velho, novo)) = prefixos else {
        return;
    };
    if !matches!(tabela, "itens" | "duvidas") {
        return;
    }
    if let Some(Value::String(t)) = linha.get("anexos")
        && t.contains(velho.as_str())
    {
        let trocado = t.replace(velho.as_str(), novo.as_str());
        linha.insert("anexos".to_owned(), Value::String(trocado));
    }
}

/// Nó do PC e sessão do Chrome que só existem no antigo entram revogados e sem token.
fn ajustar_importacao(e: &Espec, id_antigo: i64, linha: &mut Map<String, Value>) {
    if e.protegidas.is_empty() {
        return;
    }
    let sem_token = format!("legado-revogado-{}-{id_antigo}", e.nome);
    for c in e.protegidas {
        if !linha.contains_key(*c) {
            continue;
        }
        let v = match *c {
            "token_hash" => Value::String(sem_token.clone()),
            "estado" => Value::String("revogado".to_owned()),
            "modo" => continue,
            "token_dica" | "token_anterior_hash" | "pub_pc" => Value::String(String::new()),
            "auth_resumo" => Value::String("{}".to_owned()),
            "auth_sync" => json!(0),
            _ => Value::Null,
        };
        linha.insert((*c).to_owned(), v);
    }
}

async fn rodada(
    nuc: &mut SqliteConnection,
    mut evt: Option<&mut SqliteConnection>,
    snap: &Snapshot,
    plano_arquivos: Option<&arquivos::Plano>,
    op: &OpcoesSincronizar,
    agora_ms: i64,
) -> Result<(Value, u64), String> {
    let mapa = ler_mapa(nuc).await?;
    let FaseA {
        acoes,
        mut ids,
        mut rels,
    } = fase_a(nuc, evt.as_deref_mut(), snap, &mapa, op).await?;

    // Os arquivos foram decididos com os ids de antes da trava: os que eles usaram têm de valer.
    if let Some(p) = plano_arquivos {
        let drive = ids.get("drive_arquivos");
        for (velho, novo) in &p.ids_drive_usados {
            if drive.and_then(|m| m.get(velho)) != Some(novo) {
                return Err(format!(
                    "o CorpPane mudou durante a cópia (drive_arquivos #{velho}); rode de novo"
                ));
            }
        }
        let conv = ids.get("conversas");
        for (velho, novo) in &p.conversas_usadas {
            if conv.and_then(|m| m.get(velho)) != Some(novo) {
                return Err(format!(
                    "o CorpPane mudou durante a cópia (conversa #{velho}); rode de novo"
                ));
            }
        }
    }

    let existe_no_antigo: HashMap<&'static str, HashSet<i64>> = snap
        .tabelas
        .iter()
        .map(|(t, o)| (*t, o.leves.iter().map(|l| l.id).collect()))
        .collect();
    let prefixos = match (&op.pasta_dados, &op.midia, &op.dados_antigo) {
        (Some(d), Some(_), Some(antigo)) if !antigo.trim_end_matches('/').is_empty() => Some((
            format!("{}/", antigo.trim_end_matches('/')),
            format!("{}/", d.display().to_string().trim_end_matches('/')),
        )),
        _ => None,
    };

    // ---- Fase B: grava tabela por tabela.
    let mut escritas_total = 0u64;
    for e in TABELAS {
        let (Some(org), Some(lista)) = (snap.tabelas.get(e.nome), acoes.get(e.nome)) else {
            continue;
        };
        let mut rel = rels.remove(e.nome).unwrap_or_default();
        let mut ops_mapa: Vec<OpMapa> = Vec::new();
        let dest: &mut SqliteConnection = match e.banco {
            Banco::Nucleo => &mut *nuc,
            Banco::Eventos => match evt.as_deref_mut() {
                Some(c) => c,
                None => {
                    for (_, a) in lista {
                        if let Acao::Pular { motivo } = a {
                            rel.pular(motivo);
                        }
                    }
                    rels.insert(e.nome, rel);
                    continue;
                }
            },
        };
        let id_col = col_id(e);
        let cols_destino = colunas(dest, e.destino).await?;
        let destino_set: HashSet<&str> = cols_destino.iter().map(String::as_str).collect();
        // Colunas do antigo que têm lugar no CorpPane (já com o nome de lá), menos o id.
        let mut cols_comuns: Vec<(String, String)> = Vec::new();
        let mut sem_destino: Vec<String> = Vec::new();
        for c in &org.cols {
            if c == "id" && e.chave_natural.is_none() {
                continue;
            }
            let d = nome_no_destino(c);
            if destino_set.contains(d) {
                cols_comuns.push((c.clone(), d.to_owned()));
            } else {
                sem_destino.push(c.clone());
            }
        }
        rel.colunas_protegidas = e
            .protegidas
            .iter()
            .filter(|c| destino_set.contains(**c))
            .map(|c| (*c).to_owned())
            .collect();
        let mut cols_leitura: Vec<String> = Vec::new();
        cols_leitura.extend(cols_comuns.iter().map(|(_, d)| d.clone()));

        // Linhas atuais do CorpPane que a rodada compara (mapeadas e adotadas).
        let ids_comparar: Vec<i64> = lista
            .iter()
            .filter_map(|(_, a)| match a {
                Acao::Mapeada { id_novo, .. } if !e.imutavel => Some(*id_novo),
                Acao::Adotar { id_novo } => Some(*id_novo),
                _ => None,
            })
            .collect();
        let atuais = ler_linhas(
            dest,
            e.destino,
            id_col,
            &cols_leitura,
            Some(ids_comparar.as_slice()),
        )
        .await?;

        // Sessões já usadas no CorpPane (conversas: UNIQUE(email, sessao)).
        let mut sessoes: HashMap<(String, String), i64> = HashMap::new();
        if e.nome == "conversas" {
            let s: Vec<(i64, String, String)> =
                sqlx::query_as("SELECT id, email, sessao FROM conversas WHERE sessao IS NOT NULL")
                    .fetch_all(&mut *dest)
                    .await
                    .map_err(erro_sql("ler sessões"))?;
            sessoes = s.into_iter().map(|(id, em, se)| ((em, se), id)).collect();
        }
        // Retomadas: UNIQUE(item_id).
        let mut retomada_do_item: HashMap<i64, i64> = HashMap::new();
        if e.nome == "retomadas" {
            let s: Vec<(i64, i64)> = sqlx::query_as("SELECT id, item_id FROM retomadas")
                .fetch_all(&mut *dest)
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
                Acao::Mapeada { .. } if e.imutavel => {
                    rel.sem_mudanca += 1;
                    continue;
                }
                Acao::Mapeada { id_novo, .. } | Acao::Adotar { id_novo } => Some(*id_novo),
                Acao::Importar { id_novo } => *id_novo,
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
                if let Some(novo) = ids.get(f.alvo).and_then(|m| m.get(&velho)) {
                    desejada.insert(f.coluna.to_owned(), json!(novo));
                } else if existe_no_antigo
                    .get(f.alvo)
                    .is_some_and(|s| s.contains(&velho))
                {
                    // O alvo existe no antigo mas não entrou (vivo, apagado ou recusado).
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
                if let Acao::Importar { .. } = acao
                    && let Some(t) = ids.get_mut(e.nome)
                {
                    t.remove(id_antigo);
                }
                continue;
            }
            remapear_json(e.nome, &mut desejada, &ids);
            reescrever_caminhos(e.nome, &mut desejada, prefixos.as_ref());
            if e.nome == "conversas" {
                let id_conv = id_novo.unwrap_or_default();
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
                        Some(outra) if outra != id_conv => {
                            desejada.insert("sessao".to_owned(), Value::Null);
                            *rel.avisos
                                .entry("sessao_de_outra_conversa".to_owned())
                                .or_default() += 1;
                        }
                        _ => {
                            sessoes.insert(chave, id_conv);
                        }
                    }
                }
            }
            if e.nome == "retomadas"
                && let Some(item) = como_i64(desejada.get("item_id"))
                && retomada_do_item
                    .get(&item)
                    .is_some_and(|r| Some(*r) != id_novo)
            {
                rel.pular("retomada_do_item_ja_existe");
                continue;
            }
            if let Acao::Importar { .. } = acao {
                ajustar_importacao(e, *id_antigo, &mut desejada);
            } else {
                desejada.retain(|k, _| !e.protegidas.contains(&k.as_str()));
            }
            let base_desejada: Map<String, Value> = if e.imutavel {
                Map::new()
            } else {
                desejada
                    .iter()
                    .filter(|(k, _)| !e.protegidas.contains(&k.as_str()))
                    .map(|(k, v)| (k.clone(), Value::String(resumo(v))))
                    .collect()
            };

            match acao {
                Acao::Importar { .. } => match inserir(dest, e.destino, id_novo, &desejada).await {
                    Ok(n) => {
                        ops_mapa.push(OpMapa {
                            id_antigo: *id_antigo,
                            id_novo: n,
                            como: "importada",
                            base: base_desejada,
                            nova: true,
                        });
                        if e.nome == "retomadas"
                            && let Some(item) = como_i64(desejada.get("item_id"))
                        {
                            retomada_do_item.insert(item, n);
                        }
                        rel.importada += 1;
                        rel.escritas += 1;
                    }
                    Err(Falha::Recusada(m)) => {
                        *rel.recusas.entry(m).or_default() += 1;
                        rel.pular("recusada_no_destino");
                        if let Some(t) = ids.get_mut(e.nome) {
                            t.remove(id_antigo);
                        }
                    }
                    Err(Falha::Erro(m)) => return Err(m),
                },
                Acao::Adotar { .. } => {
                    let n = id_novo.unwrap_or_default();
                    let Some(atual) = atuais.get(&n) else {
                        rel.pular("apagada_no_corppane");
                        continue;
                    };
                    let atual = objeto(atual, e.destino)?;
                    let diferentes: Vec<&String> = desejada
                        .iter()
                        .filter(|(k, v)| atual.get(*k).map(resumo) != Some(resumo(v)))
                        .map(|(k, _)| k)
                        .collect();
                    let corppane_ganha = !diferentes.is_empty()
                        && marca_de(&atual, e.marca) > marca_de(&desejada, e.marca);
                    if corppane_ganha {
                        anotar_conflito(&mut rel, *id_antigo, n, &diferentes, "adocao");
                    } else if !diferentes.is_empty() {
                        let mudar: Map<String, Value> = diferentes
                            .iter()
                            .filter_map(|k| desejada.get(*k).map(|v| ((*k).clone(), v.clone())))
                            .collect();
                        match atualizar(dest, e.destino, id_col, n, &mudar).await {
                            Ok(()) => {
                                for k in mudar.keys() {
                                    *rel.colunas_atualizadas.entry(k.clone()).or_default() += 1;
                                }
                            }
                            Err(Falha::Recusada(m)) => {
                                *rel.recusas.entry(m).or_default() += 1;
                                anotar_conflito(&mut rel, *id_antigo, n, &diferentes, "recusada");
                            }
                            Err(Falha::Erro(m)) => return Err(m),
                        }
                    }
                    ops_mapa.push(OpMapa {
                        id_antigo: *id_antigo,
                        id_novo: n,
                        como: "adotada",
                        base: base_desejada,
                        nova: true,
                    });
                    rel.adotada += 1;
                    rel.escritas += 1;
                }
                Acao::Mapeada { base, .. } => {
                    let n = id_novo.unwrap_or_default();
                    let Some(atual) = atuais.get(&n) else {
                        rel.pular("apagada_no_corppane");
                        continue;
                    };
                    let atual = objeto(atual, e.destino)?;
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
                        anotar_conflito(&mut rel, *id_antigo, n, &conflito, "corppane_mudou");
                    }
                    let mut atualizou = false;
                    if !mudar.is_empty() {
                        match atualizar(dest, e.destino, id_col, n, &mudar).await {
                            Ok(()) => {
                                for k in mudar.keys() {
                                    *rel.colunas_atualizadas.entry(k.clone()).or_default() += 1;
                                }
                                atualizou = true;
                            }
                            Err(Falha::Recusada(m)) => {
                                *rel.recusas.entry(m).or_default() += 1;
                                let cols: Vec<&String> = mudar.keys().collect();
                                anotar_conflito(&mut rel, *id_antigo, n, &cols, "recusada");
                            }
                            Err(Falha::Erro(m)) => return Err(m),
                        }
                    }
                    if atualizou {
                        rel.atualizada += 1;
                    } else {
                        rel.sem_mudanca += 1;
                    }
                    if base_mudou {
                        ops_mapa.push(OpMapa {
                            id_antigo: *id_antigo,
                            id_novo: n,
                            como: "",
                            base: base_nova,
                            nova: false,
                        });
                        rel.escritas += 1;
                    }
                }
                Acao::Pular { .. } => {}
            }
        }
        for o in &ops_mapa {
            gravar_mapa(nuc, e.nome, o, agora_ms).await?;
        }
        escritas_total += rel.escritas;
        rels.insert(e.nome, rel);
    }

    // Arquivos: o registro de cada um entra na mesma transação do núcleo.
    let rel_arquivos = match plano_arquivos {
        Some(p) => {
            for r in &p.registros {
                arquivos::gravar_registro(nuc, r).await?;
            }
            escritas_total += p.registros.len() as u64;
            p.relatorio()
        }
        None => json!({"incluidos": false}),
    };

    let tabelas: Map<String, Value> = rels
        .iter()
        .map(|(t, r)| ((*t).to_owned(), r.json()))
        .collect();
    let confere = rels.values().all(RelTabela::confere)
        && plano_arquivos.is_none_or(arquivos::Plano::confere);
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
            "arquivos": rel_arquivos,
            "fora": relatorio_fora(&snap.outras),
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

/// `INSERT` da linha; devolve o id (ou o `rowid`, na chave natural).
async fn inserir(
    conn: &mut SqliteConnection,
    tabela: &str,
    id: Option<i64>,
    linha: &Map<String, Value>,
) -> Result<i64, Falha> {
    let cols: Vec<&String> = linha.keys().collect();
    let mut nomes: Vec<String> = cols.iter().map(|c| format!("\"{c}\"")).collect();
    if id.is_some() {
        nomes.insert(0, "id".to_owned());
    }
    let marcas: Vec<String> = (1..=nomes.len()).map(|i| format!("?{i}")).collect();
    let sql = format!(
        "INSERT INTO \"{tabela}\" ({}) VALUES ({})",
        nomes.join(", "),
        marcas.join(", ")
    );
    let mut q = sqlx::query(&sql);
    if let Some(i) = id {
        q = q.bind(i);
    }
    for c in &cols {
        q = bind_valor(q, linha.get(*c).unwrap_or(&Value::Null));
    }
    let r = q
        .execute(&mut *conn)
        .await
        .map_err(|e| falha(format!("inserir {tabela} #{}", id.unwrap_or(0)), e))?;
    Ok(id.unwrap_or_else(|| r.last_insert_rowid()))
}

async fn atualizar(
    conn: &mut SqliteConnection,
    tabela: &str,
    id_col: &str,
    id: i64,
    mudar: &Map<String, Value>,
) -> Result<(), Falha> {
    if mudar.is_empty() {
        return Ok(());
    }
    let cols: Vec<&String> = mudar.keys().collect();
    let sets: Vec<String> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| format!("\"{c}\" = ?{}", i + 2))
        .collect();
    let sql = format!(
        "UPDATE \"{tabela}\" SET {} WHERE {id_col} = ?1",
        sets.join(", ")
    );
    let mut q = sqlx::query(&sql).bind(id);
    for c in &cols {
        q = bind_valor(q, mudar.get(*c).unwrap_or(&Value::Null));
    }
    q.execute(&mut *conn)
        .await
        .map_err(|e| falha(format!("atualizar {tabela} #{id}"), e))?;
    Ok(())
}

async fn gravar_mapa(
    conn: &mut SqliteConnection,
    tabela: &str,
    o: &OpMapa,
    agora_ms: i64,
) -> Result<(), String> {
    let base = Value::Object(o.base.clone()).to_string();
    let r = if o.nova {
        sqlx::query(
            "INSERT INTO legado_mapa (tabela, id_antigo, id_novo, como, base, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        )
        .bind(tabela)
        .bind(o.id_antigo)
        .bind(o.id_novo)
        .bind(o.como)
        .bind(base)
        .bind(agora_ms)
        .execute(&mut *conn)
        .await
    } else {
        sqlx::query(
            "UPDATE legado_mapa SET base = ?3, atualizado_em = ?4 WHERE tabela = ?1 AND id_antigo = ?2",
        )
        .bind(tabela)
        .bind(o.id_antigo)
        .bind(base)
        .bind(agora_ms)
        .execute(&mut *conn)
        .await
    };
    r.map_err(|e| format!("gravar legado_mapa {tabela} #{}: {e}", o.id_antigo))?;
    Ok(())
}

#[cfg(test)]
mod testes;
