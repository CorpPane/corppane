//! M4 + M5: a lista explícita de modelos de cada funcionário (migração nucleo 102) e a aplicação
//! em massa pelo benchmark, com prévia, aplicação numa transação e desfazer.
//!
//! - Lista explícita (`funcionarios_reserva`): ordem 0 é o modelo em que a conversa nasce (espelhado
//!   em `funcionarios`: modo `fixo`, `harness`/`modelo`/`esforco` = ordem 0, `fallback_*` = ordem
//!   1); 1..5 é a reserva no limite, nessa ordem. Sem linhas, o funcionário segue o benchmark
//!   calculado na hora, como antes. A lista só vale enquanto a ordem 0 bate com o espelho: quem
//!   muda o modelo por outro caminho (a rota antiga, a edição do funcionário) a invalida.
//! - Manual: a lista posta à mão (`origem = manual`), ou o modelo fixo sem lista (a rota antiga).
//!   A aplicação em massa não mexe em manual, a não ser com `sobrescreverManual`.
//! - Versão de um funcionário: `funcionarios.atualizado_em` (toda escrita daqui a avança).
//! - Prévia: gravada em `equipe_aplicacoes` (estado `previa`), vale [`VALIDADE_PREVIA_MS`]; só o
//!   dono (o e-mail de quem a fez) aplica e desfaz. Aplicar prévia vencida, já usada ou com um
//!   funcionário mexido depois dela: 409. Desfazer com um funcionário mexido depois da
//!   aplicação: 409.

use std::collections::HashSet;

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqliteConnection};

use crate::benchmarks::{
    ContaDaPessoa, HARNESSES, ItemReserva, MAX_RESERVA, PerfilBenchmark, mapa_benchmarks,
    normalizar_id_modelo, problema_na_escolha, reserva_do_funcionario,
};
use crate::empresa::{Funcionario, PessoaEquipe, ServicoEquipe, linha_funcionario};
use crate::tx::tx_imediata;

/// A prévia da aplicação em massa vale 10 minutos.
pub const VALIDADE_PREVIA_MS: i64 = 10 * 60 * 1_000;
/// O modelo em que a conversa nasce mais a reserva.
pub const MAX_LISTA: usize = MAX_RESERVA + 1;
const MAX_APLICACOES_LISTADAS: i64 = 50;

/// Uma linha gravada da lista explícita.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinhaReserva {
    pub agente: String,
    pub modelo: String,
    #[serde(default)]
    pub esforco: String,
    pub origem: String,
    #[serde(default)]
    pub perfil: String,
    #[serde(default)]
    pub aplicacao_id: Option<i64>,
}

impl LinhaReserva {
    fn item(&self) -> ItemReserva {
        ItemReserva {
            agente: self.agente.clone(),
            modelo: self.modelo.clone(),
            esforco: Some(self.esforco.clone()).filter(|e| !e.is_empty()),
        }
    }
}

/// O que um funcionário tem de modelo agora (e o que o desfazer põe de volta).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstadoReserva {
    pub modo_modelo: String,
    pub harness: String,
    pub modelo: String,
    pub esforco: String,
    pub fallback_harness: String,
    pub fallback_modelo: String,
    /// As linhas gravadas, como estão (mesmo inválidas: o desfazer as devolve iguais).
    pub lista: Vec<LinhaReserva>,
    /// A lista vale (a ordem 0 bate com o modelo do funcionário).
    pub lista_vale: bool,
    pub manual: bool,
    pub versao: i64,
}

impl EstadoReserva {
    /// A lista em vigor (vazia quando inválida).
    pub fn itens(&self) -> Vec<ItemReserva> {
        if self.lista_vale {
            self.lista.iter().map(LinhaReserva::item).collect()
        } else {
            Vec::new()
        }
    }
}

/// O filtro e o perfil da aplicação em massa.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FiltroAplicacao {
    /// Sem perfil, vale o perfil global da equipe.
    pub perfil: Option<PerfilBenchmark>,
    /// Vazio: todas as especialidades.
    pub especialidades: Vec<String>,
    /// Vazio: todos os funcionários ativos.
    pub funcionario_ids: Vec<i64>,
    /// : vazio = todos os setores; senão, só funcionários destes setores.
    pub setor_ids: Vec<i64>,
    /// : ids de `startups` (os "projetos" da tela); vazio = todos.
    pub projeto_ids: Vec<i64>,
    pub sobrescrever_manual: bool,
}

/// Um funcionário na prévia (e, depois de aplicada, na aplicação).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemAplicacao {
    pub funcionario_id: i64,
    pub slug: String,
    pub nome: String,
    pub especialidade: String,
    pub perfil: PerfilBenchmark,
    pub manual: bool,
    /// Fica de fora (manual sem `sobrescreverManual`, ou nada do benchmark cabe na conta).
    pub pulado: bool,
    pub muda: bool,
    pub motivo: String,
    pub antes: EstadoReserva,
    pub depois: Vec<ItemReserva>,
    /// A versão que a aplicação deixou (o desfazer só volta se ela ainda for a atual).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versao_depois: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Aplicacao {
    pub id: i64,
    /// E-mail de quem fez a prévia (só ele aplica).
    pub dono: String,
    /// Nome de quem fez, como estava na hora (: a lista mostra quem aplicou).
    pub dono_nome: String,
    pub perfil: PerfilBenchmark,
    pub estado: String,
    pub filtro: FiltroAplicacao,
    pub itens: Vec<ItemAplicacao>,
    pub criada_em: i64,
    pub expira_em: i64,
    pub aplicada_em: Option<i64>,
    pub desfeita_em: Option<i64>,
    /// E-mail do administrador que desfez (vazio enquanto não desfeita).
    pub desfeita_por: String,
    /// : o nome dele, como estava na hora (vazio enquanto não desfeita).
    pub desfeita_por_nome: String,
}

/// Motivos do `409` das rotas de reserva (lista fechada): a tela decide o que oferecer
/// por eles, não pelo texto.
pub mod motivo {
    /// `PUT`/recalcular com `versao_base` velha.
    pub const VERSAO_DIVERGENTE: &str = "versao_divergente";
    /// Recalcular: nada do benchmark cabe nas contas da pessoa.
    pub const SEM_MODELO_NA_CONTA: &str = "sem_modelo_na_conta";
    pub const PREVIA_VENCIDA: &str = "previa_vencida";
    pub const PREVIA_JA_APLICADA: &str = "previa_ja_aplicada";
    /// Desfazer uma prévia que não foi aplicada.
    pub const AINDA_PREVIA: &str = "ainda_previa";
    pub const JA_DESFEITA: &str = "ja_desfeita";
    /// Aplicar ou desfazer: um funcionário mudou depois da prévia ou da aplicação.
    pub const FUNCIONARIO_MEXIDO: &str = "funcionario_mexido";
    pub const TODOS: &[&str] = &[
        VERSAO_DIVERGENTE,
        SEM_MODELO_NA_CONTA,
        PREVIA_VENCIDA,
        PREVIA_JA_APLICADA,
        AINDA_PREVIA,
        JA_DESFEITA,
        FUNCIONARIO_MEXIDO,
    ];
}

/// O `409` das reservas leva o motivo no começo da mensagem (`"<motivo>: texto"`), para a rota
/// separar sem outro tipo de erro; [`motivo_do_conflito`] desfaz.
fn conflito(motivo: &str, texto: impl std::fmt::Display) -> Recusa {
    Recusa::conflito(format!("{motivo}: {texto}"))
}

/// O nome de quem aplicou, como cabe na coluna.
fn cortar_nome(nome: &str) -> String {
    nome.trim().chars().take(120).collect()
}

/// `(motivo, texto)` de um `409` destas rotas; `None` se não é um deles.
pub fn motivo_do_conflito(r: &Recusa) -> Option<(&'static str, &str)> {
    if r.status != 409 {
        return None;
    }
    let (m, texto) = r.mensagem.split_once(": ")?;
    motivo::TODOS.iter().find(|x| **x == m).map(|x| (*x, texto))
}

fn erro_db(e: sqlx::Error) -> Recusa {
    Recusa::erro_interno(e.to_string())
}

/// A versão nova sempre anda (duas escritas no mesmo milissegundo não ficam com a mesma versão).
fn versao_nova(atual: i64, agora_ms: i64) -> i64 {
    agora_ms.max(atual.saturating_add(1))
}

fn chave(agente: &str, modelo: &str) -> (String, String) {
    (agente.to_owned(), normalizar_id_modelo(Some(modelo)))
}

/// A lista em vigor da reserva no limite: a lista explícita depois do modelo em que a conversa
/// está (`atual`; fora da lista, a lista inteira), na ordem que a pessoa pôs. Sem trava de
/// família a mais: como no Orquestrador de hoje (oráculo #81), o que a pessoa escolheu vale.
pub fn reserva_da_lista(
    lista: &[ItemReserva],
    atual: Option<(&str, &str)>,
    max: usize,
) -> Vec<ItemReserva> {
    let depois_de = atual
        .map(|(h, m)| chave(h, m))
        .and_then(|k| lista.iter().position(|i| chave(&i.agente, &i.modelo) == k))
        .map_or(0, |p| p + 1);
    lista.iter().skip(depois_de).take(max).cloned().collect()
}

/// A lista que o benchmark daria ao funcionário no perfil: o modelo do topo e a reserva, só o que
/// a conta da pessoa tem.
pub fn lista_pelo_benchmark(
    func: &Funcionario,
    rankings: &std::collections::HashMap<String, Vec<crate::benchmarks::EntradaRanking>>,
    perfil: PerfilBenchmark,
    conta: &ContaDaPessoa,
) -> Vec<ItemReserva> {
    let mut r = func.modelo_ref();
    r.modo_modelo = "benchmark".to_owned();
    reserva_do_funcionario(
        &r,
        rankings,
        perfil,
        &conta.opcoes,
        None,
        None,
        MAX_LISTA * 2,
    )
    .into_iter()
    .filter(|i| conta.serve(i))
    .take(MAX_LISTA)
    .collect()
}

/// Confere a lista posta à mão: agente conhecido, modelo dito, sem repetir e, no agente medido,
/// modelo e esforço que a conta oferece. Agente sem conta entra (como na ficha, ex.: `deepseek`
/// fixado à mão por quem ainda não tem conta nele): só a reserva no limite deixa de fora o que a
/// conta não tem ([`ContaDaPessoa::serve`]).
pub fn conferir_lista_manual(
    itens: &[ItemReserva],
    conta: &ContaDaPessoa,
) -> Result<Vec<ItemReserva>, Recusa> {
    if itens.len() > MAX_LISTA {
        return Err(Recusa::entrada_invalida(format!(
            "No máximo {MAX_LISTA} modelos (o primeiro e {MAX_RESERVA} de reserva)."
        )));
    }
    let mut vistos = HashSet::new();
    let mut saida = Vec::with_capacity(itens.len());
    for i in itens {
        let agente = i.agente.trim().to_owned();
        if !HARNESSES.contains(&agente.as_str()) {
            return Err(Recusa::entrada_invalida(format!(
                "Agente inválido: \"{agente}\"."
            )));
        }
        let modelo = normalizar_id_modelo(Some(i.modelo.as_str()));
        if modelo.is_empty() || modelo.chars().count() > 80 {
            return Err(Recusa::entrada_invalida("Modelo vazio ou longo demais."));
        }
        let esforco = i.esforco.as_deref().map(str::trim).unwrap_or("").to_owned();
        if esforco.chars().count() > 24 {
            return Err(Recusa::entrada_invalida("Esforço longo demais."));
        }
        if !vistos.insert((agente.clone(), modelo.clone())) {
            return Err(Recusa::entrada_invalida(format!(
                "{agente}:{modelo} repetido na lista."
            )));
        }
        let prob = problema_na_escolha(&conta.opcoes, &agente, &modelo, &esforco);
        if !prob.is_empty() {
            return Err(Recusa::entrada_invalida(prob));
        }
        saida.push(ItemReserva {
            agente,
            modelo,
            esforco: Some(esforco).filter(|e| !e.is_empty()),
        });
    }
    Ok(saida)
}

/// O funcionário e o estado da reserva dele, lidos na conexão (ou transação) dada.
pub(crate) async fn ler_estado(
    c: &mut SqliteConnection,
    id: i64,
) -> Result<Option<(Funcionario, EstadoReserva)>, Recusa> {
    let Some(row) = sqlx::query("SELECT * FROM funcionarios WHERE id = ?")
        .bind(id)
        .fetch_optional(&mut *c)
        .await
        .map_err(erro_db)?
    else {
        return Ok(None);
    };
    let func = linha_funcionario(&row)?;
    let linhas = sqlx::query(
        "SELECT agente, modelo, esforco, origem, perfil, aplicacao_id FROM funcionarios_reserva \
          WHERE funcionario_id = ? ORDER BY ordem",
    )
    .bind(id)
    .fetch_all(&mut *c)
    .await
    .map_err(erro_db)?;
    let lista = linhas
        .iter()
        .map(linha_reserva)
        .collect::<Result<Vec<_>, _>>()?;
    let estado = estado_de(&func, lista);
    Ok(Some((func, estado)))
}

fn linha_reserva(l: &sqlx::sqlite::SqliteRow) -> Result<LinhaReserva, Recusa> {
    Ok(LinhaReserva {
        agente: l.try_get("agente").map_err(erro_db)?,
        modelo: l.try_get("modelo").map_err(erro_db)?,
        esforco: l.try_get("esforco").map_err(erro_db)?,
        origem: l.try_get("origem").map_err(erro_db)?,
        perfil: l.try_get("perfil").map_err(erro_db)?,
        aplicacao_id: l.try_get("aplicacao_id").map_err(erro_db)?,
    })
}

/// O estado da reserva a partir da ficha e das linhas gravadas: a lista vale enquanto a ordem 0
/// bate com o modelo da ficha; manual = lista com origem `manual`, ou modelo fixo sem lista.
pub(crate) fn estado_de(func: &Funcionario, lista: Vec<LinhaReserva>) -> EstadoReserva {
    let lista_vale = func.modo_modelo == "fixo"
        && lista
            .first()
            .is_some_and(|l| chave(&l.agente, &l.modelo) == chave(&func.harness, &func.modelo));
    let manual = if lista_vale {
        lista.iter().any(|l| l.origem == "manual")
    } else {
        func.modo_modelo == "fixo"
    };
    EstadoReserva {
        modo_modelo: func.modo_modelo.clone(),
        harness: func.harness.clone(),
        modelo: func.modelo.clone(),
        esforco: func.esforco.clone(),
        fallback_harness: func.fallback_harness.clone(),
        fallback_modelo: func.fallback_modelo.clone(),
        lista,
        lista_vale,
        manual,
        versao: func.atualizado_em,
    }
}

/// As listas gravadas de todos os funcionários, numa consulta só (a leitura da equipe).
pub(crate) async fn listas_de_todos(
    pool: &sqlx::SqlitePool,
) -> Result<std::collections::HashMap<i64, Vec<LinhaReserva>>, Recusa> {
    let linhas = sqlx::query(
        "SELECT funcionario_id, agente, modelo, esforco, origem, perfil, aplicacao_id \
           FROM funcionarios_reserva ORDER BY funcionario_id, ordem",
    )
    .fetch_all(pool)
    .await
    .map_err(erro_db)?;
    let mut out: std::collections::HashMap<i64, Vec<LinhaReserva>> =
        std::collections::HashMap::new();
    for l in &linhas {
        let id: i64 = l.try_get("funcionario_id").map_err(erro_db)?;
        out.entry(id).or_default().push(linha_reserva(l)?);
    }
    Ok(out)
}

/// Origem de uma gravação da lista.
struct Origem<'a> {
    origem: &'a str,
    perfil: &'a str,
    aplicacao_id: Option<i64>,
}

async fn inserir_linhas(
    c: &mut SqliteConnection,
    id: i64,
    linhas: &[LinhaReserva],
    versao: i64,
) -> Result<(), Recusa> {
    sqlx::query("DELETE FROM funcionarios_reserva WHERE funcionario_id = ?")
        .bind(id)
        .execute(&mut *c)
        .await
        .map_err(erro_db)?;
    for (ordem, l) in linhas.iter().enumerate().take(MAX_LISTA) {
        // A aplicação de origem pode já não existir (prévia vencida não deixa linha, mas o
        // desfazer devolve linhas antigas): sem ela, a linha fica sem vínculo.
        sqlx::query(
            "INSERT INTO funcionarios_reserva (funcionario_id, ordem, agente, modelo, esforco, \
             origem, perfil, aplicacao_id, atualizado_em) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, \
             (SELECT id FROM equipe_aplicacoes WHERE id = ?8), ?9)",
        )
        .bind(id)
        .bind(ordem as i64)
        .bind(&l.agente)
        .bind(&l.modelo)
        .bind(&l.esforco)
        .bind(&l.origem)
        .bind(&l.perfil)
        .bind(l.aplicacao_id)
        .bind(versao)
        .execute(&mut *c)
        .await
        .map_err(erro_db)?;
    }
    Ok(())
}

/// Grava a lista e o espelho em `funcionarios`; lista vazia volta o funcionário ao benchmark.
async fn gravar_lista(
    c: &mut SqliteConnection,
    id: i64,
    itens: &[ItemReserva],
    origem: &Origem<'_>,
    versao: i64,
) -> Result<(), Recusa> {
    let linhas: Vec<LinhaReserva> = itens
        .iter()
        .map(|i| LinhaReserva {
            agente: i.agente.clone(),
            modelo: i.modelo.clone(),
            esforco: i.esforco.clone().unwrap_or_default(),
            origem: origem.origem.to_owned(),
            perfil: origem.perfil.to_owned(),
            aplicacao_id: origem.aplicacao_id,
        })
        .collect();
    inserir_linhas(c, id, &linhas, versao).await?;
    let q = match (itens.first(), itens.get(1)) {
        (None, _) => sqlx::query(
            "UPDATE funcionarios SET modo_modelo = 'benchmark', fallback_harness = '', \
             fallback_modelo = '', atualizado_em = ?1 WHERE id = ?2",
        )
        .bind(versao)
        .bind(id),
        (Some(p), reserva) => sqlx::query(
            "UPDATE funcionarios SET modo_modelo = 'fixo', harness = ?3, modelo = ?4, \
             esforco = COALESCE(NULLIF(?5, ''), esforco), fallback_harness = ?6, \
             fallback_modelo = ?7, atualizado_em = ?1 WHERE id = ?2",
        )
        .bind(versao)
        .bind(id)
        .bind(p.agente.clone())
        .bind(p.modelo.clone())
        .bind(p.esforco.clone().unwrap_or_default())
        .bind(reserva.map(|r| r.agente.clone()).unwrap_or_default())
        .bind(reserva.map(|r| r.modelo.clone()).unwrap_or_default()),
    };
    q.execute(&mut *c).await.map_err(erro_db)?;
    Ok(())
}

/// Devolve o funcionário ao estado de antes (o desfazer).
async fn restaurar(
    c: &mut SqliteConnection,
    id: i64,
    antes: &EstadoReserva,
    versao: i64,
) -> Result<(), Recusa> {
    inserir_linhas(c, id, &antes.lista, versao).await?;
    sqlx::query(
        "UPDATE funcionarios SET modo_modelo = ?3, harness = ?4, modelo = ?5, esforco = ?6, \
         fallback_harness = ?7, fallback_modelo = ?8, atualizado_em = ?1 WHERE id = ?2",
    )
    .bind(versao)
    .bind(id)
    .bind(&antes.modo_modelo)
    .bind(&antes.harness)
    .bind(&antes.modelo)
    .bind(&antes.esforco)
    .bind(&antes.fallback_harness)
    .bind(&antes.fallback_modelo)
    .execute(&mut *c)
    .await
    .map_err(erro_db)?;
    Ok(())
}

fn conferir_versao(estado: &EstadoReserva, base: Option<i64>, slug: &str) -> Result<(), Recusa> {
    match base {
        Some(v) if v != estado.versao => Err(conflito(
            motivo::VERSAO_DIVERGENTE,
            format!(
                "@{slug} mudou depois que a tela leu (versão {v}, agora {}). Recarregue.",
                estado.versao
            ),
        )),
        _ => Ok(()),
    }
}

fn linha_aplicacao(r: &sqlx::sqlite::SqliteRow) -> Result<Aplicacao, Recusa> {
    let perfil: String = r.try_get("perfil").map_err(erro_db)?;
    let filtro: String = r.try_get("filtro_json").map_err(erro_db)?;
    let itens: String = r.try_get("itens_json").map_err(erro_db)?;
    Ok(Aplicacao {
        id: r.try_get("id").map_err(erro_db)?,
        dono: r.try_get("dono").map_err(erro_db)?,
        dono_nome: r.try_get("dono_nome").map_err(erro_db)?,
        perfil: PerfilBenchmark::parsear(&perfil).unwrap_or_default(),
        estado: r.try_get("estado").map_err(erro_db)?,
        filtro: serde_json::from_str(&filtro).unwrap_or_default(),
        itens: serde_json::from_str(&itens)
            .map_err(|e| Recusa::erro_interno(format!("itens da aplicação: {e}")))?,
        criada_em: r.try_get("criada_em").map_err(erro_db)?,
        expira_em: r.try_get("expira_em").map_err(erro_db)?,
        aplicada_em: r.try_get("aplicada_em").map_err(erro_db)?,
        desfeita_em: r.try_get("desfeita_em").map_err(erro_db)?,
        desfeita_por: r.try_get("desfeita_por").map_err(erro_db)?,
        desfeita_por_nome: r.try_get("desfeita_por_nome").map_err(erro_db)?,
    })
}

fn json_de<T: Serialize>(v: &T) -> Result<String, Recusa> {
    serde_json::to_string(v).map_err(|e| Recusa::erro_interno(e.to_string()))
}

/// Por que a aplicação `id` não pôde ser tomada: 404 se não existe (ou, com `dono`, se não é
/// dele), 409 com o motivo se o estado não deixa.
async fn recusa_da_aplicacao(
    c: &mut SqliteConnection,
    id: i64,
    dono: Option<&str>,
    agora_ms: i64,
) -> Recusa {
    let linha: Result<Option<(String, i64)>, _> = sqlx::query_as(
        "SELECT estado, expira_em FROM equipe_aplicacoes WHERE id = ?1 AND (?2 IS NULL OR dono = ?2)",
    )
    .bind(id)
    .bind(dono)
    .fetch_optional(&mut *c)
    .await;
    match linha {
        Err(e) => erro_db(e),
        Ok(None) => Recusa::nao_encontrado("Aplicação não encontrada."),
        Ok(Some((e, exp))) if e == "previa" && exp <= agora_ms => conflito(
            motivo::PREVIA_VENCIDA,
            "A prévia venceu: gere outra antes de aplicar.",
        ),
        Ok(Some((e, _))) if e == "previa" => conflito(
            motivo::AINDA_PREVIA,
            "Esta aplicação ainda é prévia: aplique antes de desfazer.",
        ),
        Ok(Some((e, _))) if e == "aplicada" => {
            conflito(motivo::PREVIA_JA_APLICADA, "Esta prévia já foi aplicada.")
        }
        Ok(Some(_)) => conflito(motivo::JA_DESFEITA, "Esta aplicação já foi desfeita."),
    }
}

impl ServicoEquipe {
    /// M-rotas: o funcionário como está no banco (o 409 da ficha devolve esta versão).
    pub async fn ler_funcionario(&self, id: i64) -> Result<Funcionario, Recusa> {
        let mut c = self.pool_nucleo().acquire().await.map_err(erro_db)?;
        ler_estado(&mut c, id)
            .await?
            .map(|(f, _)| f)
            .ok_or_else(|| Recusa::nao_encontrado("Funcionário não encontrado."))
    }

    /// O estado da reserva do funcionário (a tela lê, e manda a `versao` de volta ao gravar).
    pub async fn ler_reserva(&self, id: i64) -> Result<EstadoReserva, Recusa> {
        let mut c = self.pool_nucleo().acquire().await.map_err(erro_db)?;
        ler_estado(&mut c, id)
            .await?
            .map(|(_, e)| e)
            .ok_or_else(|| Recusa::nao_encontrado("Funcionário não encontrado."))
    }

    /// A lista posta à mão (vazia: volta ao benchmark). `versao_base`: a versão que a tela leu
    /// (diferente da atual: 409).
    pub async fn definir_reserva(
        &self,
        p: &PessoaEquipe,
        id: i64,
        itens: &[ItemReserva],
        versao_base: Option<i64>,
        conta: &ContaDaPessoa,
        agora_ms: i64,
    ) -> Result<EstadoReserva, Recusa> {
        let itens = conferir_lista_manual(itens, conta)?;
        let origem = Origem {
            origem: "manual",
            perfil: "",
            aplicacao_id: None,
        };
        self.gravar_uma(
            p,
            id,
            &itens,
            &origem,
            versao_base,
            "funcionario-reserva",
            agora_ms,
        )
        .await
    }

    /// "Recalcular pelo benchmark": a lista que o benchmark dá no perfil (sem perfil, o global).
    pub async fn recalcular_reserva(
        &self,
        p: &PessoaEquipe,
        id: i64,
        perfil: Option<PerfilBenchmark>,
        versao_base: Option<i64>,
        conta: &ContaDaPessoa,
        agora_ms: i64,
    ) -> Result<EstadoReserva, Recusa> {
        let perfil = match perfil {
            Some(p) => p,
            None => self.ler_config().await?.perfil_benchmark,
        };
        let func = {
            let mut c = self.pool_nucleo().acquire().await.map_err(erro_db)?;
            ler_estado(&mut c, id)
                .await?
                .ok_or_else(|| Recusa::nao_encontrado("Funcionário não encontrado."))?
                .0
        };
        let rankings = mapa_benchmarks(self.pool_nucleo(), agora_ms).await?;
        let itens = lista_pelo_benchmark(&func, &rankings, perfil, conta);
        if itens.is_empty() {
            return Err(conflito(
                motivo::SEM_MODELO_NA_CONTA,
                "Nenhum modelo do benchmark desta especialidade cabe nas suas contas.",
            ));
        }
        let origem = Origem {
            origem: "benchmark",
            perfil: perfil.as_str(),
            aplicacao_id: None,
        };
        self.gravar_uma(
            p,
            id,
            &itens,
            &origem,
            versao_base,
            "funcionario-reserva-benchmark",
            agora_ms,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn gravar_uma(
        &self,
        p: &PessoaEquipe,
        id: i64,
        itens: &[ItemReserva],
        origem: &Origem<'_>,
        versao_base: Option<i64>,
        acao: &str,
        agora_ms: i64,
    ) -> Result<EstadoReserva, Recusa> {
        let (func, depois) = tx_imediata!(self.pool_nucleo(), |tx| {
            let (func, antes) = ler_estado(tx, id)
                .await?
                .ok_or_else(|| Recusa::nao_encontrado("Funcionário não encontrado."))?;
            conferir_versao(&antes, versao_base, &func.slug)?;
            gravar_lista(tx, id, itens, origem, versao_nova(antes.versao, agora_ms)).await?;
            let (_, depois) = ler_estado(tx, id)
                .await?
                .ok_or_else(|| Recusa::nao_encontrado("Funcionário não encontrado."))?;
            Ok((func, depois))
        })?;
        let resumo = itens
            .iter()
            .map(|i| format!("{}:{}", i.agente, i.modelo))
            .collect::<Vec<_>>()
            .join(" → ");
        self.anotar(
            &p.email,
            &p.via,
            acao,
            &id.to_string(),
            &format!(
                "@{} {}",
                func.slug,
                if resumo.is_empty() {
                    "benchmark"
                } else {
                    resumo.as_str()
                }
            ),
            agora_ms,
        )
        .await?;
        Ok(depois)
    }

    /// A prévia da aplicação em massa: o que cada funcionário do filtro ganharia no perfil, sem
    /// gravar nada nele. Fica guardada (só para o dono) por [`VALIDADE_PREVIA_MS`].
    pub async fn previa_reservas(
        &self,
        p: &PessoaEquipe,
        filtro: &FiltroAplicacao,
        conta: &ContaDaPessoa,
        agora_ms: i64,
    ) -> Result<Aplicacao, Recusa> {
        let perfil = match filtro.perfil {
            Some(p) => p,
            None => self.ler_config().await?.perfil_benchmark,
        };
        let mut filtro = filtro.clone();
        filtro.perfil = Some(perfil);
        let rankings = mapa_benchmarks(self.pool_nucleo(), agora_ms).await?;
        let ids: Vec<i64> =
            sqlx::query_scalar("SELECT id FROM funcionarios WHERE ativo = 1 ORDER BY id")
                .fetch_all(self.pool_nucleo())
                .await
                .map_err(erro_db)?;
        let mut itens = Vec::new();
        let mut c = self.pool_nucleo().acquire().await.map_err(erro_db)?;
        for id in ids {
            if !filtro.funcionario_ids.is_empty() && !filtro.funcionario_ids.contains(&id) {
                continue;
            }
            let Some((func, antes)) = ler_estado(&mut c, id).await? else {
                continue;
            };
            if !filtro.especialidades.is_empty()
                && !filtro.especialidades.contains(&func.especialidade)
            {
                continue;
            }
            if !filtro.setor_ids.is_empty()
                && !func.setor_id.is_some_and(|s| filtro.setor_ids.contains(&s))
            {
                continue;
            }
            if !filtro.projeto_ids.is_empty()
                && !func
                    .startup_id
                    .is_some_and(|s| filtro.projeto_ids.contains(&s))
            {
                continue;
            }
            let depois = lista_pelo_benchmark(&func, &rankings, perfil, conta);
            let (pulado, motivo) = if antes.manual && !filtro.sobrescrever_manual {
                (
                    true,
                    "Escolha manual: fica como está (marque sobrescrever manual).",
                )
            } else if depois.is_empty() {
                (true, "Nenhum modelo do benchmark cabe nas suas contas.")
            } else if antes.manual {
                (false, "Escolha manual: será sobrescrita.")
            } else {
                (false, "")
            };
            let muda = !pulado && depois != antes.itens();
            itens.push(ItemAplicacao {
                funcionario_id: id,
                slug: func.slug.clone(),
                nome: func.nome.clone(),
                especialidade: func.especialidade.clone(),
                perfil,
                manual: antes.manual,
                pulado,
                muda,
                motivo: motivo.to_owned(),
                antes,
                depois,
                versao_depois: None,
            });
        }
        drop(c);
        let expira_em = agora_ms + VALIDADE_PREVIA_MS;
        let filtro_json = json_de(&filtro)?;
        let itens_json = json_de(&itens)?;
        let dono_nome = cortar_nome(&p.nome);
        let id = tx_imediata!(self.pool_nucleo(), |tx| {
            sqlx::query(
                "DELETE FROM equipe_aplicacoes WHERE dono = ? AND estado = 'previa' AND expira_em <= ?",
            )
            .bind(&p.email)
            .bind(agora_ms)
            .execute(&mut *tx)
            .await
            .map_err(erro_db)?;
            let id = sqlx::query(
                "INSERT INTO equipe_aplicacoes (dono, dono_nome, perfil, filtro_json, itens_json, \
                 estado, criada_em, expira_em) VALUES (?, ?, ?, ?, ?, 'previa', ?, ?)",
            )
            .bind(&p.email)
            .bind(&dono_nome)
            .bind(perfil.as_str())
            .bind(&filtro_json)
            .bind(&itens_json)
            .bind(agora_ms)
            .bind(expira_em)
            .execute(&mut *tx)
            .await
            .map_err(erro_db)?
            .last_insert_rowid();
            Ok(id)
        })?;
        Ok(Aplicacao {
            id,
            dono: p.email.clone(),
            dono_nome: cortar_nome(&p.nome),
            perfil,
            estado: "previa".to_owned(),
            filtro,
            itens,
            criada_em: agora_ms,
            expira_em,
            aplicada_em: None,
            desfeita_em: None,
            desfeita_por: String::new(),
            desfeita_por_nome: String::new(),
        })
    }

    /// Aplica a prévia `previa_id` do dono numa transação só: prévia vencida, já usada ou com um
    /// funcionário mexido depois dela não aplica nada (409).
    pub async fn aplicar_previa(
        &self,
        p: &PessoaEquipe,
        previa_id: i64,
        agora_ms: i64,
    ) -> Result<Aplicacao, Recusa> {
        let (mut ap, aplicados) = tx_imediata!(self.pool_nucleo(), |tx| {
            // Tomar a prévia é a primeira escrita: segura a trava de escrita e impede aplicar duas vezes.
            let tomada = sqlx::query(
                "UPDATE equipe_aplicacoes SET estado = 'aplicada', aplicada_em = ?3 \
                  WHERE id = ?1 AND dono = ?2 AND estado = 'previa' AND expira_em > ?3",
            )
            .bind(previa_id)
            .bind(&p.email)
            .bind(agora_ms)
            .execute(&mut *tx)
            .await
            .map_err(erro_db)?
            .rows_affected();
            if tomada == 0 {
                return Err(
                    recusa_da_aplicacao(tx, previa_id, Some(p.email.as_str()), agora_ms).await,
                );
            }
            let row = sqlx::query("SELECT * FROM equipe_aplicacoes WHERE id = ? AND dono = ?")
                .bind(previa_id)
                .bind(&p.email)
                .fetch_one(&mut *tx)
                .await
                .map_err(erro_db)?;
            let mut ap = linha_aplicacao(&row)?;
            let mut aplicados = 0usize;
            for item in ap.itens.iter_mut().filter(|i| !i.pulado && i.muda) {
                let Some((_, agora_est)) = ler_estado(tx, item.funcionario_id).await? else {
                    return Err(Recusa::conflito(format!(
                        "@{} saiu da equipe depois da prévia: gere outra.",
                        item.slug
                    )));
                };
                if agora_est.versao != item.antes.versao {
                    return Err(conflito(
                        motivo::FUNCIONARIO_MEXIDO,
                        format!("@{} mudou depois da prévia: gere outra.", item.slug),
                    ));
                }
                let v = versao_nova(agora_est.versao, agora_ms);
                let origem = Origem {
                    origem: "benchmark",
                    perfil: item.perfil.as_str(),
                    aplicacao_id: Some(previa_id),
                };
                gravar_lista(tx, item.funcionario_id, &item.depois, &origem, v).await?;
                item.versao_depois = Some(v);
                aplicados += 1;
            }
            sqlx::query("UPDATE equipe_aplicacoes SET itens_json = ? WHERE id = ? AND dono = ?")
                .bind(json_de(&ap.itens)?)
                .bind(previa_id)
                .bind(&p.email)
                .execute(&mut *tx)
                .await
                .map_err(erro_db)?;
            Ok((ap, aplicados))
        })?;
        ap.estado = "aplicada".to_owned();
        ap.aplicada_em = Some(agora_ms);
        self.anotar(
            &p.email,
            &p.via,
            "equipe-reservas-aplicar",
            &previa_id.to_string(),
            &format!("{} · {aplicados} funcionário(s)", ap.perfil.as_str()),
            agora_ms,
        )
        .await?;
        Ok(ap)
    }

    /// Desfaz a aplicação `id` (: de qualquer administrador; a rota confere o papel): cada
    /// funcionário volta ao de antes, numa transação só, e `desfeita_por` guarda quem desfez. Um
    /// funcionário mexido depois da aplicação: nada volta (409).
    pub async fn desfazer_aplicacao(
        &self,
        p: &PessoaEquipe,
        id: i64,
        agora_ms: i64,
    ) -> Result<Aplicacao, Recusa> {
        let (ap, voltaram) = tx_imediata!(self.pool_nucleo(), |tx| {
            let tomada = sqlx::query(
                "UPDATE equipe_aplicacoes SET estado = 'desfeita', desfeita_em = ?3, desfeita_por = ?2, \
                 desfeita_por_nome = ?4 WHERE id = ?1 AND estado = 'aplicada'",
            )
            .bind(id)
            .bind(&p.email)
            .bind(agora_ms)
            .bind(cortar_nome(&p.nome))
            .execute(&mut *tx)
            .await
            .map_err(erro_db)?
            .rows_affected();
            if tomada == 0 {
                return Err(recusa_da_aplicacao(tx, id, None, agora_ms).await);
            }
            let row = sqlx::query("SELECT * FROM equipe_aplicacoes WHERE id = ?")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(erro_db)?;
            let ap = linha_aplicacao(&row)?;
            let mut voltaram = 0usize;
            for item in &ap.itens {
                let Some(v_depois) = item.versao_depois else {
                    continue;
                };
                // Funcionário apagado depois: não há o que devolver.
                let Some((_, agora_est)) = ler_estado(tx, item.funcionario_id).await? else {
                    continue;
                };
                if agora_est.versao != v_depois {
                    return Err(conflito(
                        motivo::FUNCIONARIO_MEXIDO,
                        format!(
                            "@{} mudou depois da aplicação: desfaça à mão ou recalcule.",
                            item.slug
                        ),
                    ));
                }
                restaurar(
                    tx,
                    item.funcionario_id,
                    &item.antes,
                    versao_nova(agora_est.versao, agora_ms),
                )
                .await?;
                voltaram += 1;
            }
            Ok((ap, voltaram))
        })?;
        self.anotar(
            &p.email,
            &p.via,
            "equipe-reservas-desfazer",
            &id.to_string(),
            &format!("{voltaram} funcionário(s)"),
            agora_ms,
        )
        .await?;
        Ok(Aplicacao {
            estado: "desfeita".to_owned(),
            desfeita_em: Some(agora_ms),
            desfeita_por: p.email.clone(),
            desfeita_por_nome: cortar_nome(&p.nome),
            ..ap
        })
    }

    /// : a aplicação `id` como está (o `409` de aplicar e desfazer a devolve). Prévia só
    /// para o dono; aplicada ou desfeita, para qualquer administrador.
    pub async fn ler_aplicacao(&self, quem: &str, id: i64) -> Result<Aplicacao, Recusa> {
        let row = sqlx::query(
            "SELECT * FROM equipe_aplicacoes WHERE id = ? AND (dono = ? OR estado <> 'previa')",
        )
        .bind(id)
        .bind(quem)
        .fetch_optional(self.pool_nucleo())
        .await
        .map_err(erro_db)?
        .ok_or_else(|| Recusa::nao_encontrado("Aplicação não encontrada."))?;
        linha_aplicacao(&row)
    }

    /// : as aplicações (aplicadas e desfeitas) de todos os administradores e as prévias de
    /// `quem` (prévia de outro não serve: só o dono aplica), mais novas primeiro.
    pub async fn listar_aplicacoes(&self, quem: &str) -> Result<Vec<Aplicacao>, Recusa> {
        let rows = sqlx::query(
            "SELECT * FROM equipe_aplicacoes WHERE dono = ? OR estado <> 'previa' \
             ORDER BY criada_em DESC, id DESC LIMIT ?",
        )
        .bind(quem)
        .bind(MAX_APLICACOES_LISTADAS)
        .fetch_all(self.pool_nucleo())
        .await
        .map_err(erro_db)?;
        rows.iter().map(linha_aplicacao).collect()
    }
}
