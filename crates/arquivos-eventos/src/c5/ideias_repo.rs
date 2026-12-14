// =========================================================================
// Repositório SQLite de Ideias, Rotinas Prontas e Brainstorming (migração 090)
// Submódulo incluído em `c5/repositorio.rs` para reusar `tx_imediata!`, `verificar_acesso_area_na_tx`,
// `enfileirar_evento_outbox_na_tx` e `registrar_auditoria_c5` sem duplicar código.
// =========================================================================

use std::collections::{HashMap, HashSet};

use serde_json::json;
use sqlx::sqlite::{SqliteConnection, SqliteRow};
use sqlx::{FromRow, Row as _};

use super::{
    CATEGORIA_AUDITORIA_CATALOGO, EntradaAuditoriaC5, NovoEventoConsumoC5, RepositorioC5,
    adquirir_guarda_conexao_preparada, enfileirar_evento_outbox_na_tx, erro_sqlite_ocupado,
    mapear_erro_sqlx, validar_identificador_simples, verificar_acesso_area_na_tx,
};
use crate::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, EscopoAparelho, PapelArea, TipoOperacaoC5, validar_autorizacao_c5,
};

const fn aparelho_permite_operacao(escopo: EscopoAparelho) -> bool {
    matches!(escopo, EscopoAparelho::Operacao | EscopoAparelho::Admin)
}
use crate::c5::ideias::{
    BYTES_ID_IDEIA, BlocoIncluido, CATEGORIAS_IDEIA, ContadoresIdeias, DestinoVinculoIdeia,
    EsferaBrainstorming, EsferaIdeia, EstadoIdeia, FiltroIdeias, FrequenciaSugerida,
    ICONE_PADRAO_IDEIA, IdeiaFabrica, ItemIdeia, MAX_IDEIAS_BRAINSTORMING_DISPONIVEIS_ESCOPO,
    MAX_PROPOSTAS_POR_CHAMADA_MCP, MAX_PROPOSTAS_POR_RODADA, MAX_RODADAS_BRAINSTORMING_HORA,
    OrigemIdeia, PREFIXO_ID_IDEIA, PREFIXO_ID_IDEIA_FABRICA_ESTADO,
    PREFIXO_ID_RODADA_BRAINSTORMING, PedidoAtualizarIdeia, PedidoCriarIdeia, PedidoInstalarIdeia,
    PedidoProporIdeiaMcp, PedidoVincularIdeia, RespostaListaIdeias, RodadaBrainstorming, TipoIdeia,
    VERSAO_CATALOGO_IDEIAS, VinculoIdeia, autorizar_mutacao_ideia, buscar_ideia_fabrica,
    calcular_acoes_permitidas, catalogo_fabrica_ideias, conferir_id_ideia_para_edicao,
    derivar_slug_ideia, eh_id_ideia_fabrica, eh_id_ideia_persistida, eh_id_rodada_brainstorming,
    erro_fabrica_imutavel, erro_ideia_nao_encontrada, ideia_casa_busca, montar_requisitos_status,
    sinais_texto_ideia, sintetizar_bloco_padrao, validar_blocos_incluido, validar_categoria_ideia,
    validar_como_funciona, validar_descricao_ideia, validar_foco_brainstorming,
    validar_frequencia_sugerida, validar_icone_ideia, validar_motivo_personalizacao,
    validar_requisitos_ideia, validar_titulo_ideia,
};
use crate::c5::prompts::{
    BYTES_ID_PROMPT, EscopoPrompt, PREFIXO_ID_PROMPT, validar_corpo_prompt, validar_slug_prompt,
    validar_variaveis_prompt,
};
use crate::c5::{ErroC5, gerar_token_csprng_hex, igualdade_tempo_constante, validar_id_area};

#[derive(Debug, Clone)]
struct LinhaIdeiaJoin {
    id: String,
    slug: String,
    esfera: String,
    origem: String,
    area_id: Option<String>,
    pessoa: Option<String>,
    rodada_id: Option<String>,
    categoria: String,
    tipo: String,
    icone: String,
    titulo: String,
    descricao: String,
    incluido_json: String,
    como_funciona: String,
    corpo_prompt: String,
    variaveis_json: String,
    frequencia_sugerida_json: Option<String>,
    requisitos_json: String,
    motivo_personalizacao: String,
    slug_paleta: Option<String>,
    estado: String,
    prompt_id: Option<String>,
    agendado_id: Option<i64>,
    rotina_so_id: Option<i64>,
    agenda_item_id: Option<String>,
    etag: String,
    criado_por: String,
    criado_em: i64,
    atualizado_em: i64,
    // Reconciliação LEFT JOIN
    prm_ligado: Option<i64>,
    ag_estado: Option<String>,
    ag_quando: Option<i64>,
    rs_ligada: Option<i64>,
    rs_proxima_em: Option<i64>,
    ai_ligada: Option<i64>,
    ai_suspensa_por: Option<String>,
    ai_proxima_em: Option<i64>,
}

impl<'r> FromRow<'r, SqliteRow> for LinhaIdeiaJoin {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            slug: row.try_get("slug")?,
            esfera: row.try_get("esfera")?,
            origem: row.try_get("origem")?,
            area_id: row.try_get("area_id")?,
            pessoa: row.try_get("pessoa")?,
            rodada_id: row.try_get("rodada_id")?,
            categoria: row.try_get("categoria")?,
            tipo: row.try_get("tipo")?,
            icone: row.try_get("icone")?,
            titulo: row.try_get("titulo")?,
            descricao: row.try_get("descricao")?,
            incluido_json: row.try_get("incluido_json")?,
            como_funciona: row.try_get("como_funciona")?,
            corpo_prompt: row.try_get("corpo_prompt")?,
            variaveis_json: row.try_get("variaveis_json")?,
            frequencia_sugerida_json: row.try_get("frequencia_sugerida_json")?,
            requisitos_json: row.try_get("requisitos_json")?,
            motivo_personalizacao: row.try_get("motivo_personalizacao")?,
            slug_paleta: row.try_get("slug_paleta")?,
            estado: row.try_get("estado")?,
            prompt_id: row.try_get("prompt_id")?,
            agendado_id: row.try_get("agendado_id")?,
            rotina_so_id: row.try_get("rotina_so_id")?,
            agenda_item_id: row.try_get("agenda_item_id")?,
            etag: row.try_get("etag")?,
            criado_por: row.try_get("criado_por")?,
            criado_em: row.try_get("criado_em")?,
            atualizado_em: row.try_get("atualizado_em")?,
            prm_ligado: row.try_get("prm_ligado")?,
            ag_estado: row.try_get("ag_estado")?,
            ag_quando: row.try_get("ag_quando")?,
            rs_ligada: row.try_get("rs_ligada")?,
            rs_proxima_em: row.try_get("rs_proxima_em")?,
            ai_ligada: row.try_get("ai_ligada")?,
            ai_suspensa_por: row.try_get("ai_suspensa_por")?,
            ai_proxima_em: row.try_get("ai_proxima_em")?,
        })
    }
}

#[derive(Debug, Clone)]
struct LinhaFabricaEstadoJoin {
    fabrica_id: String,
    esfera: String,
    estado: String,
    prompt_id: Option<String>,
    agendado_id: Option<i64>,
    rotina_so_id: Option<i64>,
    agenda_item_id: Option<String>,
    etag: String,
    atualizado_em: i64,
    prm_ligado: Option<i64>,
    ag_estado: Option<String>,
    ag_quando: Option<i64>,
    rs_ligada: Option<i64>,
    rs_proxima_em: Option<i64>,
    ai_ligada: Option<i64>,
    ai_suspensa_por: Option<String>,
    ai_proxima_em: Option<i64>,
}

impl<'r> FromRow<'r, SqliteRow> for LinhaFabricaEstadoJoin {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            fabrica_id: row.try_get("fabrica_id")?,
            esfera: row.try_get("esfera")?,
            estado: row.try_get("estado")?,
            prompt_id: row.try_get("prompt_id")?,
            agendado_id: row.try_get("agendado_id")?,
            rotina_so_id: row.try_get("rotina_so_id")?,
            agenda_item_id: row.try_get("agenda_item_id")?,
            etag: row.try_get("etag")?,
            atualizado_em: row.try_get("atualizado_em")?,
            prm_ligado: row.try_get("prm_ligado")?,
            ag_estado: row.try_get("ag_estado")?,
            ag_quando: row.try_get("ag_quando")?,
            rs_ligada: row.try_get("rs_ligada")?,
            rs_proxima_em: row.try_get("rs_proxima_em")?,
            ai_ligada: row.try_get("ai_ligada")?,
            ai_suspensa_por: row.try_get("ai_suspensa_por")?,
            ai_proxima_em: row.try_get("ai_proxima_em")?,
        })
    }
}

#[derive(Debug, Clone)]
struct LinhaRodada {
    id: String,
    esfera: String,
    area_id: Option<String>,
    pessoa: String,
    foco: String,
    conversa_id: Option<i64>,
    sessao_id: String,
    estado: String,
    total_propostas: i64,
    criado_em: i64,
    atualizado_em: i64,
}

impl<'r> FromRow<'r, SqliteRow> for LinhaRodada {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            esfera: row.try_get("esfera")?,
            area_id: row.try_get("area_id")?,
            pessoa: row.try_get("pessoa")?,
            foco: row.try_get("foco")?,
            conversa_id: row.try_get("conversa_id")?,
            sessao_id: row.try_get("sessao_id")?,
            estado: row.try_get("estado")?,
            total_propostas: row.try_get("total_propostas")?,
            criado_em: row.try_get("criado_em")?,
            atualizado_em: row.try_get("atualizado_em")?,
        })
    }
}

impl LinhaRodada {
    fn tentar_converter(self) -> Result<RodadaBrainstorming, ErroC5> {
        let esfera = EsferaBrainstorming::de_str(&self.esfera).ok_or_else(|| {
            ErroC5::interno("ideias.rodada_corrompida", "Esfera de rodada inválida.")
        })?;
        Ok(RodadaBrainstorming {
            id: self.id,
            esfera,
            area_id: self.area_id,
            pessoa: self.pessoa,
            foco: self.foco,
            conversa_id: self.conversa_id,
            sessao_id: self.sessao_id,
            estado: self.estado,
            total_propostas: self.total_propostas,
            criado_em: self.criado_em,
            atualizado_em: self.atualizado_em,
        })
    }
}

const SELECT_IDEIA_JOIN: &str = "\
SELECT i.id, i.slug, i.esfera, i.origem, i.area_id, i.pessoa, i.rodada_id, i.categoria, \
       i.tipo, i.icone, i.titulo, i.descricao, i.incluido_json, i.como_funciona, \
       i.corpo_prompt, i.variaveis_json, i.frequencia_sugerida_json, i.requisitos_json, \
       i.motivo_personalizacao, i.slug_paleta, i.estado, i.prompt_id, i.agendado_id, \
       i.rotina_so_id, i.agenda_item_id, i.etag, i.criado_por, i.criado_em, i.atualizado_em, \
       p.ligado AS prm_ligado, \
       a.estado AS ag_estado, a.quando AS ag_quando, \
       r.ligada AS rs_ligada, r.proxima_em AS rs_proxima_em, \
       ai.ligada AS ai_ligada, ai.suspensa_por AS ai_suspensa_por, ai.proxima_em AS ai_proxima_em \
  FROM ideias i \
  LEFT JOIN prompts_prontos p ON p.id = i.prompt_id \
  LEFT JOIN agendados a ON a.id = i.agendado_id \
  LEFT JOIN rotinas_so r ON r.id = i.rotina_so_id \
  LEFT JOIN agenda_itens ai ON ai.id = i.agenda_item_id";

const SELECT_FABRICA_ESTADO_JOIN: &str = "\
SELECT f.fabrica_id, f.esfera, f.estado, f.prompt_id, f.agendado_id, f.rotina_so_id, \
       f.agenda_item_id, f.etag, f.atualizado_em, \
       p.ligado AS prm_ligado, \
       a.estado AS ag_estado, a.quando AS ag_quando, \
       r.ligada AS rs_ligada, r.proxima_em AS rs_proxima_em, \
       ai.ligada AS ai_ligada, ai.suspensa_por AS ai_suspensa_por, ai.proxima_em AS ai_proxima_em \
  FROM ideias_fabrica_estados f \
  LEFT JOIN prompts_prontos p ON p.id = f.prompt_id \
  LEFT JOIN agendados a ON a.id = f.agendado_id \
  LEFT JOIN rotinas_so r ON r.id = f.rotina_so_id \
  LEFT JOIN agenda_itens ai ON ai.id = f.agenda_item_id";

struct CamposVinculoJoin<'a> {
    prompt_id: Option<&'a str>,
    agendado_id: Option<i64>,
    rotina_so_id: Option<i64>,
    agenda_item_id: Option<&'a str>,
    prm_ligado: Option<i64>,
    ag_estado: Option<&'a str>,
    ag_quando: Option<i64>,
    rs_ligada: Option<i64>,
    rs_proxima_em: Option<i64>,
    ai_ligada: Option<i64>,
    ai_suspensa_por: Option<&'a str>,
    ai_proxima_em: Option<i64>,
}

fn reconciliar_vinculos(
    tipo: TipoIdeia,
    estado_gravado: EstadoIdeia,
    v: &CamposVinculoJoin<'_>,
) -> (Vec<VinculoIdeia>, EstadoIdeia, bool) {
    let mut vinculos = Vec::new();
    let mut tinha_fk = false;

    if let Some(pid) = v.prompt_id {
        tinha_fk = true;
        if let Some(lig) = v.prm_ligado {
            vinculos.push(VinculoIdeia {
                tipo: DestinoVinculoIdeia::Prompt,
                id: pid.to_owned(),
                ativo: lig != 0,
                pausada: None,
                proxima_em: None,
            });
        }
    }
    if let Some(aid) = v.agendado_id {
        tinha_fk = true;
        if let Some(est) = v.ag_estado {
            let ativo = matches!(est, "agendado" | "mandando");
            vinculos.push(VinculoIdeia {
                tipo: DestinoVinculoIdeia::Agendado,
                id: aid.to_string(),
                ativo,
                pausada: None,
                proxima_em: v.ag_quando,
            });
        }
    }
    if let Some(rid) = v.rotina_so_id {
        tinha_fk = true;
        if let Some(lig) = v.rs_ligada {
            let ativa = lig != 0;
            vinculos.push(VinculoIdeia {
                tipo: DestinoVinculoIdeia::RotinaSo,
                id: rid.to_string(),
                ativo: ativa,
                pausada: Some(!ativa),
                proxima_em: v.rs_proxima_em,
            });
        }
    }
    if let Some(aiid) = v.agenda_item_id {
        tinha_fk = true;
        if let Some(lig) = v.ai_ligada {
            let suspensa = v.ai_suspensa_por.is_some_and(|s| !s.is_empty());
            let ativa = lig != 0 && !suspensa;
            vinculos.push(VinculoIdeia {
                tipo: DestinoVinculoIdeia::AgendaItem,
                id: aiid.to_owned(),
                ativo: ativa,
                pausada: Some(!ativa),
                proxima_em: v.ai_proxima_em,
            });
        }
    }

    if estado_gravado == EstadoIdeia::Dispensada {
        return (vinculos, EstadoIdeia::Dispensada, false);
    }

    let instalada = match tipo {
        TipoIdeia::Agendamento | TipoIdeia::Rotina => vinculos.iter().any(|x| {
            x.ativo
                && matches!(
                    x.tipo,
                    DestinoVinculoIdeia::Agendado
                        | DestinoVinculoIdeia::RotinaSo
                        | DestinoVinculoIdeia::AgendaItem
                )
        }),
        TipoIdeia::Pedido => {
            if tinha_fk {
                vinculos.iter().any(|x| x.ativo)
            } else {
                estado_gravado == EstadoIdeia::Instalada
            }
        }
    };

    let efetivo = if instalada {
        EstadoIdeia::Instalada
    } else {
        EstadoIdeia::Disponivel
    };
    (vinculos, efetivo, instalada)
}

fn montar_item_persistido(
    linha: LinhaIdeiaJoin,
    pessoa_atual: &str,
    papel_area: Option<PapelArea>,
    eh_admin_conta: bool,
    pode_escrever_escopo: bool,
    requisitos_ativos: &HashSet<String>,
) -> Result<ItemIdeia, ErroC5> {
    let corrompido = || {
        ErroC5::interno(
            "ideias.linha_corrompida",
            "Linha de ideias fora da forma esperada.",
        )
    };
    let esfera = EsferaIdeia::de_str(&linha.esfera).ok_or_else(corrompido)?;
    let origem = OrigemIdeia::de_str(&linha.origem).ok_or_else(corrompido)?;
    let tipo = TipoIdeia::de_str(&linha.tipo).ok_or_else(corrompido)?;
    let estado_gravado = EstadoIdeia::de_str(&linha.estado).ok_or_else(corrompido)?;
    let incluido: Vec<BlocoIncluido> =
        serde_json::from_str(&linha.incluido_json).map_err(|_| corrompido())?;
    let variaveis: Vec<String> =
        serde_json::from_str(&linha.variaveis_json).map_err(|_| corrompido())?;
    let frequencia_sugerida: Option<FrequenciaSugerida> = match linha.frequencia_sugerida_json {
        Some(ref j) => Some(serde_json::from_str(j).map_err(|_| corrompido())?),
        None => None,
    };
    let requisitos: Vec<String> =
        serde_json::from_str(&linha.requisitos_json).map_err(|_| corrompido())?;

    let (vinculos, estado_efetivo, instalada) = reconciliar_vinculos(
        tipo,
        estado_gravado,
        &CamposVinculoJoin {
            prompt_id: linha.prompt_id.as_deref(),
            agendado_id: linha.agendado_id,
            rotina_so_id: linha.rotina_so_id,
            agenda_item_id: linha.agenda_item_id.as_deref(),
            prm_ligado: linha.prm_ligado,
            ag_estado: linha.ag_estado.as_deref(),
            ag_quando: linha.ag_quando,
            rs_ligada: linha.rs_ligada,
            rs_proxima_em: linha.rs_proxima_em,
            ai_ligada: linha.ai_ligada,
            ai_suspensa_por: linha.ai_suspensa_por.as_deref(),
            ai_proxima_em: linha.ai_proxima_em,
        },
    );

    let pode_editar_conteudo = match esfera {
        EsferaIdeia::Pessoal => {
            pode_escrever_escopo
                && linha.pessoa.as_deref().is_some_and(|d| {
                    igualdade_tempo_constante(d.as_bytes(), pessoa_atual.as_bytes())
                })
        }
        EsferaIdeia::Empresa => {
            pode_escrever_escopo
                && (eh_admin_conta
                    || papel_area == Some(PapelArea::Administrador)
                    || igualdade_tempo_constante(
                        linha.criado_por.as_bytes(),
                        pessoa_atual.as_bytes(),
                    ))
        }
    };

    let acoes_permitidas = calcular_acoes_permitidas(
        origem,
        tipo,
        estado_efetivo,
        pode_escrever_escopo,
        pode_editar_conteudo,
    );
    let requisitos_status = montar_requisitos_status(&requisitos, requisitos_ativos);
    let sinais_texto = sinais_texto_ideia(
        &linha.titulo,
        &linha.descricao,
        &linha.como_funciona,
        &linha.corpo_prompt,
        &linha.motivo_personalizacao,
    );

    Ok(ItemIdeia {
        id: linha.id,
        slug: linha.slug,
        esfera,
        origem,
        categoria: linha.categoria,
        tipo,
        icone: linha.icone,
        titulo: linha.titulo,
        descricao: linha.descricao,
        incluido,
        como_funciona: linha.como_funciona,
        corpo_prompt: linha.corpo_prompt,
        variaveis,
        frequencia_sugerida,
        requisitos,
        requisitos_status,
        motivo_personalizacao: linha.motivo_personalizacao,
        slug_paleta: linha.slug_paleta,
        rodada_id: linha.rodada_id,
        estado_efetivo,
        instalada,
        vinculos,
        editavel: pode_editar_conteudo,
        removivel: pode_editar_conteudo,
        acoes_permitidas,
        etag: linha.etag,
        sinais_texto,
        criado_em: linha.criado_em,
        atualizado_em: linha.atualizado_em,
    })
}

fn montar_item_fabrica(
    fab: &IdeiaFabrica,
    estado_ov: Option<&LinhaFabricaEstadoJoin>,
    pode_escrever_escopo: bool,
    requisitos_ativos: &HashSet<String>,
) -> ItemIdeia {
    let (vinculos, estado_efetivo, instalada, etag, atualizado_em) = match estado_ov {
        Some(ov) => {
            let est_g = EstadoIdeia::de_str(&ov.estado).unwrap_or(EstadoIdeia::Disponivel);
            let (v, ef, inst) = reconciliar_vinculos(
                fab.tipo,
                est_g,
                &CamposVinculoJoin {
                    prompt_id: ov.prompt_id.as_deref(),
                    agendado_id: ov.agendado_id,
                    rotina_so_id: ov.rotina_so_id,
                    agenda_item_id: ov.agenda_item_id.as_deref(),
                    prm_ligado: ov.prm_ligado,
                    ag_estado: ov.ag_estado.as_deref(),
                    ag_quando: ov.ag_quando,
                    rs_ligada: ov.rs_ligada,
                    rs_proxima_em: ov.rs_proxima_em,
                    ai_ligada: ov.ai_ligada,
                    ai_suspensa_por: ov.ai_suspensa_por.as_deref(),
                    ai_proxima_em: ov.ai_proxima_em,
                },
            );
            (v, ef, inst, ov.etag.clone(), ov.atualizado_em)
        }
        None => (
            Vec::new(),
            EstadoIdeia::Disponivel,
            false,
            fab.etag.clone(),
            0,
        ),
    };

    let acoes_permitidas = calcular_acoes_permitidas(
        OrigemIdeia::Fabrica,
        fab.tipo,
        estado_efetivo,
        pode_escrever_escopo,
        false,
    );
    let requisitos_status = montar_requisitos_status(&fab.requisitos, requisitos_ativos);
    let sinais_texto = sinais_texto_ideia(
        &fab.titulo,
        &fab.descricao,
        &fab.como_funciona,
        &fab.corpo_prompt,
        "",
    );

    ItemIdeia {
        id: fab.id.clone(),
        slug: fab.slug.clone(),
        esfera: fab.esfera,
        origem: OrigemIdeia::Fabrica,
        categoria: fab.categoria.clone(),
        tipo: fab.tipo,
        icone: fab.icone.clone(),
        titulo: fab.titulo.clone(),
        descricao: fab.descricao.clone(),
        incluido: fab.incluido.clone(),
        como_funciona: fab.como_funciona.clone(),
        corpo_prompt: fab.corpo_prompt.clone(),
        variaveis: fab.variaveis.clone(),
        frequencia_sugerida: fab.frequencia_sugerida.clone(),
        requisitos: fab.requisitos.clone(),
        requisitos_status,
        motivo_personalizacao: String::new(),
        slug_paleta: (fab.tipo == TipoIdeia::Pedido).then(|| fab.slug.clone()),
        rodada_id: None,
        estado_efetivo,
        instalada,
        vinculos,
        editavel: false,
        removivel: false,
        acoes_permitidas,
        etag,
        sinais_texto,
        criado_em: 0,
        atualizado_em,
    }
}

async fn email_da_pessoa_na_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
) -> Result<Option<String>, ErroC5> {
    sqlx::query_scalar::<_, String>(
        "SELECT lower(email) FROM auth_contas WHERE lower(pessoa) = lower(?1) LIMIT 1",
    )
    .bind(pessoa)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("ler email auth_contas", e))
}

async fn conferir_destino_vinculo_na_tx(
    conn: &mut SqliteConnection,
    pessoa: &str,
    eh_admin: bool,
    esfera: EsferaIdeia,
    area_id: Option<&str>,
    destino_tipo: DestinoVinculoIdeia,
    destino_id: &str,
) -> Result<(Option<String>, Option<i64>, Option<i64>, Option<String>), ErroC5> {
    let id_limpo = destino_id.trim();
    if id_limpo.is_empty() || id_limpo.len() > 80 {
        return Err(ErroC5::invalido(
            "ideias.destino_invalido",
            "Identificador do destino de vínculo inválido.",
        ));
    }
    match destino_tipo {
        DestinoVinculoIdeia::Prompt => {
            let linha: Option<(String, Option<String>, Option<String>)> =
                sqlx::query_as("SELECT escopo, pessoa, area_id FROM prompts_prontos WHERE id = ?1")
                    .bind(id_limpo)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("conferir prompt destino", e))?;
            let Some((escopo, prm_pessoa, prm_area)) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "ideias.destino_nao_encontrado",
                    "Destino de vínculo não encontrado.",
                ));
            };
            let ok = match (esfera, escopo.as_str()) {
                (EsferaIdeia::Pessoal, "pessoal") => prm_pessoa
                    .as_deref()
                    .is_some_and(|p| igualdade_tempo_constante(p.as_bytes(), pessoa.as_bytes())),
                (EsferaIdeia::Empresa, "equipe") => {
                    area_id.is_some() && prm_area.as_deref() == area_id
                }
                _ => false,
            };
            if !ok {
                return Err(ErroC5::nao_encontrado(
                    "ideias.destino_nao_encontrado",
                    "Destino de vínculo não encontrado.",
                ));
            }
            Ok((Some(id_limpo.to_owned()), None, None, None))
        }
        DestinoVinculoIdeia::Agendado => {
            let id_num = id_limpo.parse::<i64>().map_err(|_| {
                ErroC5::invalido(
                    "ideias.destino_invalido",
                    "agendado_id deve ser inteiro positivo.",
                )
            })?;
            if id_num <= 0 {
                return Err(ErroC5::invalido(
                    "ideias.destino_invalido",
                    "agendado_id deve ser inteiro positivo.",
                ));
            }
            let linha: Option<(String, String)> =
                sqlx::query_as("SELECT lower(email), area_trabalho FROM agendados WHERE id = ?1")
                    .bind(id_num)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("conferir agendado destino", e))?;
            let Some((ag_email, ag_area)) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "ideias.destino_nao_encontrado",
                    "Destino de vínculo não encontrado.",
                ));
            };
            let email_titular = email_da_pessoa_na_tx(conn, pessoa)
                .await?
                .unwrap_or_else(|| pessoa.to_ascii_lowercase());
            let dono_ok = ag_email == email_titular || ag_email == pessoa.to_ascii_lowercase();
            let area_ok = match esfera {
                EsferaIdeia::Pessoal => dono_ok,
                EsferaIdeia::Empresa => {
                    (dono_ok || eh_admin)
                        && !ag_area.is_empty()
                        && Some(ag_area.as_str()) == area_id
                }
            };
            if !area_ok {
                return Err(ErroC5::nao_encontrado(
                    "ideias.destino_nao_encontrado",
                    "Destino de vínculo não encontrado.",
                ));
            }
            Ok((None, Some(id_num), None, None))
        }
        DestinoVinculoIdeia::RotinaSo => {
            let id_num = id_limpo.parse::<i64>().map_err(|_| {
                ErroC5::invalido(
                    "ideias.destino_invalido",
                    "rotina_so_id deve ser inteiro positivo.",
                )
            })?;
            if id_num <= 0 {
                return Err(ErroC5::invalido(
                    "ideias.destino_invalido",
                    "rotina_so_id deve ser inteiro positivo.",
                ));
            }
            let linha: Option<(String, String)> =
                sqlx::query_as("SELECT lower(email), area_trabalho FROM rotinas_so WHERE id = ?1")
                    .bind(id_num)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("conferir rotina_so destino", e))?;
            let Some((rs_email, rs_area)) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "ideias.destino_nao_encontrado",
                    "Destino de vínculo não encontrado.",
                ));
            };
            let email_titular = email_da_pessoa_na_tx(conn, pessoa)
                .await?
                .unwrap_or_else(|| pessoa.to_ascii_lowercase());
            let dono_ok = rs_email == email_titular || rs_email == pessoa.to_ascii_lowercase();
            let ok = match esfera {
                EsferaIdeia::Pessoal => dono_ok,
                EsferaIdeia::Empresa => {
                    (dono_ok || eh_admin)
                        && !rs_area.is_empty()
                        && Some(rs_area.as_str()) == area_id
                }
            };
            if !ok {
                return Err(ErroC5::nao_encontrado(
                    "ideias.destino_nao_encontrado",
                    "Destino de vínculo não encontrado.",
                ));
            }
            Ok((None, None, Some(id_num), None))
        }
        DestinoVinculoIdeia::AgendaItem => {
            let linha: Option<(String, Option<String>)> =
                sqlx::query_as("SELECT pessoa, area_id FROM agenda_itens WHERE id = ?1")
                    .bind(id_limpo)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("conferir agenda_item destino", e))?;
            let Some((ai_pessoa, ai_area)) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "ideias.destino_nao_encontrado",
                    "Destino de vínculo não encontrado.",
                ));
            };
            let dono_ok = igualdade_tempo_constante(ai_pessoa.as_bytes(), pessoa.as_bytes());
            let ok = match esfera {
                EsferaIdeia::Pessoal => dono_ok,
                EsferaIdeia::Empresa => {
                    (dono_ok || eh_admin) && ai_area.is_some() && ai_area.as_deref() == area_id
                }
            };
            if !ok {
                return Err(ErroC5::nao_encontrado(
                    "ideias.destino_nao_encontrado",
                    "Destino de vínculo não encontrado.",
                ));
            }
            Ok((None, None, None, Some(id_limpo.to_owned())))
        }
    }
}

async fn carregar_ideia_join_na_tx(
    conn: &mut SqliteConnection,
    id: &str,
) -> Result<Option<LinhaIdeiaJoin>, ErroC5> {
    sqlx::query_as::<_, LinhaIdeiaJoin>(&format!("{SELECT_IDEIA_JOIN} WHERE i.id = ?1"))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| mapear_erro_sqlx("ler ideia", e))
}

async fn carregar_fabrica_estado_join_na_tx(
    conn: &mut SqliteConnection,
    fabrica_id: &str,
    esfera: EsferaIdeia,
    area_id: Option<&str>,
    pessoa: Option<&str>,
) -> Result<Option<LinhaFabricaEstadoJoin>, ErroC5> {
    sqlx::query_as::<_, LinhaFabricaEstadoJoin>(&format!(
        "{SELECT_FABRICA_ESTADO_JOIN} \
         WHERE f.fabrica_id = ?1 \
           AND f.esfera = ?2 \
           AND COALESCE(f.area_id, '') = COALESCE(?3, '') \
           AND COALESCE(f.pessoa, '') = COALESCE(?4, '')"
    ))
    .bind(fabrica_id)
    .bind(esfera.como_str())
    .bind(area_id)
    .bind(pessoa)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("ler ideias_fabrica_estados", e))
}

async fn conferir_visibilidade_linha_na_tx(
    conn: &mut SqliteConnection,
    ctx: &ContextoAutorizacaoC5,
    pessoa_ok: &str,
    linha: &LinhaIdeiaJoin,
    exige_escrita: bool,
) -> Result<Option<PapelArea>, ErroC5> {
    match EsferaIdeia::de_str(&linha.esfera) {
        Some(EsferaIdeia::Pessoal) => {
            let dono = linha.pessoa.as_deref().unwrap_or("");
            if igualdade_tempo_constante(dono.as_bytes(), pessoa_ok.as_bytes()) {
                Ok(None)
            } else {
                Err(erro_ideia_nao_encontrada())
            }
        }
        Some(EsferaIdeia::Empresa) => {
            let area = linha.area_id.as_deref().unwrap_or("");
            match verificar_acesso_area_na_tx(conn, ctx, pessoa_ok, area, exige_escrita).await {
                Ok(papel) => {
                    if exige_escrita
                        && !matches!(papel, PapelArea::Administrador | PapelArea::Operador)
                    {
                        return Err(ErroC5::proibido(
                            "ideias.somente_leitura",
                            "Apenas operadores ou administradores da área podem alterar ideias da empresa.",
                        ));
                    }
                    Ok(Some(papel))
                }
                Err(e) if !exige_escrita => {
                    let _ = e;
                    Err(erro_ideia_nao_encontrada())
                }
                Err(e) => {
                    // Se o ator sequer tem leitura na área, devolve 404 sem oráculo.
                    if verificar_acesso_area_na_tx(conn, ctx, pessoa_ok, area, false)
                        .await
                        .is_err()
                    {
                        Err(erro_ideia_nao_encontrada())
                    } else {
                        Err(e)
                    }
                }
            }
        }
        None => Err(erro_ideia_nao_encontrada()),
    }
}

/// Resultado da chamada MCP `orq_ideias(acao="propor")`.
#[derive(Debug, Clone)]
pub struct ResultadoProporIdeiasMcp {
    pub rodada_id: String,
    pub total_na_rodada: i64,
    pub criadas: Vec<ItemIdeia>,
    pub duplicadas_ignoradas: Vec<String>,
}

impl RepositorioC5 {
    /// Detecta chaves de requisitos ativas para a pessoa/área sem expor segredos.
    pub async fn avaliar_requisitos_ativos_ideias(
        &self,
        pessoa_atual: &str,
        eh_admin: bool,
        area_id: Option<&str>,
    ) -> Result<HashSet<String>, ErroC5> {
        let mut ativos = HashSet::new();
        // Arquivos e tarefas existem nativamente na área ativa do CorpPane.
        if area_id.is_some() {
            ativos.insert("arquivos".to_owned());
            ativos.insert("tarefas".to_owned());
        }

        let conectores: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT lower(slug), lower(nome), lower(descricao) \
               FROM conectores \
              WHERE lower(estado) IN ('ativo', 'pronto', 'ok', 'conectado') \
              LIMIT 100",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .unwrap_or_default();

        for (slug, nome, desc) in conectores {
            let blob = format!("{slug} {nome} {desc}");
            classificar_requisito_por_texto(&blob, &mut ativos);
        }

        // A1: apenas apps `no_ar` na área autorizada (ou `todas_areas`) e compatíveis com ACL.
        let apps: Vec<(String, String, String)> = if eh_admin {
            sqlx::query_as(
                "SELECT lower(a.slug), lower(a.titulo), lower(a.descricao) \
                   FROM apps_hospedados a \
                  WHERE a.estado = 'no_ar' \
                    AND ((?1 IS NOT NULL AND a.area_id = ?1) OR a.visibilidade_areas = 'todas_areas') \
                  LIMIT 100",
            )
            .bind(area_id)
            .fetch_all(&self.pool_nucleo)
            .await
            .unwrap_or_default()
        } else {
            sqlx::query_as(
                "SELECT lower(a.slug), lower(a.titulo), lower(a.descricao) \
                   FROM apps_hospedados a \
                  WHERE a.estado = 'no_ar' \
                    AND ((?1 IS NOT NULL AND a.area_id = ?1) OR a.visibilidade_areas = 'todas_areas') \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM pessoas_apps_acesso p \
                         WHERE p.app_slug = a.slug \
                           AND lower(p.pessoa) = lower(?2) \
                           AND p.papel_app = 'sem_acesso' \
                    ) \
                    AND ( \
                        a.acesso_padrao IN ('area', 'todos_completos') \
                        OR EXISTS ( \
                            SELECT 1 FROM pessoas_apps_acesso p \
                             WHERE p.app_slug = a.slug \
                               AND lower(p.pessoa) = lower(?2) \
                               AND p.papel_app != 'sem_acesso' \
                        ) \
                    ) \
                  LIMIT 100",
            )
            .bind(area_id)
            .bind(pessoa_atual)
            .fetch_all(&self.pool_nucleo)
            .await
            .unwrap_or_default()
        };

        for (slug, tit, desc) in apps {
            let blob = format!("{slug} {tit} {desc}");
            classificar_requisito_por_texto(&blob, &mut ativos);
        }

        let email_opt: Option<String> = sqlx::query_scalar(
            "SELECT lower(email) FROM auth_contas WHERE lower(pessoa) = lower(?1) LIMIT 1",
        )
        .bind(pessoa_atual)
        .fetch_optional(&self.pool_nucleo)
        .await
        .unwrap_or(None);
        let chave_email = email_opt.unwrap_or_else(|| pessoa_atual.to_ascii_lowercase());

        let chrome_ativo: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM chrome_sessoes WHERE lower(email) = ?1 AND estado = 'ativo'",
        )
        .bind(&chave_email)
        .fetch_one(&self.pool_nucleo)
        .await
        .unwrap_or(0);
        if chrome_ativo > 0 {
            ativos.insert("navegador".to_owned());
        }

        Ok(ativos)
    }

    /// Lista catálogo embarcado (`fab_ideia_*`) mesclado com overrides de estado + ideias
    /// `brainstorming` e `customizada` visíveis ao titular/área (`GET /api/v1/ideias`).
    pub async fn listar_ideias(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        filtro: &FiltroIdeias,
    ) -> Result<RespostaListaIdeias, ErroC5> {
        let area = filtro.area_id.as_deref();
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, area.is_some(), false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if let Some(a) = area {
            validar_id_area(a)?;
        }
        if let Some(ref c) = filtro.categoria {
            validar_categoria_ideia(c, None)?;
        }
        if let Some(ref rid) = filtro.rodada_id
            && !eh_id_rodada_brainstorming(rid)
        {
            return Err(ErroC5::invalido(
                "ideias.rodada_invalida",
                "Identificador de rodada inválido.",
            ));
        }

        let catalogo = catalogo_fabrica_ideias()?;
        let eh_admin = ctx.papel_conta.eh_administrador();
        let requisitos_ativos = self
            .avaliar_requisitos_ativos_ideias(&pessoa_ok, eh_admin, area)
            .await?;

        let (papel_area, area_arquivada_db, linhas_ideias, linhas_fab, ultima_rodada) =
            tx_imediata!(&self.pool_nucleo, "listar_ideias", async |conn| {
                let (papel_area, arq_db) = match area {
                    Some(a) => {
                        let p =
                            verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, false).await?;
                        let arq: i64 = sqlx::query_scalar(
                            "SELECT COALESCE(arquivada, 0) FROM areas WHERE id = ?1",
                        )
                        .bind(a)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlx("ler arquivada area listar_ideias", e))?
                        .unwrap_or(0);
                        (Some(p), arq != 0)
                    }
                    None => (None, false),
                };

                let linhas_ideias: Vec<LinhaIdeiaJoin> = sqlx::query_as(&format!(
                    "{SELECT_IDEIA_JOIN} \
                      WHERE (i.esfera = 'pessoal' AND i.pessoa = ?1) \
                         OR (i.esfera = 'empresa' AND ?2 IS NOT NULL AND i.area_id = ?2) \
                      ORDER BY i.atualizado_em DESC, i.id DESC"
                ))
                .bind(&pessoa_ok)
                .bind(area)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("listar ideias", e))?;

                let linhas_fab: Vec<LinhaFabricaEstadoJoin> = sqlx::query_as(&format!(
                    "{SELECT_FABRICA_ESTADO_JOIN} \
                      WHERE (f.esfera = 'pessoal' AND f.pessoa = ?1) \
                         OR (f.esfera = 'empresa' AND ?2 IS NOT NULL AND f.area_id = ?2)"
                ))
                .bind(&pessoa_ok)
                .bind(area)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("listar ideias_fabrica_estados", e))?;

                let rodada: Option<LinhaRodada> = sqlx::query_as(
                    "SELECT id, esfera, area_id, pessoa, foco, conversa_id, sessao_id, estado, \
                            total_propostas, criado_em, atualizado_em \
                       FROM ideias_rodadas \
                      WHERE pessoa = ?1 AND (?2 IS NULL OR area_id IS NULL OR area_id = ?2) \
                      ORDER BY criado_em DESC \
                      LIMIT 1",
                )
                .bind(&pessoa_ok)
                .bind(area)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler ultima rodada brainstorming", e))?;

                Ok((papel_area, arq_db, linhas_ideias, linhas_fab, rodada))
            })?;

        let pode_escrever_pessoal = aparelho_permite_operacao(ctx.escopo_aparelho);
        let pode_escrever_empresa = aparelho_permite_operacao(ctx.escopo_aparelho)
            && !(ctx.area_arquivada || area_arquivada_db)
            && matches!(
                papel_area,
                Some(PapelArea::Administrador | PapelArea::Operador)
            );

        let mut mapa_fab: HashMap<(String, String), LinhaFabricaEstadoJoin> = HashMap::new();
        for f in linhas_fab {
            mapa_fab.insert((f.fabrica_id.clone(), f.esfera.clone()), f);
        }

        let mut todos: Vec<ItemIdeia> =
            Vec::with_capacity(linhas_ideias.len() + catalogo.itens.len());
        for linha in linhas_ideias {
            let pode_esc = if linha.esfera == "empresa" {
                pode_escrever_empresa
            } else {
                pode_escrever_pessoal
            };
            todos.push(montar_item_persistido(
                linha,
                &pessoa_ok,
                papel_area,
                eh_admin,
                pode_esc,
                &requisitos_ativos,
            )?);
        }

        for fab in &catalogo.itens {
            if fab.esfera == EsferaIdeia::Empresa && area.is_none() {
                continue;
            }
            let pode_esc = if fab.esfera == EsferaIdeia::Empresa {
                pode_escrever_empresa
            } else {
                pode_escrever_pessoal
            };
            let ov = mapa_fab.get(&(fab.id.clone(), fab.esfera.como_str().to_owned()));
            todos.push(montar_item_fabrica(fab, ov, pode_esc, &requisitos_ativos));
        }

        // Contadores globais antes dos filtros de busca/aba (não contam dispensadas em empresa/pessoal/para_voce).
        let mut contadores = ContadoresIdeias {
            para_voce: 0,
            empresa: 0,
            pessoal: 0,
            instaladas: 0,
        };
        for item in &todos {
            if item.instalada {
                contadores.instaladas += 1;
            }
            if item.estado_efetivo != EstadoIdeia::Dispensada {
                if item.origem == OrigemIdeia::Brainstorming {
                    contadores.para_voce += 1;
                }
                match item.esfera {
                    EsferaIdeia::Empresa => contadores.empresa += 1,
                    EsferaIdeia::Pessoal => contadores.pessoal += 1,
                }
            }
        }

        let q = filtro.q.as_deref().unwrap_or("");
        let mut filtrados: Vec<ItemIdeia> = todos
            .into_iter()
            .filter(|item| {
                if let Some(esf) = filtro.esfera
                    && item.esfera != esf
                {
                    return false;
                }
                if let Some(tp) = filtro.tipo
                    && item.tipo != tp
                {
                    return false;
                }
                if let Some(ref cat) = filtro.categoria
                    && &item.categoria != cat
                {
                    return false;
                }
                if let Some(orig) = filtro.origem
                    && item.origem != orig
                {
                    return false;
                }
                if let Some(ref rid) = filtro.rodada_id
                    && item.rodada_id.as_deref() != Some(rid.as_str())
                {
                    return false;
                }
                match filtro.estado {
                    Some(est) => {
                        if item.estado_efetivo != est {
                            return false;
                        }
                    }
                    None => {
                        if !filtro.incluir_dispensadas
                            && item.estado_efetivo == EstadoIdeia::Dispensada
                        {
                            return false;
                        }
                    }
                }
                ideia_casa_busca(item, q)
            })
            .collect();

        // Ordenação determinística: brainstorming recentes → customizadas → fábrica (ordem do catálogo).
        let ordem_fabrica: HashMap<&str, usize> = catalogo
            .itens
            .iter()
            .map(|f| (f.id.as_str(), f.ordem))
            .collect();
        filtrados.sort_by(|a, b| {
            let peso = |o: OrigemIdeia| match o {
                OrigemIdeia::Brainstorming => 0u8,
                OrigemIdeia::Customizada => 1u8,
                OrigemIdeia::Fabrica => 2u8,
            };
            peso(a.origem)
                .cmp(&peso(b.origem))
                .then_with(|| match (a.origem, b.origem) {
                    (OrigemIdeia::Fabrica, OrigemIdeia::Fabrica) => {
                        let oa = ordem_fabrica
                            .get(a.id.as_str())
                            .copied()
                            .unwrap_or(usize::MAX);
                        let ob = ordem_fabrica
                            .get(b.id.as_str())
                            .copied()
                            .unwrap_or(usize::MAX);
                        oa.cmp(&ob)
                    }
                    _ => b.atualizado_em.cmp(&a.atualizado_em),
                })
                .then_with(|| a.id.cmp(&b.id))
        });

        let inicio = filtro
            .cursor
            .as_deref()
            .and_then(|c| c.parse::<usize>().ok())
            .unwrap_or(0)
            .min(filtrados.len());
        let limite = filtro.limite.unwrap_or(200).clamp(1, 200);
        let fim = (inicio + limite).min(filtrados.len());
        let proximo_cursor = (fim < filtrados.len()).then(|| fim.to_string());
        let pagina = filtrados[inicio..fim].to_vec();

        let ultima_rodada_conv = match ultima_rodada {
            Some(r) => Some(r.tentar_converter()?),
            None => None,
        };

        Ok(RespostaListaIdeias {
            versao_catalogo: VERSAO_CATALOGO_IDEIAS.to_owned(),
            area: area.map(str::to_owned),
            categorias: CATEGORIAS_IDEIA.to_vec(),
            contadores,
            itens: pagina,
            ultima_rodada: ultima_rodada_conv,
            proximo_cursor,
        })
    }

    /// Obtém uma ideia específica (`fab_ideia_*` ou `ide_*`), devolvendo `404` sem oráculo para
    /// ideia pessoal de outro titular ou de área fora do acesso (`GET /api/v1/ideias/{id}`).
    pub async fn obter_ideia(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
        area_id: Option<&str>,
    ) -> Result<ItemIdeia, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if let Some(a) = area_id {
            validar_id_area(a)?;
        }

        if let Some(fab) = buscar_ideia_fabrica(id)? {
            if fab.esfera == EsferaIdeia::Empresa && area_id.is_none() {
                return Err(erro_ideia_nao_encontrada());
            }
            let requisitos_ativos = self
                .avaliar_requisitos_ativos_ideias(
                    &pessoa_ok,
                    ctx.papel_conta.eh_administrador(),
                    area_id,
                )
                .await?;
            let (papel_area, area_arquivada_db, ov) =
                tx_imediata!(&self.pool_nucleo, "obter_ideia_fab", async |conn| {
                    let (papel, arq_db) = if fab.esfera == EsferaIdeia::Empresa {
                        let a = area_id.unwrap_or("");
                        match verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, false).await {
                            Ok(p) => {
                                let arq: i64 = sqlx::query_scalar(
                                    "SELECT COALESCE(arquivada, 0) FROM areas WHERE id = ?1",
                                )
                                .bind(a)
                                .fetch_optional(&mut *conn)
                                .await
                                .map_err(|e| mapear_erro_sqlx("ler arquivada area fab", e))?
                                .unwrap_or(0);
                                (Some(p), arq != 0)
                            }
                            Err(_) => return Err(erro_ideia_nao_encontrada()),
                        }
                    } else {
                        (None, false)
                    };
                    let (ar, pe) = match fab.esfera {
                        EsferaIdeia::Empresa => (area_id, None),
                        EsferaIdeia::Pessoal => (None, Some(pessoa_ok.as_str())),
                    };
                    let ov = carregar_fabrica_estado_join_na_tx(conn, &fab.id, fab.esfera, ar, pe)
                        .await?;
                    Ok((papel, arq_db, ov))
                })?;
            let pode_esc = match fab.esfera {
                EsferaIdeia::Pessoal => aparelho_permite_operacao(ctx.escopo_aparelho),
                EsferaIdeia::Empresa => {
                    aparelho_permite_operacao(ctx.escopo_aparelho)
                        && !(ctx.area_arquivada || area_arquivada_db)
                        && matches!(
                            papel_area,
                            Some(PapelArea::Administrador | PapelArea::Operador)
                        )
                }
            };
            return Ok(montar_item_fabrica(
                fab,
                ov.as_ref(),
                pode_esc,
                &requisitos_ativos,
            ));
        }

        if !eh_id_ideia_persistida(id) {
            return Err(erro_ideia_nao_encontrada());
        }

        let (linha, papel_area, area_arquivada_db) =
            tx_imediata!(&self.pool_nucleo, "obter_ideia", async |conn| {
                let Some(linha) = carregar_ideia_join_na_tx(conn, id).await? else {
                    return Err(erro_ideia_nao_encontrada());
                };
                let papel =
                    conferir_visibilidade_linha_na_tx(conn, ctx, &pessoa_ok, &linha, false).await?;
                let arq_db = if linha.esfera == "empresa" {
                    if let Some(ref a) = linha.area_id {
                        let arq: i64 = sqlx::query_scalar(
                            "SELECT COALESCE(arquivada, 0) FROM areas WHERE id = ?1",
                        )
                        .bind(a)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlx("ler arquivada area obter_ideia", e))?
                        .unwrap_or(0);
                        arq != 0
                    } else {
                        false
                    }
                } else {
                    false
                };
                Ok((linha, papel, arq_db))
            })?;
        let requisitos_ativos = self
            .avaliar_requisitos_ativos_ideias(
                &pessoa_ok,
                ctx.papel_conta.eh_administrador(),
                linha.area_id.as_deref(),
            )
            .await?;
        let pode_esc = if linha.esfera == "empresa" {
            aparelho_permite_operacao(ctx.escopo_aparelho)
                && !(ctx.area_arquivada || area_arquivada_db)
                && matches!(
                    papel_area,
                    Some(PapelArea::Administrador | PapelArea::Operador)
                )
        } else {
            aparelho_permite_operacao(ctx.escopo_aparelho)
        };
        montar_item_persistido(
            linha,
            &pessoa_ok,
            papel_area,
            ctx.papel_conta.eh_administrador(),
            pode_esc,
            &requisitos_ativos,
        )
    }

    /// Cria ideia customizada (`POST /api/v1/ideias`).
    pub async fn criar_ideia_customizada(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        pedido: &PedidoCriarIdeia,
        agora_s: i64,
    ) -> Result<ItemIdeia, ErroC5> {
        validar_autorizacao_c5(
            ctx,
            TipoOperacaoC5::Mutacao,
            pedido.esfera == EsferaIdeia::Empresa,
            false,
        )?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let (area_id, pessoa_col) = match pedido.esfera {
            EsferaIdeia::Pessoal => {
                if pedido.area_id.is_some() {
                    return Err(ErroC5::invalido(
                        "ideias.area_indevida",
                        "Ideia pessoal não leva area_id.",
                    ));
                }
                (None, Some(pessoa_ok.clone()))
            }
            EsferaIdeia::Empresa => {
                let Some(a) = pedido
                    .area_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(ErroC5::invalido(
                        "ideias.area_obrigatoria",
                        "Ideia de empresa exige area_id.",
                    ));
                };
                validar_id_area(a)?;
                (Some(a.to_owned()), None)
            }
        };

        let categoria = validar_categoria_ideia(&pedido.categoria, Some(pedido.esfera))?;
        let icone = validar_icone_ideia(pedido.icone.as_deref().unwrap_or(ICONE_PADRAO_IDEIA))?;
        let titulo = validar_titulo_ideia(&pedido.titulo)?;
        let descricao = validar_descricao_ideia(pedido.descricao.as_deref().unwrap_or(""), false)?;
        let slug = match pedido
            .slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => validar_slug_prompt(s)?,
            None => derivar_slug_ideia(&titulo),
        };
        let incluido = match pedido.incluido.as_deref() {
            Some(b) => validar_blocos_incluido(b)?,
            None => sintetizar_bloco_padrao(pedido.tipo, &descricao),
        };
        let como_funciona =
            validar_como_funciona(pedido.como_funciona.as_deref().unwrap_or(""), false)?;
        let corpo_prompt = validar_corpo_prompt(&pedido.corpo_prompt)?;
        let variaveis = validar_variaveis_prompt(pedido.variaveis.as_deref().unwrap_or(&[]))?;
        let frequencia_sugerida =
            validar_frequencia_sugerida(pedido.tipo, pedido.frequencia_sugerida.as_ref(), None)?;
        let requisitos = validar_requisitos_ideia(pedido.requisitos.as_deref().unwrap_or(&[]))?;
        let motivo = validar_motivo_personalizacao(
            pedido.motivo_personalizacao.as_deref().unwrap_or(""),
            false,
        )?;
        let slug_paleta = match pedido
            .slug_paleta
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Some(validar_slug_prompt(s)?),
            None => (pedido.tipo == TipoIdeia::Pedido).then(|| slug.clone()),
        };

        let incluido_json = serde_json::to_string(&incluido)
            .map_err(|_| ErroC5::interno("ideias.serializacao", "Falha ao serializar incluido."))?;
        let variaveis_json = serde_json::to_string(&variaveis).map_err(|_| {
            ErroC5::interno("ideias.serializacao", "Falha ao serializar variaveis.")
        })?;
        let freq_json = match &frequencia_sugerida {
            Some(f) => Some(serde_json::to_string(f).map_err(|_| {
                ErroC5::interno("ideias.serializacao", "Falha ao serializar frequencia.")
            })?),
            None => None,
        };
        let requisitos_json = serde_json::to_string(&requisitos).map_err(|_| {
            ErroC5::interno("ideias.serializacao", "Falha ao serializar requisitos.")
        })?;

        let id = format!(
            "{PREFIXO_ID_IDEIA}{}",
            gerar_token_csprng_hex(BYTES_ID_IDEIA)?
        );
        let etag = gerar_token_csprng_hex(16)?;

        let (linha, papel_area) = tx_imediata!(
            &self.pool_nucleo,
            "criar_ideia_customizada",
            async |conn| {
                let papel = if let Some(a) = area_id.as_deref() {
                    let p = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, true).await?;
                    let mut ctx_real = ctx.clone();
                    ctx_real.papel_area = Some(p);
                    autorizar_mutacao_ideia(&ctx_real, EsferaIdeia::Empresa)?;
                    Some(p)
                } else {
                    autorizar_mutacao_ideia(ctx, EsferaIdeia::Pessoal)?;
                    None
                };

                sqlx::query(
                    "INSERT INTO ideias \
                     (id, slug, esfera, origem, area_id, pessoa, rodada_id, categoria, tipo, icone, \
                      titulo, descricao, incluido_json, como_funciona, corpo_prompt, variaveis_json, \
                      frequencia_sugerida_json, requisitos_json, motivo_personalizacao, slug_paleta, \
                      estado, etag, criado_por, criado_em, atualizado_em) \
                     VALUES (?1, ?2, ?3, 'customizada', ?4, ?5, NULL, ?6, ?7, ?8, \
                             ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, \
                             'disponivel', ?19, ?20, ?21, ?21)",
                )
                .bind(&id)
                .bind(&slug)
                .bind(pedido.esfera.como_str())
                .bind(area_id.as_deref())
                .bind(pessoa_col.as_deref())
                .bind(&categoria)
                .bind(pedido.tipo.como_str())
                .bind(&icone)
                .bind(&titulo)
                .bind(&descricao)
                .bind(&incluido_json)
                .bind(&como_funciona)
                .bind(&corpo_prompt)
                .bind(&variaveis_json)
                .bind(freq_json.as_deref())
                .bind(&requisitos_json)
                .bind(&motivo)
                .bind(slug_paleta.as_deref())
                .bind(&etag)
                .bind(&pessoa_ok)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("inserir ideia", e))?;

                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_id.clone().unwrap_or_default(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": "criar",
                            "id": id,
                            "esfera": pedido.esfera.como_str(),
                            "origem": "customizada",
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;

                let linha = carregar_ideia_join_na_tx(conn, &id)
                    .await?
                    .ok_or_else(erro_ideia_nao_encontrada)?;
                Ok((linha, papel))
            }
        )?;

        let requisitos_ativos = self
            .avaliar_requisitos_ativos_ideias(
                &pessoa_ok,
                ctx.papel_conta.eh_administrador(),
                area_id.as_deref(),
            )
            .await?;
        let item = montar_item_persistido(
            linha,
            &pessoa_ok,
            papel_area,
            ctx.papel_conta.eh_administrador(),
            true,
            &requisitos_ativos,
        )?;
        self.auditar_ideia(
            "ideia.criar",
            &pessoa_ok,
            area_id.as_deref().unwrap_or(""),
            &item.id,
            json!({
                "slug": item.slug,
                "esfera": item.esfera.como_str(),
                "tipo": item.tipo.como_str(),
                "origem": item.origem.como_str(),
                "via": "http",
            }),
            agora_s,
        )
        .await?;
        Ok(item)
    }

    /// Atualiza ideia `customizada` ou `brainstorming` com CAS `etag_base` (`PATCH /api/v1/ideias/{id}`).
    pub async fn atualizar_ideia(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
        pedido: &PedidoAtualizarIdeia,
        agora_s: i64,
    ) -> Result<ItemIdeia, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        conferir_id_ideia_para_edicao(id)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if pedido.etag_base.trim().is_empty() {
            return Err(ErroC5::invalido(
                "ideias.etag_obrigatorio",
                "etag_base é obrigatório para atualizar uma ideia.",
            ));
        }
        let novo_etag = gerar_token_csprng_hex(16)?;
        let eh_admin = ctx.papel_conta.eh_administrador();

        let (linha, papel_area, area_aud) =
            tx_imediata!(&self.pool_nucleo, "atualizar_ideia", async |conn| {
                let Some(atual) = carregar_ideia_join_na_tx(conn, id).await? else {
                    return Err(erro_ideia_nao_encontrada());
                };
                let papel =
                    conferir_visibilidade_linha_na_tx(conn, ctx, &pessoa_ok, &atual, true).await?;
                if atual.esfera == "empresa"
                    && !eh_admin
                    && papel != Some(PapelArea::Administrador)
                    && !igualdade_tempo_constante(atual.criado_por.as_bytes(), pessoa_ok.as_bytes())
                {
                    return Err(ErroC5::proibido(
                        "ideias.edicao_alheia",
                        "Apenas quem criou a ideia ou um administrador da área pode editá-la.",
                    ));
                }
                if !igualdade_tempo_constante(atual.etag.as_bytes(), pedido.etag_base.as_bytes()) {
                    return Err(ErroC5::conflito(
                        "ideias.conflito_versao",
                        "A ideia mudou desde a última leitura (etag_base divergente).",
                    ));
                }

                let esfera = EsferaIdeia::de_str(&atual.esfera).ok_or_else(|| {
                    ErroC5::interno("ideias.linha_corrompida", "Esfera inválida.")
                })?;
                let tipo_atual = TipoIdeia::de_str(&atual.tipo)
                    .ok_or_else(|| ErroC5::interno("ideias.linha_corrompida", "Tipo inválido."))?;
                let tipo_novo = pedido.tipo.unwrap_or(tipo_atual);
                let categoria = validar_categoria_ideia(
                    pedido.categoria.as_deref().unwrap_or(&atual.categoria),
                    Some(esfera),
                )?;
                let icone = validar_icone_ideia(pedido.icone.as_deref().unwrap_or(&atual.icone))?;
                let titulo =
                    validar_titulo_ideia(pedido.titulo.as_deref().unwrap_or(&atual.titulo))?;
                let descricao = validar_descricao_ideia(
                    pedido.descricao.as_deref().unwrap_or(&atual.descricao),
                    false,
                )?;
                let incluido_atual: Vec<BlocoIncluido> = serde_json::from_str(&atual.incluido_json)
                    .map_err(|_| {
                        ErroC5::interno("ideias.linha_corrompida", "incluido_json inválido.")
                    })?;
                let incluido =
                    validar_blocos_incluido(pedido.incluido.as_deref().unwrap_or(&incluido_atual))?;
                let como_funciona = validar_como_funciona(
                    pedido
                        .como_funciona
                        .as_deref()
                        .unwrap_or(&atual.como_funciona),
                    atual.origem == "brainstorming",
                )?;
                let corpo_prompt = validar_corpo_prompt(
                    pedido
                        .corpo_prompt
                        .as_deref()
                        .unwrap_or(&atual.corpo_prompt),
                )?;
                let vars_atual: Vec<String> =
                    serde_json::from_str(&atual.variaveis_json).unwrap_or_default();
                let variaveis =
                    validar_variaveis_prompt(pedido.variaveis.as_deref().unwrap_or(&vars_atual))?;
                let freq_atual: Option<FrequenciaSugerida> = atual
                    .frequencia_sugerida_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str(j).ok());
                let freq_cand = match &pedido.frequencia_sugerida {
                    Some(opt) => opt.as_ref(),
                    None => {
                        if tipo_novo == TipoIdeia::Pedido {
                            None
                        } else {
                            freq_atual.as_ref()
                        }
                    }
                };
                let frequencia_sugerida = validar_frequencia_sugerida(tipo_novo, freq_cand, None)?;
                let reqs_atual: Vec<String> =
                    serde_json::from_str(&atual.requisitos_json).unwrap_or_default();
                let requisitos =
                    validar_requisitos_ideia(pedido.requisitos.as_deref().unwrap_or(&reqs_atual))?;
                let motivo = validar_motivo_personalizacao(
                    pedido
                        .motivo_personalizacao
                        .as_deref()
                        .unwrap_or(&atual.motivo_personalizacao),
                    false,
                )?;
                let slug_paleta = match &pedido.slug_paleta {
                    Some(Some(s)) if !s.trim().is_empty() => Some(validar_slug_prompt(s.trim())?),
                    Some(_) => None,
                    None => atual.slug_paleta.clone(),
                };

                let incluido_json = serde_json::to_string(&incluido).map_err(|_| {
                    ErroC5::interno("ideias.serializacao", "Falha ao serializar incluido.")
                })?;
                let variaveis_json = serde_json::to_string(&variaveis).map_err(|_| {
                    ErroC5::interno("ideias.serializacao", "Falha ao serializar variaveis.")
                })?;
                let freq_json = match &frequencia_sugerida {
                    Some(f) => Some(serde_json::to_string(f).map_err(|_| {
                        ErroC5::interno("ideias.serializacao", "Falha ao serializar frequencia.")
                    })?),
                    None => None,
                };
                let requisitos_json = serde_json::to_string(&requisitos).map_err(|_| {
                    ErroC5::interno("ideias.serializacao", "Falha ao serializar requisitos.")
                })?;

                let upd = sqlx::query(
                    "UPDATE ideias \
                        SET categoria = ?1, tipo = ?2, icone = ?3, titulo = ?4, descricao = ?5, \
                            incluido_json = ?6, como_funciona = ?7, corpo_prompt = ?8, \
                            variaveis_json = ?9, frequencia_sugerida_json = ?10, \
                            requisitos_json = ?11, motivo_personalizacao = ?12, \
                            slug_paleta = ?13, etag = ?14, atualizado_em = ?15 \
                      WHERE id = ?16 AND etag = ?17",
                )
                .bind(&categoria)
                .bind(tipo_novo.como_str())
                .bind(&icone)
                .bind(&titulo)
                .bind(&descricao)
                .bind(&incluido_json)
                .bind(&como_funciona)
                .bind(&corpo_prompt)
                .bind(&variaveis_json)
                .bind(freq_json.as_deref())
                .bind(&requisitos_json)
                .bind(&motivo)
                .bind(slug_paleta.as_deref())
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(id)
                .bind(&atual.etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar ideia", e))?;
                if upd.rows_affected() != 1 {
                    return Err(ErroC5::conflito(
                        "ideias.conflito_versao",
                        "A ideia mudou desde a última leitura (etag_base divergente).",
                    ));
                }

                let area_aud = atual.area_id.clone().unwrap_or_default();
                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_aud.clone(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": "editar",
                            "id": id,
                            "esfera": atual.esfera,
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;

                let linha = carregar_ideia_join_na_tx(conn, id)
                    .await?
                    .ok_or_else(erro_ideia_nao_encontrada)?;
                Ok((linha, papel, area_aud))
            })?;

        let requisitos_ativos = self
            .avaliar_requisitos_ativos_ideias(
                &pessoa_ok,
                ctx.papel_conta.eh_administrador(),
                linha.area_id.as_deref(),
            )
            .await?;
        let item = montar_item_persistido(
            linha,
            &pessoa_ok,
            papel_area,
            eh_admin,
            true,
            &requisitos_ativos,
        )?;
        self.auditar_ideia(
            "ideia.editar",
            &pessoa_ok,
            &area_aud,
            &item.id,
            json!({ "esfera": item.esfera.como_str(), "tipo": item.tipo.como_str(), "via": "http" }),
            agora_s,
        )
        .await?;
        Ok(item)
    }

    /// Remove ideia `customizada` ou `brainstorming` (`DELETE /api/v1/ideias/{id}`).
    pub async fn remover_ideia(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
        etag_base: Option<&str>,
        agora_s: i64,
    ) -> Result<(EsferaIdeia, Option<String>), ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        conferir_id_ideia_para_edicao(id)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let eh_admin = ctx.papel_conta.eh_administrador();

        let (esfera, area_id) = tx_imediata!(&self.pool_nucleo, "remover_ideia", async |conn| {
            let Some(atual) = carregar_ideia_join_na_tx(conn, id).await? else {
                return Err(erro_ideia_nao_encontrada());
            };
            let papel =
                conferir_visibilidade_linha_na_tx(conn, ctx, &pessoa_ok, &atual, true).await?;
            if atual.esfera == "empresa"
                && !eh_admin
                && papel != Some(PapelArea::Administrador)
                && !igualdade_tempo_constante(atual.criado_por.as_bytes(), pessoa_ok.as_bytes())
            {
                return Err(ErroC5::proibido(
                    "ideias.remocao_alheia",
                    "Apenas quem criou a ideia ou um administrador da área pode removê-la.",
                ));
            }
            if let Some(et) = etag_base
                && !igualdade_tempo_constante(atual.etag.as_bytes(), et.as_bytes())
            {
                return Err(ErroC5::conflito(
                    "ideias.conflito_versao",
                    "A ideia mudou desde a última leitura (etag_base divergente).",
                ));
            }
            let del = sqlx::query("DELETE FROM ideias WHERE id = ?1 AND etag = ?2")
                .bind(id)
                .bind(&atual.etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("remover ideia", e))?;
            if del.rows_affected() != 1 {
                return Err(ErroC5::conflito(
                    "ideias.conflito_versao",
                    "A ideia mudou desde a última leitura (etag_base divergente).",
                ));
            }
            let esf = EsferaIdeia::de_str(&atual.esfera).unwrap_or(EsferaIdeia::Pessoal);
            enfileirar_evento_outbox_na_tx(
                conn,
                &NovoEventoConsumoC5 {
                    sessao_id: String::new(),
                    no_id: String::new(),
                    area_id: atual.area_id.clone().unwrap_or_default(),
                    pessoa: pessoa_ok.clone(),
                    nome: "ideia.alterada".to_owned(),
                    hora: String::new(),
                    envelope: json!({
                        "acao": "remover",
                        "id": id,
                        "esfera": atual.esfera,
                    }),
                    criado_em: agora_s,
                },
            )
            .await?;
            Ok((esf, atual.area_id))
        })?;

        self.auditar_ideia(
            "ideia.remover",
            &pessoa_ok,
            area_id.as_deref().unwrap_or(""),
            id,
            json!({ "esfera": esfera.como_str(), "via": "http" }),
            agora_s,
        )
        .await?;
        Ok((esfera, area_id))
    }

    /// Instala uma ideia (`POST /api/v1/ideias/{id}/instalar`) sem nunca executar pedido nem criar
    /// agendamento/rotina sozinho (`A4`/`S-24`).
    pub async fn instalar_ideia(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
        pedido: &PedidoInstalarIdeia,
        agora_s: i64,
    ) -> Result<ItemIdeia, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let eh_admin = ctx.papel_conta.eh_administrador();
        if let Some(a) = pedido.area_id.as_deref() {
            validar_id_area(a)?;
        }
        let novo_etag = gerar_token_csprng_hex(16)?;

        // Caso 1: ideia embarcada de fábrica (`fab_ideia_*`).
        if let Some(fab) = buscar_ideia_fabrica(id)? {
            let area_alvo = match fab.esfera {
                EsferaIdeia::Empresa => {
                    let Some(a) = pedido
                        .area_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        return Err(ErroC5::invalido(
                            "ideias.area_obrigatoria",
                            "Instalar ideia de fábrica da empresa exige area.",
                        ));
                    };
                    Some(a.to_owned())
                }
                EsferaIdeia::Pessoal => None,
            };

            if matches!(fab.tipo, TipoIdeia::Agendamento | TipoIdeia::Rotina)
                && (pedido.destino_tipo.is_none() || pedido.destino_id.is_none())
            {
                return Err(ErroC5::invalido(
                    "ideias.vinculo_obrigatorio",
                    "Ideias de agendamento ou rotina exigem destino_tipo e destino_id já criados pelo usuário.",
                ));
            }

            let ov = tx_imediata!(&self.pool_nucleo, "instalar_ideia_fabrica", async |conn| {
                if let Some(a) = area_alvo.as_deref() {
                    let p = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, true).await?;
                    let mut ctx_real = ctx.clone();
                    ctx_real.papel_area = Some(p);
                    autorizar_mutacao_ideia(&ctx_real, EsferaIdeia::Empresa)?;
                } else {
                    autorizar_mutacao_ideia(ctx, EsferaIdeia::Pessoal)?;
                }

                let (mut prm_id, mut ag_id, mut rs_id, mut ai_id) =
                    match (pedido.destino_tipo, pedido.destino_id.as_deref()) {
                        (Some(dt), Some(did)) => {
                            conferir_destino_vinculo_na_tx(
                                conn,
                                &pessoa_ok,
                                eh_admin,
                                fab.esfera,
                                area_alvo.as_deref(),
                                dt,
                                did,
                            )
                            .await?
                        }
                        _ => (None, None, None, None),
                    };

                if pedido.salvar_na_paleta && prm_id.is_none() {
                    prm_id = Some(
                        criar_ou_reusar_prompt_para_ideia_na_tx(
                            conn,
                            &pessoa_ok,
                            fab.esfera,
                            area_alvo.as_deref(),
                            &fab.slug,
                            &fab.titulo,
                            &fab.descricao,
                            &fab.corpo_prompt,
                            &fab.variaveis,
                            agora_s,
                        )
                        .await?,
                    );
                }

                let pessoa_col = (fab.esfera == EsferaIdeia::Pessoal).then_some(pessoa_ok.as_str());
                let existente = carregar_fabrica_estado_join_na_tx(
                    conn,
                    &fab.id,
                    fab.esfera,
                    area_alvo.as_deref(),
                    pessoa_col,
                )
                .await?;
                if let Some(ex) = existente {
                    prm_id = prm_id.or(ex.prompt_id);
                    ag_id = ag_id.or(ex.agendado_id);
                    if rs_id.is_none() && ai_id.is_none() {
                        rs_id = ex.rotina_so_id;
                        ai_id = ex.agenda_item_id;
                    }
                    sqlx::query(
                        "UPDATE ideias_fabrica_estados \
                            SET estado = 'instalada', prompt_id = ?1, agendado_id = ?2, \
                                rotina_so_id = ?3, agenda_item_id = ?4, etag = ?5, \
                                atualizado_por = ?6, atualizado_em = ?7 \
                          WHERE fabrica_id = ?8 AND esfera = ?9 \
                            AND COALESCE(area_id, '') = COALESCE(?10, '') \
                            AND COALESCE(pessoa, '') = COALESCE(?11, '')",
                    )
                    .bind(prm_id.as_deref())
                    .bind(ag_id)
                    .bind(rs_id)
                    .bind(ai_id.as_deref())
                    .bind(&novo_etag)
                    .bind(&pessoa_ok)
                    .bind(agora_s)
                    .bind(&fab.id)
                    .bind(fab.esfera.como_str())
                    .bind(area_alvo.as_deref())
                    .bind(pessoa_col)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("atualizar ideias_fabrica_estados", e))?;
                } else {
                    let ife_id = format!(
                        "{PREFIXO_ID_IDEIA_FABRICA_ESTADO}{}",
                        gerar_token_csprng_hex(BYTES_ID_IDEIA)?
                    );
                    sqlx::query(
                        "INSERT INTO ideias_fabrica_estados \
                         (id, fabrica_id, esfera, area_id, pessoa, estado, prompt_id, agendado_id, \
                          rotina_so_id, agenda_item_id, etag, atualizado_por, atualizado_em) \
                         VALUES (?1, ?2, ?3, ?4, ?5, 'instalada', ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    )
                    .bind(&ife_id)
                    .bind(&fab.id)
                    .bind(fab.esfera.como_str())
                    .bind(area_alvo.as_deref())
                    .bind(pessoa_col)
                    .bind(prm_id.as_deref())
                    .bind(ag_id)
                    .bind(rs_id)
                    .bind(ai_id.as_deref())
                    .bind(&novo_etag)
                    .bind(&pessoa_ok)
                    .bind(agora_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("inserir ideias_fabrica_estados", e))?;
                }

                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_alvo.clone().unwrap_or_default(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": "instalar",
                            "id": fab.id,
                            "esfera": fab.esfera.como_str(),
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;

                carregar_fabrica_estado_join_na_tx(
                    conn,
                    &fab.id,
                    fab.esfera,
                    area_alvo.as_deref(),
                    pessoa_col,
                )
                .await
            })?;

            let reqs = self
                .avaliar_requisitos_ativos_ideias(
                    &pessoa_ok,
                    ctx.papel_conta.eh_administrador(),
                    area_alvo.as_deref(),
                )
                .await?;
            let item = montar_item_fabrica(fab, ov.as_ref(), true, &reqs);
            self.auditar_ideia(
                "ideia.instalar",
                &pessoa_ok,
                area_alvo.as_deref().unwrap_or(""),
                &fab.id,
                json!({
                    "esfera": fab.esfera.como_str(),
                    "origem": "fabrica",
                    "salvar_na_paleta": pedido.salvar_na_paleta,
                    "via": "http",
                }),
                agora_s,
            )
            .await?;
            return Ok(item);
        }

        // Caso 2: ideia persistida (`ide_*`).
        if !eh_id_ideia_persistida(id) {
            return Err(erro_ideia_nao_encontrada());
        }

        let (linha, papel_area, area_aud) = tx_imediata!(
            &self.pool_nucleo,
            "instalar_ideia",
            async |conn| {
                let Some(atual) = carregar_ideia_join_na_tx(conn, id).await? else {
                    return Err(erro_ideia_nao_encontrada());
                };
                let papel =
                    conferir_visibilidade_linha_na_tx(conn, ctx, &pessoa_ok, &atual, true).await?;
                let esfera = EsferaIdeia::de_str(&atual.esfera).ok_or_else(|| {
                    ErroC5::interno("ideias.linha_corrompida", "Esfera inválida.")
                })?;
                let tipo = TipoIdeia::de_str(&atual.tipo)
                    .ok_or_else(|| ErroC5::interno("ideias.linha_corrompida", "Tipo inválido."))?;

                if matches!(tipo, TipoIdeia::Agendamento | TipoIdeia::Rotina)
                    && (pedido.destino_tipo.is_none() || pedido.destino_id.is_none())
                {
                    return Err(ErroC5::invalido(
                        "ideias.vinculo_obrigatorio",
                        "Ideias de agendamento ou rotina exigem destino_tipo e destino_id já criados pelo usuário.",
                    ));
                }

                let (mut prm_id, mut ag_id, mut rs_id, mut ai_id) =
                    match (pedido.destino_tipo, pedido.destino_id.as_deref()) {
                        (Some(dt), Some(did)) => {
                            conferir_destino_vinculo_na_tx(
                                conn,
                                &pessoa_ok,
                                eh_admin,
                                esfera,
                                atual.area_id.as_deref(),
                                dt,
                                did,
                            )
                            .await?
                        }
                        _ => (None, None, None, None),
                    };

                if pedido.salvar_na_paleta && prm_id.is_none() {
                    let vars: Vec<String> =
                        serde_json::from_str(&atual.variaveis_json).unwrap_or_default();
                    prm_id = Some(
                        criar_ou_reusar_prompt_para_ideia_na_tx(
                            conn,
                            &pessoa_ok,
                            esfera,
                            atual.area_id.as_deref(),
                            atual.slug_paleta.as_deref().unwrap_or(&atual.slug),
                            &atual.titulo,
                            &atual.descricao,
                            &atual.corpo_prompt,
                            &vars,
                            agora_s,
                        )
                        .await?,
                    );
                }

                prm_id = prm_id.or(atual.prompt_id);
                ag_id = ag_id.or(atual.agendado_id);
                if rs_id.is_none() && ai_id.is_none() {
                    rs_id = atual.rotina_so_id;
                    ai_id = atual.agenda_item_id;
                }

                sqlx::query(
                    "UPDATE ideias \
                        SET estado = 'instalada', prompt_id = ?1, agendado_id = ?2, \
                            rotina_so_id = ?3, agenda_item_id = ?4, etag = ?5, atualizado_em = ?6 \
                      WHERE id = ?7",
                )
                .bind(prm_id.as_deref())
                .bind(ag_id)
                .bind(rs_id)
                .bind(ai_id.as_deref())
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("instalar ideia", e))?;

                let area_aud = atual.area_id.clone().unwrap_or_default();
                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_aud.clone(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": "instalar",
                            "id": id,
                            "esfera": atual.esfera,
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;

                let linha = carregar_ideia_join_na_tx(conn, id)
                    .await?
                    .ok_or_else(erro_ideia_nao_encontrada)?;
                Ok((linha, papel, area_aud))
            }
        )?;

        let reqs = self
            .avaliar_requisitos_ativos_ideias(
                &pessoa_ok,
                ctx.papel_conta.eh_administrador(),
                linha.area_id.as_deref(),
            )
            .await?;
        let item = montar_item_persistido(linha, &pessoa_ok, papel_area, eh_admin, true, &reqs)?;
        self.auditar_ideia(
            "ideia.instalar",
            &pessoa_ok,
            &area_aud,
            &item.id,
            json!({
                "esfera": item.esfera.como_str(),
                "origem": item.origem.como_str(),
                "salvar_na_paleta": pedido.salvar_na_paleta,
                "via": "http",
            }),
            agora_s,
        )
        .await?;
        Ok(item)
    }

    /// Desinstala uma ideia (`POST /api/v1/ideias/{id}/desinstalar`), voltando para `disponivel`
    /// e limpando os vínculos na ideia sem apagar agendados/rotinas na Agenda.
    pub async fn desinstalar_ideia(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
        area_id: Option<&str>,
        agora_s: i64,
    ) -> Result<(ItemIdeia, Vec<VinculoIdeia>), ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if let Some(a) = area_id {
            validar_id_area(a)?;
        }
        let novo_etag = gerar_token_csprng_hex(16)?;

        if let Some(fab) = buscar_ideia_fabrica(id)? {
            let area_alvo = match fab.esfera {
                EsferaIdeia::Empresa => {
                    let Some(a) = area_id.map(str::trim).filter(|s| !s.is_empty()) else {
                        return Err(ErroC5::invalido(
                            "ideias.area_obrigatoria",
                            "Desinstalar ideia de fábrica da empresa exige area.",
                        ));
                    };
                    Some(a.to_owned())
                }
                EsferaIdeia::Pessoal => None,
            };
            let (ov, removidos) = tx_imediata!(
                &self.pool_nucleo,
                "desinstalar_ideia_fabrica",
                async |conn| {
                    if let Some(a) = area_alvo.as_deref() {
                        let p = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, true).await?;
                        let mut ctx_real = ctx.clone();
                        ctx_real.papel_area = Some(p);
                        autorizar_mutacao_ideia(&ctx_real, EsferaIdeia::Empresa)?;
                    } else {
                        autorizar_mutacao_ideia(ctx, EsferaIdeia::Pessoal)?;
                    }
                    let pessoa_col =
                        (fab.esfera == EsferaIdeia::Pessoal).then_some(pessoa_ok.as_str());
                    let existente = carregar_fabrica_estado_join_na_tx(
                        conn,
                        &fab.id,
                        fab.esfera,
                        area_alvo.as_deref(),
                        pessoa_col,
                    )
                    .await?;
                    let mut removidos = Vec::new();
                    if let Some(ex) = existente {
                        let (v_antes, _, _) = reconciliar_vinculos(
                            fab.tipo,
                            EstadoIdeia::Instalada,
                            &CamposVinculoJoin {
                                prompt_id: ex.prompt_id.as_deref(),
                                agendado_id: ex.agendado_id,
                                rotina_so_id: ex.rotina_so_id,
                                agenda_item_id: ex.agenda_item_id.as_deref(),
                                prm_ligado: ex.prm_ligado,
                                ag_estado: ex.ag_estado.as_deref(),
                                ag_quando: ex.ag_quando,
                                rs_ligada: ex.rs_ligada,
                                rs_proxima_em: ex.rs_proxima_em,
                                ai_ligada: ex.ai_ligada,
                                ai_suspensa_por: ex.ai_suspensa_por.as_deref(),
                                ai_proxima_em: ex.ai_proxima_em,
                            },
                        );
                        removidos = v_antes;
                        sqlx::query(
                            "UPDATE ideias_fabrica_estados \
                                SET estado = 'disponivel', prompt_id = NULL, agendado_id = NULL, \
                                    rotina_so_id = NULL, agenda_item_id = NULL, etag = ?1, \
                                    atualizado_por = ?2, atualizado_em = ?3 \
                              WHERE fabrica_id = ?4 AND esfera = ?5 \
                                AND COALESCE(area_id, '') = COALESCE(?6, '') \
                                AND COALESCE(pessoa, '') = COALESCE(?7, '')",
                        )
                        .bind(&novo_etag)
                        .bind(&pessoa_ok)
                        .bind(agora_s)
                        .bind(&fab.id)
                        .bind(fab.esfera.como_str())
                        .bind(area_alvo.as_deref())
                        .bind(pessoa_col)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlx("desinstalar ideias_fabrica_estados", e))?;
                    }
                    enfileirar_evento_outbox_na_tx(
                        conn,
                        &NovoEventoConsumoC5 {
                            sessao_id: String::new(),
                            no_id: String::new(),
                            area_id: area_alvo.clone().unwrap_or_default(),
                            pessoa: pessoa_ok.clone(),
                            nome: "ideia.alterada".to_owned(),
                            hora: String::new(),
                            envelope: json!({
                                "acao": "desinstalar",
                                "id": fab.id,
                                "esfera": fab.esfera.como_str(),
                            }),
                            criado_em: agora_s,
                        },
                    )
                    .await?;
                    let ov = carregar_fabrica_estado_join_na_tx(
                        conn,
                        &fab.id,
                        fab.esfera,
                        area_alvo.as_deref(),
                        pessoa_col,
                    )
                    .await?;
                    Ok((ov, removidos))
                }
            )?;

            let reqs = self
                .avaliar_requisitos_ativos_ideias(
                    &pessoa_ok,
                    ctx.papel_conta.eh_administrador(),
                    area_alvo.as_deref(),
                )
                .await?;
            let item = montar_item_fabrica(fab, ov.as_ref(), true, &reqs);
            self.auditar_ideia(
                "ideia.desinstalar",
                &pessoa_ok,
                area_alvo.as_deref().unwrap_or(""),
                &fab.id,
                json!({ "esfera": fab.esfera.como_str(), "origem": "fabrica", "via": "http" }),
                agora_s,
            )
            .await?;
            return Ok((item, removidos));
        }

        if !eh_id_ideia_persistida(id) {
            return Err(erro_ideia_nao_encontrada());
        }

        let (linha, papel_area, area_aud, removidos) = tx_imediata!(
            &self.pool_nucleo,
            "desinstalar_ideia",
            async |conn| {
                let Some(atual) = carregar_ideia_join_na_tx(conn, id).await? else {
                    return Err(erro_ideia_nao_encontrada());
                };
                let papel =
                    conferir_visibilidade_linha_na_tx(conn, ctx, &pessoa_ok, &atual, true).await?;
                let tipo = TipoIdeia::de_str(&atual.tipo).unwrap_or(TipoIdeia::Pedido);
                let (v_antes, _, _) = reconciliar_vinculos(
                    tipo,
                    EstadoIdeia::Instalada,
                    &CamposVinculoJoin {
                        prompt_id: atual.prompt_id.as_deref(),
                        agendado_id: atual.agendado_id,
                        rotina_so_id: atual.rotina_so_id,
                        agenda_item_id: atual.agenda_item_id.as_deref(),
                        prm_ligado: atual.prm_ligado,
                        ag_estado: atual.ag_estado.as_deref(),
                        ag_quando: atual.ag_quando,
                        rs_ligada: atual.rs_ligada,
                        rs_proxima_em: atual.rs_proxima_em,
                        ai_ligada: atual.ai_ligada,
                        ai_suspensa_por: atual.ai_suspensa_por.as_deref(),
                        ai_proxima_em: atual.ai_proxima_em,
                    },
                );
                sqlx::query(
                    "UPDATE ideias \
                        SET estado = 'disponivel', prompt_id = NULL, agendado_id = NULL, \
                            rotina_so_id = NULL, agenda_item_id = NULL, etag = ?1, atualizado_em = ?2 \
                      WHERE id = ?3",
                )
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("desinstalar ideia", e))?;

                let area_aud = atual.area_id.clone().unwrap_or_default();
                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_aud.clone(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": "desinstalar",
                            "id": id,
                            "esfera": atual.esfera,
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                let linha = carregar_ideia_join_na_tx(conn, id)
                    .await?
                    .ok_or_else(erro_ideia_nao_encontrada)?;
                Ok((linha, papel, area_aud, v_antes))
            }
        )?;

        let reqs = self
            .avaliar_requisitos_ativos_ideias(
                &pessoa_ok,
                ctx.papel_conta.eh_administrador(),
                linha.area_id.as_deref(),
            )
            .await?;
        let item = montar_item_persistido(
            linha,
            &pessoa_ok,
            papel_area,
            ctx.papel_conta.eh_administrador(),
            true,
            &reqs,
        )?;
        self.auditar_ideia(
            "ideia.desinstalar",
            &pessoa_ok,
            &area_aud,
            &item.id,
            json!({ "esfera": item.esfera.como_str(), "origem": item.origem.como_str(), "via": "http" }),
            agora_s,
        )
        .await?;
        Ok((item, removidos))
    }

    /// Dispensa (`dispensar = true`) ou restaura (`dispensar = false`) uma ideia de qualquer origem.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispensar_ou_restaurar_ideia(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
        area_id: Option<&str>,
        etag_base: Option<&str>,
        dispensar: bool,
        agora_s: i64,
    ) -> Result<ItemIdeia, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if let Some(a) = area_id {
            validar_id_area(a)?;
        }
        let novo_etag = gerar_token_csprng_hex(16)?;
        let estado_alvo = if dispensar {
            "dispensada"
        } else {
            "disponivel"
        };
        let acao_nome = if dispensar { "dispensar" } else { "restaurar" };

        if let Some(fab) = buscar_ideia_fabrica(id)? {
            let area_alvo = match fab.esfera {
                EsferaIdeia::Empresa => {
                    let Some(a) = area_id.map(str::trim).filter(|s| !s.is_empty()) else {
                        return Err(ErroC5::invalido(
                            "ideias.area_obrigatoria",
                            "Alterar estado de ideia de fábrica da empresa exige area.",
                        ));
                    };
                    Some(a.to_owned())
                }
                EsferaIdeia::Pessoal => None,
            };
            let ov = tx_imediata!(&self.pool_nucleo, "dispensar_fabrica", async |conn| {
                if let Some(a) = area_alvo.as_deref() {
                    let p = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, true).await?;
                    let mut ctx_real = ctx.clone();
                    ctx_real.papel_area = Some(p);
                    autorizar_mutacao_ideia(&ctx_real, EsferaIdeia::Empresa)?;
                } else {
                    autorizar_mutacao_ideia(ctx, EsferaIdeia::Pessoal)?;
                }
                let pessoa_col = (fab.esfera == EsferaIdeia::Pessoal).then_some(pessoa_ok.as_str());
                let existente = carregar_fabrica_estado_join_na_tx(
                    conn,
                    &fab.id,
                    fab.esfera,
                    area_alvo.as_deref(),
                    pessoa_col,
                )
                .await?;
                if let Some(et) = etag_base {
                    let atual_et = existente
                        .as_ref()
                        .map_or(fab.etag.as_str(), |e| e.etag.as_str());
                    if !igualdade_tempo_constante(atual_et.as_bytes(), et.as_bytes()) {
                        return Err(ErroC5::conflito(
                            "ideias.conflito_versao",
                            "A ideia mudou desde a última leitura (etag_base divergente).",
                        ));
                    }
                }
                if existente.is_some() {
                    sqlx::query(
                        "UPDATE ideias_fabrica_estados \
                            SET estado = ?1, etag = ?2, atualizado_por = ?3, atualizado_em = ?4 \
                          WHERE fabrica_id = ?5 AND esfera = ?6 \
                            AND COALESCE(area_id, '') = COALESCE(?7, '') \
                            AND COALESCE(pessoa, '') = COALESCE(?8, '')",
                    )
                    .bind(estado_alvo)
                    .bind(&novo_etag)
                    .bind(&pessoa_ok)
                    .bind(agora_s)
                    .bind(&fab.id)
                    .bind(fab.esfera.como_str())
                    .bind(area_alvo.as_deref())
                    .bind(pessoa_col)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("atualizar estado fabrica", e))?;
                } else {
                    let ife_id = format!(
                        "{PREFIXO_ID_IDEIA_FABRICA_ESTADO}{}",
                        gerar_token_csprng_hex(BYTES_ID_IDEIA)?
                    );
                    sqlx::query(
                        "INSERT INTO ideias_fabrica_estados \
                         (id, fabrica_id, esfera, area_id, pessoa, estado, etag, atualizado_por, atualizado_em) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    )
                    .bind(&ife_id)
                    .bind(&fab.id)
                    .bind(fab.esfera.como_str())
                    .bind(area_alvo.as_deref())
                    .bind(pessoa_col)
                    .bind(estado_alvo)
                    .bind(&novo_etag)
                    .bind(&pessoa_ok)
                    .bind(agora_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("inserir estado fabrica", e))?;
                }
                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_alvo.clone().unwrap_or_default(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": acao_nome,
                            "id": fab.id,
                            "esfera": fab.esfera.como_str(),
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                carregar_fabrica_estado_join_na_tx(
                    conn,
                    &fab.id,
                    fab.esfera,
                    area_alvo.as_deref(),
                    pessoa_col,
                )
                .await
            })?;
            let reqs = self
                .avaliar_requisitos_ativos_ideias(
                    &pessoa_ok,
                    ctx.papel_conta.eh_administrador(),
                    area_alvo.as_deref(),
                )
                .await?;
            let item = montar_item_fabrica(fab, ov.as_ref(), true, &reqs);
            self.auditar_ideia(
                &format!("ideia.{acao_nome}"),
                &pessoa_ok,
                area_alvo.as_deref().unwrap_or(""),
                &fab.id,
                json!({ "esfera": fab.esfera.como_str(), "origem": "fabrica", "via": "http" }),
                agora_s,
            )
            .await?;
            return Ok(item);
        }

        if !eh_id_ideia_persistida(id) {
            return Err(erro_ideia_nao_encontrada());
        }

        let (linha, papel_area, area_aud) =
            tx_imediata!(&self.pool_nucleo, "dispensar_ideia", async |conn| {
                let Some(atual) = carregar_ideia_join_na_tx(conn, id).await? else {
                    return Err(erro_ideia_nao_encontrada());
                };
                let papel =
                    conferir_visibilidade_linha_na_tx(conn, ctx, &pessoa_ok, &atual, true).await?;
                if let Some(et) = etag_base
                    && !igualdade_tempo_constante(atual.etag.as_bytes(), et.as_bytes())
                {
                    return Err(ErroC5::conflito(
                        "ideias.conflito_versao",
                        "A ideia mudou desde a última leitura (etag_base divergente).",
                    ));
                }
                sqlx::query(
                    "UPDATE ideias SET estado = ?1, etag = ?2, atualizado_em = ?3 WHERE id = ?4",
                )
                .bind(estado_alvo)
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar estado ideia", e))?;

                let area_aud = atual.area_id.clone().unwrap_or_default();
                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_aud.clone(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": acao_nome,
                            "id": id,
                            "esfera": atual.esfera,
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                let linha = carregar_ideia_join_na_tx(conn, id)
                    .await?
                    .ok_or_else(erro_ideia_nao_encontrada)?;
                Ok((linha, papel, area_aud))
            })?;

        let reqs = self
            .avaliar_requisitos_ativos_ideias(
                &pessoa_ok,
                ctx.papel_conta.eh_administrador(),
                linha.area_id.as_deref(),
            )
            .await?;
        let item = montar_item_persistido(
            linha,
            &pessoa_ok,
            papel_area,
            ctx.papel_conta.eh_administrador(),
            true,
            &reqs,
        )?;
        self.auditar_ideia(
            &format!("ideia.{acao_nome}"),
            &pessoa_ok,
            &area_aud,
            &item.id,
            json!({ "esfera": item.esfera.como_str(), "origem": item.origem.como_str(), "via": "http" }),
            agora_s,
        )
        .await?;
        Ok(item)
    }

    /// Vincula um objeto real (`prompt`/`agendado`/`rotina_so`/`agenda_item`) à ideia.
    pub async fn vincular_ideia(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
        pedido: &PedidoVincularIdeia,
        agora_s: i64,
    ) -> Result<ItemIdeia, ErroC5> {
        self.instalar_ideia(
            ctx,
            pessoa_atual,
            id,
            &PedidoInstalarIdeia {
                area_id: pedido.area_id.clone(),
                salvar_na_paleta: false,
                destino_tipo: Some(pedido.destino_tipo),
                destino_id: Some(pedido.destino_id.clone()),
            },
            agora_s,
        )
        .await
    }

    /// Remove um vínculo específico (`destino_tipo = Some(...)`) ou todos (`None`) da ideia.
    pub async fn desvincular_ideia(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        id: &str,
        area_id: Option<&str>,
        destino_tipo: Option<DestinoVinculoIdeia>,
        agora_s: i64,
    ) -> Result<ItemIdeia, ErroC5> {
        if destino_tipo.is_none() {
            let (item, _) = self
                .desinstalar_ideia(ctx, pessoa_atual, id, area_id, agora_s)
                .await?;
            return Ok(item);
        }
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, false, false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if let Some(a) = area_id {
            validar_id_area(a)?;
        }
        let novo_etag = gerar_token_csprng_hex(16)?;
        let col_sql = match destino_tipo {
            Some(DestinoVinculoIdeia::Prompt) => "prompt_id = NULL",
            Some(DestinoVinculoIdeia::Agendado) => "agendado_id = NULL",
            Some(DestinoVinculoIdeia::RotinaSo) => "rotina_so_id = NULL",
            Some(DestinoVinculoIdeia::AgendaItem) => "agenda_item_id = NULL",
            None => "prompt_id = NULL",
        };

        if let Some(fab) = buscar_ideia_fabrica(id)? {
            let area_alvo = match fab.esfera {
                EsferaIdeia::Empresa => {
                    let Some(a) = area_id.map(str::trim).filter(|s| !s.is_empty()) else {
                        return Err(ErroC5::invalido(
                            "ideias.area_obrigatoria",
                            "Desvincular ideia de fábrica da empresa exige area.",
                        ));
                    };
                    Some(a.to_owned())
                }
                EsferaIdeia::Pessoal => None,
            };
            let ov = tx_imediata!(&self.pool_nucleo, "desvincular_fabrica", async |conn| {
                if let Some(a) = area_alvo.as_deref() {
                    let p = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, true).await?;
                    let mut ctx_real = ctx.clone();
                    ctx_real.papel_area = Some(p);
                    autorizar_mutacao_ideia(&ctx_real, EsferaIdeia::Empresa)?;
                } else {
                    autorizar_mutacao_ideia(ctx, EsferaIdeia::Pessoal)?;
                }
                let pessoa_col = (fab.esfera == EsferaIdeia::Pessoal).then_some(pessoa_ok.as_str());
                sqlx::query(&format!(
                    "UPDATE ideias_fabrica_estados \
                        SET {col_sql}, etag = ?1, atualizado_por = ?2, atualizado_em = ?3 \
                      WHERE fabrica_id = ?4 AND esfera = ?5 \
                        AND COALESCE(area_id, '') = COALESCE(?6, '') \
                        AND COALESCE(pessoa, '') = COALESCE(?7, '')"
                ))
                .bind(&novo_etag)
                .bind(&pessoa_ok)
                .bind(agora_s)
                .bind(&fab.id)
                .bind(fab.esfera.como_str())
                .bind(area_alvo.as_deref())
                .bind(pessoa_col)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("desvincular fabrica", e))?;
                // B4: se o desvínculo zerou todas as FKs em estado `instalada`, volta para `disponivel`.
                sqlx::query(
                    "UPDATE ideias_fabrica_estados \
                        SET estado = 'disponivel' \
                      WHERE fabrica_id = ?1 AND esfera = ?2 \
                        AND COALESCE(area_id, '') = COALESCE(?3, '') \
                        AND COALESCE(pessoa, '') = COALESCE(?4, '') \
                        AND estado = 'instalada' \
                        AND prompt_id IS NULL AND agendado_id IS NULL \
                        AND rotina_so_id IS NULL AND agenda_item_id IS NULL",
                )
                .bind(&fab.id)
                .bind(fab.esfera.como_str())
                .bind(area_alvo.as_deref())
                .bind(pessoa_col)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("reconciliar estado desvincular fabrica", e))?;
                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_alvo.clone().unwrap_or_default(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": "desvincular",
                            "id": fab.id,
                            "esfera": fab.esfera.como_str(),
                            "destino_tipo": destino_tipo.map(DestinoVinculoIdeia::como_str),
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                carregar_fabrica_estado_join_na_tx(
                    conn,
                    &fab.id,
                    fab.esfera,
                    area_alvo.as_deref(),
                    pessoa_col,
                )
                .await
            })?;
            let reqs = self
                .avaliar_requisitos_ativos_ideias(
                    &pessoa_ok,
                    ctx.papel_conta.eh_administrador(),
                    area_alvo.as_deref(),
                )
                .await?;
            let item = montar_item_fabrica(fab, ov.as_ref(), true, &reqs);
            self.auditar_ideia(
                "ideia.desvincular",
                &pessoa_ok,
                area_alvo.as_deref().unwrap_or(""),
                &fab.id,
                json!({
                    "esfera": fab.esfera.como_str(),
                    "origem": "fabrica",
                    "destino_tipo": destino_tipo.map(DestinoVinculoIdeia::como_str),
                    "via": "http",
                }),
                agora_s,
            )
            .await?;
            return Ok(item);
        }

        if !eh_id_ideia_persistida(id) {
            return Err(erro_ideia_nao_encontrada());
        }
        let (linha, papel_area, area_aud) =
            tx_imediata!(&self.pool_nucleo, "desvincular_ideia", async |conn| {
                let Some(atual) = carregar_ideia_join_na_tx(conn, id).await? else {
                    return Err(erro_ideia_nao_encontrada());
                };
                let papel =
                    conferir_visibilidade_linha_na_tx(conn, ctx, &pessoa_ok, &atual, true).await?;
                let area_aud = atual.area_id.clone().unwrap_or_default();
                sqlx::query(&format!(
                    "UPDATE ideias SET {col_sql}, etag = ?1, atualizado_em = ?2 WHERE id = ?3"
                ))
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("desvincular ideia", e))?;
                // B4: se o desvínculo zerou todas as FKs em estado `instalada`, volta para `disponivel`.
                sqlx::query(
                    "UPDATE ideias \
                        SET estado = 'disponivel' \
                      WHERE id = ?1 AND estado = 'instalada' \
                        AND prompt_id IS NULL AND agendado_id IS NULL \
                        AND rotina_so_id IS NULL AND agenda_item_id IS NULL",
                )
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("reconciliar estado desvincular ideia", e))?;
                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_aud.clone(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": "desvincular",
                            "id": id,
                            "esfera": atual.esfera,
                            "destino_tipo": destino_tipo.map(DestinoVinculoIdeia::como_str),
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                let linha = carregar_ideia_join_na_tx(conn, id)
                    .await?
                    .ok_or_else(erro_ideia_nao_encontrada)?;
                Ok((linha, papel, area_aud))
            })?;
        let reqs = self
            .avaliar_requisitos_ativos_ideias(
                &pessoa_ok,
                ctx.papel_conta.eh_administrador(),
                linha.area_id.as_deref(),
            )
            .await?;
        let item = montar_item_persistido(
            linha,
            &pessoa_ok,
            papel_area,
            ctx.papel_conta.eh_administrador(),
            true,
            &reqs,
        )?;
        self.auditar_ideia(
            "ideia.desvincular",
            &pessoa_ok,
            &area_aud,
            &item.id,
            json!({
                "esfera": item.esfera.como_str(),
                "origem": item.origem.como_str(),
                "destino_tipo": destino_tipo.map(DestinoVinculoIdeia::como_str),
                "via": "http",
            }),
            agora_s,
        )
        .await?;
        Ok(item)
    }

    /// Cria uma rodada de brainstorming respeitando o rate limit `5/hora` por pessoa.
    pub async fn criar_rodada_brainstorming(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        esfera: EsferaBrainstorming,
        area_id: Option<&str>,
        foco: &str,
        agora_s: i64,
    ) -> Result<RodadaBrainstorming, ErroC5> {
        validar_autorizacao_c5(
            ctx,
            TipoOperacaoC5::Mutacao,
            esfera == EsferaBrainstorming::Empresa,
            false,
        )?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let foco_limpo = validar_foco_brainstorming(foco)?;

        let area_final = match esfera {
            EsferaBrainstorming::Pessoal => None,
            EsferaBrainstorming::Empresa => {
                let Some(a) = area_id.map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err(ErroC5::invalido(
                        "ideias.area_obrigatoria",
                        "Brainstorming de empresa exige area.",
                    ));
                };
                validar_id_area(a)?;
                Some(a.to_owned())
            }
            EsferaBrainstorming::Ambas => match area_id.map(str::trim).filter(|s| !s.is_empty()) {
                Some(a) => {
                    validar_id_area(a)?;
                    Some(a.to_owned())
                }
                None => None,
            },
        };

        let rodada_id = format!(
            "{PREFIXO_ID_RODADA_BRAINSTORMING}{}",
            gerar_token_csprng_hex(BYTES_ID_IDEIA)?
        );
        let corte_hora = agora_s.saturating_sub(3600);

        let rodada = tx_imediata!(
            &self.pool_nucleo,
            "criar_rodada_brainstorming",
            async |conn| {
                if let Some(a) = area_final.as_deref() {
                    let p = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, true).await?;
                    let mut ctx_real = ctx.clone();
                    ctx_real.papel_area = Some(p);
                    autorizar_mutacao_ideia(&ctx_real, EsferaIdeia::Empresa)?;
                }

                // Cota 5/h conta apenas rodadas que não falharam antes de abrir sessão (erros 403/503
                // pré-abertura marcados como `falhou` não consomem cota do usuário).
                let qtd_ultima_hora: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM ideias_rodadas \
                      WHERE pessoa = ?1 AND criado_em >= ?2 AND estado != 'falhou'",
                )
                .bind(&pessoa_ok)
                .bind(corte_hora)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("contar rodadas brainstorming", e))?;
                if qtd_ultima_hora >= i64::try_from(MAX_RODADAS_BRAINSTORMING_HORA).unwrap_or(5) {
                    return Err(ErroC5::muitas_requisicoes(
                        "ideias.brainstorming_limite_hora",
                        "Limite de 5 rodadas de brainstorming por hora atingido. Tente novamente em breve.",
                    ));
                }

                sqlx::query(
                    "INSERT INTO ideias_rodadas \
                     (id, esfera, area_id, pessoa, foco, conversa_id, sessao_id, estado, \
                      total_propostas, criado_em, atualizado_em) \
                     VALUES (?1, ?2, ?3, ?4, ?5, NULL, '', 'aberta', 0, ?6, ?6)",
                )
                .bind(&rodada_id)
                .bind(esfera.como_str())
                .bind(area_final.as_deref())
                .bind(&pessoa_ok)
                .bind(&foco_limpo)
                .bind(agora_s)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("inserir ideias_rodadas", e))?;

                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_final.clone().unwrap_or_default(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.brainstorming".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": "iniciada",
                            "rodada_id": rodada_id,
                            "esfera": esfera.como_str(),
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;

                let linha: LinhaRodada = sqlx::query_as(
                    "SELECT id, esfera, area_id, pessoa, foco, conversa_id, sessao_id, estado, \
                            total_propostas, criado_em, atualizado_em \
                       FROM ideias_rodadas WHERE id = ?1",
                )
                .bind(&rodada_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("reler ideias_rodadas", e))?;
                linha.tentar_converter()
            }
        )?;

        self.auditar_ideia(
            "ideia.brainstorming.iniciar",
            &pessoa_ok,
            area_final.as_deref().unwrap_or(""),
            &rodada.id,
            json!({ "esfera": esfera.como_str(), "via": "http" }),
            agora_s,
        )
        .await?;
        Ok(rodada)
    }

    /// Vincula `conversa_id`/`sessao_id` e/ou atualiza estado de uma rodada de brainstorming.
    pub async fn atualizar_sessao_rodada_brainstorming(
        &self,
        rodada_id: &str,
        conversa_id: Option<i64>,
        sessao_id: &str,
        estado: &str,
        agora_s: i64,
    ) -> Result<RodadaBrainstorming, ErroC5> {
        tx_imediata!(&self.pool_nucleo, "vincular_sessao_rodada", async |conn| {
            sqlx::query(
                "UPDATE ideias_rodadas \
                    SET conversa_id = COALESCE(?1, conversa_id), \
                        sessao_id = CASE WHEN ?2 != '' THEN ?2 ELSE sessao_id END, \
                        estado = ?3, atualizado_em = ?4 \
                  WHERE id = ?5",
            )
            .bind(conversa_id)
            .bind(sessao_id)
            .bind(estado)
            .bind(agora_s)
            .bind(rodada_id)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("atualizar rodada brainstorming", e))?;
            let linha: LinhaRodada = sqlx::query_as(
                "SELECT id, esfera, area_id, pessoa, foco, conversa_id, sessao_id, estado, \
                        total_propostas, criado_em, atualizado_em \
                   FROM ideias_rodadas WHERE id = ?1",
            )
            .bind(rodada_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("reler rodada brainstorming", e))?;
            linha.tentar_converter()
        })
    }

    /// Lista rodadas de brainstorming da própria pessoa (filtradas por esfera/área).
    pub async fn listar_rodadas_brainstorming(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        esfera: Option<EsferaBrainstorming>,
        area_id: Option<&str>,
        limite: usize,
    ) -> Result<Vec<RodadaBrainstorming>, ErroC5> {
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, area_id.is_some(), false)?;
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if let Some(a) = area_id {
            validar_id_area(a)?;
        }
        let lim = i64::try_from(limite.clamp(1, 30)).unwrap_or(20);
        let linhas: Vec<LinhaRodada> = tx_imediata!(
            &self.pool_nucleo,
            "listar_rodadas_brainstorming",
            async |conn| {
                if let Some(a) = area_id {
                    let _ = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, false).await?;
                }
                sqlx::query_as(
                    "SELECT id, esfera, area_id, pessoa, foco, conversa_id, sessao_id, estado, \
                            total_propostas, criado_em, atualizado_em \
                       FROM ideias_rodadas \
                      WHERE pessoa = ?1 \
                        AND (?2 IS NULL OR esfera = ?2) \
                        AND (?3 IS NULL OR area_id IS NULL OR area_id = ?3) \
                      ORDER BY criado_em DESC \
                      LIMIT ?4",
                )
                .bind(&pessoa_ok)
                .bind(esfera.map(EsferaBrainstorming::como_str))
                .bind(area_id)
                .bind(lim)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("listar ideias_rodadas", e))
            }
        )?;
        let mut out = Vec::with_capacity(linhas.len());
        for l in linhas {
            out.push(l.tentar_converter()?);
        }
        Ok(out)
    }

    /// Grava 1..=12 ideias geradas pelo agente via MCP `orq_ideias(acao="propor")`.
    /// Trava `A4`/`S-24`: sempre `origem = 'brainstorming'` e `estado = 'disponivel'`.
    #[allow(clippy::too_many_arguments)]
    pub async fn propor_ideias_mcp(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        area_id_conversa: Option<&str>,
        conversa_id: i64,
        rodada_id_opt: Option<&str>,
        propostas: &[PedidoProporIdeiaMcp],
        agora_s: i64,
    ) -> Result<ResultadoProporIdeiasMcp, ErroC5> {
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        if propostas.is_empty() || propostas.len() > MAX_PROPOSTAS_POR_CHAMADA_MCP {
            return Err(ErroC5::invalido(
                "ideias.lote_invalido",
                "Passe entre 1 e 12 ideias por chamada em orq_ideias(acao=\"propor\").",
            ));
        }
        if let Some(a) = area_id_conversa {
            validar_id_area(a)?;
        }
        if let Some(rid) = rodada_id_opt
            && !eh_id_rodada_brainstorming(rid)
        {
            return Err(ErroC5::invalido(
                "ideias.rodada_invalida",
                "rodada_id inválido.",
            ));
        }

        // Valida todos os itens antes de abrir transação.
        struct ItemValidadoMcp {
            slug: String,
            esfera: EsferaIdeia,
            categoria: String,
            tipo: TipoIdeia,
            icone: String,
            titulo: String,
            descricao: String,
            incluido_json: String,
            como_funciona: String,
            corpo_prompt: String,
            variaveis_json: String,
            freq_json: Option<String>,
            requisitos_json: String,
            motivo: String,
            slug_paleta: Option<String>,
        }

        let mut validados = Vec::with_capacity(propostas.len());
        let mut tem_empresa = false;
        for p in propostas {
            if p.esfera == EsferaIdeia::Empresa {
                tem_empresa = true;
                if area_id_conversa.is_none() {
                    return Err(ErroC5::invalido(
                        "ideias.area_obrigatoria",
                        "Ideia de esfera empresa exige uma conversa vinculada a uma área ativa.",
                    ));
                }
            }
            let categoria = validar_categoria_ideia(&p.categoria, Some(p.esfera))?;
            let icone = validar_icone_ideia(p.icone.as_deref().unwrap_or(ICONE_PADRAO_IDEIA))?;
            let titulo = validar_titulo_ideia(&p.titulo)?;
            let descricao = validar_descricao_ideia(&p.descricao, true)?;
            let incluido = validar_blocos_incluido(&p.incluido)?;
            let como_funciona = validar_como_funciona(&p.como_funciona, true)?;
            let corpo_prompt = validar_corpo_prompt(&p.corpo_prompt)?;
            let variaveis = validar_variaveis_prompt(&p.variaveis)?;
            let freq = validar_frequencia_sugerida(
                p.tipo,
                p.frequencia_sugerida.as_ref(),
                Some("America/Sao_Paulo"),
            )?;
            let requisitos = validar_requisitos_ideia(&p.requisitos)?;
            let motivo = validar_motivo_personalizacao(&p.motivo_personalizacao, true)?;
            let slug = match p.slug.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => validar_slug_prompt(s)?,
                None => derivar_slug_ideia(&titulo),
            };
            let slug_paleta = match p
                .slug_paleta
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(s) => Some(validar_slug_prompt(s)?),
                None => (p.tipo == TipoIdeia::Pedido).then(|| slug.clone()),
            };
            let incluido_json = serde_json::to_string(&incluido).map_err(|_| {
                ErroC5::interno("ideias.serializacao", "Falha ao serializar incluido.")
            })?;
            let variaveis_json = serde_json::to_string(&variaveis).map_err(|_| {
                ErroC5::interno("ideias.serializacao", "Falha ao serializar variaveis.")
            })?;
            let freq_json = match &freq {
                Some(f) => Some(serde_json::to_string(f).map_err(|_| {
                    ErroC5::interno("ideias.serializacao", "Falha ao serializar frequencia.")
                })?),
                None => None,
            };
            let requisitos_json = serde_json::to_string(&requisitos).map_err(|_| {
                ErroC5::interno("ideias.serializacao", "Falha ao serializar requisitos.")
            })?;

            validados.push(ItemValidadoMcp {
                slug,
                esfera: p.esfera,
                categoria,
                tipo: p.tipo,
                icone,
                titulo,
                descricao,
                incluido_json,
                como_funciona,
                corpo_prompt,
                variaveis_json,
                freq_json,
                requisitos_json,
                motivo,
                slug_paleta,
            });
        }

        let (rodada_id_final, total_na_rodada, linhas_criadas, duplicadas, papel_area) = tx_imediata!(
            &self.pool_nucleo,
            "propor_ideias_mcp",
            async |conn| {
                // Verifica conta não so_apps (fail-closed)
                let escopo_conta: Option<String> = sqlx::query_scalar(
                    "SELECT escopo_acesso FROM auth_contas WHERE pessoa = ?1 LIMIT 1",
                )
                .bind(&pessoa_ok)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("checar conta mcp ideias", e))?;
                if escopo_conta.as_deref() != Some("completo") {
                    return Err(ErroC5::proibido(
                        "acesso.somente_apps",
                        "Conta sem escopo completo não pode salvar ideias.",
                    ));
                }

                let papel = if tem_empresa {
                    let a = area_id_conversa.unwrap_or("");
                    let p = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, true).await?;
                    if !matches!(p, PapelArea::Administrador | PapelArea::Operador) {
                        return Err(ErroC5::proibido(
                            "ideias.somente_leitura",
                            "Apenas operadores ou administradores da área podem propor ideias de empresa.",
                        ));
                    }
                    Some(p)
                } else {
                    None
                };

                // Resolve ou cria rodada vinculada a esta conversa.
                let rodada_existente: Option<(String, i64, String)> = if let Some(rid) =
                    rodada_id_opt
                {
                    let row: Option<(String, i64, String, String)> = sqlx::query_as(
                        "SELECT id, total_propostas, estado, pessoa FROM ideias_rodadas WHERE id = ?1",
                    )
                    .bind(rid)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("ler rodada mcp", e))?;
                    let Some((id, tot, est, dono)) = row else {
                        return Err(ErroC5::nao_encontrado(
                            "ideias.rodada_nao_encontrada",
                            "Rodada de brainstorming não encontrada.",
                        ));
                    };
                    if !igualdade_tempo_constante(dono.as_bytes(), pessoa_ok.as_bytes()) {
                        return Err(ErroC5::nao_encontrado(
                            "ideias.rodada_nao_encontrada",
                            "Rodada de brainstorming não encontrada.",
                        ));
                    }
                    Some((id, tot, est))
                } else {
                    sqlx::query_as(
                        "SELECT id, total_propostas, estado FROM ideias_rodadas \
                          WHERE pessoa = ?1 AND conversa_id = ?2 \
                          ORDER BY criado_em DESC LIMIT 1",
                    )
                    .bind(&pessoa_ok)
                    .bind(conversa_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("buscar rodada da conversa", e))?
                };

                let (rodada_id, mut total_atual) = match rodada_existente {
                    Some((rid, tot, est)) => {
                        if est == "cancelada" {
                            return Err(ErroC5::conflito(
                                "ideias.rodada_cancelada",
                                "Esta rodada de brainstorming foi cancelada.",
                            ));
                        }
                        (rid, tot)
                    }
                    None => {
                        let novo_rid = format!(
                            "{PREFIXO_ID_RODADA_BRAINSTORMING}{}",
                            gerar_token_csprng_hex(BYTES_ID_IDEIA)?
                        );
                        let esf_rod = if tem_empresa
                            && validados.iter().any(|x| x.esfera == EsferaIdeia::Pessoal)
                        {
                            "ambas"
                        } else if tem_empresa {
                            "empresa"
                        } else {
                            "pessoal"
                        };
                        let ar_rod = if esf_rod == "pessoal" {
                            None
                        } else {
                            area_id_conversa
                        };
                        sqlx::query(
                            "INSERT INTO ideias_rodadas \
                             (id, esfera, area_id, pessoa, foco, conversa_id, sessao_id, estado, \
                              total_propostas, criado_em, atualizado_em) \
                             VALUES (?1, ?2, ?3, ?4, '', ?5, '', 'aberta', 0, ?6, ?6)",
                        )
                        .bind(&novo_rid)
                        .bind(esf_rod)
                        .bind(ar_rod)
                        .bind(&pessoa_ok)
                        .bind(conversa_id)
                        .bind(agora_s)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlx("criar rodada implicita mcp", e))?;
                        (novo_rid, 0)
                    }
                };

                // Coleta títulos existentes para deduplicação leve dentro do escopo.
                let existentes: Vec<(String, String)> = sqlx::query_as(
                    "SELECT esfera, lower(trim(titulo)) FROM ideias \
                      WHERE (esfera = 'pessoal' AND pessoa = ?1) \
                         OR (esfera = 'empresa' AND ?2 IS NOT NULL AND area_id = ?2)",
                )
                .bind(&pessoa_ok)
                .bind(area_id_conversa)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("ler titulos existentes", e))?;
                let mut vistos: HashSet<(String, String)> = existentes.into_iter().collect();

                // Checa teto acumulado de brainstorming disponíveis por escopo.
                let disp_pessoal: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM ideias \
                      WHERE origem = 'brainstorming' AND estado = 'disponivel' \
                        AND esfera = 'pessoal' AND pessoa = ?1",
                )
                .bind(&pessoa_ok)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("contar brainstorming pessoal", e))?;
                let disp_empresa: i64 = if let Some(a) = area_id_conversa {
                    sqlx::query_scalar(
                        "SELECT COUNT(*) FROM ideias \
                          WHERE origem = 'brainstorming' AND estado = 'disponivel' \
                            AND esfera = 'empresa' AND area_id = ?1",
                    )
                    .bind(a)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("contar brainstorming empresa", e))?
                } else {
                    0
                };
                let mut acum_pessoal = disp_pessoal;
                let mut acum_empresa = disp_empresa;
                let teto_escopo =
                    i64::try_from(MAX_IDEIAS_BRAINSTORMING_DISPONIVEIS_ESCOPO).unwrap_or(40);
                let teto_rodada = i64::try_from(MAX_PROPOSTAS_POR_RODADA).unwrap_or(24);

                let mut criadas_ids = Vec::new();
                let mut qtd_empresa_criadas = 0usize;
                let mut duplicadas = Vec::new();

                for item in validados {
                    let chave_dedup = (
                        item.esfera.como_str().to_owned(),
                        item.titulo.to_lowercase(),
                    );
                    if !vistos.insert(chave_dedup) {
                        duplicadas.push(item.titulo);
                        continue;
                    }
                    if total_atual >= teto_rodada {
                        return Err(ErroC5::muitas_requisicoes(
                            "ideias.teto_rodada_excedido",
                            "Limite máximo de propostas por rodada atingido.",
                        ));
                    }
                    match item.esfera {
                        EsferaIdeia::Pessoal => {
                            if acum_pessoal >= teto_escopo {
                                return Err(ErroC5::muitas_requisicoes(
                                    "ideias.teto_escopo_excedido",
                                    "Limite de 40 ideias disponíveis de brainstorming no escopo pessoal atingido; revise ou dispense ideias antigas.",
                                ));
                            }
                            acum_pessoal += 1;
                        }
                        EsferaIdeia::Empresa => {
                            if acum_empresa >= teto_escopo {
                                return Err(ErroC5::muitas_requisicoes(
                                    "ideias.teto_escopo_excedido",
                                    "Limite de 40 ideias disponíveis de brainstorming nesta área atingido; revise ou dispense ideias antigas.",
                                ));
                            }
                            acum_empresa += 1;
                        }
                    }

                    let id = format!(
                        "{PREFIXO_ID_IDEIA}{}",
                        gerar_token_csprng_hex(BYTES_ID_IDEIA)?
                    );
                    let etag = gerar_token_csprng_hex(16)?;
                    let (ar_col, pe_col) = match item.esfera {
                        EsferaIdeia::Empresa => (area_id_conversa, None),
                        EsferaIdeia::Pessoal => (None, Some(pessoa_ok.as_str())),
                    };
                    sqlx::query(
                        "INSERT INTO ideias \
                         (id, slug, esfera, origem, area_id, pessoa, rodada_id, categoria, tipo, icone, \
                          titulo, descricao, incluido_json, como_funciona, corpo_prompt, variaveis_json, \
                          frequencia_sugerida_json, requisitos_json, motivo_personalizacao, slug_paleta, \
                          estado, etag, criado_por, criado_em, atualizado_em) \
                         VALUES (?1, ?2, ?3, 'brainstorming', ?4, ?5, ?6, ?7, ?8, ?9, \
                                 ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, \
                                 'disponivel', ?20, ?21, ?22, ?22)",
                    )
                    .bind(&id)
                    .bind(&item.slug)
                    .bind(item.esfera.como_str())
                    .bind(ar_col)
                    .bind(pe_col)
                    .bind(&rodada_id)
                    .bind(&item.categoria)
                    .bind(item.tipo.como_str())
                    .bind(&item.icone)
                    .bind(&item.titulo)
                    .bind(&item.descricao)
                    .bind(&item.incluido_json)
                    .bind(&item.como_funciona)
                    .bind(&item.corpo_prompt)
                    .bind(&item.variaveis_json)
                    .bind(item.freq_json.as_deref())
                    .bind(&item.requisitos_json)
                    .bind(&item.motivo)
                    .bind(item.slug_paleta.as_deref())
                    .bind(&etag)
                    .bind(&pessoa_ok)
                    .bind(agora_s)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| mapear_erro_sqlx("inserir ideia mcp", e))?;
                    total_atual += 1;
                    if item.esfera == EsferaIdeia::Empresa {
                        qtd_empresa_criadas += 1;
                    }
                    criadas_ids.push(id);
                }

                sqlx::query(
                    "UPDATE ideias_rodadas \
                        SET total_propostas = ?1, estado = 'concluida', atualizado_em = ?2, \
                            conversa_id = COALESCE(conversa_id, ?3) \
                      WHERE id = ?4",
                )
                .bind(total_atual)
                .bind(agora_s)
                .bind(conversa_id)
                .bind(&rodada_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar contagem rodada", e))?;

                if !criadas_ids.is_empty() {
                    // A2: só associa `area_id` no outbox quando ao menos uma ideia `empresa` foi criada.
                    let area_outbox = if qtd_empresa_criadas > 0 {
                        area_id_conversa.unwrap_or("").to_owned()
                    } else {
                        String::new()
                    };
                    enfileirar_evento_outbox_na_tx(
                        conn,
                        &NovoEventoConsumoC5 {
                            sessao_id: String::new(),
                            no_id: String::new(),
                            area_id: area_outbox,
                            pessoa: pessoa_ok.clone(),
                            nome: "ideia.brainstorming".to_owned(),
                            hora: String::new(),
                            envelope: json!({
                                "acao": "propostas",
                                "rodada_id": rodada_id,
                                "qtd": criadas_ids.len(),
                                "qtd_empresa": qtd_empresa_criadas,
                                "ids": criadas_ids,
                            }),
                            criado_em: agora_s,
                        },
                    )
                    .await?;
                }

                let mut linhas_criadas = Vec::with_capacity(criadas_ids.len());
                for cid in &criadas_ids {
                    if let Some(l) = carregar_ideia_join_na_tx(conn, cid).await? {
                        linhas_criadas.push(l);
                    }
                }
                Ok((rodada_id, total_atual, linhas_criadas, duplicadas, papel))
            }
        )?;

        let reqs = self
            .avaliar_requisitos_ativos_ideias(
                &pessoa_ok,
                ctx.papel_conta.eh_administrador(),
                area_id_conversa,
            )
            .await?;
        let mut criadas = Vec::with_capacity(linhas_criadas.len());
        for l in linhas_criadas {
            criadas.push(montar_item_persistido(
                l,
                &pessoa_ok,
                papel_area,
                ctx.papel_conta.eh_administrador(),
                true,
                &reqs,
            )?);
        }

        self.auditar_ideia(
            "ideia.mcp.propor",
            &pessoa_ok,
            area_id_conversa.unwrap_or(""),
            &rodada_id_final,
            json!({
                "qtd_criadas": criadas.len(),
                "qtd_duplicadas": duplicadas.len(),
                "total_na_rodada": total_na_rodada,
                "conversa_id": conversa_id,
                "via": "mcp",
            }),
            agora_s,
        )
        .await?;

        Ok(ResultadoProporIdeiasMcp {
            rodada_id: rodada_id_final,
            total_na_rodada,
            criadas,
            duplicadas_ignoradas: duplicadas,
        })
    }

    /// Atualiza uma ideia gerada pelo agente via MCP (`orq_ideias(acao="atualizar")`).
    /// Restrito a ideias `origem = 'brainstorming'`, `estado = 'disponivel'` e pertencentes a
    /// uma rodada desta mesma `conversa_id` e titular.
    pub async fn atualizar_ideia_mcp(
        &self,
        ctx: &ContextoAutorizacaoC5,
        pessoa_atual: &str,
        conversa_id: i64,
        id: &str,
        pedido: &PedidoAtualizarIdeia,
        agora_s: i64,
    ) -> Result<ItemIdeia, ErroC5> {
        if eh_id_ideia_fabrica(id) {
            return Err(erro_fabrica_imutavel());
        }
        if !eh_id_ideia_persistida(id) {
            return Err(erro_ideia_nao_encontrada());
        }
        let pessoa_ok = validar_identificador_simples(pessoa_atual, "pessoa_atual", 128)?;
        let novo_etag = gerar_token_csprng_hex(16)?;

        let (linha, papel_area, area_aud) = tx_imediata!(
            &self.pool_nucleo,
            "atualizar_ideia_mcp",
            async |conn| {
                let Some(atual) = carregar_ideia_join_na_tx(conn, id).await? else {
                    return Err(erro_ideia_nao_encontrada());
                };
                // M5: valida posse/visibilidade ANTES de inspecionar origem/estado/rodada_id
                // para eliminar oráculo 403 vs 404 sobre ideias pessoais de terceiros ou outra área.
                let _papel_vis =
                    conferir_visibilidade_linha_na_tx(conn, ctx, &pessoa_ok, &atual, false).await?;

                if atual.origem != "brainstorming" || atual.estado != "disponivel" {
                    return Err(ErroC5::proibido(
                        "ideias.mcp_imutavel",
                        "O agente só pode refinar ideias de brainstorming ainda em estado disponivel.",
                    ));
                }
                let Some(ref rid) = atual.rodada_id else {
                    return Err(ErroC5::proibido(
                        "ideias.mcp_fora_conversa",
                        "Ideia não pertence a uma rodada desta conversa.",
                    ));
                };
                let rodada_ok: Option<(String, Option<i64>)> =
                    sqlx::query_as("SELECT pessoa, conversa_id FROM ideias_rodadas WHERE id = ?1")
                        .bind(rid)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| mapear_erro_sqlx("checar rodada atualizar mcp", e))?;
                let Some((dono_rod, conv_rod)) = rodada_ok else {
                    return Err(erro_ideia_nao_encontrada());
                };
                if !igualdade_tempo_constante(dono_rod.as_bytes(), pessoa_ok.as_bytes())
                    || conv_rod != Some(conversa_id)
                {
                    return Err(ErroC5::proibido(
                        "ideias.mcp_fora_conversa",
                        "O agente só pode atualizar ideias criadas nesta própria conversa/rodada.",
                    ));
                }

                let papel = if atual.esfera == "empresa" {
                    let a = atual.area_id.as_deref().unwrap_or("");
                    let p = verificar_acesso_area_na_tx(conn, ctx, &pessoa_ok, a, true).await?;
                    let mut ctx_real = ctx.clone();
                    ctx_real.papel_area = Some(p);
                    autorizar_mutacao_ideia(&ctx_real, EsferaIdeia::Empresa)?;
                    Some(p)
                } else {
                    None
                };

                let esfera = EsferaIdeia::de_str(&atual.esfera).unwrap_or(EsferaIdeia::Pessoal);
                let tipo_atual = TipoIdeia::de_str(&atual.tipo).unwrap_or(TipoIdeia::Pedido);
                let tipo_novo = pedido.tipo.unwrap_or(tipo_atual);
                let categoria = validar_categoria_ideia(
                    pedido.categoria.as_deref().unwrap_or(&atual.categoria),
                    Some(esfera),
                )?;
                let icone = validar_icone_ideia(pedido.icone.as_deref().unwrap_or(&atual.icone))?;
                let titulo =
                    validar_titulo_ideia(pedido.titulo.as_deref().unwrap_or(&atual.titulo))?;
                let descricao = validar_descricao_ideia(
                    pedido.descricao.as_deref().unwrap_or(&atual.descricao),
                    true,
                )?;
                let incluido_atual: Vec<BlocoIncluido> =
                    serde_json::from_str(&atual.incluido_json).unwrap_or_default();
                let incluido =
                    validar_blocos_incluido(pedido.incluido.as_deref().unwrap_or(&incluido_atual))?;
                let como_funciona = validar_como_funciona(
                    pedido
                        .como_funciona
                        .as_deref()
                        .unwrap_or(&atual.como_funciona),
                    true,
                )?;
                let corpo_prompt = validar_corpo_prompt(
                    pedido
                        .corpo_prompt
                        .as_deref()
                        .unwrap_or(&atual.corpo_prompt),
                )?;
                let vars_atual: Vec<String> =
                    serde_json::from_str(&atual.variaveis_json).unwrap_or_default();
                let variaveis =
                    validar_variaveis_prompt(pedido.variaveis.as_deref().unwrap_or(&vars_atual))?;
                let freq_atual: Option<FrequenciaSugerida> = atual
                    .frequencia_sugerida_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str(j).ok());
                let freq_cand = match &pedido.frequencia_sugerida {
                    Some(opt) => opt.as_ref(),
                    None => (tipo_novo != TipoIdeia::Pedido)
                        .then_some(freq_atual.as_ref())
                        .flatten(),
                };
                let freq =
                    validar_frequencia_sugerida(tipo_novo, freq_cand, Some("America/Sao_Paulo"))?;
                let reqs_atual: Vec<String> =
                    serde_json::from_str(&atual.requisitos_json).unwrap_or_default();
                let requisitos =
                    validar_requisitos_ideia(pedido.requisitos.as_deref().unwrap_or(&reqs_atual))?;
                let motivo = validar_motivo_personalizacao(
                    pedido
                        .motivo_personalizacao
                        .as_deref()
                        .unwrap_or(&atual.motivo_personalizacao),
                    true,
                )?;
                let slug_paleta = match &pedido.slug_paleta {
                    Some(Some(s)) if !s.is_empty() => Some(validar_slug_prompt(s)?),
                    Some(_) => None,
                    None => atual.slug_paleta.clone(),
                };

                let incluido_json = serde_json::to_string(&incluido).map_err(|_| {
                    ErroC5::interno("ideias.serializacao", "Falha ao serializar incluido.")
                })?;
                let variaveis_json = serde_json::to_string(&variaveis).map_err(|_| {
                    ErroC5::interno("ideias.serializacao", "Falha ao serializar variaveis.")
                })?;
                let freq_json = match &freq {
                    Some(f) => Some(serde_json::to_string(f).map_err(|_| {
                        ErroC5::interno("ideias.serializacao", "Falha ao serializar frequencia.")
                    })?),
                    None => None,
                };
                let requisitos_json = serde_json::to_string(&requisitos).map_err(|_| {
                    ErroC5::interno("ideias.serializacao", "Falha ao serializar requisitos.")
                })?;

                sqlx::query(
                    "UPDATE ideias \
                        SET categoria = ?1, tipo = ?2, icone = ?3, titulo = ?4, descricao = ?5, \
                            incluido_json = ?6, como_funciona = ?7, corpo_prompt = ?8, \
                            variaveis_json = ?9, frequencia_sugerida_json = ?10, \
                            requisitos_json = ?11, motivo_personalizacao = ?12, \
                            slug_paleta = ?13, etag = ?14, atualizado_em = ?15 \
                      WHERE id = ?16",
                )
                .bind(&categoria)
                .bind(tipo_novo.como_str())
                .bind(&icone)
                .bind(&titulo)
                .bind(&descricao)
                .bind(&incluido_json)
                .bind(&como_funciona)
                .bind(&corpo_prompt)
                .bind(&variaveis_json)
                .bind(freq_json.as_deref())
                .bind(&requisitos_json)
                .bind(&motivo)
                .bind(slug_paleta.as_deref())
                .bind(&novo_etag)
                .bind(agora_s)
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(|e| mapear_erro_sqlx("atualizar ideia mcp", e))?;

                let area_aud = atual.area_id.clone().unwrap_or_default();
                enfileirar_evento_outbox_na_tx(
                    conn,
                    &NovoEventoConsumoC5 {
                        sessao_id: String::new(),
                        no_id: String::new(),
                        area_id: area_aud.clone(),
                        pessoa: pessoa_ok.clone(),
                        nome: "ideia.alterada".to_owned(),
                        hora: String::new(),
                        envelope: json!({
                            "acao": "mcp_atualizar",
                            "id": id,
                            "esfera": atual.esfera,
                        }),
                        criado_em: agora_s,
                    },
                )
                .await?;
                let linha = carregar_ideia_join_na_tx(conn, id)
                    .await?
                    .ok_or_else(erro_ideia_nao_encontrada)?;
                Ok((linha, papel, area_aud))
            }
        )?;

        let reqs = self
            .avaliar_requisitos_ativos_ideias(
                &pessoa_ok,
                ctx.papel_conta.eh_administrador(),
                linha.area_id.as_deref(),
            )
            .await?;
        let item = montar_item_persistido(
            linha,
            &pessoa_ok,
            papel_area,
            ctx.papel_conta.eh_administrador(),
            true,
            &reqs,
        )?;
        self.auditar_ideia(
            "ideia.mcp.atualizar",
            &pessoa_ok,
            &area_aud,
            &item.id,
            json!({ "conversa_id": conversa_id, "esfera": item.esfera.como_str(), "via": "mcp" }),
            agora_s,
        )
        .await?;
        Ok(item)
    }

    async fn auditar_ideia(
        &self,
        acao: &str,
        pessoa: &str,
        area_id: &str,
        alvo: &str,
        detalhes: serde_json::Value,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        self.registrar_auditoria_c5(&EntradaAuditoriaC5 {
            categoria: CATEGORIA_AUDITORIA_CATALOGO.to_owned(),
            acao: acao.to_owned(),
            pessoa: pessoa.to_owned(),
            area_id: area_id.to_owned(),
            alvo: alvo.to_owned(),
            motivo: String::new(),
            resultado: "ok".to_owned(),
            detalhes,
            criado_em: agora_s,
        })
        .await
        .map(|_| ())
    }
}

#[allow(clippy::too_many_arguments)]
async fn criar_ou_reusar_prompt_para_ideia_na_tx(
    conn: &mut SqliteConnection,
    pessoa_ok: &str,
    esfera: EsferaIdeia,
    area_id: Option<&str>,
    slug_base: &str,
    titulo: &str,
    descricao: &str,
    corpo_prompt: &str,
    variaveis: &[String],
    agora_s: i64,
) -> Result<String, ErroC5> {
    // M3: ideia de `empresa` sempre cria/vincula prompt `equipe` da mesma `area_id`,
    // nunca prompt `pessoal` do instalador.
    let (escopo, area_col, pessoa_col) = match esfera {
        EsferaIdeia::Empresa => {
            let Some(a) = area_id.map(str::trim).filter(|s| !s.is_empty()) else {
                return Err(ErroC5::invalido(
                    "ideias.area_obrigatoria",
                    "Instalar ideia da empresa na paleta exige área válida.",
                ));
            };
            (EscopoPrompt::Equipe, Some(a), None)
        }
        EsferaIdeia::Pessoal => (EscopoPrompt::Pessoal, None, Some(pessoa_ok)),
    };
    let slug = validar_slug_prompt(slug_base).unwrap_or_else(|_| derivar_slug_ideia(titulo));
    let existente: Option<(String, i64)> = sqlx::query_as(
        "SELECT id, ligado FROM prompts_prontos \
          WHERE slug = ?1 AND escopo = ?2 \
            AND COALESCE(area_id, '') = COALESCE(?3, '') \
            AND COALESCE(pessoa, '') = COALESCE(?4, '') \
          LIMIT 1",
    )
    .bind(&slug)
    .bind(escopo.como_str())
    .bind(area_col)
    .bind(pessoa_col)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("checar prompt da ideia", e))?;
    if let Some((pid, ligado)) = existente {
        if ligado == 0 {
            let novo_etag = gerar_token_csprng_hex(16)?;
            sqlx::query(
                "UPDATE prompts_prontos SET ligado = 1, etag = ?1, atualizado_em = ?2 WHERE id = ?3",
            )
            .bind(&novo_etag)
            .bind(agora_s)
            .bind(&pid)
            .execute(&mut *conn)
            .await
            .map_err(|e| mapear_erro_sqlx("reativar prompt da ideia", e))?;
        }
        return Ok(pid);
    }

    let id = format!(
        "{PREFIXO_ID_PROMPT}{}",
        gerar_token_csprng_hex(BYTES_ID_PROMPT)?
    );
    let etag = gerar_token_csprng_hex(16)?;
    let nome_curto: String = titulo.chars().take(120).collect();
    let resumo_curto: String = descricao.chars().take(400).collect();
    let vars_json = serde_json::to_string(variaveis).unwrap_or_else(|_| "[]".to_owned());

    sqlx::query(
        "INSERT INTO prompts_prontos \
         (id, slug, escopo, origem, area_id, pessoa, categoria, nome, resumo, corpo, \
          variaveis_json, ligado, etag, criado_por, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'catalogo', ?4, ?5, 'essencial', ?6, ?7, ?8, ?9, 1, ?10, ?11, ?12, ?12)",
    )
    .bind(&id)
    .bind(&slug)
    .bind(escopo.como_str())
    .bind(area_col)
    .bind(pessoa_col)
    .bind(&nome_curto)
    .bind(&resumo_curto)
    .bind(corpo_prompt)
    .bind(&vars_json)
    .bind(&etag)
    .bind(pessoa_ok)
    .bind(agora_s)
    .execute(&mut *conn)
    .await
    .map_err(|e| mapear_erro_sqlx("inserir prompt da ideia", e))?;
    Ok(id)
}

fn classificar_requisito_por_texto(blob: &str, ativos: &mut HashSet<String>) {
    if blob.contains("email")
        || blob.contains("mail")
        || blob.contains("gmail")
        || blob.contains("smtp")
    {
        ativos.insert("email".to_owned());
    }
    if blob.contains("calend") || blob.contains("agenda") {
        ativos.insert("calendario".to_owned());
    }
    if blob.contains("crm")
        || blob.contains("hubspot")
        || blob.contains("pipedrive")
        || blob.contains("kommo")
    {
        ativos.insert("crm".to_owned());
    }
    if blob.contains("financ")
        || blob.contains("stripe")
        || blob.contains("banco")
        || blob.contains("asaas")
        || blob.contains("pagar")
        || blob.contains("caixa")
    {
        ativos.insert("financeiro".to_owned());
    }
    if blob.contains("whatsapp")
        || blob.contains("telegram")
        || blob.contains("slack")
        || blob.contains("mensag")
        || blob.contains("inbox")
    {
        ativos.insert("mensagens".to_owned());
    }
    if blob.contains("browser")
        || blob.contains("navegador")
        || blob.contains("obscura")
        || blob.contains("chrome")
    {
        ativos.insert("navegador".to_owned());
    }
    if blob.contains("drive") || blob.contains("arquiv") {
        ativos.insert("arquivos".to_owned());
    }
    if blob.contains("taref")
        || blob.contains("linear")
        || blob.contains("jira")
        || blob.contains("trello")
    {
        ativos.insert("tarefas".to_owned());
    }
}
