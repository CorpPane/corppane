//! Operador local, grupo agenda: `scripts aprovar` e `lote virar` (decisão do Leo na
//!  de 13/12/2026: "pode gerar o desafio N3 sozinho, script sem mudança + virar
//! lote").
//!
//! As duas ações usam o mesmo miolo das rotas (`POST /api/v1/agenda/{scripts,rotinas}/{id}/aprovar`
//! e `POST /api/v1/agenda/dono-lote`): a mesma ação e o mesmo `alvo` do Nível 3, a mesma função de
//! domínio. A diferença é só a prova: em vez da Passkey, o desafio `admin_nivel3` é criado e
//! consumido pelo C3 em nome da pessoa do operador (`c3_pessoas::prova_nivel3_operador_local`),
//! com a trilha `nivel3_confirmado` marcada `operador_local`.
//!
//! - `scripts aprovar --item <id> | --lote N`: só aprova script que não mudou desde a importação
//!   (`agenda_migracao_estado`): ainda pendente, sem edição depois de importado
//!   (`agenda_scripts.atualizado_em <= importado_em`); o C6 ainda recalcula o hash da
//!   especificação na transação e recusa se divergir do gravado. Qualquer outro é recusado com
//!   `script.mudou_desde_importacao` (o motivo vai em `detalhes`). `--ensaiar` lista item, slug e
//!   sha256 de cada um, com o que faria.
//! - `lote virar --lote N [--item <id>[,<id>…]]`: vira do motor antigo para o novo os itens do
//!   lote ainda no antigo, em blocos de até 200 (o teto da rota), cada bloco com a sua prova. Com
//!   `--item` (Leo), só os ids dados: id fora do lote ou que não está no antigo
//!   recusa tudo antes de qualquer prova; a prova cobre só esses ids.

use std::sync::Arc;

use nucleo_agenda::c6::execucao::{
    EstadoAprovacaoScript, validar_chave_env_nao_secreto, validar_env_nao_secreto,
};
use nucleo_agenda::c6::fontes_e_bastidores::{DonoMotor, FonteAgenda};
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{
    ItemAgendaRegistro, ItemImportadoC6, NovoScriptC6, ScriptAgendaRegistro,
};
use serde_json::{Value, json};

use crate::Srv;
use crate::api::ErroApi;
use crate::c6_agenda::{
    ACAO_APROVAR_ROTINA, ACAO_APROVAR_SCRIPT, ACAO_DONO_LOTE, ACAO_EDITAR_GATE_ROTINA,
    ACAO_EDITAR_SCRIPT, ACAO_TOKEN_ROTINA, DONO_LOTE_MAX_ITENS, aprovar_script_com_prova,
    aprovar_script_com_prova_preservando_pausa, conferir_virada, virar_lote_com_prova,
    visao_script_publica,
};
use crate::i2_comum::erro_c6;
use crate::nucleo::NucleoDominio;

/// Código de recusa de script que não está como foi importado.
pub const MUDOU_DESDE_IMPORTACAO: &str = "script.mudou_desde_importacao";

fn nucleo_de(srv: &Arc<Srv>) -> Result<Arc<NucleoDominio>, ErroApi> {
    srv.nucleo().cloned().ok_or_else(|| {
        ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
    })
}

fn lote_de(dados: &Value) -> Result<Option<i64>, ErroApi> {
    match dados.get("lote") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_i64()
                .or_else(|| v.as_str().and_then(|t| t.trim().parse::<i64>().ok()))
                .filter(|n| (0..=3).contains(n))
                .ok_or_else(|| ErroApi::invalido("--lote vai de 0 a 3."))?;
            Ok(Some(n))
        }
    }
}

/// A ação do Nível 3 que a rota usa para o tipo do item.
fn acao_aprovar(tipo: &str) -> Option<&'static str> {
    match tipo {
        "script" => Some(ACAO_APROVAR_SCRIPT),
        "rotina_agente" => Some(ACAO_APROVAR_ROTINA),
        _ => None,
    }
}

/// Por que o script não pode ser aprovado pelo operador (`None`: pode).
fn motivo_recusa(it: &ItemImportadoC6) -> Option<&'static str> {
    if acao_aprovar(&it.tipo).is_none() {
        return Some("tipo_sem_aprovacao_pelo_operador");
    }
    match (
        it.estado_aprovacao.as_deref(),
        &it.hash_exec_sha256,
        it.script_atualizado_em,
    ) {
        (None, _, _) => Some("sem_script"),
        (Some("aprovado"), _, _) => Some("ja_aprovado"),
        (Some(_), None, _) | (Some(_), _, None) => Some("sem_hash"),
        (Some(_), Some(_), Some(at)) if at > it.importado_em => {
            Some("editado_depois_da_importacao")
        }
        (Some("pendente_n3"), Some(_), Some(_)) => None,
        (Some(_), _, _) => Some("estado_inesperado"),
    }
}

fn linha(it: &ItemImportadoC6, motivo: Option<&str>) -> Value {
    json!({
        "item_id": it.item_id,
        "slug": it.slug,
        "tipo": it.tipo,
        "pessoa": it.pessoa,
        "lote": it.lote_virada,
        "sha256": it.hash_exec_sha256,
        "estado_aprovacao": it.estado_aprovacao,
        "aprovavel": motivo.is_none(),
        "motivo": motivo,
    })
}

fn erro_mudou(item: &str, motivo: &str) -> ErroApi {
    ErroApi::novo(
        409,
        MUDOU_DESDE_IMPORTACAO,
        "O script não está como foi importado; aprove pela tela, com a Passkey.",
        false,
    )
    .com_detalhes(json!({ "item_id": item, "motivo": motivo }))
}

/// `scripts aprovar --item <id> | --lote N [--ensaiar]`.
pub(crate) async fn scripts_aprovar(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let nucleo = nucleo_de(srv)?;
    let lote = lote_de(dados)?;
    let item = dados["item"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if lote.is_some() == item.is_some() {
        return Err(ErroApi::invalido(
            "Use --item <id> ou --lote N (um dos dois).",
        ));
    }
    let itens = nucleo
        .c6
        .listar_itens_importados(lote, item)
        .await
        .map_err(erro_c6)?;
    if let Some(id) = item {
        let Some(it) = itens.first() else {
            return Err(erro_mudou(id, "nao_importado"));
        };
        if let Some(m) = motivo_recusa(it)
            && !ensaiar
        {
            return Err(erro_mudou(id, m));
        }
    }
    let avaliados: Vec<(&ItemImportadoC6, Option<&'static str>)> =
        itens.iter().map(|it| (it, motivo_recusa(it))).collect();
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "itens": avaliados.iter().map(|(it, m)| linha(it, *m)).collect::<Vec<_>>(),
            "aprovaria": avaliados.iter().filter(|(_, m)| m.is_none()).count(),
        }));
    }
    let mut aprovados = Vec::new();
    let mut recusados = Vec::new();
    for (it, motivo) in avaliados {
        if let Some(m) = motivo {
            // No lote, o que já está aprovado ou não tem script não é recusa: só não entra.
            if !matches!(m, "ja_aprovado" | "sem_script") {
                recusados.push(json!({
                    "item_id": it.item_id,
                    "slug": it.slug,
                    "codigo": MUDOU_DESDE_IMPORTACAO,
                    "motivo": m,
                }));
            }
            continue;
        }
        let (Some(acao), Some(hash)) = (acao_aprovar(&it.tipo), it.hash_exec_sha256.as_deref())
        else {
            continue;
        };
        let hash = hash.to_ascii_lowercase();
        let alvo = json!({ "item_id": it.item_id, "hash_exec_sha256": hash });
        let resultado = async {
            let prova =
                crate::c3_pessoas::prova_nivel3_operador_local(srv, &nucleo, pessoa, acao, &alvo)
                    .await?;
            aprovar_script_com_prova(srv, &nucleo, &it.item_id, pessoa, &prova, &hash).await
        }
        .await;
        match resultado {
            Ok(script) => aprovados.push(json!({
                "item_id": it.item_id,
                "slug": it.slug,
                "sha256": hash,
                "script": visao_script_publica(&script),
            })),
            // Hash recalculado diferente do gravado: a especificação mudou por fora.
            Err(e) if e.codigo == "script.hash_divergente" => recusados.push(json!({
                "item_id": it.item_id,
                "slug": it.slug,
                "codigo": MUDOU_DESDE_IMPORTACAO,
                "motivo": "hash_divergente",
            })),
            Err(e) if item.is_some() => return Err(e),
            Err(e) => recusados.push(json!({
                "item_id": it.item_id,
                "slug": it.slug,
                "codigo": e.codigo,
                "motivo": e.mensagem,
            })),
        }
    }
    if let (Some(id), Some(r)) = (item, recusados.first()) {
        return Err(erro_mudou(id, r["motivo"].as_str().unwrap_or("")));
    }
    Ok(json!({ "ok": true, "aprovados": aprovados, "recusados": recusados }))
}

/// Código de recusa de nome de chave que não está no cofre do dono do script.
pub const CHAVE_AUSENTE_NO_COFRE: &str = "script.chave_ausente_no_cofre";
/// Teto de nomes em `--chaves`.
const MAX_CHAVES_SCRIPT: usize = 32;

/// `--chaves A,B`: nomes sem espaço, sem repetição, na ordem dada. Nome que o executor recusaria
/// (`validar_chave_env_nao_secreto`, prefixo `NUCLEO_`, `ORQ_RUNTIME`) é recusado aqui.
fn nomes_de_chaves(dados: &Value) -> Result<Vec<String>, ErroApi> {
    let bruto = dados["chaves"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ErroApi::invalido("--chaves NOME[,OUTRO] é obrigatório."))?;
    let mut nomes: Vec<String> = Vec::new();
    for n in bruto.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if validar_chave_env_nao_secreto(n).is_err()
            || n.starts_with("NUCLEO_")
            || n == "ORQ_RUNTIME"
        {
            return Err(ErroApi::invalido(&format!(
                "Nome de chave inválido ou reservado: {n}."
            )));
        }
        if !nomes.iter().any(|x| x == n) {
            nomes.push(n.to_owned());
        }
    }
    if nomes.is_empty() || nomes.len() > MAX_CHAVES_SCRIPT {
        return Err(ErroApi::invalido(&format!(
            "--chaves leva de 1 a {MAX_CHAVES_SCRIPT} nomes."
        )));
    }
    Ok(nomes)
}

/// Nomes de `nomes` que o executor **não** acharia no cofre de `dono` (mesma ordem de busca de
/// `C5::resolver_chave_por_nome`: pessoal do dono, restrito (administrador vê todos, os demais só
/// cofre com acesso) e time). Só confere a existência: o valor não é aberto aqui.
async fn chaves_ausentes(
    nucleo: &NucleoDominio,
    dono: &str,
    nomes: &[String],
) -> Result<Vec<String>, ErroApi> {
    let papel: Option<String> =
        sqlx::query_scalar("SELECT papel FROM auth_contas WHERE pessoa = ?1")
            .bind(dono)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("ler auth_contas: {e}")))?;
    let Some(papel) = papel else {
        return Ok(nomes.to_vec());
    };
    let admin = i64::from(papel == "administrador");
    let agora = crate::util::agora_unix();
    let mut ausentes = Vec::new();
    for nome in nomes {
        let achou: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM chaves_cofre k \
              WHERE k.nome = ?1 AND (k.expira_em IS NULL OR k.expira_em > ?3) \
                AND ( (k.escopo = 'pessoal' AND k.dono_ou_app_id = ?2) \
                   OR (k.escopo = 'time' AND k.dono_ou_app_id = '_') \
                   OR (k.escopo = 'restrito' AND (?4 = 1 OR EXISTS ( \
                          SELECT 1 FROM cofres_acessos a \
                           WHERE a.cofre_id = k.cofre_id AND a.pessoa = ?2))) ) \
              LIMIT 1",
        )
        .bind(nome)
        .bind(dono)
        .bind(agora)
        .bind(admin)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("ler chaves_cofre: {e}")))?;
        if achou.is_none() {
            ausentes.push(nome.clone());
        }
    }
    Ok(ausentes)
}

/// `scripts chaves --item <id> --chaves A[,B] [--ensaiar]`: grava `chaves_refs` do script
/// (o `c6_importar` traz `[]`, T6 §2.3) e reaprova pela regra da, sem Passkey: a edição
/// passa pela prova Nível 3 do operador sobre o mesmo `alvo` do `PATCH /agenda/scripts/{id}`
/// (`agenda.script.editar`), o C6 grava a proposta (zera o selo, recalcula o hash) e a aprovação
/// passa pela prova `agenda.script.aprovar` sobre `{ item_id, hash_exec_sha256 }`, selada como no
/// `scripts aprovar`. As duas ações já são da lista do Nível 3; a trilha fica em
/// `nivel3_confirmado` (`operador_local`), `script.aprovado` e `operador_local.acao`.
///
/// : rotina de agente com `gate_cmd` (a especificação mora na mesma `agenda_scripts`) segue
/// o mesmo caminho, com as ações da rotina: edição `agenda.rotina.gate.editar` e aprovação
/// `agenda.rotina.aprovar`, a mesma de `POST /agenda/rotinas/{id}/aprovar` e do `scripts aprovar`.
///
/// Recusas, sem gravar nada: item de outro tipo, rotina sem `gate_cmd`
/// (`rotina.sem_gate_cmd`), de outra pessoa, script sem especificação, ou nome fora do cofre do
/// dono (`script.chave_ausente_no_cofre`, com os nomes em `detalhes`). Repetir com as mesmas
/// chaves num item aprovado não grava de novo (`muda: false`).
pub(crate) async fn scripts_chaves(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let nucleo = nucleo_de(srv)?;
    let nomes = nomes_de_chaves(dados)?;
    let alvo = alvo_do_operador(&nucleo, pessoa, dados, "chaves").await?;
    let AlvoScript { item, atual, .. } = &alvo;
    let ausentes = chaves_ausentes(&nucleo, &item.pessoa, &nomes).await?;
    if !ausentes.is_empty() {
        return Err(ErroApi::novo(
            409,
            CHAVE_AUSENTE_NO_COFRE,
            "Há nome que não está no cofre do dono do item; nada foi gravado.",
            false,
        )
        .com_detalhes(json!({ "item_id": item.id, "ausentes": ausentes })));
    }
    let ja_feito =
        atual.chaves_refs == nomes && atual.estado_aprovacao == EstadoAprovacaoScript::Aprovado;
    if ensaiar || ja_feito {
        return Ok(json!({
            "ok": true,
            "ensaio": ensaiar,
            "item_id": item.id,
            "slug": item.slug,
            "tipo": item.tipo.as_str(),
            "chaves_antes": atual.chaves_refs,
            "chaves_depois": nomes,
            "estado_aprovacao": atual.estado_aprovacao.as_str(),
            "sha256": atual.hash_exec_sha256,
            "muda": !ja_feito,
        }));
    }
    let mut spec = alvo.spec_atual();
    spec.chaves_refs = nomes;
    let (hash, script) = regravar_e_reaprovar(srv, &nucleo, pessoa, &alvo, &spec).await?;
    Ok(json!({
        "ok": true,
        "item_id": item.id,
        "slug": item.slug,
        "tipo": item.tipo.as_str(),
        "chaves_antes": atual.chaves_refs,
        "chaves_depois": script.chaves_refs,
        "sha256_antes": atual.hash_exec_sha256,
        "sha256": hash,
        "muda": true,
        "script": visao_script_publica(&script),
    }))
}

/// Item do C6 com a especificação gravada e as ações do Nível 3 que a editam e aprovam.
struct AlvoScript {
    item: ItemAgendaRegistro,
    atual: ScriptAgendaRegistro,
    acao_editar: &'static str,
    acao_aprovacao: &'static str,
}

impl AlvoScript {
    /// A especificação gravada, como ponto de partida da edição.
    fn spec_atual(&self) -> NovoScriptC6 {
        let a = &self.atual;
        NovoScriptC6 {
            item_id: self.item.id.clone(),
            modo_exec: a.modo_exec,
            executavel: a.executavel.clone(),
            args: a.args.clone(),
            comando_shell: a.comando_shell.clone(),
            cwd_rel: a.cwd_rel.clone(),
            env_nao_secreto: a.env_nao_secreto.clone(),
            chaves_refs: a.chaves_refs.clone(),
            codigo_vazia: a.codigo_vazia,
        }
    }
}

/// `--item` de `scripts chaves|env`: script, ou rotina de agente com `gate_cmd`, da própria
/// pessoa do operador (as chaves saem do cofre do dono; o env segue a mesma regra), com a
/// especificação gravada. `oque` entra só no código e na mensagem da recusa de tipo.
async fn alvo_do_operador(
    nucleo: &NucleoDominio,
    pessoa: &str,
    dados: &Value,
    oque: &str,
) -> Result<AlvoScript, ErroApi> {
    let item_id = dados["item"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/item"))?;
    let item = nucleo
        .c6
        .obter_item(item_id)
        .await
        .map_err(erro_c6)?
        .ok_or_else(|| ErroApi::novo(404, "recurso.nao_encontrado", "Item inexistente.", false))?;
    let (acao_editar, acao_aprovacao) = match item.tipo {
        FonteAgenda::Script => (ACAO_EDITAR_SCRIPT, ACAO_APROVAR_SCRIPT),
        FonteAgenda::RotinaAgente => (ACAO_EDITAR_GATE_ROTINA, ACAO_APROVAR_ROTINA),
        _ => {
            return Err(ErroApi::novo(
                409,
                &format!("script.tipo_sem_{oque}_pelo_operador"),
                &format!("Só script ou rotina com gate_cmd recebe {oque} pelo operador."),
                false,
            ));
        }
    };
    if !item.pessoa.trim().eq_ignore_ascii_case(pessoa.trim()) {
        return Err(ErroApi::proibido(
            "O item é de outra pessoa; o operador só mexe em item da própria pessoa (as chaves saem do cofre do dono).",
        ));
    }
    let atual = nucleo
        .c6
        .obter_script(&item.id)
        .await
        .map_err(erro_c6)?
        .ok_or_else(|| {
            if item.tipo == FonteAgenda::RotinaAgente {
                ErroApi::novo(
                    409,
                    "rotina.sem_gate_cmd",
                    &format!("Rotina sem gate_cmd: não há comando que receba {oque}."),
                    false,
                )
            } else {
                ErroApi::novo(
                    409,
                    "script.sem_especificacao",
                    "Item sem script gravado.",
                    false,
                )
            }
        })?;
    Ok(AlvoScript {
        item,
        atual,
        acao_editar,
        acao_aprovacao,
    })
}

/// Grava `spec` e reaprova pela regra da casa, sem Passkey: a edição passa pela prova Nível 3
/// do operador sobre o mesmo `alvo` do `PATCH /agenda/scripts/{id}` (na rotina, a ação de edição
/// do gate), o C6 grava a proposta (zera o selo, recalcula o hash) e a aprovação passa pela prova
/// de aprovação sobre `{ item_id, hash_exec_sha256 }` preservando `agenda_itens.ligada` e
/// `suspensa_por` (editar `env`/`chaves` nunca religa item pausado). Devolve o hash novo e o
/// script aprovado.
async fn regravar_e_reaprovar(
    srv: &Arc<Srv>,
    nucleo: &Arc<NucleoDominio>,
    pessoa: &str,
    alvo: &AlvoScript,
    spec: &NovoScriptC6,
) -> Result<(String, ScriptAgendaRegistro), ErroApi> {
    let item = &alvo.item;
    let alvo_editar = json!({
        "item_id": item.id,
        "etag_base": item.etag,
        "script": {
            "modo_exec": spec.modo_exec.as_str(),
            "executavel": spec.executavel,
            "args": spec.args,
            "comando_shell": spec.comando_shell,
            "cwd_rel": spec.cwd_rel,
            "env_nao_secreto": spec.env_nao_secreto,
            "chaves_refs": spec.chaves_refs,
            "codigo_vazia": spec.codigo_vazia,
        },
    });
    crate::c3_pessoas::prova_nivel3_operador_local(
        srv,
        nucleo,
        pessoa,
        alvo.acao_editar,
        &alvo_editar,
    )
    .await?;
    let proposta = nucleo
        .c6
        .salvar_proposta_script(spec, crate::util::agora_unix())
        .await
        .map_err(erro_c6)?;
    let hash = proposta.hash_exec_sha256.to_ascii_lowercase();
    let alvo_aprovar = json!({ "item_id": item.id, "hash_exec_sha256": hash });
    let prova = crate::c3_pessoas::prova_nivel3_operador_local(
        srv,
        nucleo,
        pessoa,
        alvo.acao_aprovacao,
        &alvo_aprovar,
    )
    .await?;
    let script = aprovar_script_com_prova_preservando_pausa(
        srv, nucleo, &item.id, pessoa, &prova, &hash,
    )
    .await?;
    Ok((hash, script))
}

/// Código de recusa de variável que parece segredo (pelo nome ou pelo valor).
pub const ENV_PARECE_SEGREDO: &str = "script.env_parece_segredo";
/// Teto de entradas em `--env` e em `--remover` num pedido (o total do mapa segue o teto do C6,
/// `MAX_ENV_ENTRADAS`, conferido por `validar_env_nao_secreto` no mapa final).
const MAX_ENV_POR_PEDIDO: usize = 32;
/// Pedaços de nome que dizem segredo: esses vão por `scripts chaves`, do cofre.
const NOME_DE_SEGREDO: &[&str] = &[
    "TOKEN",
    "KEY",
    "SECRET",
    "SEGREDO",
    "PASS",
    "SENHA",
    "COOKIE",
    "AUTH",
    "CRED",
    "PRIVAT",
    "SESSION",
    "SESSAO",
    "BEARER",
    "JWT",
    "SIGNATURE",
    "ASSINATURA",
];

fn erro_parece_segredo(item: &str, chave: &str, pelo: &str) -> ErroApi {
    ErroApi::novo(
        409,
        ENV_PARECE_SEGREDO,
        &format!(
            "A variável {chave} parece segredo (pelo {pelo}); nada foi gravado. Guarde no cofre e use scripts chaves."
        ),
        false,
    )
    .com_detalhes(json!({ "item_id": item, "chave": chave, "pelo": pelo }))
}

/// Nome de variável que o executor aceitaria em `env_nao_secreto` (formato, protegidas,
/// `NUCLEO_*` e `ORQ_RUNTIME`). O motivo vai sem o valor.
fn nome_env_valido(n: &str) -> Result<(), ErroApi> {
    if let Err(e) = validar_chave_env_nao_secreto(n) {
        return Err(ErroApi::invalido(&e.mensagem));
    }
    if n == "ORQ_RUNTIME" {
        return Err(ErroApi::invalido(&format!(
            "Sobrescrita da variável protegida '{n}' é proibida."
        )));
    }
    Ok(())
}

/// `--env K=V[,K2=V2]`: a vírgula separa entradas só quando vem antes de `NOME=`; fora disso
/// ela é parte do valor (`LISTA=a,b,c` vale). Nome repetido é recusado.
fn entradas_env(bruto: &str) -> Result<Vec<(String, String)>, ErroApi> {
    let mut entradas: Vec<(String, String)> = Vec::new();
    for pedaco in bruto.split(',') {
        let par = pedaco.split_once('=').filter(|(k, _)| {
            !k.is_empty()
                && k.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        });
        if let Some((k, v)) = par {
            entradas.push((k.to_owned(), v.to_owned()));
            continue;
        }
        match entradas.last_mut() {
            Some((_, v)) => {
                v.push(',');
                v.push_str(pedaco);
            }
            None => {
                return Err(ErroApi::invalido(
                    "--env leva NOME=valor[,OUTRO=valor] (nome em ^[A-Z0-9_]{1,64}$).",
                ));
            }
        }
    }
    for (i, (k, _)) in entradas.iter().enumerate() {
        if entradas[..i].iter().any(|(x, _)| x == k) {
            return Err(ErroApi::invalido(&format!("--env repete {k}.")));
        }
    }
    Ok(entradas)
}

/// `scripts env --item <id> --env K=V[,K2=V2] [--remover K[,K2]] [--ensaiar]`: grava
/// `env_nao_secreto` do script (ou do `gate_cmd` da rotina) e reaprova pelo mesmo caminho do
/// `scripts chaves` (edição `agenda.script.editar` ou `agenda.rotina.gate.editar`, depois a
/// aprovação). Só valor que não é segredo: nome com cara de segredo (`TOKEN`, `KEY`, `SECRET`,
/// `PASS`, `SENHA`, `COOKIE`, `AUTH`, `CRED`…) ou valor que o redator do C6 mascara (PEM, URL com
/// credencial, Bearer, JWT, prefixo de chave conhecido) dá `409 script.env_parece_segredo`, sem
/// gravar e sem repetir o valor na resposta. `--env` sobrescreve o nome, `--remover` tira; o mapa
/// final passa por `validar_env_nao_secreto` (até 64 entradas, 8 KiB por valor, 64 KiB no total).
/// Repetir o mesmo mapa num item aprovado não grava de novo (`muda: false`).
pub(crate) async fn scripts_env(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let nucleo = nucleo_de(srv)?;
    let texto = |nome: &str| {
        dados[nome]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let novas = match texto("env") {
        Some(b) => entradas_env(b)?,
        None => Vec::new(),
    };
    let remover: Vec<String> = texto("remover")
        .map(|b| {
            b.split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if novas.is_empty() && remover.is_empty() {
        return Err(ErroApi::invalido(
            "Use --env NOME=valor[,OUTRO=valor] e/ou --remover NOME[,OUTRO].",
        ));
    }
    if novas.len() > MAX_ENV_POR_PEDIDO || remover.len() > MAX_ENV_POR_PEDIDO {
        return Err(ErroApi::invalido(&format!(
            "--env e --remover levam até {MAX_ENV_POR_PEDIDO} nomes cada."
        )));
    }
    let item_id = texto("item").unwrap_or("");
    for n in remover.iter().chain(novas.iter().map(|(k, _)| k)) {
        nome_env_valido(n)?;
    }
    for (k, _) in &novas {
        if remover.contains(k) {
            return Err(ErroApi::invalido(&format!(
                "{k} está em --env e em --remover."
            )));
        }
        if NOME_DE_SEGREDO.iter().any(|p| k.contains(p)) {
            return Err(erro_parece_segredo(item_id, k, "nome"));
        }
    }
    let redator = RedatorSegredos::novo();
    for (k, v) in &novas {
        if redator.redigir(v).segredos_redigidos_qtd > 0 {
            return Err(erro_parece_segredo(item_id, k, "valor"));
        }
    }
    let alvo = alvo_do_operador(&nucleo, pessoa, dados, "env").await?;
    let atual = &alvo.atual;
    let mut env = atual.env_nao_secreto.clone();
    for n in &remover {
        env.remove(n);
    }
    for (k, v) in novas {
        env.insert(k, v);
    }
    if let Err(e) = validar_env_nao_secreto(&env) {
        return Err(ErroApi::invalido(&e.mensagem));
    }
    let nomes = |m: &std::collections::BTreeMap<String, String>| -> Vec<String> {
        m.keys().cloned().collect()
    };
    let ja_feito =
        atual.env_nao_secreto == env && atual.estado_aprovacao == EstadoAprovacaoScript::Aprovado;
    let item = &alvo.item;
    if ensaiar || ja_feito {
        return Ok(json!({
            "ok": true,
            "ensaio": ensaiar,
            "item_id": item.id,
            "slug": item.slug,
            "tipo": item.tipo.as_str(),
            "env_antes": nomes(&atual.env_nao_secreto),
            "env_depois": nomes(&env),
            "estado_aprovacao": atual.estado_aprovacao.as_str(),
            "sha256": atual.hash_exec_sha256,
            "muda": !ja_feito,
        }));
    }
    let mut spec = alvo.spec_atual();
    spec.env_nao_secreto = env;
    let (hash, script) = regravar_e_reaprovar(srv, &nucleo, pessoa, &alvo, &spec).await?;
    Ok(json!({
        "ok": true,
        "item_id": item.id,
        "slug": item.slug,
        "tipo": item.tipo.as_str(),
        "env_antes": nomes(&atual.env_nao_secreto),
        "env_depois": nomes(&script.env_nao_secreto),
        "sha256_antes": atual.hash_exec_sha256,
        "sha256": hash,
        "muda": true,
        "script": visao_script_publica(&script),
    }))
}

/// `--item <id>[,<id>…]` do `lote virar`: ids sem repetição, na ordem dada; `None` sem
/// o campo. Campo presente sem nenhum id, ou id fora de `[A-Za-z0-9_-]{1,128}`, recusa.
fn itens_escolhidos(dados: &Value) -> Result<Option<Vec<String>>, ErroApi> {
    let bruto = match dados.get("item") {
        None | Some(Value::Null) => return Ok(None),
        Some(v) => v
            .as_str()
            .ok_or_else(|| ErroApi::invalido("--item leva ids separados por vírgula."))?,
    };
    let mut ids: Vec<String> = Vec::new();
    for id in bruto.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let valido = id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !valido {
            return Err(ErroApi::invalido(
                "--item leva ids de item da agenda separados por vírgula.",
            ));
        }
        if !ids.iter().any(|x| x == id) {
            ids.push(id.to_owned());
        }
    }
    if ids.is_empty() {
        return Err(ErroApi::invalido("--item sem nenhum id."));
    }
    Ok(Some(ids))
}

/// `lote virar --lote N [--item <id>[,<id>…]] [--ensaiar]`: do motor antigo para o novo.
pub(crate) async fn lote_virar(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let nucleo = nucleo_de(srv)?;
    let lote = lote_de(dados)?.ok_or_else(|| ErroApi::invalido("--lote N é obrigatório."))?;
    let escolhidos = itens_escolhidos(dados)?;
    let (de, para) = (DonoMotor::Antigo, DonoMotor::Novo);
    let itens = nucleo
        .c6
        .listar_itens_importados(Some(lote), None)
        .await
        .map_err(erro_c6)?;
    let mut no_antigo: Vec<&ItemImportadoC6> = itens
        .iter()
        .filter(|it| it.dono_motor == de.as_str())
        .collect();
    if let Some(ids) = &escolhidos {
        // Tudo ou nada: um id fora do lote, ou que não está no motor antigo, recusa o pedido
        // inteiro antes de qualquer prova (nada vira pela metade).
        let fora_do_lote: Vec<&str> = ids
            .iter()
            .filter(|id| !itens.iter().any(|it| &it.item_id == *id))
            .map(String::as_str)
            .collect();
        if !fora_do_lote.is_empty() {
            return Err(ErroApi::novo(
                400,
                "agenda.item_fora_do_lote",
                "Há --item que não é deste lote.",
                false,
            )
            .com_detalhes(json!({ "lote": lote, "item_ids": fora_do_lote })));
        }
        let fora_do_antigo: Vec<Value> = ids
            .iter()
            .filter(|id| !no_antigo.iter().any(|it| &it.item_id == *id))
            .map(|id| {
                let dono = itens
                    .iter()
                    .find(|it| &it.item_id == id)
                    .map(|it| it.dono_motor.as_str())
                    .unwrap_or_default();
                json!({ "item_id": id, "dono_motor": dono })
            })
            .collect();
        if !fora_do_antigo.is_empty() {
            return Err(ErroApi::novo(
                409,
                "agenda.item_fora_do_antigo",
                "Há --item que já não está no motor antigo.",
                false,
            )
            .com_detalhes(json!({ "lote": lote, "itens": fora_do_antigo })));
        }
        no_antigo.retain(|it| ids.contains(&it.item_id));
    }
    let pendentes: Vec<Value> = no_antigo
        .iter()
        .filter(|it| {
            it.estado_aprovacao
                .as_deref()
                .is_some_and(|e| e != "aprovado")
        })
        .map(|it| json!({ "item_id": it.item_id, "slug": it.slug, "sha256": it.hash_exec_sha256 }))
        .collect();
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "lote": lote,
            "de": de.as_str(),
            "para": para.as_str(),
            "itens": no_antigo
                .iter()
                .map(|it| json!({
                    "item_id": it.item_id,
                    "slug": it.slug,
                    "tipo": it.tipo,
                    "estado_aprovacao": it.estado_aprovacao,
                }))
                .collect::<Vec<_>>(),
            "ja_no_novo": itens.iter().filter(|it| it.dono_motor == para.as_str()).count(),
            "so_itens": escolhidos,
            "scripts_sem_aprovacao": pendentes,
            "agendador_ligado": srv.cfg.cadernos.c6_agenda.agendador_ligado,
        }));
    }
    conferir_virada(srv, de, para)?;
    if !pendentes.is_empty() {
        return Err(ErroApi::novo(
            409,
            "agenda.scripts_sem_aprovacao",
            "Há scripts do lote sem aprovação; rode `operar scripts aprovar --lote N` antes.",
            false,
        )
        .com_detalhes(json!({ "scripts_sem_aprovacao": pendentes })));
    }
    let mut ids: Vec<String> = no_antigo.iter().map(|it| it.item_id.clone()).collect();
    ids.sort();
    ids.dedup();
    let mut trocados = 0usize;
    for bloco in ids.chunks(DONO_LOTE_MAX_ITENS) {
        let alvo = json!({ "item_ids": bloco, "de": de.as_str(), "para": para.as_str() });
        crate::c3_pessoas::prova_nivel3_operador_local(srv, &nucleo, pessoa, ACAO_DONO_LOTE, &alvo)
            .await?;
        trocados += virar_lote_com_prova(&nucleo, bloco, de, para, pessoa).await?;
    }
    Ok(json!({
        "ok": true,
        "lote": lote,
        "de": de.as_str(),
        "para": para.as_str(),
        "so_itens": escolhidos,
        "trocados": trocados,
    }))
}

/// `rotina webhook --slug <slug>`: gera o token do gatilho externo da rotina pelo mesmo
/// miolo de `POST /api/v1/agenda/rotinas/{id}/token` (`C6Repositorio::rotacionar_token_rotina`,
/// Nível 3 `agenda.rotina.token` sobre `{ item_id }`, aqui gerado pelo operador local). Grava só
/// `webhook_hash` e `webhook_dica` em `rotinas_so`; o token claro sai **uma vez**, só nesta
/// resposta: não vai ao `registro`, à auditoria do C6 (que guarda só a dica de 4 caracteres),
/// ao log nem a `detalhes` de erro. Rodar de novo **gira** o token: o anterior deixa de valer na
/// mesma escrita. `--ensaiar` diz só se a rotina existe e se já tem webhook, sem gerar nada.
pub(crate) async fn rotina_webhook(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let nucleo = nucleo_de(srv)?;
    let slug = dados["slug"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/slug"))?;
    let item = nucleo
        .c6
        .obter_item_por_slug(pessoa, FonteAgenda::RotinaAgente, slug)
        .await
        .map_err(erro_c6)?;
    let Some((item_id, rotina_so_id)) = item.and_then(|i| i.rotina_so_id.map(|r| (i.id, r))) else {
        let so_antigo: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rotinas_so WHERE slug = ?1")
            .bind(slug)
            .fetch_one(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("ler rotinas_so: {e}")))?;
        if so_antigo > 0 {
            return Err(ErroApi::novo(
                409,
                "rotina.sem_item_c6",
                "A rotina ainda não tem item na agenda nova (C6); importe-a antes de gerar o webhook.",
                false,
            ));
        }
        return Err(ErroApi::novo(
            404,
            "rotina.nao_encontrada",
            "Rotina não encontrada para esta pessoa.",
            false,
        ));
    };
    if ensaiar {
        let tem: Option<i64> =
            sqlx::query_scalar("SELECT webhook_hash <> '' FROM rotinas_so WHERE id = ?1")
                .bind(rotina_so_id)
                .fetch_optional(srv.banco.pool_nucleo())
                .await
                .map_err(|e| ErroApi::interno(&format!("ler rotinas_so: {e}")))?;
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "slug": slug,
            "item_id": item_id,
            "rotina_so_id": rotina_so_id,
            "existe": true,
            "tem_webhook": tem.unwrap_or(0) != 0,
        }));
    }
    let alvo = json!({ "item_id": item_id });
    let prova = crate::c3_pessoas::prova_nivel3_operador_local(
        srv,
        &nucleo,
        pessoa,
        ACAO_TOKEN_ROTINA,
        &alvo,
    )
    .await?;
    let t = nucleo
        .c6
        .rotacionar_token_rotina(
            &item_id,
            pessoa,
            &prova.desafio_id,
            &prova.acao_hash,
            crate::nucleo::agora_ms() / 1000,
            &RedatorSegredos::novo(),
        )
        .await
        .map_err(erro_c6)?;
    crate::i2_manutencao::cutucar_dreno(srv);
    Ok(json!({
        "ok": true,
        "slug": slug,
        "item_id": t.item_id,
        "rotina_so_id": t.rotina_so_id,
        "token": t.token.as_str(),
        "dica": t.dica,
        "aviso": "Token mostrado só agora. Rodar de novo gera outro e invalida este.",
    }))
}

/// Teto de caracteres do prompt aceito por `rotinas_so::validar_campos_texto_rotina`.
const MAX_PROMPT_ROTINA_CHARS: usize = 15_000;

/// `rotina editar --slug <slug> [--modelo <modelo>] [--prompt-arquivo <caminho> | --prompt-stdin] [--ensaiar]`
/// (Onda 3B): edita **apenas** `modelo` e/ou `prompt` de uma rotina de modo `agente`
/// pelo miolo real do domínio (`ServicoRotinasSo::editar_com_origem`), sem SQL cru.
///
/// Nunca altera `comando`, `gate_cmd`, `cron`, `cwd` ou qualquer outro campo da rotina.
/// Mantém a coerência com o disparo C6 (`agenda_itens.rotina_so_id` lê `prompt` e `modelo` direto
/// de `rotinas_so` a cada disparo) e grava auditoria `rotina-editar` com `via = "operador_local"`.
pub(crate) async fn rotina_editar(
    srv: &Arc<Srv>,
    p: &crate::operador_local::PessoaOperador,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let Some(obj) = dados.as_object() else {
        return Err(ErroApi::invalido("Campo dados ausente."));
    };
    for chave in obj.keys() {
        if !matches!(chave.as_str(), "slug" | "modelo" | "prompt") {
            return Err(ErroApi::invalido(&format!(
                "rotina editar permite apenas slug, modelo e prompt; campo '{chave}' não é permitido."
            )));
        }
    }
    let slug = obj
        .get("slug")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/slug"))?;

    let modelo = match obj.get("modelo") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.trim().to_owned()),
        Some(_) => return Err(crate::agentes_contas::erro_campo_invalido("/modelo")),
    };
    let prompt = match obj.get("prompt") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let limpo = s.trim().to_owned();
            if limpo.is_empty() {
                return Err(ErroApi::invalido(
                    "O prompt não pode ser vazio em rotina de agente.",
                ));
            }
            if limpo.chars().count() > MAX_PROMPT_ROTINA_CHARS {
                return Err(ErroApi::invalido(&format!(
                    "Prompt da rotina excede {MAX_PROMPT_ROTINA_CHARS} caracteres."
                )));
            }
            Some(limpo)
        }
        Some(_) => return Err(crate::agentes_contas::erro_campo_invalido("/prompt")),
    };
    if modelo.is_none() && prompt.is_none() {
        return Err(ErroApi::invalido(
            "Informe --modelo e/ou --prompt-arquivo|--prompt-stdin.",
        ));
    }

    let (st, ch) = crate::operador_local::chamador_operador(srv, p)?;
    ch.exigir_tela_com_login("Editar rotina")?;

    let rotina = st
        .nucleo
        .rotinas_so
        .buscar_rotina_por_slug(&ch.email, slug)
        .await
        .map_err(crate::nucleo::recusa_para_erro)?
        .ok_or_else(|| {
            ErroApi::novo(
                404,
                "rotina.nao_encontrada",
                "Rotina não encontrada para esta pessoa.",
                false,
            )
        })?;
    crate::nucleo::rotas_api::autorizar_objeto(
        &st,
        &ch,
        crate::nucleo::rotas_api::ObjetoOrq::Rotina,
        rotina.id,
        true,
    )
    .await?;

    if rotina.modo != "agente" {
        return Err(ErroApi::novo(
            409,
            "rotina.modo_incompativel",
            "rotina editar (modelo/prompt) só se aplica a rotinas de modo 'agente'.",
            false,
        )
        .com_detalhes(json!({ "slug": rotina.slug, "modo": rotina.modo })));
    }

    let pessoa_agenda = ch.como_pessoa_agenda();
    if let Some(ref m) = modelo {
        st.nucleo
            .rotinas_so
            .conferir_modelo_rotina(&pessoa_agenda, m)
            .await
            .map_err(crate::nucleo::recusa_para_erro)?;
    }

    let modelo_depois = modelo.as_deref().unwrap_or(&rotina.modelo);
    let prompt_depois = prompt.as_deref().unwrap_or(&rotina.prompt);
    let modelo_mudou = modelo_depois != rotina.modelo;
    let prompt_mudou = prompt_depois != rotina.prompt;
    let muda = modelo_mudou || prompt_mudou;
    let soltaria_conversa = modelo_mudou && rotina.conversa_id.is_some();
    let sha_antes = crate::util::sha256_hex(rotina.prompt.as_bytes());
    let sha_depois = crate::util::sha256_hex(prompt_depois.as_bytes());

    let item_c6_id = st
        .nucleo
        .c6
        .obter_item_por_slug(&p.pessoa, FonteAgenda::RotinaAgente, slug)
        .await
        .map_err(erro_c6)?
        .filter(|i| i.rotina_so_id == Some(rotina.id))
        .map(|i| i.id);

    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "rotina": {
                "id": rotina.id,
                "slug": rotina.slug,
                "modo": rotina.modo,
            },
            "item_c6_id": item_c6_id,
            "modelo_antes": rotina.modelo,
            "modelo_depois": modelo_depois,
            "prompt_mudou": prompt_mudou,
            "prompt_sha256_antes": sha_antes,
            "prompt_sha256_depois": sha_depois,
            "prompt_bytes_depois": prompt_depois.len(),
            "soltaria_conversa": soltaria_conversa,
            "muda": muda,
        }));
    }

    let ent = nucleo_agenda::rotinas_so::EntradaEditarRotina {
        modelo: modelo.clone(),
        prompt: prompt.clone(),
        esperado_atualizado_em: Some(rotina.atualizado_em),
        ..Default::default()
    };
    let (soltou_conversa, pendencias) = st
        .nucleo
        .rotinas_so
        .editar_com_origem(
            &pessoa_agenda,
            rotina.id,
            &ent,
            crate::nucleo::agora_ms(),
            Some(crate::operador_local::ORIGEM),
        )
        .await
        .map_err(crate::nucleo::recusa_para_erro)?;

    Ok(json!({
        "ok": true,
        "rotina": {
            "id": rotina.id,
            "slug": rotina.slug,
        },
        "item_c6_id": item_c6_id,
        "modelo": modelo_depois,
        "prompt_sha256": sha_depois,
        "prompt_bytes": prompt_depois.len(),
        "soltou_conversa": soltou_conversa,
        "pendencias": pendencias,
        "muda": muda,
    }))
}
