#![forbid(unsafe_code)]
//! Ações de conta do operador local (`servico operar conta importar|adotar`,; Leo na:
//! "tira a Passkey também do importar; sobe e eu importo tudo sozinho").
//!
//! O soquete, a autorização (uid do serviço e pessoa administradora) e a auditoria geral ficam em
//! [`crate::operador_local`]. Aqui só o miolo de cada ação, pelas MESMAS funções das rotas
//! `POST /api/v1/config/agentes/contas/{importar,adotar}` (`agentes_rotas_extra`): apelido sem
//! e-mail, nó próprio ativo e conectado, `perfil.importar` / `perfil.conferir
//! {prova_isolamento:true}` / `perfil.gerir`, validador de identidade (`C10-16.6`, `C10-17.5`),
//! conta + perfil + auditoria de agentes (detalhe com `origem=operador_local`). Sem desafio: o
//! hash do resumo canônico e `desafio_id` nulo, como a criação de conta sem Passkey.
//!
//! `--ensaiar`:
//! - importar: importa no nó num perfil temporário (o nome que a conta teria), confere, aplica o
//!   validador de identidade e remove o perfil; nada no banco;
//! - adotar: confere o perfil no nó e aplica o validador de identidade; não chama `perfil.gerir`
//!   nem grava nada.
//!
//! Em nenhum ensaio o provedor é desligado no nó se o isolamento reprovar: só se relata.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::agentes_contas::AVISO_RISCO_TIME_VERSAO;
use crate::agentes_rotas_extra::{
    ModoImportacao, OrigemImportacao, PedidoAdocao, PedidoImportacao, conferir_no_adocao,
    conferir_no_importacao, conferir_perfil_e_limites_adocao, conferir_prova_provedor,
    conferir_risco_e_teto_importacao, efetivar_adocao, efetivar_importacao,
    efetivar_prova_provedor, remover_perfil_no_no,
};
use crate::api::ErroApi;
use crate::{Srv, comandos, util};

/// O aceite pelo operador é o `--risco-aceito`; a versão é a vigente do aviso.
fn risco(dados: &Value) -> Value {
    json!({
        "aceito": dados["risco_aceito"].as_bool().unwrap_or(false),
        "aviso_versao": AVISO_RISCO_TIME_VERSAO,
    })
}

fn modo(ensaiar: bool, resumo: &Value) -> ModoImportacao {
    if ensaiar {
        ModoImportacao::Ensaiar
    } else {
        ModoImportacao::Gravar {
            desafio_id: None,
            acao_hash: util::sha256_hex(resumo.to_string().as_bytes()),
        }
    }
}

/// `conta importar`: `provedor` (claude|antigravity), `no`, `caminho`, `apelido`, `escopo`,
/// `risco_aceito`. `pessoa` já foi conferida como administradora.
pub(crate) async fn conta_importar(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let provedor = dados["provedor"].as_str().unwrap_or("");
    if !matches!(provedor, "claude" | "antigravity") {
        return Err(crate::agentes_contas::erro_campo_invalido("/provedor"));
    }
    let pedido = PedidoImportacao::do_corpo(&json!({
        "provedor": provedor,
        "escopo_conta": dados["escopo"],
        "apelido": dados["apelido"],
        "no_id": dados["no"],
        "caminho": dados["caminho"],
        "risco": risco(dados),
    }))?;
    let teto_pessoal = conferir_no_importacao(srv, pessoa, &pedido).await?;
    conferir_risco_e_teto_importacao(srv, pessoa, &pedido, teto_pessoal).await?;
    if !srv.conectado(&pedido.no_id) {
        return Err(comandos::desconectado());
    }
    let m = modo(ensaiar, &pedido.resumo_canonico());
    efetivar_importacao(
        srv,
        pessoa,
        true,
        &pedido,
        m,
        OrigemImportacao::OperadorLocal,
    )
    .await
}

/// `conta adotar`: `no`, `perfil`, `apelido`, `escopo`, `risco_aceito`.
pub(crate) async fn conta_adotar(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let pedido = PedidoAdocao::do_corpo(&json!({
        "escopo_conta": dados["escopo"],
        "apelido": dados["apelido"],
        "no_id": dados["no"],
        "perfil": dados["perfil"],
        "risco": risco(dados),
    }))?;
    let no_reg = conferir_no_adocao(srv, pessoa, &pedido).await?;
    let provedor = conferir_perfil_e_limites_adocao(srv, pessoa, &pedido, &no_reg).await?;
    if !srv.conectado(&pedido.no_id) {
        return Err(comandos::desconectado());
    }
    let m = modo(ensaiar, &pedido.resumo_canonico(&provedor));
    efetivar_adocao(
        srv,
        pessoa,
        true,
        &pedido,
        &provedor,
        m,
        OrigemImportacao::OperadorLocal,
    )
    .await
}

/// `provedor provar --provedor <id> --no <no_id>`: a prova de isolamento do provedor no nó, pelo
/// mesmo miolo de `POST /api/v1/config/agentes/provedores/{provedor}/provar` (conferências, taxa
/// por nó, nó conectado, `perfil.conferir` com `prova_isolamento`). Sem reautenticação: é medição
/// e não mexe em credencial. Aprovada grava `prova_ok_em` como a rota; `--ensaiar` só mede.
pub(crate) async fn provedor_provar(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let provedor = dados["provedor"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/provedor"))?;
    let no_id = dados["no"]
        .as_str()
        .map(str::trim)
        .filter(|s| util::id_valido(s))
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/no"))?;
    conferir_prova_provedor(srv, pessoa, provedor, Some(no_id)).await?;
    if let Err(retry_s) = srv
        .agentes
        .contar_taxa_conferencia(&format!("prova:{provedor}"), no_id)
    {
        return Err(ErroApi::novo(
            429,
            "conta.conferencia_frequente",
            "Limite de provas por nó atingido; aguarde alguns minutos.",
            true,
        )
        .com_detalhes(json!({ "retry_after_s": retry_s })));
    }
    if !srv.conectado(no_id) {
        return Err(comandos::desconectado());
    }
    efetivar_prova_provedor(
        srv,
        pessoa,
        provedor,
        no_id,
        !ensaiar,
        OrigemImportacao::OperadorLocal,
    )
    .await
}

/// Prefixo do perfil que a importação cria no nó (`nome_perfil_para_conta`): `c10-ct_<id>`.
const PREFIXO_PERFIL_IMPORTACAO: &str = "c10-ct_";

/// `perfil remover --no <no_id> --perfil c10-ct_<id>`: tira do nó um perfil que a
/// importação deixou (ensaio ou falha que não limpou), sem mexer à mão nos dados do motor. Só
/// perfil de importação e órfão: nenhuma conta com esse id e nenhum vínculo do perfil no nó. O nó
/// tem de ser da pessoa e estar ativo. `--ensaiar` só confere. Auditado com origem operador_local.
pub(crate) async fn perfil_remover(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let no_id = dados["no"]
        .as_str()
        .map(str::trim)
        .filter(|s| util::id_valido(s))
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/no"))?;
    let perfil = dados["perfil"]
        .as_str()
        .map(str::trim)
        .filter(|s| {
            s.len() <= 128
                && s.strip_prefix(PREFIXO_PERFIL_IMPORTACAO)
                    .is_some_and(|resto| !resto.is_empty() && util::id_valido(resto))
        })
        .ok_or_else(|| {
            crate::agentes_contas::erro_com_detalhes(
                400,
                "contrato.campo_invalido",
                "Só perfil criado pela importação (c10-ct_<id>) sai por aqui.",
                false,
                json!({ "campo": "/perfil" }),
            )
        })?;
    let conta_id = &perfil["c10-".len()..];

    let no_reg = crate::agentes_contas::garantir_no_em_nos_usuarios_so(srv, no_id).await?;
    if no_reg.dono != pessoa {
        return Err(ErroApi::novo(
            403,
            "no.isolamento_usuario_so",
            "Só o dono do nó remove perfil dele.",
            false,
        ));
    }
    if no_reg.estado != "ativo" {
        return Err(ErroApi::novo(
            409,
            "no.revogado",
            "O nó está revogado.",
            false,
        ));
    }

    let pool = srv.banco.pool_nucleo();
    let conta: Option<String> =
        sqlx::query_scalar("SELECT estado_conta FROM agentes_contas WHERE conta_id = ?1")
            .bind(conta_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let vinculo: Option<String> = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_perfis WHERE no_id = ?1 AND perfil_nome = ?2",
    )
    .bind(no_id)
    .bind(perfil)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    if conta.is_some() || vinculo.is_some() {
        return Err(crate::agentes_contas::erro_com_detalhes(
            409,
            "perfil.nao_orfao",
            "Esse perfil é de uma conta cadastrada; remova a conta, não o perfil.",
            false,
            json!({ "conta_id": vinculo.as_deref().unwrap_or(conta_id) }),
        ));
    }
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "no_id": no_id,
            "perfil": perfil,
            "orfao": true,
        }));
    }
    if !srv.conectado(no_id) {
        return Err(comandos::desconectado());
    }
    let res = remover_perfil_no_no(srv, no_id, perfil).await;
    let (resultado, codigo) = match &res {
        Ok(()) => ("ok", ""),
        Err(m) => ("falhou", m.as_str()),
    };
    crate::agentes_contas::auditar_agentes(
        srv,
        pessoa,
        "pessoa",
        "perfil_removido",
        "",
        "",
        no_id,
        "",
        resultado,
        codigo,
        &format!("origem=operador_local perfil_orfao={perfil}"),
    )
    .await;
    match res {
        Ok(()) => Ok(json!({ "ok": true, "no_id": no_id, "perfil": perfil, "removido": true })),
        Err(motivo) => Err(crate::agentes_contas::erro_com_detalhes(
            502,
            "perfil.remocao_falhou",
            "O nó não removeu o perfil.",
            true,
            json!({ "perfil": perfil, "motivo": motivo }),
        )),
    }
}

/// Conta lida para `conta pausar|ligar|remover`, já conferida como a rota confere quem pede:
/// conta pessoal só da própria pessoa; do time, visível a ela (a pessoa do operador é sempre
/// administradora). Fora disso, `404` sem oráculo; a embutida `sem_conta` é recusada.
struct ContaOperador {
    conta_id: String,
    escopo: String,
    dono: Option<String>,
    provedor: String,
    ciclo: String,
    estado_tecnico: String,
    pausada: bool,
    etag: String,
}

async fn conta_para_operador(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
) -> Result<ContaOperador, ErroApi> {
    let conta_id = dados["conta"]
        .as_str()
        .map(str::trim)
        .filter(|s| util::id_valido(s))
        .ok_or_else(|| crate::agentes_contas::erro_campo_invalido("/conta"))?
        .to_owned();
    let pool = srv.banco.pool_nucleo();
    type Linha = (
        String,
        Option<String>,
        String,
        String,
        String,
        String,
        i64,
        String,
    );
    let linha: Option<Linha> = sqlx::query_as(
        "SELECT escopo_conta, dono_pessoa, provedor, tipo, ciclo, estado_tecnico, pausada, etag \
           FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let nao_achou = || {
        ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        )
    };
    let Some((escopo, dono, provedor, tipo, ciclo, estado_tecnico, pausada, etag)) = linha else {
        return Err(nao_achou());
    };
    let visivel = if escopo == "time" {
        crate::agentes_rotas::pessoa_ve_conta_time(pool, pessoa, &conta_id, true).await?
    } else {
        dono.as_deref() == Some(pessoa)
    };
    if !visivel {
        return Err(nao_achou());
    }
    if tipo == "sem_conta" {
        return Err(ErroApi::novo(
            422,
            "conta.sistema_protegida",
            "A conta embutida de uso sem conta não pode ser pausada nem removida.",
            false,
        ));
    }
    Ok(ContaOperador {
        conta_id,
        escopo,
        dono,
        provedor,
        ciclo,
        estado_tecnico,
        pausada: pausada == 1,
        etag,
    })
}

/// `conta pausar|ligar --conta <id>`: o mesmo miolo do `PATCH.../contas/{id}` com só
/// `{pausada}` (`agentes_rotas::efetivar_pausa_conta`), com o etag lido agora. Auditoria
/// `conta_pausada`/`conta_ativada` com origem operador_local. `--ensaiar` só confere.
pub(crate) async fn conta_pausar(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    pausar: bool,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let c = conta_para_operador(srv, pessoa, dados).await?;
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "conta_id": c.conta_id,
            "provedor": c.provedor,
            "escopo_conta": c.escopo,
            "pausada_agora": c.pausada,
            "pausada_depois": pausar,
            "ciclo": c.ciclo,
        }));
    }
    let conta = crate::agentes_rotas::efetivar_pausa_conta(
        srv,
        pessoa,
        true,
        &crate::agentes_rotas::ContaParaPausa {
            conta_id: &c.conta_id,
            provedor: &c.provedor,
            escopo: &c.escopo,
            dono: c.dono.as_deref(),
            ciclo: &c.ciclo,
            estado_tecnico: &c.estado_tecnico,
            etag_base: &c.etag,
        },
        pausar,
        OrigemImportacao::OperadorLocal,
    )
    .await?;
    Ok(json!({ "ok": true, "conta": conta }))
}

/// `conta remover --conta <id>`: o mesmo miolo do `DELETE.../contas/{id}`
/// (`agentes_rotas::efetivar_remocao_conta`: marca `removendo` e conclui quando não há turno),
/// sem reautenticação, com o etag lido agora. Antes de mexer, audita `conta_removida` com
/// detalhe `origem=operador_local remocao_pedida` (a lista de ações da tabela é fechada). `--ensaiar` só confere e conta os turnos em andamento.
pub(crate) async fn conta_remover(
    srv: &Arc<Srv>,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let c = conta_para_operador(srv, pessoa, dados).await?;
    if ensaiar {
        let turnos = crate::agentes_contas::contar_turnos_ativos_da_conta(srv, &c.conta_id).await?;
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "conta_id": c.conta_id,
            "provedor": c.provedor,
            "escopo_conta": c.escopo,
            "ciclo": c.ciclo,
            "turnos_em_andamento": turnos,
        }));
    }
    crate::agentes_contas::auditar_agentes(
        srv,
        pessoa,
        "pessoa",
        "conta_removida",
        &c.conta_id,
        &c.provedor,
        "",
        "",
        "ok",
        "",
        "origem=operador_local remocao_pedida",
    )
    .await;
    crate::agentes_rotas::efetivar_remocao_conta(
        srv,
        pessoa,
        &c.conta_id,
        &c.provedor,
        &c.escopo,
        c.dono.as_deref(),
        &c.ciclo,
        &c.etag,
    )
    .await
}
