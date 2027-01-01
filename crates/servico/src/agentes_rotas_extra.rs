#![forbid(unsafe_code)]
//! Rotas HTTP `/api/v1/config/agentes/*` (parte 2: importação de pasta, adoção de perfil local,
//! resolução de resíduos, prova e liberação de provedor no nó, regras, fila de contingência,
//! consumo agregado) e `/api/v1/sessoes/{sessao}/conta` (`CADERNO-10` v1.6 `C10-29`..`C10-32`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::agentes_catalogo::{CatalogoAgentes, provedor_valido};
use crate::agentes_contas::{
    AVISO_RISCO_TIME_VERSAO, AVISO_TROCA_AUTO_VERSAO, GuardaAberturaChaveEmVoo,
    ResultadoIsolamento, aplicar_resultado_conferencia_no_banco, assegurar_perfil_chave_api_no_no,
    assegurar_perfil_sem_conta_no_no, auditar_agentes, avaliar_isolamento_conferencia,
    classificar_origem_consumo, dia_utc_de_unix, emitir_evento_conta_alterada,
    emitir_evento_provedor, encaminhar_no, erro_campo_invalido, erro_com_detalhes,
    estado_provedor_no_no, exigir_pessoa_completa, exigir_prova_agentes,
    garantir_linhas_cota_da_conta, garantir_no_em_nos_usuarios_so, marcar_provedor_desligado_no_no,
    nome_perfil_para_conta, novo_etag, novo_id_c10, prazo_conferencia_no,
    prazo_conferencia_no_comando_s, recomputar_estado_conta, tentar_concluir_remocao_conta,
    traduzir_erro_sql, validar_campos_permitidos,
};
use crate::agentes_rotas::{
    checar_idempotencia, erro_429_retry, json_resp, ler_corpo_json, montar_conta_json,
    montar_fila_json, param_query, pessoa_ve_conta_time, prova_opcional_criacao_conta,
    salvar_idempotencia,
};
use crate::agentes_url::{apelido_valido, impressao_identidade, mascarar_identificacao};
use crate::api::{self, ErroApi, R};
use crate::banco::{self, SESSOES};
use crate::comandos;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

// =========================================================================
// Helpers locais de identidade/C10-17.5 e limpeza de conta pendente
// =========================================================================

/// Identidade extraída de `perfil.conferir`, separando estritamente os dois domínios HMAC (`C1-R2`):
/// - `impressao_servidor`: HMAC com a chave do servidor (`srv.agentes.chave_identidade()`) a partir
///   de `res["rotulo"]`, gravado exclusivamente em `agentes_contas.impressao_identidade`;
/// - `impressao_local`: HMAC local calculado pelo nó (`m.chave_resumo`) recebido em `res["impressao"]`,
///   gravado exclusivamente em `agentes_contas_perfis.impressao_local` (comparável apenas no mesmo `no_id`).
struct IdentidadeConferencia {
    impressao_servidor: Option<String>,
    mascarada: String,
    impressao_local: Option<String>,
}

fn extrair_identidade_de_conferencia(
    srv: &Srv,
    provedor: &str,
    res: &Value,
) -> IdentidadeConferencia {
    let rotulo_opt = res["rotulo"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (impressao_servidor, mascarada) = match rotulo_opt {
        Some(rot) => (
            Some(impressao_identidade(
                srv.agentes.chave_identidade(),
                provedor,
                rot,
            )),
            mascarar_identificacao(rot),
        ),
        None => (None, String::new()),
    };
    let impressao_local = res["impressao"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);
    IdentidadeConferencia {
        impressao_servidor,
        mascarada,
        impressao_local,
    }
}

async fn limpar_conta_conectando(pool: &SqlitePool, conta_id: &str) {
    let _ = sqlx::query("DELETE FROM agentes_contas_perfis WHERE conta_id = ?1")
        .bind(conta_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("UPDATE agentes_contas SET ciclo = 'removendo' WHERE conta_id = ?1 AND ciclo = 'conectando'")
        .bind(conta_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM agentes_contas WHERE conta_id = ?1 AND ciclo = 'removendo'")
        .bind(conta_id)
        .execute(pool)
        .await;
}

/// Confere regras de identidade única (`C10-16.6`) e bloqueio de identidade desconhecida
/// (`C10-17.5`, `TC10-09`) para `importar` e `adotar`.
async fn validar_identidade_importacao_ou_adocao(
    pool: &SqlitePool,
    provedor: &str,
    escopo_conta: &str,
    dono_pessoa: Option<&str>,
    conta_id_nova: &str,
    impressao_opt: Option<&str>,
) -> Result<(), ErroApi> {
    if let Some(imp) = impressao_opt {
        let conflito: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT escopo_conta, dono_pessoa FROM agentes_contas \
              WHERE provedor = ?1 AND impressao_identidade = ?2 AND conta_id != ?3 \
              LIMIT 1",
        )
        .bind(provedor)
        .bind(imp)
        .bind(conta_id_nova)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        if let Some((esc_ex, dono_ex)) = conflito {
            if esc_ex == escopo_conta && dono_ex.as_deref() == dono_pessoa {
                return Err(ErroApi::novo(
                    409,
                    "conta.ja_conectada",
                    "Esta conta já está conectada neste escopo e provedor.",
                    false,
                ));
            }
            return Err(ErroApi::novo(
                409,
                "conta.identidade_em_outro_escopo",
                "Esta identidade já está cadastrada em outro escopo deste provedor.",
                false,
            ));
        }
        // C10-17.5 / trg_ag_perfis_identidade_desconhecida: conta pessoal importada/adotada
        // também não pode coexistir com conta do time (não-chave_api) sem impressão conhecida.
        if escopo_conta == "pessoal" {
            let time_sem_imp: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM agentes_contas \
                  WHERE provedor = ?1 AND escopo_conta = 'time' \
                    AND tipo NOT IN ('sem_conta', 'chave_api') \
                    AND impressao_identidade IS NULL \
                  LIMIT 1",
            )
            .bind(provedor)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
            if time_sem_imp.is_some() {
                return Err(erro_com_detalhes(
                    422,
                    "perfil.importacao_recusada",
                    "Há conta do time sem identidade conhecida neste provedor; use o login oficial para conta pessoal.",
                    false,
                    json!({ "motivo": "identidade_desconhecida", "saida": "conectar" }),
                ));
            }
        }
        return Ok(());
    }

    // A6 (revisão R1) / C10-17.5 / trg_ag_perfis_identidade_desconhecida:
    // - conta do time sem identidade é PERMITIDA quando o provedor declara `identidade_conhecida = false`
    //   (ex.: Antigravity em `dados/agentes.toml:449`); só recusa conta do time sem identidade se o
    //   provedor declara `identidade_conhecida = true`.
    // - conta pessoal sem identidade é recusada se existir QUALQUER conta do time (exceto `sem_conta`)
    //   do mesmo provedor (`TC10-09`).
    if escopo_conta == "time" {
        let provedor_conhece_identidade = CatalogoAgentes::global()
            .entrada(provedor)
            .is_none_or(|e| e.capacidades.identidade_conhecida);
        if provedor_conhece_identidade {
            return Err(erro_com_detalhes(
                422,
                "perfil.importacao_recusada",
                "Conta do time exige identidade conhecida na conferência; use o login oficial.",
                false,
                json!({ "motivo": "identidade_desconhecida", "saida": "conectar" }),
            ));
        }
        return Ok(());
    }

    let existe_time: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM agentes_contas \
          WHERE provedor = ?1 AND escopo_conta = 'time' AND tipo != 'sem_conta' \
            AND conta_id != ?2 \
          LIMIT 1",
    )
    .bind(provedor)
    .bind(conta_id_nova)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if existe_time.is_some() {
        return Err(erro_com_detalhes(
            422,
            "perfil.importacao_recusada",
            "Identidade desconhecida não pode ser importada ou adotada com conta do time registrada neste provedor.",
            false,
            json!({ "motivo": "identidade_desconhecida", "saida": "conectar" }),
        ));
    }
    Ok(())
}

fn caminho_absoluto_valido(caminho: &str) -> bool {
    if caminho.is_empty() || caminho.len() > 4096 || caminho.contains('\0') {
        return false;
    }
    if caminho.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return false;
    }
    let b = caminho.as_bytes();
    caminho.starts_with('/')
        || caminho.starts_with("\\\\")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'\\' | b'/'))
}

// =========================================================================
// 18. POST /api/v1/config/agentes/contas/importar
// =========================================================================

/// Pedido de importação de pasta (`C10-29`), já validado campo a campo. É o mesmo para a rota
/// (`POST.../contas/importar`) e para o subcomando local `servico agentes importar`.
#[derive(Debug, Clone)]
pub(crate) struct PedidoImportacao {
    pub provedor: String,
    pub escopo_conta: String,
    pub apelido: String,
    pub no_id: String,
    pub caminho: String,
    /// `risco.aceito` (só vale na conta do time).
    pub risco_aceito: bool,
    /// `risco.aviso_versao` como veio.
    pub risco_versao: String,
}

impl PedidoImportacao {
    /// Valida os campos do corpo da rota (ou do pedido do soquete local, no mesmo formato).
    pub(crate) fn do_corpo(d: &Value) -> Result<PedidoImportacao, ErroApi> {
        let provedor = d["provedor"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| erro_campo_invalido("/provedor"))?;
        let escopo_conta = d["escopo_conta"]
            .as_str()
            .filter(|s| matches!(*s, "pessoal" | "time"))
            .ok_or_else(|| erro_campo_invalido("/escopo_conta"))?;
        let apelido = d["apelido"]
            .as_str()
            .map(str::trim)
            .filter(|s| apelido_valido(s))
            .ok_or_else(|| erro_campo_invalido("/apelido"))?;
        let no_id = d["no_id"]
            .as_str()
            .filter(|s| util::id_valido(s))
            .ok_or_else(|| erro_campo_invalido("/no_id"))?;
        let caminho = d["caminho"]
            .as_str()
            .filter(|s| caminho_absoluto_valido(s))
            .ok_or_else(|| erro_campo_invalido("/caminho"))?;
        let r_obj = d.get("risco").and_then(Value::as_object);
        Ok(PedidoImportacao {
            provedor: provedor.to_owned(),
            escopo_conta: escopo_conta.to_owned(),
            apelido: apelido.to_owned(),
            no_id: no_id.to_owned(),
            caminho: caminho.to_owned(),
            risco_aceito: r_obj
                .and_then(|o| o.get("aceito"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            risco_versao: r_obj
                .and_then(|o| o.get("aviso_versao"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
    }

    fn eh_time(&self) -> bool {
        self.escopo_conta == "time"
    }

    /// Versão do aviso de risco que vai ao resumo e à conta: a aceita no time, vazia na pessoal.
    fn risco_versao_efetiva(&self) -> &str {
        if self.eh_time() {
            &self.risco_versao
        } else {
            ""
        }
    }

    /// M7 + X3: resumo canônico Nível 3 que amarra `caminho` e `risco_aviso_versao` (só o hash
    /// SHA-256 é armazenado).
    pub(crate) fn resumo_canonico(&self) -> Value {
        json!({
            "provedor": self.provedor,
            "escopo_conta": self.escopo_conta,
            "no_id": self.no_id,
            "caminho": self.caminho,
            "risco_aviso_versao": self.risco_versao_efetiva(),
        })
    }
}

/// Como a importação termina: gravando (com a prova usada, `desafio_id` nulo quando a sessão
/// bastou) ou só ensaiando (: importa no nó num perfil temporário, confere, aplica o
/// validador de identidade e remove o perfil; não grava nada no banco).
pub(crate) enum ModoImportacao {
    Gravar {
        desafio_id: Option<String>,
        acao_hash: String,
    },
    Ensaiar,
}

/// De onde veio o pedido: a tela (rota HTTP) ou o subcomando local pelo soquete do serviço.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OrigemImportacao {
    Rota,
    OperadorLocal,
}

impl OrigemImportacao {
    pub(crate) fn detalhe(self, texto: &str) -> String {
        match self {
            OrigemImportacao::Rota => texto.to_owned(),
            OrigemImportacao::OperadorLocal => format!("origem=operador_local {texto}"),
        }
    }
}

/// Parte 1 (antes da idempotência): provedor ligado e aceito no nó, nó próprio e ativo. Devolve
/// o teto de contas pessoais do provedor.
pub(crate) async fn conferir_no_importacao(
    srv: &Srv,
    pessoa: &str,
    p: &PedidoImportacao,
) -> Result<usize, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let (prov_desl, prova_ok_no, mot_desl) =
        estado_provedor_no_no(pool, &p.no_id, &p.provedor).await?;
    if prov_desl {
        return Err(erro_com_detalhes(
            409,
            "provedor.desligado_no_no",
            "Este provedor está desligado neste nó.",
            false,
            json!({ "motivo": mot_desl.unwrap_or_else(|| "isolamento_reprovado".to_owned()) }),
        ));
    }
    let entrada = match CatalogoAgentes::global().conferir_provedor_e_tipo(
        &p.provedor,
        "login_assinatura",
        prova_ok_no,
    ) {
        Ok(e) => e,
        Err((cod, mot, msg)) => {
            return Err(erro_com_detalhes(
                422,
                cod,
                msg,
                false,
                json!({ "motivo": mot }),
            ));
        }
    };
    let teto_pessoal = entrada.teto_pessoais(srv.cfg.limites.contas_pessoais_por_provedor);

    let no_reg = garantir_no_em_nos_usuarios_so(srv, &p.no_id).await?;
    if no_reg.dono != pessoa {
        return Err(ErroApi::novo(
            403,
            "no.isolamento_usuario_so",
            "Só é possível importar pasta no próprio nó.",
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
    Ok(teto_pessoal)
}

/// Parte 2 (depois da idempotência): aceite do aviso de risco na conta do time e tetos.
pub(crate) async fn conferir_risco_e_teto_importacao(
    srv: &Srv,
    pessoa: &str,
    p: &PedidoImportacao,
    teto_pessoal: usize,
) -> Result<(), ErroApi> {
    let pool = srv.banco.pool_nucleo();
    if p.eh_time() {
        if !p.risco_aceito || p.risco_versao != AVISO_RISCO_TIME_VERSAO {
            return Err(ErroApi::novo(
                422,
                "conta.risco_nao_aceito",
                "Conta compartilhada do time exige aceite expresso do aviso de risco.",
                false,
            ));
        }
        let qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agentes_contas \
              WHERE escopo_conta = 'time' AND tipo != 'sem_conta' AND provedor = ?1 AND ciclo != 'removendo'",
        )
        .bind(&p.provedor)
        .fetch_one(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if qtd as usize >= srv.cfg.limites.contas_time_por_provedor {
            return Err(ErroApi::novo(
                422,
                "conta.teto_time",
                "Limite de contas do time deste provedor atingido.",
                false,
            ));
        }
    } else {
        let qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agentes_contas \
              WHERE escopo_conta = 'pessoal' AND dono_pessoa = ?1 AND provedor = ?2 AND ciclo != 'removendo'",
        )
        .bind(pessoa)
        .bind(&p.provedor)
        .fetch_one(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if qtd as usize >= teto_pessoal {
            return Err(ErroApi::novo(
                422,
                "conta.teto_pessoal",
                "Limite de contas pessoais deste provedor atingido.",
                false,
            ));
        }
    }
    Ok(())
}

/// Esperas entre as tentativas de tirar um perfil do nó: o agente que a conferência subiu
/// pode ainda estar saindo e segurando o perfil (manutenção, partida em voo, pasta mudando).
const ESPERAS_REMOCAO_PERFIL_S: [u64; 3] = [1, 3, 6];

/// Tira o perfil do nó, com até 4 tentativas. `Ok` também quando o nó diz que ele já não existe.
/// Em erro, devolve o motivo (código do nó, `no.tempo_esgotado` ou o da conexão) para quem chama
/// falhar alto ou auditar; nunca engole a falha.
pub(crate) async fn remover_perfil_no_no(
    srv: &Arc<Srv>,
    no_id: &str,
    perfil_nome: &str,
) -> Result<(), String> {
    let mut motivo = String::new();
    for espera in std::iter::once(0).chain(ESPERAS_REMOCAO_PERFIL_S) {
        if espera > 0 {
            tokio::time::sleep(Duration::from_secs(espera)).await;
        }
        motivo = match encaminhar_no(
            srv,
            no_id,
            "perfil.remover",
            json!({ "perfil": perfil_nome }),
            Duration::from_secs(15),
        )
        .await
        {
            Ok(comandos::Resultado::Resposta(v)) if v["ok"] == true => return Ok(()),
            Ok(comandos::Resultado::Resposta(v)) => v["erro"]["codigo"]
                .as_str()
                .unwrap_or("no.erro_desconhecido")
                .to_owned(),
            Ok(comandos::Resultado::EmAndamento { .. }) => "no.tempo_esgotado".to_owned(),
            Err(e) => e.codigo,
        };
    }
    Err(motivo)
}

/// Limpeza de perfil temporário num caminho que já vai falhar: tenta tirar e, se não der, deixa
/// rastro na auditoria (o erro original da importação segue sendo o que volta).
async fn limpar_perfil_temporario(
    srv: &Arc<Srv>,
    pessoa: &str,
    provedor: &str,
    no_id: &str,
    perfil_nome: &str,
    origem: OrigemImportacao,
) {
    if let Err(motivo) = remover_perfil_no_no(srv, no_id, perfil_nome).await {
        auditar_agentes(
            srv,
            pessoa,
            "pessoa",
            "perfil_removido",
            "",
            provedor,
            no_id,
            "",
            "falhou",
            &motivo,
            &origem.detalhe(&format!("perfil_temporario={perfil_nome}")),
        )
        .await;
    }
}

/// Parte 3: importa no nó, confere (com prova de isolamento), aplica o validador de identidade
/// (`C10-16.6`, `C10-17.5`) e grava conta + perfil + auditoria. A mesma para a rota e para o
/// subcomando local; quem chama já passou pelas partes 1 e 2, pela conferência de nó conectado e
/// pela prova (ou pelas travas sem desafio). Em `Ensaiar`, nada vai ao banco.
pub(crate) async fn efetivar_importacao(
    srv: &Arc<Srv>,
    pessoa: &str,
    admin: bool,
    p: &PedidoImportacao,
    modo: ModoImportacao,
    origem: OrigemImportacao,
) -> Result<Value, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let provedor = p.provedor.as_str();
    let no_id = p.no_id.as_str();
    let escopo_conta = p.escopo_conta.as_str();
    let eh_time = p.eh_time();
    let ensaio = matches!(modo, ModoImportacao::Ensaiar);

    let conta_id = novo_id_c10("ct")?;
    let perfil_nome = nome_perfil_para_conta(&conta_id);
    let etag = novo_etag()?;
    let agora = util::agora_unix();
    let dono_opt = if eh_time { None } else { Some(pessoa) };
    let quem_usa = if eh_time { "lista" } else { "dono" };
    let (risco_por, risco_em) = if eh_time {
        (Some(pessoa), Some(agora))
    } else {
        (None, None)
    };

    if let ModoImportacao::Gravar {
        desafio_id,
        acao_hash,
    } = &modo
    {
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              criada_por, desafio_tipo, desafio_hash, desafio_id, etag, criada_em, atualizada_em) \
             VALUES (?1, ?2, ?3, ?4, 'login_assinatura', '', ?5, ?6, \
                     'indisponivel', 0, 'indisponivel', 'conectando', \
                     ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)",
        )
        .bind(&conta_id)
        .bind(escopo_conta)
        .bind(dono_opt)
        .bind(provedor)
        .bind(&p.apelido)
        .bind(quem_usa)
        .bind(risco_por)
        .bind(risco_em)
        .bind(p.risco_versao_efetiva())
        .bind(pessoa)
        .bind("admin_nivel3")
        .bind(acao_hash)
        .bind(desafio_id.as_deref())
        .bind(&etag)
        .bind(agora)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
    }

    // C4 (revisão R1): encaminha `perfil.importar` com objeto `origem: { tipo: "pasta", caminho }`
    // conforme motor rev 7 (`src/nucleo.rs:1076-1086`), sem nunca gravar o caminho no servico.
    let r_imp = encaminhar_no(
        srv,
        no_id,
        "perfil.importar",
        json!({
            "perfil": perfil_nome,
            "agente": provedor,
            "origem": { "tipo": "pasta", "caminho": p.caminho },
        }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(30)),
    )
    .await;

    let (arquivos_imp, bytes_imp) = match r_imp {
        Ok(comandos::Resultado::Resposta(v)) if v["ok"] == true => (
            v["resultado"]["arquivos"].as_u64().unwrap_or(0),
            v["resultado"]["bytes"].as_u64().unwrap_or(0),
        ),
        Ok(comandos::Resultado::Resposta(v)) => {
            limpar_conta_conectando(pool, &conta_id).await;
            let err = ErroApi::do_no_pub(&v["erro"]);
            if !ensaio {
                auditar_agentes(
                    srv,
                    pessoa,
                    "pessoa",
                    "perfil_importado",
                    &conta_id,
                    provedor,
                    no_id,
                    "",
                    "falhou",
                    &err.codigo,
                    &origem.detalhe("importacao recusada pelo no"),
                )
                .await;
            }
            return Err(err);
        }
        Ok(comandos::Resultado::EmAndamento { .. }) => {
            // O nó pode ter criado o perfil depois do prazo: tenta tirar.
            limpar_perfil_temporario(srv, pessoa, provedor, no_id, &perfil_nome, origem).await;
            limpar_conta_conectando(pool, &conta_id).await;
            return Err(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Tempo esgotado aguardando importação no nó.",
                true,
            ));
        }
        Err(e) => {
            limpar_conta_conectando(pool, &conta_id).await;
            return Err(e);
        }
    };

    // Confere perfil + prova de isolamento no nó antes de efetivar.
    let r_conf = encaminhar_no(
        srv,
        no_id,
        "perfil.conferir",
        json!({
            "perfil": perfil_nome,
            "prova_isolamento": true,
            "prazo_s": prazo_conferencia_no_comando_s(srv),
        }),
        prazo_conferencia_no(srv),
    )
    .await;

    let res_conf = match r_conf {
        Ok(comandos::Resultado::Resposta(v)) if v["ok"] == true => v["resultado"].clone(),
        Ok(comandos::Resultado::Resposta(v)) => {
            limpar_perfil_temporario(srv, pessoa, provedor, no_id, &perfil_nome, origem).await;
            limpar_conta_conectando(pool, &conta_id).await;
            return Err(ErroApi::do_no_pub(&v["erro"]));
        }
        _ => {
            limpar_perfil_temporario(srv, pessoa, provedor, no_id, &perfil_nome, origem).await;
            limpar_conta_conectando(pool, &conta_id).await;
            return Err(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Falha ao conferir o perfil importado.",
                true,
            ));
        }
    };

    // C2 + B2-R2: ordem fail-closed alinhada ao motor rev 7 (`src/login_conduzido.rs:1534`, que
    // só executa a prova de isolamento quando `autenticado == Some(true)`):
    //   1) `Reprovado` -> desliga provedor no nó (no ensaio, só relata);
    //   2) `autenticado != true` -> `nao_autenticado`;
    //   3) `!= Ok` (`AusenteOuInvalido`) -> `isolamento_indeterminado`.
    let iso_conf = avaliar_isolamento_conferencia(&res_conf);
    if iso_conf == ResultadoIsolamento::Reprovado {
        limpar_perfil_temporario(srv, pessoa, provedor, no_id, &perfil_nome, origem).await;
        limpar_conta_conectando(pool, &conta_id).await;
        if !ensaio {
            marcar_provedor_desligado_no_no(srv, no_id, provedor, "isolamento_reprovado", agora)
                .await;
        }
        return Err(erro_com_detalhes(
            422,
            "perfil.importacao_recusada",
            "Prova de isolamento reprovada na importação.",
            false,
            json!({ "motivo": "isolamento_reprovado" }),
        ));
    }

    if res_conf["autenticado"] != true {
        limpar_perfil_temporario(srv, pessoa, provedor, no_id, &perfil_nome, origem).await;
        limpar_conta_conectando(pool, &conta_id).await;
        return Err(erro_com_detalhes(
            422,
            "perfil.importacao_recusada",
            "O perfil importado não autenticou na conferência.",
            false,
            json!({ "motivo": "nao_autenticado" }),
        ));
    }

    if iso_conf != ResultadoIsolamento::Ok {
        limpar_perfil_temporario(srv, pessoa, provedor, no_id, &perfil_nome, origem).await;
        limpar_conta_conectando(pool, &conta_id).await;
        return Err(erro_com_detalhes(
            422,
            "perfil.importacao_recusada",
            "O nó não retornou resultado válido de prova de isolamento na importação.",
            false,
            json!({ "motivo": "isolamento_indeterminado" }),
        ));
    }

    // C1-R2: separa estritamente `impressao_servidor` (`agentes_contas.impressao_identidade`)
    // de `impressao_local` (`agentes_contas_perfis.impressao_local`, chave do nó).
    let ident_conf = extrair_identidade_de_conferencia(srv, provedor, &res_conf);
    if let Err(err) = validar_identidade_importacao_ou_adocao(
        pool,
        provedor,
        escopo_conta,
        dono_opt,
        &conta_id,
        ident_conf.impressao_servidor.as_deref(),
    )
    .await
    {
        limpar_perfil_temporario(srv, pessoa, provedor, no_id, &perfil_nome, origem).await;
        limpar_conta_conectando(pool, &conta_id).await;
        if !ensaio {
            auditar_agentes(
                srv,
                pessoa,
                "pessoa",
                "perfil_importado",
                &conta_id,
                provedor,
                no_id,
                "",
                "negado",
                &err.codigo,
                &origem.detalhe("identidade recusada na importacao"),
            )
            .await;
        }
        return Err(err);
    }

    if ensaio {
        // Ensaio aprovado: tira o perfil temporário do nó e relata o que a importação faria. Se o
        // nó não tirar, falha alto: o perfil tem cópia da credencial e não pode sobrar.
        if let Err(motivo) = remover_perfil_no_no(srv, no_id, &perfil_nome).await {
            auditar_agentes(
                srv,
                pessoa,
                "pessoa",
                "perfil_removido",
                "",
                provedor,
                no_id,
                "",
                "falhou",
                &motivo,
                &origem.detalhe(&format!("ensaio perfil_temporario={perfil_nome}")),
            )
            .await;
            return Err(erro_com_detalhes(
                500,
                "perfil.ensaio_nao_limpo",
                "O ensaio passou, mas o nó não removeu o perfil temporário com a cópia da credencial. Remova pelo operador.",
                true,
                json!({
                    "perfil": perfil_nome,
                    "no_id": no_id,
                    "motivo": motivo,
                    "remover": format!("servico operar perfil remover --no {no_id} --perfil {perfil_nome}"),
                }),
            ));
        }
        let removido = true;
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "conta": Value::Null,
            "importacao": { "arquivos": arquivos_imp, "bytes": bytes_imp },
            "conferencia": {
                "autenticado": true,
                "isolamento": "ok",
                "identificacao_mascarada": ident_conf.mascarada,
                "identidade_conhecida": ident_conf.impressao_servidor.is_some(),
                "plano": res_conf["plano"].as_str(),
            },
            "perfil_temporario": { "nome": perfil_nome, "removido": removido },
        }));
    }

    // Grava identidade do servidor antes de inserir o perfil (`trg_ag_perfis_identidade_desconhecida`).
    if let Some(ref imp) = ident_conf.impressao_servidor {
        sqlx::query(
            "UPDATE agentes_contas \
                SET identificacao_mascarada = ?1, impressao_identidade = ?2, atualizada_em = ?3 \
              WHERE conta_id = ?4",
        )
        .bind(&ident_conf.mascarada)
        .bind(imp)
        .bind(agora)
        .bind(&conta_id)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
    }

    let ins_perf = sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, \
          impressao_local, conferido_em, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'importado_pasta', 'pronto', ?4, ?5, ?6, ?6, ?6)",
    )
    .bind(&conta_id)
    .bind(no_id)
    .bind(&perfil_nome)
    .bind(pessoa)
    .bind(ident_conf.impressao_local.as_deref())
    .bind(agora)
    .execute(pool)
    .await;

    if let Err(e) = ins_perf {
        limpar_perfil_temporario(srv, pessoa, provedor, no_id, &perfil_nome, origem).await;
        limpar_conta_conectando(pool, &conta_id).await;
        return Err(traduzir_erro_sql(&e));
    }

    sqlx::query(
        "UPDATE agentes_contas \
            SET ciclo = 'vigente', estado_tecnico = 'ativa', estado_conta = 'ativa', \
                conectada_em = ?1, atualizada_em = ?1 \
          WHERE conta_id = ?2",
    )
    .bind(agora)
    .bind(&conta_id)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;

    let _ =
        aplicar_resultado_conferencia_no_banco(srv, &conta_id, no_id, provedor, &res_conf).await;
    let _ = garantir_linhas_cota_da_conta(pool, &conta_id).await;

    auditar_agentes(
        srv,
        pessoa,
        "pessoa",
        "perfil_importado",
        &conta_id,
        provedor,
        no_id,
        "",
        "ok",
        "",
        &origem.detalhe(&format!(
            "escopo={escopo_conta} arquivos={arquivos_imp} bytes={bytes_imp}"
        )),
    )
    .await;
    emitir_evento_conta_alterada(
        srv,
        &conta_id,
        provedor,
        escopo_conta,
        dono_opt,
        "ativa",
        "",
        "vigente",
        "criada",
    )
    .await;

    let conta_json = montar_conta_json(pool, &conta_id, pessoa, admin, false)
        .await?
        .unwrap_or_else(|| json!({ "conta_id": conta_id }));
    Ok(json!({
        "ok": true,
        "conta": conta_json,
        "importacao": { "arquivos": arquivos_imp, "bytes": bytes_imp },
    }))
}

pub async fn importar_conta(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    // `perfil` aqui devolve 400 (`C10-30.11`, `TC10-09`).
    validar_campos_permitidos(
        &d,
        &[
            "provedor",
            "escopo_conta",
            "apelido",
            "no_id",
            "caminho",
            "risco",
            "desafio_id",
        ],
    )?;

    // Somente administrador + aparelho `admin` (`C10-29`, `TC10-09`).
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, true, true).await?;

    let rota_idem = "/api/v1/config/agentes/contas/importar";
    // Nunca usa hash simples sobre `caminho`: usa HMAC com chave em RAM (`C10-05`).
    let corpo_hash = srv.agentes.resumo_corpo_idempotencia(&d.to_string());

    let pedido = PedidoImportacao::do_corpo(&d)?;
    let teto_pessoal = conferir_no_importacao(&srv, &ctx.pessoa, &pedido).await?;

    // X6: idempotência só roda APÓS autenticação + autorização de titularidade do nó.
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    conferir_risco_e_teto_importacao(&srv, &ctx.pessoa, &pedido, teto_pessoal).await?;

    let resumo_acao = pedido.resumo_canonico();
    // Z14: nó desconectado é recusa barata: vem antes da prova (não a queima).
    if !srv.conectado(&pedido.no_id) {
        return Err(comandos::desconectado());
    }

    //  (Leo): `desafio_id` é opcional, no molde da criação de conta. Com ele,
    // a prova Nível 3 vale como antes; sem ele, a sessão basta e as travas continuam.
    let (desafio_id, acao_hash) = prova_opcional_criacao_conta(
        &srv,
        &a,
        &cred,
        "admin_nivel3",
        "agente_conta.importar",
        &resumo_acao,
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    let resp = efetivar_importacao(
        &srv,
        &ctx.pessoa,
        ctx.admin,
        &pedido,
        ModoImportacao::Gravar {
            desafio_id,
            acao_hash,
        },
        OrigemImportacao::Rota,
    )
    .await?;
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::CREATED,
        &resp,
    );
    Ok(json_resp(StatusCode::CREATED, resp))
}

// =========================================================================
// 19. POST /api/v1/config/agentes/contas/adotar
// =========================================================================

/// Pedido de adoção de perfil local (`C10-30.16`), já validado campo a campo. O mesmo para a rota
/// (`POST .../contas/adotar`) e para o operador local (`servico operar conta adotar`).
#[derive(Debug, Clone)]
pub(crate) struct PedidoAdocao {
    pub escopo_conta: String,
    pub apelido: String,
    pub no_id: String,
    pub perfil: String,
    pub risco_aceito: bool,
    pub risco_versao: String,
}

impl PedidoAdocao {
    pub(crate) fn do_corpo(d: &Value) -> Result<PedidoAdocao, ErroApi> {
        let escopo_conta = d["escopo_conta"]
            .as_str()
            .filter(|s| matches!(*s, "pessoal" | "time"))
            .ok_or_else(|| erro_campo_invalido("/escopo_conta"))?;
        let apelido = d["apelido"]
            .as_str()
            .map(str::trim)
            .filter(|s| apelido_valido(s))
            .ok_or_else(|| erro_campo_invalido("/apelido"))?;
        let no_id = d["no_id"]
            .as_str()
            .filter(|s| util::id_valido(s))
            .ok_or_else(|| erro_campo_invalido("/no_id"))?;
        let perfil = d["perfil"]
            .as_str()
            .filter(|s| util::id_valido(s))
            .ok_or_else(|| erro_campo_invalido("/perfil"))?;
        let r_obj = d.get("risco").and_then(Value::as_object);
        Ok(PedidoAdocao {
            escopo_conta: escopo_conta.to_owned(),
            apelido: apelido.to_owned(),
            no_id: no_id.to_owned(),
            perfil: perfil.to_owned(),
            risco_aceito: r_obj
                .and_then(|o| o.get("aceito"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            risco_versao: r_obj
                .and_then(|o| o.get("aviso_versao"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
    }

    pub(crate) fn eh_time(&self) -> bool {
        self.escopo_conta == "time"
    }

    fn risco_versao_efetiva(&self) -> &str {
        if self.eh_time() {
            &self.risco_versao
        } else {
            ""
        }
    }

    /// Tipo de prova da adoção: Nível 3 na conta do time, titular na pessoal.
    pub(crate) fn tipo_desafio(&self) -> &'static str {
        if self.eh_time() {
            "admin_nivel3"
        } else {
            "titular_reauth"
        }
    }

    /// M7 (revisão R1) / C10-04.5: resumo canônico inclui `provedor` e `risco_aviso_versao`.
    pub(crate) fn resumo_canonico(&self, provedor: &str) -> Value {
        json!({
            "provedor": provedor,
            "escopo_conta": self.escopo_conta,
            "no_id": self.no_id,
            "perfil": self.perfil,
            "risco_aviso_versao": self.risco_versao_efetiva(),
        })
    }
}

/// Adoção, parte 1 (antes da idempotência): o nó é da pessoa e está ativo.
pub(crate) async fn conferir_no_adocao(
    srv: &Srv,
    pessoa: &str,
    p: &PedidoAdocao,
) -> Result<crate::canal::No, ErroApi> {
    let no_reg = garantir_no_em_nos_usuarios_so(srv, &p.no_id).await?;
    if no_reg.dono != pessoa {
        return Err(ErroApi::novo(
            403,
            "no.isolamento_usuario_so",
            "Só é possível adotar perfil local no próprio nó.",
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
    Ok(no_reg)
}

/// Adoção, parte 2 (depois da idempotência): o perfil existe no nó, ainda não está registrado e é
/// `login_no_agente`; provedor ligado e aceito; aceite de risco e tetos. Devolve o provedor.
pub(crate) async fn conferir_perfil_e_limites_adocao(
    srv: &Srv,
    pessoa: &str,
    p: &PedidoAdocao,
    no_reg: &crate::canal::No,
) -> Result<String, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let no_id = p.no_id.as_str();
    let perfil = p.perfil.as_str();
    // Perfil precisa existir no `ultimo_no_estado["perfis"]` e não estar registrado ainda (`C10-30.16`).
    let ja_reg: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM agentes_contas_perfis WHERE no_id = ?1 AND perfil_nome = ?2",
    )
    .bind(no_id)
    .bind(perfil)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    if ja_reg.is_some() {
        return Err(ErroApi::novo(
            404,
            "perfil.nao_encontrado",
            "Este perfil já está registrado.",
            false,
        ));
    }

    let item_perfil = no_reg
        .ultimo_no_estado
        .as_ref()
        .and_then(|u| u["perfis"].as_array())
        .and_then(|arr| {
            arr.iter().find(|item| {
                item["perfil"].as_str().or_else(|| item["nome"].as_str()) == Some(perfil)
            })
        });

    let Some(item_perfil) = item_perfil else {
        return Err(ErroApi::novo(
            404,
            "perfil.nao_encontrado",
            "Perfil não encontrado na lista de perfis locais não registrados deste nó.",
            false,
        ));
    };

    // S3: somente perfis locais de tipo `login_no_agente` podem ser adotados como `login_assinatura`.
    // Perfis `chave_api`, `sem_credencial` ou sem `tipo` declarado falham fechado (evita cobrança
    // silenciosa de chave paga fora de `chaves_cofre` e sem `cobranca_confirmada_em`).
    let tipo_local = item_perfil["tipo"].as_str().unwrap_or("");
    if tipo_local != "login_no_agente" {
        return Err(erro_com_detalhes(
            422,
            "perfil.tipo_nao_adotavel",
            "Apenas perfis locais do tipo login_no_agente podem ser adotados como conta de assinatura.",
            false,
            json!({
                "motivo": if tipo_local.is_empty() { "tipo_ausente" } else { tipo_local },
                "tipo_esperado": "login_no_agente"
            }),
        ));
    }

    let Some(provedor) = item_perfil["agente"].as_str().map(str::to_owned) else {
        return Err(ErroApi::novo(
            404,
            "perfil.nao_encontrado",
            "Perfil não encontrado na lista de perfis locais não registrados deste nó.",
            false,
        ));
    };

    let (prov_desl, prova_ok_no, mot_desl) = estado_provedor_no_no(pool, no_id, &provedor).await?;
    if prov_desl {
        return Err(erro_com_detalhes(
            409,
            "provedor.desligado_no_no",
            "Este provedor está desligado neste nó.",
            false,
            json!({ "motivo": mot_desl.unwrap_or_else(|| "isolamento_reprovado".to_owned()) }),
        ));
    }
    let entrada = match CatalogoAgentes::global().conferir_provedor_e_tipo(
        &provedor,
        "login_assinatura",
        prova_ok_no,
    ) {
        Ok(e) => e,
        Err((cod, mot, msg)) => {
            return Err(erro_com_detalhes(
                422,
                cod,
                msg,
                false,
                json!({ "motivo": mot }),
            ));
        }
    };

    if p.eh_time() {
        if !p.risco_aceito || p.risco_versao != AVISO_RISCO_TIME_VERSAO {
            return Err(ErroApi::novo(
                422,
                "conta.risco_nao_aceito",
                "Conta compartilhada do time exige aceite expresso do aviso de risco.",
                false,
            ));
        }
        let qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agentes_contas \
              WHERE escopo_conta = 'time' AND tipo != 'sem_conta' AND provedor = ?1 AND ciclo != 'removendo'",
        )
        .bind(&provedor)
        .fetch_one(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if qtd as usize >= srv.cfg.limites.contas_time_por_provedor {
            return Err(ErroApi::novo(
                422,
                "conta.teto_time",
                "Limite do time atingido.",
                false,
            ));
        }
    } else {
        let qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agentes_contas \
              WHERE escopo_conta = 'pessoal' AND dono_pessoa = ?1 AND provedor = ?2 AND ciclo != 'removendo'",
        )
        .bind(pessoa)
        .bind(&provedor)
        .fetch_one(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if qtd as usize >= entrada.teto_pessoais(srv.cfg.limites.contas_pessoais_por_provedor) {
            return Err(ErroApi::novo(
                422,
                "conta.teto_pessoal",
                "Limite pessoal atingido.",
                false,
            ));
        }
    }
    Ok(provedor)
}

/// Adoção, parte 3: confere o perfil no nó (com prova de isolamento), aplica o validador de
/// identidade, marca o perfil como gerido e grava conta + perfil + auditoria. Em `Ensaiar`, só
/// confere e valida: não chama `perfil.gerir` nem grava nada.
pub(crate) async fn efetivar_adocao(
    srv: &Arc<Srv>,
    pessoa: &str,
    admin: bool,
    p: &PedidoAdocao,
    provedor: &str,
    modo: ModoImportacao,
    origem: OrigemImportacao,
) -> Result<Value, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let no_id = p.no_id.as_str();
    let perfil = p.perfil.as_str();
    let escopo_conta = p.escopo_conta.as_str();
    let eh_time = p.eh_time();
    let ensaio = matches!(modo, ModoImportacao::Ensaiar);

    let conta_id = novo_id_c10("ct")?;
    let etag = novo_etag()?;
    let agora = util::agora_unix();
    let dono_opt = if eh_time { None } else { Some(pessoa) };
    let quem_usa = if eh_time { "lista" } else { "dono" };
    let (risco_por, risco_em) = if eh_time {
        (Some(pessoa), Some(agora))
    } else {
        (None, None)
    };

    if let ModoImportacao::Gravar {
        desafio_id,
        acao_hash,
    } = &modo
    {
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, variante, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, ciclo, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              criada_por, desafio_tipo, desafio_hash, desafio_id, etag, criada_em, atualizada_em) \
             VALUES (?1, ?2, ?3, ?4, 'login_assinatura', '', ?5, ?6, \
                     'indisponivel', 0, 'indisponivel', 'conectando', \
                     ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)",
        )
        .bind(&conta_id)
        .bind(escopo_conta)
        .bind(dono_opt)
        .bind(provedor)
        .bind(&p.apelido)
        .bind(quem_usa)
        .bind(risco_por)
        .bind(risco_em)
        .bind(p.risco_versao_efetiva())
        .bind(pessoa)
        .bind(p.tipo_desafio())
        .bind(acao_hash)
        .bind(desafio_id.as_deref())
        .bind(&etag)
        .bind(agora)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
    }

    // M7 (revisão R1) / C10-17.3 / C10-17.5: confere perfil, isolamento (C2 fail-closed),
    // autenticação e unicidade de identidade ANTES de mutar o nó com `perfil.gerir`.
    let r_conf = encaminhar_no(
        srv,
        no_id,
        "perfil.conferir",
        json!({
            "perfil": perfil,
            "prova_isolamento": true,
            "prazo_s": prazo_conferencia_no_comando_s(srv),
        }),
        prazo_conferencia_no(srv),
    )
    .await;

    let res_conf = match r_conf {
        Ok(comandos::Resultado::Resposta(v)) if v["ok"] == true => v["resultado"].clone(),
        Ok(comandos::Resultado::Resposta(v)) => {
            limpar_conta_conectando(pool, &conta_id).await;
            return Err(ErroApi::do_no_pub(&v["erro"]));
        }
        _ => {
            limpar_conta_conectando(pool, &conta_id).await;
            return Err(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Falha ao conferir o perfil local na adoção.",
                true,
            ));
        }
    };

    // C2 + B2-R2: `Reprovado` -> `autenticado != true` -> `!= Ok` (motor rev 7 só prova isolamento se autenticado).
    let iso_conf = avaliar_isolamento_conferencia(&res_conf);
    if iso_conf == ResultadoIsolamento::Reprovado {
        limpar_conta_conectando(pool, &conta_id).await;
        if !ensaio {
            marcar_provedor_desligado_no_no(srv, no_id, provedor, "isolamento_reprovado", agora)
                .await;
        }
        return Err(erro_com_detalhes(
            422,
            "perfil.importacao_recusada",
            "Prova de isolamento reprovada na adoção.",
            false,
            json!({ "motivo": "isolamento_reprovado" }),
        ));
    }

    if res_conf["autenticado"] != true {
        limpar_conta_conectando(pool, &conta_id).await;
        return Err(erro_com_detalhes(
            422,
            "perfil.importacao_recusada",
            "O perfil local não está autenticado.",
            false,
            json!({ "motivo": "nao_autenticado" }),
        ));
    }

    if iso_conf != ResultadoIsolamento::Ok {
        limpar_conta_conectando(pool, &conta_id).await;
        return Err(erro_com_detalhes(
            422,
            "perfil.importacao_recusada",
            "O nó não retornou resultado válido de prova de isolamento na adoção.",
            false,
            json!({ "motivo": "isolamento_indeterminado" }),
        ));
    }

    // C1-R2: separa estritamente `impressao_servidor` (`agentes_contas.impressao_identidade`)
    // de `impressao_local` (`agentes_contas_perfis.impressao_local`, chave do nó).
    let ident_conf = extrair_identidade_de_conferencia(srv, provedor, &res_conf);
    if let Err(err) = validar_identidade_importacao_ou_adocao(
        pool,
        provedor,
        escopo_conta,
        dono_opt,
        &conta_id,
        ident_conf.impressao_servidor.as_deref(),
    )
    .await
    {
        limpar_conta_conectando(pool, &conta_id).await;
        if !ensaio {
            auditar_agentes(
                srv,
                pessoa,
                "pessoa",
                "perfil_adotado",
                &conta_id,
                provedor,
                no_id,
                "",
                "negado",
                &err.codigo,
                &origem.detalhe("identidade recusada na adocao"),
            )
            .await;
        }
        return Err(err);
    }

    if ensaio {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "conta": Value::Null,
            "provedor": provedor,
            "conferencia": {
                "autenticado": true,
                "isolamento": "ok",
                "identificacao_mascarada": ident_conf.mascarada,
                "identidade_conhecida": ident_conf.impressao_servidor.is_some(),
                "plano": res_conf["plano"].as_str(),
            },
        }));
    }

    // Só após conferência, isolamento e identidade aprovados marca o perfil como gerido no nó.
    match encaminhar_no(
        srv,
        no_id,
        "perfil.gerir",
        json!({ "perfil": perfil, "agente": provedor }),
        Duration::from_secs(15),
    )
    .await
    {
        Ok(comandos::Resultado::Resposta(v))
            if v["ok"] == true
                || v["erro"]["codigo"].as_str() == Some("contrato.comando_desconhecido") => {}
        Ok(comandos::Resultado::Resposta(v)) => {
            limpar_conta_conectando(pool, &conta_id).await;
            return Err(ErroApi::do_no_pub(&v["erro"]));
        }
        Ok(comandos::Resultado::EmAndamento { .. }) => {
            limpar_conta_conectando(pool, &conta_id).await;
            return Err(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Tempo esgotado marcando o perfil como gerido no nó.",
                true,
            ));
        }
        Err(e) => {
            limpar_conta_conectando(pool, &conta_id).await;
            return Err(e);
        }
    }

    if let Some(ref imp) = ident_conf.impressao_servidor {
        sqlx::query(
            "UPDATE agentes_contas \
                SET identificacao_mascarada = ?1, impressao_identidade = ?2, atualizada_em = ?3 \
              WHERE conta_id = ?4",
        )
        .bind(&ident_conf.mascarada)
        .bind(imp)
        .bind(agora)
        .bind(&conta_id)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
    }

    let ins_perf = sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, \
          impressao_local, conferido_em, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'adotado_local', 'pronto', ?4, ?5, ?6, ?6, ?6)",
    )
    .bind(&conta_id)
    .bind(no_id)
    .bind(perfil)
    .bind(pessoa)
    .bind(ident_conf.impressao_local.as_deref())
    .bind(agora)
    .execute(pool)
    .await;

    if let Err(e) = ins_perf {
        limpar_conta_conectando(pool, &conta_id).await;
        return Err(traduzir_erro_sql(&e));
    }

    sqlx::query(
        "UPDATE agentes_contas \
            SET ciclo = 'vigente', estado_tecnico = 'ativa', estado_conta = 'ativa', \
                conectada_em = ?1, atualizada_em = ?1 \
          WHERE conta_id = ?2",
    )
    .bind(agora)
    .bind(&conta_id)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;

    let _ =
        aplicar_resultado_conferencia_no_banco(srv, &conta_id, no_id, provedor, &res_conf).await;
    let _ = garantir_linhas_cota_da_conta(pool, &conta_id).await;

    auditar_agentes(
        srv,
        pessoa,
        "pessoa",
        "perfil_adotado",
        &conta_id,
        provedor,
        no_id,
        "",
        "ok",
        "",
        &origem.detalhe(&format!("escopo={escopo_conta}")),
    )
    .await;
    emitir_evento_conta_alterada(
        srv,
        &conta_id,
        provedor,
        escopo_conta,
        dono_opt,
        "ativa",
        "",
        "vigente",
        "criada",
    )
    .await;

    let conta_json = montar_conta_json(pool, &conta_id, pessoa, admin, false)
        .await?
        .unwrap_or_else(|| json!({ "conta_id": conta_id }));
    Ok(json!({ "ok": true, "conta": conta_json }))
}

pub async fn adotar_conta(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    // Campo `caminho` aqui devolve 400 (`C10-30.16`, `TC10-09`).
    validar_campos_permitidos(
        &d,
        &[
            "escopo_conta",
            "apelido",
            "no_id",
            "perfil",
            "risco",
            "desafio_id",
        ],
    )?;

    let escopo_conta = d["escopo_conta"]
        .as_str()
        .filter(|s| matches!(*s, "pessoal" | "time"))
        .ok_or_else(|| erro_campo_invalido("/escopo_conta"))?;
    let eh_time = escopo_conta == "time";
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, eh_time, eh_time).await?;

    let rota_idem = "/api/v1/config/agentes/contas/adotar";
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());

    let pedido = PedidoAdocao::do_corpo(&d)?;
    let no_reg = conferir_no_adocao(&srv, &ctx.pessoa, &pedido).await?;

    // X6: idempotência só roda APÓS autenticação + autorização de titularidade do nó.
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let provedor = conferir_perfil_e_limites_adocao(&srv, &ctx.pessoa, &pedido, &no_reg).await?;
    let resumo_acao = pedido.resumo_canonico(&provedor);
    // Z14: nó desconectado é recusa barata: vem antes da prova (não a queima).
    if !srv.conectado(&pedido.no_id) {
        return Err(comandos::desconectado());
    }

    //  (Leo): `desafio_id` é opcional, no molde da criação de conta. Com ele,
    // a prova vale como antes; sem ele, a sessão basta e as travas continuam (conta do time:
    // administrador com acesso completo e aparelho admin).
    let (desafio_id, acao_hash) = prova_opcional_criacao_conta(
        &srv,
        &a,
        &cred,
        pedido.tipo_desafio(),
        "agente_conta.adotar",
        &resumo_acao,
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    let resp = efetivar_adocao(
        &srv,
        &ctx.pessoa,
        ctx.admin,
        &pedido,
        &provedor,
        ModoImportacao::Gravar {
            desafio_id,
            acao_hash,
        },
        OrigemImportacao::Rota,
    )
    .await?;
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::CREATED,
        &resp,
    );
    Ok(json_resp(StatusCode::CREATED, resp))
}

// =========================================================================
// 20. POST /api/v1/config/agentes/contas/{conta_id}/residuos
// =========================================================================

pub async fn resolver_residuo(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(conta_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["no_id", "desafio_id"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let rota_idem = format!("/api/v1/config/agentes/contas/{conta_id}/residuos");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());

    let no_id = d["no_id"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .ok_or_else(|| erro_campo_invalido("/no_id"))?;

    let pool = srv.banco.pool_nucleo();
    let row: Option<(String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT escopo_conta, dono_pessoa, provedor, ciclo FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((escopo, dono, provedor, ciclo)) = row else {
        // Se a conta já concluiu a remoção no pedido original com esta chave de idempotência, devolve o replay do mesmo ator.
        let (_, replay) =
            checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
        if let Some(resp) = replay {
            return Ok(resp);
        }
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta não encontrada.",
            false,
        ));
    };
    let eh_time = escopo == "time";
    if !eh_time && dono.as_deref() != Some(ctx.pessoa.as_str()) {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta não encontrada.",
            false,
        ));
    }
    if eh_time {
        // M3-R2 / C10-15.6: membro fora do alcance da conta do time recebe `404` antes de `403`,
        // evitando oráculo de existência da conta.
        if !ctx.admin && !pessoa_ve_conta_time(pool, &ctx.pessoa, &conta_id, false).await? {
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta não encontrada.",
                false,
            ));
        }
        let _ = exigir_pessoa_completa(&srv, &a, &cred, true, true, true).await?;
    }

    // X6: idempotência só roda APÓS autorização no recurso.
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let est_local: Option<String> = sqlx::query_scalar(
        "SELECT estado_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
    )
    .bind(&conta_id)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some(est) = est_local else {
        return Err(ErroApi::novo(
            404,
            "perfil.nao_encontrado",
            "Perfil não encontrado neste nó.",
            false,
        ));
    };
    if !matches!(est.as_str(), "removendo" | "ausente") {
        return Err(ErroApi::novo(
            409,
            "perfil.nao_e_residuo",
            "Este perfil não está em estado de resíduo.",
            false,
        ));
    }

    let tipo_desafio = if eh_time {
        "admin_nivel3"
    } else {
        "titular_reauth"
    };
    let resumo_acao = json!({ "conta_id": conta_id, "no_id": no_id });
    let _desafio = exigir_prova_agentes(
        &srv,
        &a,
        &cred,
        tipo_desafio,
        "agente_conta.residuo_resolver",
        &resumo_acao,
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    sqlx::query("DELETE FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2")
        .bind(&conta_id)
        .bind(no_id)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;

    let restantes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_perfis \
          WHERE conta_id = ?1 AND estado_local IN ('removendo', 'ausente')",
    )
    .bind(&conta_id)
    .fetch_one(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if ciclo == "removendo" {
        let _ = tentar_concluir_remocao_conta(&srv, &conta_id, &ctx.pessoa).await;
    } else {
        let _ = recomputar_estado_conta(&srv, &conta_id).await;
    }

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "residuo_resolvido",
        &conta_id,
        &provedor,
        no_id,
        "",
        "ok",
        "",
        &format!("restantes={restantes}"),
    )
    .await;

    let resp = json!({
        "ok": true,
        "conta_id": conta_id,
        "no_id": no_id,
        "residuos_restantes": restantes,
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

// =========================================================================
// 21. POST /api/v1/config/agentes/provedores/{provedor}/provar
// =========================================================================

/// Conferências da prova de isolamento antes da prova, comuns à rota e ao operador local:
/// provedor conhecido e não desligado por decisão na tabela; com `no_id`, nó registrado da
/// própria pessoa e ativo.
pub(crate) async fn conferir_prova_provedor(
    srv: &Srv,
    pessoa: &str,
    provedor: &str,
    no_id: Option<&str>,
) -> Result<(), ErroApi> {
    if !provedor_valido(provedor) {
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Provedor desconhecido.",
            false,
        ));
    }
    let cat = CatalogoAgentes::global();
    if let Some(ent) = cat.entrada(provedor) {
        if ent.desligada.is_some() {
            return Err(erro_com_detalhes(
                422,
                "conta.provedor_desligado",
                "Provedor desligado por decisão.",
                false,
                json!({ "motivo": "desligado_por_decisao" }),
            ));
        }
    } else {
        return Err(erro_com_detalhes(
            422,
            "conta.provedor_desligado",
            "Provedor sem entrada na tabela.",
            false,
            json!({ "motivo": "sem_entrada" }),
        ));
    }
    let Some(no_id) = no_id else {
        return Ok(());
    };
    let no_reg = garantir_no_em_nos_usuarios_so(srv, no_id).await?;
    if no_reg.dono != pessoa {
        return Err(ErroApi::novo(
            403,
            "no.isolamento_usuario_so",
            "Só o dono do nó dispara a prova de isolamento.",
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
    Ok(())
}

/// Miolo da prova de isolamento, comum à rota e ao operador local: `perfil.conferir` com
/// `prova_isolamento` no nó e leitura estrita do resultado. Com `gravar`, aprovada grava
/// `prova_ok_em` em `agentes_provedores_nos` (o que destrava contas `login_assinatura` do
/// provedor nesse nó) e reprovada desliga o provedor no nó, com auditoria (origem no detalhe).
/// Sem `gravar` (ensaio), só mede: nada vai ao banco.
pub(crate) async fn efetivar_prova_provedor(
    srv: &Arc<Srv>,
    pessoa: &str,
    provedor: &str,
    no_id: &str,
    gravar: bool,
    origem: OrigemImportacao,
) -> Result<Value, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let r = encaminhar_no(
        srv,
        no_id,
        "perfil.conferir",
        json!({
            "agente": provedor,
            "prova_isolamento": true,
            "prazo_s": prazo_conferencia_no_comando_s(srv),
        }),
        prazo_conferencia_no(srv),
    )
    .await?;

    let agora = util::agora_unix();
    // C2 (revisão R1): lê estritamente `resultado.isolamento == "ok" | "reprovado"` fail-closed.
    let res_iso = match r {
        comandos::Resultado::Resposta(v) if v["ok"] == true => {
            avaliar_isolamento_conferencia(&v["resultado"])
        }
        comandos::Resultado::Resposta(v) => {
            return Err(ErroApi::do_no_pub(&v["erro"]));
        }
        comandos::Resultado::EmAndamento { .. } => {
            return Err(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Tempo esgotado aguardando prova de isolamento no nó.",
                true,
            ));
        }
    };
    let aprovada = res_iso == ResultadoIsolamento::Ok;
    let isolamento = match res_iso {
        ResultadoIsolamento::Ok => "ok",
        ResultadoIsolamento::Reprovado => "reprovado",
        ResultadoIsolamento::AusenteOuInvalido => "indeterminado",
    };
    if !gravar {
        // Ensaio: a medição roda no nó, mas nada vai ao banco nem à auditoria.
        if res_iso == ResultadoIsolamento::AusenteOuInvalido {
            return Err(erro_com_detalhes(
                502,
                "no.resposta_invalida",
                "O nó não retornou resultado válido para a prova de isolamento.",
                true,
                json!({ "motivo": "isolamento_indeterminado" }),
            ));
        }
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "provedor": provedor,
            "no_id": no_id,
            "isolamento": isolamento,
            "aprovada": aprovada,
        }));
    }

    if aprovada {
        // Se estava desligado, mantém `estado = 'desligado'` e grava `prova_ok_em > desligado_em`
        // para liberar via `POST .../liberar` (Nível 3); se nunca esteve desligado, nasce `ligado` com `prova_ok_em`.
        let atual: Option<(String, Option<i64>)> = sqlx::query_as(
            "SELECT estado, desligado_em FROM agentes_provedores_nos WHERE no_id = ?1 AND provedor = ?2",
        )
        .bind(no_id)
        .bind(provedor)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        match atual {
            Some((est, desl_em)) => {
                let prova_ts = agora.max(desl_em.unwrap_or(0).saturating_add(1));
                sqlx::query(
                    "UPDATE agentes_provedores_nos SET prova_ok_em = ?1, atualizado_em = ?2 \
                      WHERE no_id = ?3 AND provedor = ?4",
                )
                .bind(prova_ts)
                .bind(agora)
                .bind(no_id)
                .bind(provedor)
                .execute(pool)
                .await
                .map_err(|e| traduzir_erro_sql(&e))?;
                emitir_evento_provedor(srv, no_id, provedor, &est, "", Some("aprovada")).await;
            }
            None => {
                sqlx::query(
                    "INSERT INTO agentes_provedores_nos \
                     (no_id, provedor, estado, motivo, prova_ok_em, atualizado_em) \
                     VALUES (?1, ?2, 'ligado', '', ?3, ?3)",
                )
                .bind(no_id)
                .bind(provedor)
                .bind(agora)
                .execute(pool)
                .await
                .map_err(|e| traduzir_erro_sql(&e))?;
                emitir_evento_provedor(srv, no_id, provedor, "ligado", "", Some("aprovada")).await;
            }
        }
        auditar_agentes(
            srv,
            pessoa,
            "pessoa",
            "prova_isolamento",
            "",
            provedor,
            no_id,
            "",
            "ok",
            "",
            &origem.detalhe("prova=aprovada"),
        )
        .await;
    } else if res_iso == ResultadoIsolamento::Reprovado {
        marcar_provedor_desligado_no_no(srv, no_id, provedor, "isolamento_reprovado", agora).await;
        auditar_agentes(
            srv,
            pessoa,
            "pessoa",
            "prova_isolamento",
            "",
            provedor,
            no_id,
            "",
            "falhou",
            "isolamento_reprovado",
            &origem.detalhe("prova=reprovada"),
        )
        .await;
    } else {
        auditar_agentes(
            srv,
            pessoa,
            "pessoa",
            "prova_isolamento",
            "",
            provedor,
            no_id,
            "",
            "falhou",
            "isolamento_indeterminado",
            &origem.detalhe("prova=ausente_ou_invalida"),
        )
        .await;
        return Err(erro_com_detalhes(
            502,
            "no.resposta_invalida",
            "O nó não retornou resultado válido para a prova de isolamento.",
            true,
            json!({ "motivo": "isolamento_indeterminado" }),
        ));
    }
    Ok(json!({
        "ok": true,
        "provedor": provedor,
        "no_id": no_id,
        "isolamento": isolamento,
        "aprovada": aprovada,
    }))
}

pub async fn provar_provedor(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(provedor): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["no_id", "desafio_id"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    conferir_prova_provedor(&srv, &ctx.pessoa, &provedor, None).await?;
    let rota_idem = format!("/api/v1/config/agentes/provedores/{provedor}/provar");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());

    let no_id = d["no_id"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .ok_or_else(|| erro_campo_invalido("/no_id"))?;

    conferir_prova_provedor(&srv, &ctx.pessoa, &provedor, Some(no_id)).await?;

    // X6: idempotência só roda APÓS autenticação + autorização de titularidade do nó.
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    if let Err(retry_s) = srv
        .agentes
        .contar_taxa_conferencia(&format!("prova:{provedor}"), no_id)
    {
        return Ok(erro_429_retry(
            "conta.conferencia_frequente",
            "Limite de provas por nó atingido; aguarde alguns minutos.",
            retry_s,
        ));
    }

    // Z14: nó desconectado é recusa barata: vem antes da prova (não a queima).
    if !srv.conectado(no_id) {
        return Err(comandos::desconectado());
    }

    let resumo_acao = json!({ "provedor": provedor, "no_id": no_id });
    // Leo (13/12/2026): a prova só mede e liga/desliga o provedor no nó, então o
    // `desafio_id` é opcional no molde do. Com ele, vale como antes; sem ele, a sessão basta
    // e as travas de quem pede continuam (recusa auditada).
    let _prova = prova_opcional_criacao_conta(
        &srv,
        &a,
        &cred,
        "titular_reauth",
        "agente_conta.provedor_provar",
        &resumo_acao,
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    efetivar_prova_provedor(
        &srv,
        &ctx.pessoa,
        &provedor,
        no_id,
        true,
        OrigemImportacao::Rota,
    )
    .await?;

    let resp = json!({
        "ok": true,
        "provedor": provedor,
        "no_id": no_id,
        "estado": "provando",
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::ACCEPTED,
        &resp,
    );
    Ok(json_resp(StatusCode::ACCEPTED, resp))
}

// =========================================================================
// 22. POST /api/v1/config/agentes/provedores/{provedor}/liberar
// =========================================================================

pub async fn liberar_provedor(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(provedor): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["no_id", "desafio_id"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, true, true).await?;

    if !provedor_valido(&provedor) {
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Provedor desconhecido.",
            false,
        ));
    }

    let rota_idem = format!("/api/v1/config/agentes/provedores/{provedor}/liberar");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "POST", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let no_id = d["no_id"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .ok_or_else(|| erro_campo_invalido("/no_id"))?;

    let pool = srv.banco.pool_nucleo();
    let existe: Option<(String, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT estado, desligado_em, prova_ok_em FROM agentes_provedores_nos \
          WHERE no_id = ?1 AND provedor = ?2",
    )
    .bind(no_id)
    .bind(&provedor)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((est, desl_em, prova_ok_em)) = existe else {
        return Err(ErroApi::novo(
            404,
            "recurso.nao_encontrado",
            "Nenhum registro de desligamento para este provedor neste nó.",
            false,
        ));
    };
    if est != "desligado" {
        return Err(ErroApi::novo(
            409,
            "provedor.liberacao_invalida",
            "Provedor não está desligado neste nó.",
            false,
        ));
    }
    // Z14: sem prova de isolamento aprovada depois do desligamento, `trg_ag_provedores_religar`
    // recusaria o UPDATE; a recusa vem antes da prova Nível 3 (não a queima).
    if prova_ok_em.is_none_or(|p| p <= desl_em.unwrap_or(0)) {
        return Err(ErroApi::novo(
            409,
            "provedor.liberacao_invalida",
            "Provedor sem prova de isolamento aprovada depois do desligamento.",
            false,
        ));
    }

    let resumo_acao = json!({ "provedor": provedor, "no_id": no_id });
    let desafio = exigir_prova_agentes(
        &srv,
        &a,
        &cred,
        "admin_nivel3",
        "agente_conta.provedor_liberar",
        &resumo_acao,
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    let agora = util::agora_unix();
    // X1 + R6: garante `liberado_em > desligado_em` mesmo no mesmo segundo Unix e vincula o hash
    // de liberação ao `desafio_id` único (além do hash canônico da ação), permitindo 2º+ ciclo
    // legítimo de `provar` + `liberar` no mesmo `(provedor, no_id)` sem violar `trg_ag_provedores_religar`.
    let liberado_em = agora.max(desl_em.unwrap_or(0).saturating_add(1));
    let desafio_n3_hash_ciclo =
        util::sha256_hex(format!("{}:{}", desafio.desafio_id, desafio.acao_hash).as_bytes());
    // Gatilho `trg_ag_provedores_religar` garante `prova_ok_em > desligado_em`, `liberado_em > desligado_em` e novo desafio N3.
    sqlx::query(
        "UPDATE agentes_provedores_nos \
            SET estado = 'ligado', motivo = '', liberado_por = ?1, liberado_em = ?2, \
                desafio_n3_hash = ?3, desafio_n3_id = ?4, atualizado_em = ?5 \
          WHERE no_id = ?6 AND provedor = ?7",
    )
    .bind(&ctx.pessoa)
    .bind(liberado_em)
    .bind(&desafio_n3_hash_ciclo)
    .bind(&desafio.desafio_id)
    .bind(agora)
    .bind(no_id)
    .bind(&provedor)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "provedor_liberado",
        "",
        &provedor,
        no_id,
        "",
        "ok",
        "",
        "religado apos prova aprovada",
    )
    .await;
    emitir_evento_provedor(&srv, no_id, &provedor, "ligado", "", None).await;

    let resp = json!({
        "ok": true,
        "provedor": provedor,
        "no_id": no_id,
        "estado": "ligado",
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "POST",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

// =========================================================================
// 23. GET /api/v1/config/agentes/regras
// 24. PUT /api/v1/config/agentes/regras
// =========================================================================

pub async fn listar_regras(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> R {
    let a = ident.ator()?;
    let _ctx = exigir_pessoa_completa(&srv, &a, &cred, false, true, false).await?;

    let rows = sqlx::query(
        "SELECT pessoa, provedor, regra, definida_por, atualizado_em \
           FROM agentes_contas_regras ORDER BY pessoa ASC, provedor ASC",
    )
    .fetch_all(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let pessoa: String = r
            .try_get("pessoa")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let provedor: String = r
            .try_get("provedor")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let regra: String = r
            .try_get("regra")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let def_por: String = r
            .try_get("definida_por")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let atu_em: i64 = r
            .try_get("atualizado_em")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        out.push(json!({
            "pessoa": pessoa,
            "provedor": provedor,
            "regra": regra,
            "definida_por": def_por,
            "atualizado_em": atu_em,
        }));
    }
    Ok(json_resp(
        StatusCode::OK,
        json!({ "ok": true, "regras": out }),
    ))
}

pub async fn definir_regras(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["regras", "desafio_id"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, true, true).await?;

    let rota_idem = "/api/v1/config/agentes/regras";
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "PUT", rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let Some(arr) = d.get("regras").and_then(Value::as_array) else {
        return Err(erro_campo_invalido("/regras"));
    };
    if arr.is_empty() || arr.len() > 200 {
        return Err(erro_campo_invalido("/regras"));
    }

    let mut itens: Vec<(String, String, String)> = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        validar_campos_permitidos(item, &["pessoa", "provedor", "regra"])?;
        let p = item["pessoa"]
            .as_str()
            .filter(|s| util::pessoa_valida(s))
            .ok_or_else(|| erro_campo_invalido(&format!("/regras/{idx}/pessoa")))?;
        let pr = item["provedor"]
            .as_str()
            .filter(|s| provedor_valido(s))
            .ok_or_else(|| erro_campo_invalido(&format!("/regras/{idx}/provedor")))?;
        let rg = item["regra"]
            .as_str()
            .filter(|s| matches!(*s, "so_propria" | "propria_senao_time" | "sempre_time"))
            .ok_or_else(|| erro_campo_invalido(&format!("/regras/{idx}/regra")))?;
        itens.push((p.to_owned(), pr.to_owned(), rg.to_owned()));
    }

    let pool = srv.banco.pool_nucleo();
    // Valida que todas as pessoas informadas existem em `auth_contas` ANTES de consumir Nível 3.
    for (idx, (pessoa, _, _)) in itens.iter().enumerate() {
        let existe: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM auth_contas WHERE pessoa = ?1 LIMIT 1")
                .bind(pessoa)
                .fetch_optional(pool)
                .await
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if existe.is_none() {
            return Err(erro_campo_invalido(&format!("/regras/{idx}/pessoa")));
        }
    }

    let resumo_acao = json!({ "regras": d["regras"] });
    let desafio = exigir_prova_agentes(
        &srv,
        &a,
        &cred,
        "admin_nivel3",
        "agente_conta.regras",
        &resumo_acao,
        d.get("desafio_id").and_then(Value::as_str),
    )
    .await?;

    let agora = util::agora_unix();
    // H13(1a) + X3: snapshot, gravação e diff rodam atomicamente dentro de `BEGIN IMMEDIATE`,
    // impedindo que perfis em `'removendo'` de `DELETE /contas/{id}` concorrente sejam tocados.
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let padroes_antes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas_padrao")
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(0);
    let perfis_rem_antes: HashSet<(String, String)> = sqlx::query_as::<_, (String, String)>(
        "SELECT conta_id, no_id FROM agentes_contas_perfis WHERE estado_local = 'removendo'",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap_or_default()
    .into_iter()
    .collect();
    let logins_canc_antes: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT login_id FROM agentes_contas_logins WHERE estado = 'cancelado'",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap_or_default()
    .into_iter()
    .collect();

    for (pessoa, provedor, regra) in &itens {
        sqlx::query(
            "INSERT INTO agentes_contas_regras \
             (pessoa, provedor, regra, definida_por, desafio_n3_hash, desafio_n3_id, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT(pessoa, provedor) DO UPDATE SET \
                 regra = excluded.regra, \
                 definida_por = excluded.definida_por, \
                 desafio_n3_hash = excluded.desafio_n3_hash, \
                 desafio_n3_id = excluded.desafio_n3_id, \
                 atualizado_em = excluded.atualizado_em",
        )
        .bind(pessoa)
        .bind(provedor)
        .bind(regra)
        .bind(&ctx.pessoa)
        .bind(&desafio.acao_hash)
        .bind(&desafio.desafio_id)
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
    }

    let padroes_depois: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas_padrao")
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(0);
    let padroes_removidos = padroes_antes.saturating_sub(padroes_depois);

    // Captura SOMENTE perfis que esta transação moveu para `removendo` (pelos gatilhos de perda de alcance).
    let perfis_rem_novos: Vec<(String, String, String)> = sqlx::query_as::<_, (String, String, String)>(
        "SELECT conta_id, no_id, perfil_nome FROM agentes_contas_perfis WHERE estado_local = 'removendo'",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap_or_default()
    .into_iter()
    .filter(|(c, n, _)| !perfis_rem_antes.contains(&(c.clone(), n.clone())))
    .collect();

    let logins_canc_novos: Vec<(String, String)> = sqlx::query_as(
        "SELECT login_id, no_id FROM agentes_contas_logins \
          WHERE estado = 'cancelado' AND motivo_fim = 'perda_de_alcance'",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap_or_default()
    .into_iter()
    .filter(|(lid, _)| !logins_canc_antes.contains(lid))
    .collect();

    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let perfis_em_remocao = perfis_rem_novos.len();
    let contas_recomputar: HashSet<String> = perfis_rem_novos
        .iter()
        .map(|(cid, _, _)| cid.clone())
        .collect();

    // H13(1a): recomputa `estado_tecnico`/`estado_conta` das contas afetadas por perda de perfis.
    for cid in &contas_recomputar {
        let _ = recomputar_estado_conta(&srv, cid).await;
    }

    for (cid, nid, pnome) in perfis_rem_novos {
        if srv.conectado(&nid) {
            let srv_rm = srv.clone();
            tokio::spawn(async move {
                if let Ok(comandos::Resultado::Resposta(v)) = encaminhar_no(
                    &srv_rm,
                    &nid,
                    "perfil.remover",
                    json!({ "perfil": pnome }),
                    Duration::from_secs(15),
                )
                .await
                    && v["ok"] == true
                {
                    let _ = sqlx::query(
                        "DELETE FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2 AND estado_local = 'removendo'",
                    )
                    .bind(&cid)
                    .bind(&nid)
                    .execute(srv_rm.banco.pool_nucleo())
                    .await;
                    let _ = recomputar_estado_conta(&srv_rm, &cid).await;
                }
            });
        }
    }

    for (lid, nid) in logins_canc_novos {
        srv.agentes.limpar_codigo_login(&lid);
        if srv.conectado(&nid) {
            let srv_c = srv.clone();
            tokio::spawn(async move {
                let _ = encaminhar_no(
                    &srv_c,
                    &nid,
                    "perfil.login_cancelar",
                    json!({ "login": lid }),
                    Duration::from_secs(10),
                )
                .await;
            });
        }
    }

    let mut regras_out = Vec::with_capacity(itens.len());
    for (pessoa, provedor, regra) in &itens {
        auditar_agentes(
            &srv,
            &ctx.pessoa,
            "pessoa",
            "regra_definida",
            "",
            provedor,
            "",
            "",
            "ok",
            "",
            &format!("alvo={pessoa} regra={regra}"),
        )
        .await;
        regras_out.push(json!({
            "pessoa": pessoa,
            "provedor": provedor,
            "regra": regra,
        }));
    }

    let resp = json!({
        "ok": true,
        "regras": regras_out,
        "padroes_removidos": padroes_removidos,
        "perfis_em_remocao": perfis_em_remocao,
    });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "PUT",
        rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

// =========================================================================
// 25. PUT /api/v1/config/agentes/fila
// =========================================================================

pub async fn definir_fila(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(
        &d,
        &[
            "troca_automatica",
            "retornar_a_primaria",
            "esperar_no_limite",
            "estrategia",
            "redefinicao_modo",
            "redefinicao_chrome_sessao",
            "aviso_troca_versao",
            "aviso_troca",
            "itens",
            "etag_base",
        ],
    )?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let rota_idem = "/api/v1/config/agentes/fila";
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "PUT", rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }

    let troca_auto = d["troca_automatica"]
        .as_bool()
        .ok_or_else(|| erro_campo_invalido("/troca_automatica"))?;
    let retornar = d
        .get("retornar_a_primaria")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let esperar = d
        .get("esperar_no_limite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let estrategia_req: Option<crate::agentes_limites::EstrategiaFila> = match d.get("estrategia") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| erro_campo_invalido("/estrategia"))?;
            let est = crate::agentes_limites::EstrategiaFila::parse(s)
                .ok_or_else(|| erro_campo_invalido("/estrategia"))?;
            Some(est)
        }
    };
    let redef_modo_req: Option<crate::agentes_redefinicao::ModoRedefinicao> =
        match d.get("redefinicao_modo") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| erro_campo_invalido("/redefinicao_modo"))?;
                let m = crate::agentes_redefinicao::ModoRedefinicao::parse(s)
                    .ok_or_else(|| erro_campo_invalido("/redefinicao_modo"))?;
                Some(m)
            }
        };
    let redef_sessao_req: Option<String> = match d.get("redefinicao_chrome_sessao") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .map(str::trim)
                .ok_or_else(|| erro_campo_invalido("/redefinicao_chrome_sessao"))?;
            if s.len() > 64 || s.bytes().any(|b| b < 0x20 || b == 0x7F) {
                return Err(erro_campo_invalido("/redefinicao_chrome_sessao"));
            }
            Some(s.to_owned())
        }
    };
    let Some(itens_arr) = d.get("itens").and_then(Value::as_array) else {
        return Err(erro_campo_invalido("/itens"));
    };
    if itens_arr.len() > 200 {
        return Err(erro_campo_invalido("/itens"));
    }

    // A9 (revisão R1): aceita `etag_base` no corpo ou `If-Match` no cabeçalho.
    let etag_req: Option<String> = d
        .get("etag_base")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .map(|s| s.strip_prefix("W/").unwrap_or(s).trim_matches('"'))
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });

    // Valida sintaxe e unicidade de `(conta_id, posicao)` antes de abrir a transação (`X5`: sem HTTP 500 por `UNIQUE (pessoa, posicao)`).
    let mut vistos: HashSet<String> = HashSet::new();
    let mut posicoes_vistas: HashSet<i64> = HashSet::new();
    let mut itens_pre: Vec<(String, i64, bool, bool)> = Vec::with_capacity(itens_arr.len());
    for (idx, it) in itens_arr.iter().enumerate() {
        validar_campos_permitidos(it, &["conta_id", "posicao", "entra", "cobranca_confirmada"])?;
        let cid = it["conta_id"]
            .as_str()
            .filter(|s| util::id_valido(s))
            .ok_or_else(|| erro_campo_invalido(&format!("/itens/{idx}/conta_id")))?;
        if !vistos.insert(cid.to_owned()) {
            return Err(erro_campo_invalido(&format!("/itens/{idx}/conta_id")));
        }
        let pos = match it.get("posicao") {
            Some(v) => v
                .as_i64()
                .filter(|p| (1..=200).contains(p))
                .ok_or_else(|| erro_campo_invalido(&format!("/itens/{idx}/posicao")))?,
            None => (idx + 1) as i64,
        };
        if !(1..=200).contains(&pos) || !posicoes_vistas.insert(pos) {
            return Err(erro_campo_invalido(&format!("/itens/{idx}/posicao")));
        }
        let entra_b = match it.get("entra") {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| erro_campo_invalido(&format!("/itens/{idx}/entra")))?,
            None => true,
        };
        let conf_ok = match it.get("cobranca_confirmada") {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| erro_campo_invalido(&format!("/itens/{idx}/cobranca_confirmada")))?,
            None => false,
        };
        itens_pre.push((cid.to_owned(), pos, entra_b, conf_ok));
    }

    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let novo_et = novo_etag()?;
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    type FilaAtualRow = (String, Option<i64>, String, String, String, String);
    let cfg_atual: Option<FilaAtualRow> = sqlx::query_as(
        "SELECT aviso_troca_versao, aviso_troca_aceito_em, estrategia, etag, \
                redefinicao_modo, redefinicao_chrome_sessao \
           FROM agentes_fila_config WHERE pessoa = ?1",
    )
    .bind(&ctx.pessoa)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let etag_esperado: Option<String> = if let Some((_, _, _, ref etag_atual, _, _)) = cfg_atual {
        let Some(ref et_cli) = etag_req else {
            let _ = tx.rollback().await;
            return Err(ErroApi::novo(
                409,
                "conta.etag_divergente",
                "Atualizar a fila existente exige etag_base ou If-Match.",
                true,
            ));
        };
        if et_cli != etag_atual {
            let _ = tx.rollback().await;
            return Err(ErroApi::novo(
                409,
                "conta.etag_divergente",
                "A fila foi alterada concorrentemente; recarregue e tente novamente.",
                true,
            ));
        }
        Some(et_cli.clone())
    } else {
        None
    };

    let estrategia_ef: String = estrategia_req
        .map(|e| e.as_str().to_owned())
        .or_else(|| cfg_atual.as_ref().map(|(_, _, est, _, _, _)| est.clone()))
        .unwrap_or_else(|| crate::agentes_limites::ESTRATEGIA_FILA_PADRAO.to_owned());

    let redef_modo_ef: String = redef_modo_req
        .map(|m| m.as_str().to_owned())
        .or_else(|| cfg_atual.as_ref().map(|(_, _, _, _, rm, _)| rm.clone()))
        .filter(|s| crate::agentes_redefinicao::ModoRedefinicao::parse(s).is_some())
        .unwrap_or_else(|| crate::agentes_redefinicao::REDEFINICAO_MODO_PADRAO.to_owned());

    let redef_sessao_ef: String = redef_sessao_req
        .or_else(|| cfg_atual.as_ref().map(|(_, _, _, _, _, rs)| rs.clone()))
        .unwrap_or_default();

    // A9 (revisão R1) / C10-24.2: campo normativo primário `aviso_troca_versao` (compat transitória com `aviso_troca`).
    let (aviso_ver, aviso_em) = if troca_auto {
        let ja_aceito = cfg_atual
            .as_ref()
            .is_some_and(|(v, em, _, _, _, _)| v == AVISO_TROCA_AUTO_VERSAO && em.is_some());
        if let Some(ver_plana) = d.get("aviso_troca_versao").and_then(Value::as_str) {
            if ver_plana != AVISO_TROCA_AUTO_VERSAO {
                let _ = tx.rollback().await;
                return Err(ErroApi::novo(
                    422,
                    "fila.aviso_nao_aceito",
                    "Ligar troca automática exige aceite expresso do aviso vigente.",
                    false,
                ));
            }
            (ver_plana.to_owned(), Some(agora))
        } else if let Some(av) = d.get("aviso_troca").and_then(Value::as_object) {
            let ac = av.get("aceito").and_then(Value::as_bool).unwrap_or(false);
            let ver = av.get("aviso_versao").and_then(Value::as_str).unwrap_or("");
            if !ac || ver != AVISO_TROCA_AUTO_VERSAO {
                let _ = tx.rollback().await;
                return Err(ErroApi::novo(
                    422,
                    "fila.aviso_nao_aceito",
                    "Ligar troca automática exige aceite expresso do aviso vigente.",
                    false,
                ));
            }
            (ver.to_owned(), Some(agora))
        } else if ja_aceito {
            (
                AVISO_TROCA_AUTO_VERSAO.to_owned(),
                cfg_atual.as_ref().and_then(|(_, em, _, _, _, _)| *em),
            )
        } else {
            let _ = tx.rollback().await;
            return Err(ErroApi::novo(
                422,
                "fila.aviso_nao_aceito",
                "Ligar troca automática exige aceite expresso do aviso vigente.",
                false,
            ));
        }
    } else if let Some((v, em, _, _, _, _)) = cfg_atual {
        (v, em)
    } else {
        (String::new(), None)
    };

    // Valida alcance e confirmação de cobrança sob `BEGIN IMMEDIATE` (sem TOCTOU).
    let mut itens_norm: Vec<(String, i64, i64, Option<i64>)> = Vec::with_capacity(itens_pre.len());
    for (cid, pos, entra_b, conf_ok) in itens_pre {
        let alc: Option<String> = sqlx::query_scalar(
            "SELECT c.tipo FROM agentes_contas_alcance a \
               JOIN agentes_contas c ON c.conta_id = a.conta_id \
              WHERE a.pessoa = ?1 AND a.conta_id = ?2",
        )
        .bind(&ctx.pessoa)
        .bind(&cid)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        let Some(tipo_c) = alc else {
            let _ = tx.rollback().await;
            return Err(ErroApi::novo(
                422,
                "fila.conta_inacessivel",
                "Conta fora do alcance da pessoa para entrar na fila.",
                false,
            ));
        };

        let cob_em = if tipo_c == "chave_api" && entra_b {
            if !conf_ok {
                let _ = tx.rollback().await;
                return Err(ErroApi::novo(
                    422,
                    "fila.api_requer_confirmacao",
                    "Incluir conta de chave de API ativa na contingência exige cobranca_confirmada = true.",
                    false,
                ));
            }
            Some(agora)
        } else {
            None
        };
        itens_norm.push((cid, pos, if entra_b { 1 } else { 0 }, cob_em));
    }

    if let Some(ref et_esp) = etag_esperado {
        let upd = sqlx::query(
            "UPDATE agentes_fila_config \
                SET troca_automatica = ?1, retornar_a_primaria = ?2, esperar_no_limite = ?3, \
                    estrategia = ?4, redefinicao_modo = ?5, redefinicao_chrome_sessao = ?6, \
                    aviso_troca_versao = ?7, aviso_troca_aceito_em = ?8, \
                    etag = ?9, atualizado_em = ?10 \
              WHERE pessoa = ?11 AND etag = ?12",
        )
        .bind(if troca_auto { 1i64 } else { 0i64 })
        .bind(if retornar { 1i64 } else { 0i64 })
        .bind(if esperar { 1i64 } else { 0i64 })
        .bind(&estrategia_ef)
        .bind(&redef_modo_ef)
        .bind(&redef_sessao_ef)
        .bind(&aviso_ver)
        .bind(aviso_em)
        .bind(&novo_et)
        .bind(agora)
        .bind(&ctx.pessoa)
        .bind(et_esp)
        .execute(&mut *tx)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
        if upd.rows_affected() == 0 {
            let _ = tx.rollback().await;
            return Err(ErroApi::novo(
                409,
                "conta.etag_divergente",
                "A fila foi alterada concorrentemente; recarregue e tente novamente.",
                true,
            ));
        }
    } else {
        let ins = sqlx::query(
            "INSERT INTO agentes_fila_config \
             (pessoa, troca_automatica, retornar_a_primaria, esperar_no_limite, estrategia, \
              redefinicao_modo, redefinicao_chrome_sessao, \
              aviso_troca_versao, aviso_troca_aceito_em, etag, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(&ctx.pessoa)
        .bind(if troca_auto { 1i64 } else { 0i64 })
        .bind(if retornar { 1i64 } else { 0i64 })
        .bind(if esperar { 1i64 } else { 0i64 })
        .bind(&estrategia_ef)
        .bind(&redef_modo_ef)
        .bind(&redef_sessao_ef)
        .bind(&aviso_ver)
        .bind(aviso_em)
        .bind(&novo_et)
        .bind(agora)
        .execute(&mut *tx)
        .await;
        if let Err(e) = ins {
            let _ = tx.rollback().await;
            let s = e.to_string();
            if s.contains("UNIQUE") || s.contains("PRIMARY KEY") {
                return Err(ErroApi::novo(
                    409,
                    "conta.etag_divergente",
                    "A fila foi criada concorrentemente; recarregue e tente novamente.",
                    true,
                ));
            }
            return Err(traduzir_erro_sql(&e));
        }
    }

    sqlx::query("DELETE FROM agentes_fila_itens WHERE pessoa = ?1")
        .bind(&ctx.pessoa)
        .execute(&mut *tx)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;

    for (cid, pos, entra, cob_em) in &itens_norm {
        sqlx::query(
            "INSERT INTO agentes_fila_itens (pessoa, conta_id, posicao, entra, cobranca_confirmada_em) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(&ctx.pessoa)
        .bind(cid)
        .bind(pos)
        .bind(entra)
        .bind(cob_em)
        .execute(&mut *tx)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
    }

    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "fila_alterada",
        "",
        "",
        "",
        "",
        "ok",
        "",
        &format!(
            "troca_auto={troca_auto} estrategia={estrategia_ef} redef={redef_modo_ef} itens={}",
            itens_norm.len()
        ),
    )
    .await;
    srv.avisar_persistido(
        "agente_conta.fila",
        json!({ "pessoa": ctx.pessoa }),
        &ctx.pessoa,
        "",
    );

    let fila = montar_fila_json(pool, &ctx.pessoa).await?;
    let resp = json!({ "ok": true, "fila": fila });
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "PUT",
        rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

// =========================================================================
// 26. GET /api/v1/config/agentes/consumo
// =========================================================================

fn pastas_backfill_consumo_feitas() -> &'static Mutex<HashSet<String>> {
    static FEITAS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    FEITAS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Reconstrói linhas diárias zeradas (`modelo = ''` com tokens = 0) a partir do
/// `gasto_estado.turnos_recentes` já persistido em `servico_sessoes` (uma vez por banco).
async fn reconstruir_consumo_diario_de_sessoes(srv: &Srv) {
    let chave_pasta = srv.cfg.pasta_dados.to_string_lossy().into_owned();
    {
        if let Ok(g) = pastas_backfill_consumo_feitas().lock()
            && g.contains(&chave_pasta)
        {
            return;
        }
    }
    let pool = srv.banco.pool_nucleo();
    let ha_zeradas: i64 = sqlx::query_scalar(
        "SELECT EXISTS( \
           SELECT 1 FROM agentes_consumo_diario \
            WHERE modelo = '' AND turnos > 0 \
              AND tokens_entrada = 0 AND tokens_saida = 0 \
              AND tokens_cache_lida = 0 AND tokens_cache_gravada = 0 \
         )",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    if ha_zeradas == 0 {
        return;
    }
    if let Ok(mut g) = pastas_backfill_consumo_feitas().lock() {
        g.insert(chave_pasta);
    }

    let Ok(sess_rows) = sqlx::query(
        "SELECT s.sessao_id, s.dono_sessao, s.dados_json, s.atualizado_em \
           FROM servico_sessoes s \
           JOIN auth_contas a ON a.pessoa = s.dono_sessao \
          WHERE s.dados_json LIKE '%gasto_estado%'",
    )
    .fetch_all(pool)
    .await
    else {
        return;
    };
    if sess_rows.is_empty() {
        return;
    }

    let mut contas_conv: HashMap<String, String> = HashMap::new();
    if let Ok(c_rows) = sqlx::query(
        "SELECT sessao_id, conta_id FROM agentes_contas_conversas WHERE conta_id IS NOT NULL",
    )
    .fetch_all(pool)
    .await
    {
        for r in c_rows {
            if let (Ok(sid), Ok(cid)) = (
                r.try_get::<String, _>("sessao_id"),
                r.try_get::<String, _>("conta_id"),
            ) {
                contas_conv.insert(sid, cid);
            }
        }
    }

    #[derive(Default)]
    struct RecAcum {
        turnos: i64,
        sessoes: HashSet<String>,
        tok_in: i64,
        tok_out: i64,
        tok_cl: i64,
        tok_cg: i64,
        custo_micros: i64,
    }

    type ChaveDiaria = (String, String, String, String, String, String, String);
    let mut diarios: HashMap<ChaveDiaria, RecAcum> = HashMap::new();
    let mut por_origem: HashMap<(String, String, String, String, String), RecAcum> = HashMap::new();
    let mut dias_reconstruidos: HashSet<(String, String)> = HashSet::new();

    for r in sess_rows {
        let Ok(sessao_id) = r.try_get::<String, _>("sessao_id") else {
            continue;
        };
        let Ok(pessoa) = r.try_get::<String, _>("dono_sessao") else {
            continue;
        };
        let Ok(raw_json) = r.try_get::<String, _>("dados_json") else {
            continue;
        };
        let atualizado_em: i64 = r.try_get("atualizado_em").unwrap_or(0);
        let Ok(s_val) = serde_json::from_str::<Value>(&raw_json) else {
            continue;
        };
        let provedor = s_val["agente"].as_str().unwrap_or("").trim().to_owned();
        if !provedor_valido(&provedor) {
            continue;
        }
        let funcionario = s_val["delegacao"]["para"]
            .as_str()
            .or_else(|| s_val["delegacao"]["funcionario"].as_str())
            .or_else(|| s_val["funcionario"].as_str())
            .unwrap_or("")
            .trim()
            .chars()
            .take(64)
            .collect::<String>();
        let origem = classificar_origem_consumo(Some(&s_val), &Value::Null).to_owned();
        let conta_id = contas_conv.get(&sessao_id).cloned().unwrap_or_default();
        let fallback_mod = s_val["modelo"].as_str().unwrap_or("").trim();

        let Some(turnos) = s_val["gasto_estado"]["turnos_recentes"].as_array() else {
            continue;
        };
        for tr in turnos {
            let t_in = tr["tokens_entrada"].as_i64().unwrap_or(0).max(0);
            let t_out = tr["tokens_saida"].as_i64().unwrap_or(0).max(0);
            let t_cl = tr["tokens_cache_lida"].as_i64().unwrap_or(0).max(0);
            let t_cg = tr["tokens_cache_gravada"].as_i64().unwrap_or(0).max(0);
            let custo = tr["custo_micros"].as_i64().unwrap_or(0).max(0);
            if t_in == 0 && t_out == 0 && t_cl == 0 && t_cg == 0 && custo == 0 {
                continue;
            }
            let ts = tr["fim_em"]
                .as_i64()
                .filter(|&v| v > 0)
                .unwrap_or(atualizado_em);
            if ts <= 0 {
                continue;
            }
            let dia = dia_utc_de_unix(ts);
            let modelo = tr["modelo"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(fallback_mod)
                .chars()
                .take(96)
                .collect::<String>();
            let moeda = if custo > 0 && tr["origem_custo"].as_str() == Some("informado") {
                "USD".to_owned()
            } else {
                String::new()
            };
            let custo_inf = if moeda == "USD" { custo } else { 0 };

            dias_reconstruidos.insert((dia.clone(), pessoa.clone()));
            let d_ent = diarios
                .entry((
                    dia.clone(),
                    pessoa.clone(),
                    provedor.clone(),
                    conta_id.clone(),
                    modelo.clone(),
                    funcionario.clone(),
                    moeda,
                ))
                .or_default();
            d_ent.turnos += 1;
            d_ent.sessoes.insert(sessao_id.clone());
            d_ent.tok_in += t_in;
            d_ent.tok_out += t_out;
            d_ent.tok_cl += t_cl;
            d_ent.tok_cg += t_cg;
            d_ent.custo_micros += custo_inf;

            let o_ent = por_origem
                .entry((
                    dia,
                    pessoa.clone(),
                    origem.clone(),
                    provedor.clone(),
                    modelo,
                ))
                .or_default();
            o_ent.turnos += 1;
            o_ent.sessoes.insert(sessao_id.clone());
            o_ent.tok_in += t_in;
            o_ent.tok_out += t_out;
            o_ent.tok_cl += t_cl;
            o_ent.tok_cg += t_cg;
            o_ent.custo_micros += custo_inf;
        }
    }

    if dias_reconstruidos.is_empty() {
        return;
    }
    let agora = util::agora_unix();
    let Ok(mut tx) = pool.begin().await else {
        return;
    };
    for (dia, pessoa) in &dias_reconstruidos {
        let _ = sqlx::query(
            "DELETE FROM agentes_consumo_diario \
              WHERE dia = ?1 AND pessoa = ?2 AND modelo = '' \
                AND tokens_entrada = 0 AND tokens_saida = 0 \
                AND tokens_cache_lida = 0 AND tokens_cache_gravada = 0",
        )
        .bind(dia)
        .bind(pessoa)
        .execute(&mut *tx)
        .await;
        let _ = sqlx::query(
            "DELETE FROM agentes_consumo_origem_diario \
              WHERE dia = ?1 AND pessoa = ?2 AND modelo = '' \
                AND tokens_entrada = 0 AND tokens_saida = 0 \
                AND tokens_cache_lida = 0 AND tokens_cache_gravada = 0",
        )
        .bind(dia)
        .bind(pessoa)
        .execute(&mut *tx)
        .await;
    }
    for ((dia, pessoa, provedor, conta_id, modelo, funcionario, moeda), ac) in diarios {
        let _ = sqlx::query(
            "INSERT INTO agentes_consumo_diario \
             (dia, pessoa, provedor, conta_id, modelo, funcionario, moeda, \
              turnos, sessoes, tokens_entrada, tokens_saida, tokens_cache_lida, \
              tokens_cache_gravada, custo_micros, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) \
             ON CONFLICT(dia, pessoa, provedor, conta_id, modelo, funcionario, moeda) DO UPDATE SET \
                 turnos = MAX(agentes_consumo_diario.turnos, excluded.turnos), \
                 sessoes = MAX(agentes_consumo_diario.sessoes, excluded.sessoes), \
                 tokens_entrada = MAX(agentes_consumo_diario.tokens_entrada, excluded.tokens_entrada), \
                 tokens_saida = MAX(agentes_consumo_diario.tokens_saida, excluded.tokens_saida), \
                 tokens_cache_lida = MAX(agentes_consumo_diario.tokens_cache_lida, excluded.tokens_cache_lida), \
                 tokens_cache_gravada = MAX(agentes_consumo_diario.tokens_cache_gravada, excluded.tokens_cache_gravada), \
                 custo_micros = MAX(agentes_consumo_diario.custo_micros, excluded.custo_micros), \
                 atualizado_em = excluded.atualizado_em",
        )
        .bind(&dia)
        .bind(&pessoa)
        .bind(&provedor)
        .bind(&conta_id)
        .bind(&modelo)
        .bind(&funcionario)
        .bind(&moeda)
        .bind(ac.turnos)
        .bind(i64::try_from(ac.sessoes.len()).unwrap_or(i64::MAX))
        .bind(ac.tok_in)
        .bind(ac.tok_out)
        .bind(ac.tok_cl)
        .bind(ac.tok_cg)
        .bind(ac.custo_micros)
        .bind(agora)
        .execute(&mut *tx)
        .await;
    }
    for ((dia, pessoa, origem, provedor, modelo), ac) in por_origem {
        let _ = sqlx::query(
            "INSERT INTO agentes_consumo_origem_diario \
             (dia, pessoa, origem, provedor, modelo, \
              turnos, sessoes, tokens_entrada, tokens_saida, tokens_cache_lida, \
              tokens_cache_gravada, custo_micros, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             ON CONFLICT(dia, pessoa, origem, provedor, modelo) DO UPDATE SET \
                 turnos = MAX(agentes_consumo_origem_diario.turnos, excluded.turnos), \
                 sessoes = MAX(agentes_consumo_origem_diario.sessoes, excluded.sessoes), \
                 tokens_entrada = MAX(agentes_consumo_origem_diario.tokens_entrada, excluded.tokens_entrada), \
                 tokens_saida = MAX(agentes_consumo_origem_diario.tokens_saida, excluded.tokens_saida), \
                 tokens_cache_lida = MAX(agentes_consumo_origem_diario.tokens_cache_lida, excluded.tokens_cache_lida), \
                 tokens_cache_gravada = MAX(agentes_consumo_origem_diario.tokens_cache_gravada, excluded.tokens_cache_gravada), \
                 custo_micros = MAX(agentes_consumo_origem_diario.custo_micros, excluded.custo_micros), \
                 atualizado_em = excluded.atualizado_em",
        )
        .bind(&dia)
        .bind(&pessoa)
        .bind(&origem)
        .bind(&provedor)
        .bind(&modelo)
        .bind(ac.turnos)
        .bind(i64::try_from(ac.sessoes.len()).unwrap_or(i64::MAX))
        .bind(ac.tok_in)
        .bind(ac.tok_out)
        .bind(ac.tok_cl)
        .bind(ac.tok_cg)
        .bind(ac.custo_micros)
        .bind(agora)
        .execute(&mut *tx)
        .await;
    }
    let _ = tx.commit().await;
    srv.agentes.invalidar_cache_consumo();
}

/// X5: valida estritamente o formato canônico `YYYY-MM-DD` (10 bytes ASCII com zeros à esquerda,
/// compatível com comparação lexicográfica SQLite em `agentes_consumo_diario.dia`).
fn parse_data_ymd(s: &str) -> Option<time::Date> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    if !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let ano: i32 = s[0..4].parse().ok()?;
    if !(1970..=9999).contains(&ano) {
        return None;
    }
    let mes_n: u8 = s[5..7].parse().ok()?;
    let dia: u8 = s[8..10].parse().ok()?;
    let mes = time::Month::try_from(mes_n).ok()?;
    time::Date::from_calendar_date(ano, mes, dia).ok()
}

pub async fn obter_consumo(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> R {
    let a = ident.ator()?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, false, false, false).await?;

    let escopo = param_query(&uri, "escopo").unwrap_or("minha");
    if escopo != "minha" && escopo != "instalacao" {
        return Err(erro_campo_invalido("/escopo"));
    }
    if escopo == "instalacao" && !ctx.admin {
        return Err(ErroApi::novo(
            403,
            "conta.requer_administrador",
            "Escopo instalacao exige administrador.",
            false,
        ));
    }

    let agrupar = param_query(&uri, "agrupar").unwrap_or("modelo");
    if !matches!(
        agrupar,
        "modelo" | "conta" | "provedor" | "funcionario" | "origem"
    ) {
        return Err(erro_campo_invalido("/agrupar"));
    }

    let agora = util::agora_unix();
    let ate_str = param_query(&uri, "ate")
        .map(str::to_owned)
        .unwrap_or_else(|| dia_utc_de_unix(agora));
    let de_str = param_query(&uri, "de")
        .map(str::to_owned)
        .unwrap_or_else(|| dia_utc_de_unix(agora.saturating_sub(29 * 86_400)));

    let Some(dt_de) = parse_data_ymd(&de_str) else {
        return Err(erro_campo_invalido("/de"));
    };
    let Some(dt_ate) = parse_data_ymd(&ate_str) else {
        return Err(erro_campo_invalido("/ate"));
    };
    if dt_ate < dt_de {
        return Err(erro_campo_invalido("/de"));
    }
    let dias = (dt_ate - dt_de).whole_days() + 1;
    let teto_dias = if escopo == "instalacao" { 31 } else { 92 };
    if dias > teto_dias {
        return Err(erro_campo_invalido("/de"));
    }

    // M11 (revisão R1) / C10-24.5: cache em memória de 60 s por chave de consulta
    // (invalidado em `processar_turno_fim` quando chega consumo novo).
    let cache_key = format!(
        "{escopo}:{}:{agrupar}:{de_str}:{ate_str}",
        if escopo == "instalacao" {
            "*"
        } else {
            &ctx.pessoa
        }
    );
    if let Some(cached) = srv.agentes.ler_cache_consumo(&cache_key) {
        return Ok(json_resp(StatusCode::OK, cached));
    }

    let pool = srv.banco.pool_nucleo();
    reconstruir_consumo_diario_de_sessoes(&srv).await;
    let tabela_precos = crate::gasto::TabelaPrecos::carregar_do_banco(pool).await;

    #[derive(Default)]
    struct Acum {
        turnos: i64,
        sessoes: i64,
        tok_in: i64,
        tok_out: i64,
        tok_cl: i64,
        tok_cg: i64,
        custo_inf: i64,
        custo_est: i64,
    }

    let estimar_micros_linha = |prov: &str,
                                mod_s: &str,
                                t_in: i64,
                                t_out: i64,
                                t_cl: i64,
                                t_cg: i64,
                                custo_inf: i64,
                                moeda: &str|
     -> i64 {
        if custo_inf > 0 && moeda.eq_ignore_ascii_case("USD") {
            return custo_inf;
        }
        if let Some(preco) = tabela_precos.resolver(prov, mod_s) {
            let tk = crate::gasto::TokensTurnoNormalizados {
                entrada: t_in.max(0) as u64,
                saida: t_out.max(0) as u64,
                cache_lida: t_cl.max(0) as u64,
                cache_gravada: t_cg.max(0) as u64,
                total: (t_in.max(0) + t_out.max(0) + t_cl.max(0) + t_cg.max(0)) as u64,
            };
            crate::gasto::estimar_micros(tk, preco) as i64
        } else {
            0
        }
    };

    let mut total = Acum::default();
    let mut custos_map: BTreeMap<String, i64> = BTreeMap::new();
    let mut grupos: HashMap<String, Acum> = HashMap::new();
    let mut por_dia_map: BTreeMap<String, Acum> = BTreeMap::new();

    if agrupar == "origem" {
        let rows = if escopo == "instalacao" {
            sqlx::query(
                "SELECT dia, origem, provedor, modelo, \
                        turnos, sessoes, tokens_entrada, tokens_saida, \
                        tokens_cache_lida, tokens_cache_gravada, custo_micros \
                   FROM agentes_consumo_origem_diario \
                  WHERE dia >= ?1 AND dia <= ?2",
            )
            .bind(&de_str)
            .bind(&ate_str)
            .fetch_all(pool)
            .await
        } else {
            sqlx::query(
                "SELECT dia, origem, provedor, modelo, \
                        turnos, sessoes, tokens_entrada, tokens_saida, \
                        tokens_cache_lida, tokens_cache_gravada, custo_micros \
                   FROM agentes_consumo_origem_diario \
                  WHERE pessoa = ?1 AND dia >= ?2 AND dia <= ?3",
            )
            .bind(&ctx.pessoa)
            .bind(&de_str)
            .bind(&ate_str)
            .fetch_all(pool)
            .await
        }
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        for r in rows {
            let dia_s: String = r
                .try_get("dia")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let orig: String = r
                .try_get("origem")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let prov: String = r
                .try_get("provedor")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let mod_s: String = r
                .try_get("modelo")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let turnos: i64 = r
                .try_get("turnos")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let sessoes: i64 = r
                .try_get("sessoes")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let t_in: i64 = r
                .try_get("tokens_entrada")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let t_out: i64 = r
                .try_get("tokens_saida")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let t_cl: i64 = r
                .try_get("tokens_cache_lida")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let t_cg: i64 = r
                .try_get("tokens_cache_gravada")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let custo: i64 = r
                .try_get("custo_micros")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let moeda = if custo > 0 { "USD" } else { "" };
            let custo_est =
                estimar_micros_linha(&prov, &mod_s, t_in, t_out, t_cl, t_cg, custo, moeda);

            total.turnos += turnos;
            total.sessoes += sessoes;
            total.tok_in += t_in;
            total.tok_out += t_out;
            total.tok_cl += t_cl;
            total.tok_cg += t_cg;
            total.custo_inf += custo;
            total.custo_est += custo_est;
            if custo > 0 {
                *custos_map.entry("USD".to_owned()).or_insert(0) += custo;
            }

            let ent = grupos.entry(orig).or_default();
            ent.turnos += turnos;
            ent.sessoes += sessoes;
            ent.tok_in += t_in;
            ent.tok_out += t_out;
            ent.tok_cl += t_cl;
            ent.tok_cg += t_cg;
            ent.custo_inf += custo;
            ent.custo_est += custo_est;

            let d_ent = por_dia_map.entry(dia_s).or_default();
            d_ent.turnos += turnos;
            d_ent.sessoes += sessoes;
            d_ent.tok_in += t_in;
            d_ent.tok_out += t_out;
            d_ent.tok_cl += t_cl;
            d_ent.tok_cg += t_cg;
            d_ent.custo_inf += custo;
            d_ent.custo_est += custo_est;
        }
    } else {
        let rows = if escopo == "instalacao" {
            sqlx::query(
                "SELECT dia, provedor, conta_id, modelo, funcionario, moeda, \
                        turnos, sessoes, tokens_entrada, tokens_saida, \
                        tokens_cache_lida, tokens_cache_gravada, custo_micros \
                   FROM agentes_consumo_diario \
                  WHERE dia >= ?1 AND dia <= ?2",
            )
            .bind(&de_str)
            .bind(&ate_str)
            .fetch_all(pool)
            .await
        } else {
            sqlx::query(
                "SELECT dia, provedor, conta_id, modelo, funcionario, moeda, \
                        turnos, sessoes, tokens_entrada, tokens_saida, \
                        tokens_cache_lida, tokens_cache_gravada, custo_micros \
                   FROM agentes_consumo_diario \
                  WHERE pessoa = ?1 AND dia >= ?2 AND dia <= ?3",
            )
            .bind(&ctx.pessoa)
            .bind(&de_str)
            .bind(&ate_str)
            .fetch_all(pool)
            .await
        }
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        for r in rows {
            let dia_s: String = r
                .try_get("dia")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let prov: String = r
                .try_get("provedor")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let cid: String = r
                .try_get("conta_id")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let mod_s: String = r
                .try_get("modelo")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let func: String = r
                .try_get("funcionario")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let moeda: String = r
                .try_get("moeda")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let turnos: i64 = r
                .try_get("turnos")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let sessoes: i64 = r
                .try_get("sessoes")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let t_in: i64 = r
                .try_get("tokens_entrada")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let t_out: i64 = r
                .try_get("tokens_saida")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let t_cl: i64 = r
                .try_get("tokens_cache_lida")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let t_cg: i64 = r
                .try_get("tokens_cache_gravada")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let custo: i64 = r
                .try_get("custo_micros")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let custo_est =
                estimar_micros_linha(&prov, &mod_s, t_in, t_out, t_cl, t_cg, custo, &moeda);

            total.turnos += turnos;
            total.sessoes += sessoes;
            total.tok_in += t_in;
            total.tok_out += t_out;
            total.tok_cl += t_cl;
            total.tok_cg += t_cg;
            total.custo_inf += custo;
            total.custo_est += custo_est;
            if !moeda.is_empty() {
                *custos_map.entry(moeda).or_insert(0) += custo;
            }

            let chave = match agrupar {
                "conta" => cid,
                "provedor" => prov,
                "funcionario" => func,
                _ => mod_s,
            };
            let ent = grupos.entry(chave).or_default();
            ent.turnos += turnos;
            ent.sessoes += sessoes;
            ent.tok_in += t_in;
            ent.tok_out += t_out;
            ent.tok_cl += t_cl;
            ent.tok_cg += t_cg;
            ent.custo_inf += custo;
            ent.custo_est += custo_est;

            let d_ent = por_dia_map.entry(dia_s).or_default();
            d_ent.turnos += turnos;
            d_ent.sessoes += sessoes;
            d_ent.tok_in += t_in;
            d_ent.tok_out += t_out;
            d_ent.tok_cl += t_cl;
            d_ent.tok_cg += t_cg;
            d_ent.custo_inf += custo;
            d_ent.custo_est += custo_est;
        }
    }

    let total_tokens = (total.tok_in + total.tok_out) as f64;
    let total_turnos = total.turnos as f64;
    let mut linhas_vec: Vec<(String, Acum)> = grupos.into_iter().collect();
    linhas_vec.sort_by(|a, b| {
        b.1.custo_est
            .cmp(&a.1.custo_est)
            .then_with(|| (b.1.tok_in + b.1.tok_out).cmp(&(a.1.tok_in + a.1.tok_out)))
            .then_with(|| b.1.turnos.cmp(&a.1.turnos))
            .then_with(|| a.0.cmp(&b.0))
    });

    let linhas: Vec<Value> = linhas_vec
        .into_iter()
        .map(|(chave, ac)| {
            let pct = if total_tokens > 0.0 {
                ((((ac.tok_in + ac.tok_out) as f64) * 1000.0 / total_tokens).round()) / 10.0
            } else if total_turnos > 0.0 {
                (((ac.turnos as f64) * 1000.0 / total_turnos).round()) / 10.0
            } else {
                0.0
            };
            json!({
                "chave": chave,
                "turnos": ac.turnos,
                "sessoes": ac.sessoes,
                "tokens_entrada": ac.tok_in,
                "tokens_saida": ac.tok_out,
                "tokens_cache_lida": ac.tok_cl,
                "tokens_cache_gravada": ac.tok_cg,
                "custo_micros": ac.custo_inf,
                "custo_estimado_micros": ac.custo_est,
                "custo_usd": crate::gasto::micros_para_usd(ac.custo_est.max(0) as u64),
                "participacao_pct": pct,
            })
        })
        .collect();

    let por_dia: Vec<Value> = por_dia_map
        .into_iter()
        .map(|(dia_s, ac)| {
            json!({
                "dia": dia_s,
                "turnos": ac.turnos,
                "sessoes": ac.sessoes,
                "tokens_entrada": ac.tok_in,
                "tokens_saida": ac.tok_out,
                "tokens_cache_lida": ac.tok_cl,
                "tokens_cache_gravada": ac.tok_cg,
                "custo_micros": ac.custo_inf,
                "custo_estimado_micros": ac.custo_est,
                "custo_usd": crate::gasto::micros_para_usd(ac.custo_est.max(0) as u64),
            })
        })
        .collect();

    let custos: Vec<Value> = custos_map
        .into_iter()
        .map(|(moeda, custo_micros)| json!({ "moeda": moeda, "custo_micros": custo_micros }))
        .collect();

    let resp_val = json!({
        "ok": true,
        "de": de_str,
        "ate": ate_str,
        "agrupar": agrupar,
        "total": {
            "turnos": total.turnos,
            "sessoes": total.sessoes,
            "tokens_entrada": total.tok_in,
            "tokens_saida": total.tok_out,
            "tokens_cache_lida": total.tok_cl,
            "tokens_cache_gravada": total.tok_cg,
            "custo_estimado_micros": total.custo_est,
            "custo_usd": crate::gasto::micros_para_usd(total.custo_est.max(0) as u64),
        },
        "custos": custos,
        "linhas": linhas,
        "por_dia": por_dia,
        // : régua do `%` da semana de uma conta 20x (some sem base).
        "semanal_20x": crate::gasto_semanal::base_guardada(&srv),
    });
    srv.agentes
        .gravar_cache_consumo(cache_key, resp_val.clone());
    Ok(json_resp(StatusCode::OK, resp_val))
}

// =========================================================================
// 27. GET /api/v1/sessoes/{sessao}/conta
// 28. PUT /api/v1/sessoes/{sessao}/conta
// =========================================================================

async fn montar_conta_sessao_json(
    srv: &Srv,
    pessoa: &str,
    sessao_id: &str,
    sess: &Value,
) -> Result<Value, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let no_id = sess["no"].as_str().unwrap_or_default();
    let provedor_sess = sess["agente"].as_str().unwrap_or_default();
    let estado_sess = sess["estado"].as_str().unwrap_or("livre");

    let conv: Option<(Option<String>, String, String, String, String)> = sqlx::query_as(
        "SELECT conta_id, conta_anterior, escolha, etag, provedor \
           FROM agentes_contas_conversas WHERE sessao_id = ?1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let (conta_id_opt, conta_anterior, escolha, etag, provedor) = match conv {
        Some((cid, ant, esc, et, pr)) => (cid, ant, esc, et, pr),
        None => (
            None,
            String::new(),
            "padrao".to_owned(),
            util::sha256_hex(format!("sem-conv:{sessao_id}").as_bytes())[..16].to_owned(),
            provedor_sess.to_owned(),
        ),
    };

    // Consulta: `estado_conta` é da conta inteira (um perfil `pronto` em qualquer nó dá
    // `ativa`, e `pausada` mascara); o aviso `conta.estado` é do perfil no nó da conversa.
    // `estado_no` é esse mesmo recorte, durável: `estado_local` do perfil da conta no nó desta
    // sessão, `null` quando a conta não tem perfil neste nó.
    let conta_obj = if let Some(ref cid) = conta_id_opt {
        sqlx::query_as::<_, (String, String, String, String, Option<String>)>(
            "SELECT c.conta_id, c.apelido, c.tipo, c.estado_conta, \
                    (SELECT f.estado_local FROM agentes_contas_perfis f \
                      WHERE f.conta_id = c.conta_id AND f.no_id = ?2 LIMIT 1) AS estado_no \
               FROM agentes_contas c WHERE c.conta_id = ?1",
        )
        .bind(cid)
        .bind(no_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
        .map(|(id, ap, tp, st, estado_no)| {
            json!({
                "conta_id": id,
                "apelido": ap,
                "tipo": tp,
                "estado_conta": st,
                "estado_no": estado_no,
            })
        })
        .unwrap_or(Value::Null)
    } else {
        Value::Null
    };

    let (pode_trocar, motivo_nao_troca) =
        if matches!(estado_sess, "rodando" | "esperando_permissao") {
            (false, Some("em_turno"))
        } else if estado_sess == "fechada" {
            (false, Some("sessao_fechada"))
        } else {
            (true, None)
        };

    // Opções do mesmo provedor ao alcance da pessoa.
    let cands = sqlx::query(
        "SELECT c.conta_id, c.apelido, c.tipo, c.escopo_conta, c.estado_conta, c.pausada, c.ciclo, \
                (SELECT f.estado_local FROM agentes_contas_perfis f \
                  WHERE f.conta_id = c.conta_id AND f.no_id = ?1 LIMIT 1) AS est_no \
           FROM agentes_contas_alcance a \
           JOIN agentes_contas c ON c.conta_id = a.conta_id \
          WHERE a.pessoa = ?2 AND c.provedor = ?3 \
          ORDER BY c.prioridade ASC, c.criada_em ASC",
    )
    .bind(no_id)
    .bind(pessoa)
    .bind(&provedor)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut opcoes = Vec::with_capacity(cands.len());
    for r in cands {
        let cid: String = r
            .try_get("conta_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let ap: String = r
            .try_get("apelido")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let tp: String = r
            .try_get("tipo")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let esc: String = r
            .try_get("escopo_conta")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let st: String = r
            .try_get("estado_conta")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let pausada: i64 = r
            .try_get("pausada")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let ciclo: String = r
            .try_get("ciclo")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let est_no: Option<String> = r
            .try_get("est_no")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;

        let (sel, mot) = if ciclo != "vigente" {
            (false, Some("conta.indisponivel"))
        } else if pausada == 1 {
            (false, Some("conta.pausada"))
        } else if st == "login_vencido" {
            (false, Some("conta.login_vencido"))
        } else if st != "ativa" {
            (false, Some("conta.indisponivel"))
        } else if tp == "chave_api" {
            if est_no.is_none() || est_no.as_deref() == Some("pronto") {
                (true, None)
            } else {
                (false, Some("conta.indisponivel"))
            }
        } else if tp != "sem_conta" && est_no.as_deref() != Some("pronto") {
            (false, Some("conta.sem_perfil_no_no"))
        } else {
            (true, None)
        };

        opcoes.push(json!({
            "conta_id": cid,
            "apelido": ap,
            "tipo": tp,
            "escopo_conta": esc,
            "selecionavel": sel,
            "motivo": mot,
        }));
    }

    Ok(json!({
        "ok": true,
        "sessao": sessao_id,
        "provedor": provedor,
        "conta": conta_obj,
        "conta_anterior": conta_anterior,
        "escolha": escolha,
        "pode_trocar": pode_trocar,
        "motivo_nao_troca": motivo_nao_troca,
        "opcoes": opcoes,
        "etag": etag,
    }))
}

pub async fn obter_conta_sessao(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(sessao_id): Path<String>,
) -> R {
    let a = ident.ator()?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, false, false, false).await?;
    let sess = api::sessao_autorizada(&srv, &a, &sessao_id, false).await?;
    let resp = montar_conta_sessao_json(&srv, &ctx.pessoa, &sessao_id, &sess).await?;
    Ok(json_resp(StatusCode::OK, resp))
}

pub async fn trocar_conta_sessao(
    State(srv): State<Arc<Srv>>,
    headers: HeaderMap,
    _uri: Uri,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(sessao_id): Path<String>,
    body: Bytes,
) -> R {
    let a = ident.ator()?;
    let d = ler_corpo_json(&body)?;
    validar_campos_permitidos(&d, &["conta_id", "etag_base"])?;
    let ctx = exigir_pessoa_completa(&srv, &a, &cred, true, false, false).await?;

    let rota_idem = format!("/api/v1/sessoes/{sessao_id}/conta");
    let corpo_hash = util::sha256_hex(d.to_string().as_bytes());

    let conta_alvo = d["conta_id"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .ok_or_else(|| erro_campo_invalido("/conta_id"))?;
    let etag_base = d["etag_base"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| erro_campo_invalido("/etag_base"))?;

    // Trava por sessão: serializa contra `sessao.enviar`, `sessao.fechar`, failover e retomada (`TC10-36`).
    let trava = srv.agentes.trava_sessao(&sessao_id);
    let _guarda = trava.lock().await;

    let sess = api::sessao_autorizada(&srv, &a, &sessao_id, true).await?;
    // X6: idempotência só roda APÓS autenticação + autorização na sessão.
    let (chave_idem, replay) =
        checar_idempotencia(&srv, &ctx.pessoa, "PUT", &rota_idem, &headers, &corpo_hash)?;
    if let Some(resp) = replay {
        return Ok(resp);
    }
    let estado_sess = sess["estado"].as_str().unwrap_or("livre");
    if matches!(estado_sess, "rodando" | "esperando_permissao") {
        return Err(ErroApi::novo(
            409,
            "conta.troca_em_turno",
            "Não é possível trocar a conta enquanto a conversa está em turno.",
            true,
        ));
    }

    let no_id = sess["no"].as_str().unwrap_or_default().to_owned();
    let provedor_sess = sess["agente"].as_str().unwrap_or_default().to_owned();
    let pool = srv.banco.pool_nucleo();

    let conv_atual: Option<(Option<String>, String)> =
        sqlx::query_as("SELECT conta_id, etag FROM agentes_contas_conversas WHERE sessao_id = ?1")
            .bind(&sessao_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let etag_atual = match &conv_atual {
        Some((_, et)) => et.clone(),
        None => util::sha256_hex(format!("sem-conv:{sessao_id}").as_bytes())[..16].to_owned(),
    };
    if etag_atual != etag_base {
        return Err(ErroApi::novo(
            409,
            "conta.etag_divergente",
            "A conta da conversa mudou concorrentemente; recarregue e tente novamente.",
            true,
        ));
    }

    // Valida conta alvo: existe, mesmo provedor, alcance, ativa, perfil pronto no nó.
    type ContaAlvoRow = (String, String, Option<String>, String, String, i64, String);
    let alvo_row: Option<ContaAlvoRow> = sqlx::query_as(
        "SELECT provedor, escopo_conta, dono_pessoa, tipo, estado_conta, pausada, ciclo \
               FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(conta_alvo)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((prov_alvo, esc_alvo, dono_alvo, tipo_alvo, st_alvo, pausada_alvo, ciclo_alvo)) =
        alvo_row
    else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta alvo não encontrada.",
            false,
        ));
    };

    let alcanca: bool = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM agentes_contas_alcance WHERE pessoa = ?1 AND conta_id = ?2",
    )
    .bind(&ctx.pessoa)
    .bind(conta_alvo)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .is_some();

    if !alcanca {
        // M4 (revisão R1) / C10-15.6: sem oráculo para conta pessoal alheia OU conta do time
        // fora da visibilidade da pessoa (`404`); `403 conta.sem_alcance` só se a pessoa a enxerga.
        if esc_alvo == "pessoal" && dono_alvo.as_deref() != Some(ctx.pessoa.as_str()) {
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta não encontrada.",
                false,
            ));
        }
        if esc_alvo == "time"
            && !pessoa_ve_conta_time(pool, &ctx.pessoa, conta_alvo, ctx.admin).await?
        {
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta não encontrada.",
                false,
            ));
        }
        return Err(ErroApi::novo(
            403,
            "conta.sem_alcance",
            "Sem alcance para usar esta conta nesta conversa.",
            false,
        ));
    }

    if prov_alvo != provedor_sess {
        return Err(ErroApi::novo(
            422,
            "conta.provedor_diferente",
            "Não é possível trocar para uma conta de outro provedor.",
            false,
        ));
    }

    let (prov_desl, _, mot_desl) = estado_provedor_no_no(pool, &no_id, &prov_alvo).await?;
    if prov_desl {
        return Err(erro_com_detalhes(
            409,
            "provedor.desligado_no_no",
            "Este provedor está desligado neste nó.",
            false,
            json!({ "motivo": mot_desl.unwrap_or_else(|| "isolamento_reprovado".to_owned()) }),
        ));
    }

    if ciclo_alvo != "vigente" {
        return Err(ErroApi::novo(
            422,
            "conta.indisponivel",
            "Conta indisponível.",
            false,
        ));
    }
    if pausada_alvo == 1 {
        return Err(ErroApi::novo(422, "conta.pausada", "Conta pausada.", false));
    }
    if st_alvo == "login_vencido" {
        return Err(ErroApi::novo(
            422,
            "conta.login_vencido",
            "Login da conta vencido.",
            false,
        ));
    }
    if st_alvo != "ativa" {
        return Err(ErroApi::novo(
            422,
            "conta.indisponivel",
            "Conta indisponível.",
            false,
        ));
    }

    if !srv.conectado(&no_id) {
        return Err(comandos::desconectado());
    }

    let area_sessao: String = sqlx::query_scalar(
        "SELECT COALESCE(area_id, '') FROM servico_sessoes WHERE sessao_id = ?1",
    )
    .bind(&sessao_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .unwrap_or_default();
    crate::agentes_concessoes::verificar_area_concessao(
        &srv,
        &ctx.pessoa,
        conta_alvo,
        &area_sessao,
    )
    .await?;

    // M2 + C2-R2: `sem_conta` e `chave_api` materializam sob demanda no nó (nunca perfil vazio).
    let perfil_alvo = if tipo_alvo == "sem_conta" {
        assegurar_perfil_sem_conta_no_no(&srv, &no_id, &prov_alvo, conta_alvo, &ctx.pessoa).await?
    } else if tipo_alvo == "chave_api" {
        assegurar_perfil_chave_api_no_no(&srv, &no_id, &prov_alvo, conta_alvo, &ctx.pessoa).await?
    } else {
        let pn: Option<(String, String)> = sqlx::query_as(
            "SELECT perfil_nome, estado_local FROM agentes_contas_perfis \
              WHERE conta_id = ?1 AND no_id = ?2",
        )
        .bind(conta_alvo)
        .bind(&no_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        match pn {
            Some((p, est)) if est == "pronto" => p,
            _ => {
                return Err(ErroApi::novo(
                    422,
                    "conta.sem_perfil_no_no",
                    "A conta escolhida não tem perfil pronto neste nó.",
                    false,
                ));
            }
        }
    };

    // H8(2): captura perfil e tipo da conta anterior antes de `sessao.trocar_perfil` para compensação
    // automática no nó se a gravação no banco falhar (422 de gatilho ou 409 de ETag).
    let antiga_opt = conv_atual.as_ref().and_then(|(c, _)| c.clone());
    let mut perfil_anterior: Option<String> = sess["perfil"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut conta_ant_eh_chave = false;
    if let Some(ref cid_ant) = antiga_opt {
        let info_ant: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT c.tipo, (SELECT f.perfil_nome FROM agentes_contas_perfis f \
                              WHERE f.conta_id = c.conta_id AND f.no_id = ?2 LIMIT 1) \
               FROM agentes_contas c WHERE c.conta_id = ?1",
        )
        .bind(cid_ant)
        .bind(&no_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        if let Some((tp_ant, p_ant)) = info_ant {
            conta_ant_eh_chave = tp_ant == "chave_api";
            if perfil_anterior.is_none() {
                perfil_anterior = p_ant;
            }
        }
    }

    // C3 (revisão R1): guarda RAII para `chave_api` durante `sessao.trocar_perfil`.
    let _guarda_chave = if tipo_alvo == "chave_api" && !perfil_alvo.is_empty() {
        Some(GuardaAberturaChaveEmVoo::entrar(
            srv.agentes.clone(),
            &no_id,
            &perfil_alvo,
            conta_alvo,
            &ctx.pessoa,
        ))
    } else {
        None
    };

    // Encaminha `sessao.trocar_perfil` ao nó. A linha no banco só muda se o nó responder `ok: true` (`TC10-20`, `TC10-36`).
    let r = encaminhar_no(
        &srv,
        &no_id,
        "sessao.trocar_perfil",
        json!({ "sessao": sessao_id, "perfil": perfil_alvo }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(25)),
    )
    .await?;
    drop(_guarda_chave);

    let (renovou_acp, perfil_ant_resp) = match r {
        comandos::Resultado::Resposta(v) if v["ok"] == true => (
            crate::agentes_limites::resultado_troca_renovou_acp(&v),
            v["resultado"]["perfil_anterior"]
                .as_str()
                .map(str::to_owned),
        ),
        comandos::Resultado::Resposta(v) => {
            let cod = v["erro"]["codigo"].as_str().unwrap_or("");
            if cod == "sessao.em_turno" {
                return Err(ErroApi::novo(
                    409,
                    "conta.troca_em_turno",
                    "O nó informou que a sessão está em turno.",
                    true,
                ));
            }
            if cod == "no.interno" {
                // C10-26.11 / TC10-36: nó antigo sem EP10-17 — relê estado da sessão antes de responder.
                if let Ok(Some(s_relida)) = srv.banco.ler::<Value>(SESSOES, &sessao_id)
                    && matches!(
                        s_relida["estado"].as_str(),
                        Some("rodando" | "esperando_permissao")
                    )
                {
                    return Err(ErroApi::novo(
                        409,
                        "conta.troca_em_turno",
                        "A conversa entrou em turno; conta mantida.",
                        true,
                    ));
                }
            }
            return Err(ErroApi::do_no_pub(&v["erro"]));
        }
        comandos::Resultado::EmAndamento { .. } => {
            return Err(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Troca de perfil em andamento no nó; conta mantida até confirmação.",
                true,
            ));
        }
    };

    let agora = util::agora_unix();
    let novo_et = novo_etag()?;
    let antiga = antiga_opt.clone().unwrap_or_default();

    let _ = garantir_no_em_nos_usuarios_so(&srv, &no_id).await;
    let res_db: Result<(), ErroApi> = if conv_atual.is_some() {
        // M4 (revisão R1): CAS `AND etag = ?` protege contra atualização concorrente.
        match sqlx::query(
            "UPDATE agentes_contas_conversas \
                SET conta_anterior = CASE WHEN conta_id IS NOT NULL AND conta_id != ?1 THEN conta_id ELSE conta_anterior END, \
                    conta_id = ?1, escolha = 'explicita', trocas_qtd = trocas_qtd + 1, \
                    etag = ?2, atualizado_em = ?3 \
              WHERE sessao_id = ?4 AND etag = ?5",
        )
        .bind(conta_alvo)
        .bind(&novo_et)
        .bind(agora)
        .bind(&sessao_id)
        .bind(etag_base)
        .execute(pool)
        .await
        {
            Ok(upd) if upd.rows_affected() == 0 => Err(ErroApi::novo(
                409,
                "conta.etag_divergente",
                "A conta da conversa mudou concorrentemente; recarregue e tente novamente.",
                true,
            )),
            Ok(_) => Ok(()),
            Err(e) => Err(traduzir_erro_sql(&e)),
        }
    } else {
        sqlx::query(
            "INSERT INTO agentes_contas_conversas \
             (sessao_id, pessoa, no_id, provedor, conta_id, escolha, conta_anterior, trocas_qtd, etag, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'explicita', '', 1, ?6, ?7, ?7)",
        )
        .bind(&sessao_id)
        .bind(&ctx.pessoa)
        .bind(&no_id)
        .bind(&prov_alvo)
        .bind(conta_alvo)
        .bind(&novo_et)
        .bind(agora)
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(|e| traduzir_erro_sql(&e))
    };

    if let Err(err_db) = res_db {
        // H8(2): compensa no nó voltando ao perfil anterior para evitar divergência nó vs banco.
        if let Some(ref p_ant) = perfil_anterior
            && p_ant != &perfil_alvo
            && srv.conectado(&no_id)
        {
            let _g_comp = if conta_ant_eh_chave && let Some(ref cid_ant) = antiga_opt {
                Some(GuardaAberturaChaveEmVoo::entrar(
                    srv.agentes.clone(),
                    &no_id,
                    p_ant,
                    cid_ant,
                    &ctx.pessoa,
                ))
            } else {
                None
            };
            let _ = encaminhar_no(
                &srv,
                &no_id,
                "sessao.trocar_perfil",
                json!({ "sessao": sessao_id, "perfil": p_ant }),
                Duration::from_secs(srv.cfg.prazo_comando_s.min(10)),
            )
            .await;
        }
        return Err(err_db);
    }

    // Atualiza projeção de perfil em `servico_sessoes` e marca continuidade se a sessão ACP
    // foi renovada na troca manual (evita amnésia na próxima mensagem).
    let sid_tx = sessao_id.clone();
    let perf_tx = perfil_alvo.clone();
    let prov_tx = prov_alvo.clone();
    let _ = srv.banco.transacao(move |tx| {
        if let Some(mut s) = banco::ler::<Value>(tx, SESSOES, &sid_tx)? {
            if renovou_acp {
                crate::agentes_limites::marcar_continuidade_pendente_em_sessao(
                    &mut s,
                    &prov_tx,
                    perfil_ant_resp.as_deref(),
                    &perf_tx,
                    "troca_manual_conta",
                );
            }
            s["perfil"] = json!(perf_tx);
            banco::gravar(tx, SESSOES, &sid_tx, &s)?;
        }
        Ok(())
    });

    // H8(1): troca manual cancela qualquer espera por limite ativa da sessão e zera tentativas da parada.
    let _ = crate::agentes_limites::cancelar_esperas_da_sessao(&srv, &sessao_id).await;
    srv.agentes.limpar_tentadas_parada(&sessao_id);

    auditar_agentes(
        &srv,
        &ctx.pessoa,
        "pessoa",
        "conversa_conta_trocada",
        conta_alvo,
        &prov_alvo,
        &no_id,
        "",
        "ok",
        "",
        &format!("sessao={sessao_id} anterior={antiga}"),
    )
    .await;
    srv.avisar_persistido(
        "agente_conta.conversa",
        json!({
            "sessao": sessao_id,
            "conta_id": conta_alvo,
            "conta_anterior": antiga,
            "escolha": "explicita",
        }),
        &ctx.pessoa,
        &no_id,
    );

    let sess_atual = srv
        .banco
        .ler::<Value>(SESSOES, &sessao_id)
        .ok()
        .flatten()
        .unwrap_or(sess);
    let resp = montar_conta_sessao_json(&srv, &ctx.pessoa, &sessao_id, &sess_atual).await?;
    salvar_idempotencia(
        &srv,
        &ctx.pessoa,
        "PUT",
        &rota_idem,
        chave_idem.as_deref(),
        &corpo_hash,
        StatusCode::OK,
        &resp,
    );
    Ok(json_resp(StatusCode::OK, resp))
}

// =========================================================================
// 29. Handler de listagem de modelos dinâmicos da equipe (Lyber / DeepSeek harness)
//     Observação: a rota HTTP `GET /api/v1/equipe/modelos` requer registro em
//     `api_v1.rs` + `docs/api-v1.schema.json` (fora do escopo exclusivo atual).
// =========================================================================

pub async fn listar_modelos_equipe(
    State(srv): State<Arc<Srv>>,
    _h: HeaderMap,
    Query(qs): Query<HashMap<String, String>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> R {
    let a = ident.ator()?;
    let _ctx = exigir_pessoa_completa(&srv, &a, &cred, false, false, false).await?;

    let flag_true = |k: &str| {
        qs.get(k)
            .map(|v| v.trim())
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    };
    let forcar = flag_true("sincronizar") || flag_true("forcar");

    let lyber_modelos =
        crate::modelos_descoberta::listar_modelos_lyber_com_sync(&srv, forcar).await?;
    let itens: Vec<Value> = lyber_modelos
        .into_iter()
        .map(|m| {
            json!({
                "id": m.id,
                "nome": m.nome,
                "provedor": "lyber",
                "harness": "opencode",
                "badge": "Lyber · DeepSeek Harness",
                "contexto": m.contexto,
                "atualizado_em": m.atualizado_em,
                "dinamico": true,
            })
        })
        .collect();

    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "modelos": itens,
            "lyber": itens,
        }),
    ))
}
