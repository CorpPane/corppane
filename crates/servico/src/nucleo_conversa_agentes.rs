//!  C3: as ferramentas de conversa entre agentes (`orq_mandar`, `orq_abrir`, `orq_falar`,
//! `orq_perguntar`, `orq_ler`, `orq_parar`, `orq_conversas`) ligadas ao domínio, pela mesma
//! porta MCP das outras `orq_*` (`PortaFerramentaMcpReal`).
//!
//! - A conversa chamadora é a que o servidor MCP conferiu (`ContextoChamadaMcp`: dono e número,
//!   com a posse checada a cada chamada); toda conversa alvo é do mesmo dono.
//! - `mandar`, `abrir` e `falar` são o domínio da equipe (`ServicoEquipe`), que entrega pelo
//!   despachante da Fatia R (`DespachanteEquipeSrv`: abertura e envio pelas rotas, com as
//!   conferências delas); `ler` e `parar` vão pelo mesmo adaptador (`PortaMotorSubchat`).
//! - `perguntar` é a dúvida do domínio de regras (como o `orq_atualizar`), com o evento de
//!   situação na hora.
//!
//! O texto devolvido segue o do Orquestrador de hoje (`lib/mcp.ts`), para o agente agir igual.

use std::sync::Arc;

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_equipe::empresa::{PessoaEquipe, ServicoEquipe};
use nucleo_equipe::trocas::{ConversaResumo, EntradaAbrirSubchat, EntradaFalar, EntradaMandar};
use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::ContextoChamadaMcp;
use nucleo_redesenho::equipe_conversa::PortaMotorSubchat;
use nucleo_regras::regras::ServicoRegras;
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::nucleo::situacao::EmissorSituacao;

/// Máximo de conversas por lista (`mae` fora) em `orq_conversas`.
const MAX_LISTA: usize = 40;
/// Teto da última resposta devolvida por `orq_ler`.
const MAX_LER_CHARS: usize = 8_000;

/// As ferramentas de conversa e o que elas usam (ver o módulo).
pub(crate) struct FerramentasConversa {
    pub equipe: Arc<ServicoEquipe>,
    pub regras: Arc<ServicoRegras>,
    pub nucleo: SqlitePool,
    pub motor: Option<Arc<dyn PortaMotorSubchat>>,
    pub situacao: Arc<EmissorSituacao>,
    pub vinculo_srv: crate::servidores_rotas::VinculoSrv,
}

fn texto(args: &Value, k: &str) -> String {
    args.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_owned()
}

fn opcional(args: &Value, k: &str) -> Option<String> {
    Some(texto(args, k)).filter(|s| !s.is_empty())
}

fn booleano(args: &Value, k: &str, padrao: bool) -> bool {
    args.get(k).and_then(Value::as_bool).unwrap_or(padrao)
}

fn lista(args: &Value, k: &str) -> Vec<String> {
    args.get(k)
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn pessoa_equipe(ctx: &ContextoChamadaMcp) -> PessoaEquipe {
    PessoaEquipe {
        email: ctx.email.trim().to_ascii_lowercase(),
        nome: ctx.nome.clone(),
        via: "chat".to_owned(),
    }
}

fn erro_banco(e: sqlx::Error) -> Recusa {
    Recusa::erro_interno(e.to_string())
}

impl FerramentasConversa {
    /// A ferramenta de conversa pedida, ou `None` quando `nome` não é uma delas.
    pub(crate) async fn chamar(
        &self,
        nome: &str,
        ctx: &ContextoChamadaMcp,
        args: &Value,
        t: i64,
    ) -> Option<Result<String, Recusa>> {
        Some(match nome {
            "mandar" => self.mandar(ctx, args, t).await,
            "abrir" => self.abrir(ctx, args, t).await,
            "falar" => self.falar(ctx, args, t).await,
            "perguntar" => self.perguntar(ctx, args, t).await,
            "ler" => self.ler(ctx, args).await,
            "parar" => self.parar(ctx, args, t).await,
            "conversas" => self.conversas(ctx, args).await,
            _ => return None,
        })
    }

    async fn origem(&self, ctx: &ContextoChamadaMcp) -> Result<ConversaResumo, Recusa> {
        self.equipe
            .conversa_do_chat(&ctx.email.trim().to_ascii_lowercase(), ctx.conversa_id)
            .await
    }

    async fn mandar(
        &self,
        ctx: &ContextoChamadaMcp,
        args: &Value,
        t: i64,
    ) -> Result<String, Recusa> {
        let origem = self.origem(ctx).await?;
        let ent = EntradaMandar {
            conversa: args.get("conversa").and_then(Value::as_i64),
            para: opcional(args, "para"),
            mensagem: texto(args, "mensagem"),
            assunto: texto(args, "assunto"),
            espera_resposta: booleano(args, "espera_resposta", false),
            final_resposta: booleano(args, "final", false),
        };
        let r = self
            .equipe
            .mandar_pelo_chat(&pessoa_equipe(ctx), &origem, &ent, t)
            .await?;
        let onde = match r.entregue.as_str() {
            "fila" => "; ela está trabalhando, então ficou na fila dela",
            "guardado" => {
                "; a resposta desta troca já ficou guardada e volta sozinha pra lá, uma vez (se a conversa de lá não estiver de pé, segue para quem a sucede)"
            }
            "ja_entregue" => "; essa resposta já tinha sido entregue, não foi de novo",
            _ => "",
        };
        let numero = r.troca.map(|n| format!(" #{n}")).unwrap_or_default();
        // P-2 do motor: a fila de lá está parada de propósito e a mensagem só ficou
        // guardada. Dizer "entregue" faria quem mandou esperar por um trabalho que não começou.
        if r.entregue == nucleo_equipe::empresa::ENTREGUE_FILA_PARADA {
            let fim = if r.fechou_aberta {
                " Valeu como a tua resposta final: o pedido de lá está fechado."
            } else if ent.espera_resposta {
                " A resposta de lá só vem depois que a fila for solta."
            } else {
                ""
            };
            return Ok(format!(
                "Mensagem{numero} guardada: fila parada na conversa {}. Ela não está trabalhando: a mensagem só roda quando a pessoa soltar a fila de lá.{fim}",
                r.conversa
            ));
        }
        let fim = if r.fechou_aberta {
            " Valeu como a tua resposta final: o pedido de lá está fechado."
        } else if ent.espera_resposta {
            " A resposta final de lá volta sozinha pra cá."
        } else {
            ""
        };
        Ok(format!(
            "Mensagem{numero} entregue pra conversa {}{onde}.{fim}",
            r.conversa
        ))
    }

    fn notificar_equipe_vinculo(&self, origem_sessao: Option<&str>, dest_sessao: Option<&str>) {
        let Some(srv) = self.vinculo_srv.get().and_then(std::sync::Weak::upgrade) else {
            return;
        };
        let mut avisadas = std::collections::HashSet::new();
        for sid in [dest_sessao, origem_sessao].into_iter().flatten() {
            if sid.is_empty() || !avisadas.insert(sid) {
                continue;
            }
            let dono = srv
                .banco
                .ler::<Value>(crate::banco::SESSOES, sid)
                .ok()
                .flatten()
                .and_then(|s| s["dono_sessao"].as_str().map(str::to_owned));
            if let Some(dono) = dono {
                crate::equipe::notificar_atualizacao(&srv, &dono, sid);
            }
        }
    }

    async fn abrir(
        &self,
        ctx: &ContextoChamadaMcp,
        args: &Value,
        t: i64,
    ) -> Result<String, Recusa> {
        let origem = self.origem(ctx).await?;
        let ent = EntradaAbrirSubchat {
            pedido: texto(args, "pedido"),
            titulo: texto(args, "titulo"),
            para: opcional(args, "para"),
            agente: opcional(args, "agente"),
            modelo: opcional(args, "modelo"),
            esforco: opcional(args, "esforco"),
            pasta: opcional(args, "pasta"),
            retorno: booleano(args, "retorno", true),
            nova: booleano(args, "nova", false),
            arquivos: lista(args, "arquivos"),
            recursos: lista(args, "recursos"),
        };
        let r = self
            .equipe
            .abrir_subchat(&pessoa_equipe(ctx), &origem, &ent, t)
            .await?;
        self.notificar_equipe_vinculo(origem.sessao.as_deref(), r.sessao.as_deref());
        let para = r
            .para
            .as_deref()
            .map(|p| format!(", @{p}"))
            .unwrap_or_default();
        let volta = if r.retorno {
            "a resposta final dele volta sozinha pra cá quando fechar o turno. Não fique esperando: siga com o que não depende dele, ou feche o turno dizendo o que abriu (orq_conversas mostra o andamento, orq_ler a última resposta, orq_parar para)."
        } else {
            "é uma conversa à parte: ninguém espera a resposta dela aqui."
        };
        Ok(match r.modo.as_str() {
            "enfileirada" if !r.por_escopo.is_empty() => format!(
                "Sub chat #{} (\"{}\"{para}) ficou NA FILA por colisão de escopo: {}. Não repita a chamada.",
                r.subchat, r.titulo, r.por_escopo
            ),
            "enfileirada" | "abrindo" => format!(
                "Sub chat #{} (\"{}\"{para}, nível {}) está na fila de abertura e abre sozinho; {volta} Não repita a chamada.",
                r.subchat, r.titulo, r.nivel
            ),
            // P-2 do motor: a conversa reaproveitada está com a fila parada de propósito.
            _ if r.entregue == nucleo_equipe::empresa::ENTREGUE_FILA_PARADA => format!(
                "Sub chat #{} (\"{}\"{para}, conversa {}, nível {}) guardada: fila parada. A conversa que já existia não está trabalhando: o pedido só roda quando a pessoa soltar a fila de lá. Não repita a chamada.",
                r.subchat,
                r.titulo,
                r.conversa
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "?".to_owned()),
                r.nivel,
            ),
            modo => format!(
                "Sub chat #{} aberto: \"{}\" (conversa {}, {}{para}, {}, nível {}; entregue: {}). Ele já está trabalhando, e {volta}",
                r.subchat,
                r.titulo,
                r.conversa
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "?".to_owned()),
                r.agente.as_deref().unwrap_or("agente"),
                if modo == "nova" {
                    "conversa nova"
                } else {
                    "conversa que já existia"
                },
                r.nivel,
                r.entregue
            ),
        })
    }

    async fn falar(
        &self,
        ctx: &ContextoChamadaMcp,
        args: &Value,
        t: i64,
    ) -> Result<String, Recusa> {
        let origem = self.origem(ctx).await?;
        let ent = EntradaFalar {
            para: texto(args, "para"),
            tipo: opcional(args, "tipo").unwrap_or_else(|| "consulta".to_owned()),
            assunto: texto(args, "assunto"),
            mensagem: texto(args, "mensagem"),
            nova: booleano(args, "nova", false),
            arquivos: lista(args, "arquivos"),
            recursos: lista(args, "recursos"),
        };
        let r = self
            .equipe
            .falar_pelo_chat(&pessoa_equipe(ctx), &origem, &ent, t)
            .await?;
        self.notificar_equipe_vinculo(origem.sessao.as_deref(), r.sessao.as_deref());
        Ok(match r.modo.as_str() {
            "enfileirada" if !r.por_escopo.is_empty() => format!(
                "Troca #{} pra @{} ficou NA FILA por colisão de escopo: {}. Não repita a chamada.",
                r.troca, r.para, r.por_escopo
            ),
            "enfileirada" | "abrindo" => format!(
                "Troca #{} pra @{} entrou na fila e sai sozinha; a resposta volta automaticamente pra cá quando @{} concluir. Não repita a chamada.",
                r.troca, r.para, r.para
            ),
            // P-2 do motor: a conversa que ele já tinha está com a fila parada de propósito.
            _ if r.entregue == nucleo_equipe::empresa::ENTREGUE_FILA_PARADA => format!(
                "Troca #{} pra @{} guardada: fila parada ({}, conversa #{}). A conversa de lá não está trabalhando: a troca só roda quando a pessoa soltar a fila, e a resposta volta pra cá depois disso. Não repita a chamada.",
                r.troca,
                r.para,
                r.agente.as_deref().unwrap_or("agente"),
                r.conversa
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "?".to_owned()),
            ),
            modo => format!(
                "Troca #{} enviada pra @{} ({}, conversa #{}, {}, entregue: {}). Quando @{} fechar o turno, a resposta volta automaticamente pra cá.",
                r.troca,
                r.para,
                r.agente.as_deref().unwrap_or("agente"),
                r.conversa
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "?".to_owned()),
                if modo == "nova" {
                    "aberta agora pra este assunto"
                } else {
                    "a conversa que ele já tinha com esta"
                },
                r.entregue,
                r.para
            ),
        })
    }

    async fn perguntar(
        &self,
        ctx: &ContextoChamadaMcp,
        args: &Value,
        t: i64,
    ) -> Result<String, Recusa> {
        let email = ctx.email.trim().to_ascii_lowercase();
        let conv = self
            .regras
            .uma_conversa(&email, ctx.conversa_id)
            .await?
            .ok_or_else(|| Recusa::nao_encontrado("Conversa não encontrada."))?;
        let sessao = conv
            .sessao
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Recusa::conflito("Esta conversa ainda não tem sessão."))?;
        let pessoa = PessoaAgenda {
            email,
            nome: ctx.nome.clone(),
            via: "chat".to_owned(),
            usuario: ctx.usuario.clone(),
            eh_ponte: false,
        };
        let duvida = self
            .regras
            .perguntar_pelo_chat(
                &pessoa,
                sessao,
                &texto(args, "pergunta"),
                &lista(args, "opcoes"),
                args.get("item").and_then(Value::as_i64),
                t,
            )
            .await?;
        self.situacao.emitir_da_conversa(conv.id).await;
        Ok(format!(
            "Dúvida #{duvida} registrada na central e avisada no sino. A resposta chega nesta conversa como mensagem da pessoa. Não espere parado: siga com o que não depende dela, ou encerre o turno dizendo o que perguntou."
        ))
    }

    /// A conversa alvo de `ler`/`parar`, do mesmo dono, com sessão.
    async fn alvo(
        &self,
        ctx: &ContextoChamadaMcp,
        args: &Value,
    ) -> Result<(ConversaResumo, String), Recusa> {
        let email = ctx.email.trim().to_ascii_lowercase();
        let ident = extrair_identificador_conversa(args).ok_or_else(|| {
            Recusa::entrada_invalida("Informe o número da conversa alvo ou o UUID/URL em `sessao`.")
        })?;
        let id = match ident {
            AlvoConversa::Id(n) => n,
            AlvoConversa::Sessao(ref uuid) => sqlx::query_scalar::<_, i64>(
                "SELECT id FROM conversas WHERE email = ?1 AND sessao = ?2 ORDER BY id DESC LIMIT 1",
            )
            .bind(&email)
            .bind(uuid)
            .fetch_optional(&self.nucleo)
            .await
            .map_err(erro_banco)?
            .ok_or_else(|| {
                Recusa::nao_encontrado(
                    "Essa sessão não pertence a uma conversa da Caixa ao alcance.",
                )
            })?,
        };
        let alvo = self
            .equipe
            .conversa_do_chat(&email, id)
            .await
            .map_err(|_| {
                Recusa::nao_encontrado(
                    "Essa conversa não está ao alcance (não existe, é de outra pessoa ou saiu do roteamento).",
                )
            })?;
        let sessao = alvo
            .sessao
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                Recusa::nao_encontrado("Essa conversa ainda está nascendo (sem sessão).")
            })?;
        Ok((alvo, sessao))
    }

    fn motor(&self) -> Result<&Arc<dyn PortaMotorSubchat>, Recusa> {
        self.motor.as_ref().ok_or_else(|| {
            Recusa::indisponivel("O motor de conversas não está ligado neste servidor.")
        })
    }

    async fn ler(&self, ctx: &ContextoChamadaMcp, args: &Value) -> Result<String, Recusa> {
        let origem = self.origem(ctx).await?;
        let ident = extrair_identificador_conversa(args).ok_or_else(|| {
            Recusa::entrada_invalida("Informe o número da conversa alvo ou o UUID/URL em `sessao`.")
        })?;
        if let AlvoConversa::Sessao(ref uuid) = ident {
            if origem.sessao.as_deref() == Some(uuid.as_str()) {
                return Err(Recusa::entrada_invalida("Essa é esta própria conversa."));
            }
            let cid_opt: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM conversas WHERE email = ?1 AND sessao = ?2 ORDER BY id DESC LIMIT 1",
            )
            .bind(&origem.email)
            .bind(uuid)
            .fetch_optional(&self.nucleo)
            .await
            .map_err(erro_banco)?;
            if cid_opt.is_none() {
                // Sessão direta criada na tela sem linha em `conversas`: lê direto pelo motor, que
                // valida titularidade e área via `sessao_autorizada`.
                let motor = self.motor()?;
                let ultima = motor.ler_subchat(&origem.email, uuid).await?;
                let ultima = cortar_chars(&ultima, MAX_LER_CHARS, true);
                return Ok(serde_json::to_string_pretty(&json!({
                    "conversa": Value::Null,
                    "sessao": uuid,
                    "titulo": "(sessão direta sem linha na Caixa)",
                    "ultima_resposta": if ultima.is_empty() {
                        "(ainda sem resposta do agente)".to_owned()
                    } else {
                        ultima
                    },
                }))
                .unwrap_or_else(|_| "{}".to_owned()));
            }
        }
        let (alvo, sessao) = self.alvo(ctx, args).await?;
        if alvo.id == origem.id {
            return Err(Recusa::entrada_invalida("Essa é esta própria conversa."));
        }
        // #4332 C6: mesma área. Ler não muda nada lá, então vale para qualquer conversa do
        // titular na área (as que o `conversas` lista, com ou sem `todas`), como no
        // Orquestrador de origem; só o `parar` fica restrito aos sub chats desta.
        self.equipe.exigir_alcance(&origem, &alvo, false).await?;
        let motor = self.motor()?;
        let ultima = motor.ler_subchat(&alvo.email, &sessao).await?;
        let resumo: String = sqlx::query_scalar("SELECT resumo FROM conversas WHERE id = ?")
            .bind(alvo.id)
            .fetch_optional(&self.nucleo)
            .await
            .map_err(erro_banco)?
            .unwrap_or_default();
        let ultima = cortar_chars(&ultima, MAX_LER_CHARS, true);
        Ok(serde_json::to_string_pretty(&json!({
            "conversa": alvo.id,
            "sessao": sessao,
            "titulo": alvo.titulo,
            "situacao": alvo.situacao,
            "resumo": resumo,
            "ultima_resposta": if ultima.is_empty() {
                "(ainda sem resposta do agente)".to_owned()
            } else {
                ultima
            },
        }))
        .unwrap_or_else(|_| "{}".to_owned()))
    }

    async fn parar(
        &self,
        ctx: &ContextoChamadaMcp,
        args: &Value,
        t: i64,
    ) -> Result<String, Recusa> {
        let origem = self.origem(ctx).await?;
        let (alvo, sessao) = self.alvo(ctx, args).await?;
        if alvo.id == origem.id {
            return Err(Recusa::entrada_invalida("Essa é esta própria conversa."));
        }
        // #4332 C6: mesma área e só sub chat desta (a pessoa para qualquer uma na tela).
        self.equipe.exigir_alcance(&origem, &alvo, true).await?;
        let motivo = cortar_chars(&texto(args, "motivo"), 200, true);
        self.motor()?
            .parar_subchat(&alvo.email, &sessao, &motivo)
            .await?;
        let resposta = if motivo.is_empty() {
            "Parado por quem abriu.".to_owned()
        } else {
            format!("Parado por quem abriu: {motivo}.")
        };
        // Como o Parar da tela: o pedido em aberto para ela fecha como bloqueado, e a conversa
        // fica `parou` (a retomada não a acorda sozinha).
        sqlx::query(
            "UPDATE trocas SET estado = 'bloqueada', resposta = ?1, fim_em = ?2, atualizado_em = ?2 \
             WHERE destino_conversa_id = ?3 AND email = ?4 AND estado = 'entregue'",
        )
        .bind(&resposta)
        .bind(t)
        .bind(alvo.id)
        .bind(&alvo.email)
        .execute(&self.nucleo)
        .await
        .map_err(erro_banco)?;
        let parou = sqlx::query(
            "UPDATE conversas SET situacao = 'parou', situacao_em = ?1, situacao_de = 'app', \
             parou_em = ?1, espera = ?2, rodando = 0, atualizado_em = ?1 \
             WHERE id = ?3 AND email = ?4 AND situacao <> 'parou'",
        )
        .bind(t)
        .bind(&resposta)
        .bind(alvo.id)
        .bind(&alvo.email)
        .execute(&self.nucleo)
        .await
        .map_err(erro_banco)?
        .rows_affected()
            > 0;
        if parou {
            self.situacao.emitir_da_conversa(alvo.id).await;
        }
        Ok(format!(
            "Sub chat \"{}\" (conversa {}) parado.",
            alvo.titulo, alvo.id
        ))
    }

    /// O que a conversa enxerga: quem a abriu, os sub chats dela (pelo `mae_id` ou por pedido
    /// dela) e, com `todas`, as outras orquestradas ativas do dono (com `busca` em título,
    /// área e resumo).
    async fn conversas(&self, ctx: &ContextoChamadaMcp, args: &Value) -> Result<String, Recusa> {
        let eu = self.origem(ctx).await?;
        let email = eu.email.clone();
        let rows = sqlx::query(
            "SELECT c.id, c.titulo, c.inicio, c.area, c.area_trabalho, c.agente, c.sessao, \
             c.situacao, c.resumo, c.orquestrada, c.mae_id, f.slug AS funcionario \
             FROM conversas c LEFT JOIN funcionarios f ON f.id = c.funcionario_id \
             WHERE c.email = ? AND c.estado = 'ativa' \
             ORDER BY coalesce(c.ultima_atividade, c.criado_em) DESC LIMIT 400",
        )
        .bind(&email)
        .fetch_all(&self.nucleo)
        .await
        .map_err(erro_banco)?;
        // O pedido mais novo desta conversa para cada destino (sub chat, consulta, repasse).
        let pedidos = sqlx::query(
            "SELECT id, destino_conversa_id, estado, resposta FROM trocas \
             WHERE email = ? AND origem_conversa_id = ? AND tipo IN ('subchat', 'consulta', 'repasse') \
             ORDER BY id DESC LIMIT 60",
        )
        .bind(&email)
        .bind(eu.id)
        .fetch_all(&self.nucleo)
        .await
        .map_err(erro_banco)?;
        let mut pedido_de: std::collections::HashMap<i64, Value> = Default::default();
        for p in &pedidos {
            let Some(dest) = p
                .try_get::<Option<i64>, _>("destino_conversa_id")
                .ok()
                .flatten()
            else {
                continue;
            };
            let id: i64 = p.try_get("id").unwrap_or(0);
            let estado: String = p.try_get("estado").unwrap_or_default();
            let resposta: String = p.try_get("resposta").unwrap_or_default();
            pedido_de.entry(dest).or_insert_with(|| {
                let como = match estado.as_str() {
                    "entregue" => "esperando a resposta",
                    "devolvida" | "respondida" => "respondeu",
                    outro => outro,
                };
                let mut v = json!({"pedido": format!("#{id} {como}")});
                if !resposta.is_empty() {
                    v["resposta"] = json!(cortar_chars(&resposta, 300, true));
                }
                v
            });
        }
        let linha = |r: &sqlx::sqlite::SqliteRow| -> Value {
            let id: i64 = r.try_get("id").unwrap_or(0);
            let titulo: String = r.try_get("titulo").unwrap_or_default();
            let inicio: String = r.try_get("inicio").unwrap_or_default();
            let mut v = json!({
                "conversa": id,
                "titulo": if !titulo.is_empty() {
                    titulo
                } else if !inicio.is_empty() {
                    cortar_chars(&inicio, 60, true)
                } else {
                    "(sem título)".to_owned()
                },
                "agente": r.try_get::<String, _>("agente").unwrap_or_default(),
                "agora": if r.try_get::<Option<String>, _>("sessao").ok().flatten().is_some() {
                    "com sessão"
                } else {
                    "nascendo"
                },
            });
            if let Some(s) = r
                .try_get::<Option<String>, _>("sessao")
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty())
            {
                v["sessao"] = json!(s);
            }
            for k in ["area", "situacao"] {
                let s: String = r.try_get(k).unwrap_or_default();
                if !s.is_empty() {
                    v[k] = json!(s);
                }
            }
            if let Some(f) = r.try_get::<Option<String>, _>("funcionario").ok().flatten() {
                v["funcionario"] = json!(format!("@{f}"));
            }
            if let Some(po) = pedido_de.get(&id).and_then(Value::as_object)
                && let Some(o) = v.as_object_mut()
            {
                for (k, x) in po {
                    o.insert(k.clone(), x.clone());
                }
            }
            v
        };
        let id_de = |r: &sqlx::sqlite::SqliteRow| r.try_get::<i64, _>("id").unwrap_or(0);
        let mae = match eu.mae_id {
            Some(m) => rows.iter().find(|r| id_de(r) == m).map(linha),
            None => None,
        };
        let filhas: Vec<&sqlx::sqlite::SqliteRow> = rows
            .iter()
            .filter(|r| {
                let id = id_de(r);
                id != eu.id
                    && (r.try_get::<Option<i64>, _>("mae_id").ok().flatten() == Some(eu.id)
                        || pedido_de.contains_key(&id))
            })
            .take(MAX_LISTA)
            .collect();
        let mut saida = json!({
            "esta": {
                "conversa": eu.id,
                "sessao": eu.sessao,
                "titulo": if eu.titulo.is_empty() { "(sem título)".to_owned() } else { eu.titulo.clone() }
            },
            "mae": mae,
            "subchats": filhas.iter().map(|r| linha(r)).collect::<Vec<_>>(),
        });
        if booleano(args, "todas", false) {
            //  C6: só as da área que o agente desta alcança.
            let padrao = self.equipe.area_efetiva("").await?;
            let area_de = |a: String| {
                if a.trim().is_empty() {
                    padrao.clone()
                } else {
                    a
                }
            };
            let minha = area_de(eu.area_trabalho.clone());
            let busca = texto(args, "busca").to_lowercase();
            let outras: Vec<Value> = rows
                .iter()
                .filter(|r| {
                    let id = id_de(r);
                    let orq: bool = r.try_get("orquestrada").unwrap_or(false);
                    let tem_sessao = r
                        .try_get::<Option<String>, _>("sessao")
                        .ok()
                        .flatten()
                        .is_some();
                    orq && tem_sessao
                        && area_de(r.try_get::<String, _>("area_trabalho").unwrap_or_default())
                            == minha
                        && id != eu.id
                        && Some(id) != eu.mae_id
                        && !filhas.iter().any(|f| id_de(f) == id)
                        && (busca.is_empty() || {
                            let campos = ["titulo", "area", "resumo", "sessao"]
                                .iter()
                                .map(|k| {
                                    r.try_get::<Option<String>, _>(*k)
                                        .ok()
                                        .flatten()
                                        .unwrap_or_default()
                                })
                                .collect::<Vec<_>>()
                                .join(" ")
                                .to_lowercase();
                            campos.contains(&busca)
                        })
                })
                .take(MAX_LISTA)
                .map(&linha)
                .collect();
            saida["outras"] = json!(outras);
        }
        Ok(serde_json::to_string_pretty(&saida).unwrap_or_else(|_| "{}".to_owned()))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AlvoConversa {
    Id(i64),
    Sessao(String),
}

fn extrair_uuid_sessao(cru: &str) -> Option<String> {
    let t = cru.trim();
    if t.is_empty() {
        return None;
    }
    let sem_query = t
        .split(&['?', '#'][..])
        .next()
        .unwrap_or(t)
        .trim_end_matches('/');
    let candidato = if let Some((_, ult)) = sem_query.rsplit_once("/sessoes/") {
        ult.split('/').next().unwrap_or("")
    } else {
        sem_query
    }
    .trim();
    if !candidato.is_empty() && crate::util::id_valido(candidato) {
        Some(candidato.to_owned())
    } else {
        None
    }
}

fn extrair_identificador_conversa(args: &Value) -> Option<AlvoConversa> {
    if let Some(c) = args.get("conversa") {
        if let Some(n) = c.as_i64().filter(|n| *n > 0) {
            return Some(AlvoConversa::Id(n));
        }
        if let Some(s) = c.as_str() {
            let t = s.trim();
            if let Ok(n) = t.parse::<i64>()
                && n > 0
            {
                return Some(AlvoConversa::Id(n));
            }
            if let Some(u) = extrair_uuid_sessao(t) {
                return Some(AlvoConversa::Sessao(u));
            }
        }
    }
    args.get("sessao")
        .and_then(Value::as_str)
        .and_then(extrair_uuid_sessao)
        .map(AlvoConversa::Sessao)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod testes {
    use super::*;

    #[test]
    fn extrai_numero_uuid_ou_url_sessoes() {
        assert_eq!(
            extrair_identificador_conversa(&json!({ "conversa": 3717 })),
            Some(AlvoConversa::Id(3717))
        );
        assert_eq!(
            extrair_identificador_conversa(&json!({
                "sessao": "https://corppane.exemplo.invalid/sessoes/96378979-ed74-41d2-9a80-21bdabe583dd"
            })),
            Some(AlvoConversa::Sessao(
                "96378979-ed74-41d2-9a80-21bdabe583dd".to_owned()
            ))
        );
        assert_eq!(
            extrair_identificador_conversa(&json!({
                "conversa": "96378979-ed74-41d2-9a80-21bdabe583dd"
            })),
            Some(AlvoConversa::Sessao(
                "96378979-ed74-41d2-9a80-21bdabe583dd".to_owned()
            ))
        );
        assert_eq!(extrair_identificador_conversa(&json!({})), None);
    }
}
