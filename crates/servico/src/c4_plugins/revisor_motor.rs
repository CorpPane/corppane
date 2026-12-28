//! Motor de revisão de produção (contrato de plugins, seção 1.13, "Executor no nó").
//!
//! Liga o [`MotorRevisor`] do núcleo ao comando `revisor.perguntar` do nó: a conta revisora
//! (`agentes_contas`, `provedor` igual ao agente) roda no nó em que tem perfil pronto e conexão
//! viva. Nada de sessão, ferramenta, pasta da pessoa ou conversa: o nó só recebe o perfil, o
//! modelo e o texto fechado do núcleo.
//!
//! **Cache por conta.** `descrever` é síncrono; a conferência (`revisor.perguntar` com
//! `apenas_conferir: true`: perfil, marca do agente, CLI, credencial e versão provada) é feita em
//! [`MotorRevisor::atualizar`] e guardada por [`VALIDADE_CACHE`]. A chave é `(agente, conta)`:
//! trocar a conta revisora troca a chave; mudar o estado da conta, o perfil, o nó ou a versão da
//! CLI aparece na próxima conferência. Qualquer erro do nó em `revisar` apaga a entrada.
//!
//! **Falha fechada.** Sem conta ativa, sem perfil pronto, nó fora, agente sem modo seguro, versão
//! não provada ou qualquer erro: `descrever` dá `None` com o motivo, e `revisar` dá
//! [`FalhaMotorRevisor::Indisponivel`] (`sem_agente`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use nucleo_subir::c4::plugins_revisao::PRAZO_REVISAO_PLUGIN_S;
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use super::revisao::{
    ContaCandidata, DescricaoConta, FalhaMotorRevisor, FuturoAtualizarRevisor, FuturoCandidatas,
    FuturoMotorRevisor, MotorRevisor, PedidoMotorRevisor, RespostaMotorRevisor,
    registrar_motor_revisor,
};
use crate::Srv;
use crate::agentes_contas::encaminhar_no;
use crate::comandos::Resultado;

/// Quanto vale uma conferência guardada.
pub const VALIDADE_CACHE: Duration = Duration::from_secs(30);
/// Prazo de uma conferência no nó (`apenas_conferir`: `--version` da CLI e a credencial).
const PRAZO_CONFERIR: Duration = Duration::from_secs(20);
/// Contas listadas no `GET` do administrador.
pub const MAX_CANDIDATAS: i64 = 16;
/// Entradas no cache antes de esvaziar (contas são poucas; isto só impede crescer sem fim).
const MAX_CACHE: usize = 256;
/// O nó termina antes do prazo da revisão no núcleo, para a resposta ainda chegar.
const FOLGA_PRAZO_S: i64 = 15;

/// Modelo do revisor por agente: fixo do núcleo, mostrado à pessoa (`destino_revisao`) e passado
/// explicitamente à CLI (R4 M1). Agente sem modelo aqui não tem modo seguro.
pub fn modelo_do_revisor(agente: &str) -> Option<&'static str> {
    match agente {
        "claude" => Some("claude-opus-5-5"),
        _ => None,
    }
}

/// Quem roda o modelo, para o texto fixo do núcleo.
fn provedor_do_agente(agente: &str) -> &'static str {
    match agente {
        "claude" => "Anthropic",
        _ => "",
    }
}

/// O que a última conferência disse da conta.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Estado {
    Serve {
        no: String,
        perfil: String,
        d: DescricaoConta,
        aceita_imagem: bool,
    },
    Nao {
        motivo: &'static str,
        rotulo: String,
    },
}

struct Guardado {
    em: Instant,
    estado: Estado,
}

type Cache = HashMap<(String, String), Guardado>;

/// O executor de produção: fala com o nó pelo contrato.
pub struct MotorRevisorNo {
    srv: Weak<Srv>,
    pool: SqlitePool,
    cache: Mutex<Cache>,
    eu: Weak<MotorRevisorNo>,
}

/// Registra o executor para o domínio do núcleo (subida do `servico`).
pub fn registrar(srv: &Arc<Srv>, pasta_dados: &Path, pool: SqlitePool) {
    registrar_motor_revisor(pasta_dados, MotorRevisorNo::novo(srv, pool));
}

/// Motivo a partir do erro do nó (`{ codigo, detalhes }`), nunca do texto.
fn motivo_do_erro(e: &Value) -> &'static str {
    let d = &e["detalhes"];
    if d["motivo"] == "revisor_sem_modo_seguro" {
        return if d["versao"].is_string() {
            "versao_nao_provada"
        } else {
            "revisor_sem_modo_seguro"
        };
    }
    if d["motivo"] == "revisor_sem_imagem" {
        return "revisor_sem_imagem";
    }
    match e["codigo"].as_str() {
        // Nó antigo, sem o comando: não tem modo seguro.
        Some("contrato.comando_desconhecido") => "revisor_sem_modo_seguro",
        Some("agente.nao_instalado") => "revisor_sem_modo_seguro",
        _ => "indisponivel",
    }
}

/// Monta o objeto `dados` enviado ao comando `revisor.perguntar`.
/// Sem imagens, o JSON é idêntico byte a byte ao legado (nó velho segue funcionando).
fn montar_dados_revisor(
    perfil: &str,
    modelo: &str,
    texto: &str,
    prazo_s: u64,
    imagens: &[motor_contrato::contrato::ImagemRevisor],
) -> Value {
    if imagens.is_empty() {
        json!({ "perfil": perfil, "modelo": modelo, "texto": texto, "prazo_s": prazo_s })
    } else {
        json!({
            "perfil": perfil,
            "modelo": modelo,
            "texto": texto,
            "prazo_s": prazo_s,
            "imagens": imagens,
        })
    }
}

impl MotorRevisorNo {
    pub fn novo(srv: &Arc<Srv>, pool: SqlitePool) -> Arc<Self> {
        Arc::new_cyclic(|eu| MotorRevisorNo {
            srv: Arc::downgrade(srv),
            pool,
            cache: Mutex::new(HashMap::new()),
            eu: eu.clone(),
        })
    }

    fn chave(agente: &str, conta: &str) -> (String, String) {
        (agente.to_owned(), conta.to_owned())
    }

    /// Estado guardado ainda válido.
    fn guardado(&self, agente: &str, conta: &str) -> Option<Estado> {
        let c = self.cache.lock().ok()?;
        c.get(&Self::chave(agente, conta))
            .filter(|g| g.em.elapsed() < VALIDADE_CACHE)
            .map(|g| g.estado.clone())
    }

    fn guardar(&self, agente: &str, conta: &str, estado: Estado) {
        if let Ok(mut c) = self.cache.lock() {
            if c.len() >= MAX_CACHE {
                c.clear();
            }
            c.insert(
                Self::chave(agente, conta),
                Guardado {
                    em: Instant::now(),
                    estado,
                },
            );
        }
    }

    fn esquecer(&self, agente: &str, conta: &str) {
        if let Ok(mut c) = self.cache.lock() {
            c.remove(&Self::chave(agente, conta));
        }
    }

    /// Confere a conta agora (banco, conexão e `revisor.perguntar` com `apenas_conferir`).
    async fn conferir(&self, agente: &str, conta: &str) -> Estado {
        let nao = |motivo: &'static str, rotulo: &str| Estado::Nao {
            motivo,
            rotulo: rotulo.to_owned(),
        };
        let Some(modelo) = modelo_do_revisor(agente) else {
            return nao("revisor_sem_modo_seguro", conta);
        };
        let Some(srv) = self.srv.upgrade() else {
            return nao("indisponivel", conta);
        };
        let linhas = match sqlx::query(
            "SELECT c.provedor, c.estado_conta, c.ciclo, c.apelido, p.no_id, p.perfil_nome, \
                    p.estado_local \
               FROM agentes_contas c \
               LEFT JOIN agentes_contas_perfis p ON p.conta_id = c.conta_id \
              WHERE c.conta_id = ?1 \
              ORDER BY p.no_id",
        )
        .bind(conta)
        .fetch_all(&self.pool)
        .await
        {
            Ok(l) => l,
            Err(_) => return nao("indisponivel", conta),
        };
        let Some(primeira) = linhas.first() else {
            return nao("indisponivel", conta);
        };
        let texto = |l: &sqlx::sqlite::SqliteRow, c: &str| -> String {
            l.try_get::<Option<String>, _>(c)
                .ok()
                .flatten()
                .unwrap_or_default()
        };
        let rotulo = texto(primeira, "apelido");
        if texto(primeira, "provedor") != agente
            || texto(primeira, "estado_conta") != "ativa"
            || texto(primeira, "ciclo") != "vigente"
        {
            return nao("indisponivel", &rotulo);
        }
        let prontos: Vec<(String, String)> = linhas
            .iter()
            .filter(|l| texto(l, "estado_local") == "pronto")
            .map(|l| (texto(l, "no_id"), texto(l, "perfil_nome")))
            .filter(|(n, p)| !n.is_empty() && !p.is_empty())
            .collect();
        if prontos.is_empty() {
            return nao("indisponivel", &rotulo);
        }
        let Some((no, perfil)) = prontos.into_iter().find(|(n, _)| srv.conectado(n)) else {
            return nao("no_fora", &rotulo);
        };
        let r = encaminhar_no(
            &srv,
            &no,
            "revisor.perguntar",
            json!({ "perfil": perfil, "modelo": modelo, "apenas_conferir": true }),
            PRAZO_CONFERIR,
        )
        .await;
        match r {
            Ok(Resultado::Resposta(v)) if v["ok"] == true && v["resultado"]["pronto"] == true => {
                // Nó antigo omite `aceita_imagem`: falha fechada para imagem, mas segue servindo
                // pedidos só texto.
                let aceita_imagem = v["resultado"]["aceita_imagem"].as_bool().unwrap_or(false);
                Estado::Serve {
                    no,
                    perfil,
                    d: DescricaoConta {
                        rotulo,
                        provedor: provedor_do_agente(agente).to_owned(),
                        modelo: modelo.to_owned(),
                        local: false,
                    },
                    aceita_imagem,
                }
            }
            Ok(Resultado::Resposta(v)) => nao(motivo_do_erro(&v["erro"]), &rotulo),
            Ok(Resultado::EmAndamento { .. }) => nao("no_fora", &rotulo),
            Err(e) if e.codigo == "no_desconectado" => nao("no_fora", &rotulo),
            Err(_) => nao("indisponivel", &rotulo),
        }
    }

    /// Confere se o guardado venceu; devolve o estado atual.
    async fn estado(&self, agente: &str, conta: &str) -> Estado {
        if let Some(e) = self.guardado(agente, conta) {
            return e;
        }
        let e = tokio::time::timeout(PRAZO_CONFERIR, self.conferir(agente, conta))
            .await
            .unwrap_or_else(|_| Estado::Nao {
                motivo: "no_fora",
                rotulo: conta.to_owned(),
            });
        self.guardar(agente, conta, e.clone());
        e
    }

    async fn revisar_agora(
        &self,
        p: PedidoMotorRevisor,
    ) -> Result<RespostaMotorRevisor, FalhaMotorRevisor> {
        let Estado::Serve {
            no,
            perfil,
            d,
            aceita_imagem,
        } = self.estado(&p.agente, &p.conta).await
        else {
            return Err(FalhaMotorRevisor::Indisponivel);
        };
        // O modelo que a pessoa viu e ficou no pedido (R4 M1); outro, não roda.
        if d.modelo != p.modelo {
            return Err(FalhaMotorRevisor::Indisponivel);
        }
        let tem_imagem = !p.imagens.is_empty();
        if tem_imagem && !aceita_imagem {
            return Err(FalhaMotorRevisor::SemSuporteImagem);
        }
        let Some(srv) = self.srv.upgrade() else {
            return Err(FalhaMotorRevisor::Indisponivel);
        };
        let prazo_s = (PRAZO_REVISAO_PLUGIN_S - FOLGA_PRAZO_S).clamp(1, 600) as u64;
        let dados = montar_dados_revisor(&perfil, &p.modelo, &p.texto, prazo_s, &p.imagens);
        let r = encaminhar_no(
            &srv,
            &no,
            "revisor.perguntar",
            dados,
            Duration::from_secs(prazo_s + FOLGA_PRAZO_S as u64),
        )
        .await;
        let v = match r {
            Ok(Resultado::Resposta(v)) if v["ok"] == true => v,
            Ok(Resultado::Resposta(v)) => {
                let motivo = motivo_do_erro(&v["erro"]);
                let codigo = v["erro"]["codigo"].as_str().unwrap_or("");
                // Nó antigo (`contrato.campo_invalido` no campo `imagens`) ou CLI sem suporte
                // a imagem: tira suporte de imagem do cache sem derrubar pedidos só texto.
                if tem_imagem
                    && (motivo == "revisor_sem_imagem" || codigo == "contrato.campo_invalido")
                {
                    self.guardar(
                        &p.agente,
                        &p.conta,
                        Estado::Serve {
                            no,
                            perfil,
                            d,
                            aceita_imagem: false,
                        },
                    );
                    return Err(FalhaMotorRevisor::SemSuporteImagem);
                }
                if motivo == "indisponivel" {
                    self.esquecer(&p.agente, &p.conta);
                } else {
                    self.guardar(
                        &p.agente,
                        &p.conta,
                        Estado::Nao {
                            motivo,
                            rotulo: d.rotulo.clone(),
                        },
                    );
                }
                return Err(FalhaMotorRevisor::Indisponivel);
            }
            _ => {
                self.esquecer(&p.agente, &p.conta);
                return Err(FalhaMotorRevisor::Indisponivel);
            }
        };
        let res = &v["resultado"];
        let Some(texto) = res["texto"].as_str() else {
            return Err(FalhaMotorRevisor::Indisponivel);
        };
        // Sem imagem: nó antigo omite `imagens_entregues` (trata como 0).
        // Com imagem: o nó precisa confirmar todas; senão falha fechado (nunca finge que viu).
        let imagens_entregues = res["imagens_entregues"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0);
        if imagens_entregues != p.imagens.len() {
            self.esquecer(&p.agente, &p.conta);
            return Err(FalhaMotorRevisor::Indisponivel);
        }
        let tokens_entrada = res["tokens_entrada"].as_u64().unwrap_or(0);
        let tokens_saida = res["tokens_saida"].as_u64().unwrap_or(0);
        if tokens_entrada > p.teto_tokens_entrada || tokens_saida > p.teto_tokens_saida {
            return Err(FalhaMotorRevisor::TetoCusto);
        }
        Ok(RespostaMotorRevisor {
            texto: texto.to_owned(),
            tokens_entrada,
            tokens_saida,
            imagens_entregues,
        })
    }

    /// Contas de time vigentes com credencial (as pessoais ficam fora da lista do administrador).
    async fn listar_candidatas(&self) -> Vec<ContaCandidata> {
        let linhas = sqlx::query(
            "SELECT conta_id, provedor FROM agentes_contas \
              WHERE ciclo = 'vigente' AND escopo_conta = 'time' \
                AND tipo IN ('login_assinatura', 'token_longo', 'chave_api') \
              ORDER BY provedor, prioridade, conta_id LIMIT ?1",
        )
        .bind(MAX_CANDIDATAS)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        let pares: Vec<(String, String)> = linhas
            .iter()
            .filter_map(|l| {
                Some((
                    l.try_get::<String, _>("provedor").ok()?,
                    l.try_get::<String, _>("conta_id").ok()?,
                ))
            })
            .collect();
        let mut tarefas = tokio::task::JoinSet::new();
        for (agente, conta) in pares.clone() {
            let Some(eu) = self.eu.upgrade() else { break };
            tarefas.spawn(async move { eu.estado(&agente, &conta).await });
        }
        while tarefas.join_next().await.is_some() {}
        pares
            .into_iter()
            .map(|(agente, conta)| {
                let e = self.guardado(&agente, &conta);
                let (rotulo, descricao, motivo) = match e {
                    Some(Estado::Serve { d, .. }) => (d.rotulo.clone(), Some(d), None),
                    Some(Estado::Nao { motivo, rotulo }) => (rotulo, None, Some(motivo)),
                    None => (conta.clone(), None, Some("indisponivel")),
                };
                ContaCandidata {
                    agente,
                    conta,
                    rotulo,
                    descricao,
                    motivo,
                }
            })
            .collect()
    }
}

impl MotorRevisor for MotorRevisorNo {
    fn descrever(&self, agente: &str, conta: &str) -> Option<DescricaoConta> {
        match self.guardado(agente, conta)? {
            Estado::Serve { d, .. } => Some(d),
            Estado::Nao { .. } => None,
        }
    }

    fn motivo_indisponivel(&self, agente: &str, conta: &str) -> Option<&'static str> {
        match self.guardado(agente, conta)? {
            Estado::Nao { motivo, .. } => Some(motivo),
            Estado::Serve { .. } => None,
        }
    }

    fn aceita_imagem(&self, agente: &str, conta: &str) -> bool {
        matches!(
            self.guardado(agente, conta),
            Some(Estado::Serve {
                aceita_imagem: true,
                ..
            })
        )
    }

    fn atualizar(&self, agente: &str, conta: &str) -> FuturoAtualizarRevisor {
        let eu = self.eu.upgrade();
        let (agente, conta) = (agente.to_owned(), conta.to_owned());
        Box::pin(async move {
            if let Some(eu) = eu {
                eu.estado(&agente, &conta).await;
            }
        })
    }

    fn revisar(&self, pedido: PedidoMotorRevisor) -> FuturoMotorRevisor {
        let eu = self.eu.upgrade();
        Box::pin(async move {
            match eu {
                Some(eu) => eu.revisar_agora(pedido).await,
                None => Err(FalhaMotorRevisor::Indisponivel),
            }
        })
    }

    fn candidatas(&self) -> FuturoCandidatas {
        let eu = self.eu.upgrade();
        Box::pin(async move {
            match eu {
                Some(eu) => eu.listar_candidatas().await,
                None => Vec::new(),
            }
        })
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn motivo_vem_do_codigo_e_dos_detalhes_nunca_do_texto() {
        let e = json!({"codigo": "agente.recurso_nao_suportado", "mensagem": "x",
            "detalhes": {"motivo": "revisor_sem_modo_seguro", "versao": "2.1.400"}});
        assert_eq!(motivo_do_erro(&e), "versao_nao_provada");
        let e = json!({"codigo": "agente.recurso_nao_suportado",
            "detalhes": {"motivo": "revisor_sem_modo_seguro", "versao": null}});
        assert_eq!(motivo_do_erro(&e), "revisor_sem_modo_seguro");
        let e = json!({"codigo": "agente.recurso_nao_suportado",
            "detalhes": {"motivo": "revisor_sem_modo_seguro", "agente": "codex"}});
        assert_eq!(motivo_do_erro(&e), "revisor_sem_modo_seguro");
        let e = json!({"codigo": "contrato.comando_desconhecido"});
        assert_eq!(motivo_do_erro(&e), "revisor_sem_modo_seguro");
        let e = json!({"codigo": "agente.morreu", "detalhes": {"motivo": "prazo"}});
        assert_eq!(motivo_do_erro(&e), "indisponivel");
        assert_eq!(motivo_do_erro(&Value::Null), "indisponivel");
        let e = json!({"codigo": "agente.recurso_nao_suportado",
            "detalhes": {"motivo": "revisor_sem_imagem", "versao": "2.1.337"}});
        assert_eq!(motivo_do_erro(&e), "revisor_sem_imagem");
    }

    #[test]
    fn dados_sem_imagem_identicos_byte_a_byte_ao_legado() {
        let legado = json!({
            "perfil": "pf-1",
            "modelo": "claude-opus-5-5",
            "texto": "ola",
            "prazo_s": 285u64,
        });
        let sem_img = montar_dados_revisor("pf-1", "claude-opus-5-5", "ola", 285, &[]);
        assert_eq!(sem_img.to_string(), legado.to_string());
        assert!(sem_img.get("imagens").is_none());

        let img = motor_contrato::contrato::ImagemRevisor {
            mime: "image/png".to_owned(),
            dados_b64: "iVBORw0KGgo=".to_owned(),
        };
        let com_img = montar_dados_revisor("pf-1", "claude-opus-5-5", "ola", 285, &[img]);
        assert_eq!(com_img["imagens"].as_array().map(Vec::len), Some(1));
        assert_eq!(com_img["imagens"][0]["mime"], "image/png");
        assert_eq!(com_img["imagens"][0]["dados_b64"], "iVBORw0KGgo=");
    }

    #[test]
    fn so_o_claude_tem_modelo_de_revisor() {
        assert_eq!(modelo_do_revisor("claude"), Some("claude-opus-5-5"));
        for a in ["codex", "grok", "opencode", "antigravity", "gemini", ""] {
            assert_eq!(modelo_do_revisor(a), None, "{a}");
        }
        assert_eq!(provedor_do_agente("claude"), "Anthropic");
    }
}
