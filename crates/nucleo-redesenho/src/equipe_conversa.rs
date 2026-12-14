//! Módulo redesenhado `equipe-conversa -> motor` (`R23` + com
//! `crates/servico/src/equipe.rs`).
//!
//! Mantém 100% de compatibilidade de contrato JSON (`snake_case`):
//! - `EquipeSessao { mae, delegados, resumo }` com 6 estados separando `parados` vs `erros`;
//! - 4 papéis (`principal | delegado | revisor | subchat`), 6 tipos (`repasse | consulta |
//!   subchat | revisao | aviso | mensagem`), 4 pareceres (`"" | aprovado | ajustes | bloqueado`);
//! - regra `superada`, ordenação visual, cascata profundidade 3 com anticiclo e antiancestral
//!   (ancestrais até 6 níveis), teto visual `16` preservando totais reais em `ResumoEquipe`;
//! - default-deny `S-22`/`S-23` sobre `sessao_mae` e nós (raiz, ancestrais e descendentes);
//! - evento `equipe.atualizada` em `PublicoEquipe::Pessoa(dono)`;
//! - operações de subchat (`abrir`, `mandar`, `ler`, `parar`) sobre o motor;
//! - `contexto_conversa(..., sem_equipe)` (`R23`).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::cortar_chars;
use nucleo_arquivos_eventos::eventos::{OrigemEvento, ServicoEventos};
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

pub const MAX_PROFUNDIDADE: u8 = 3;
pub const MAX_ANCESTRAIS: usize = 6;
pub const MAX_DELEGADOS: usize = 16;
pub const LIMITE_COBRANCAS_TRAVADA: u32 = 4;

fn usize_eh_zero(n: &usize) -> bool {
    *n == 0
}

pub type FutEquipe<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaeSessao {
    pub sessao: String,
    pub titulo: String,
    pub agente: String,
    pub slug: String,
    pub nome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegadoSessao {
    pub troca_id: i64,
    pub tipo: String,
    pub papel: String,
    pub sessao: String,
    pub slug: String,
    pub nome: String,
    pub estado: String,
    pub superada: bool,
    pub parecer: String,
    pub assunto: String,
    pub modelo: String,
    pub agente: String,
    pub nivel: u8,
    pub criado_em: i64,
    pub fim_em: Option<i64>,
    pub atualizado_em: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plano_passo: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plano_total: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plano_titulo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agora_faz: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cobrancas: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mae_titulo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modo_classe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modo_herdado: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumoEquipe {
    pub total: usize,
    pub trabalhando: usize,
    pub enfileirados: usize,
    pub esperando: usize,
    pub concluidos: usize,
    pub parados: usize,
    pub erros: usize,
    #[serde(default, skip_serializing_if = "usize_eh_zero")]
    pub travadas: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EquipeSessao {
    pub mae: Option<MaeSessao>,
    pub delegados: Vec<DelegadoSessao>,
    pub resumo: ResumoEquipe,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegacaoMeta {
    pub troca_id: i64,
    pub tipo: String,
    pub papel: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub nome: String,
    #[serde(default)]
    pub parecer: String,
    #[serde(default)]
    pub assunto: String,
    pub criado_em: i64,
    #[serde(default)]
    pub fim_em: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessaoNoMotor {
    pub id: String,
    pub dono: String,
    pub no_id: String,
    pub titulo: String,
    pub agente: String,
    pub modelo: String,
    pub situacao_motor: String,
    pub sessao_mae: Option<String>,
    pub delegacao: Option<DelegacaoMeta>,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum PublicoEquipe {
    Pessoa { email: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventoEquipeAtualizada {
    pub tipo: String,
    pub publico: PublicoEquipe,
    pub sessao: String,
    pub equipe: EquipeSessao,
}

/// Default-deny `S-22`/`S-23`: autoriza leitura/uso de nó para a pessoa.
pub trait PortaVisibilidadeNo: Send + Sync {
    fn pode_usar_no(&self, pessoa: &str, no_id: &str) -> bool;
}

/// Porta do motor de sessões para operações de subchat (`abrir`, `mandar`, `ler`, `parar`).
pub trait PortaMotorSubchat: Send + Sync {
    fn abrir_subchat<'a>(
        &'a self,
        email: &'a str,
        no_id: &'a str,
        sessao_mae: &'a str,
        agente: &'a str,
        assunto: &'a str,
        mensagem: &'a str,
    ) -> FutEquipe<'a, Result<String, Recusa>>;

    /// `chave`: identidade desta mensagem (R-WIRE), para a repetição dela não chegar duas
    /// vezes; `None` = cada chamada é uma mensagem nova.
    fn mandar_subchat<'a>(
        &'a self,
        email: &'a str,
        sessao_subchat: &'a str,
        mensagem: &'a str,
        chave: Option<&'a str>,
    ) -> FutEquipe<'a, Result<(), Recusa>>;

    fn ler_subchat<'a>(
        &'a self,
        email: &'a str,
        sessao_subchat: &'a str,
    ) -> FutEquipe<'a, Result<String, Recusa>>;

    fn parar_subchat<'a>(
        &'a self,
        email: &'a str,
        sessao_subchat: &'a str,
        motivo: &'a str,
    ) -> FutEquipe<'a, Result<(), Recusa>>;
}

pub fn validar_delegacao(meta: &DelegacaoMeta) -> Result<(), Recusa> {
    if !matches!(
        meta.tipo.as_str(),
        "repasse" | "consulta" | "subchat" | "revisao" | "aviso" | "mensagem"
    ) {
        return Err(Recusa::nova(
            400,
            format!("Tipo de delegação inválido: {}", meta.tipo),
        ));
    }
    if !matches!(
        meta.papel.as_str(),
        "principal" | "delegado" | "revisor" | "subchat"
    ) {
        return Err(Recusa::nova(
            400,
            format!("Papel de delegação inválido: {}", meta.papel),
        ));
    }
    if !matches!(
        meta.parecer.as_str(),
        "" | "aprovado" | "ajustes" | "bloqueado"
    ) {
        return Err(Recusa::nova(
            400,
            format!("Parecer de delegação inválido: {}", meta.parecer),
        ));
    }
    Ok(())
}

pub fn tipo_eh_estrutural(tipo: &str) -> bool {
    matches!(tipo, "repasse" | "consulta" | "subchat" | "revisao")
}

/// Converte situação do motor nos estados canônicos (incluindo `travada`, separando `parou` de `erro`).
pub fn estado_delegado_da_sessao(situacao_motor: &str) -> &'static str {
    match situacao_motor.trim().to_ascii_lowercase().as_str() {
        "concluido" | "concluida" | "encerrada" | "encerrado" | "pronta" | "pronto" => "concluido",
        "travada" | "travado" => "travada",
        "parou" | "parada" | "parado" | "cancelada" | "cancelado" => "parou",
        "erro" | "falhou" | "falha" => "erro",
        "esperando" | "em_espera" | "aguardando_permissao" | "aguardando_resposta" | "duvida" => {
            "esperando"
        }
        "enfileirado" | "enfileirada" | "pendente" => "enfileirado",
        _ => "trabalhando",
    }
}

fn prioridade_visual(estado: &str) -> u8 {
    match estado {
        "trabalhando" => 0,
        "erro" => 1,
        "travada" => 2,
        "esperando" => 3,
        "enfileirado" => 4,
        "parou" => 5,
        "concluido" => 6,
        _ => 7,
    }
}

/// Aplica progresso ao vivo e contagem de cobranças sobre um [`DelegadoSessao`], respeitando os
/// limites do contrato (`plano_titulo` <= 120 chars, `agora_faz` <= 160 chars) e promovendo
/// `cobrancas >= 4` para `estado = "travada"` quando ainda não concluído.
pub fn aplicar_progresso_delegado(
    d: &mut DelegadoSessao,
    plano_passo: Option<u32>,
    plano_total: Option<u32>,
    plano_titulo: Option<&str>,
    agora_faz: Option<&str>,
    cobrancas: Option<u32>,
) {
    if let (Some(p), Some(tot)) = (plano_passo, plano_total)
        && p >= 1
        && tot >= 1
    {
        d.plano_passo = Some(p.min(tot));
        d.plano_total = Some(tot);
    }
    if let Some(tit) = plano_titulo.map(str::trim).filter(|s| !s.is_empty()) {
        d.plano_titulo = Some(cortar_chars(tit, 120));
    }
    if let Some(faz) = agora_faz.map(str::trim).filter(|s| !s.is_empty()) {
        d.agora_faz = Some(cortar_chars(faz, 160));
    }
    if let Some(cob) = cobrancas.filter(|&n| n > 0) {
        d.cobrancas = Some(cob);
        if cob >= LIMITE_COBRANCAS_TRAVADA && d.estado != "concluido" {
            d.estado = "travada".to_owned();
        }
    }
}

/// Aplica metadados opcionais de modo de permissão sobre um [`DelegadoSessao`].
pub fn aplicar_modo_delegado(
    d: &mut DelegadoSessao,
    modo_classe: Option<&str>,
    modo_herdado: Option<bool>,
) {
    if let Some(classe) = modo_classe.map(str::trim).filter(|s| !s.is_empty()) {
        d.modo_classe = Some(classe.to_owned());
    }
    if let Some(herdado) = modo_herdado {
        d.modo_herdado = Some(herdado);
    }
}

fn normalizar_assunto_superada(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn pessoa_ve_sessao(
    sessao: &SessaoNoMotor,
    pessoa: &str,
    visibilidade: &dyn PortaVisibilidadeNo,
) -> bool {
    sessao.dono == pessoa && visibilidade.pode_usar_no(pessoa, &sessao.no_id)
}

/// Projeção completa de `EquipeSessao` para uma sessão-alvo com default-deny `S-22`/`S-23`,
/// cascata até profundidade 3 com anticiclo + antiancestral, regra `superada` e teto visual 16
/// preservando os totais reais em `ResumoEquipe`.
pub fn projetar_equipe_sessao(
    pessoa: &str,
    sessao_alvo_id: &str,
    todas: &[SessaoNoMotor],
    visibilidade: &dyn PortaVisibilidadeNo,
) -> Result<EquipeSessao, Recusa> {
    let mut por_id: HashMap<&str, &SessaoNoMotor> = HashMap::with_capacity(todas.len());
    for s in todas {
        if pessoa_ve_sessao(s, pessoa, visibilidade) {
            por_id.insert(s.id.as_str(), s);
        }
    }

    let Some(raiz) = por_id.get(sessao_alvo_id).copied() else {
        return Err(Recusa::nova(
            404,
            "Sessão não encontrada ou sem permissão de acesso.",
        ));
    };

    // Cadeia de ancestrais (máximo MAX_ANCESTRAIS, com anticiclo).
    let mut ancestrais: HashSet<&str> = HashSet::new();
    ancestrais.insert(raiz.id.as_str());
    let mut cursor = raiz.sessao_mae.as_deref();
    let mut mae: Option<MaeSessao> = None;
    for passo in 0..MAX_ANCESTRAIS {
        let Some(mae_id) = cursor else {
            break;
        };
        if !ancestrais.insert(mae_id) {
            break;
        }
        let Some(s_mae) = por_id.get(mae_id).copied() else {
            // Default-deny S-22/S-23: se a mãe não é visível para esta pessoa/nó, interrompe.
            break;
        };
        if passo == 0 {
            let (slug, nome) = s_mae
                .delegacao
                .as_ref()
                .map(|d| (d.slug.clone(), d.nome.clone()))
                .unwrap_or_else(|| (String::new(), String::new()));
            mae = Some(MaeSessao {
                sessao: s_mae.id.clone(),
                titulo: s_mae.titulo.clone(),
                agente: s_mae.agente.clone(),
                slug,
                nome,
            });
        }
        cursor = s_mae.sessao_mae.as_deref();
    }

    // Índice de filhos visíveis por `sessao_mae`.
    let mut filhos_por_mae: HashMap<&str, Vec<&SessaoNoMotor>> = HashMap::new();
    for s in por_id.values().copied() {
        if let Some(m) = s.sessao_mae.as_deref() {
            filhos_por_mae.entry(m).or_default().push(s);
        }
    }

    // BFS em cascata até MAX_PROFUNDIDADE (3) com anticiclo e antiancestral.
    let mut visitados: HashSet<&str> = ancestrais.clone();
    let mut fila: std::collections::VecDeque<(&str, u8)> = std::collections::VecDeque::new();
    fila.push_back((raiz.id.as_str(), 0));

    let mut coletados: Vec<DelegadoSessao> = Vec::new();
    while let Some((atual_id, nivel_atual)) = fila.pop_front() {
        if nivel_atual >= MAX_PROFUNDIDADE {
            continue;
        }
        let proximo_nivel = nivel_atual + 1;
        let Some(filhos) = filhos_por_mae.get(atual_id) else {
            continue;
        };
        for &filho in filhos {
            if !visitados.insert(filho.id.as_str()) {
                continue;
            }
            let Some(meta) = filho.delegacao.as_ref() else {
                continue;
            };
            if validar_delegacao(meta).is_err() {
                continue;
            }
            // `aviso` e `mensagem` só entram no nível 1 e não expandem cascata.
            if !tipo_eh_estrutural(&meta.tipo) && proximo_nivel > 1 {
                continue;
            }
            let mae_titulo = por_id
                .get(atual_id)
                .map(|m| m.titulo.trim())
                .filter(|t| !t.is_empty())
                .map(|t| cortar_chars(t, 120));
            let estado = estado_delegado_da_sessao(&filho.situacao_motor).to_string();
            coletados.push(DelegadoSessao {
                troca_id: meta.troca_id,
                tipo: meta.tipo.clone(),
                papel: meta.papel.clone(),
                sessao: filho.id.clone(),
                slug: meta.slug.clone(),
                nome: meta.nome.clone(),
                estado,
                superada: false,
                parecer: meta.parecer.clone(),
                assunto: meta.assunto.clone(),
                modelo: filho.modelo.clone(),
                agente: filho.agente.clone(),
                nivel: proximo_nivel,
                criado_em: meta.criado_em,
                fim_em: meta.fim_em,
                atualizado_em: filho.atualizado_em,
                plano_passo: None,
                plano_total: None,
                plano_titulo: None,
                agora_faz: None,
                cobrancas: None,
                mae_titulo,
                modo_classe: None,
                modo_herdado: None,
            });
            if tipo_eh_estrutural(&meta.tipo) && proximo_nivel < MAX_PROFUNDIDADE {
                fila.push_back((filho.id.as_str(), proximo_nivel));
            }
        }
    }

    // Regra `superada`: só marca `erro` quando existe delegação mais nova não-erro para a mesma
    // sessão OU mesmo `(slug, papel, assunto_explicito_normalizado)`.
    let snapshot = coletados.clone();
    for item in &mut coletados {
        if item.estado != "erro" {
            continue;
        }
        let assunto_norm = normalizar_assunto_superada(&item.assunto);
        let foi_superada = snapshot.iter().any(|outro| {
            if outro.estado == "erro" || outro.criado_em <= item.criado_em {
                return false;
            }
            if outro.sessao == item.sessao {
                return true;
            }
            if !assunto_norm.is_empty()
                && outro.slug == item.slug
                && outro.papel == item.papel
                && normalizar_assunto_superada(&outro.assunto) == assunto_norm
            {
                return true;
            }
            false
        });
        item.superada = foi_superada;
    }

    // Totais reais ANTES do corte visual de MAX_DELEGADOS (16).
    let mut resumo = ResumoEquipe {
        total: coletados.len(),
        ..ResumoEquipe::default()
    };
    for d in &coletados {
        match d.estado.as_str() {
            "trabalhando" => resumo.trabalhando += 1,
            "enfileirado" => resumo.enfileirados += 1,
            "esperando" => resumo.esperando += 1,
            "concluido" => resumo.concluidos += 1,
            "parou" => resumo.parados += 1,
            "erro" => resumo.erros += 1,
            "travada" => resumo.travadas += 1,
            _ => resumo.trabalhando += 1,
        }
    }

    // Ordenação visual determinística.
    coletados.sort_by(|a, b| {
        prioridade_visual(&a.estado)
            .cmp(&prioridade_visual(&b.estado))
            .then_with(|| a.nivel.cmp(&b.nivel))
            .then_with(|| b.criado_em.cmp(&a.criado_em))
            .then_with(|| b.troca_id.cmp(&a.troca_id))
    });
    coletados.truncate(MAX_DELEGADOS);

    Ok(EquipeSessao {
        mae,
        delegados: coletados,
        resumo,
    })
}

pub fn montar_evento_equipe_atualizada(
    dono_email: &str,
    sessao_id: &str,
    equipe: EquipeSessao,
) -> EventoEquipeAtualizada {
    EventoEquipeAtualizada {
        tipo: "equipe.atualizada".to_string(),
        publico: PublicoEquipe::Pessoa {
            email: dono_email.to_string(),
        },
        sessao: sessao_id.to_string(),
        equipe,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextoConversaResposta {
    pub conversa_id: i64,
    pub titulo: String,
    pub agente: String,
    pub sessao: Option<String>,
    pub situacao: String,
    pub estado: String,
    pub funcionario_id: Option<i64>,
    pub mae_id: Option<i64>,
    pub equipe: Option<EquipeSessao>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubchatCriado {
    pub conversa_id: i64,
    pub troca_id: i64,
    pub sessao: String,
    pub evento: EventoEquipeAtualizada,
}

pub struct ServicoEquipeConversa {
    nucleo: SqlitePool,
    /// Emissor oficial de eventos (`equipe.atualizada`). Sem `com_emissor`, um próprio, sem ouvintes.
    emissor: Arc<ServicoEventos>,
    visibilidade: Arc<dyn PortaVisibilidadeNo>,
    motor: Option<Arc<dyn PortaMotorSubchat>>,
}

impl ServicoEquipeConversa {
    pub fn novo(
        nucleo: SqlitePool,
        eventos: SqlitePool,
        visibilidade: Arc<dyn PortaVisibilidadeNo>,
    ) -> Self {
        let emissor = Arc::new(ServicoEventos::novo(nucleo.clone(), eventos));
        Self {
            nucleo,
            emissor,
            visibilidade,
            motor: None,
        }
    }

    /// Liga o emissor do serviço (com os ouvintes de rotina, gatilho e tela) no lugar do próprio.
    pub fn com_emissor(mut self, emissor: Arc<ServicoEventos>) -> Self {
        self.emissor = emissor;
        self
    }

    pub fn com_motor(mut self, motor: Arc<dyn PortaMotorSubchat>) -> Self {
        self.motor = Some(motor);
        self
    }

    fn exigir_no_autorizado(&self, pessoa: &str, no_id: &str) -> Result<(), Recusa> {
        if !self.visibilidade.pode_usar_no(pessoa, no_id) {
            return Err(Recusa::nova(
                403,
                "Sem permissão para operar sessões neste nó (S-22/S-23).",
            ));
        }
        Ok(())
    }

    async fn registrar_evento_equipe(&self, ev: &EventoEquipeAtualizada, agora_ms: i64) {
        let PublicoEquipe::Pessoa { email } = &ev.publico;
        // Os dados de evento são planos (o emissor descarta objeto e lista): vai a sessão e a
        // contagem; a projeção inteira segue pelo fluxo da própria sessão.
        let dados = json!({
            "sessao": ev.sessao,
            "delegados": ev.equipe.delegados.len(),
        });
        let _ = self
            .emissor
            .emitir(email, &ev.tipo, &dados, None, OrigemEvento::App, agora_ms)
            .await;
    }

    /// `R23`: retorna contexto da conversa; quando `sem_equipe == true`, pula a projeção de equipe.
    pub async fn contexto_conversa(
        &self,
        email: &str,
        conversa_id: i64,
        sem_equipe: bool,
        sessoes_motor: &[SessaoNoMotor],
    ) -> Result<ContextoConversaResposta, Recusa> {
        let row = sqlx::query(
            "SELECT id, titulo, agente, sessao, situacao, estado, funcionario_id, mae_id \
             FROM conversas \
             WHERE id = ?1 AND email = ?2 LIMIT 1",
        )
        .bind(conversa_id)
        .bind(email)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao ler contexto da conversa: {e}")))?;

        let Some(row) = row else {
            return Err(Recusa::nova(404, "Conversa não encontrada."));
        };

        let sessao: Option<String> = row.try_get("sessao").ok().flatten();
        let equipe = if sem_equipe {
            None
        } else if let Some(sid) = sessao.as_deref().filter(|s| !s.trim().is_empty()) {
            projetar_equipe_sessao(email, sid, sessoes_motor, self.visibilidade.as_ref()).ok()
        } else {
            None
        };

        Ok(ContextoConversaResposta {
            conversa_id: row
                .try_get("id")
                .map_err(|e| Recusa::nova(500, format!("Erro lendo conv.id: {e}")))?,
            titulo: row.try_get("titulo").unwrap_or_default(),
            agente: row.try_get("agente").unwrap_or_default(),
            sessao,
            situacao: row.try_get("situacao").unwrap_or_default(),
            estado: row.try_get("estado").unwrap_or_default(),
            funcionario_id: row.try_get("funcionario_id").ok().flatten(),
            mae_id: row.try_get("mae_id").ok().flatten(),
            equipe,
        })
    }

    /// Abre subchat vinculado a `conversa_mae_id` sob default-deny `S-22`/`S-23` e emite `equipe.atualizada`.
    #[allow(clippy::too_many_arguments)]
    pub async fn abrir_subchat(
        &self,
        email: &str,
        no_id: &str,
        conversa_mae_id: i64,
        destino_funcionario_id: i64,
        agente: &str,
        assunto: &str,
        mensagem: &str,
        agora_ms: i64,
    ) -> Result<SubchatCriado, Recusa> {
        self.exigir_no_autorizado(email, no_id)?;
        let Some(motor) = &self.motor else {
            return Err(Recusa::nova(503, "Motor de subchat indisponível."));
        };
        let mae_row = sqlx::query(
            "SELECT id, sessao, titulo, funcionario_id, area_trabalho FROM conversas \
             WHERE id = ?1 AND email = ?2 LIMIT 1",
        )
        .bind(conversa_mae_id)
        .bind(email)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao buscar conversa mãe: {e}")))?;

        let Some(mae_row) = mae_row else {
            return Err(Recusa::nova(404, "Conversa mãe não encontrada."));
        };
        let sessao_mae: String = mae_row
            .try_get::<Option<String>, _>("sessao")
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Recusa::nova(409, "Conversa mãe ainda não possui sessão ativa."))?;
        let origem_func_id: Option<i64> = mae_row.try_get("funcionario_id").ok().flatten();
        // R3-M2: o subchat é da área da conversa mãe (a autorização por objeto lê esta coluna).
        let area_mae: String = mae_row
            .try_get::<Option<String>, _>("area_trabalho")
            .ok()
            .flatten()
            .unwrap_or_default();

        let sessao_filha = motor
            .abrir_subchat(email, no_id, &sessao_mae, agente, assunto, mensagem)
            .await?;

        let titulo_filha = cortar_chars(
            if assunto.trim().is_empty() {
                "Subchat"
            } else {
                assunto.trim()
            },
            180,
        );
        let mut tx = self.nucleo.begin().await.map_err(|e| {
            Recusa::nova(500, format!("Falha ao iniciar transação do subchat: {e}"))
        })?;
        let conv_row = sqlx::query(
            "INSERT INTO conversas \
             (email, agente, sessao, titulo, situacao, estado, orquestrada, mae_id, \
              funcionario_id, criado_em, atualizado_em, area_trabalho) \
             VALUES (?1, ?2, ?3, ?4, 'trabalhando', 'ativa', 1, ?5, ?6, ?7, ?7, ?8) \
             RETURNING id",
        )
        .bind(email)
        .bind(agente)
        .bind(&sessao_filha)
        .bind(&titulo_filha)
        .bind(conversa_mae_id)
        .bind(destino_funcionario_id)
        .bind(agora_ms)
        .bind(&area_mae)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao criar conversa do subchat: {e}")))?;
        let filha_id: i64 = conv_row
            .try_get("id")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo id do subchat: {e}")))?;

        let troca_row = sqlx::query(
            "INSERT INTO trocas \
             (email, tipo, origem_conversa_id, origem_funcionario_id, destino_funcionario_id, \
              destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
             VALUES (?1, 'subchat', ?2, ?3, ?4, ?5, ?6, ?7, 'aberta', ?8, ?8) \
             RETURNING id",
        )
        .bind(email)
        .bind(conversa_mae_id)
        .bind(origem_func_id)
        .bind(destino_funcionario_id)
        .bind(filha_id)
        .bind(&titulo_filha)
        .bind(cortar_chars(mensagem, 16_000))
        .bind(agora_ms)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao registrar troca do subchat: {e}")))?;
        let troca_id: i64 = troca_row
            .try_get("id")
            .map_err(|e| Recusa::nova(500, format!("Erro lendo troca_id: {e}")))?;
        tx.commit().await.map_err(|e| {
            Recusa::nova(500, format!("Falha ao confirmar transação do subchat: {e}"))
        })?;

        let sessoes_snap = vec![
            SessaoNoMotor {
                id: sessao_mae.clone(),
                dono: email.to_string(),
                no_id: no_id.to_string(),
                titulo: mae_row.try_get("titulo").unwrap_or_default(),
                agente: agente.to_string(),
                modelo: String::new(),
                situacao_motor: "trabalhando".to_string(),
                sessao_mae: None,
                delegacao: None,
                criado_em: agora_ms,
                atualizado_em: agora_ms,
            },
            SessaoNoMotor {
                id: sessao_filha.clone(),
                dono: email.to_string(),
                no_id: no_id.to_string(),
                titulo: titulo_filha.clone(),
                agente: agente.to_string(),
                modelo: String::new(),
                situacao_motor: "trabalhando".to_string(),
                sessao_mae: Some(sessao_mae.clone()),
                delegacao: Some(DelegacaoMeta {
                    troca_id,
                    tipo: "subchat".to_string(),
                    papel: "subchat".to_string(),
                    slug: format!("func-{destino_funcionario_id}"),
                    nome: titulo_filha,
                    parecer: String::new(),
                    assunto: assunto.trim().to_string(),
                    criado_em: agora_ms,
                    fim_em: None,
                }),
                criado_em: agora_ms,
                atualizado_em: agora_ms,
            },
        ];
        let equipe = projetar_equipe_sessao(
            email,
            &sessao_mae,
            &sessoes_snap,
            self.visibilidade.as_ref(),
        )?;
        let evento = montar_evento_equipe_atualizada(email, &sessao_mae, equipe);
        self.registrar_evento_equipe(&evento, agora_ms).await;

        Ok(SubchatCriado {
            conversa_id: filha_id,
            troca_id,
            sessao: sessao_filha,
            evento,
        })
    }

    /// `chave`: a identidade da mensagem dada por quem pede (a `Idempotency-Key` da rota): a
    /// repetição da mesma mensagem não chega duas vezes ao subchat.
    pub async fn mandar_subchat(
        &self,
        email: &str,
        no_id: &str,
        subchat_conversa_id: i64,
        mensagem: &str,
        chave: Option<&str>,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        self.exigir_no_autorizado(email, no_id)?;
        let Some(motor) = &self.motor else {
            return Err(Recusa::nova(503, "Motor de subchat indisponível."));
        };
        let sessao = self
            .obter_sessao_subchat(email, subchat_conversa_id)
            .await?;
        motor
            .mandar_subchat(email, &sessao, mensagem, chave)
            .await?;
        let _ = sqlx::query("UPDATE conversas SET atualizado_em = ?1 WHERE id = ?2 AND email = ?3")
            .bind(agora_ms)
            .bind(subchat_conversa_id)
            .bind(email)
            .execute(&self.nucleo)
            .await;
        Ok(())
    }

    pub async fn ler_subchat(
        &self,
        email: &str,
        no_id: &str,
        subchat_conversa_id: i64,
    ) -> Result<String, Recusa> {
        self.exigir_no_autorizado(email, no_id)?;
        let Some(motor) = &self.motor else {
            return Err(Recusa::nova(503, "Motor de subchat indisponível."));
        };
        let sessao = self
            .obter_sessao_subchat(email, subchat_conversa_id)
            .await?;
        motor.ler_subchat(email, &sessao).await
    }

    pub async fn parar_subchat(
        &self,
        email: &str,
        no_id: &str,
        subchat_conversa_id: i64,
        motivo: &str,
        agora_ms: i64,
    ) -> Result<Value, Recusa> {
        self.exigir_no_autorizado(email, no_id)?;
        let Some(motor) = &self.motor else {
            return Err(Recusa::nova(503, "Motor de subchat indisponível."));
        };
        let sessao = self
            .obter_sessao_subchat(email, subchat_conversa_id)
            .await?;
        motor.parar_subchat(email, &sessao, motivo).await?;
        sqlx::query(
            "UPDATE conversas SET situacao = 'parou', situacao_em = ?1, parou_em = ?1, \
             atualizado_em = ?1 WHERE id = ?2 AND email = ?3",
        )
        .bind(agora_ms)
        .bind(subchat_conversa_id)
        .bind(email)
        .execute(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao parar subchat: {e}")))?;
        Ok(json!({ "ok": true, "conversa_id": subchat_conversa_id, "estado": "parou" }))
    }

    async fn obter_sessao_subchat(&self, email: &str, conversa_id: i64) -> Result<String, Recusa> {
        let row = sqlx::query(
            "SELECT sessao, mae_id FROM conversas WHERE id = ?1 AND email = ?2 LIMIT 1",
        )
        .bind(conversa_id)
        .bind(email)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::nova(500, format!("Falha ao consultar subchat: {e}")))?;

        let Some(row) = row else {
            return Err(Recusa::nova(404, "Subchat não encontrado."));
        };
        let mae_id: Option<i64> = row.try_get("mae_id").ok().flatten();
        if mae_id.is_none() {
            return Err(Recusa::nova(409, "A conversa informada não é um subchat."));
        }
        row.try_get::<Option<String>, _>("sessao")
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Recusa::nova(409, "Subchat sem sessão ativa no motor."))
    }
}

#[cfg(test)]
mod testes_p1_contrato {
    use super::*;

    struct VisTudo;
    impl PortaVisibilidadeNo for VisTudo {
        fn pode_usar_no(&self, _pessoa: &str, _no_id: &str) -> bool {
            true
        }
    }

    #[test]
    fn delegado_sessao_contrato_p1_campos_opcionais_e_travada()
    -> Result<(), Box<dyn std::error::Error>> {
        let sessoes = vec![
            SessaoNoMotor {
                id: "s-principal".to_owned(),
                dono: "ana@ex.com".to_owned(),
                no_id: "no-1".to_owned(),
                titulo: "Deploy principal do CorpPane".to_owned(),
                agente: "claude".to_owned(),
                modelo: "claude-sonnet".to_owned(),
                situacao_motor: "trabalhando".to_owned(),
                sessao_mae: None,
                delegacao: None,
                criado_em: 1_000,
                atualizado_em: 1_000,
            },
            SessaoNoMotor {
                id: "s-filha-travada".to_owned(),
                dono: "ana@ex.com".to_owned(),
                no_id: "no-1".to_owned(),
                titulo: "Filha travada".to_owned(),
                agente: "codex".to_owned(),
                modelo: "gpt-5".to_owned(),
                situacao_motor: "travada".to_owned(),
                sessao_mae: Some("s-principal".to_owned()),
                delegacao: Some(DelegacaoMeta {
                    troca_id: 7,
                    tipo: "repasse".to_owned(),
                    papel: "delegado".to_owned(),
                    slug: "dev-infra".to_owned(),
                    nome: "Dev Infra".to_owned(),
                    parecer: String::new(),
                    assunto: "Frente B".to_owned(),
                    criado_em: 1_100,
                    fim_em: None,
                }),
                criado_em: 1_100,
                atualizado_em: 1_200,
            },
        ];

        let mut eq = projetar_equipe_sessao("ana@ex.com", "s-principal", &sessoes, &VisTudo)
            .map_err(|e| std::io::Error::other(e.mensagem))?;
        assert_eq!(eq.resumo.travadas, 1);
        assert_eq!(eq.delegados.len(), 1);
        let d = &mut eq.delegados[0];
        assert_eq!(d.estado, "travada");
        assert_eq!(
            d.mae_titulo.as_deref(),
            Some("Deploy principal do CorpPane")
        );

        // Antes de preencher, opcionais não serializam no JSON.
        let v_min = serde_json::to_value(&*d)?;
        assert!(v_min.get("plano_passo").is_none());
        assert!(v_min.get("plano_total").is_none());
        assert!(v_min.get("plano_titulo").is_none());
        assert!(v_min.get("agora_faz").is_none());
        assert!(v_min.get("cobrancas").is_none());
        assert!(v_min.get("modo_classe").is_none());
        assert!(v_min.get("modo_herdado").is_none());
        assert_eq!(v_min["mae_titulo"], "Deploy principal do CorpPane");

        // Com progresso e cobranças >= 4: truncagem e estado "travada".
        let tit_longo = "p".repeat(150);
        let faz_longo = "a".repeat(200);
        d.estado = "parou".to_owned();
        aplicar_progresso_delegado(
            d,
            Some(2),
            Some(5),
            Some(&tit_longo),
            Some(&faz_longo),
            Some(4),
        );
        aplicar_modo_delegado(d, Some("sem_permissao"), Some(true));
        assert_eq!(d.estado, "travada");
        assert_eq!(d.plano_passo, Some(2));
        assert_eq!(d.plano_total, Some(5));
        assert!(
            d.plano_titulo
                .as_deref()
                .is_some_and(|s| s.chars().count() <= 120)
        );
        assert!(
            d.agora_faz
                .as_deref()
                .is_some_and(|s| s.chars().count() <= 160)
        );
        assert_eq!(d.cobrancas, Some(4));
        assert_eq!(d.modo_classe.as_deref(), Some("sem_permissao"));
        assert_eq!(d.modo_herdado, Some(true));

        let v_full = serde_json::to_value(&*d)?;
        assert_eq!(v_full["estado"], "travada");
        assert_eq!(v_full["plano_passo"], 2);
        assert_eq!(v_full["plano_total"], 5);
        assert_eq!(v_full["cobrancas"], 4);
        assert!(v_full["plano_titulo"].is_string());
        assert!(v_full["agora_faz"].is_string());
        assert_eq!(v_full["mae_titulo"], "Deploy principal do CorpPane");
        assert_eq!(v_full["modo_classe"], "sem_permissao");
        assert_eq!(v_full["modo_herdado"], true);
        Ok(())
    }
}
