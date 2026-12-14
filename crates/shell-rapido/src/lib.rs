//! `nucleo-shell-rapido`: motor nativo cross-platform (Linux + Windows) do CorpPane para
//! execução rápida sem spawn, `run_batch` paralelo/DAG, fechamento de pipe órfão em 150 ms,
//! destilação `smart_digest` + `fetch` SSRF-safe (`nucleo_fundacao::ssrf` + `rustls`),
//! sessões em segundo plano isoladas por titular e métricas de economia.
//!
//! Invariantes estritas:
//! - `unsafe_code = "deny"` no pacote, com exceção só no módulo `confinado::cru` (chamadas
//!   de sistema do executor confinado); zero `unwrap`/`expect`/`panic!` em produção.
//! - Esquemas MCP sem `anyOf`/`oneOf` (estritamente 3 ferramentas: `shell_executar`,
//!   `shell_lote`, `shell_sessao`).
//! - Inspiração arquitetural creditada em `PROVENANCE.md` (`QwinkleTee/fastsh`, licença MIT),
//!   com reimplementação limpa e endurecimento de SSRF, spill privado e cerca de política.
//! - Uma raiz por chamada: a da área da sessão que chamou ([`ServicoShellRapido::despachar_mcp`]
//!   recebe a raiz já autorizada por quem conhece a sessão). A política do serviço é só o
//!   modelo (tetos, permissões do nó, executor confinado), sem raiz própria.
//! - Comando externo nunca roda no processo que chama: vai para o executor confinado
//!   ([`confinado`]); fechado por padrão, como a rede e a escrita.

pub mod builtins;
pub mod cerca;
pub mod confinado;
pub mod digest;
pub mod executor;
#[cfg(target_os = "linux")]
pub(crate) mod filtro_seccomp;
pub mod metricas;
pub mod saida;
pub mod sessao;
pub mod web;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use nucleo_fundacao::Recusa;
use serde_json::Value;

pub use cerca::{ModoAcesso, PoliticaShell};
pub use confinado::{Lancador, SUBCOMANDO_WORKER, provar_capacidade, worker_main};
pub use executor::{JobLote, PedidoExecutar, PedidoLote, ResultadoExecucao};
pub use metricas::{MetricasShell, ResumoEconomiaShell};
pub use sessao::{AcaoSessao, GerenciadorSessoes, PedidoSessao};
pub use web::CacheWeb;

/// Serviço compartilhado do `shell-rapido` ligado ao `NucleoDominio` / MCP do CorpPane.
pub struct ServicoShellRapido {
    politica: Arc<PoliticaShell>,
    cache_web: Arc<CacheWeb>,
    sessoes: Arc<GerenciadorSessoes>,
    metricas: Arc<MetricasShell>,
}

impl ServicoShellRapido {
    pub fn novo(politica: PoliticaShell) -> Self {
        let cache = CacheWeb::novo(politica.pasta_cache_web.clone());
        Self {
            politica: Arc::new(politica),
            cache_web: Arc::new(cache),
            sessoes: Arc::new(GerenciadorSessoes::novo()),
            metricas: Arc::new(MetricasShell::novo()),
        }
    }

    pub fn politica(&self) -> &PoliticaShell {
        &self.politica
    }

    pub fn cache_web(&self) -> &CacheWeb {
        &self.cache_web
    }

    pub fn resumo_metricas(&self) -> ResumoEconomiaShell {
        self.metricas.snapshot()
    }

    pub async fn executar(
        &self,
        politica: &PoliticaShell,
        pedido: &PedidoExecutar,
    ) -> Result<ResultadoExecucao, Recusa> {
        executor::executar_comando(
            politica,
            &self.cache_web,
            &self.metricas,
            pedido,
            &HashMap::new(),
        )
        .await
        .map_err(Recusa::entrada_invalida)
    }

    pub async fn executar_lote(
        &self,
        politica: Arc<PoliticaShell>,
        pedido: &PedidoLote,
    ) -> Result<ResultadoExecucao, Recusa> {
        executor::executar_lote(
            politica,
            Arc::clone(&self.cache_web),
            Arc::clone(&self.metricas),
            pedido,
        )
        .await
        .map_err(Recusa::entrada_invalida)
    }

    pub async fn operar_sessao(
        &self,
        titular: &str,
        politica: &PoliticaShell,
        pedido: &PedidoSessao,
    ) -> Result<String, Recusa> {
        self.metricas.registrar_sessao();
        self.sessoes
            .executar(titular, politica, pedido)
            .await
            .map_err(Recusa::entrada_invalida)
    }

    /// Despacha diretamente uma das 3 ferramentas MCP canônicas:
    /// `shell_executar`, `shell_lote` ou `shell_sessao`.
    ///
    /// `raiz` é a pasta da área da sessão que chamou, já autorizada por quem conhece a sessão
    /// (o `servico`); `sessao_pode_escrever` diz se o papel dela na área deixa escrever. A
    /// política da chamada sai da política do serviço com essa raiz só.
    pub async fn despachar_mcp(
        &self,
        nome_canonico: &str,
        titular: &str,
        raiz: &Path,
        sessao_pode_escrever: bool,
        args: Value,
    ) -> Result<String, Recusa> {
        let politica = Arc::new(
            self.politica
                .para_sessao(raiz, sessao_pode_escrever)
                .map_err(Recusa::proibido)?,
        );
        match nome_canonico {
            "shell_executar" => {
                let pedido: PedidoExecutar = serde_json::from_value(args).map_err(|e| {
                    Recusa::entrada_invalida(format!("Argumentos inválidos em shell_executar: {e}"))
                })?;
                let res = self.executar(&politica, &pedido).await?;
                Ok(format!(
                    "[exit={} | {} ms | {} B]\n{}",
                    res.codigo, res.duracao_ms, res.bytes_entregues, res.saida
                ))
            }
            "shell_lote" => {
                let pedido: PedidoLote = serde_json::from_value(args).map_err(|e| {
                    Recusa::entrada_invalida(format!("Argumentos inválidos em shell_lote: {e}"))
                })?;
                let res = self.executar_lote(Arc::clone(&politica), &pedido).await?;
                Ok(format!(
                    "[lote exit={} | {} ms | {} B]\n{}",
                    res.codigo, res.duracao_ms, res.bytes_entregues, res.saida
                ))
            }
            "shell_sessao" => {
                let pedido: PedidoSessao = serde_json::from_value(args).map_err(|e| {
                    Recusa::entrada_invalida(format!("Argumentos inválidos em shell_sessao: {e}"))
                })?;
                self.operar_sessao(titular, &politica, &pedido).await
            }
            outro => Err(Recusa::nao_encontrado(format!(
                "Ferramenta shell_rapido desconhecida: '{outro}'."
            ))),
        }
    }
}
