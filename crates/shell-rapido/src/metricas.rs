//! Métricas de economia sem PII e sem comandos brutos para telemetria do CorpPane.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Snapshot serializável da economia gerada pelo `shell-rapido`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumoEconomiaShell {
    pub chamadas_run: u64,
    pub chamadas_lote: u64,
    pub comandos_no_lote: u64,
    pub chamadas_sessao: u64,
    pub chamadas_fetch: u64,
    pub fetch_cache_hits: u64,
    pub builtins_sem_spawn: u64,
    pub comandos_externos: u64,
    pub pipes_orfaos_cortados: u64,
    pub bytes_brutos: u64,
    pub bytes_entregues: u64,
    pub bytes_economizados: u64,
    pub turnos_economizados_est: u64,
    pub tempo_execucao_ms: u64,
}

/// Contadores atômicos thread-safe (zero PII, zero texto de comando).
#[derive(Debug, Default)]
pub struct MetricasShell {
    chamadas_run: AtomicU64,
    chamadas_lote: AtomicU64,
    comandos_no_lote: AtomicU64,
    chamadas_sessao: AtomicU64,
    chamadas_fetch: AtomicU64,
    fetch_cache_hits: AtomicU64,
    builtins_sem_spawn: AtomicU64,
    comandos_externos: AtomicU64,
    pipes_orfaos_cortados: AtomicU64,
    bytes_brutos: AtomicU64,
    bytes_entregues: AtomicU64,
    turnos_economizados_est: AtomicU64,
    tempo_execucao_ms: AtomicU64,
}

impl MetricasShell {
    pub fn novo() -> Self {
        Self::default()
    }

    pub fn registrar_run(&self, duracao_ms: u64, bruto: usize, entregue: usize) {
        self.chamadas_run.fetch_add(1, Ordering::Relaxed);
        self.tempo_execucao_ms
            .fetch_add(duracao_ms, Ordering::Relaxed);
        self.bytes_brutos
            .fetch_add(bruto as u64, Ordering::Relaxed);
        self.bytes_entregues
            .fetch_add(entregue as u64, Ordering::Relaxed);
    }

    pub fn registrar_lote(&self, qtd_comandos: usize, duracao_ms: u64, bruto: usize, entregue: usize) {
        self.chamadas_lote.fetch_add(1, Ordering::Relaxed);
        self.comandos_no_lote
            .fetch_add(qtd_comandos as u64, Ordering::Relaxed);
        if qtd_comandos > 1 {
            self.turnos_economizados_est
                .fetch_add((qtd_comandos - 1) as u64, Ordering::Relaxed);
        }
        self.tempo_execucao_ms
            .fetch_add(duracao_ms, Ordering::Relaxed);
        self.bytes_brutos
            .fetch_add(bruto as u64, Ordering::Relaxed);
        self.bytes_entregues
            .fetch_add(entregue as u64, Ordering::Relaxed);
    }

    pub fn registrar_sessao(&self) {
        self.chamadas_sessao.fetch_add(1, Ordering::Relaxed);
    }

    pub fn registrar_builtin(&self) {
        self.builtins_sem_spawn.fetch_add(1, Ordering::Relaxed);
    }

    pub fn registrar_externo(&self, pipe_orfao_cortado: bool) {
        self.comandos_externos.fetch_add(1, Ordering::Relaxed);
        if pipe_orfao_cortado {
            self.pipes_orfaos_cortados.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn registrar_fetch(&self, do_cache: bool, bruto: usize, entregue: usize) {
        self.chamadas_fetch.fetch_add(1, Ordering::Relaxed);
        if do_cache {
            self.fetch_cache_hits.fetch_add(1, Ordering::Relaxed);
            self.turnos_economizados_est
                .fetch_add(1, Ordering::Relaxed);
        }
        self.bytes_brutos
            .fetch_add(bruto as u64, Ordering::Relaxed);
        self.bytes_entregues
            .fetch_add(entregue as u64, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> ResumoEconomiaShell {
        let brutos = self.bytes_brutos.load(Ordering::Relaxed);
        let entregues = self.bytes_entregues.load(Ordering::Relaxed);
        ResumoEconomiaShell {
            chamadas_run: self.chamadas_run.load(Ordering::Relaxed),
            chamadas_lote: self.chamadas_lote.load(Ordering::Relaxed),
            comandos_no_lote: self.comandos_no_lote.load(Ordering::Relaxed),
            chamadas_sessao: self.chamadas_sessao.load(Ordering::Relaxed),
            chamadas_fetch: self.chamadas_fetch.load(Ordering::Relaxed),
            fetch_cache_hits: self.fetch_cache_hits.load(Ordering::Relaxed),
            builtins_sem_spawn: self.builtins_sem_spawn.load(Ordering::Relaxed),
            comandos_externos: self.comandos_externos.load(Ordering::Relaxed),
            pipes_orfaos_cortados: self.pipes_orfaos_cortados.load(Ordering::Relaxed),
            bytes_brutos: brutos,
            bytes_entregues: entregues,
            bytes_economizados: brutos.saturating_sub(entregues),
            turnos_economizados_est: self.turnos_economizados_est.load(Ordering::Relaxed),
            tempo_execucao_ms: self.tempo_execucao_ms.load(Ordering::Relaxed),
        }
    }
}
