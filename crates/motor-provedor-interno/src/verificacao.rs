#![forbid(unsafe_code)]
//! Estado volátil em memória de verificação de conta (`C12-17.2`, `C12-17.3`, `C12-23.3`, `EP12-04`).
//!
//! - URLs completas de verificação vivem **somente** em `UrlVolatil(Zeroizing<String>)`,
//!   com `Debug` redigido (`[REDACTED]`), sem `Display` nem `Serialize`;
//! - TTL máximo de `24 h`, remoção imediata ao desbloquear, ao remover o perfil ou ao
//!   reiniciar o motor;
//! - Taxa controlada de sonda `confirmar_desbloqueio`: no máximo `1` execução por perfil
//!   a cada `60 s` (`perfil.sonda_frequente`).

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// TTL máximo de retenção em memória da URL volátil de verificação (`C12-17.2`).
pub const TTL_URL_VERIFICACAO: Duration = Duration::from_secs(24 * 3600);

/// Intervalo mínimo entre sondas `confirmar_desbloqueio` para o mesmo perfil (`EP12-04`).
pub const INTERVALO_SONDA_DESBLOQUEIO: Duration = Duration::from_secs(60);

/// URL de verificação protegida em memória volátil (`C12-23.3`).
///
/// Nunca implementa `Display` nem `Serialize` para impedir vazamento acidental em logs,
/// eventos ou armazenamento local.
#[derive(Clone, PartialEq, Eq)]
pub struct UrlVolatil(Zeroizing<String>);

impl UrlVolatil {
    pub fn nova(url: String) -> Self {
        Self(Zeroizing::new(url))
    }

    pub fn como_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for UrlVolatil {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug)]
struct EntradaVerificacao {
    pendente: bool,
    host: Option<String>,
    url: Option<UrlVolatil>,
    url_gravada_em: Option<Instant>,
}

#[derive(Debug, Default)]
struct EstadoCache {
    entradas: HashMap<String, EntradaVerificacao>,
    ultima_sonda: HashMap<String, Instant>,
}

/// Cache volátil (100% em RAM) de estado `verificacao_pendente`, `url_verificacao` e taxa de sondas.
#[derive(Debug, Default)]
pub struct CacheVerificacao {
    est: Mutex<EstadoCache>,
}

impl CacheVerificacao {
    pub fn novo() -> Self {
        Self::default()
    }

    /// Marca um perfil como `verificacao_pendente`, guardando opcionalmente `host_verificacao`
    /// e a `url_verificacao` já validada por `C10-14` em `Zeroizing`.
    pub fn registrar_pendente(
        &self,
        perfil: &str,
        host_validado: Option<String>,
        url_validada: Option<String>,
        agora: Instant,
    ) {
        let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
        let (url, gravada_em) = match url_validada {
            Some(u) => (Some(UrlVolatil::nova(u)), Some(agora)),
            None => (None, None),
        };
        g.entradas.insert(
            perfil.to_owned(),
            EntradaVerificacao {
                pendente: true,
                host: host_validado,
                url,
                url_gravada_em: gravada_em,
            },
        );
    }

    /// Indica se o perfil está atualmente marcado em `verificacao_pendente` neste nó.
    pub fn esta_pendente(&self, perfil: &str) -> bool {
        let g = self.est.lock().unwrap_or_else(|e| e.into_inner());
        g.entradas.get(perfil).is_some_and(|e| e.pendente)
    }

    /// Retorna apenas o `host_verificacao` validado (nunca a URL completa).
    pub fn host_pendente(&self, perfil: &str) -> Option<String> {
        let g = self.est.lock().unwrap_or_else(|e| e.into_inner());
        g.entradas
            .get(perfil)
            .filter(|e| e.pendente)
            .and_then(|e| e.host.clone())
    }

    /// Lê a URL volátil em cache para entrega sob demanda em `perfil.conferir`, respeitando TTL de `24 h`.
    pub fn ler_url(&self, perfil: &str, agora: Instant) -> Option<UrlVolatil> {
        let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
        let ent = g.entradas.get_mut(perfil)?;
        let gravada = ent.url_gravada_em?;
        if agora.saturating_duration_since(gravada) > TTL_URL_VERIFICACAO {
            ent.url = None;
            ent.url_gravada_em = None;
            return None;
        }
        ent.url.clone()
    }

    /// Limpa `verificacao_pendente` e apaga (zeroizando) a URL volátil do perfil.
    pub fn desbloquear(&self, perfil: &str) {
        let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
        g.entradas.remove(perfil);
    }

    /// Remove por completo estado de verificação e histórico de taxa quando o perfil é removido.
    pub fn remover_perfil(&self, perfil: &str) {
        let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
        g.entradas.remove(perfil);
        g.ultima_sonda.remove(perfil);
    }

    /// Reserva execução de sonda `confirmar_desbloqueio` para `perfil` (`1/60 s`, `EP12-04`).
    /// Retorna `Err(segundos_restantes)` quando dentro da janela de resfriamento.
    pub fn reservar_sonda(&self, perfil: &str, agora: Instant) -> Result<(), u64> {
        let mut g = self.est.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&ant) = g.ultima_sonda.get(perfil) {
            let decorrido = agora.saturating_duration_since(ant);
            if decorrido < INTERVALO_SONDA_DESBLOQUEIO {
                let falta = INTERVALO_SONDA_DESBLOQUEIO
                    .saturating_sub(decorrido)
                    .as_secs()
                    .max(1);
                return Err(falta);
            }
        }
        g.ultima_sonda.insert(perfil.to_owned(), agora);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    #[test]
    fn url_volatil_redige_debug_respeita_ttl_e_limpa_no_desbloqueio() {
        let u = UrlVolatil::nova("https://accounts.google.com/v?token=segredo-123".into());
        let dbg = format!("{u:?}");
        assert_eq!(dbg, "[REDACTED]");
        assert!(!dbg.contains("segredo-123"));

        let cache = CacheVerificacao::novo();
        let t0 = Instant::now();
        cache.registrar_pendente(
            "p1",
            Some("accounts.google.com".into()),
            Some("https://accounts.google.com/v?token=tok-abc".into()),
            t0,
        );
        assert!(cache.esta_pendente("p1"));
        assert_eq!(
            cache.host_pendente("p1").as_deref(),
            Some("accounts.google.com")
        );
        assert_eq!(
            cache
                .ler_url("p1", t0 + Duration::from_secs(60))
                .unwrap()
                .como_str(),
            "https://accounts.google.com/v?token=tok-abc"
        );
        // Após TTL de 24 h, expira.
        assert!(
            cache
                .ler_url("p1", t0 + TTL_URL_VERIFICACAO + Duration::from_secs(1))
                .is_none()
        );

        // Desbloqueio limpa tudo.
        cache.registrar_pendente(
            "p1",
            Some("accounts.google.com".into()),
            Some("https://accounts.google.com/v2".into()),
            t0,
        );
        cache.desbloquear("p1");
        assert!(!cache.esta_pendente("p1"));
        assert!(cache.ler_url("p1", t0).is_none());
    }

    #[test]
    fn taxa_sonda_desbloqueio_60s_por_perfil() {
        let cache = CacheVerificacao::novo();
        let t0 = Instant::now();
        assert!(cache.reservar_sonda("p1", t0).is_ok());
        assert!(
            cache
                .reservar_sonda("p1", t0 + Duration::from_secs(10))
                .is_err()
        );
        // Outro perfil não é afetado.
        assert!(
            cache
                .reservar_sonda("p2", t0 + Duration::from_secs(10))
                .is_ok()
        );
        // Após 60 s, libera novamente.
        assert!(
            cache
                .reservar_sonda("p1", t0 + Duration::from_secs(60))
                .is_ok()
        );
    }
}
