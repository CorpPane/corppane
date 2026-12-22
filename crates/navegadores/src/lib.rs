//! Crate `nucleo-navegadores` (Onda 7 — Navegadores, Nuvem, Cookies e Ditado):
//! - [`cookies_util`]: normalização de domínios/sufixos públicos compostos, URLs de site,
//!   sanitização de cookies/storage, conversão para Playwright e strip defensivo de `value`;
//! - [`ditado`]: serviço de ditado e transcrição sem fila em disco de roteador legado (teto 15 MiB
//!   e 10 min, magic bytes de áudio + MIME, limite de concorrência por titular, aquecimento e poda);
//! - [`nuvem_provedores`]: adaptadores Browserbase e Browser Use passando pela guarda SSRF única
//!   R12 (`nucleo_fundacao::ssrf`), mascaramento de chaves e classificação de erros;
//! - [`nuvem`]: gestão de `nuvem_chaves`, `nuvem_logins` e `nuvem_sessoes` com HKDF R13
//!   (`nucleo_fundacao::cofre`), `Zeroizing`, `Debug` `[REDACTED]`, giro de chaves e cerca ponto fixo;
//! - [`chrome`]: servidor da extensão Chrome MV3 (`chrome_sessoes`, `chrome_pareamentos`,
//!   `chrome_comandos`, `navegadores_site`), rate limit por IP + teto global (`C01`), reuso de
//!   sessão (`C02`), ZIP dinâmico anti-symlink (`C03`), prints anti-TOCTOU (`C04`), sanitização
//!   (`C05`), long-poll/fila RAII (`C06`), cookies metadados vs internos (`C07`), caixa/cercas em
//!   ponto fixo (`C08`/`C10`);
//! - [`c7`]: domínio puro do Caderno 7 (`N4d` §2–§4: políticas CDP, guarda anti-SSRF `R12`,
//!   `Obscura`, proxy local WARP + vigia de saúde/roteamento e consentimento `PC-08`);
//! - [`proxy_saida`]: proxy HTTP/1.1 + `CONNECT` anti-SSRF `R12` (Camada 1, `PS-N2`) com DNS
//!   pinning (resolução única) e zero exceção de loopback na Fase 2 (`D6`);
//! - [`cdp_pipe`]: motor JSON-RPC CDP `1.3` delimitado por `\0` (`--remote-debugging-pipe`,
//!   `PS-N1`/`PS-N4`/`PS-N5`) com guarda `Fetch.enable`, mundo isolado, screencast adaptativo e
//!   tetos de abas/perfis/ociosidade;
//! - [`daemon`]: servidor UDS `0660` + cliente tipado `ClienteDaemonNavegador` expondo
//!   exclusivamente os 20 comandos fechados de `ComandoUdsNavegador` (`PS-N1`);
//! - [`cliente_unico`]: aperto de mão opcional que prende o daemon a um único cliente registrado
//!   com segredo de sessão (R1 do navegador em contêiner).

pub mod c7;
pub mod cdp_pipe;
pub mod chrome;
pub mod cliente_unico;
pub mod cookies_util;
pub mod daemon;
pub mod ditado;
pub mod nuvem;
pub mod nuvem_provedores;
pub mod proxy_saida;
