//! I-2m: C7 navegadores do nó (perfis, ajudas, sessões CDP) e proxy do computador.
//!
//! Rotas ligadas ao `RepositorioC7` (`nucleo.c7`, aberto em `nucleo_estado.rs` sobre o esquema
//! oficial). O conjunto (método, caminho) de [`rotas`] é igual a [`ROTAS`] (PLANO-I2 §3.3).
//!
//! **Ligadas (banco do C7):** listagem consolidada, criar e remover perfil, listar e resolver
//! ajuda, abrir/anexar sessão CDP, `assumir` e `devolver`, pedidos de proxy (listar e decidir),
//! preferências, consentimentos (listar, criar `sempre`/`negar`, revogar) e rotas de saída.
//!
//! **Conferem e param em `501 servidor.nao_ligado`:** o que fala com o daemon `nucleo-navegador`
//! ou com o computador pareado (`fluxo`, `entrada`, `upload`, `captura`, `copiar`, `navegar`,
//! `voltar`, `avancar`, `recarregar`, `redimensionar`, `visibilidade`, `cookies/importar`,
//! `chrome/{abrir,fechar}`, `proxy/credencial`). Antes do 501 a rota confere tudo o que não
//! depende da ponte: pessoa, conta `completo`, dono da sessão/perfil (`S-23`), sessão viva,
//! `A7` do nó, modo `observar` (`403 navegador.somente_observacao`) e a guarda `R12` da URL
//! (`400` antes de qualquer ponte). A ponte para o daemon dos perfis do nó e o túnel do PC ficam
//! para a I-2·Z (ver a resposta da fatia).
//!
//! **Idempotência sem tabela nova:** nas criações com `Idempotency-Key` o id do registro é
//! derivado da chave (`sha256(rota, pessoa, chave)`, 32 hex); a repetição bate no `UNIQUE` do id,
//! a rota relê o registro da própria pessoa e responde `200` com `"repetido": true`.
//!
//! **Segredo:** cookie importado e credencial de proxy nunca voltam em resposta nem vão para log;
//! o corpo dessas rotas é lido com erro mudo (o `serde` não ecoa trecho do corpo). Texto escolhido
//! pela pessoa (nome do perfil, recado) nunca vai para id, auditoria nem evento montados aqui.
//!
//! `/conexoes/navegadores/{perfis,ajudas,extensao,obscura,nuvem}` são estáticos e vencem `{id}`:
//! os ids de perfil são gerados aqui (32 hex), nunca escolhidos pela pessoa, então não colidem.
//! `manutencao`: expirações (a cada volta) e `purgar_*` (no máximo uma vez por hora); **sem**
//! `drenar_auditoria_outbox` (o dreno do `servico` já leva).
//!
//! Assinaturas usadas (`crates/navegadores/src/c7/repositorio.rs`, conferidas por leitura):
//! - `obter_perfil(&str, &AtorC7)` :4610; `listar_perfis_pessoa(&str, Option<EstadoPerfilNavegador>, &AtorC7)` :4642;
//!   `criar_perfil(&EntradaCriarPerfil, &AtorC7, i64)` :4480; `remover_perfil(&str, &AtorC7, i64)` :4848;
//!   `obter_contadores_pessoa(&str, &AtorC7)` :4900;
//! - `obter_ajuda(&str, &AtorC7)` :5074; `listar_ajudas_pessoa(&str, Option<EstadoAjudaNavegador>, u32, &AtorC7)` :5105;
//!   `resolver_ajuda(&str, ResolucaoAjuda, &str, &AtorC7, i64)` :5224;
//! - `abrir_sessao_cdp(&EntradaAbrirSessaoCdp, &AtorC7, i64)` :5435; `obter_sessao_cdp(&str, &AtorC7)` :5581;
//!   `listar_sessoes_cdp_pessoa(&str, Option<EstadoSessaoCdp>, &AtorC7)` :5621;
//!   `listar_sessoes_cdp_perfil(&str, Option<EstadoSessaoCdp>, &AtorC7)` :5661;
//!   `alterar_modo_controle_cdp(&str, ModoControle, &AtorC7, i64)` :5712; `encerrar_sessao_cdp(&str, &AtorC7, i64)` :5816;
//! - `salvar_rota_saida(&EntradaRotaSaida, &AtorC7, i64)` :6759; `listar_rotas_saida(&str, &AtorC7)` :6840;
//!   `remover_rota_saida(&str, &AtorC7, i64) -> bool` :6864;
//! - `obter_preferencias_proxy_pc(&str, &AtorC7)` :6947 (confere `A7`); `salvar_preferencias_proxy_pc(&str, &EntradaPreferenciasProxyPc, &AtorC7, i64)` :6981;
//!   `criar_consentimento_proxy_pc(&EntradaCriarConsentimentoPc, &AtorC7, i64)` :7068;
//!   `listar_consentimentos_proxy_pc(&str, bool, &AtorC7)` :7186; `revogar_consentimento_proxy_pc(&str, &AtorC7, i64)` :7227;
//!   `listar_pedidos_proxy_pc(&str, Option<EstadoPedidoProxyPc>, u32, &AtorC7)` :7515;
//!   `decidir_pedido_proxy_pc(&EntradaDecidirPedidoPc, &AtorC7, i64)` :7566;
//! - manutenção: `expirar_ajudas_vencidas` :5338, `purgar_ajudas_encerradas` :5395,
//!   `expirar_sessoes_cdp_vencidas` :5906, `purgar_sessoes_cdp_encerradas` :5962,
//!   `expirar_pedidos_proxy_vencidos` :7763, `revogar_consentimentos_temporarios_vencidos` :7822,
//!   `purgar_consentimentos_revogados` :7869, `purgar_pedidos_decididos` :7909,
//!   `purgar_credenciais_proxy_expiradas` :8417 (todas `(i64[, u32]) -> Result<u64, ErroC7>`).
//! - domínio puro: `politica_cdp::{validar_url_navegador_r12 :1867, validar_lote_entrada :1420,
//!   exigir_modo_assumido :1367, validar_importacao_cookies_perfil}`, `cookies_util::sanitizar_cookie_entrada :474`.
//!
//! ## Contrato
//!
//! Fonte: `operacao/nucleo-novo-20261127/cadernos/CADERNO-7-*.md` (linha da tabela de rotas em
//! "fonte"). "Na zero" diz o que o filtro exige hoje (`login` ou `público`); a permissão fina, a
//! entrada e a saída são as do caderno, resumidas. Todo erro sai no formato único S-44.
//! Toda mutação exige `X-Nucleo-Acao: 1` (`i2_comum::exigir_acao`), salvo as públicas.
//!
//! | Método | Caminho | Na zero | Permissão (caderno) | Entrada → saída (caderno) | Fonte |
//! |---|---|---|---|---|---|
//! | GET | `/api/v1/conexoes/navegadores` | login | C7-04 (so_apps → 403) | Lista consolidada da pessoa: perfis persistentes (pessoal, funcionários, navegadores_site), sessões CDP ativas, pedidos de ajuda abertos, extensão Chrome, Obscura e sessões na nuvem (nuvem.rs), com cotas (max_ligados, m… | C7:160 |
//! | POST | `/api/v1/conexoes/navegadores/perfis` | login | C7-04 (tipo_ator == pessoa, escopo >= operacao, A7), Idempotency-Key | Cria perfil persistente (persistente_pessoa/persistente_site) ou abre perfil efêmero (efemero, NAV-03). 201, 400, 403, 409, 429. | C7:161 |
//! | DELETE | `/api/v1/conexoes/navegadores/perfis/{id}` | login | C7-04 (tipo_ator == pessoa, dono S-23, escopo >= operacao) | Encerra processo (tanto chrome quanto leve), apaga perfil efêmero ou remove cadastro do site. 200, 403, 404. | C7:162 |
//! | GET | `/api/v1/conexoes/navegadores/ajudas` | login | C7-04 (dono da conversa/perfil; resolver exige tipo_ator == pessoa, escopo >= operacao, Idempotency-Key) | Lista pedidos pedir_ajuda_navegador e conclui com { acao: "devolver"/"recusar", recado? (<= 500) }. 200, 403, 404, 409. | C7:170 |
//! | POST | `/api/v1/conexoes/navegadores/ajudas/{id}/resolver` | login | ver PLANO-I2 §4 I-2m | (sem linha própria na tabela do caderno) | — |
//! | POST | `/api/v1/conexoes/navegadores/{id}/cookies/importar` | login | C7-04 (tipo_ator == pessoa, dono S-23, K07, escopo >= operacao), Idempotency-Key | Transfere cookies/storage filtrados por domínio (C7-23) da extensão pareada (>= 0.2.0) direto para o perfil persistente via CDP — zero valor no DOM/logs/DB. 200, 400, 403, 409. | C7:171 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes` | login | C7-04 (tipo_ator == pessoa, dono S-23, A7, 2FA se ativo), Idempotency-Key | Abre ou anexa sessão de visualização/controle CDP ({ area_id?, modo_controle: "observar"/"assumido", superficie: "desktop"/"mobile"/"web", largura?, altura?, dpr? }). 201, 403, 409, 429. | C7:163 |
//! | GET | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/fluxo` | login | C7-04 (tipo_ator == pessoa, dono S-23, Origin/Sec-Fetch-Site, zero token URL) | Stream SSE (quadro, estado, abas, encerrado). Inicia Page.startScreencast (12→2→0 FPS); desconexão executa Page.stopScreencast imediato. | C7:164 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/entrada` | login | C7-04 (tipo_ator == pessoa, dono S-23, modo_controle == assumido), taxa 1.200/min | Lote 1..=32 eventos (mouse, roda, tecla, toque, colar <= 64 KiB). Em modo observar → 403 navegador.somente_observacao. | C7:166 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/upload` | login | C7-04 (tipo_ator == pessoa, dono S-23, escopo >= operacao) | Satisfaz FileChooser interceptado com arquivo da área (bloqueando trancados 403) ou upload_id temporário ≤ 50 MiB. 200, 400, 403, 413. | C7:169 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/assumir` | login | C7-04 (tipo_ator == pessoa, dono S-23, escopo >= operacao), Idempotency-Key | Alterna modo_controle (observar ↔ assumido) ou encerra sessão assistida devolvendo controle ao agente. 200, 403, 409. | C7:165 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/devolver` | login | C7-04 (tipo_ator == pessoa, dono S-23, escopo >= operacao), Idempotency-Key | Alterna modo_controle (observar ↔ assumido) ou encerra sessão assistida devolvendo controle ao agente. 200, 403, 409. | C7:165 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/captura` | login | C7-04 (tipo_ator == pessoa, dono S-23, K07) | captura: PNG/JPEG (devolve ou grava na área sob C5-05/C5-06). copiar: seleção em mundo isolado ≤ 256 KiB (403 para serviço/ponte). | C7:168 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/copiar` | login | C7-04 (tipo_ator == pessoa, dono S-23, K07) | captura: PNG/JPEG (devolve ou grava na área sob C5-05/C5-06). copiar: seleção em mundo isolado ≤ 256 KiB (403 para serviço/ponte). | C7:168 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/navegar` | login | C7-04 (tipo_ator == pessoa, dono S-23) | Navegação validada sob R12 (reaplicada no daemon), histórico, resize (320..=2560 × 320..=1600) e sinalização visivel: bool (pausa 2 min Desktop / 30 s Mobile). 200, 400, 403. | C7:167 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/voltar` | login | C7-04 (tipo_ator == pessoa, dono S-23) | Navegação validada sob R12 (reaplicada no daemon), histórico, resize (320..=2560 × 320..=1600) e sinalização visivel: bool (pausa 2 min Desktop / 30 s Mobile). 200, 400, 403. | C7:167 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/avancar` | login | C7-04 (tipo_ator == pessoa, dono S-23) | Navegação validada sob R12 (reaplicada no daemon), histórico, resize (320..=2560 × 320..=1600) e sinalização visivel: bool (pausa 2 min Desktop / 30 s Mobile). 200, 400, 403. | C7:167 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/recarregar` | login | C7-04 (tipo_ator == pessoa, dono S-23) | Navegação validada sob R12 (reaplicada no daemon), histórico, resize (320..=2560 × 320..=1600) e sinalização visivel: bool (pausa 2 min Desktop / 30 s Mobile). 200, 400, 403. | C7:167 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/redimensionar` | login | C7-04 (tipo_ator == pessoa, dono S-23) | Navegação validada sob R12 (reaplicada no daemon), histórico, resize (320..=2560 × 320..=1600) e sinalização visivel: bool (pausa 2 min Desktop / 30 s Mobile). 200, 400, 403. | C7:167 |
//! | POST | `/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/visibilidade` | login | C7-04 (tipo_ator == pessoa, dono S-23) | Navegação validada sob R12 (reaplicada no daemon), histórico, resize (320..=2560 × 320..=1600) e sinalização visivel: bool (pausa 2 min Desktop / 30 s Mobile). 200, 400, 403. | C7:167 |
//! | POST | `/api/v1/conexoes/nos/{no_id}/chrome/abrir` | login | C7-04 (A7 + consentimento chrome_pc; rotina exige permitir_chrome_em_rotina == 1 + sempre), Idempotency-Key | Abre ou encerra instância do Chrome real no PC pareado (idle 10 min). 200/202, 403, 503. | C7:268 |
//! | POST | `/api/v1/conexoes/nos/{no_id}/chrome/fechar` | login | C7-04 (A7 + consentimento chrome_pc; rotina exige permitir_chrome_em_rotina == 1 + sempre), Idempotency-Key | Abre ou encerra instância do Chrome real no PC pareado (idle 10 min). 200/202, 403, 503. | C7:268 |
//! | POST | `/api/v1/conexoes/nos/{no_id}/proxy/credencial` | login | C7-04 (A7 + consentimento vigente para dominio_registravel) | Emite credencial SOCKS5 efêmera (TTL <= 12 h) sobre o túnel do nó (recusa 403 se rotina em domínio sem sempre, 503 se nó offline ou proxy desligado no PC). | C7:267 |
//! | GET | `/api/v1/conexoes/nos/{no_id}/proxy/pedidos` | login | C7-04 (A7) | Lista pedidos pendentes/recentes de aprovação de domínio (conversas e rotinas pausadas). | C7:265 |
//! | POST | `/api/v1/conexoes/nos/{no_id}/proxy/pedidos/{id}/decidir` | login | C7-04 (tipo_ator == pessoa, dono, A7, escopo >= operacao), Idempotency-Key | { decisao: "desta_vez"/"sempre"/"negar" } (em origem == 'rotina', desta_vez é recusado com 400 ou exige sempre/negar). Atualiza no_proxy_consentimentos e retoma/notifica chamador. 200, 400, 403, 409. | C7:266 |
//! | PUT | `/api/v1/conexoes/nos/{no_id}/proxy/preferencias` | login | C7-04 (tipo_ator == pessoa, A7, escopo >= operacao no PUT), Idempotency-Key | Lê/atualiza { modo_navegador, permitir_sem_perguntar, permitir_chrome_em_rotina, proxy_habilitado_no_pc }. Outro usuário OS → 403 no.isolamento_usuario_so. | C7:263 |
//! | GET | `/api/v1/conexoes/nos/{no_id}/proxy/consentimentos` | login | C7-04 (tipo_ator == pessoa, A7, escopo >= operacao em escrita), Idempotency-Key | Lista, cria diretamente (sempre/negar) ou revoga consentimentos por (dominio_registravel, recurso). 200/201, 400, 403, 404. | C7:264 |
//! | POST | `/api/v1/conexoes/nos/{no_id}/proxy/consentimentos` | login | C7-04 (tipo_ator == pessoa, A7, escopo >= operacao em escrita), Idempotency-Key | Lista, cria diretamente (sempre/negar) ou revoga consentimentos por (dominio_registravel, recurso). 200/201, 400, 403, 404. | C7:264 |
//! | DELETE | `/api/v1/conexoes/nos/{no_id}/proxy/consentimentos/{id}` | login | C7-04 (tipo_ator == pessoa, A7, escopo >= operacao em escrita), Idempotency-Key | Lista, cria diretamente (sempre/negar) ou revoga consentimentos por (dominio_registravel, recurso). 200/201, 400, 403, 404. | C7:264 |
//! | GET | `/api/v1/conexoes/proxy/rotas` | login | C7-04 (própria pessoa, escopo >= operacao em escrita, A7 se no_id informado) | Gerencia lista de domínios registráveis por pessoa em navegador_rotas_saida (NAV-07/NAV-09). 200, 400, 403, 409. | C7:228 |
//! | PUT | `/api/v1/conexoes/proxy/rotas/{id}` | login | C7-04 (própria pessoa, escopo >= operacao em escrita, A7 se no_id informado) | Gerencia lista de domínios registráveis por pessoa em navegador_rotas_saida (NAV-07/NAV-09). 200, 400, 403, 409. | C7:228 |
//! | DELETE | `/api/v1/conexoes/proxy/rotas/{id}` | login | C7-04 (própria pessoa, escopo >= operacao em escrita, A7 se no_id informado) | Gerencia lista de domínios registráveis por pessoa em navegador_rotas_saida (NAV-07/NAV-09). 200, 400, 403, 409. | C7:228 |

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_fundacao::Recusa;
use nucleo_navegadores::c7::consentimento_pc::{
    DecisaoConsentimentoPc, OrigemDecisaoHumana, RecursoPc, TTL_DESTA_VEZ_MAX_S,
    normalizar_dominio_alvo_pc,
};
use nucleo_navegadores::c7::obscura_warp::PreferenciaRotaSaida;
use nucleo_navegadores::c7::politica_cdp::{
    ContextoValidacaoR12, EventoEntradaCdp, MAX_ABAS_PADRAO, MAX_LIGADOS_PADRAO,
    MAX_URL_NAVEGADOR_LEN, ModoControle, MotorNavegador, PoliticaSsrfNavegador, SuperficieSessao,
    TipoPerfil, VIEWPORT_ALTURA_MAX, VIEWPORT_ALTURA_MIN, VIEWPORT_LARGURA_MAX,
    VIEWPORT_LARGURA_MIN, exigir_modo_assumido, validar_importacao_cookies_perfil,
    validar_lote_entrada, validar_url_navegador_r12,
};
use nucleo_navegadores::c7::repositorio::{
    AtorC7, EntradaAbrirSessaoCdp, EntradaCriarConsentimentoPc, EntradaCriarPerfil,
    EntradaDecidirPedidoPc, EntradaPreferenciasProxyPc, EntradaRotaSaida, EscopoAcessoC7,
    EscopoAparelhoC7, EstadoAjudaNavegador, EstadoPedidoProxyPc, EstadoSessaoCdp,
    LinhaAjudaNavegador, LinhaConsentimentoProxyPc, LinhaPedidoProxyPc, LinhaPerfilNavegador,
    LinhaPreferenciasProxyPc, LinhaRotaSaida, LinhaSessaoCdp, ModoNavegadorPc, PapelContaC7,
    RepositorioC7, ResolucaoAjuda, TipoAtorC7,
};
use nucleo_navegadores::c7::{
    ERRO_AJUDA_JA_ENCERRADA, ERRO_CONFLITO, ERRO_CONSENTIMENTO_REVOGADO, ERRO_PEDIDO_JA_DECIDIDO,
    ERRO_PROXY_DECISAO_INVALIDA, ERRO_SESSAO_CDP_ENCERRADA, ErroC7,
};
use nucleo_navegadores::cookies_util::{MAX_COOKIES_TRANSFER, sanitizar_cookie_entrada};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::Srv;
use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::config::Papel;
use crate::i2_comum::{
    agora_ms, erro_c7, erro_nao_ligado, exigir_acao, exigir_ator, exigir_chave_idempotencia,
    exigir_humano, json_corpo,
};
use crate::i2_manutencao::cutucar_dreno;
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::util;

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2m de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/conexoes/navegadores"),
    ("POST", "/api/v1/conexoes/navegadores/perfis"),
    ("DELETE", "/api/v1/conexoes/navegadores/perfis/{id}"),
    ("GET", "/api/v1/conexoes/navegadores/ajudas"),
    ("POST", "/api/v1/conexoes/navegadores/ajudas/{id}/resolver"),
    ("POST", "/api/v1/conexoes/navegadores/{id}/cookies/importar"),
    ("POST", "/api/v1/conexoes/navegadores/{id}/sessoes"),
    (
        "GET",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/fluxo",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/entrada",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/upload",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/assumir",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/devolver",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/captura",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/copiar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/navegar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/voltar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/avancar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/recarregar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/redimensionar",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/visibilidade",
    ),
    ("POST", "/api/v1/conexoes/nos/{no_id}/chrome/abrir"),
    ("POST", "/api/v1/conexoes/nos/{no_id}/chrome/fechar"),
    ("POST", "/api/v1/conexoes/nos/{no_id}/proxy/credencial"),
    ("GET", "/api/v1/conexoes/nos/{no_id}/proxy/pedidos"),
    (
        "POST",
        "/api/v1/conexoes/nos/{no_id}/proxy/pedidos/{id}/decidir",
    ),
    ("PUT", "/api/v1/conexoes/nos/{no_id}/proxy/preferencias"),
    ("GET", "/api/v1/conexoes/nos/{no_id}/proxy/consentimentos"),
    ("POST", "/api/v1/conexoes/nos/{no_id}/proxy/consentimentos"),
    (
        "DELETE",
        "/api/v1/conexoes/nos/{no_id}/proxy/consentimentos/{id}",
    ),
    ("GET", "/api/v1/conexoes/proxy/rotas"),
    ("PUT", "/api/v1/conexoes/proxy/rotas/{id}"),
    ("DELETE", "/api/v1/conexoes/proxy/rotas/{id}"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/conexoes/navegadores", get(listar))
        .route("/api/v1/conexoes/navegadores/perfis", post(criar_perfil))
        .route(
            "/api/v1/conexoes/navegadores/perfis/{id}",
            delete(remover_perfil),
        )
        .route("/api/v1/conexoes/navegadores/ajudas", get(listar_ajudas))
        .route(
            "/api/v1/conexoes/navegadores/ajudas/{id}/resolver",
            post(resolver_ajuda),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/cookies/importar",
            post(importar_cookies),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes",
            post(abrir_sessao),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/fluxo",
            get(fluxo),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/entrada",
            post(entrada),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/upload",
            post(upload),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/assumir",
            post(assumir),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/devolver",
            post(devolver),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/captura",
            post(captura),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/copiar",
            post(copiar),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/navegar",
            post(navegar),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/voltar",
            post(historico),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/avancar",
            post(historico),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/recarregar",
            post(historico),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/redimensionar",
            post(redimensionar),
        )
        .route(
            "/api/v1/conexoes/navegadores/{id}/sessoes/{sessao_nav}/visibilidade",
            post(visibilidade),
        )
        .route("/api/v1/conexoes/nos/{no_id}/chrome/abrir", post(chrome_no))
        .route(
            "/api/v1/conexoes/nos/{no_id}/chrome/fechar",
            post(chrome_no),
        )
        .route(
            "/api/v1/conexoes/nos/{no_id}/proxy/credencial",
            post(credencial_proxy),
        )
        .route(
            "/api/v1/conexoes/nos/{no_id}/proxy/pedidos",
            get(listar_pedidos),
        )
        .route(
            "/api/v1/conexoes/nos/{no_id}/proxy/pedidos/{id}/decidir",
            post(decidir_pedido),
        )
        .route(
            "/api/v1/conexoes/nos/{no_id}/proxy/preferencias",
            put(salvar_preferencias),
        )
        .route(
            "/api/v1/conexoes/nos/{no_id}/proxy/consentimentos",
            get(listar_consentimentos).post(criar_consentimento),
        )
        .route(
            "/api/v1/conexoes/nos/{no_id}/proxy/consentimentos/{id}",
            delete(revogar_consentimento),
        )
        .route("/api/v1/conexoes/proxy/rotas", get(listar_rotas))
        .route(
            "/api/v1/conexoes/proxy/rotas/{id}",
            put(salvar_rota).delete(remover_rota),
        )
}

// ------------------------------------------------------------ configuração

fn padrao_retencao_dias() -> u32 {
    30
}

fn padrao_purga_lote() -> u32 {
    500
}

fn padrao_purga_intervalo_s() -> u32 {
    3_600
}

/// Configuração da fatia (`[cadernos.c7_conexoes]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC7Conexoes {
    /// Dias que ajudas, sessões CDP, pedidos e consentimentos encerrados ficam antes da purga.
    #[serde(default = "padrao_retencao_dias")]
    pub retencao_dias: u32,
    /// Teto de linhas por `purgar_*` em cada volta.
    #[serde(default = "padrao_purga_lote")]
    pub purga_lote: u32,
    /// Intervalo mínimo entre duas rodadas de purga (as expirações rodam a cada volta).
    #[serde(default = "padrao_purga_intervalo_s")]
    pub purga_intervalo_s: u32,
}

impl Default for ConfigC7Conexoes {
    fn default() -> Self {
        Self {
            retencao_dias: padrao_retencao_dias(),
            purga_lote: padrao_purga_lote(),
            purga_intervalo_s: padrao_purga_intervalo_s(),
        }
    }
}

impl ConfigC7Conexoes {
    /// Conferência na subida (`Config::conferir`).
    pub fn conferir(&self) -> Result<(), String> {
        if !(1..=3_650).contains(&self.retencao_dias) {
            return Err("retencao_dias deve estar entre 1 e 3650.".to_owned());
        }
        if !(1..=10_000).contains(&self.purga_lote) {
            return Err("purga_lote deve estar entre 1 e 10000.".to_owned());
        }
        if !(60..=86_400).contains(&self.purga_intervalo_s) {
            return Err("purga_intervalo_s deve estar entre 60 e 86400.".to_owned());
        }
        Ok(())
    }
}

// ------------------------------------------------------------ executor

/// Última rodada de purga (segundos Unix); `0` = nunca.
static ULTIMA_PURGA_S: AtomicI64 = AtomicI64::new(0);

/// Chamada uma vez, na primeira volta do laço `i2_manutencao`. Nada a reconciliar na subida:
/// as expirações da primeira volta de [`manutencao`] já fecham o que venceu com o serviço parado.
pub(crate) async fn ao_subir(_srv: &Srv, _nucleo: &NucleoDominio) -> Result<(), Recusa> {
    Ok(())
}

/// Chamada a cada 30 s pelo laço `i2_manutencao`, com prazo de 10 s. Expira ajudas, sessões CDP,
/// pedidos de proxy e consentimentos temporários vencidos; purga encerrados mais velhos que
/// `retencao_dias`, no máximo uma vez por `purga_intervalo_s`. Nunca drena a auditoria.
pub(crate) async fn manutencao(
    srv: &Srv,
    nucleo: &NucleoDominio,
    agora_ms: i64,
) -> Vec<(String, u64)> {
    let cfg = &srv.cfg.cadernos.c7_conexoes;
    let rep: &RepositorioC7 = &nucleo.c7;
    let agora = agora_ms / 1000;
    let mut contas: Vec<(String, u64)> = Vec::new();

    let _ = anotar(
        &mut contas,
        "c7.ajudas_expiradas",
        rep.expirar_ajudas_vencidas(agora).await,
    );
    let _ = anotar(
        &mut contas,
        "c7.sessoes_cdp_expiradas",
        rep.expirar_sessoes_cdp_vencidas(agora).await,
    );
    let _ = anotar(
        &mut contas,
        "c7.pedidos_proxy_expirados",
        rep.expirar_pedidos_proxy_vencidos(agora).await,
    );
    let _ = anotar(
        &mut contas,
        "c7.consentimentos_temporarios_revogados",
        rep.revogar_consentimentos_temporarios_vencidos(agora).await,
    );
    let _ = anotar(
        &mut contas,
        "c7.credenciais_proxy_purgadas",
        rep.purgar_credenciais_proxy_expiradas(agora).await,
    );

    let ultima = ULTIMA_PURGA_S.load(Ordering::Relaxed);
    if agora.saturating_sub(ultima) >= i64::from(cfg.purga_intervalo_s) {
        let antes = agora.saturating_sub(i64::from(cfg.retencao_dias).saturating_mul(86_400));
        let lote = cfg.purga_lote;
        let mut ok = anotar(
            &mut contas,
            "c7.ajudas_purgadas",
            rep.purgar_ajudas_encerradas(antes, lote).await,
        );
        ok &= anotar(
            &mut contas,
            "c7.sessoes_cdp_purgadas",
            rep.purgar_sessoes_cdp_encerradas(antes, lote).await,
        );
        ok &= anotar(
            &mut contas,
            "c7.consentimentos_purgados",
            rep.purgar_consentimentos_revogados(antes, lote).await,
        );
        ok &= anotar(
            &mut contas,
            "c7.pedidos_proxy_purgados",
            rep.purgar_pedidos_decididos(antes, lote).await,
        );
        // Carimbo só depois de uma rodada inteira sem falha: se uma purga falhar, a próxima volta
        // (30 s) tenta de novo em vez de esperar `purga_intervalo_s`.
        if ok {
            ULTIMA_PURGA_S.store(agora, Ordering::Relaxed);
        }
    }
    contas
}

/// Anota a contagem; `false` se a chamada falhou (já registrada).
fn anotar(contas: &mut Vec<(String, u64)>, rotulo: &str, r: Result<u64, ErroC7>) -> bool {
    match r {
        Ok(n) => {
            contas.push((rotulo.to_owned(), n));
            true
        }
        // Só código e status: a mensagem do SQLite pode trazer nome de tabela, nunca segredo,
        // mas o registro do laço não precisa dela.
        Err(e) => {
            util::registrar(&format!(
                "c7_conexoes: {rotulo} falhou ({} {})",
                e.status, e.codigo
            ));
            false
        }
    }
}

// ------------------------------------------------------------ quem chama (C7-04)

/// Quem chama uma rota do C7 (`c7_conexoes` e `c7_extensao`, M9 da Z10: um só lugar).
pub(crate) struct Quem<'a> {
    pub(crate) ator: Ator,
    pub(crate) a7: AtorC7,
    pub(crate) nucleo: &'a Arc<NucleoDominio>,
}

impl Quem<'_> {
    pub(crate) fn rep(&self) -> &RepositorioC7 {
        &self.nucleo.c7
    }

    pub(crate) fn pessoa(&self) -> &str {
        &self.a7.pessoa
    }

    pub(crate) fn email(&self) -> &str {
        &self.a7.email
    }

    /// Pessoa no formato do `ServicoChrome`/`ServicoNuvem` (dono por e-mail). `via = "tela"`: a
    /// rota só chega aqui com pessoa autenticada (`exigir_humano`), nunca serviço nem ponte.
    pub(crate) fn pessoa_agenda(&self) -> PessoaAgenda {
        PessoaAgenda {
            email: self.a7.email.clone(),
            nome: self.ator.nome.clone(),
            via: "tela".to_owned(),
            usuario: self.ator.pessoa.clone(),
            eh_ponte: false,
        }
    }

    pub(crate) fn admin(&self) -> bool {
        self.ator.admin() && self.a7.papel == PapelContaC7::Administrador
    }

    pub(crate) fn exigir_admin(&self) -> Result<(), ErroApi> {
        if self.admin() {
            Ok(())
        } else {
            Err(ErroApi::proibido("Esta rota exige administrador."))
        }
    }

    /// Administrador com aparelho de escopo `admin` (sessão web e token configurado valem pelo papel).
    pub(crate) fn exigir_admin_aparelho(&self) -> Result<(), ErroApi> {
        self.exigir_admin()?;
        if self.a7.escopo_aparelho != EscopoAparelhoC7::Admin {
            return Err(ErroApi::proibido(
                "Esta rota exige aparelho com escopo admin.",
            ));
        }
        Ok(())
    }
}

/// Escopo explícito exigido de credencial de serviço (`[[token]]`, `Authorization: Bearer`)
/// para consultar o gate de disponibilidade da extensão Chrome (`CADERNO-7`, `C7-04`/`C7-24.1`).
pub const ESCOPO_NAVEGADORES_GATE_LER: &str = "navegadores:gate:ler";

/// Teto por minuto de recusas auditadas por conta dona no gate de disponibilidade por serviço.
/// Limita a escrita em auditoria (`eventos.db`) sem impor taxa às consultas válidas (`TC7-34`).
const AUDITORIA_RECUSAS_GATE_POR_MINUTO: usize = 30;

/// Pessoa autenticada, conta `completo` e o `AtorC7` montado da identidade, da credencial e de
/// `auth_contas` (só leitura). O repositório reconfere a conta dentro de cada transação.
///
/// `dois_passos_ok`: o `servico` ainda não marca na sessão que o segundo passo foi feito (o
/// pré-2FA é da I-2b). Até lá vale `true` só para conta **sem** TOTP ativo; conta com TOTP falha
/// fechado (`403 auth.dois_passos_obrigatorio`) onde o C7 exige 2FA (abrir sessão, assumir).
pub(crate) async fn quem<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
) -> Result<Quem<'a>, ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let conta: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT email, escopo_acesso, estado, totp_ativo FROM auth_contas WHERE pessoa = ?1",
    )
    .bind(&ator.pessoa)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("c7_conexoes: consultar conta: {e}")))?;
    let Some((email, escopo, estado, totp_ativo)) = conta else {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            "Conta ausente.",
            false,
        ));
    };
    if estado != "ativa" {
        return Err(ErroApi::proibido("Conta inativa ou suspensa."));
    }
    if escopo != "completo" {
        return Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Contas com escopo so_apps não usam navegadores, a extensão, a nuvem nem os proxies.",
            false,
        ));
    }
    let papel = match ator.papel {
        Papel::Administrador => PapelContaC7::Administrador,
        Papel::Usuario => PapelContaC7::Usuario,
    };
    // Sem token de aparelho (sessão web ou token configurado), o aparelho vale pelo papel.
    let escopo_aparelho = match cred.escopo_aparelho.as_deref() {
        Some("leitura") => EscopoAparelhoC7::Leitura,
        Some("operacao") => EscopoAparelhoC7::Operacao,
        Some("admin") => EscopoAparelhoC7::Admin,
        Some(_) => return Err(ErroApi::proibido("Escopo de aparelho inválido.")),
        None if papel == PapelContaC7::Administrador => EscopoAparelhoC7::Admin,
        None => EscopoAparelhoC7::Operacao,
    };
    let a7 = AtorC7 {
        pessoa: ator.pessoa.clone(),
        email,
        papel,
        escopo_acesso: EscopoAcessoC7::Completo,
        tipo_ator: TipoAtorC7::Pessoa,
        escopo_aparelho,
        dois_passos_ok: totp_ativo == 0,
    };
    Ok(Quem { ator, a7, nucleo })
}

/// Titular autorizado para `GET /api/v1/conexoes/navegadores/extensao/disponibilidade`
/// (`C7-04`, `C7-24.1`, `S-22`): sessão humana completa ou credencial de serviço configurada
/// (`Authorization: Bearer`) com escopo explícito `navegadores:gate:ler`.
pub(crate) struct TitularGateExtensao<'a> {
    pub(crate) email: String,
    pub(crate) nucleo: &'a Arc<NucleoDominio>,
}

/// Motivo fechado de recusa (`403`) para credencial de serviço no gate da extensão.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecusaGateServico {
    CredencialNaoAceita,
    SemEscopo,
    ContaDonaInativa,
    ContaDonaSoApps,
}

impl RecusaGateServico {
    const fn motivo(self) -> &'static str {
        match self {
            Self::CredencialNaoAceita => "credencial_nao_aceita",
            Self::SemEscopo => "sem_escopo",
            Self::ContaDonaInativa => "conta_dona_inativa",
            Self::ContaDonaSoApps => "conta_dona_so_apps",
        }
    }

    fn erro(self) -> ErroApi {
        match self {
            Self::CredencialNaoAceita => ErroApi::proibido(
                "Só token de serviço da configuração, por Authorization: Bearer, consulta o gate da extensão.",
            ),
            Self::SemEscopo => {
                ErroApi::proibido("Credencial de serviço sem o escopo navegadores:gate:ler.")
            }
            Self::ContaDonaInativa => {
                ErroApi::proibido("A conta dona do token de serviço não está ativa.")
            }
            Self::ContaDonaSoApps => ErroApi::novo(
                403,
                "acesso.somente_apps",
                "Contas com escopo so_apps não usam navegadores, a extensão, a nuvem nem os proxies.",
                false,
            ),
        }
    }
}

/// Só token de serviço da configuração (`Authorization: Bearer`, sem sessão web nem escopo de
/// aparelho) com o escopo exato `navegadores:gate:ler` pode consultar o gate da extensão.
fn credencial_de_servico_gate(ator: &Ator, cred: &Credencial) -> Result<(), RecusaGateServico> {
    if cred.modo != "bearer" || cred.escopo_aparelho.is_some() || cred.sessao_web.is_some() {
        return Err(RecusaGateServico::CredencialNaoAceita);
    }
    if !ator.tem_escopo(ESCOPO_NAVEGADORES_GATE_LER) {
        return Err(RecusaGateServico::SemEscopo);
    }
    Ok(())
}

/// Conta dona do token de serviço (`email`, `escopo_acesso`, `estado` em `auth_contas`): precisa
/// existir, estar `ativa`, com `escopo_acesso == "completo"` e e-mail não vazio.
fn conta_dona_gate(conta: Option<(&str, &str, &str)>) -> Result<String, RecusaGateServico> {
    match conta {
        Some((email, "completo", "ativa")) if !email.trim().is_empty() => Ok(email.to_owned()),
        Some((_, escopo, "ativa")) if escopo != "completo" => {
            Err(RecusaGateServico::ContaDonaSoApps)
        }
        _ => Err(RecusaGateServico::ContaDonaInativa),
    }
}

/// Autorização fechada de `GET /api/v1/conexoes/navegadores/extensao/disponibilidade`
/// (`C7-04`, `C7-24.1`, `S-22`):
/// - pessoa autenticada: mesma cadeia de [`quem`] (`ativa` + `completo`), restrita às próprias
///   sessões;
/// - serviço: apenas `[[token]]` via `Authorization: Bearer` com escopo explícito
///   `navegadores:gate:ler`, vinculado estritamente à conta dona (`[[token]].pessoa`, `ativa` e
///   `completo`). Papel `administrador` no token nunca amplia o acesso para outros titulares.
pub(crate) async fn quem_gate_extensao<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
) -> Result<TitularGateExtensao<'a>, ErroApi> {
    let (ator, nucleo) = exigir_ator(srv, ident)?;
    if ator.humano() {
        let q = quem(srv, ident, cred).await?;
        return Ok(TitularGateExtensao {
            email: q.a7.email,
            nucleo: q.nucleo,
        });
    }
    let recusar = |r: RecusaGateServico| {
        if srv.taxa.contar(
            &ator.pessoa,
            "extensao_gate_recusa",
            AUDITORIA_RECUSAS_GATE_POR_MINUTO,
        ) {
            srv.banco.auditar(json!({
                "tipo": "extensao.disponibilidade.servico_recusado",
                "pessoa": ator.pessoa,
                "token": ator.nome,
                "motivo": r.motivo(),
            }));
        }
        r.erro()
    };
    if let Err(r) = credencial_de_servico_gate(&ator, cred) {
        return Err(recusar(r));
    }
    let conta: Option<(String, String, String)> = sqlx::query_as(
        "SELECT email, escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1 LIMIT 1",
    )
    .bind(&ator.pessoa)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("c7_conexoes: consultar conta do gate: {e}")))?;
    let email = conta_dona_gate(
        conta
            .as_ref()
            .map(|(em, esc, est)| (em.as_str(), esc.as_str(), est.as_str())),
    )
    .map_err(recusar)?;
    Ok(TitularGateExtensao { email, nucleo })
}

/// Mutação: pessoa + `X-Nucleo-Acao: 1` (nessa ordem: sem login, `401`).
pub(crate) async fn quem_mutacao<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
) -> Result<Quem<'a>, ErroApi> {
    let q = quem(srv, ident, cred).await?;
    exigir_acao(cab)?;
    Ok(q)
}

// ------------------------------------------------------------ utilitários

type Res = Result<Response, ErroApi>;

fn agora_s() -> i64 {
    agora_ms() / 1000
}

/// Erro do C7 para S-44; `5xx` sai com mensagem genérica e o detalhe só no registro.
pub(crate) fn e7(e: ErroC7) -> ErroApi {
    if e.status >= 500 {
        util::registrar(&format!(
            "c7: erro {} {}: {}",
            e.status, e.codigo, e.mensagem
        ));
        return ErroApi::novo(
            e.status,
            &e.codigo,
            "Falha interna no navegador.",
            e.pode_repetir,
        );
    }
    erro_c7(e)
}

fn resposta(status: StatusCode, corpo: Value) -> Response {
    let mut r = (status, axum::Json(corpo)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn campo_invalido(m: &str) -> ErroApi {
    ErroApi::novo(400, "contrato.campo_invalido", m, false)
}

/// Id de caminho: 1..=128 bytes ASCII `[A-Za-z0-9._:-]` (perfil, sessão, ajuda, pedido,
/// consentimento, nó). O formato fino fica com o C7; aqui só barra lixo antes do banco.
fn exigir_id(s: &str, campo: &str) -> Result<(), ErroApi> {
    let ok = !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if ok {
        Ok(())
    } else {
        Err(campo_invalido(&format!("{campo} inválido.")))
    }
}

/// Id derivado da `Idempotency-Key` (32 hex): a repetição cai no mesmo registro.
fn id_da_chave(rotulo: &str, pessoa: &str, chave: &str) -> String {
    let mut h = util::sha256_hex(format!("c7_conexoes\0{rotulo}\0{pessoa}\0{chave}").as_bytes());
    h.truncate(32);
    h
}

fn conflito_de_id(e: &ErroC7) -> bool {
    e.status == 409 && e.codigo == ERRO_CONFLITO
}

/// Mesma `Idempotency-Key` com pedido diferente do registro que ela criou (CM-31): `409`.
/// Sem coluna de hash do corpo, a comparação é campo a campo contra o registro existente.
pub(crate) fn conflito_idempotencia() -> ErroApi {
    ErroApi::novo(
        409,
        "contrato.conflito_idempotencia",
        "Idempotency-Key já usada com outro pedido.",
        false,
    )
}

/// Corpo JSON sem eco: o erro do `serde` não volta (pode citar trecho de cookie, token, código
/// ou texto colado).
pub(crate) fn json_corpo_mudo<T: DeserializeOwned>(corpo: &Bytes) -> Result<T, ErroApi> {
    let bytes: &[u8] = if corpo.is_empty() { b"{}" } else { &corpo[..] };
    serde_json::from_slice(bytes).map_err(|_| ErroApi::invalido("JSON inválido."))
}

/// Pedido válido que depende da ponte com o daemon do nó ou com o computador pareado.
fn ponte_nao_ligada() -> Res {
    Err(erro_nao_ligado())
}

// ------------------------------------------------------------ visões (sem campos internos)

fn ver_perfil(p: &LinhaPerfilNavegador) -> Value {
    json!({
        "id": p.id,
        "tipo": p.tipo.as_str(),
        "motor": p.motor.as_str(),
        "nome": p.nome,
        "area_id": p.area_id,
        "no_id": p.no_id,
        "funcionario_id": p.funcionario_id,
        "site_id": p.site_id,
        "estado": p.estado.as_str(),
        "max_abas": p.max_abas,
        "ocioso_min": p.ocioso_min,
        "abas_abertas_qtd": p.abas_abertas_qtd,
        "ultimo_uso_em": p.ultimo_uso_em,
        "criado_em": p.criado_em,
        "atualizado_em": p.atualizado_em,
    })
}

fn ver_sessao(s: &LinhaSessaoCdp) -> Value {
    json!({
        "id": s.id,
        "perfil_id": s.perfil_id,
        "area_id": s.area_id,
        "modo_controle": s.modo_controle,
        "superficie": s.superficie,
        "estado": s.estado.as_str(),
        "fps_alvo": s.fps_alvo,
        "largura": s.largura,
        "altura": s.altura,
        "dpr": f64::from(s.dpr_x100) / 100.0,
        "ajuda_id": s.ajuda_id,
        "iniciada_em": s.iniciada_em,
        "ultima_entrada_em": s.ultima_entrada_em,
        "expira_em": s.expira_em,
        "encerrada_em": s.encerrada_em,
    })
}

/// Sem `ref_push` (referência do aviso) nem `sinais_texto`.
fn ver_ajuda(a: &LinhaAjudaNavegador) -> Value {
    json!({
        "id": a.id,
        "origem_tipo": a.origem_tipo.as_str(),
        "perfil_id": a.perfil_id,
        "no_id": a.no_id,
        "conversa_id": a.conversa_id,
        "motivo": a.motivo,
        "host_alvo": a.host_alvo,
        "estado": a.estado.as_str(),
        "recado": a.recado_pessoa,
        "criado_em": a.criado_em,
        "resolvido_em": a.resolvido_em,
        "expira_em": a.expira_em,
    })
}

/// Sem `ref_push`.
fn ver_pedido(p: &LinhaPedidoProxyPc) -> Value {
    json!({
        "id": p.id,
        "no_id": p.no_id,
        "dominio_registravel": p.dominio_registravel,
        "recurso": p.recurso,
        "origem": p.origem,
        "conversa_id": p.conversa_id,
        "rotina_execucao_id": p.rotina_execucao_id,
        "motivo": p.motivo,
        "estado": p.estado.as_str(),
        "consentimento_id": p.consentimento_id,
        "criado_em": p.criado_em,
        "decidido_em": p.decidido_em,
        "expira_em": p.expira_em,
    })
}

fn ver_consentimento(c: &LinhaConsentimentoProxyPc) -> Value {
    json!({
        "id": c.id,
        "no_id": c.no_id,
        "dominio_registravel": c.dominio_registravel,
        "recurso": c.recurso,
        "decisao": c.decisao,
        "origem_decisao": c.origem_decisao,
        "conversa_id": c.conversa_id,
        "expira_em": c.expira_em,
        "revogado_em": c.revogado_em,
        "criado_em": c.criado_em,
        "atualizado_em": c.atualizado_em,
    })
}

fn ver_preferencias(p: &LinhaPreferenciasProxyPc) -> Value {
    json!({
        "no_id": p.no_id,
        "modo_navegador": p.modo_navegador.as_str(),
        "permitir_sem_perguntar": p.permitir_sem_perguntar,
        "permitir_chrome_em_rotina": p.permitir_chrome_em_rotina,
        "proxy_habilitado_no_pc": p.proxy_habilitado_no_pc,
        "atualizado_em": p.atualizado_em,
    })
}

fn ver_rota(r: &LinhaRotaSaida) -> Value {
    json!({
        "id": r.dominio_registravel,
        "dominio_registravel": r.dominio_registravel,
        "preferencia": r.preferencia,
        "no_id": r.no_id,
        "exigir_proxy": r.exigir_proxy,
        "incluir_subdominios": r.incluir_subdominios,
        "criado_em": r.criado_em,
        "atualizado_em": r.atualizado_em,
    })
}

fn com_campo(mut v: Value, campo: &str, valor: Value) -> Value {
    if let Some(o) = v.as_object_mut() {
        o.insert(campo.to_owned(), valor);
    }
    v
}

/// Consentimento em vigor agora: não revogado e, se temporário, ainda não vencido (a revogação
/// dos vencidos roda no laço; entre uma volta e outra o vencido já não vale).
fn consentimento_vigente(c: &LinhaConsentimentoProxyPc, agora: i64) -> bool {
    c.revogado_em.is_none() && c.expira_em.is_none_or(|x| x > agora)
}

// ------------------------------------------------------------ navegadores: listagem e perfis

const LIMITE_LISTA: u32 = 100;

/// `GET /api/v1/conexoes/navegadores`: perfis, sessões CDP ativas, ajudas abertas, contadores e
/// cotas. Extensão, Obscura e nuvem são da I-2n (`c7_extensao.rs`) e não entram aqui.
async fn listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    let rep = q.rep();
    let p = q.pessoa();
    let perfis = rep.listar_perfis_pessoa(p, None, &q.a7).await.map_err(e7)?;
    let sessoes = rep
        .listar_sessoes_cdp_pessoa(p, Some(EstadoSessaoCdp::Ativa), &q.a7)
        .await
        .map_err(e7)?;
    let ajudas = rep
        .listar_ajudas_pessoa(p, Some(EstadoAjudaNavegador::Aberta), LIMITE_LISTA, &q.a7)
        .await
        .map_err(e7)?;
    let cont = rep.obter_contadores_pessoa(p, &q.a7).await.map_err(e7)?;
    Ok(resposta(
        StatusCode::OK,
        json!({
            "perfis": perfis.iter().map(ver_perfil).collect::<Vec<_>>(),
            "sessoes": sessoes.iter().map(ver_sessao).collect::<Vec<_>>(),
            "ajudas": ajudas.iter().map(ver_ajuda).collect::<Vec<_>>(),
            "contadores": {
                "ajudas_abertas": cont.ajudas_abertas,
                "consentimentos_pendentes": cont.consentimentos_pendentes,
                "sessoes_cdp_ativas": cont.sessoes_cdp_ativas,
            },
            "cotas": { "max_ligados": MAX_LIGADOS_PADRAO, "max_abas": MAX_ABAS_PADRAO },
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPerfil {
    tipo: TipoPerfil,
    #[serde(default)]
    motor: Option<MotorNavegador>,
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    area_id: Option<String>,
    #[serde(default)]
    funcionario_id: Option<i64>,
    #[serde(default)]
    site_id: Option<i64>,
    #[serde(default)]
    no_id: Option<String>,
    #[serde(default)]
    max_abas: Option<usize>,
    #[serde(default)]
    ocioso_min: Option<u32>,
}

/// `POST /api/v1/conexoes/navegadores/perfis` (`Idempotency-Key` obrigatória).
async fn criar_perfil(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let c: CorpoPerfil = json_corpo(&corpo)?;
    if let Some(a) = c.area_id.as_deref() {
        exigir_id(a, "area_id")?;
        q.nucleo
            .areas_srv
            .autorizar_ativa(&q.ator, a, false)
            .await?;
    }
    if let Some(n) = c.no_id.as_deref() {
        exigir_id(n, "no_id")?;
    }
    let id = id_da_chave("perfil", q.pessoa(), &chave);
    let motor = c.motor.unwrap_or(MotorNavegador::Chrome);
    let nome = match c.nome.as_deref().map(str::trim) {
        Some(n) if !n.is_empty() => n.to_owned(),
        _ if c.tipo.eh_efemero() => "Perfil limpo".to_owned(),
        _ => "Navegador".to_owned(),
    };
    // Pasta relativa só de hashes e do tipo: nada escolhido pela pessoa entra no caminho.
    let mut dono = util::sha256_hex(q.pessoa().as_bytes());
    dono.truncate(16);
    let dir_rel = format!("p-{dono}/{}/{id}", c.tipo.as_str());
    let semente = (motor == MotorNavegador::Cloak && c.tipo.eh_persistente())
        .then(|| util::sha256_hex(format!("c7_conexoes\0fp\0{id}").as_bytes()));
    let entrada = EntradaCriarPerfil {
        id: id.clone(),
        area_id: c.area_id,
        tipo: c.tipo,
        motor,
        nome,
        funcionario_id: c.funcionario_id,
        site_id: c.site_id,
        no_id: c.no_id,
        dir_rel,
        max_abas: c.max_abas,
        ocioso_min: c.ocioso_min,
        semente_fp_sha256: semente,
    };
    match q.rep().criar_perfil(&entrada, &q.a7, agora_s()).await {
        Ok(p) => Ok(resposta(
            StatusCode::CREATED,
            json!({ "ok": true, "perfil": ver_perfil(&p) }),
        )),
        Err(e) if conflito_de_id(&e) => match q.rep().obter_perfil(&id, &q.a7).await {
            Ok(p) if mesmo_perfil(&p, &entrada) => Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "repetido": true, "perfil": ver_perfil(&p) }),
            )),
            Ok(_) => Err(conflito_idempotencia()),
            Err(_) => Err(e7(e)),
        },
        Err(e) => Err(e7(e)),
    }
}

/// O perfil gravado pela chave corresponde ao pedido repetido (campos que só a criação define).
fn mesmo_perfil(p: &LinhaPerfilNavegador, e: &EntradaCriarPerfil) -> bool {
    p.tipo == e.tipo
        && p.motor == e.motor
        && p.nome == e.nome
        && p.area_id == e.area_id
        && p.no_id == e.no_id
        && p.site_id == e.site_id
        && p.funcionario_id == e.funcionario_id
        && e.max_abas.is_none_or(|m| m == usize::from(p.max_abas))
        && e.ocioso_min.is_none_or(|m| m == p.ocioso_min)
}

/// `DELETE /api/v1/conexoes/navegadores/perfis/{id}`: encerra as sessões CDP vivas do perfil e
/// remove o cadastro (o processo no daemon fecha por ociosidade até a ponte da I-2·Z).
async fn remover_perfil(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    cab: HeaderMap,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    exigir_id(&id, "id")?;
    let rep = q.rep();
    // Confere dono antes de mexer em sessão (404/403 do C7).
    let _ = rep.obter_perfil(&id, &q.a7).await.map_err(e7)?;
    let agora = agora_s();
    let vivas = rep
        .listar_sessoes_cdp_perfil(&id, Some(EstadoSessaoCdp::Ativa), &q.a7)
        .await
        .map_err(e7)?;
    let pausadas = rep
        .listar_sessoes_cdp_perfil(&id, Some(EstadoSessaoCdp::Pausada), &q.a7)
        .await
        .map_err(e7)?;
    for s in vivas.iter().chain(pausadas.iter()) {
        match rep.encerrar_sessao_cdp(&s.id, &q.a7, agora).await {
            Ok(_) => {}
            Err(e) if e.codigo == ERRO_SESSAO_CDP_ENCERRADA => {}
            Err(e) => return Err(e7(e)),
        }
    }
    rep.remover_perfil(&id, &q.a7, agora).await.map_err(e7)?;
    // Encerrar sessão CDP grava evento no `eventos_outbox`.
    cutucar_dreno(&srv);
    Ok(resposta(StatusCode::OK, json!({ "ok": true, "id": id })))
}

// ------------------------------------------------------------ ajudas

/// Parâmetros de consulta chegam como texto e são lidos aqui: valor ruim sai como
/// `400 contrato.campo_invalido` no formato S-44 (o `Query` do axum responderia em texto).
#[derive(Deserialize)]
struct QueryAjudas {
    #[serde(default)]
    estado: Option<String>,
    #[serde(default)]
    limite: Option<String>,
}

/// Enum `snake_case` do C7 a partir do texto da consulta.
fn enum_da_consulta<T: DeserializeOwned>(
    v: Option<&str>,
    campo: &str,
) -> Result<Option<T>, ErroApi> {
    match v.map(str::trim) {
        None | Some("") => Ok(None),
        Some(t) => serde_json::from_value(Value::String(t.to_owned()))
            .map(Some)
            .map_err(|_| campo_invalido(&format!("{campo} inválido."))),
    }
}

/// `limite` da consulta (`1..=200`, padrão [`LIMITE_LISTA`]).
fn limite_da_consulta(v: Option<&str>) -> Result<u32, ErroApi> {
    match v.map(str::trim) {
        None | Some("") => Ok(LIMITE_LISTA),
        Some(t) => t
            .parse::<u32>()
            .map(|n| n.clamp(1, 200))
            .map_err(|_| campo_invalido("limite inválido.")),
    }
}

async fn listar_ajudas(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(f): Query<QueryAjudas>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    let estado: Option<EstadoAjudaNavegador> = enum_da_consulta(f.estado.as_deref(), "estado")?;
    let limite = limite_da_consulta(f.limite.as_deref())?;
    let ajudas = q
        .rep()
        .listar_ajudas_pessoa(q.pessoa(), estado, limite, &q.a7)
        .await
        .map_err(e7)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ajudas": ajudas.iter().map(ver_ajuda).collect::<Vec<_>>() }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoResolver {
    acao: ResolucaoAjuda,
    #[serde(default)]
    recado: Option<String>,
}

/// `POST /api/v1/conexoes/navegadores/ajudas/{id}/resolver` (`Idempotency-Key` obrigatória).
/// Repetição da mesma decisão sobre ajuda já encerrada responde `200` com `"repetido": true`.
async fn resolver_ajuda(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _chave = exigir_chave_idempotencia(&cab)?;
    exigir_id(&id, "id")?;
    let c: CorpoResolver = json_corpo_mudo(&corpo)?;
    let recado = c.recado.unwrap_or_default();
    let alvo = match c.acao {
        ResolucaoAjuda::Devolver => EstadoAjudaNavegador::Devolvida,
        ResolucaoAjuda::Recusar => EstadoAjudaNavegador::Recusada,
    };
    match q
        .rep()
        .resolver_ajuda(&id, c.acao, &recado, &q.a7, agora_s())
        .await
    {
        Ok(a) => {
            cutucar_dreno(&srv);
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "ajuda": ver_ajuda(&a) }),
            ))
        }
        Err(e) if e.codigo == ERRO_AJUDA_JA_ENCERRADA => {
            match q.rep().obter_ajuda(&id, &q.a7).await {
                Ok(a) if a.estado == alvo => Ok(resposta(
                    StatusCode::OK,
                    json!({ "ok": true, "repetido": true, "ajuda": ver_ajuda(&a) }),
                )),
                _ => Err(e7(e)),
            }
        }
        Err(e) => Err(e7(e)),
    }
}

// ------------------------------------------------------------ sessões CDP

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoSessao {
    #[serde(default)]
    area_id: Option<String>,
    #[serde(default)]
    modo_controle: Option<ModoControle>,
    #[serde(default)]
    superficie: Option<SuperficieSessao>,
    #[serde(default)]
    largura: Option<u32>,
    #[serde(default)]
    altura: Option<u32>,
    #[serde(default)]
    dpr: Option<f64>,
    #[serde(default)]
    ajuda_id: Option<String>,
    #[serde(default)]
    duracao_s: Option<u64>,
}

/// Duração padrão de uma sessão assistida (o C7 limita a `8 h`).
const DURACAO_SESSAO_PADRAO_S: u64 = 3_600;

/// `POST /api/v1/conexoes/navegadores/{id}/sessoes`: anexa à sessão viva da pessoa no perfil
/// (`200`) ou abre uma nova (`201`). `Idempotency-Key` obrigatória.
async fn abrir_sessao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(perfil_id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    exigir_id(&perfil_id, "id")?;
    let c: CorpoSessao = json_corpo(&corpo)?;
    if let Some(a) = c.area_id.as_deref() {
        exigir_id(a, "area_id")?;
        q.nucleo
            .areas_srv
            .autorizar_ativa(&q.ator, a, false)
            .await?;
    }
    if let Some(a) = c.ajuda_id.as_deref() {
        exigir_id(a, "ajuda_id")?;
    }
    let superficie = c.superficie.unwrap_or(SuperficieSessao::Web);
    let (larg_padrao, alt_padrao) = match superficie {
        SuperficieSessao::Mobile => (390, 844),
        SuperficieSessao::Desktop | SuperficieSessao::Web => (1_280, 800),
    };
    let largura = c.largura.unwrap_or(larg_padrao);
    let altura = c.altura.unwrap_or(alt_padrao);
    if !(VIEWPORT_LARGURA_MIN..=VIEWPORT_LARGURA_MAX).contains(&largura)
        || !(VIEWPORT_ALTURA_MIN..=VIEWPORT_ALTURA_MAX).contains(&altura)
    {
        return Err(campo_invalido(
            "largura/altura fora de 320..=2560 × 320..=1600.",
        ));
    }
    let dpr = c.dpr.unwrap_or(1.0);
    if !dpr.is_finite() || !(1.0..=2.0).contains(&dpr) {
        return Err(campo_invalido("dpr fora de 1.0..=2.0."));
    }
    // 100..=200 depois da conferência acima: a conversão não trunca.
    let dpr_x100 = (dpr * 100.0).round() as u16;

    let rep = q.rep();
    // Dono e existência do perfil antes de qualquer outra coisa (404/403 do C7).
    let _ = rep.obter_perfil(&perfil_id, &q.a7).await.map_err(e7)?;
    let vivas = rep
        .listar_sessoes_cdp_perfil(&perfil_id, Some(EstadoSessaoCdp::Ativa), &q.a7)
        .await
        .map_err(e7)?;
    if let Some(s) = vivas.iter().find(|s| s.dono_pessoa == q.a7.pessoa) {
        return Ok(resposta(
            StatusCode::OK,
            json!({ "ok": true, "anexada": true, "sessao": ver_sessao(s) }),
        ));
    }

    let id = id_da_chave("sessao", q.pessoa(), &chave);
    let entrada = EntradaAbrirSessaoCdp {
        id: id.clone(),
        perfil_id,
        area_id: c.area_id,
        modo_controle: c.modo_controle.unwrap_or(ModoControle::Observar),
        superficie,
        largura,
        altura,
        dpr_x100,
        ajuda_id: c.ajuda_id,
        duracao_s: c.duracao_s.unwrap_or(DURACAO_SESSAO_PADRAO_S),
    };
    match rep.abrir_sessao_cdp(&entrada, &q.a7, agora_s()).await {
        Ok(s) => {
            cutucar_dreno(&srv);
            Ok(resposta(
                StatusCode::CREATED,
                json!({ "ok": true, "sessao": ver_sessao(&s) }),
            ))
        }
        // `modo_controle` e `duracao_s` ficam fora: mudam depois (assumir/devolver, expiração).
        Err(e) if conflito_de_id(&e) => match rep.obter_sessao_cdp(&id, &q.a7).await {
            Ok(s)
                if s.perfil_id == entrada.perfil_id
                    && s.area_id == entrada.area_id
                    && s.superficie == entrada.superficie
                    && s.largura == entrada.largura
                    && s.altura == entrada.altura
                    && s.dpr_x100 == entrada.dpr_x100
                    && s.ajuda_id == entrada.ajuda_id =>
            {
                Ok(resposta(
                    StatusCode::OK,
                    json!({ "ok": true, "repetido": true, "sessao": ver_sessao(&s) }),
                ))
            }
            Ok(_) => Err(conflito_idempotencia()),
            Err(_) => Err(e7(e)),
        },
        Err(e) => Err(e7(e)),
    }
}

/// Sessão da pessoa (o C7 confere `S-23`), do perfil do caminho e ainda não encerrada.
async fn sessao_viva(
    q: &Quem<'_>,
    perfil_id: &str,
    sessao_id: &str,
) -> Result<LinhaSessaoCdp, ErroApi> {
    exigir_id(perfil_id, "id")?;
    exigir_id(sessao_id, "sessao_nav")?;
    let s = q
        .rep()
        .obter_sessao_cdp(sessao_id, &q.a7)
        .await
        .map_err(e7)?;
    if s.perfil_id != perfil_id {
        return Err(ErroApi::nao_encontrado(
            "Sessão de navegador não encontrada neste perfil.",
        ));
    }
    if s.estado == EstadoSessaoCdp::Encerrada {
        return Err(ErroApi::novo(
            409,
            ERRO_SESSAO_CDP_ENCERRADA,
            "Sessão de navegador já encerrada.",
            false,
        ));
    }
    Ok(s)
}

/// `POST .../assumir` (`Idempotency-Key` obrigatória): `modo_controle = assumido`.
async fn assumir(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    cab: HeaderMap,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _chave = exigir_chave_idempotencia(&cab)?;
    let s = sessao_viva(&q, &perfil_id, &sessao_id).await?;
    let s = q
        .rep()
        .alterar_modo_controle_cdp(&s.id, ModoControle::Assumido, &q.a7, agora_s())
        .await
        .map_err(e7)?;
    cutucar_dreno(&srv);
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "sessao": ver_sessao(&s) }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDevolver {
    /// `true`: encerra a sessão assistida (o agente retoma); senão volta a `observar`.
    #[serde(default)]
    encerrar: bool,
}

/// `POST .../devolver` (`Idempotency-Key` obrigatória). Repetir sobre sessão já encerrada com
/// `encerrar: true` responde `200` com `"repetido": true`.
async fn devolver(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _chave = exigir_chave_idempotencia(&cab)?;
    let c: CorpoDevolver = json_corpo(&corpo)?;
    exigir_id(&perfil_id, "id")?;
    exigir_id(&sessao_id, "sessao_nav")?;
    let rep = q.rep();
    let atual = rep.obter_sessao_cdp(&sessao_id, &q.a7).await.map_err(e7)?;
    if atual.perfil_id != perfil_id {
        return Err(ErroApi::nao_encontrado(
            "Sessão de navegador não encontrada neste perfil.",
        ));
    }
    if atual.estado == EstadoSessaoCdp::Encerrada {
        if c.encerrar {
            return Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "repetido": true, "sessao": ver_sessao(&atual) }),
            ));
        }
        return Err(ErroApi::novo(
            409,
            ERRO_SESSAO_CDP_ENCERRADA,
            "Sessão de navegador já encerrada.",
            false,
        ));
    }
    let agora = agora_s();
    let r = if c.encerrar {
        rep.encerrar_sessao_cdp(&atual.id, &q.a7, agora).await
    } else {
        rep.alterar_modo_controle_cdp(&atual.id, ModoControle::Observar, &q.a7, agora)
            .await
    };
    let s = r.map_err(e7)?;
    cutucar_dreno(&srv);
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "sessao": ver_sessao(&s) }),
    ))
}

#[derive(Deserialize)]
struct QueryFluxo {
    #[serde(default)]
    formato: Option<String>,
}

/// `GET .../fluxo` (SSE): confere dono e sessão viva; o screencast pelo daemon do nó é da ponte
/// (I-2·Z) → `501`.
async fn fluxo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    Query(f): Query<QueryFluxo>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    if !matches!(f.formato.as_deref(), None | Some("jpeg" | "webp")) {
        return Err(campo_invalido("formato deve ser \"jpeg\" ou \"webp\"."));
    }
    let _ = sessao_viva(&q, &perfil_id, &sessao_id).await?;
    ponte_nao_ligada()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEntrada {
    eventos: Vec<EventoEntradaCdp>,
}

/// `POST .../entrada`: lote validado (`1..=32`, `colar <= 64 KiB`) e modo `assumido`
/// (`403 navegador.somente_observacao`); o envio ao daemon é da ponte → `501`.
async fn entrada(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let s = sessao_viva(&q, &perfil_id, &sessao_id).await?;
    exigir_modo_assumido(s.modo_controle).map_err(e7)?;
    let c: CorpoEntrada = json_corpo_mudo(&corpo)?;
    validar_lote_entrada(s.modo_controle, &c.eventos).map_err(e7)?;
    ponte_nao_ligada()
}

/// `POST .../upload`: confere dono e sessão viva; o `FileChooser` do daemon e o upload temporário
/// (`<= 50 MiB`, teto de corpo próprio no filtro) são da ponte → `501`.
async fn upload(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    cab: HeaderMap,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _ = sessao_viva(&q, &perfil_id, &sessao_id).await?;
    ponte_nao_ligada()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCaptura {
    #[serde(default)]
    formato: Option<String>,
    #[serde(default)]
    pagina_inteira: bool,
    #[serde(default)]
    destino_area: Option<String>,
    #[serde(default)]
    destino_caminho: Option<String>,
}

/// `POST .../captura` (`K07`: só pessoa, já exigido em [`quem`]) → `501` depois de conferir.
async fn captura(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let c: CorpoCaptura = json_corpo(&corpo)?;
    if !matches!(c.formato.as_deref(), None | Some("png" | "jpeg")) {
        return Err(campo_invalido("formato deve ser \"png\" ou \"jpeg\"."));
    }
    let _ = (c.pagina_inteira, c.destino_caminho);
    if let Some(a) = c.destino_area.as_deref() {
        exigir_id(a, "destino_area")?;
        q.nucleo.areas_srv.autorizar_ativa(&q.ator, a, true).await?;
    }
    let _ = sessao_viva(&q, &perfil_id, &sessao_id).await?;
    ponte_nao_ligada()
}

/// `POST .../copiar` (`K07`) → `501` depois de conferir dono e sessão.
async fn copiar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    cab: HeaderMap,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _ = sessao_viva(&q, &perfil_id, &sessao_id).await?;
    ponte_nao_ligada()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoNavegar {
    url: String,
}

/// `POST .../navegar`: guarda `R12` aqui (`400` para esquema ou destino proibido, antes de
/// qualquer ponte; o daemon reaplica) → `501` para URL válida.
async fn navegar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let c: CorpoNavegar = json_corpo_mudo(&corpo)?;
    if c.url.len() > MAX_URL_NAVEGADOR_LEN {
        return Err(campo_invalido("url longa demais."));
    }
    let _ = sessao_viva(&q, &perfil_id, &sessao_id).await?;
    let perfil = q.rep().obter_perfil(&perfil_id, &q.a7).await.map_err(e7)?;
    let _destino = validar_url_navegador_r12(
        &c.url,
        ContextoValidacaoR12 {
            tipo_perfil: perfil.tipo,
            permitir_about_blank: true,
        },
        &PoliticaSsrfNavegador::default(),
    )
    .map_err(e7)?;
    ponte_nao_ligada()
}

/// `POST .../{voltar,avancar,recarregar}` → `501` depois de conferir dono e sessão.
async fn historico(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    cab: HeaderMap,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _ = sessao_viva(&q, &perfil_id, &sessao_id).await?;
    ponte_nao_ligada()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRedimensionar {
    largura: u32,
    altura: u32,
    #[serde(default)]
    dpr: Option<f64>,
}

/// `POST .../redimensionar` (`320..=2560 × 320..=1600`, `dpr 1..=2`) → `501` depois de conferir.
async fn redimensionar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let c: CorpoRedimensionar = json_corpo(&corpo)?;
    if !(VIEWPORT_LARGURA_MIN..=VIEWPORT_LARGURA_MAX).contains(&c.largura)
        || !(VIEWPORT_ALTURA_MIN..=VIEWPORT_ALTURA_MAX).contains(&c.altura)
        || c.dpr
            .is_some_and(|d| !d.is_finite() || !(1.0..=2.0).contains(&d))
    {
        return Err(campo_invalido(
            "Viewport fora de 320..=2560 × 320..=1600 ou dpr fora de 1.0..=2.0.",
        ));
    }
    let _ = sessao_viva(&q, &perfil_id, &sessao_id).await?;
    ponte_nao_ligada()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoVisibilidade {
    visivel: bool,
}

/// `POST .../visibilidade` (`{ visivel }`) → `501` depois de conferir.
async fn visibilidade(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((perfil_id, sessao_id)): Path<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let c: CorpoVisibilidade = json_corpo(&corpo)?;
    let _ = c.visivel;
    let _ = sessao_viva(&q, &perfil_id, &sessao_id).await?;
    ponte_nao_ligada()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCookies {
    cookies: Vec<Value>,
    #[serde(default)]
    dominios: Vec<String>,
}

/// `POST .../{id}/cookies/importar` (`Idempotency-Key` obrigatória; teto de corpo geral do
/// filtro). Confere dono, perfil persistente (`400 navegador.efemero_sem_cookies`) e sanitiza o
/// lote (`<= 500`, só os domínios pedidos); a aplicação via daemon é da ponte → `501`. Nenhum
/// valor de cookie volta em resposta, erro ou registro.
async fn importar_cookies(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(perfil_id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _chave = exigir_chave_idempotencia(&cab)?;
    exigir_id(&perfil_id, "id")?;
    let perfil = q.rep().obter_perfil(&perfil_id, &q.a7).await.map_err(e7)?;
    validar_importacao_cookies_perfil(perfil.tipo).map_err(e7)?;
    let c: CorpoCookies = json_corpo_mudo(&corpo)?;
    if c.cookies.is_empty() || c.cookies.len() > MAX_COOKIES_TRANSFER {
        return Err(campo_invalido("cookies deve ter de 1 a 500 itens."));
    }
    let dominios: Vec<String> = c
        .dominios
        .iter()
        .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    let aceitos = c
        .cookies
        .iter()
        .filter_map(sanitizar_cookie_entrada)
        .filter(|k| {
            let dom = k.domain.trim_start_matches('.');
            dominios.is_empty()
                || dominios
                    .iter()
                    .any(|d| dom == d || dom.ends_with(&format!(".{d}")))
        })
        .count();
    if aceitos == 0 {
        return Err(campo_invalido(
            "Nenhum cookie válido para os domínios pedidos.",
        ));
    }
    ponte_nao_ligada()
}

// ------------------------------------------------------------ nó: Chrome e proxy do computador

/// `POST /api/v1/conexoes/nos/{no_id}/chrome/{abrir,fechar}` (`Idempotency-Key` obrigatória):
/// confere `A7` (pelas preferências do nó) e para em `501` (comando ao computador pareado é da
/// ponte do nó).
async fn chrome_no(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(no_id): Path<String>,
    cab: HeaderMap,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _chave = exigir_chave_idempotencia(&cab)?;
    exigir_id(&no_id, "no_id")?;
    let _ = q
        .rep()
        .obter_preferencias_proxy_pc(&no_id, &q.a7)
        .await
        .map_err(e7)?;
    ponte_nao_ligada()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCredencial {
    dominios: Vec<String>,
    #[serde(default)]
    ttl_s: Option<i64>,
}

/// `POST /api/v1/conexoes/nos/{no_id}/proxy/credencial`: confere `A7` e a entrada e para em
/// `501`. Emitir agora deixaria uma credencial viva sem o túnel do nó para recebê-la, e o
/// segredo não pode voltar na resposta.
async fn credencial_proxy(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(no_id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    exigir_id(&no_id, "no_id")?;
    let c: CorpoCredencial = json_corpo(&corpo)?;
    if c.dominios.is_empty() || c.dominios.len() > 32 {
        return Err(campo_invalido("dominios deve ter de 1 a 32 itens."));
    }
    if c.ttl_s.is_some_and(|t| !(60..=43_200).contains(&t)) {
        return Err(campo_invalido("ttl_s deve estar entre 60 e 43200."));
    }
    let pref = q
        .rep()
        .obter_preferencias_proxy_pc(&no_id, &q.a7)
        .await
        .map_err(e7)?;
    if !pref.proxy_habilitado_no_pc {
        return Err(ErroApi::novo(
            503,
            "proxy.desabilitado_no_pc",
            "Proxy desligado no computador.",
            true,
        ));
    }
    ponte_nao_ligada()
}

#[derive(Deserialize)]
struct QueryPedidos {
    #[serde(default)]
    estado: Option<String>,
    #[serde(default)]
    limite: Option<String>,
}

/// `GET /api/v1/conexoes/nos/{no_id}/proxy/pedidos`: pedidos da pessoa neste nó (`A7`).
async fn listar_pedidos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(no_id): Path<String>,
    Query(f): Query<QueryPedidos>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    exigir_id(&no_id, "no_id")?;
    let estado: Option<EstadoPedidoProxyPc> = enum_da_consulta(f.estado.as_deref(), "estado")?;
    let limite = limite_da_consulta(f.limite.as_deref())?;
    let rep = q.rep();
    let _ = rep
        .obter_preferencias_proxy_pc(&no_id, &q.a7)
        .await
        .map_err(e7)?;
    let pedidos = rep
        .listar_pedidos_proxy_pc(q.pessoa(), estado, limite, &q.a7)
        .await
        .map_err(e7)?;
    let agora = agora_s();
    let lista: Vec<Value> = pedidos
        .iter()
        .filter(|p| p.no_id == no_id)
        .map(|p| {
            // Pendente vencido já não vale, mesmo antes da volta do laço que o marca `expirado`.
            let vigente = p.estado != EstadoPedidoProxyPc::Pendente || p.expira_em > agora;
            com_campo(ver_pedido(p), "vigente", json!(vigente))
        })
        .collect();
    Ok(resposta(StatusCode::OK, json!({ "pedidos": lista })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDecidir {
    decisao: DecisaoConsentimentoPc,
    #[serde(default)]
    ttl_desta_vez_s: Option<i64>,
    #[serde(default)]
    origem_decisao: Option<OrigemDecisaoHumana>,
}

/// `POST /api/v1/conexoes/nos/{no_id}/proxy/pedidos/{id}/decidir` (`Idempotency-Key`
/// obrigatória). Pedido pendente já vencido → `409 proxy.pedido_ja_decidido`, mesmo antes da
/// volta do laço. Repetição da mesma chave sobre pedido já decidido por ela → `200` repetido.
async fn decidir_pedido(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((no_id, pedido_id)): Path<(String, String)>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    exigir_id(&no_id, "no_id")?;
    exigir_id(&pedido_id, "id")?;
    let c: CorpoDecidir = json_corpo(&corpo)?;
    if c.ttl_desta_vez_s
        .is_some_and(|t| !(1..=TTL_DESTA_VEZ_MAX_S).contains(&t))
    {
        return Err(campo_invalido(
            "ttl_desta_vez_s deve estar entre 1 e 43200.",
        ));
    }
    let rep = q.rep();
    let agora = agora_s();
    let todos = rep
        .listar_pedidos_proxy_pc(q.pessoa(), None, 200, &q.a7)
        .await
        .map_err(e7)?;
    let consentimento_id = id_da_chave("decidir", q.pessoa(), &chave);
    if let Some(p) = todos.iter().find(|p| p.id == pedido_id) {
        if p.no_id != no_id {
            return Err(ErroApi::nao_encontrado(
                "Pedido de proxy não encontrado neste nó.",
            ));
        }
        if p.estado != EstadoPedidoProxyPc::Pendente {
            if p.consentimento_id.as_deref() == Some(consentimento_id.as_str()) {
                let esperado = match c.decisao {
                    DecisaoConsentimentoPc::DestaVez => EstadoPedidoProxyPc::AprovadoDestaVez,
                    DecisaoConsentimentoPc::Sempre => EstadoPedidoProxyPc::AprovadoSempre,
                    DecisaoConsentimentoPc::Negar => EstadoPedidoProxyPc::Negado,
                };
                if p.estado != esperado {
                    return Err(conflito_idempotencia());
                }
                return Ok(resposta(
                    StatusCode::OK,
                    json!({ "ok": true, "repetido": true, "pedido": ver_pedido(p) }),
                ));
            }
            return Err(ErroApi::novo(
                409,
                ERRO_PEDIDO_JA_DECIDIDO,
                "Pedido de proxy já decidido ou expirado.",
                false,
            ));
        }
        if p.expira_em <= agora {
            return Err(ErroApi::novo(
                409,
                ERRO_PEDIDO_JA_DECIDIDO,
                "Pedido de proxy vencido: peça de novo.",
                false,
            ));
        }
    }
    let entrada = EntradaDecidirPedidoPc {
        pedido_id,
        consentimento_id,
        decisao: c.decisao,
        origem_decisao: c.origem_decisao.unwrap_or(OrigemDecisaoHumana::PessoaTela),
        ttl_desta_vez_s: c.ttl_desta_vez_s,
    };
    let r = rep
        .decidir_pedido_proxy_pc(&entrada, &q.a7, agora)
        .await
        .map_err(e7)?;
    cutucar_dreno(&srv);
    Ok(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "pedido": ver_pedido(&r.pedido),
            "consentimento": ver_consentimento(&r.consentimento),
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPreferencias {
    #[serde(default)]
    modo_navegador: Option<ModoNavegadorPc>,
    #[serde(default)]
    permitir_sem_perguntar: Option<bool>,
    #[serde(default)]
    permitir_chrome_em_rotina: Option<bool>,
    #[serde(default)]
    proxy_habilitado_no_pc: Option<bool>,
}

/// `PUT /api/v1/conexoes/nos/{no_id}/proxy/preferencias` (`Idempotency-Key` obrigatória; campo
/// ausente mantém o valor atual). Outro usuário do SO → `403 no.isolamento_usuario_so`.
async fn salvar_preferencias(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(no_id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _chave = exigir_chave_idempotencia(&cab)?;
    exigir_id(&no_id, "no_id")?;
    let c: CorpoPreferencias = json_corpo(&corpo)?;
    let rep = q.rep();
    let atual = rep
        .obter_preferencias_proxy_pc(&no_id, &q.a7)
        .await
        .map_err(e7)?;
    let entrada = EntradaPreferenciasProxyPc {
        modo_navegador: c.modo_navegador.unwrap_or(atual.modo_navegador),
        permitir_sem_perguntar: c
            .permitir_sem_perguntar
            .unwrap_or(atual.permitir_sem_perguntar),
        permitir_chrome_em_rotina: c
            .permitir_chrome_em_rotina
            .unwrap_or(atual.permitir_chrome_em_rotina),
        proxy_habilitado_no_pc: c
            .proxy_habilitado_no_pc
            .unwrap_or(atual.proxy_habilitado_no_pc),
    };
    let p = rep
        .salvar_preferencias_proxy_pc(&no_id, &entrada, &q.a7, agora_s())
        .await
        .map_err(e7)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "preferencias": ver_preferencias(&p) }),
    ))
}

#[derive(Deserialize)]
struct QueryConsentimentos {
    #[serde(default)]
    incluir_revogados: Option<String>,
}

/// `GET /api/v1/conexoes/nos/{no_id}/proxy/consentimentos`: só os em vigor (não revogados e,
/// se temporários, não vencidos), salvo `?incluir_revogados=1`.
async fn listar_consentimentos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(no_id): Path<String>,
    Query(f): Query<QueryConsentimentos>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    exigir_id(&no_id, "no_id")?;
    let todos = matches!(f.incluir_revogados.as_deref(), Some("1" | "true"));
    let lista = q
        .rep()
        .listar_consentimentos_proxy_pc(&no_id, todos, &q.a7)
        .await
        .map_err(e7)?;
    let agora = agora_s();
    let saida: Vec<Value> = lista
        .iter()
        .filter(|c| todos || consentimento_vigente(c, agora))
        .map(|c| {
            com_campo(
                ver_consentimento(c),
                "vigente",
                json!(consentimento_vigente(c, agora)),
            )
        })
        .collect();
    Ok(resposta(StatusCode::OK, json!({ "consentimentos": saida })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConsentimento {
    dominio: String,
    recurso: RecursoPc,
    decisao: DecisaoConsentimentoPc,
    #[serde(default)]
    origem_decisao: Option<OrigemDecisaoHumana>,
}

/// `POST /api/v1/conexoes/nos/{no_id}/proxy/consentimentos` (`Idempotency-Key` obrigatória):
/// cria direto só `sempre` ou `negar` (`desta_vez` nasce de um pedido, pela rota `decidir`).
async fn criar_consentimento(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(no_id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    exigir_id(&no_id, "no_id")?;
    let c: CorpoConsentimento = json_corpo(&corpo)?;
    if c.decisao == DecisaoConsentimentoPc::DestaVez {
        return Err(ErroApi::novo(
            400,
            ERRO_PROXY_DECISAO_INVALIDA,
            "Consentimento direto aceita só \"sempre\" ou \"negar\".",
            false,
        ));
    }
    if c.dominio.trim().is_empty() || c.dominio.len() > 253 {
        return Err(campo_invalido("dominio inválido."));
    }
    let id = id_da_chave("consentimento", q.pessoa(), &chave);
    let entrada = EntradaCriarConsentimentoPc {
        id: id.clone(),
        no_id: no_id.clone(),
        dominio: c.dominio,
        recurso: c.recurso,
        decisao: c.decisao,
        origem_decisao: c.origem_decisao.unwrap_or(OrigemDecisaoHumana::PessoaTela),
        conversa_id: None,
        ttl_desta_vez_s: None,
    };
    let rep = q.rep();
    match rep
        .criar_consentimento_proxy_pc(&entrada, &q.a7, agora_s())
        .await
    {
        Ok(cs) => Ok(resposta(
            StatusCode::CREATED,
            json!({ "ok": true, "consentimento": ver_consentimento(&cs) }),
        )),
        Err(e) if conflito_de_id(&e) => {
            let lista = rep
                .listar_consentimentos_proxy_pc(&no_id, true, &q.a7)
                .await
                .map_err(e7)?;
            let dominio = normalizar_dominio_alvo_pc(&entrada.dominio).ok();
            match lista.iter().find(|x| x.id == id) {
                Some(cs)
                    if Some(&cs.dominio_registravel) != dominio.as_ref()
                        || cs.recurso != entrada.recurso
                        || cs.decisao != entrada.decisao =>
                {
                    Err(conflito_idempotencia())
                }
                Some(cs) => Ok(resposta(
                    StatusCode::OK,
                    json!({ "ok": true, "repetido": true, "consentimento": ver_consentimento(cs) }),
                )),
                None => Err(e7(e)),
            }
        }
        Err(e) => Err(e7(e)),
    }
}

/// `DELETE /api/v1/conexoes/nos/{no_id}/proxy/consentimentos/{id}`: revoga (e o C7 revoga as
/// credenciais SOCKS5 do nó na mesma transação). Já revogado → `200` repetido.
async fn revogar_consentimento(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path((no_id, id)): Path<(String, String)>,
    cab: HeaderMap,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    exigir_id(&no_id, "no_id")?;
    exigir_id(&id, "id")?;
    let rep = q.rep();
    let lista = rep
        .listar_consentimentos_proxy_pc(&no_id, true, &q.a7)
        .await
        .map_err(e7)?;
    let Some(atual) = lista.iter().find(|c| c.id == id) else {
        return Err(ErroApi::nao_encontrado(
            "Consentimento não encontrado neste nó.",
        ));
    };
    match rep
        .revogar_consentimento_proxy_pc(&id, &q.a7, agora_s())
        .await
    {
        Ok(c) => Ok(resposta(
            StatusCode::OK,
            json!({ "ok": true, "consentimento": ver_consentimento(&c) }),
        )),
        Err(e) if e.codigo == ERRO_CONSENTIMENTO_REVOGADO => Ok(resposta(
            StatusCode::OK,
            json!({ "ok": true, "repetido": true, "consentimento": ver_consentimento(atual) }),
        )),
        Err(e) => Err(e7(e)),
    }
}

// ------------------------------------------------------------ rotas de saída (NAV-07/NAV-09)

/// `GET /api/v1/conexoes/proxy/rotas`: as rotas da própria pessoa.
async fn listar_rotas(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    let rotas = q
        .rep()
        .listar_rotas_saida(q.pessoa(), &q.a7)
        .await
        .map_err(e7)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "rotas": rotas.iter().map(ver_rota).collect::<Vec<_>>() }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRota {
    preferencia: PreferenciaRotaSaida,
    #[serde(default)]
    no_id: Option<String>,
    #[serde(default)]
    exigir_proxy: bool,
    #[serde(default)]
    incluir_subdominios: bool,
}

fn exigir_dominio(d: &str) -> Result<(), ErroApi> {
    if d.trim().is_empty() || d.len() > 253 {
        return Err(campo_invalido("Domínio inválido."));
    }
    Ok(())
}

/// `PUT /api/v1/conexoes/proxy/rotas/{id}` (`{id}` = domínio registrável; cria ou troca).
async fn salvar_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(dominio): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    exigir_dominio(&dominio)?;
    let c: CorpoRota = json_corpo(&corpo)?;
    if let Some(n) = c.no_id.as_deref() {
        exigir_id(n, "no_id")?;
    }
    let entrada = EntradaRotaSaida {
        dominio,
        preferencia: c.preferencia,
        no_id: c.no_id,
        exigir_proxy: c.exigir_proxy,
        incluir_subdominios: c.incluir_subdominios,
    };
    let r = q
        .rep()
        .salvar_rota_saida(&entrada, &q.a7, agora_s())
        .await
        .map_err(e7)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "rota": ver_rota(&r) }),
    ))
}

/// `DELETE /api/v1/conexoes/proxy/rotas/{id}`: `404` se a pessoa não tem rota para o domínio.
async fn remover_rota(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(dominio): Path<String>,
    cab: HeaderMap,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    exigir_dominio(&dominio)?;
    let removida = q
        .rep()
        .remover_rota_saida(&dominio, &q.a7, agora_s())
        .await
        .map_err(e7)?;
    if !removida {
        return Err(ErroApi::nao_encontrado("Rota de saída não encontrada."));
    }
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "id": dominio }),
    ))
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::config::TipoAtor;

    fn ator_servico(escopos: &[&str]) -> Ator {
        Ator {
            pessoa: "ana".to_owned(),
            nome: "agenda-scripts".to_owned(),
            papel: Papel::Usuario,
            tipo_ator: TipoAtor::Servico,
            escopos: escopos.iter().map(|e| (*e).to_owned()).collect(),
        }
    }

    fn cred_bearer() -> Credencial {
        Credencial {
            modo: "bearer",
            sessao_web: None,
            escopo_aparelho: None,
        }
    }

    #[test]
    fn servico_gate_exige_bearer_limpo_e_escopo_exato() {
        assert_eq!(ESCOPO_NAVEGADORES_GATE_LER, "navegadores:gate:ler");
        let com = ator_servico(&[ESCOPO_NAVEGADORES_GATE_LER]);
        assert_eq!(credencial_de_servico_gate(&com, &cred_bearer()), Ok(()));

        let com_multi = ator_servico(&[
            "avisos:emitir",
            "agentes:limites:ler",
            "navegadores:gate:ler",
        ]);
        assert_eq!(
            credencial_de_servico_gate(&com_multi, &cred_bearer()),
            Ok(())
        );

        for modo in [
            "cookie",
            "proxy",
            "nenhum",
            "Bearer",
            crate::m1_push::MODO_AVISOS,
            crate::m1_aparelhos::MODO_DPOP,
        ] {
            let cred = Credencial {
                modo,
                sessao_web: None,
                escopo_aparelho: None,
            };
            assert_eq!(
                credencial_de_servico_gate(&com, &cred),
                Err(RecusaGateServico::CredencialNaoAceita),
                "modo {modo}"
            );
        }

        let com_aparelho = Credencial {
            modo: "bearer",
            sessao_web: None,
            escopo_aparelho: Some("leitura".to_owned()),
        };
        assert_eq!(
            credencial_de_servico_gate(&com, &com_aparelho),
            Err(RecusaGateServico::CredencialNaoAceita)
        );

        let com_sessao = Credencial {
            modo: "bearer",
            sessao_web: Some("resumo".to_owned()),
            escopo_aparelho: None,
        };
        assert_eq!(
            credencial_de_servico_gate(&com, &com_sessao),
            Err(RecusaGateServico::CredencialNaoAceita)
        );

        let sem: [&[&str]; 8] = [
            &[],
            &["avisos:emitir"],
            &["agentes:limites:ler"],
            &["avisos:emitir", "agentes:limites:ler"],
            &["navegadores:gate:*"],
            &["navegadores:gate:ler:tudo"],
            &["navegadores:gate:le"],
            &["NAVEGADORES:GATE:LER"],
        ];
        for escopos in sem {
            assert_eq!(
                credencial_de_servico_gate(&ator_servico(escopos), &cred_bearer()),
                Err(RecusaGateServico::SemEscopo),
                "escopos {escopos:?}"
            );
        }
    }

    #[test]
    fn conta_dona_gate_exige_ativa_completa_e_email() {
        assert_eq!(
            conta_dona_gate(Some(("ana@exemplo.invalid", "completo", "ativa"))),
            Ok("ana@exemplo.invalid".to_owned())
        );
        assert_eq!(
            conta_dona_gate(Some(("so@exemplo.invalid", "so_apps", "ativa"))),
            Err(RecusaGateServico::ContaDonaSoApps)
        );
        assert_eq!(
            conta_dona_gate(Some(("ana@exemplo.invalid", "completo", "suspensa"))),
            Err(RecusaGateServico::ContaDonaInativa)
        );
        assert_eq!(
            conta_dona_gate(Some(("so@exemplo.invalid", "so_apps", "suspensa"))),
            Err(RecusaGateServico::ContaDonaInativa)
        );
        assert_eq!(
            conta_dona_gate(Some(("   ", "completo", "ativa"))),
            Err(RecusaGateServico::ContaDonaInativa)
        );
        assert_eq!(conta_dona_gate(None), Err(RecusaGateServico::ContaDonaInativa));
    }
}
