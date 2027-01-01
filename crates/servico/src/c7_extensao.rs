//! I-2n: C7 extensão do Chrome v3, Obscura, navegador em nuvem e proxy WARP.
//!
//! Rotas ligadas ao `ServicoChrome` (`nucleo.chrome`: pareamento, long-poll, fila de comandos em
//! RAM e revogação que corta o poll), ao `RepositorioC7` (`nucleo.c7`: metadados v0.3 da
//! extensão, WARP e log do Obscura) e ao `ServicoNuvem` (`nucleo.nuvem`), todos abertos em
//! `nucleo_estado.rs` sobre o esquema oficial. O conjunto (método, caminho) de [`rotas`] é igual
//! a [`ROTAS`] (PLANO-I2 §3.3).
//!
//! **Ligadas:** `disponibilidade`, `pacote.zip`, `sessoes` (listar, `PATCH`, `revogar`),
//! `comandos` (despacho pela pessoa), `pareamentos`, `parear`, `poll`, `comandos/{id}/responder`,
//! `obscura/estado`, `nuvem/chaves` (`GET`; `POST` e `DELETE` com Nível 3 central, Z10),
//! `nuvem/sessoes` (`GET` e `DELETE` da própria sessão), `proxy/warp/estado` e o `modo` no
//! `PATCH extensao/sessoes/{id}` (Z10, `ServicoChrome::mudar_modo_sessao`).
//!
//! **Nível 3 (Z10):** `POST nuvem/chaves` e `DELETE nuvem/chaves/{id}` chamam
//! `i2_comum::exigir_nivel3` (ações [`ACAO_N3_NUVEM_CHAVE_CRIAR`] e [`ACAO_N3_NUVEM_CHAVE_APAGAR`];
//! `alvo` = corpo sem `desafio_id`, mais o parâmetro do caminho, como no C3; o segredo fica fora)
//! dentro de `i2_comum::com_idempotencia`.
//!
//! **Nível 3 (Z13a):** `PUT proxy/warp/config` chama `exigir_nivel3` (ação
//! `c7.warp.atualizar_config`, `alvo { config, etag_base }`) dentro de `com_idempotencia` e grava
//! por `RepositorioC7::atualizar_config_warp_com_prova` (a `ProvaUsada` vira `ProvaNivel3C7`).
//!
//! **Conferem e param em `501 servidor.nao_ligado`:**
//! - `POST proxy/warp/{iniciar,parar,reiniciar,recadastrar}`, com
//!   `detalhes.motivo = "c7.ajudante_warp_ausente"`, antes da prova: o Nível 3 já casaria
//!   (`registrar_operacao_ajudante_warp_com_prova`), mas não há `ajudante` que execute ou conclua
//!   a operação (ver `warp_sem_ajudante`);
//! - `POST proxy/warp/testar` (a sonda sai pela rede da máquina: fica com o ajudante);
//! - `POST nuvem/sessoes` (abre sessão no provedor externo; ponte de visualização é da I-3);
//!
//! Nenhuma rota executa comando, chama binário, `systemd` ou mexe na rede da máquina.
//!
//! **Pareamento:** o código `CHR-XXXX-XXXX` (40 bits, `getrandom`) só existe em claro na resposta
//! de `pareamentos`; o banco guarda `sha256(código)` na coluna `codigo` de `chrome_pareamentos`
//! (validade `ttl_pareamento_s`, no máximo 10 min). `parear` normaliza, resume, consome por CAS
//! (`usado_em IS NULL AND expira_em >= agora`, `RETURNING`) e confere o resumo devolvido em tempo
//! constante (`subtle`). Todo pedido conta nos tetos `C01` da `Taxa` do `Srv` (Z10, F1/F5):
//! 12/min por IP do cliente (`IpCliente` do filtro, chave `/32` ou `/64`, mapa anônimo) e, só
//! depois de passar no do IP, 60/min global (chave fixa `global:parear`, mapa por pessoa).
//! Consumido o código, a sessão é criada ou reaproveitada por
//! `ServicoChrome::concluir_pareamento_por_dono` (sem código intermediário), o que reaproveita a
//! troca de token, o arquivamento de slug e a substituição do poll anterior.
//! O token `orqchrome:` volta uma única vez, na resposta de `parear`; o banco guarda só o
//! `sha256` (o `ServicoChrome` compara em tempo constante). Nenhuma listagem devolve token,
//! resumo nem dica dele.
//!
//! **Rotas da extensão** (`poll`, `caixa`, `responder`): `Authorization: Bearer orqchrome:…`,
//! token na URL recusado, conta do titular ainda `ativa` e `completo`. A extensão só enxerga
//! comandos da própria sessão: `responder` busca `id AND sessao_id`, então comando inexistente e
//! comando alheio dão o mesmo `404 recurso.nao_encontrado`. Long-poll: no máximo
//! `polls_por_sessao` conexões por sessão, `polls_por_pessoa` por titular e `polls_total` no processo (`429`), espera limitada a
//! `poll_espera_max_ms`; a revogação (`ServicoChrome::mudar_estado_sessao`) acorda o poll
//! pendente na hora (`substituido: true`) e o seguinte já dá `401`. Resposta de comando com teto
//! (`resposta_max_bytes` no corpo, `dados_max_bytes` nos dados, print ≤ 4 MiB conferido pelo
//! `ServicoChrome`) e nunca em registro.
//!
//! **Segredo:** chave de nuvem nunca volta (nem `impressao`, nem `fim`); `pacote.zip` só serve o
//! pacote da pasta fixa da configuração do `ServicoChrome` (nada do pedido entra no caminho).
//! Texto escolhido pela pessoa (nome da extensão, slug) não vai para id, auditoria nem evento
//! montados aqui.
//!
//! **Estado em RAM** (contagem de polls) fica num mapa por instância do domínio (`Arc::as_ptr`
//! do `NucleoDominio`), para dois servidores no mesmo processo (testes) não dividirem tetos; o
//! teto do `parear` vive na `Taxa` do próprio `Srv`. Nenhuma trava atravessa `.await`.
//!
//! **Helpers do C7** (`quem`, `quem_mutacao`, `e7`, `json_corpo_mudo`, `conflito_idempotencia`)
//! vêm de `c7_conexoes.rs` (M9 da Z10).
//!
//! `manutencao`: `purgar_sondas_warp_hist` (no máximo uma vez por `purga_intervalo_s`). Os códigos
//! de pareamento vencidos saem pelo `ServicoChrome::passo` (laço do núcleo). **Sem**
//! `drenar_auditoria_outbox`. O `ServicoChrome` e o `ServicoNuvem` auditam em
//! `eventos.db::registro`; o `PUT proxy/warp/config` (Z13a) grava auditoria no outbox do C7 (que o
//! próprio repositório drena) e cutuca `i2_manutencao::cutucar_dreno` depois.
//!
//! Assinaturas usadas (conferidas por leitura):
//! - `crates/navegadores/src/chrome.rs`: `pacote_extensao(&self) -> Result<PacoteExtensao, Recusa>` :1427
//!   (síncrono, vai em `spawn_blocking`); `criar_codigo_pareamento(&PessoaAgenda, Option<&str>, Option<i64>)
//!   -> Result<CodigoPareamentoCriado, Recusa>` :1455; `concluir_pareamento_por_dono(&str ip, &str email,
//!   Option<&str> nome, Option<i64> sessao_id, Option<&str> versao, Option<&str> navegador)
//!   -> Result<ResultadoPareamento, Recusa>` :1594 (Z5); `mudar_modo_sessao(&PessoaAgenda, i64, &str)
//!   -> Result<SessaoChromePublica, Recusa>` :2003 (Z5);
//!   `autenticar_extensao(&str) -> Result<SessaoChromePublica, Recusa>` :1721;
//!   `listar_sessoes(&PessoaAgenda) -> Result<Vec<SessaoChromePublica>, Recusa>` :1792;
//!   `mudar_estado_sessao(&PessoaAgenda, i64, &str) -> Result<SessaoChromePublica, Recusa>` :1813;
//!   `disponibilidade(&str, Option<&str>, Option<u64>, Option<&str>) -> Result<RespostaDisponibilidade, Recusa>` :1980;
//!   `esperar_long_poll(&str, PulsoExtensao) -> Result<RespostaLongPoll, Recusa>` :2283;
//!   `responder_comando(&str, i64, RespostaComandoEntrada) -> Result<(), Recusa>` :2706;
//!   `chamar_acao(&PessoaAgenda, &str, Value, Option<&str>, Option<i64>, Option<&str>)
//!   -> Result<RespostaAcaoChrome, Recusa>` :2848;
//! - `crates/navegadores/src/nuvem.rs`: `listar_chaves() -> Result<Vec<ChaveNuvemPublica>, Recusa>` :510;
//!   `estado_tela(&PessoaAgenda) -> Result<EstadoTelaNuvem, Recusa>` :1351;
//!   `adicionar_chave(&PessoaAgenda, EntradaAdicionarChave) -> Result<ChaveNuvemPublica, Recusa>` :407;
//!   `apagar_chave(&PessoaAgenda, i64) -> Result<(), Recusa>` :601;
//!   `fechar_sessao(&PessoaAgenda, i64) -> Result<SessaoNuvemPublica, Recusa>` :1181;
//! - `crates/navegadores/src/c7/repositorio.rs`: `garantir_config_warp(i64)` :6002;
//!   `obter_config_warp_admin(&AtorC7)` :6039; `obter_resumo_warp_membro(&AtorC7)` :6069;
//!   `listar_sondas_warp_hist(u32)` :6450; `purgar_sondas_warp_hist(i64) -> Result<u64, ErroC7>` :6463;
//!   `listar_operacoes_ajudante_warp(u32, &AtorC7)` :6725;
//!   `vincular_ou_atualizar_chrome_ext_v3(&EntradaChromeExtV3, &AtorC7, i64)` :8433;
//!   `obter_chrome_ext_v3(i64, &AtorC7)` :8545; `listar_chrome_ext_v3_pessoa(&str, &AtorC7)` :8576;
//!   `listar_execucoes_obscura(&str, u32, &AtorC7)` :9326;
//! - `crates/navegadores/src/c7/obscura_warp.rs`: `ConfigWarp` :670, `validar_config_warp` :755;
//! - `crates/servico/src/nucleo.rs`: `recusa_para_erro(Recusa) -> ErroApi` :71.
//! - SQL direto (provado com `sqlite3` sobre 046..052): `chrome_pareamentos` (`INSERT … ON
//!   CONFLICT(codigo) DO NOTHING`, `UPDATE … RETURNING`), `chrome_sessoes (id, email,
//!   estado)`, `nuvem_sessoes (id, email)`, `conversas (id, email)`, `auth_contas (pessoa|email,
//!   escopo_acesso, estado, totp_ativo)`.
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
//! | GET | `/api/v1/conexoes/navegadores/extensao/disponibilidade` | login | C7-04 (titular, escopo navegadores:gate:ler ou UDS SO_PEERCRED) | Gate chrome-online-gate: { ok, disponivel, motivo, sessao? } sem leitura direta de SQLite (P14). | C7:345 |
//! | GET | `/api/v1/conexoes/navegadores/extensao/pacote.zip` | login | C7-04 (escopo_acesso == completo) | Devolve .zip dinâmico limpo (orquestrador-chrome-v<ver>.zip, C03, Content-Disposition: attachment, nosniff). 200, 403, 404. | C7:335 |
//! | GET | `/api/v1/conexoes/navegadores/extensao/sessoes` | login | C7-04 (so_apps → 403) | Lista sessões Chrome da pessoa (sem token_hash). | C7:336 |
//! | PATCH | `/api/v1/conexoes/navegadores/extensao/sessoes/{id}` | login | C7-04 (tipo_ator == pessoa, dono, escopo >= operacao) | Atualiza estado (ativo/pausado), modo, allowlist_transfer ou perguntar_dominio_novo. Em sessão revogado → 409 extensao.sessao_revogada. | C7:339 |
//! | POST | `/api/v1/conexoes/navegadores/extensao/sessoes/{id}/revogar` | login | C7-04 (tipo_ator == pessoa, dono, escopo >= operacao), Idempotency-Key | Revogação irreversível: rotaciona hash, fecha poll, cancela comandos (409). | C7:340 |
//! | POST | `/api/v1/conexoes/navegadores/extensao/caixa` | público | Authorization: Bearer orqchrome:... | Grava o pedido do Side Panel com <contexto-aba-chrome> como rascunho de uso único (chrome_rascunhos, TTL 10 min) e devolve rascunho_url; a pessoa abre, revisa e envia no portal. Print ignorado. | C7:344 |
//! | GET | `/api/v1/conexoes/navegadores/extensao/equipe` | público | Authorization: Bearer orqchrome:... | Lista os especialistas/funcionários ativos `{ id, slug, nome, papel }` para o seletor do Side Panel. | Extensão |
//! | POST | `/api/v1/conexoes/navegadores/extensao/comandos` | login | C7-04 (dono ou ferramenta de sessão autorizada) | Despacha uma das 25 ações (ACOES_CHROME); cookies força apenasMetadados: true + strip case-insensitive; ACOES_COM_DADO_EXTERNO cercadas em <resultado-do-chrome>. 200, 400, 403, 409, 429, 504. | C7:343 |
//! | POST | `/api/v1/conexoes/navegadores/extensao/pareamentos` | login | C7-04 (tipo_ator == pessoa, escopo >= operacao), Idempotency-Key | Gera código CHR-XXXX-XXXX (TTL 10 min, opcional sessao_id somente se não revogada; 409 se revogada). | C7:337 |
//! | POST | `/api/v1/conexoes/navegadores/extensao/parear` | público | Público com rate-limit C01 (12/IP/min, 60/global/min, ip_do_cliente()) | Troca código CAS atômico por { sessao, token: "orqchrome:...", reutilizou }. 200, 401, 409, 429. | C7:338 |
//! | POST | `/api/v1/conexoes/navegadores/extensao/poll` | público | Authorization: Bearer orqchrome:... (tempo constante; 401 se revogado) | Long-poll C06 (50..=60.000 ms, devolve { comandos, substituido, versao_disponivel, atualizar }). | C7:341 |
//! | POST | `/api/v1/conexoes/navegadores/extensao/comandos/{id}/responder` | público | Authorization: Bearer orqchrome:... | Conclui comando pendente via CAS atômico (409 em replay/expirado), valida print C04 (<= 4 MiB). | C7:342 |
//! | GET | `/api/v1/conexoes/navegadores/obscura/estado` | login | C7-04 (so_apps → 403) | Versão do binário obscura, SHA-256 conferido, instâncias ativas da pessoa (0..=4), teto de RAM (256 MiB) e confirmação rede_privada_bloqueada: true. | C7:223 |
//! | GET | `/api/v1/conexoes/navegadores/nuvem/chaves` | login | C7-04 (gestão de chaves exige administrador + tipo_ator == pessoa + Nível 3 CM-27) | Gestão de nuvem_chaves/nuvem_sessoes (crates/navegadores::nuvem + nuvem_provedores, HKDF R13, allowlist HTTPS R12, live_url validada, anti-IDOR 403/404). | C7:346 |
//! | POST | `/api/v1/conexoes/navegadores/nuvem/chaves` | login | C7-04 (gestão de chaves exige administrador + tipo_ator == pessoa + Nível 3 CM-27) | Gestão de nuvem_chaves/nuvem_sessoes (crates/navegadores::nuvem + nuvem_provedores, HKDF R13, allowlist HTTPS R12, live_url validada, anti-IDOR 403/404). | C7:346 |
//! | DELETE | `/api/v1/conexoes/navegadores/nuvem/chaves/{id}` | login | C7-04 (gestão de chaves exige administrador + tipo_ator == pessoa + Nível 3 CM-27) | Gestão de nuvem_chaves/nuvem_sessoes (crates/navegadores::nuvem + nuvem_provedores, HKDF R13, allowlist HTTPS R12, live_url validada, anti-IDOR 403/404). | C7:346 |
//! | GET | `/api/v1/conexoes/navegadores/nuvem/sessoes` | login | C7-04 (gestão de chaves exige administrador + tipo_ator == pessoa + Nível 3 CM-27) | Gestão de nuvem_chaves/nuvem_sessoes (crates/navegadores::nuvem + nuvem_provedores, HKDF R13, allowlist HTTPS R12, live_url validada, anti-IDOR 403/404). | C7:346 |
//! | POST | `/api/v1/conexoes/navegadores/nuvem/sessoes` | login | C7-04 (tipo_ator == pessoa, dono S-23, A7, 2FA se ativo), Idempotency-Key | Abre ou anexa sessão de visualização/controle CDP ({ area_id?, modo_controle: "observar"/"assumido", superficie: "desktop"/"mobile"/"web", largura?, altura?, dpr? }). 201, 403, 409, 429. | C7:163 |
//! | DELETE | `/api/v1/conexoes/navegadores/nuvem/sessoes/{id}` | login | C7-04 (gestão de chaves exige administrador + tipo_ator == pessoa + Nível 3 CM-27) | Gestão de nuvem_chaves/nuvem_sessoes (crates/navegadores::nuvem + nuvem_provedores, HKDF R13, allowlist HTTPS R12, live_url validada, anti-IDOR 403/404). | C7:346 |
//! | GET | `/api/v1/conexoes/proxy/warp/estado` | login | C7-04 (so_apps → 403; membro vê apenas { habilitado, estado, latencia_ms, ultima_sonda_em } sem detalhes administrativos) | Estado do proxy local 127.0.0.1:40100, últimas sondas, IP de saída mascarado/verificado (só admin vê IPs completos), falhas seguidas e próximo recadastro permitido. | C7:224 |
//! | PUT | `/api/v1/conexoes/proxy/warp/config` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27), Idempotency-Key | Atualiza habilitado, bind_host (apenas 127.0.0.1/::1), bind_porta, url_sonda (https://), intervalo_sonda_s. 0.0.0.0 → 400 proxy.bind_nao_loopback. | C7:225 |
//! | POST | `/api/v1/conexoes/proxy/warp/testar` | login | administrador + tipo_ator == pessoa | Executa sonda imediata de saída via socks5h://127.0.0.1:<porta> e devolve { ok, estado, vazamento_detectado, latencia_ms }. | C7:227 |
//! | POST | `/api/v1/conexoes/proxy/warp/iniciar` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27), Idempotency-Key | Despacha proxy_warp_gerir ao ajudante via UDS SO_PEERCRED. recadastrar dentro de 6 h → 429 proxy.cooldown_recadastro (salvo flag forcar_admin: true auditada). | C7:226 |
//! | POST | `/api/v1/conexoes/proxy/warp/parar` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27), Idempotency-Key | Despacha proxy_warp_gerir ao ajudante via UDS SO_PEERCRED. recadastrar dentro de 6 h → 429 proxy.cooldown_recadastro (salvo flag forcar_admin: true auditada). | C7:226 |
//! | POST | `/api/v1/conexoes/proxy/warp/reiniciar` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27), Idempotency-Key | Despacha proxy_warp_gerir ao ajudante via UDS SO_PEERCRED. recadastrar dentro de 6 h → 429 proxy.cooldown_recadastro (salvo flag forcar_admin: true auditada). | C7:226 |
//! | POST | `/api/v1/conexoes/proxy/warp/recadastrar` | login | administrador + tipo_ator == pessoa + aparelho admin + Nível 3 (CM-27), Idempotency-Key | Despacha proxy_warp_gerir ao ajudante via UDS SO_PEERCRED. recadastrar dentro de 6 h → 429 proxy.cooldown_recadastro (salvo flag forcar_admin: true auditada). | C7:226 |

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashMap;
use std::path::{Component, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use nucleo_fundacao::Recusa;
use nucleo_navegadores::c7::obscura_warp::{
    ConfigWarp, OBSCURA_MAX_INSTANCIAS, OBSCURA_MEMORY_MAX_MIB, WARP_COOLDOWN_RECADASTRO_S,
    validar_config_warp,
};
use nucleo_navegadores::c7::repositorio::{
    ACAO_N3_WARP_AJUDANTE_OP, ACAO_N3_WARP_ATUALIZAR_CONFIG, EntradaAtualizarConfigWarp,
    EntradaChromeExtV3, LinhaChromeSessaoExtV3, LinhaObscuraExecucaoLog, LinhaOperacaoAjudanteWarp,
    ProvaNivel3C7,
};
use nucleo_navegadores::c7::{ERRO_CONFLITO_ETAG, ERRO_PROXY_COOLDOWN_RECADASTRO};
use nucleo_navegadores::chrome::{
    ACOES_CHROME, ACOES_COM_DADO_EXTERNO, ERRO_EXTENSAO_OFFLINE, ERRO_SESSAO_REVOGADA,
    EntradaCaixaChrome, MSG_CAIXA_SEM_DESTINO, MSG_RASCUNHO_SEM_PORTAL, PulsoExtensao,
    RespostaComandoEntrada, SessaoChromePublica,
};
use nucleo_navegadores::nuvem::{ChaveNuvemPublica, EntradaAdicionarChave, SessaoNuvemPublica};
use nucleo_navegadores::nuvem_provedores::ProvedorNuvem;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Srv;
use crate::api::ErroApi;
use crate::c7_conexoes::{conflito_idempotencia, e7, json_corpo_mudo, quem, quem_mutacao};
use crate::i2_comum::{
    agora_ms, chave_idempotencia, com_idempotencia, erro_nao_ligado, exigir_chave_idempotencia,
    exigir_nivel3, resumo_corpo_idempotencia,
};
use crate::nucleo::{NucleoDominio, recusa_para_erro};
use crate::seguranca::{Credencial, Identidade, IpCliente, chave_ip, muitos_em};
use crate::util;

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2n de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    (
        "GET",
        "/api/v1/conexoes/navegadores/extensao/disponibilidade",
    ),
    ("GET", "/api/v1/conexoes/navegadores/extensao/pacote.zip"),
    ("GET", "/api/v1/conexoes/navegadores/extensao/sessoes"),
    (
        "PATCH",
        "/api/v1/conexoes/navegadores/extensao/sessoes/{id}",
    ),
    (
        "POST",
        "/api/v1/conexoes/navegadores/extensao/sessoes/{id}/revogar",
    ),
    ("POST", "/api/v1/conexoes/navegadores/extensao/caixa"),
    ("GET", "/api/v1/conexoes/navegadores/extensao/equipe"),
    ("POST", "/api/v1/conexoes/navegadores/extensao/comandos"),
    ("POST", "/api/v1/conexoes/navegadores/extensao/pareamentos"),
    ("POST", "/api/v1/conexoes/navegadores/extensao/parear"),
    ("POST", "/api/v1/conexoes/navegadores/extensao/poll"),
    (
        "POST",
        "/api/v1/conexoes/navegadores/extensao/comandos/{id}/responder",
    ),
    ("GET", "/api/v1/conexoes/navegadores/obscura/estado"),
    ("GET", "/api/v1/conexoes/navegadores/nuvem/chaves"),
    ("POST", "/api/v1/conexoes/navegadores/nuvem/chaves"),
    ("DELETE", "/api/v1/conexoes/navegadores/nuvem/chaves/{id}"),
    ("GET", "/api/v1/conexoes/navegadores/nuvem/sessoes"),
    ("POST", "/api/v1/conexoes/navegadores/nuvem/sessoes"),
    ("DELETE", "/api/v1/conexoes/navegadores/nuvem/sessoes/{id}"),
    ("GET", "/api/v1/conexoes/proxy/warp/estado"),
    ("PUT", "/api/v1/conexoes/proxy/warp/config"),
    ("POST", "/api/v1/conexoes/proxy/warp/testar"),
    ("POST", "/api/v1/conexoes/proxy/warp/iniciar"),
    ("POST", "/api/v1/conexoes/proxy/warp/parar"),
    ("POST", "/api/v1/conexoes/proxy/warp/reiniciar"),
    ("POST", "/api/v1/conexoes/proxy/warp/recadastrar"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[
    ("POST", "/api/v1/conexoes/navegadores/extensao/caixa"),
    ("GET", "/api/v1/conexoes/navegadores/extensao/equipe"),
    ("POST", "/api/v1/conexoes/navegadores/extensao/parear"),
    ("POST", "/api/v1/conexoes/navegadores/extensao/poll"),
    (
        "POST",
        "/api/v1/conexoes/navegadores/extensao/comandos/{id}/responder",
    ),
];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/conexoes/navegadores/extensao/disponibilidade",
            get(disponibilidade),
        )
        .route(
            "/api/v1/conexoes/navegadores/extensao/pacote.zip",
            get(pacote_zip),
        )
        .route(
            "/api/v1/conexoes/navegadores/extensao/sessoes",
            get(listar_sessoes),
        )
        .route(
            "/api/v1/conexoes/navegadores/extensao/sessoes/{id}",
            patch(alterar_sessao),
        )
        .route(
            "/api/v1/conexoes/navegadores/extensao/sessoes/{id}/revogar",
            post(revogar_sessao),
        )
        .route("/api/v1/conexoes/navegadores/extensao/caixa", post(caixa))
        .route(
            "/api/v1/conexoes/navegadores/extensao/equipe",
            get(listar_equipe),
        )
        .route(
            "/api/v1/conexoes/navegadores/extensao/comandos",
            post(despachar_comando),
        )
        .route(
            "/api/v1/conexoes/navegadores/extensao/pareamentos",
            post(criar_pareamento),
        )
        .route("/api/v1/conexoes/navegadores/extensao/parear", post(parear))
        .route("/api/v1/conexoes/navegadores/extensao/poll", post(poll))
        .route(
            "/api/v1/conexoes/navegadores/extensao/comandos/{id}/responder",
            post(responder_comando),
        )
        .route(
            "/api/v1/conexoes/navegadores/obscura/estado",
            get(obscura_estado),
        )
        .route(
            "/api/v1/conexoes/navegadores/nuvem/chaves",
            get(listar_chaves_nuvem).post(criar_chave_nuvem),
        )
        .route(
            "/api/v1/conexoes/navegadores/nuvem/chaves/{id}",
            delete(apagar_chave_nuvem),
        )
        .route(
            "/api/v1/conexoes/navegadores/nuvem/sessoes",
            get(listar_sessoes_nuvem).post(abrir_sessao_nuvem),
        )
        .route(
            "/api/v1/conexoes/navegadores/nuvem/sessoes/{id}",
            delete(fechar_sessao_nuvem),
        )
        .route("/api/v1/conexoes/proxy/warp/estado", get(warp_estado))
        .route("/api/v1/conexoes/proxy/warp/config", put(warp_config))
        .route("/api/v1/conexoes/proxy/warp/testar", post(warp_testar))
        .route("/api/v1/conexoes/proxy/warp/iniciar", post(warp_iniciar))
        .route("/api/v1/conexoes/proxy/warp/parar", post(warp_parar))
        .route(
            "/api/v1/conexoes/proxy/warp/reiniciar",
            post(warp_reiniciar),
        )
        .route(
            "/api/v1/conexoes/proxy/warp/recadastrar",
            post(warp_recadastrar),
        )
}

// ------------------------------------------------------------ configuração

fn padrao_ttl_pareamento_s() -> u32 {
    600
}

fn padrao_poll_espera_max_ms() -> u64 {
    30_000
}

fn padrao_polls_por_sessao() -> u32 {
    2
}

fn padrao_polls_por_pessoa() -> u32 {
    16
}

fn padrao_polls_total() -> u32 {
    256
}

fn padrao_resposta_max_bytes() -> usize {
    6 * 1024 * 1024
}

fn padrao_dados_max_bytes() -> usize {
    256 * 1024
}

fn padrao_retencao_sondas_dias() -> u32 {
    14
}

fn padrao_purga_intervalo_s() -> u32 {
    3_600
}

/// Teto de pedidos de `parear` por IP (chave de `seguranca::chave_ip`) por minuto (`C01`).
pub const TETO_PAREAR_IP_MIN: usize = 12;
/// Teto global de pedidos de `parear` por minuto (`C01`). Conta só depois do teto por IP: um IP
/// sozinho gasta no máximo [`TETO_PAREAR_IP_MIN`] do global (F4/F5 do PLANO-Z).
pub const TETO_PAREAR_GLOBAL_MIN: usize = 60;
/// Chave fixa do balde global do `parear` no mapa por pessoa da `Taxa` (nunca no anônimo).
pub const CHAVE_PAREAR_GLOBAL: &str = "global:parear";
/// `tipo` dos dois baldes do `parear` na `Taxa`.
pub const TIPO_TAXA_PAREAR: &str = "c7.parear";

/// Configuração da fatia (`[cadernos.c7_extensao]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC7Extensao {
    /// Validade do código de pareamento (`60..=600` s; o caderno fixa no máximo 10 min).
    #[serde(default = "padrao_ttl_pareamento_s")]
    pub ttl_pareamento_s: u32,
    /// Teto da espera do long-poll pedida pela extensão (`1.000..=60.000` ms).
    #[serde(default = "padrao_poll_espera_max_ms")]
    pub poll_espera_max_ms: u64,
    /// Conexões de long-poll abertas ao mesmo tempo por sessão da extensão (`1..=4`).
    #[serde(default = "padrao_polls_por_sessao")]
    pub polls_por_sessao: u32,
    /// Conexões de long-poll abertas ao mesmo tempo por titular, somando as sessões (`1..=64`).
    #[serde(default = "padrao_polls_por_pessoa")]
    pub polls_por_pessoa: u32,
    /// Conexões de long-poll abertas ao mesmo tempo no processo (`1..=4.096`).
    #[serde(default = "padrao_polls_total")]
    pub polls_total: u32,
    /// Teto do corpo de `comandos/{id}/responder` (`64 KiB..=8 MiB`; o print vai em base64).
    #[serde(default = "padrao_resposta_max_bytes")]
    pub resposta_max_bytes: usize,
    /// Teto dos `dados` de uma resposta de comando e dos `parametros` de um despacho
    /// (`1 KiB..=1 MiB`, JSON serializado).
    #[serde(default = "padrao_dados_max_bytes")]
    pub dados_max_bytes: usize,
    /// Dias de histórico de sondas WARP (`1..=90`; o caderno pede 14).
    #[serde(default = "padrao_retencao_sondas_dias")]
    pub retencao_sondas_dias: u32,
    /// Intervalo mínimo entre duas purgas do histórico de sondas (`60..=86.400` s).
    #[serde(default = "padrao_purga_intervalo_s")]
    pub purga_intervalo_s: u32,
    /// Pasta opcional da extensão (com `manifest.json`) que `pacote.zip` empacota (M8 da Z10).
    /// Caminho absoluto, sem `..`. Quando vazia ou mais antiga que a extensão embutida no binário
    /// `servico`, `pacote.zip` e `versao_disponivel` servem a versão embutida. Passa ao
    /// `ConfigChrome` por `ConfigNucleoDominio::da_config`; nada do pedido entra no caminho.
    #[serde(default)]
    pub pasta_extensao: Option<PathBuf>,
}

mod extensao_embutida {
    include!(concat!(env!("OUT_DIR"), "/extensao_embutida.rs"));
}

/// Extensão Chrome embutida no executável `servico` em tempo de compilação.
pub(crate) fn extensao_embutida_padrao() -> nucleo_navegadores::chrome::ExtensaoEmbutida {
    nucleo_navegadores::chrome::ExtensaoEmbutida {
        versao: extensao_embutida::VERSAO_EXTENSAO_EMBUTIDA,
        arquivos: extensao_embutida::ARQUIVOS_EXTENSAO_EMBUTIDA,
    }
}

impl Default for ConfigC7Extensao {
    fn default() -> Self {
        Self {
            ttl_pareamento_s: padrao_ttl_pareamento_s(),
            poll_espera_max_ms: padrao_poll_espera_max_ms(),
            polls_por_sessao: padrao_polls_por_sessao(),
            polls_por_pessoa: padrao_polls_por_pessoa(),
            polls_total: padrao_polls_total(),
            resposta_max_bytes: padrao_resposta_max_bytes(),
            dados_max_bytes: padrao_dados_max_bytes(),
            retencao_sondas_dias: padrao_retencao_sondas_dias(),
            purga_intervalo_s: padrao_purga_intervalo_s(),
            pasta_extensao: None,
        }
    }
}

impl ConfigC7Extensao {
    /// Conferência na subida (`Config::conferir`).
    pub fn conferir(&self) -> Result<(), String> {
        if !(60..=600).contains(&self.ttl_pareamento_s) {
            return Err("ttl_pareamento_s deve estar entre 60 e 600.".to_owned());
        }
        if !(1_000..=60_000).contains(&self.poll_espera_max_ms) {
            return Err("poll_espera_max_ms deve estar entre 1000 e 60000.".to_owned());
        }
        if !(1..=4).contains(&self.polls_por_sessao) {
            return Err("polls_por_sessao deve estar entre 1 e 4.".to_owned());
        }
        if !(1..=64).contains(&self.polls_por_pessoa) {
            return Err("polls_por_pessoa deve estar entre 1 e 64.".to_owned());
        }
        if !(1..=4_096).contains(&self.polls_total) {
            return Err("polls_total deve estar entre 1 e 4096.".to_owned());
        }
        if !(64 * 1024..=8 * 1024 * 1024).contains(&self.resposta_max_bytes) {
            return Err("resposta_max_bytes deve estar entre 65536 e 8388608.".to_owned());
        }
        if !(1024..=1024 * 1024).contains(&self.dados_max_bytes) {
            return Err("dados_max_bytes deve estar entre 1024 e 1048576.".to_owned());
        }
        if !(1..=90).contains(&self.retencao_sondas_dias) {
            return Err("retencao_sondas_dias deve estar entre 1 e 90.".to_owned());
        }
        if !(60..=86_400).contains(&self.purga_intervalo_s) {
            return Err("purga_intervalo_s deve estar entre 60 e 86400.".to_owned());
        }
        if let Some(p) = self.pasta_extensao.as_ref()
            && (!p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)))
        {
            return Err("pasta_extensao deve ser um caminho absoluto, sem \"..\".".to_owned());
        }
        Ok(())
    }
}

// ------------------------------------------------------------ executor

/// Última purga do histórico de sondas (segundos Unix); `0` = nunca.
static ULTIMA_PURGA_S: AtomicI64 = AtomicI64::new(0);

/// Chamada uma vez, na primeira volta do laço `i2_manutencao`: garante o singleton
/// `proxy_warp_config (id = 1)` (`ON CONFLICT DO NOTHING`), para `warp/estado` ter o que ler.
pub(crate) async fn ao_subir(_srv: &Srv, nucleo: &NucleoDominio) -> Result<(), Recusa> {
    nucleo
        .c7
        .garantir_config_warp(agora_ms() / 1000)
        .await
        .map(|_| ())
        .map_err(|e| e.para_recusa())
}

/// Chamada a cada 30 s pelo laço `i2_manutencao`, com prazo de 10 s: purga o histórico de sondas
/// WARP mais velho que `retencao_sondas_dias`, no máximo uma vez por `purga_intervalo_s`.
/// Nunca drena a auditoria.
pub(crate) async fn manutencao(
    srv: &Srv,
    nucleo: &NucleoDominio,
    agora_ms: i64,
) -> Vec<(String, u64)> {
    if let Some(limpa_em) = c.ajuda_limpa_em
        && limpa_em > 0
    {
        let _ = x
            .nucleo
            .chrome
            .confirmar_ajuda_pronta_pela_extensao(x.sessao.id, limpa_em)
            .await;
    }
    let cfg = &srv.cfg.cadernos.c7_extensao;
    let agora = agora_ms / 1000;
    let mut contas: Vec<(String, u64)> = Vec::new();
    let ultima = ULTIMA_PURGA_S.load(Ordering::Relaxed);
    if agora.saturating_sub(ultima) < i64::from(cfg.purga_intervalo_s) {
        return contas;
    }
    let antes = agora.saturating_sub(i64::from(cfg.retencao_sondas_dias).saturating_mul(86_400));
    match nucleo.c7.purgar_sondas_warp_hist(antes).await {
        Ok(n) => {
            contas.push(("c7.sondas_warp_purgadas".to_owned(), n));
            ULTIMA_PURGA_S.store(agora, Ordering::Relaxed);
        }
        // Só código e status no registro.
        Err(e) => util::registrar(&format!(
            "c7_extensao: purgar_sondas_warp_hist falhou ({} {})",
            e.status, e.codigo
        )),
    }
    contas
}

// ------------------------------------------------------------ estado em RAM

/// Polls abertos de uma instância do domínio (o teto do `parear` fica na `Taxa` do `Srv`).
#[derive(Default)]
struct RamInstancia {
    polls_sessao: HashMap<i64, u32>,
    /// Polls abertos por titular (e-mail da sessão): muitas sessões de uma pessoa não esgotam
    /// as vagas do processo.
    polls_pessoa: HashMap<String, u32>,
    polls_total: u32,
}

/// Tira uma unidade de `mapa[chave]`, removendo a chave ao chegar a zero.
fn decrementar<K: std::hash::Hash + Eq>(mapa: &mut HashMap<K, u32>, chave: &K) {
    let vazio = match mapa.get_mut(chave) {
        Some(n) => {
            *n = n.saturating_sub(1);
            *n == 0
        }
        None => false,
    };
    if vazio {
        mapa.remove(chave);
    }
}

/// Uma entrada por `NucleoDominio` (chave `Arc::as_ptr`), para servidores no mesmo processo não
/// dividirem tetos. Trava curta, nunca através de `.await`.
static RAM: LazyLock<Mutex<HashMap<usize, RamInstancia>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn chave_instancia(nucleo: &Arc<NucleoDominio>) -> usize {
    Arc::as_ptr(nucleo) as usize
}

fn com_ram<T>(nucleo: &Arc<NucleoDominio>, f: impl FnOnce(&mut RamInstancia) -> T) -> Option<T> {
    let mut g = RAM.lock().ok()?;
    let inst = g.entry(chave_instancia(nucleo)).or_default();
    Some(f(inst))
}

/// Lugar reservado de long-poll; devolve o lugar ao cair (inclusive se o pedido for abortado).
struct GuardaPoll {
    instancia: usize,
    sessao_id: i64,
    pessoa: String,
}

impl Drop for GuardaPoll {
    fn drop(&mut self) {
        if let Ok(mut g) = RAM.lock()
            && let Some(inst) = g.get_mut(&self.instancia)
        {
            inst.polls_total = inst.polls_total.saturating_sub(1);
            decrementar(&mut inst.polls_sessao, &self.sessao_id);
            decrementar(&mut inst.polls_pessoa, &self.pessoa);
        }
    }
}

fn reservar_poll(
    nucleo: &Arc<NucleoDominio>,
    sessao_id: i64,
    pessoa: &str,
    cfg: &ConfigC7Extensao,
) -> Result<GuardaPoll, ErroApi> {
    let ok = com_ram(nucleo, |inst| {
        let n_sessao = inst.polls_sessao.get(&sessao_id).copied().unwrap_or(0);
        let n_pessoa = inst.polls_pessoa.get(pessoa).copied().unwrap_or(0);
        if n_sessao >= cfg.polls_por_sessao
            || n_pessoa >= cfg.polls_por_pessoa
            || inst.polls_total >= cfg.polls_total
        {
            return false;
        }
        inst.polls_sessao
            .insert(sessao_id, n_sessao.saturating_add(1));
        inst.polls_pessoa
            .insert(pessoa.to_owned(), n_pessoa.saturating_add(1));
        inst.polls_total = inst.polls_total.saturating_add(1);
        true
    })
    .ok_or_else(indisponivel)?;
    if !ok {
        return Err(ErroApi::novo(
            429,
            "acesso.taxa_excedida",
            "Conexões de espera da extensão acima do limite.",
            true,
        ));
    }
    Ok(GuardaPoll {
        instancia: chave_instancia(nucleo),
        sessao_id,
        pessoa: pessoa.to_owned(),
    })
}

// ------------------------------------------------------------ quem chama (C7-04)

// M9 (Z10): `Quem`, `quem`, `quem_mutacao`, `e7`, `conflito_idempotencia` e `json_corpo_mudo`
// moram em `c7_conexoes.rs` (`pub(crate)`), um só lugar para as duas fatias do C7.

/// Sessão da extensão autenticada pelo `Bearer orqchrome:…` (rotas públicas no filtro).
struct Extensao<'a> {
    token: String,
    sessao: SessaoChromePublica,
    nucleo: &'a Arc<NucleoDominio>,
}

/// `Authorization: Bearer orqchrome:…` obrigatório; credencial na URL é recusada (S-5); a conta
/// do titular tem de seguir `ativa` e `completo` (rebaixada ou suspensa, a extensão para).
async fn extensao<'a>(srv: &'a Srv, uri: &Uri, cab: &HeaderMap) -> Result<Extensao<'a>, ErroApi> {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(nao_autenticado(crate::autenticacao::TOKEN_NA_URL));
    }
    let nucleo = dominio(srv)?;
    let token = cab
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| t.len() <= 256)
        .and_then(|t| {
            t.strip_prefix("Bearer ")
                .or_else(|| t.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|t| t.starts_with(nucleo_navegadores::chrome::PREFIXO_TOKEN_CHROME))
        .ok_or_else(|| nao_autenticado("Token da extensão ausente ou inválido."))?
        .to_owned();
    let sessao = nucleo
        .chrome
        .autenticar_extensao(&token)
        .await
        .map_err(|r| mapear_erro_auth_extensao(r, "autenticar_extensao"))?;
    conferir_conta_extensao(srv, &sessao.email).await?;
    Ok(Extensao {
        token,
        sessao,
        nucleo,
    })
}

/// Conta dona da sessão da extensão: existe, `ativa` e `completo`; senão `401`.
async fn conferir_conta_extensao(srv: &Srv, email: &str) -> Result<(), ErroApi> {
    let conta: Option<(String, String)> =
        sqlx::query_as("SELECT escopo_acesso, estado FROM auth_contas WHERE email = ?1")
            .bind(email)
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .map_err(|e| {
                util::registrar(&format!("c7_extensao: consultar conta: {e}"));
                ErroApi::novo(
                    503,
                    "servidor.indisponivel",
                    "Serviço temporariamente ocupado ao validar a conta. Tente novamente.",
                    true,
                )
            })?;
    match conta {
        Some((escopo, estado)) if escopo == "completo" && estado == "ativa" => Ok(()),
        _ => Err(nao_autenticado(
            "Conta da extensão inativa ou sem acesso completo.",
        )),
    }
}

fn dominio(srv: &Srv) -> Result<&Arc<NucleoDominio>, ErroApi> {
    srv.nucleo().ok_or_else(indisponivel)
}

// ------------------------------------------------------------ utilitários

type Res = Result<Response, ErroApi>;

fn agora_s() -> i64 {
    agora_ms() / 1000
}

fn indisponivel() -> ErroApi {
    ErroApi::novo(
        503,
        "servidor.indisponivel",
        "Domínio do núcleo indisponível.",
        true,
    )
}

fn nao_autenticado(m: &str) -> ErroApi {
    ErroApi::novo(401, "acesso.nao_autenticado", m, false)
}

fn campo_invalido(m: &str) -> ErroApi {
    ErroApi::novo(400, "contrato.campo_invalido", m, false)
}

fn grande_demais(m: &str) -> ErroApi {
    ErroApi::novo(413, "pedido.grande_demais", m, false)
}

fn sessao_revogada() -> ErroApi {
    ErroApi::novo(
        409,
        ERRO_SESSAO_REVOGADA,
        "Sessão da extensão revogada de forma irreversível. Gere um novo código de pareamento.",
        false,
    )
}

/// Erro do `ServicoChrome`/`ServicoNuvem` (`Recusa`) para S-44: a revogação ganha o código
/// estável do caderno; o resto como `recusa_para_erro` (5xx com mensagem genérica).
fn mapear_erro_auth_extensao(r: Recusa, etapa: &str) -> ErroApi {
    if r.status == 401 {
        return nao_autenticado("Sessão da extensão inválida ou revogada.");
    }
    if r.status >= 500 {
        util::registrar(&format!(
            "c7_extensao: {etapa} indisponivel ({}): {}",
            r.status, r.mensagem
        ));
        return ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Serviço temporariamente ocupado na conexão da extensão. Tente novamente.",
            true,
        );
    }
    recusa_para_erro(r)
}

fn er(r: Recusa) -> ErroApi {
    if r.status == 409 && r.mensagem.starts_with(ERRO_SESSAO_REVOGADA) {
        return sessao_revogada();
    }
    if r.status == 503 && r.mensagem.starts_with(ERRO_EXTENSAO_OFFLINE) {
        return ErroApi::novo(503, ERRO_EXTENSAO_OFFLINE, &r.mensagem, true);
    }
    recusa_para_erro(r)
}

fn resposta(status: StatusCode, corpo: Value) -> Response {
    let mut r = (status, axum::Json(corpo)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Corpo vazio ou `{}` (rotas sem campos).
fn exigir_corpo_vazio(corpo: &Bytes) -> Result<(), ErroApi> {
    let m: Map<String, Value> = json_corpo_mudo(corpo)?;
    if m.is_empty() {
        Ok(())
    } else {
        Err(campo_invalido("Esta rota não aceita campos no corpo."))
    }
}

/// Id numérico de caminho (`chrome_sessoes.id`, `chrome_comandos.id`, `nuvem_*.id`).
fn id_numerico(s: &str, campo: &str) -> Result<i64, ErroApi> {
    let t = s.trim();
    if t.is_empty() || t.len() > 19 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(campo_invalido(&format!("{campo} inválido.")));
    }
    t.parse::<i64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| campo_invalido(&format!("{campo} inválido.")))
}

/// Texto de consulta opcional, aparado, com teto e alfabeto restrito (slug, versão).
fn texto_consulta(v: Option<&str>, campo: &str, max: usize) -> Result<Option<String>, ErroApi> {
    match v.map(str::trim) {
        None | Some("") => Ok(None),
        Some(t)
            if t.len() <= max
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) =>
        {
            Ok(Some(t.to_owned()))
        }
        Some(_) => Err(campo_invalido(&format!("{campo} inválido."))),
    }
}

fn tamanho_json(v: &Value) -> usize {
    serde_json::to_vec(v).map(|b| b.len()).unwrap_or(usize::MAX)
}

/// Estado de `chrome_sessoes` da sessão **da própria pessoa** (`None` para inexistente e alheia:
/// o mesmo `404`, sem dizer qual).
async fn estado_sessao_dono(srv: &Srv, id: i64, email: &str) -> Result<Option<String>, ErroApi> {
    sqlx::query_scalar("SELECT estado FROM chrome_sessoes WHERE id = ?1 AND email = ?2")
        .bind(id)
        .bind(email)
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("c7_extensao: consultar sessão: {e}")))
}

fn sessao_nao_encontrada() -> ErroApi {
    ErroApi::nao_encontrado("Sessão da extensão não encontrada.")
}

// ------------------------------------------------------------ visões (sem segredo)

/// Sessão da extensão para a tela: nunca `token_hash` nem `token_dica`.
fn ver_sessao(
    s: &SessaoChromePublica,
    ext: Option<&LinhaChromeSessaoExtV3>,
    muse_detectado: bool,
    online: bool,
    poll_ativo: bool,
) -> Value {
    json!({
        "id": s.id,
        "slug": s.slug,
        "nome": s.nome,
        "versao": s.versao,
        "navegador": s.navegador,
        "modo": s.modo,
        "estado": s.estado,
        "online": online,
        "poll_ativo": poll_ativo,
        "abas_total": s.abas_total,
        "aba_ativa_titulo": s.aba_ativa_titulo,
        "aba_ativa_url": s.aba_ativa_url,
        "muse_detectado": muse_detectado,
        "ajuda_motivo": s.ajuda_motivo,
        "ajuda_conversa_id": s.ajuda_conversa_id,
        "ajuda_em": s.ajuda_em,
        "total_acoes": s.total_acoes,
        "total_erros": s.total_erros,
        "ultimo_visto_em": s.ultimo_visto_em,
        "criado_em": s.criado_em,
        "atualizado_em": s.atualizado_em,
        "allowlist_transfer": ext.map(|e| e.allowlist_transfer.clone()).unwrap_or_default(),
        "perguntar_dominio_novo": ext.is_none_or(|e| e.perguntar_dominio_novo),
    })
}

/// Chave de nuvem sem `segredo`, `impressao` nem `fim`.
fn ver_chave_nuvem(c: &ChaveNuvemPublica) -> Value {
    json!({
        "id": c.id,
        "provedor": c.provedor,
        "apelido": c.apelido,
        "projeto": c.projeto,
        "concorrencia": c.concorrencia,
        "saldo": c.saldo,
        "estado": c.estado,
        "erro": c.erro,
        "pausada_ate": c.pausada_ate,
        "motivo_pausa": c.motivo_pausa,
        "usos": c.usos,
        "usada_em": c.usada_em,
        "conferida_em": c.conferida_em,
        "criado_em": c.criado_em,
        "atualizado_em": c.atualizado_em,
    })
}

/// Sessão de nuvem sem `externo_id` (id do provedor) nem `resultado` (dado de página externa).
fn ver_sessao_nuvem(s: &SessaoNuvemPublica) -> Value {
    json!({
        "id": s.id,
        "funcionario_id": s.funcionario_id,
        "conversa_id": s.conversa_id,
        "provedor": s.provedor,
        "tipo": s.tipo,
        "site": s.site,
        "estado": s.estado,
        "custo": s.custo,
        "vence_em": s.vence_em,
        "ajuda_motivo": s.ajuda_motivo,
        "ajuda_em": s.ajuda_em,
        "criado_em": s.criado_em,
        "atualizado_em": s.atualizado_em,
        "encerrada_em": s.encerrada_em,
    })
}

fn ver_execucao_obscura(e: &LinhaObscuraExecucaoLog) -> Value {
    json!({
        "id": e.id,
        "host_alvo": e.host_alvo,
        "acao": e.acao,
        "duracao_ms": e.duracao_ms,
        "rss_pico_kib": e.rss_pico_kib,
        "bloqueado_ssrf": e.bloqueado_ssrf,
        "em": e.em,
    })
}

/// Operação do ajudante WARP sem `desafio_n3_hash`.
fn ver_operacao_warp(o: &LinhaOperacaoAjudanteWarp) -> Value {
    json!({
        "id_operacao": o.id_operacao,
        "acao": o.acao,
        "origem_autorizacao": o.origem_autorizacao,
        "solicitante_pessoa": o.solicitante_pessoa,
        "estado": o.estado,
        "resumo_sanitizado": o.resumo_sanitizado,
        "criado_em": o.criado_em,
        "concluido_em": o.concluido_em,
    })
}

// ------------------------------------------------------------ extensão: tela da pessoa

#[derive(Deserialize)]
struct QueryDisponibilidade {
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    janela_s: Option<String>,
    #[serde(default)]
    versao_min: Option<String>,
}

/// `GET …/extensao/disponibilidade`: gate C7-24 da própria pessoa (sem URL de aba nem segredo).
async fn disponibilidade(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Query(f): Query<QueryDisponibilidade>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    let slug = texto_consulta(f.slug.as_deref(), "slug", 64)?;
    let versao_min = texto_consulta(f.versao_min.as_deref(), "versao_min", 32)?;
    let janela_s = match f.janela_s.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(t) => Some(
            t.parse::<u64>()
                .map_err(|_| campo_invalido("janela_s inválida."))?,
        ),
    };
    let r = q
        .nucleo
        .chrome
        .disponibilidade(q.email(), slug.as_deref(), janela_s, versao_min.as_deref())
        .await
        .map_err(er)?;
    let corpo = serde_json::to_value(&r)
        .map_err(|e| ErroApi::interno(&format!("c7_extensao: disponibilidade: {e}")))?;
    Ok(resposta(StatusCode::OK, corpo))
}

/// `GET …/extensao/pacote.zip`: o `.zip` da pasta fixa da extensão (configuração do
/// `ServicoChrome`), nunca caminho vindo do pedido. Sem pasta configurada: `404`.
async fn pacote_zip(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    let chrome = Arc::clone(&q.nucleo.chrome);
    let pacote = tokio::task::spawn_blocking(move || chrome.pacote_extensao())
        .await
        .map_err(|e| ErroApi::interno(&format!("c7_extensao: empacotar: {e}")))?
        .map_err(er)?;
    // A versão já vem saneada do `manifest.json`; o nome é remontado aqui só com ela.
    let versao_ok = !pacote.versao.is_empty()
        && pacote.versao.len() <= 32
        && pacote
            .versao
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !versao_ok {
        return Err(ErroApi::interno("c7_extensao: versão do pacote inválida"));
    }
    let disposicao = HeaderValue::from_str(&format!(
        "attachment; filename=\"orquestrador-chrome-v{}.zip\"",
        pacote.versao
    ))
    .map_err(|_| ErroApi::interno("c7_extensao: Content-Disposition"))?;
    let mut r = (StatusCode::OK, Body::from(pacote.bytes)).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    h.insert(header::CONTENT_DISPOSITION, disposicao);
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

/// `GET …/extensao/sessoes`: sessões da própria pessoa com os metadados v0.3.
async fn listar_sessoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    let sessoes = q
        .nucleo
        .chrome
        .listar_sessoes(&q.pessoa_agenda())
        .await
        .map_err(er)?;
    let ext = q
        .rep()
        .listar_chrome_ext_v3_pessoa(q.pessoa(), &q.a7)
        .await
        .map_err(e7)?;
    let lista: Vec<Value> = sessoes
        .iter()
        .map(|s| {
            let muse = q
                .nucleo
                .chrome
                .muse_detectado_sessao(s.id, &s.aba_ativa_url);
            let online = q.nucleo.chrome.sessao_online(s);
            let poll_ativo = q.nucleo.chrome.sessao_poll_ativo(s.id);
            ver_sessao(
                s,
                ext.iter().find(|e| e.sessao_id == s.id),
                muse,
                online,
                poll_ativo,
            )
        })
        .collect();
    Ok(resposta(StatusCode::OK, json!({ "sessoes": lista })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAlterarSessao {
    #[serde(default)]
    estado: Option<String>,
    #[serde(default)]
    modo: Option<Value>,
    #[serde(default)]
    allowlist_transfer: Option<Vec<String>>,
    #[serde(default)]
    perguntar_dominio_novo: Option<bool>,
}

/// Teto de domínios em `allowlist_transfer` (o C7 normaliza cada um para `eTLD+1`).
const MAX_ALLOWLIST: usize = 64;

/// `PATCH …/extensao/sessoes/{id}`: `estado` (`ativo`/`pausado`), `modo` (`todas`, `grupo` ou
/// `aprovar`, R2 da Z10 por `ServicoChrome::mudar_modo_sessao`), `allowlist_transfer` e
/// `perguntar_dominio_novo`. Revogada → `409 extensao.sessao_revogada`; alheia ou inexistente → `404`.
async fn alterar_sessao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let id = id_numerico(&id, "id")?;
    let c: CorpoAlterarSessao = json_corpo_mudo(&corpo)?;
    if c.estado.is_none()
        && c.modo.is_none()
        && c.allowlist_transfer.is_none()
        && c.perguntar_dominio_novo.is_none()
    {
        return Err(campo_invalido("Nada a alterar."));
    }
    let estado = match c.estado.as_deref().map(str::trim) {
        None => None,
        Some(e @ ("ativo" | "pausado")) => Some(e.to_owned()),
        Some("revogado") => {
            return Err(campo_invalido(
                "Para revogar, use POST …/sessoes/{id}/revogar.",
            ));
        }
        Some(_) => return Err(campo_invalido("estado inválido (ativo ou pausado).")),
    };
    let modo = match c.modo.as_ref() {
        None => None,
        Some(Value::String(m))
            if matches!(m.trim(), "acesso_total" | "todas" | "grupo" | "aprovar") =>
        {
            Some(m.trim().to_owned())
        }
        Some(_) => {
            return Err(campo_invalido(
                "modo inválido (acesso_total, todas, grupo ou aprovar).",
            ));
        }
    };
    if let Some(l) = c.allowlist_transfer.as_ref()
        && (l.len() > MAX_ALLOWLIST || l.iter().any(|d| d.is_empty() || d.len() > 253))
    {
        return Err(campo_invalido("allowlist_transfer inválida."));
    }
    match estado_sessao_dono(&srv, id, q.email()).await? {
        None => return Err(sessao_nao_encontrada()),
        Some(e) if e == "revogado" => return Err(sessao_revogada()),
        Some(_) => {}
    }
    let pa = q.pessoa_agenda();
    if let Some(e) = estado.as_deref() {
        q.nucleo
            .chrome
            .mudar_estado_sessao(&pa, id, e)
            .await
            .map_err(er)?;
    }
    if let Some(m) = modo.as_deref() {
        q.nucleo
            .chrome
            .mudar_modo_sessao(&pa, id, m)
            .await
            .map_err(er)?;
    }
    if c.allowlist_transfer.is_some() || c.perguntar_dominio_novo.is_some() {
        let atual = match q.rep().obter_chrome_ext_v3(id, &q.a7).await {
            Ok(x) => Some(x),
            Err(e) if e.status == 404 => None,
            Err(e) => return Err(e7(e)),
        };
        let entrada = EntradaChromeExtV3 {
            sessao_id: id,
            allowlist_transfer: c.allowlist_transfer.unwrap_or_else(|| {
                atual
                    .as_ref()
                    .map(|a| a.allowlist_transfer.clone())
                    .unwrap_or_default()
            }),
            perguntar_dominio_novo: c
                .perguntar_dominio_novo
                .unwrap_or_else(|| atual.as_ref().is_none_or(|a| a.perguntar_dominio_novo)),
        };
        q.rep()
            .vincular_ou_atualizar_chrome_ext_v3(&entrada, &q.a7, agora_s())
            .await
            .map_err(e7)?;
        q.nucleo.chrome.notificar_config_sessao(id);
    }
    let sessoes = q.nucleo.chrome.listar_sessoes(&pa).await.map_err(er)?;
    let s = sessoes
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(sessao_nao_encontrada)?;
    let ext = match q.rep().obter_chrome_ext_v3(id, &q.a7).await {
        Ok(x) => Some(x),
        Err(e) if e.status == 404 => None,
        Err(e) => return Err(e7(e)),
    };
    let muse = q
        .nucleo
        .chrome
        .muse_detectado_sessao(s.id, &s.aba_ativa_url);
    let online = q.nucleo.chrome.sessao_online(s);
    let poll_ativo = q.nucleo.chrome.sessao_poll_ativo(s.id);
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "sessao": ver_sessao(s, ext.as_ref(), muse, online, poll_ativo) }),
    ))
}

/// `POST …/extensao/sessoes/{id}/revogar` (`Idempotency-Key` obrigatória, corpo vazio):
/// revogação irreversível pelo `ServicoChrome` (troca o resumo do token, arquiva o slug, acorda o
/// poll pendente e cancela os comandos em voo). Já revogada → `200` com `"repetido": true`.
async fn revogar_sessao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _chave = exigir_chave_idempotencia(&cab)?;
    let id = id_numerico(&id, "id")?;
    exigir_corpo_vazio(&corpo)?;
    match estado_sessao_dono(&srv, id, q.email()).await? {
        None => return Err(sessao_nao_encontrada()),
        Some(e) if e == "revogado" => {
            return Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "repetido": true, "id": id, "estado": "revogado" }),
            ));
        }
        Some(_) => {}
    }
    match q
        .nucleo
        .chrome
        .mudar_estado_sessao(&q.pessoa_agenda(), id, "revogado")
        .await
    {
        Ok(s) => Ok(resposta(
            StatusCode::OK,
            json!({ "ok": true, "id": s.id, "estado": s.estado }),
        )),
        // Corrida com outra revogação: o resultado é o mesmo.
        Err(r) if r.status == 409 && r.mensagem.starts_with(ERRO_SESSAO_REVOGADA) => Ok(resposta(
            StatusCode::OK,
            json!({ "ok": true, "repetido": true, "id": id, "estado": "revogado" }),
        )),
        Err(r) => Err(er(r)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoComando {
    acao: String,
    #[serde(default)]
    parametros: Option<Value>,
    #[serde(default)]
    sessao: Option<String>,
    #[serde(default)]
    contexto: Option<String>,
    /// Conversa a que o comando pertence (M10 da Z10): só uma conversa da própria pessoa.
    #[serde(default)]
    conversa_id: Option<i64>,
}

/// `POST …/extensao/comandos`: a pessoa despacha uma das ações de `ACOES_CHROME` para a própria
/// extensão e espera a resposta (prazo do `ServicoChrome`). `cookies` sai só com metadados;
/// ações com dado externo voltam só cercadas em `<resultado-do-chrome>`. O caminho do print no
/// disco não volta (só `tem_print`).
async fn despachar_comando(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let c: CorpoComando = json_corpo_mudo(&corpo)?;
    let acao = c.acao.trim();
    if !ACOES_CHROME.contains(&acao) {
        return Err(campo_invalido("acao inválida."));
    }
    let parametros = c.parametros.unwrap_or_else(|| Value::Object(Map::new()));
    if !parametros.is_object() {
        return Err(campo_invalido("parametros deve ser um objeto."));
    }
    if tamanho_json(&parametros) > srv.cfg.cadernos.c7_extensao.dados_max_bytes {
        return Err(grande_demais("parametros acima do limite."));
    }
    let contexto = c.contexto.as_deref().map(str::trim).unwrap_or("");
    if contexto.chars().count() > 2_000 {
        return Err(campo_invalido("contexto acima de 2000 caracteres."));
    }
    let sessao = match c.sessao.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(t) if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) => {
            let id = id_numerico(t, "sessao")?;
            if estado_sessao_dono(&srv, id, q.email()).await?.is_none() {
                return Err(sessao_nao_encontrada());
            }
            Some(id.to_string())
        }
        Some(t) => texto_consulta(Some(t), "sessao", 64)?,
    };
    // M10 (Z10): `conversa_id` só de conversa da própria pessoa; alheia e inexistente dão o
    // mesmo `404` (sem oráculo de existência).
    if let Some(cid) = c.conversa_id
        && (cid <= 0 || !conversa_e_da_pessoa(&srv, cid, q.email()).await?)
    {
        return Err(ErroApi::nao_encontrado("Conversa não encontrada."));
    }
    let r = if acao == "preencher_cofre" {
        let obj = parametros
            .as_object()
            .ok_or_else(|| campo_invalido("parametros deve ser um objeto."))?;
        if obj.contains_key("valor_cofre")
            || obj.contains_key("campos_cofre")
            || obj.contains_key("usuario_cofre")
            || obj.contains_key("totp_cofre")
            || obj.contains_key("valor")
            || obj.contains_key("senha")
        {
            return Err(campo_invalido(
                "Não informe credenciais diretamente: informe apenas o nome da chave em \"chave\".",
            ));
        }
        let chave_nome = obj
            .get("chave")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| campo_invalido("Informe \"chave\" para preencher_cofre."))?;
        let origem_hint = obj
            .get("origem")
            .or_else(|| obj.get("url"))
            .and_then(Value::as_str);
        let campo = obj.get("campo").and_then(Value::as_str);
        let seletor_usuario = obj
            .get("seletor_usuario")
            .or_else(|| obj.get("selector_usuario"))
            .and_then(Value::as_str);
        let seletor = obj
            .get("seletor")
            .or_else(|| obj.get("selector"))
            .and_then(Value::as_str);
        let tab_id = obj
            .get("tabId")
            .or_else(|| obj.get("tab_id"))
            .and_then(Value::as_i64);
        let enviar = obj.get("enviar").and_then(Value::as_bool).unwrap_or(false);
        let pessoa_con = nucleo_conectores::conectores::PessoaConector {
            email: q.email().to_owned(),
            nome: q.pessoa().to_owned(),
            via: "tela".to_owned(),
        };
        let conv_con = nucleo_conectores::conectores::ConversaConector {
            id: c.conversa_id.unwrap_or(0),
            email: q.email().to_owned(),
            funcionario_id: None,
            agente: "tela".to_owned(),
            sessao: None,
            cwd: String::new(),
        };
        let (nome_ok, campos_sec, alvos) = q
            .nucleo
            .conectores
            .abrir_login_para_navegador(&pessoa_con, &conv_con, chave_nome, origem_hint, campo)
            .await
            .map_err(er)?;
        q.nucleo
            .chrome
            .chamar_preencher_cofre_campos(
                &q.pessoa_agenda(),
                sessao.as_deref(),
                c.conversa_id,
                (!contexto.is_empty()).then_some(contexto),
                &nome_ok,
                campos_sec,
                campo,
                alvos,
                seletor_usuario,
                seletor,
                tab_id,
                enviar,
            )
            .await
            .map_err(er)?
    } else {
        q.nucleo
            .chrome
            .chamar_acao(
                &q.pessoa_agenda(),
                acao,
                parametros,
                sessao.as_deref(),
                c.conversa_id,
                (!contexto.is_empty()).then_some(contexto),
            )
            .await
            .map_err(er)?
    };
    let externo = ACOES_COM_DADO_EXTERNO.contains(&acao);
    let mut v = json!({
        "ok": r.ok,
        "comando_id": r.comando_id,
        "tem_print": r.print_caminho.is_some(),
        "erro": r.erro,
    });
    if externo {
        v["texto_cercado"] = Value::from(r.texto_cercado);
    } else {
        v["dados"] = r.dados;
    }
    Ok(resposta(StatusCode::OK, v))
}

/// A conversa `id` é da pessoa de `email`? (Mesma consulta do `ValidadorConversaSql` do MCP.)
async fn conversa_e_da_pessoa(srv: &Srv, id: i64, email: &str) -> Result<bool, ErroApi> {
    let achou: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM conversas WHERE id = ?1 AND email = ?2 LIMIT 1")
            .bind(id)
            .bind(email)
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("c7_extensao: consultar conversa: {e}")))?;
    Ok(achou.is_some())
}

// ------------------------------------------------------------ pareamento

/// Novo segredo criptográfico de 256 bits (`CPC-<43 base64url>`).
fn gerar_codigo() -> Result<String, ErroApi> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| ErroApi::interno("c7_extensao: aleatório do sistema"))?;
    Ok(format!("CPC-{}", util::b64(&b)))
}

/// Normaliza segredo novo (`CPC-<43 chars base64url>`, preservando a caixa do payload) ou
/// código legado (`CHR-XXXX-XXXX` em maiúsculas).
fn normalizar_codigo(cru: &str) -> Option<String> {
    let t = cru.trim();
    if t.len() == 47 && t.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("CPC-")) {
        let corpo = &t[4..];
        let ok = corpo
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'));
        return ok.then(|| format!("CPC-{corpo}"));
    }
    let upper = t.to_ascii_uppercase();
    let b = upper.as_bytes();
    let ok_legado = b.len() == 13
        && upper.starts_with("CHR-")
        && b[8] == b'-'
        && b.iter()
            .enumerate()
            .filter(|(i, _)| !matches!(*i, 0..=3 | 8))
            .all(|(_, c)| c.is_ascii_uppercase() || c.is_ascii_digit());
    ok_legado.then_some(upper)
}

fn normalizar_origem_http_chrome(cru: &str) -> Option<String> {
    let limpo = cru.trim();
    if limpo.is_empty() || limpo.len() > 512 || limpo.chars().any(char::is_control) {
        return None;
    }
    let u: Uri = limpo.parse().ok()?;
    let esquema = u.scheme_str()?;
    let auth = u.authority()?;
    if auth.as_str().contains('@') || auth.as_str().contains(char::is_whitespace) {
        return None;
    }
    if u.query().is_some() || !matches!(u.path(), "" | "/") {
        return None;
    }
    let host = auth.host();
    if host.is_empty() {
        return None;
    }
    match esquema {
        "https" => Some(format!("https://{auth}")),
        "http" if host == "127.0.0.1" => Some(format!("http://{auth}")),
        _ => None,
    }
}

fn normalizar_host_para_origem(cru: &str) -> Option<String> {
    let h = cru.trim();
    if h.is_empty()
        || h.len() > 255
        || h.contains('@')
        || h.contains('/')
        || h.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    if h == "127.0.0.1" || h.starts_with("127.0.0.1:") {
        return normalizar_origem_http_chrome(&format!("http://{h}"));
    }
    if h.contains('.') {
        return normalizar_origem_http_chrome(&format!("https://{h}"));
    }
    None
}

async fn resolver_url_servidor_chrome(srv: &Srv, cab: &HeaderMap) -> Option<String> {
    if let Some(origem) = crate::c4_ponte::origem_portal_atual(srv).await
        && let Some(norm) = normalizar_origem_http_chrome(&origem)
    {
        return Some(norm);
    }
    if let Some(origem) = cab
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .and_then(normalizar_origem_http_chrome)
    {
        return Some(origem);
    }
    cab.get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(normalizar_host_para_origem)
}

/// Resumo guardado na coluna `codigo` (o código em claro nunca vai ao banco).
fn resumo_codigo(codigo: &str) -> String {
    util::sha256_hex(format!("c7_extensao\0pareamento\0{codigo}").as_bytes())
}

/// Marcador da `Idempotency-Key` de `pareamentos` (linha já usada: nunca consumível).
fn marcador_idempotencia(pessoa: &str, chave: &str) -> String {
    let mut h = util::sha256_hex(format!("c7_extensao\0pareamentos\0{pessoa}\0{chave}").as_bytes());
    h.truncate(32);
    format!("idem:{h}")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPareamento {
    #[serde(default)]
    nome_sugerido: Option<String>,
    #[serde(default)]
    sessao_id: Option<i64>,
}

/// `POST …/extensao/pareamentos` (`Idempotency-Key` obrigatória): gera segredo de 256 bits (`CPC-...`),
/// convite criptográfico assinado com a chave Ed25519 do servidor (`corppane-chrome:1...`) e link
/// completo (`link_conexao`). Válido por `ttl_pareamento_s`, guardado no banco só por resumo SHA-256.
/// Com `sessao_id`, reconecta essa sessão (alheia/inexistente → `404`, revogada → `409`).
/// O segredo aparece **só** nesta resposta: repetição da mesma chave devolve `200` com
/// `"repetido": true` e `codigo`/`convite`/`link_conexao` nulos.
async fn criar_pareamento(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let c: CorpoPareamento = json_corpo_mudo(&corpo)?;
    let nome = c.nome_sugerido.as_deref().map(str::trim).unwrap_or("");
    if nome.chars().count() > 80 || nome.chars().any(char::is_control) {
        return Err(campo_invalido(
            "nome_sugerido inválido (até 80 caracteres).",
        ));
    }
    if let Some(sid) = c.sessao_id {
        if sid <= 0 {
            return Err(campo_invalido("sessao_id inválido."));
        }
        match estado_sessao_dono(&srv, sid, q.email()).await? {
            None => return Err(sessao_nao_encontrada()),
            Some(e) if e == "revogado" => return Err(sessao_revogada()),
            Some(_) => {}
        }
    }
    let ttl_ms = i64::from(srv.cfg.cadernos.c7_extensao.ttl_pareamento_s).saturating_mul(1000);
    let agora = agora_ms();
    let expira_em = agora.saturating_add(ttl_ms);
    let marcador = marcador_idempotencia(q.pessoa(), &chave);
    let resumo_corpo = format!(
        "sha256:{}",
        util::sha256_hex(
            format!(
                "{}\0{nome}",
                c.sessao_id.map(|s| s.to_string()).unwrap_or_default()
            )
            .as_bytes()
        )
    );
    let url_servidor = resolver_url_servidor_chrome(&srv, &cab).await;
    let chave_servidor = util::b64(&srv.chave.publica());
    let codigo = gerar_codigo()?;
    let resumo = resumo_codigo(&codigo);

    let pool = srv.banco.pool_nucleo();
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| ErroApi::interno(&format!("c7_extensao: abrir transação: {e}")))?;
    // Marcador: `usado_em` preenchido, então o CAS do `parear` nunca o consome.
    let novo = sqlx::query(
        "INSERT INTO chrome_pareamentos \
            (codigo, email, nome_sugerido, expira_em, usado_em, sessao_id, criado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?5) \
         ON CONFLICT(codigo) DO NOTHING",
    )
    .bind(&marcador)
    .bind(q.email())
    .bind(&resumo_corpo)
    .bind(expira_em)
    .bind(agora)
    .bind(c.sessao_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&format!("c7_extensao: marcar idempotência: {e}")))?
    .rows_affected()
        == 1;
    if !novo {
        let anterior: Option<(String, i64)> = sqlx::query_as(
            "SELECT nome_sugerido, expira_em FROM chrome_pareamentos \
              WHERE codigo = ?1 AND email = ?2",
        )
        .bind(&marcador)
        .bind(q.email())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ErroApi::interno(&format!("c7_extensao: ler idempotência: {e}")))?;
        drop(tx);
        return match anterior {
            Some((r, exp)) if r == resumo_corpo => Ok(resposta(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "repetido": true,
                    "codigo": Value::Null,
                    "convite": Value::Null,
                    "link_conexao": Value::Null,
                    "url_servidor": url_servidor,
                    "chave_servidor": chave_servidor,
                    "expira_em": exp,
                    "sessao_id": c.sessao_id,
                }),
            )),
            _ => Err(conflito_idempotencia()),
        };
    }
    sqlx::query(
        "INSERT INTO chrome_pareamentos \
            (codigo, email, nome_sugerido, expira_em, usado_em, sessao_id, criado_em) \
         VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6)",
    )
    .bind(&resumo)
    .bind(q.email())
    .bind(nome)
    .bind(expira_em)
    .bind(c.sessao_id)
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| ErroApi::interno(&format!("c7_extensao: gravar pareamento: {e}")))?;
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&format!("c7_extensao: confirmar pareamento: {e}")))?;

    let (convite, link_conexao) = if let Some(ref u) = url_servidor {
        let (conv, link) = crate::convite::formatar_chrome(
            u,
            &codigo,
            &srv.chave,
            expira_em,
            (!nome.is_empty()).then_some(nome),
            c.sessao_id,
        )
        .map_err(|_| ErroApi::interno("c7_extensao: formatar convite"))?;
        (Some(conv), Some(link))
    } else {
        (None, None)
    };

    Ok(resposta(
        StatusCode::CREATED,
        json!({
            "ok": true,
            "codigo": codigo,
            "convite": convite,
            "link_conexao": link_conexao,
            "url_servidor": url_servidor,
            "chave_servidor": chave_servidor,
            "expira_em": expira_em,
            "sessao_id": c.sessao_id,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoParear {
    codigo: String,
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    versao: Option<String>,
    #[serde(default)]
    navegador: Option<String>,
    #[serde(default)]
    nonce_extensao: Option<String>,
}

fn muitas_tentativas(espera_s: u64) -> ErroApi {
    muitos_em(
        "Muitas tentativas de pareamento. Aguarde um minuto.",
        espera_s,
    )
}

/// Conta um pedido de `parear` nos tetos `C01` (F1/F5 da Z10): primeiro o balde do IP do cliente
/// (`IpCliente`, chave `/32` ou `/64`, mapa anônimo da `Taxa`), depois o global (chave fixa, mapa
/// por pessoa). Recusado pelo balde do IP, o pedido nem chega ao global: um IP sozinho não trava
/// o pareamento de todo mundo. Conta todo pedido, não só a falha: a `Taxa` não tem "espiar sem
/// contar", e contar só a falha deixaria tentativas ilimitadas antes da primeira recusa.
fn contar_parear(srv: &Srv, ip: std::net::IpAddr) -> Result<(), ErroApi> {
    srv.taxa
        .contar_anonimo(&chave_ip(ip), TIPO_TAXA_PAREAR, TETO_PAREAR_IP_MIN)
        .map_err(muitas_tentativas)?;
    srv.taxa
        .contar_com_espera(
            CHAVE_PAREAR_GLOBAL,
            TIPO_TAXA_PAREAR,
            TETO_PAREAR_GLOBAL_MIN,
        )
        .map_err(muitas_tentativas)
}

/// `POST …/extensao/parear` (público, teto por IP e global): troca o código de uso único por
/// `{ sessao, token, reutilizou }`. Código errado, vencido ou já usado → `401`.
///
/// R1 (Z10): consumido o código por CAS, a sessão é criada ou reaproveitada por
/// `ServicoChrome::concluir_pareamento_por_dono`, sem código intermediário em
/// `chrome_pareamentos` (o efêmero da I-2n saiu).
async fn parear(
    State(srv): State<Arc<Srv>>,
    Extension(IpCliente(ip)): Extension<IpCliente>,
    uri: Uri,
    corpo: Bytes,
) -> Res {
    if crate::autenticacao::parametro_proibido(uri.query()) {
        return Err(nao_autenticado(crate::autenticacao::TOKEN_NA_URL));
    }
    let nucleo = dominio(&srv)?;
    contar_parear(&srv, ip)?;
    let agora = agora_ms();
    let c: CorpoParear = match json_corpo_mudo(&corpo) {
        Ok(c) => c,
        Err(_) => return Err(nao_autenticado("Código de pareamento inválido.")),
    };
    let curto = |v: &Option<String>, max: usize| {
        v.as_deref()
            .map(str::trim)
            .is_none_or(|t| t.chars().count() <= max && !t.chars().any(char::is_control))
    };
    if !curto(&c.nome, 80) || !curto(&c.versao, 32) || !curto(&c.navegador, 64) {
        return Err(campo_invalido("nome, versao ou navegador inválido."));
    }
    let nonce_extensao = match c.nonce_extensao.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(n)
            if (16..=64).contains(&n.len())
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) =>
        {
            Some(n.to_owned())
        }
        Some(_) => return Err(campo_invalido("nonce_extensao inválido.")),
    };
    let Some(codigo) = normalizar_codigo(&c.codigo) else {
        return Err(nao_autenticado("Código de pareamento inválido."));
    };
    let resumo = resumo_codigo(&codigo);

    // CAS: só um pedido consome o código válido; o resumo devolvido é conferido em tempo constante.
    let consumido: Option<(String, String, String, Option<i64>)> = sqlx::query_as(
        "UPDATE chrome_pareamentos SET usado_em = ?1 \
          WHERE codigo = ?2 AND usado_em IS NULL AND expira_em >= ?1 \
         RETURNING codigo, email, nome_sugerido, sessao_id",
    )
    .bind(agora)
    .bind(&resumo)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("c7_extensao: consumir código: {e}")))?;
    let Some((guardado, email, nome_sugerido, sessao_id)) = consumido else {
        return Err(nao_autenticado(
            "Código de pareamento inválido, expirado ou já usado.",
        ));
    };
    if guardado.as_bytes().ct_eq(resumo.as_bytes()).unwrap_u8() != 1 {
        return Err(nao_autenticado("Código de pareamento inválido."));
    }
    conferir_conta_extensao(&srv, &email).await?;

    // Nome preferido: o que a pessoa sugeriu ao gerar o código; senão o que a extensão mandou.
    let nome_extensao = c.nome.as_deref().map(str::trim).unwrap_or("");
    let nome = [nome_sugerido.trim(), nome_extensao]
        .into_iter()
        .find(|n| !n.is_empty());
    let r = nucleo
        .chrome
        .concluir_pareamento_por_dono(
            &ip.to_string(),
            &email,
            nome,
            sessao_id,
            c.versao.as_deref().map(str::trim),
            c.navegador.as_deref().map(str::trim),
        )
        .await
        .map_err(er)?;
    let chave_servidor = util::b64(&srv.chave.publica());
    let prova_servidor = nonce_extensao.as_deref().map(|nonce| {
        crate::convite::assinar_prova_parear_chrome(&srv.chave, &codigo, nonce, r.token.as_str())
    });
    Ok(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "sessao": ver_sessao(
                &r.sessao,
                None,
                nucleo.chrome.muse_detectado_sessao(r.sessao.id, &r.sessao.aba_ativa_url),
                nucleo.chrome.sessao_online(&r.sessao),
                nucleo.chrome.sessao_poll_ativo(r.sessao.id),
            ),
            "token": r.token.as_str(),
            "reutilizou": r.reutilizou,
            "chave_servidor": chave_servidor,
            "prova_servidor": prova_servidor,
        }),
    ))
}

// ------------------------------------------------------------ extensão: rotas do token

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPoll {
    #[serde(default)]
    versao: Option<String>,
    #[serde(default)]
    navegador: Option<String>,
    #[serde(default, alias = "abasTotal")]
    abas_total: Option<i64>,
    #[serde(default, alias = "abaAtivaTitulo")]
    aba_ativa_titulo: Option<String>,
    #[serde(default, alias = "abaAtivaUrl")]
    aba_ativa_url: Option<String>,
    #[serde(default, alias = "museDetectado")]
    muse_detectado: Option<bool>,
    #[serde(default, alias = "esperaMs")]
    espera_ms: Option<u64>,
    #[serde(default, alias = "ajudaLimpaEm")]
    ajuda_limpa_em: Option<i64>,
}

/// `POST …/extensao/poll` (público, `Bearer orqchrome:`): long-poll C06. Espera limitada a
/// `poll_espera_max_ms` (piso de 50 ms), no máximo `polls_por_sessao` conexões por sessão e `polls_por_pessoa` por titular.
async fn poll(State(srv): State<Arc<Srv>>, uri: Uri, cab: HeaderMap, corpo: Bytes) -> Res {
    let x = extensao(&srv, &uri, &cab).await?;
    let c: CorpoPoll = json_corpo_mudo(&corpo)?;
    let curto = |v: &Option<String>, max: usize| v.as_deref().is_none_or(|t| t.len() <= max);
    if !curto(&c.versao, 32)
        || !curto(&c.navegador, 64)
        || !curto(&c.aba_ativa_titulo, 1_024)
        || !curto(&c.aba_ativa_url, 4_096)
        || c.abas_total.is_some_and(|n| !(0..=10_000).contains(&n))
    {
        return Err(campo_invalido("Pulso da extensão inválido."));
    }
    if let Some(limpa_em) = c.ajuda_limpa_em
        && limpa_em > 0
    {
        let _ = x
            .nucleo
            .chrome
            .confirmar_ajuda_pronta_pela_extensao(x.sessao.id, limpa_em)
            .await;
    }
    let cfg = &srv.cfg.cadernos.c7_extensao;
    let espera = c
        .espera_ms
        .unwrap_or(cfg.poll_espera_max_ms)
        .clamp(50, cfg.poll_espera_max_ms);
    let _lugar = reservar_poll(x.nucleo, x.sessao.id, &x.sessao.email, cfg)?;
    let pulso = PulsoExtensao {
        versao: c.versao,
        navegador: c.navegador,
        abas_total: c.abas_total,
        aba_ativa_titulo: c.aba_ativa_titulo,
        aba_ativa_url: c.aba_ativa_url,
        muse_detectado: c.muse_detectado,
        espera_ms: Some(espera),
    };
    let r = x
        .nucleo
        .chrome
        .esperar_long_poll(&x.token, pulso)
        .await
        .map_err(|r| mapear_erro_auth_extensao(r, "esperar_long_poll"))?;
    let comandos: Vec<Value> = r
        .comandos
        .iter()
        .map(|k| {
            json!({
                "id": k.id,
                "acao": k.acao,
                "parametros": k.parametros,
                "contexto": k.contexto,
                "prazo_restante_ms": k.prazo_restante_ms,
            })
        })
        .collect();
    let estado_srv: Option<(String, Option<String>, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT modo, ajuda_motivo, ajuda_tab_id, ajuda_em FROM chrome_sessoes WHERE id = ?1",
    )
    .bind(x.sessao.id)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .ok()
    .flatten();
    let (modo_atual, ajuda_json) = match estado_srv {
        Some((modo, Some(motivo), tab_id, em)) if !motivo.trim().is_empty() => (
            modo,
            json!({
                "motivo": motivo,
                "tab_id": tab_id,
                "em": em,
            }),
        ),
        Some((modo, _, _, _)) => (modo, Value::Null),
        None => (x.sessao.modo.clone(), Value::Null),
    };
    let ext_cfg: Option<(String, i64)> = sqlx::query_as(
        "SELECT allowlist_transfer_json, perguntar_dominio_novo \
         FROM chrome_sessoes_ext_v3 WHERE sessao_id = ?1",
    )
    .bind(x.sessao.id)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .ok()
    .flatten();
    let (allowlist_transfer, perguntar_dominio_novo) = match ext_cfg {
        Some((json_txt, perg)) => {
            let lista: Vec<String> = serde_json::from_str(&json_txt).unwrap_or_default();
            (lista, perg != 0)
        }
        None => (Vec::new(), true),
    };
    let config_atualizado_em = x.nucleo.chrome.config_atualizada_em_sessao(x.sessao.id);
    Ok(resposta(
        StatusCode::OK,
        json!({
            "comandos": comandos,
            "substituido": r.substituido,
            "versao_disponivel": r.versao_disponivel,
            "atualizar": r.atualizar,
            "ajuda": ajuda_json,
            "config_servidor": {
                "modo": modo_atual,
                "perguntar_dominio_novo": perguntar_dominio_novo,
                "allowlist_transfer": allowlist_transfer,
                "atualizado_em": config_atualizado_em,
            },
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoResposta {
    ok: bool,
    #[serde(default)]
    dados: Option<Value>,
    #[serde(default)]
    erro: Option<String>,
    #[serde(default, alias = "imagemBase64")]
    imagem_base64: Option<String>,
}

/// `POST …/extensao/comandos/{id}/responder` (público, `Bearer orqchrome:`): conclui por CAS um
/// comando **da própria sessão** (inexistente e alheio: o mesmo `404`; repetido ou vencido:
/// `409`). Corpo até `resposta_max_bytes`, `dados` até `dados_max_bytes`, print ≤ 4 MiB.
/// Nada do corpo vai para o registro.
async fn responder_comando(
    State(srv): State<Arc<Srv>>,
    Path(id): Path<String>,
    uri: Uri,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let x = extensao(&srv, &uri, &cab).await?;
    let id = id_numerico(&id, "id")?;
    if let Some(limpa_em) = c.ajuda_limpa_em
        && limpa_em > 0
    {
        let _ = x
            .nucleo
            .chrome
            .confirmar_ajuda_pronta_pela_extensao(x.sessao.id, limpa_em)
            .await;
    }
    let cfg = &srv.cfg.cadernos.c7_extensao;
    if corpo.len() > cfg.resposta_max_bytes {
        return Err(grande_demais("Resposta do comando acima do limite."));
    }
    let c: CorpoResposta = json_corpo_mudo(&corpo)?;
    drop(corpo);
    let dados = c.dados.unwrap_or(Value::Null);
    if tamanho_json(&dados) > cfg.dados_max_bytes {
        return Err(grande_demais("dados acima do limite."));
    }
    if c.erro.as_deref().is_some_and(|e| e.len() > 4_096) {
        return Err(campo_invalido("erro acima de 4096 bytes."));
    }
    x.nucleo
        .chrome
        .responder_comando(
            &x.token,
            id,
            RespostaComandoEntrada {
                ok: c.ok,
                dados,
                erro: c.erro,
                imagem_base64: c.imagem_base64,
            },
        )
        .await
        .map_err(|r| match r.status {
            401 => nao_autenticado("Sessão da extensão inválida ou revogada."),
            404 => ErroApi::nao_encontrado("Comando não encontrado."),
            _ => er(r),
        })?;
    Ok(resposta(StatusCode::OK, json!({ "ok": true, "id": id })))
}

fn slug_funcionario_valido(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// `POST …/extensao/caixa` (público, `Bearer orqchrome:`):
/// - `modo = "enviar"`: cria item real na Caixa (`itens` do Orquestrador), respeitando
///   `funcionario_slug` (ou roteamento automático), gravando até 4 prints recortados/da aba como
///   anexos reais em `uploads_sessoes`/`midias_objetos` (`anexos_ids`) e acordando o despachante.
/// - `modo = "rascunho"` (ou omitido, compatível com v0.4.x): grava rascunho de uso único em
///   `chrome_rascunhos` (preservando `@funcionario_slug` no texto) e devolve `rascunho_url`.
async fn caixa(State(srv): State<Arc<Srv>>, uri: Uri, cab: HeaderMap, corpo: Bytes) -> Res {
    use nucleo_agenda::agendados::PessoaAgenda;
    use nucleo_navegadores::chrome::{decodificar_imagem, montar_bloco_contexto_aba};
    use nucleo_regras::regras::EntradaCriarItem;
    use sqlx::Row;

    let x = extensao(&srv, &uri, &cab).await?;
    let c: Map<String, Value> = json_corpo_mudo(&corpo)?;
    drop(corpo);
    let texto = |k: &str| c.get(k).and_then(Value::as_str).map(str::to_owned);
    let pedido_raw = texto("pedido").unwrap_or_default();
    if pedido_raw.trim().is_empty() || pedido_raw.trim().chars().count() > 8_000 {
        return Err(campo_invalido(
            "Escreva o pedido para enviar ao chat (1 a 8000 caracteres).",
        ));
    }
    let modo = texto("modo")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !modo.is_empty() && modo != "rascunho" && modo != "enviar" {
        return Err(campo_invalido(
            "Campo modo inválido (use 'enviar' ou 'rascunho').",
        ));
    }
    let funcionario_slug = texto("funcionario_slug")
        .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if modo == "enviar" {
        let sessao = &x.sessao;
        let pool = srv.banco.pool_nucleo();
        let contas = sqlx::query(
            "SELECT pessoa, nome, email, coalesce(area_ativa_id, '') AS area_ativa_id                FROM auth_contas               WHERE lower(email) = lower(?1) AND estado = 'ativa'               LIMIT 2",
        )
        .bind(sessao.email.trim())
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("c7_extensao: resolver conta: {e}")))?;
        if contas.len() != 1 {
            return Err(ErroApi::proibido(
                "O e-mail desta sessão do Chrome não corresponde a uma conta ativa: nada foi enviado.",
            ));
        }
        let pessoa: String = contas[0].try_get("pessoa").unwrap_or_default();
        let nome_pessoa: String = contas[0].try_get("nome").unwrap_or_default();
        let email_conta: String = contas[0].try_get("email").unwrap_or_default();
        let area_ativa_conta: String = contas[0].try_get("area_ativa_id").unwrap_or_default();

        // Resolve área: explícita (se enviada e existente), senão area_ativa_id da conta, senão 'trabalho'.
        let area_pedida = texto("area")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let area_candidata = area_pedida
            .or_else(|| (!area_ativa_conta.trim().is_empty()).then_some(area_ativa_conta))
            .unwrap_or_else(|| "trabalho".to_owned());
        let area_id: String = sqlx::query_scalar("SELECT id FROM areas WHERE id = ?1 LIMIT 1")
            .bind(&area_candidata)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| "trabalho".to_owned());

        // Resolve destinatário da equipe (opcional).
        let funcionario_id: Option<i64> = if let Some(ref slug) = funcionario_slug {
            if !slug_funcionario_valido(slug) {
                return Err(campo_invalido("Identificador do destinatário inválido."));
            }
            sqlx::query_scalar(
                "SELECT id FROM funcionarios WHERE lower(slug) = lower(?1) AND ativo = 1 LIMIT 1",
            )
            .bind(slug)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&format!("c7_extensao: buscar funcionario: {e}")))?
        } else {
            None
        };

        // Decodifica e salva prints (até 4 imagens, teto total 4 MiB decodificados).
        let mut entradas_img: Vec<(String, String)> = Vec::new();
        if let Some(arr) = c.get("imagens").and_then(Value::as_array) {
            if arr.len() > 4 {
                return Err(campo_invalido("No máximo 4 prints por envio."));
            }
            for (idx, item) in arr.iter().enumerate() {
                let (b64, nome) = match item {
                    Value::String(s) => (s.trim().to_owned(), format!("citacao-{}.png", idx + 1)),
                    Value::Object(m) => {
                        let b = m
                            .get("base64")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_owned();
                        let n = m
                            .get("nome")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_owned();
                        (b, n)
                    }
                    _ => continue,
                };
                if !b64.is_empty() {
                    entradas_img.push((b64, nome));
                }
            }
        }
        if entradas_img.is_empty()
            && let Some(b64) = texto("imagem_base64")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        {
            entradas_img.push((b64, "captura-aba.png".to_owned()));
        }

        let mut decodificadas = Vec::with_capacity(entradas_img.len());
        let mut total_bytes: usize = 0;
        for (idx, (b64, nome_sug)) in entradas_img.iter().enumerate() {
            let img = decodificar_imagem(b64).map_err(er)?;
            total_bytes = total_bytes.saturating_add(img.bytes.len());
            if total_bytes > 4 * 1024 * 1024 {
                return Err(ErroApi::novo(
                    413,
                    "extensao.prints_grandes",
                    "A soma dos prints excede o limite máximo de 4 MiB.",
                    false,
                ));
            }
            let nome_arq = if nome_sug.is_empty() {
                format!("citacao-{}.{}", idx + 1, img.ext)
            } else {
                nome_sug.clone()
            };
            decodificadas.push((nome_arq, img));
        }

        let mut anexos_ids: Vec<String> = Vec::with_capacity(decodificadas.len());
        let mut anexos_meta: Vec<Value> = Vec::with_capacity(decodificadas.len());
        for (nome_arq, img) in decodificadas {
            let (aid, meta) = crate::c5_conteudo::gravar_anexo_imagem_direto(
                &srv,
                &pessoa,
                &nome_arq,
                img.mime,
                &img.bytes,
            )
            .await?;
            anexos_ids.push(aid);
            anexos_meta.push(meta);
        }

        let bloco_contexto = montar_bloco_contexto_aba(
            &texto("titulo").unwrap_or_default(),
            &texto("url").unwrap_or_default(),
            texto("selecao").as_deref(),
            texto("texto_pagina").as_deref(),
        );
        let texto_final = if bloco_contexto.trim().is_empty() {
            pedido_raw.trim().to_owned()
        } else {
            format!("{}\n\n{}", pedido_raw.trim(), bloco_contexto)
        };
        if texto_final.chars().count() > 28_000 {
            return Err(ErroApi::novo(
                413,
                "extensao.pedido_muito_grande",
                "O pedido com as citações passou do limite de 28.000 caracteres. Encurte o pedido ou remova alguma citação.",
                false,
            ));
        }

        let pessoa_ag = PessoaAgenda {
            email: email_conta.clone(),
            nome: if nome_pessoa.trim().is_empty() {
                pessoa.clone()
            } else {
                nome_pessoa
            },
            via: "servidor".to_owned(),
            usuario: pessoa.clone(),
            eh_ponte: false,
        };
        let ent = EntradaCriarItem {
            texto: texto_final,
            modelo_tarefa: None,
            esforco_tarefa: None,
            conversa: None,
            funcionario_id,
            startup_id: None,
            forcar_modelo: false,
            nova_conversa: false,
            area: Some(area_id.clone()),
            origem: Some("extensao_chrome".to_owned()),
            autoridade: Some("pessoa".to_owned()),
            anexos_ids: anexos_ids.clone(),
            anexos_meta,
            no_id: None,
            pasta: None,
            conta_id: None,
            modo: None,
            origem_entrada: Some("compartilhar".to_owned()),
            auxiliado_por_ditado: None,
            contexto_tela: None,
        };
        let regras = x
            .nucleo
            .regras_vivas()
            .await
            .map_err(recusa_para_erro)?;
        let roteador_vivo = x.nucleo.roteador_vivo();
        let res = regras
            .criar_item(&pessoa_ag, &ent, roteador_vivo, agora_ms())
            .await
            .map_err(recusa_para_erro)?;
        let (item_estado, item_conversa_id) = match regras.um_item(&email_conta, res.id).await {
            Ok(it) => (it.estado, it.conversa_id),
            Err(_) => ("pendente".to_owned(), None),
        };
        x.nucleo.emitir_aviso_orq(
            "item.criado",
            &res.area,
            Some(email_conta),
            json!({ "item_id": res.id, "estado": item_estado }),
        );
        x.nucleo.cutucar_caixa();

        let caixa_url = crate::c4_ponte::origem_portal_atual(&srv)
            .await
            .map(|o| format!("{}/caixa", o.trim_end_matches('/')));
        let anexos_salvos = anexos_ids.len();
        return Ok(resposta(
            StatusCode::OK,
            json!({
                "ok": true,
                "destino": "caixa",
                "item_id": res.id,
                "area": res.area,
                "estado": item_estado,
                "conversa_id": item_conversa_id.unwrap_or(0),
                "anexos_salvos": anexos_salvos,
                "print_incluido": anexos_salvos > 0,
                "caixa_url": caixa_url,
            }),
        ));
    }

    // Modo rascunho (ou omitido): preserva @funcionario_slug no início do pedido quando escolhido.
    let mut pedido_rascunho = pedido_raw;
    if let Some(ref slug) = funcionario_slug
        && slug_funcionario_valido(slug)
    {
        let pref = format!("@{slug}");
        let ja_tem = pedido_rascunho
            .trim_start()
            .to_ascii_lowercase()
            .starts_with(&pref);
        if !ja_tem {
            let candidato = format!("{pref} {}", pedido_rascunho.trim());
            if candidato.chars().count() <= 8_000 {
                pedido_rascunho = candidato;
            }
        }
    }
    let entrada = EntradaCaixaChrome {
        origem_portal: crate::c4_ponte::origem_portal_atual(&srv).await,
        pedido: pedido_rascunho,
        titulo: texto("titulo").unwrap_or_default(),
        url: texto("url").unwrap_or_default(),
        selecao: texto("selecao"),
        texto_pagina: texto("texto_pagina"),
        imagem_base64: None,
        funcionario_slug,
    };
    let r = x
        .nucleo
        .chrome
        .enviar_para_caixa(&x.token, entrada)
        .await
        .map_err(|r| match r.status {
            401 => nao_autenticado("Sessão da extensão inválida ou revogada."),
            503 if r.mensagem == MSG_RASCUNHO_SEM_PORTAL => ErroApi::novo(
                503,
                "hospedagem.dominio_portal_ausente",
                MSG_RASCUNHO_SEM_PORTAL,
                false,
            ),
            503 if r.mensagem == MSG_CAIXA_SEM_DESTINO => ErroApi::novo(
                503,
                "extensao.caixa_sem_destino",
                MSG_CAIXA_SEM_DESTINO,
                false,
            ),
            _ => er(r),
        })?;
    let destino = if r.rascunho_url.is_some() {
        "rascunho"
    } else {
        "conversa"
    };
    Ok(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "destino": destino,
            "conversa_id": r.conversa_id,
            "rascunho_url": r.rascunho_url,
            "print_incluido": false,
        }),
    ))
}

/// `GET …/extensao/equipe` (público, `Bearer orqchrome:`): especialistas ativos para o seletor
/// da aba Caixa no Side Panel da extensão.
async fn listar_equipe(State(srv): State<Arc<Srv>>, uri: Uri, cab: HeaderMap) -> Res {
    use sqlx::Row;
    let _x = extensao(&srv, &uri, &cab).await?;
    let linhas = sqlx::query(
        "SELECT id, slug, nome, papel FROM funcionarios WHERE ativo = 1 ORDER BY nome ASC, slug ASC LIMIT 200",
    )
    .fetch_all(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("c7_extensao: listar equipe: {e}")))?;
    let funcionarios: Vec<Value> = linhas
        .iter()
        .map(|l| {
            json!({
                "id": l.try_get::<i64, _>("id").unwrap_or_default(),
                "slug": l.try_get::<String, _>("slug").unwrap_or_default(),
                "nome": l.try_get::<String, _>("nome").unwrap_or_default(),
                "papel": l.try_get::<String, _>("papel").unwrap_or_default(),
            })
        })
        .collect();
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "funcionarios": funcionarios }),
    ))
}

// ------------------------------------------------------------ Obscura

/// `GET …/navegadores/obscura/estado`: tetos do motor e execuções recentes da própria pessoa.
/// Versão e SHA-256 do binário e instâncias vivas dependem do daemon (`null` até a I-2·Z).
async fn obscura_estado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    let execucoes = q
        .rep()
        .listar_execucoes_obscura(q.pessoa(), 20, &q.a7)
        .await
        .map_err(e7)?;
    Ok(resposta(
        StatusCode::OK,
        json!({
            "daemon_ligado": false,
            "binario": { "versao": Value::Null, "sha256_conferido": Value::Null },
            "instancias_ativas": Value::Null,
            "max_instancias": OBSCURA_MAX_INSTANCIAS,
            "teto_ram_mib": OBSCURA_MEMORY_MAX_MIB,
            "rede_privada_bloqueada": true,
            "execucoes": execucoes.iter().map(ver_execucao_obscura).collect::<Vec<_>>(),
        }),
    ))
}

// ------------------------------------------------------------ nuvem

/// `GET …/nuvem/chaves`: administrador; nunca segredo, impressão nem fim da chave.
async fn listar_chaves_nuvem(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    q.exigir_admin()?;
    let chaves = q.nucleo.nuvem.listar_chaves().await.map_err(er)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "chaves": chaves.iter().map(ver_chave_nuvem).collect::<Vec<_>>() }),
    ))
}

/// Código da ação de Nível 3 de `POST …/nuvem/chaves` (`auth_desafios.acao_codigo`).
pub const ACAO_N3_NUVEM_CHAVE_CRIAR: &str = "c7.nuvem.chave_criar";
/// Código da ação de Nível 3 de `DELETE …/nuvem/chaves/{id}`.
pub const ACAO_N3_NUVEM_CHAVE_APAGAR: &str = "c7.nuvem.chave_apagar";

/// Corpo JSON como objeto, com o `desafio_id` à parte (convenção do C3, `c3_pessoas.rs`).
fn objeto_com_desafio(corpo: &Bytes) -> Result<(Option<String>, Map<String, Value>), ErroApi> {
    let mut m: Map<String, Value> = json_corpo_mudo(corpo)?;
    let desafio = match m.remove("desafio_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err(campo_invalido("desafio_id deve ser texto.")),
    };
    Ok((desafio, m))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoChaveNuvem {
    provedor: ProvedorNuvem,
    segredo: String,
    #[serde(default)]
    apelido: Option<String>,
}

/// `POST …/nuvem/chaves` (`Idempotency-Key` obrigatória): administrador + pessoa + aparelho
/// admin + Nível 3 (`CM-27`). O `alvo` do desafio é `{ provedor, apelido }` (o corpo sem
/// `desafio_id` e **sem** `segredo`: o segredo não entra no hash do desafio). O resumo da
/// idempotência é o HMAC do servidor (`resumo_corpo_idempotencia`), nunca `sha256` do corpo.
/// A prova é exigida dentro da idempotência: a repetição da mesma chave devolve a resposta
/// guardada sem pedir outra prova. `201 { chave }` sem segredo, impressão nem fim.
async fn criar_chave_nuvem(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    q.exigir_admin_aparelho()?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let (desafio_id, m) = objeto_com_desafio(&corpo)?;
    let CorpoChaveNuvem {
        provedor,
        segredo,
        apelido,
    } = serde_json::from_value(Value::Object(m))
        .map_err(|_| campo_invalido("Corpo fora do contrato (provedor, segredo, apelido)."))?;
    let segredo = Zeroizing::new(segredo);
    let apelido = apelido.as_deref().map(str::trim).unwrap_or("").to_owned();
    if apelido.chars().count() > 80 || apelido.chars().any(char::is_control) {
        return Err(campo_invalido("apelido inválido (até 80 caracteres)."));
    }
    let alvo = json!({ "provedor": provedor.as_str(), "apelido": apelido });
    let resumo = resumo_corpo_idempotencia(&srv, &corpo)?;
    let pa = q.pessoa_agenda();
    let (nucleo, ator) = (q.nucleo, &q.ator);
    let (srv_ref, cred_ref) = (&*srv, &cred);
    com_idempotencia(
        &srv,
        q.pessoa(),
        "POST",
        "/api/v1/conexoes/navegadores/nuvem/chaves",
        &chave,
        &resumo,
        || async move {
            exigir_nivel3(
                srv_ref,
                nucleo,
                ator,
                cred_ref,
                ACAO_N3_NUVEM_CHAVE_CRIAR,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let nova = nucleo
                .nuvem
                .adicionar_chave(
                    &pa,
                    EntradaAdicionarChave {
                        provedor,
                        segredo,
                        apelido,
                    },
                )
                .await
                .map_err(er)?;
            Ok::<Response, ErroApi>(resposta(
                StatusCode::CREATED,
                json!({ "ok": true, "chave": ver_chave_nuvem(&nova) }),
            ))
        },
    )
    .await
}

/// `DELETE …/nuvem/chaves/{id}`: administrador + pessoa + aparelho admin + Nível 3. Corpo
/// opcional `{ desafio_id }`; o `alvo` do desafio é `{ id }` (o parâmetro do caminho, em texto).
/// `Idempotency-Key` opcional: com ela, a repetição devolve a resposta guardada. Só quem
/// cadastrou apaga (`403`); chave com sessão viva → `409`; inexistente → `404`.
async fn apagar_chave_nuvem(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    q.exigir_admin_aparelho()?;
    let id = id_numerico(&id, "id")?;
    let (desafio_id, resto) = objeto_com_desafio(&corpo)?;
    if !resto.is_empty() {
        return Err(campo_invalido("Esta rota só aceita desafio_id no corpo."));
    }
    let chave = chave_idempotencia(&cab)?;
    let alvo = json!({ "id": id.to_string() });
    let pa = q.pessoa_agenda();
    let (nucleo, ator) = (q.nucleo, &q.ator);
    let (srv_ref, cred_ref) = (&*srv, &cred);
    let efeito = || async move {
        exigir_nivel3(
            srv_ref,
            nucleo,
            ator,
            cred_ref,
            ACAO_N3_NUVEM_CHAVE_APAGAR,
            &alvo,
            desafio_id.as_deref(),
        )
        .await?;
        nucleo.nuvem.apagar_chave(&pa, id).await.map_err(er)?;
        Ok::<Response, ErroApi>(resposta(StatusCode::OK, json!({ "ok": true, "id": id })))
    };
    match chave {
        Some(k) => {
            let rota = format!("/api/v1/conexoes/navegadores/nuvem/chaves/{id}");
            // Sem segredo no corpo (só `desafio_id`): `sha256` basta; o POST usa HMAC por ter `segredo`.
            let resumo = util::sha256_hex(&corpo);
            com_idempotencia(&srv, q.pessoa(), "DELETE", &rota, &k, &resumo, efeito).await
        }
        None => efeito().await,
    }
}

/// `GET …/nuvem/sessoes`: sessões de nuvem da própria pessoa (até 100, mais novas primeiro).
async fn listar_sessoes_nuvem(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    let t = q
        .nucleo
        .nuvem
        .estado_tela(&q.pessoa_agenda())
        .await
        .map_err(er)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "sessoes": t.sessoes.iter().map(ver_sessao_nuvem).collect::<Vec<_>>() }),
    ))
}

/// `POST …/nuvem/sessoes` (`Idempotency-Key` obrigatória): abre sessão no provedor externo e a
/// visualização ao vivo; confere pessoa, conta e chave e para em `501` (ponte da I-2·Z).
async fn abrir_sessao_nuvem(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let _q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let _chave = exigir_chave_idempotencia(&cab)?;
    let _: Map<String, Value> = json_corpo_mudo(&corpo)?;
    Err(erro_nao_ligado())
}

/// `DELETE …/nuvem/sessoes/{id}`: encerra a sessão de nuvem **da própria pessoa** (alheia ou
/// inexistente → `404`). Já encerrada → `200` igual (o `ServicoNuvem` devolve como está).
async fn fechar_sessao_nuvem(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    Path(id): Path<String>,
    cab: HeaderMap,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    let id = id_numerico(&id, "id")?;
    let dono: Option<i64> =
        sqlx::query_scalar("SELECT id FROM nuvem_sessoes WHERE id = ?1 AND email = ?2")
            .bind(id)
            .bind(q.email())
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("c7_extensao: consultar sessão: {e}")))?;
    if dono.is_none() {
        return Err(ErroApi::nao_encontrado("Sessão de nuvem não encontrada."));
    }
    let s = q
        .nucleo
        .nuvem
        .fechar_sessao(&q.pessoa_agenda(), id)
        .await
        .map_err(er)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "sessao": ver_sessao_nuvem(&s) }),
    ))
}

// ------------------------------------------------------------ WARP

/// `GET …/proxy/warp/estado`: administrador vê a configuração inteira (IPs completos), as últimas
/// sondas, as operações do ajudante e o próximo recadastro permitido; membro vê só
/// `{ habilitado, estado, latencia_ms, ultima_sonda_em }`; `so_apps` → `403`.
async fn warp_estado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Res {
    let q = quem(&srv, &ident, &cred).await?;
    if !q.admin() {
        let r = q.rep().obter_resumo_warp_membro(&q.a7).await.map_err(e7)?;
        let corpo = serde_json::to_value(&r)
            .map_err(|e| ErroApi::interno(&format!("c7_extensao: resumo warp: {e}")))?;
        return Ok(resposta(StatusCode::OK, corpo));
    }
    let cfg = match q.rep().obter_config_warp_admin(&q.a7).await {
        Ok(c) => c,
        Err(e) if e.status == 404 => q.rep().garantir_config_warp(agora_s()).await.map_err(e7)?,
        Err(e) => return Err(e7(e)),
    };
    let sondas = q.rep().listar_sondas_warp_hist(20).await.map_err(e7)?;
    let ops = q
        .rep()
        .listar_operacoes_ajudante_warp(10, &q.a7)
        .await
        .map_err(e7)?;
    let proximo_recadastro = cfg
        .ultimo_recadastro_em
        .map(|t| t.saturating_add(WARP_COOLDOWN_RECADASTRO_S));
    let config = serde_json::to_value(&cfg)
        .map_err(|e| ErroApi::interno(&format!("c7_extensao: config warp: {e}")))?;
    let sondas = serde_json::to_value(&sondas)
        .map_err(|e| ErroApi::interno(&format!("c7_extensao: sondas warp: {e}")))?;
    Ok(resposta(
        StatusCode::OK,
        json!({
            "config": config,
            "sondas": sondas,
            "operacoes": ops.iter().map(ver_operacao_warp).collect::<Vec<_>>(),
            "proximo_recadastro_em": proximo_recadastro,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConfigWarp {
    habilitado: bool,
    bind_host: String,
    bind_porta: u16,
    url_sonda: String,
    intervalo_sonda_s: u32,
    #[serde(default)]
    etag_base: Option<String>,
}

/// Operações do ajudante WARP (Z13a): o Nível 3 já casa com o repositório
/// (`registrar_operacao_ajudante_warp_com_prova`), mas registrar a operação só grava uma intenção
/// `pendente` em `proxy_warp_ajudante_ops` (e mexe nos cooldowns de reinício e recadastro) para um
/// `ajudante` que ainda não existe: ninguém a executaria nem a concluiria. A rota confere tudo o
/// que é barato e para em `501` **antes** de pedir a prova (nenhuma confirmação é queimada).
fn warp_sem_ajudante(acao: &str) -> ErroApi {
    erro_nao_ligado().com_detalhes(json!({
        "motivo": "c7.ajudante_warp_ausente",
        "acao": acao,
    }))
}

/// `PUT …/proxy/warp/config` (Z13a): administrador + pessoa + aparelho admin + Nível 3 +
/// `Idempotency-Key` obrigatória. Antes da prova (não a gastam): corpo, configuração
/// (`0.0.0.0` → `400 proxy.bind_nao_loopback`) e `etag_base` contra a atual (`409
/// navegador.conflito_versao`). O `alvo` do desafio (ação `c7.warp.atualizar_config`) é
/// `{ config: { habilitado, bind_host, bind_porta, url_sonda, intervalo_sonda_s }, etag_base }`
/// (`etag_base` `null` se não vier). Grava por `atualizar_config_warp_com_prova` (o C7 confere
/// e queima o desafio no `auth_desafios` e refaz o CAS da etag na transação). `200 { ok, config }`.
async fn warp_config(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    q.exigir_admin_aparelho()?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let (desafio_id, m) = objeto_com_desafio(&corpo)?;
    let c: CorpoConfigWarp = serde_json::from_value(Value::Object(m)).map_err(|_| {
        campo_invalido(
            "Corpo fora do contrato (habilitado, bind_host, bind_porta, url_sonda, \
             intervalo_sonda_s, etag_base).",
        )
    })?;
    if c.etag_base.as_deref().is_some_and(|e| e.len() > 128) {
        return Err(campo_invalido("etag_base inválida."));
    }
    let cfg = ConfigWarp {
        habilitado: c.habilitado,
        bind_host: c.bind_host,
        bind_porta: c.bind_porta,
        url_sonda: c.url_sonda,
        intervalo_sonda_s: c.intervalo_sonda_s,
    };
    validar_config_warp(&cfg).map_err(e7)?;
    let etag_base = c.etag_base;
    let alvo = json!({
        "config": {
            "habilitado": cfg.habilitado,
            "bind_host": cfg.bind_host,
            "bind_porta": cfg.bind_porta,
            "url_sonda": cfg.url_sonda,
            "intervalo_sonda_s": cfg.intervalo_sonda_s,
        },
        "etag_base": &etag_base,
    });
    // A configuração não tem segredo: `sha256` do corpo basta.
    let resumo = util::sha256_hex(&corpo);
    let (q_r, srv_r, cred_r) = (&q, &*srv, &cred);
    com_idempotencia(
        &srv,
        q.pessoa(),
        "PUT",
        "/api/v1/conexoes/proxy/warp/config",
        &chave,
        &resumo,
        || async move {
            if let Some(esperada) = etag_base.as_deref() {
                let atual = match q_r.rep().obter_config_warp_admin(&q_r.a7).await {
                    Ok(cfg) => cfg.etag,
                    Err(e) if e.status == 404 => String::new(),
                    Err(e) => return Err(e7(e)),
                };
                if !bool::from(atual.as_bytes().ct_eq(esperada.as_bytes())) {
                    return Err(ErroApi::novo(
                        409,
                        ERRO_CONFLITO_ETAG,
                        "A configuração do WARP mudou desde a leitura; leia de novo antes de mudar.",
                        false,
                    ));
                }
            }
            let prova = exigir_nivel3(
                srv_r,
                q_r.nucleo,
                &q_r.ator,
                cred_r,
                ACAO_N3_WARP_ATUALIZAR_CONFIG,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let entrada = EntradaAtualizarConfigWarp {
                etag_base,
                desafio_n3_id: prova.desafio_id.clone(),
                config: cfg,
            };
            let prova = ProvaNivel3C7 {
                desafio_id: prova.desafio_id,
                acao_hash: prova.acao_hash,
            };
            let linha = q_r
                .rep()
                .atualizar_config_warp_com_prova(&entrada, &q_r.a7, &prova, agora_s())
                .await
                .map_err(e7)?;
            // O C7 grava a auditoria no outbox e drena; o dreno central pega o que sobrar.
            crate::i2_manutencao::cutucar_dreno(srv_r);
            let config = serde_json::to_value(&linha)
                .map_err(|e| ErroApi::interno(&format!("c7_extensao: config warp: {e}")))?;
            Ok::<Response, ErroApi>(resposta(
                StatusCode::OK,
                json!({ "ok": true, "config": config }),
            ))
        },
    )
    .await
}

/// `POST …/proxy/warp/testar`: administrador + pessoa. Executa sonda real via SOCKS5h
/// loopback configurado (`127.0.0.1:<porta>`), retornando `200` com `{ ok, conectado, ... }`.
async fn warp_testar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let q = quem_mutacao(&srv, &ident, &cred, &cab).await?;
    q.exigir_admin()?;
    exigir_corpo_vazio(&corpo)?;
    let cfg = match q.rep().obter_config_warp_admin(&q.a7).await {
        Ok(c) => c,
        Err(e) if e.status == 404 => q.rep().garantir_config_warp(agora_s()).await.map_err(e7)?,
        Err(e) => return Err(e7(e)),
    };
    let res =
        crate::proxies_rotas::sondar_socks5h_local(&cfg.bind_host, cfg.bind_porta, &cfg.url_sonda)
            .await;
    Ok(resposta(StatusCode::OK, res))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpWarp {
    Iniciar,
    Parar,
    Reiniciar,
    Recadastrar,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoOpWarp {
    #[serde(default)]
    forcar_admin: bool,
}

/// Operações do ajudante WARP: administrador + pessoa + aparelho admin + `Idempotency-Key`;
/// `recadastrar` dentro de 6 h do último → `429 proxy.cooldown_recadastro` (salvo
/// `forcar_admin`). Nunca executa nada: para em `501 c7.ajudante_warp_ausente` sem gravar
/// intenção e antes da prova (ver [`warp_sem_ajudante`]).
async fn operar_warp(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
    op: OpWarp,
) -> Res {
    let q = quem_mutacao(srv, ident, cred, cab).await?;
    q.exigir_admin_aparelho()?;
    let _chave = exigir_chave_idempotencia(cab)?;
    let c: CorpoOpWarp = json_corpo_mudo(corpo)?;
    if c.forcar_admin && op != OpWarp::Recadastrar {
        return Err(campo_invalido("forcar_admin só vale em recadastrar."));
    }
    if op == OpWarp::Recadastrar && !c.forcar_admin {
        let cfg = q.rep().obter_config_warp_admin(&q.a7).await;
        let ultimo = match cfg {
            Ok(c) => c.ultimo_recadastro_em,
            Err(e) if e.status == 404 => None,
            Err(e) => return Err(e7(e)),
        };
        if let Some(t) = ultimo {
            let falta = t
                .saturating_add(WARP_COOLDOWN_RECADASTRO_S)
                .saturating_sub(agora_s());
            if falta > 0 {
                return Err(ErroApi::novo(
                    429,
                    ERRO_PROXY_COOLDOWN_RECADASTRO,
                    "Recadastro do WARP feito há menos de 6 h.",
                    true,
                )
                .com_detalhes(json!({ "retry_after_s": falta })));
            }
        }
    }
    Err(warp_sem_ajudante(ACAO_N3_WARP_AJUDANTE_OP))
}

async fn warp_iniciar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    operar_warp(&srv, &ident, &cred, &cab, &corpo, OpWarp::Iniciar).await
}

async fn warp_parar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    operar_warp(&srv, &ident, &cred, &cab, &corpo, OpWarp::Parar).await
}

async fn warp_reiniciar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    operar_warp(&srv, &ident, &cred, &cab, &corpo, OpWarp::Reiniciar).await
}

async fn warp_recadastrar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    operar_warp(&srv, &ident, &cred, &cab, &corpo, OpWarp::Recadastrar).await
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn erro_interno_sqlite_em_auth_extensao_vira_503_e_nunca_401() {
        let ocupado = mapear_erro_auth_extensao(
            Recusa::erro_interno("Falha ao autenticar sessão Chrome: database is locked"),
            "autenticar_extensao",
        );
        assert_eq!(ocupado.status, 503);
        assert_eq!(ocupado.codigo, "servidor.indisponivel");
        assert!(ocupado.pode_repetir);

        let rev = mapear_erro_auth_extensao(
            Recusa::nao_autenticado("Sessão da extensão inválida ou revogada."),
            "autenticar_extensao",
        );
        assert_eq!(rev.status, 401);
        assert_eq!(rev.codigo, "acesso.nao_autenticado");
        assert!(!rev.pode_repetir);

        let offline = er(Recusa::indisponivel(format!(
            "{ERRO_EXTENSAO_OFFLINE}: Extensão Chrome \"Chroem\" sem conexão ativa."
        )));
        assert_eq!(offline.status, 503);
        assert_eq!(offline.codigo, ERRO_EXTENSAO_OFFLINE);
        assert!(offline.pode_repetir);
    }
}
