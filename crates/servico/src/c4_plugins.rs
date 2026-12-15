//! F1 da frente de plugins: plugins feitos pela pessoa ou pelo agente dela.
//!
//! Domínio puro em `nucleo_subir::c4::plugins` (manifesto, pacote, concessões, CSP); banco na
//! migração `098-plugins.sql`; aqui ficam as rotas, a leitura confinada da pasta, o estágio e a
//! cópia instalada no disco do servidor e a ponte.
//!
//! ## Como um plugin chega
//!
//! 1. O agente da pessoa (ou ela) escreve a pasta do plugin na área, com `nucleo-plugin.json`.
//!    Nenhuma ferramenta de agente instala, concede ou liga: as três rotas de mudança exigem
//!    `tipo_ator == pessoa` (serviço recebe `403`).
//! 2. A tela chama `POST /plugins/inspecionar` com a área e a pasta: o núcleo lê a pasta (leitura
//!    confinada, sem seguir link), confere o pacote, copia os bytes para um estágio privado em
//!    `<pasta_dados>/plugins/estagio/<inspecao_id>` e grava a quarentena (30 min). Teto por pessoa
//!    (M9): 10 inspeções em 10 min e 3 estágios vivos; inspecionar de novo a mesma pasta
//!    descarta o estágio anterior; o vencido sai a cada inspeção, na manutenção e na subida.
//! 3. A pessoa revisa (manifesto, permissões com o texto fixo do núcleo, alertas) e chama
//!    `POST /plugins/instalar` com o `resumo_sha256` que viu e as concessões que escolheu. O
//!    estágio é conferido de novo (hash a hash) e vira a cópia instalada em
//!    `<pasta_dados>/plugins/inst/<uid>/<resumo_sha256>`, imutável. O plugin nasce desligado.
//! 4. `POST /plugins/{id}/ligar` (só o dono). Ligado, a tela mostra o menu, os atalhos e o tema e
//!    abre a vista na origem de plugins.
//!
//! ## Ponte
//!
//! A vista roda em iframe sem rede e sem cookie, dentro da casca intermediária do núcleo
//! (A1); a casca repassa o `postMessage` da vista ao portal por um `MessagePort` que o
//! portal entrega uma vez, e o portal chama `POST /plugins/{id}/ponte` com a sessão da pessoa. A
//! cada chamada o servidor confere: o plugin existe e é da pessoa (senão `403 plugin.sem_acesso`,
//! igual para inexistente), está ligado, a chave geral deixa vista, a pessoa ainda é da área
//! (`autorizar_ativa`), a permissão da ação está concedida e os `args` cabem no esquema da ação
//! (`conferir_args_ponte`). As ações são a lista fechada `AcaoPontePlugin`; cada chamada atendida
//! e as recusas de permissão, arquivo, conversa e rascunho pendente vão para a auditoria
//! (`via = plugins`).
//!
//! `mensagem.rascunho` grava o rascunho no servidor (`plugins_rascunhos`, um em aberto por
//! plugin) e devolve só o **id**. A tela busca o texto por `GET /plugins/rascunhos/{id}`, mostra
//! num cartão próprio e, no clique da pessoa, chama `POST /plugins/rascunhos/{id}/enviar`: o
//! servidor manda o texto guardado, cercado com `cercar_conteudo_terceiro` e o nome do plugin, sem
//! `visto_ate` (nunca é prova CM-28), e audita `plugin.rascunho.enviar` ligando plugin, rascunho e
//! conversa.
//!
//! ## Texto de plugin e o agente (F0b,; A2)
//!
//! Nenhum texto do plugin (manifesto, arquivos) vai para o contexto do agente por conta própria:
//! não há ferramenta de agente nem instrução injetada. A única porta é o rascunho, e só pelo clique
//! da pessoa no cartão: aí o texto sai cercado por `nucleo_codemode::cercar_conteudo_terceiro`
//! (mesmo aviso do Code Mode, cerca que o conteúdo não fecha), com o nome do plugin na origem.
//!
//! ## Origem das vistas
//!
//! `https://plugins.<dominio_apps>/c/<uid>/<resumo_sha256>?b=<bilhete>` é a casca (HTML fixo do
//! núcleo) e `/p/<uid>/<resumo_sha256>/<caminho>` os arquivos do pacote ([`servir_vista`],
//! chamado pelo filtro antes de autenticar). O bilhete sai de `POST /plugins/{id}/abrir` (uso
//! único, 60 s) e é gasto pelo HTML de entrada; HTML sem bilhete e navegação para arquivo que não
//! é HTML dão `404`. Só plugin ligado, chave geral com vistas e versão instalada agora; arquivo
//! conferido pelo SHA-256 da instalação; CSP de `csp_plugin` (sem rede, `webrtc 'block'`,
//! `sandbox allow-scripts`: origem opaca; `frame-ancestors` do portal e da própria origem de
//! plugins, que é a casca) e, na casca, `csp_casca_plugin` (`frame-src` só o caminho do pacote).
//! `Access-Control-Allow-Origin: *` (o documento opaco busca os próprios arquivos como `null`; não
//! há cookie nem credencial nesta origem), sem cookie, `no-store` no HTML e `no-cache` com `ETag`
//! no resto. Pedido com `Service-Worker` → `403`. O plugin não tem storage persistente. O portal
//! põe esta origem no `frame-src` dele; as cascas Desktop e Mobile **não** (A3: nesta entrega a
//! vista só abre no navegador). `plugins` é slug reservado no C4.
//!
//! ## Chave geral e administrador (M8)
//!
//! `plugins_config` (sem linha = **desligada**, N4): `plugins_ligados` (nível 1 e tudo) e `vistas_ligadas`
//! (nível 2). Desligada, instalar, inspecionar, ligar, abrir, ponte e enviar rascunho dão `403
//! plugin.desligado_na_instalacao`, e a lista sai com `ativo: false` e `contribui: null`.
//! `GET /plugins/admin` lista todos os plugins (sem URL de vista); `POST /plugins/admin/chave`
//! muda a chave (ligar pede Nível 3; vistas sem plugins é `422`).
//!
//! ## Nível 3 (processo no servidor, F4)
//!
//! Plugin com `processo` no manifesto: em `crate::c4_plugins_n3` (instalar e ligar só para
//! administrador com Nível 3, flag `apps_n3.ligado`, fila de parada, ponte do app).
//!
//! ## Nível 3 (prova)
//!
//! O que é da própria pessoa não pede Nível 3 (como fixar app ou criar publicado `time`). Desligar
//! ou remover plugin de outra pessoa é do administrador e pede Nível 3, como `apps.parar`:
//!
//! | Rota | `acao` | `alvo` |
//! |---|---|---|
//! | `POST /plugins/{id}/desligar` (plugin de outra pessoa) | `plugins.desligar` | `{ plugin }` |
//! | `DELETE /plugins/{id}` (plugin de outra pessoa) | `plugins.remover` | `{ plugin }` |
//!
//! ## Contrato
//!
//! | Método | Caminho | Quem | Entrada → saída |
//! |---|---|---|---|
//! | GET | `/api/v1/plugins` | pessoa, membro da área | `?area=` → `{ ok, plugins }` (os da pessoa na área) |
//! | POST | `/api/v1/plugins/inspecionar` | pessoa, membro da área | `{ area, pasta_rel, conversa? }` → `{ ok, inspecao_id, expira_em, resumo_sha256, manifesto, permissoes, alertas, … }` |
//! | POST | `/api/v1/plugins/instalar` | pessoa (com `processo`: admin + N3), Idempotency-Key | `{ inspecao_id, resumo_sha256, concessoes, substituir?, desafio_id? }` → `201 { ok, plugin }` |
//! | POST | `/api/v1/plugins/{id}/ligar` | dono, Idempotency-Key | `{}` → `{ ok, plugin }` |
//! | POST | `/api/v1/plugins/{id}/desligar` | dono (ou admin + N3), Idempotency-Key | `{ desafio_id? }` → `{ ok, plugin }` |
//! | DELETE | `/api/v1/plugins/{id}` | dono (ou admin + N3), Idempotency-Key | `{ desafio_id? }` → `{ ok, uid, removido }` |
//! | DELETE | `/api/v1/plugins/{id}/concessoes/{nome}` | dono, Idempotency-Key | → `{ ok, plugin }` |
//! | POST | `/api/v1/plugins/{id}/ponte` | dono | `{ acao, args }` → `{ ok, … }` |
//! | POST | `/api/v1/plugins/{id}/abrir` | dono | → `{ ok, casca_url, origem, expira_em, uso_unico }` |
//! | GET | `/api/v1/plugins/rascunhos/{id}` | dono do rascunho | → `{ ok, rascunho }` |
//! | POST | `/api/v1/plugins/rascunhos/{id}/enviar` | dono, Idempotency-Key | `{ conversa, texto_sha256 }` → `{ ok, rascunho, entrega }` |
//! | POST | `/api/v1/plugins/rascunhos/{id}/dispensar` | dono | → `{ ok, rascunho }` |
//! | GET | `/api/v1/plugins/admin` | administrador | → `{ ok, instalacao, plugins }` |
//! | POST | `/api/v1/plugins/admin/chave` | administrador (religar + N3), Idempotency-Key | `{ plugins_ligados, vistas_ligadas, desafio_id? }` → `{ ok, instalacao }` |

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use nucleo_subir::c4::plugins::{
    AcaoPontePlugin, ArgsPontePlugin, ArquivoPacotePlugin, ConcessaoConferida, ConcessaoPedida,
    EscopoConcedido, MAX_ARQUIVOS_PLUGIN, MAX_BYTES_ARQUIVO_PLUGIN, MAX_BYTES_LEITURA_PLUGIN,
    MAX_BYTES_PACOTE_PLUGIN, ManifestoPlugin, PRAZO_QUARENTENA_PLUGIN_S, PermissaoPlugin,
    SCRIPT_CASCA_PLUGIN, caminho_plugin_valido, conferir_args_ponte, conferir_concessoes,
    conferir_rascunho_plugin, csp_casca_plugin, csp_plugin, escopo_cabe, escopo_concedido,
    escopo_concedido_json, estilo_casca_plugin, html_casca_plugin, inspecionar_pacote_plugin,
    resumo_pacote_plugin, texto_escopo_concedido, texto_escopo_declarado, tipo_arquivo_plugin,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::api::{self, ErroApi};
use crate::arquivos::{self, NivelSensivel};
use crate::autenticacao::Ator;
use crate::i2_comum::{
    com_idempotencia, erro_c4, exigir_acao, exigir_admin_pessoa, exigir_chave_idempotencia,
    exigir_humano, exigir_nivel3, json_corpo,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, c4_plugins_n3, util};
use nucleo_fundacao::Recusa;
use nucleo_subir::c4::plugins_revisao::{POLITICA_REVISAO_PLUGIN, recusas_estaticas};

pub mod revisao;
pub mod revisor_motor;

/// Rotas da fatia (entram em `api_v1::ROTAS`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/plugins"),
    ("POST", "/api/v1/plugins/inspecionar"),
    ("POST", "/api/v1/plugins/instalar"),
    ("POST", "/api/v1/plugins/{id}/ligar"),
    ("POST", "/api/v1/plugins/{id}/desligar"),
    ("DELETE", "/api/v1/plugins/{id}"),
    ("DELETE", "/api/v1/plugins/{id}/concessoes/{nome}"),
    ("POST", "/api/v1/plugins/{id}/ponte"),
    ("POST", "/api/v1/plugins/{id}/abrir"),
    ("GET", "/api/v1/plugins/rascunhos"),
    ("GET", "/api/v1/plugins/rascunhos/{id}"),
    ("POST", "/api/v1/plugins/rascunhos/{id}/enviar"),
    ("POST", "/api/v1/plugins/rascunhos/{id}/dispensar"),
    ("GET", "/api/v1/plugins/admin"),
    ("POST", "/api/v1/plugins/admin/chave"),
    ("GET", "/api/v1/plugins/inspecoes/{id}/revisao"),
    ("POST", "/api/v1/plugins/inspecoes/{id}/revisar"),
    ("GET", "/api/v1/plugins/admin/revisor"),
    ("POST", "/api/v1/plugins/admin/revisor"),
    ("POST", "/api/v1/plugins/admin/revisao/liberar"),
];

/// Nenhuma rota de plugin é pública (todas pedem sessão de pessoa).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/plugins", get(listar_plugins))
        .route("/api/v1/plugins/inspecionar", post(inspecionar_plugin))
        .route("/api/v1/plugins/instalar", post(instalar_plugin))
        .route("/api/v1/plugins/{id}/ligar", post(ligar_plugin))
        .route("/api/v1/plugins/{id}/desligar", post(desligar_plugin))
        .route("/api/v1/plugins/{id}", delete(remover_plugin))
        .route(
            "/api/v1/plugins/{id}/concessoes/{nome}",
            delete(revogar_concessao),
        )
        .route("/api/v1/plugins/{id}/ponte", post(ponte_plugin))
        .route("/api/v1/plugins/{id}/abrir", post(abrir_vista))
        .route("/api/v1/plugins/rascunhos", get(listar_rascunhos))
        .route("/api/v1/plugins/rascunhos/{id}", get(ler_rascunho))
        .route(
            "/api/v1/plugins/rascunhos/{id}/enviar",
            post(enviar_rascunho),
        )
        .route(
            "/api/v1/plugins/rascunhos/{id}/dispensar",
            post(dispensar_rascunho),
        )
        .route("/api/v1/plugins/admin", get(admin_listar))
        .route("/api/v1/plugins/admin/chave", post(admin_chave))
        .route(
            "/api/v1/plugins/inspecoes/{id}/revisao",
            get(revisao::ler_revisao),
        )
        .route(
            "/api/v1/plugins/inspecoes/{id}/revisar",
            post(revisao::pedir_revisao),
        )
        .route(
            "/api/v1/plugins/admin/revisor",
            get(revisao::admin_ler_revisor).post(revisao::admin_trocar_revisor),
        )
        .route(
            "/api/v1/plugins/admin/revisao/liberar",
            post(revisao::admin_liberar),
        )
}

// ------------------------------------------------------------ apoio

/// Via da auditoria (`servico_auditoria_outbox.via` → `registro.via` em `eventos.db`).
const VIA_AUDITORIA: &str = "plugins";
/// Teto de chamadas da ponte por pessoa e plugin, por minuto.
const TETO_PONTE_MINUTO: u32 = 120;
/// Teto do corpo de `POST /plugins/{id}/ponte` (o maior pedido legítimo é um rascunho de 16 KiB
/// em JSON): acima disso `413` antes de ler o JSON. O filtro geral aceitaria 2 MiB.
const MAX_CORPO_PONTE: usize = 32 * 1024;
/// Teto de conversas devolvidas por `conversas.listar`.
const MAX_CONVERSAS_PONTE: usize = 50;

fn agora_s() -> i64 {
    util::agora_unix()
}

fn json_resp(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

fn erro_sqlx(oque: &str, e: sqlx::Error) -> ErroApi {
    ErroApi::interno(&format!("plugins {oque}: {e}"))
}

/// Resposta única para plugin inexistente ou de outra pessoa (não revela se existe).
fn sem_acesso() -> ErroApi {
    ErroApi::novo(403, "plugin.sem_acesso", "Sem acesso a este plugin.", false)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn id_aleatorio() -> Result<String, ErroApi> {
    util::aleatorio::<16>()
        .map(|b| hex(&b))
        .map_err(|e| ErroApi::interno(&format!("plugins: {e}")))
}

fn hex32(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Conta `so_apps` não usa plugins (como o resto do C4, `403 acesso.somente_apps`); conta
/// ausente ou inativa → `403`.
async fn exigir_completo(nucleo: &NucleoDominio, ator: &Ator) -> Result<(), ErroApi> {
    let linha: Option<(String, String)> =
        sqlx::query_as("SELECT escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1")
            .bind(&ator.pessoa)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("ler auth_contas", e))?;
    match linha {
        Some((escopo, estado)) if estado == "ativa" => {
            if escopo == "so_apps" {
                Err(ErroApi::novo(
                    403,
                    "acesso.somente_apps",
                    "Conta só de apps não tem acesso a esta rota.",
                    false,
                ))
            } else {
                Ok(())
            }
        }
        _ => Err(ErroApi::proibido("Conta sem acesso ativo.")),
    }
}

/// Aparelho de escopo `leitura` não muta (C3-13, `M-08`).
fn exigir_aparelho_que_muta(cred: &Credencial) -> Result<(), ErroApi> {
    if cred.escopo_aparelho.as_deref() == Some("leitura") {
        return Err(ErroApi::proibido(
            "Aparelho de leitura não pode fazer esta mudança.",
        ));
    }
    Ok(())
}

fn pasta_plugins(nucleo: &NucleoDominio) -> PathBuf {
    nucleo.pasta_dados.join("plugins")
}

fn pasta_estagio(nucleo: &NucleoDominio, inspecao_id: &str) -> PathBuf {
    pasta_plugins(nucleo).join("estagio").join(inspecao_id)
}

fn pasta_instalada(nucleo: &NucleoDominio, uid: &str) -> PathBuf {
    pasta_plugins(nucleo).join("inst").join(uid)
}

/// Cópia instalada que a origem de plugins serve (`<pasta_dados>/plugins/inst/<uid>/<resumo>`).
pub fn pasta_versao_instalada(pasta_dados: &Path, uid: &str, resumo: &str) -> Option<PathBuf> {
    (hex32(uid) && hex64(resumo)).then(|| {
        pasta_dados
            .join("plugins")
            .join("inst")
            .join(uid)
            .join(resumo)
    })
}

/// Rótulo do host que serve as vistas (`plugins.<dominio_apps>`; slug reservado no C4).
pub const ROTULO_HOST_PLUGINS: &str = "plugins";

/// Host das vistas de plugin sob o domínio de apps.
pub fn host_plugins(dominio_apps: &str) -> String {
    format!("{ROTULO_HOST_PLUGINS}.{dominio_apps}")
}

/// Origem que serve as vistas de plugin.
pub fn origem_plugins(dominio_apps: &str) -> String {
    format!("https://{}", host_plugins(dominio_apps))
}

// ------------------------------------------------------------ chave geral (M8)

/// Chave geral da instalação (`plugins_config`, uma linha). Sem linha: os dois níveis
/// **desligados** (N4: nascem desligados); o administrador liga por
/// `POST /plugins/admin/chave`, com Nível 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChaveGeral {
    /// Nível 1 (menu, atalhos, tema) e tudo o mais: desligada, nada de plugin funciona.
    plugins: bool,
    /// Nível 2 (vista em iframe e ponte).
    vistas: bool,
    ///  N2: há conta revisora marcada (`plugins_revisor`). Sem ela, toda revisão nasce
    /// `sem_agente` e nada instala.
    revisor: bool,
}

impl ChaveGeral {
    fn vistas_valem(self) -> bool {
        self.plugins && self.vistas
    }

    fn json(self) -> Value {
        json!({
            "plugins_ligados": self.plugins,
            "vistas_ligadas": self.vistas,
            "revisor_configurado": self.revisor,
        })
    }
}

async fn chave_geral(nucleo: &NucleoDominio) -> Result<ChaveGeral, ErroApi> {
    let (p, v, revisor): (Option<i64>, Option<i64>, i64) = sqlx::query_as(
        "SELECT (SELECT plugins_ligados FROM plugins_config WHERE id = 1), \
                (SELECT vistas_ligadas FROM plugins_config WHERE id = 1), \
                EXISTS (SELECT 1 FROM plugins_revisor WHERE id = 1)",
    )
    .fetch_one(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler chave geral", e))?;
    //  N4: sem linha, os dois níveis estão **desligados** (nascem desligados); quem liga é
    // o administrador, com Nível 3 (`admin_chave`).
    Ok(ChaveGeral {
        plugins: p.unwrap_or(0) != 0,
        vistas: v.unwrap_or(0) != 0,
        revisor: revisor != 0,
    })
}

/// `403 plugin.desligado_na_instalacao` quando a chave geral não deixa (`vista`: a operação é do
/// nível 2 — abrir a vista, ponte).
async fn exigir_chave_geral(nucleo: &NucleoDominio, vista: bool) -> Result<ChaveGeral, ErroApi> {
    let c = chave_geral(nucleo).await?;
    let vale = if vista { c.vistas_valem() } else { c.plugins };
    if !vale {
        let nivel: u8 = if vista && c.plugins { 2 } else { 1 };
        return Err(ErroApi::novo(
            403,
            "plugin.desligado_na_instalacao",
            "O administrador desligou os plugins nesta instalação.",
            false,
        )
        .com_detalhes(json!({ "nivel": nivel })));
    }
    Ok(c)
}

// ------------------------------------------------------------ bilhete de abertura (A1)

/// Prazo do bilhete que abre a vista: a casca pede a entrada logo depois de carregar.
const PRAZO_BILHETE_VISTA_S: i64 = 60;
/// Bilhetes vivos por pessoa (abrir a mesma vista várias vezes seguidas).
const MAX_BILHETES_PESSOA: usize = 20;
/// Teto do mapa em memória.
const MAX_BILHETES: usize = 20_000;

#[derive(Debug, Clone)]
struct BilheteVista {
    pessoa: String,
    uid: String,
    resumo: String,
    entrada: String,
    expira: i64,
}

/// Bilhetes de uso único, só em memória (o serviço é um processo; reiniciar invalida todos, e a
/// tela pede outro). Chave: 32 hex aleatórios.
static BILHETES_VISTA: LazyLock<Mutex<HashMap<String, BilheteVista>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn emitir_bilhete(
    pessoa: &str,
    uid: &str,
    resumo: &str,
    entrada: &str,
) -> Result<(String, i64), ErroApi> {
    let agora = agora_s();
    let b = id_aleatorio()?;
    let expira = agora + PRAZO_BILHETE_VISTA_S;
    let mut m = BILHETES_VISTA
        .lock()
        .map_err(|_| ErroApi::interno("plugins: trava dos bilhetes"))?;
    m.retain(|_, x| x.expira > agora);
    if m.values().filter(|x| x.pessoa == pessoa).count() >= MAX_BILHETES_PESSOA
        || m.len() >= MAX_BILHETES
    {
        return Err(ErroApi::novo(
            429,
            "plugin.bilhete_limite",
            "Muitas vistas abertas agora; espere um minuto.",
            true,
        )
        .com_detalhes(json!({ "retry_after_s": PRAZO_BILHETE_VISTA_S })));
    }
    m.insert(
        b.clone(),
        BilheteVista {
            pessoa: pessoa.to_owned(),
            uid: uid.to_owned(),
            resumo: resumo.to_owned(),
            entrada: entrada.to_owned(),
            expira,
        },
    );
    Ok((b, expira))
}

/// Confere o bilhete para `uid`/`resumo`. `consumir = Some(caminho)`: só vale se o caminho for a
/// entrada, e o bilhete sai do mapa (uso único). `None` (a casca): só olha e devolve a entrada.
fn conferir_bilhete(b: &str, uid: &str, resumo: &str, consumir: Option<&str>) -> Option<String> {
    if !hex32(b) {
        return None;
    }
    let agora = agora_s();
    let mut m = BILHETES_VISTA.lock().ok()?;
    let entrada = {
        let x = m.get(b)?;
        if x.expira <= agora || x.uid != uid || x.resumo != resumo {
            return None;
        }
        x.entrada.clone()
    };
    match consumir {
        None => Some(entrada),
        Some(cam) if cam == entrada => m.remove(b).map(|x| x.entrada),
        Some(_) => None,
    }
}

/// Poda dos bilhetes vencidos (manutenção). Devolve quantos saíram.
fn podar_bilhetes(agora: i64) -> u64 {
    let Ok(mut m) = BILHETES_VISTA.lock() else {
        return 0;
    };
    let antes = m.len();
    m.retain(|_, x| x.expira > agora);
    u64::try_from(antes - m.len()).unwrap_or(u64::MAX)
}

// ------------------------------------------------------------ procedência (M5)

/// O que a tela mostra como origem do plugin: o fato, decidido aqui (a tela não declara autoria).
/// "Pasta X da área Y" sempre; "montado na conversa Z" só quando a conversa foi conferida (da
/// pessoa e na área) na inspeção. Nunca "feito por você".
fn procedencia_json(area: &str, pasta_rel: &str, conversa: Option<&str>) -> Value {
    let mut texto = format!("Pasta {pasta_rel} da área {area}");
    if let Some(c) = conversa {
        texto.push_str(&format!(", montado na conversa {c}"));
    }
    json!({ "area": area, "pasta_rel": pasta_rel, "conversa": conversa, "texto": texto })
}

/// Grava na auditoria (outbox transacional quando `conn` é a transação da mudança).
async fn auditar_em(
    conn: &mut sqlx::SqliteConnection,
    ator: &Ator,
    acao: &str,
    alvo: &str,
    detalhe: &Value,
) -> Result<(), ErroApi> {
    auditar_pessoa_em(conn, &ator.pessoa, acao, alvo, detalhe).await
}

/// Como [`auditar_em`], com a pessoa por nome (o fim de uma revisão roda fora do pedido).
async fn auditar_pessoa_em(
    conn: &mut sqlx::SqliteConnection,
    pessoa: &str,
    acao: &str,
    alvo: &str,
    detalhe: &Value,
) -> Result<(), ErroApi> {
    sqlx::query(
        "INSERT INTO servico_auditoria_outbox (email, via, acao, alvo, detalhe, em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(pessoa)
    .bind(VIA_AUDITORIA)
    .bind(acao)
    .bind(alvo)
    .bind(detalhe.to_string())
    .bind(agora_s().saturating_mul(1000))
    .execute(&mut *conn)
    .await
    .map_err(|e| erro_sqlx("auditoria", e))?;
    Ok(())
}

/// Leva o outbox de auditoria para `registro` (dreno do `servico`, fora do caminho da resposta).
fn drenar_auditoria(srv: &Arc<Srv>) {
    let s = Arc::clone(srv);
    tokio::task::spawn_blocking(move || {
        if let Err(e) = s.banco.repassar_outbox() {
            util::registrar(&format!("plugins: dreno da auditoria falhou ({e})"));
        }
    });
}

// ------------------------------------------------------------ leitura do banco

#[derive(Debug, Clone)]
struct PluginLinha {
    uid: String,
    slug: String,
    area_id: String,
    dono_pessoa: String,
    origem: String,
    origem_conversa: Option<String>,
    nome: String,
    versao: String,
    pasta_rel: String,
    manifesto_json: String,
    resumo_sha256: String,
    ligado: bool,
    criado_em: i64,
    atualizado_em: i64,
    ///  N2: parecer que valeu na instalação desta versão (`plugins_revisao_instalada`),
    /// como objeto JSON `{ id, estado, concluida_em, politica }`; `None` sem parecer.
    revisao_json: Option<String>,
}

/// Colunas de `plugins_instalados` (sem apelido na consulta) e o parecer da versão instalada.
const COLUNAS_PLUGIN: &str = "uid, slug, area_id, dono_pessoa, origem, origem_conversa, nome, \
     versao, pasta_rel, manifesto_json, resumo_sha256, ligado, criado_em, atualizado_em, \
     (SELECT json_object('id', r.id, 'estado', r.estado, 'concluida_em', r.concluida_em, \
             'politica', ri.politica) \
        FROM plugins_revisao_instalada ri JOIN plugins_revisoes r ON r.id = ri.revisao_id \
       WHERE ri.uid = plugins_instalados.uid \
         AND ri.resumo_sha256 = plugins_instalados.resumo_sha256) AS revisao_json";

fn plugin_de_linha(r: &sqlx::sqlite::SqliteRow) -> Result<PluginLinha, ErroApi> {
    let g = |e: sqlx::Error| erro_sqlx("ler plugins_instalados", e);
    Ok(PluginLinha {
        uid: r.try_get("uid").map_err(g)?,
        slug: r.try_get("slug").map_err(g)?,
        area_id: r.try_get("area_id").map_err(g)?,
        dono_pessoa: r.try_get("dono_pessoa").map_err(g)?,
        origem: r.try_get("origem").map_err(g)?,
        origem_conversa: r.try_get("origem_conversa").map_err(g)?,
        nome: r.try_get("nome").map_err(g)?,
        versao: r.try_get("versao").map_err(g)?,
        pasta_rel: r.try_get("pasta_rel").map_err(g)?,
        manifesto_json: r.try_get("manifesto_json").map_err(g)?,
        resumo_sha256: r.try_get("resumo_sha256").map_err(g)?,
        ligado: r.try_get::<i64, _>("ligado").map_err(g)? != 0,
        criado_em: r.try_get("criado_em").map_err(g)?,
        atualizado_em: r.try_get("atualizado_em").map_err(g)?,
        revisao_json: r.try_get("revisao_json").map_err(g)?,
    })
}

async fn obter_plugin(nucleo: &NucleoDominio, uid: &str) -> Result<Option<PluginLinha>, ErroApi> {
    if !hex32(uid) {
        return Ok(None);
    }
    let r = sqlx::query(&format!(
        "SELECT {COLUNAS_PLUGIN} FROM plugins_instalados WHERE uid = ?1"
    ))
    .bind(uid)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("obter plugin", e))?;
    r.as_ref().map(plugin_de_linha).transpose()
}

/// Concessões gravadas: permissão → `escopo_json`.
async fn concessoes_de(
    nucleo: &NucleoDominio,
    uid: &str,
) -> Result<BTreeMap<String, String>, ErroApi> {
    let linhas: Vec<(String, String)> = sqlx::query_as(
        "SELECT permissao, escopo_json FROM plugins_concessoes WHERE plugin_uid = ?1",
    )
    .bind(uid)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler concessões", e))?;
    Ok(linhas.into_iter().collect())
}

fn manifesto_de(p: &PluginLinha) -> Result<ManifestoPlugin, ErroApi> {
    serde_json::from_str(&p.manifesto_json)
        .map_err(|e| ErroApi::interno(&format!("plugins: manifesto gravado ilegível: {e}")))
}

/// Concessão para a tela: `escopo` na forma da API e `escopo_texto` do núcleo.
fn concessao_json(permissao: &str, escopo_json: &str) -> Value {
    let Some(p) = PermissaoPlugin::parsear(permissao) else {
        return json!({ "permissao": permissao, "descricao": null, "escopo": {}, "escopo_texto": "" });
    };
    let e = escopo_concedido(p, escopo_json);
    json!({
        "permissao": permissao,
        "descricao": p.descricao(),
        "escopo": escopo_concedido_json(&e),
        "escopo_texto": texto_escopo_concedido(&e),
    })
}

/// Permissões declaradas para a tela: `escopo` do manifesto e `escopo_texto` do núcleo.
fn permissoes_declaradas_json(m: &ManifestoPlugin) -> Vec<Value> {
    m.permissoes
        .iter()
        .map(|d| {
            json!({
                "permissao": d.permissao.as_str(),
                "descricao": d.permissao.descricao(),
                "escopo": d.escopo,
                "escopo_texto": texto_escopo_declarado(d),
            })
        })
        .collect()
}

fn plugin_json(
    p: &PluginLinha,
    concessoes: &BTreeMap<String, String>,
    origem_plugins: Option<&str>,
    chave: ChaveGeral,
) -> Result<Value, ErroApi> {
    let m = manifesto_de(p)?;
    //  A1: sem URL da vista aqui. A tela abre por `POST /plugins/{id}/abrir`, que devolve
    // a casca com bilhete de uso único (a entrada não sai sem ele).
    let vista = m.vista.as_ref().map(|v| {
        json!({
            "titulo": v.titulo,
            "entrada": v.entrada,
            "origem": origem_plugins,
            "abre": p.ligado && chave.vistas_valem() && origem_plugins.is_some(),
        })
    });
    //  M8: chave geral desligada, as contribuições não saem (a tela não tem o que mostrar).
    let ativo = p.ligado && chave.plugins;
    let contribui = if ativo {
        serde_json::to_value(&m.contribui).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    Ok(json!({
        "uid": p.uid,
        "slug": p.slug,
        "area": p.area_id,
        "dono": p.dono_pessoa,
        "nome": p.nome,
        "descricao": m.descricao,
        "versao": p.versao,
        "origem": p.origem,
        "origem_conversa": p.origem_conversa,
        "pasta_rel": p.pasta_rel,
        "resumo_sha256": p.resumo_sha256,
        "ligado": p.ligado,
        "ativo": ativo,
        "procedencia": procedencia_json(&p.area_id, &p.pasta_rel, p.origem_conversa.as_deref()),
        "vista": vista,
        "permissoes_declaradas": permissoes_declaradas_json(&m),
        "concessoes": concessoes
            .iter()
            .map(|(k, e)| concessao_json(k, e))
            .collect::<Vec<_>>(),
        "contribui": contribui,
        "revisao": revisao::revisao_instalada_json(p.revisao_json.as_deref()),
        "nivel": m.nivel(),
        "processo": m.processo,
        "criado_em": p.criado_em,
        "atualizado_em": p.atualizado_em,
    }))
}

// ------------------------------------------------------------ GET /plugins

async fn listar_plugins(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    uri: Uri,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    let q = api::consulta(&uri);
    let Some(area) = api::param(&q, "area")
        .map(str::trim)
        .filter(|a| !a.is_empty())
    else {
        return Err(ErroApi::invalido("Informe ?area=."));
    };
    let (reg, _) = nucleo.areas_srv.autorizar_ativa(&ator, area, false).await?;
    let linhas = sqlx::query(&format!(
        "SELECT {COLUNAS_PLUGIN} FROM plugins_instalados \
          WHERE area_id = ?1 AND escopo = 'pessoal' AND dono_pessoa = ?2 \
          ORDER BY nome, uid"
    ))
    .bind(&reg.id)
    .bind(&ator.pessoa)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("listar plugins", e))?;
    let origem = crate::c4_ponte::origem_plugins_atual(&srv).await;
    let chave = chave_geral(nucleo).await?;
    let mut plugins = Vec::with_capacity(linhas.len());
    for r in &linhas {
        let p = plugin_de_linha(r)?;
        let c = concessoes_de(nucleo, &p.uid).await?;
        plugins.push(plugin_json(&p, &c, origem.as_deref(), chave)?);
    }
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "area": reg.id,
            "origem_plugins": origem,
            "instalacao": chave.json(),
            "plugins": plugins,
        }),
    ))
}

// ------------------------------------------------------------ inspecionar

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoInspecionar {
    area: String,
    pasta_rel: String,
    /// Conversa em que o agente montou o plugin (vira `origem = agente`); tem de ser da pessoa.
    #[serde(default)]
    conversa: Option<String>,
}

/// Resolução confinada à raiz da área, como a de `arquivos::ler_regular_confinado`: não sai dela
/// (`..`, caminho absoluto, outro ponto de montagem) e não segue link simbólico em nenhum trecho.
const RESOLVE_PASTA_PLUGIN: rustix::fs::ResolveFlags = rustix::fs::ResolveFlags::BENEATH
    .union(rustix::fs::ResolveFlags::NO_SYMLINKS)
    .union(rustix::fs::ResolveFlags::NO_MAGICLINKS)
    .union(rustix::fs::ResolveFlags::NO_XDEV);

/// Abre uma pasta por `openat2` confinado (`RESOLVE_PASTA_PLUGIN`) a partir de `pai`.
fn abrir_pasta_plugin(
    pai: &rustix::fd::OwnedFd,
    rel: &str,
) -> Result<rustix::fd::OwnedFd, rustix::io::Errno> {
    use nucleo_fundacao::confinado::openat2_confinado;
    use rustix::fs::{Mode, OFlags};
    openat2_confinado(
        pai,
        rel,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_PASTA_PLUGIN,
    )
}

/// Tipo de uma entrada da pasta, sem seguir link. `None` quando ela sumiu entre o `readdir` e o
/// `statat` (a pasta é da pessoa e pode mudar durante a inspeção): a entrada conta como inexistente.
fn tipo_da_entrada(
    dir_fd: &rustix::fd::OwnedFd,
    nome: &str,
) -> Result<Option<rustix::fs::FileType>, ErroApi> {
    use rustix::fs::{AtFlags, FileType, statat};
    match statat(dir_fd, nome, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(FileType::from_raw_mode(st.st_mode))),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(ErroApi::interno(&format!("plugins: tipo de arquivo: {e}"))),
    }
}

// Pico de descritores abertos durante `ler_pasta_plugin` (só nos testes, B1).
#[cfg(test)]
thread_local! {
    static PICO_FDS_PASTA: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn amostrar_fds_pasta() {
    let n = std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count);
    PICO_FDS_PASTA.with(|p| p.set(p.get().max(n)));
}

/// Lê a pasta do plugin dentro da área, ignorando os ocultos (`.git`, `.DS_Store`...). A pasta
/// abre por `openat2` confinado (item 3) e cada subpasta também, a partir dela, só quando
/// chega a vez dela: a pilha guarda caminhos, e fica um descritor de subpasta por vez (B1;
/// guardar o descritor de cada pendente levava o processo a `EMFILE` com poucas inspeções juntas).
/// Os arquivos regulares, por leitura confinada (`openat2`, sem seguir link). `pasta_rel` com link
/// simbólico em qualquer trecho, fora da área ou inexistente dá o mesmo `404`; link simbólico
/// dentro da pasta recusa (`422`); entrada que some no meio da leitura conta como inexistente.
fn ler_pasta_plugin(
    raiz: &Path,
    pasta_rel: &str,
) -> Result<(Vec<ArquivoPacotePlugin>, usize), ErroApi> {
    use rustix::fs::{CWD, Dir, FileType, Mode, OFlags, openat};
    let invalido = |m: &str| ErroApi::novo(422, "plugin.pacote_invalido", m, false);
    let raiz_fd = openat(
        CWD,
        raiz,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| ErroApi::interno(&format!("plugins: abrir a área: {e}")))?;
    let base_fd = match abrir_pasta_plugin(&raiz_fd, pasta_rel) {
        Ok(fd) => fd,
        // Só um arquivo comum dentro da área chega aqui: a resolução não sai dela nem segue link.
        Err(rustix::io::Errno::NOTDIR) => {
            return Err(invalido("A pasta do plugin não é uma pasta."));
        }
        Err(_) => {
            return Err(ErroApi::novo(
                404,
                "plugin.pasta_nao_encontrada",
                "Pasta do plugin não encontrada na área.",
                false,
            ));
        }
    };
    let listar = |e: rustix::io::Errno| ErroApi::interno(&format!("plugins: listar pasta: {e}"));
    let mut saida = Vec::new();
    let mut ocultos = 0usize;
    let mut total = 0usize;
    let mut pastas = 0usize;
    // Caminhos relativos à pasta do plugin; `""` é a própria pasta.
    let mut pilha: Vec<String> = vec![String::new()];
    while let Some(rel_dir) = pilha.pop() {
        let subpasta;
        let dir_fd = if rel_dir.is_empty() {
            &base_fd
        } else {
            subpasta = match abrir_pasta_plugin(&base_fd, &rel_dir) {
                Ok(fd) => fd,
                // Sumiu depois de listada: não entra no pacote.
                Err(rustix::io::Errno::NOENT) => continue,
                Err(_) => {
                    return Err(invalido(
                        "Subpasta do plugin não pôde ser aberta (link ou fora da área).",
                    ));
                }
            };
            &subpasta
        };
        for ent in Dir::read_from(dir_fd).map_err(listar)? {
            #[cfg(test)]
            amostrar_fds_pasta();
            let ent = ent.map_err(listar)?;
            let nome_c = ent.file_name().to_bytes();
            if nome_c == b"." || nome_c == b".." {
                continue;
            }
            let Ok(nome) = std::str::from_utf8(nome_c) else {
                return Err(invalido(
                    "Nome de arquivo que não é UTF-8 na pasta do plugin.",
                ));
            };
            if nome.starts_with('.') {
                ocultos += 1;
                continue;
            }
            let rel = if rel_dir.is_empty() {
                nome.to_owned()
            } else {
                format!("{rel_dir}/{nome}")
            };
            let Some(tipo) = tipo_da_entrada(dir_fd, nome)? else {
                continue;
            };
            if tipo == FileType::Symlink {
                return Err(invalido("Link simbólico na pasta do plugin não é aceito."));
            }
            if tipo == FileType::Directory {
                // Teto de pastas igual ao de arquivos (cada uma custa uma listagem).
                pastas += 1;
                if pastas > MAX_ARQUIVOS_PLUGIN {
                    return Err(ErroApi::novo(
                        413,
                        "plugin.pacote_grande_demais",
                        "O plugin passa do número de pastas aceito.",
                        false,
                    ));
                }
                pilha.push(rel);
                continue;
            }
            if tipo != FileType::RegularFile {
                return Err(invalido("Só arquivos comuns na pasta do plugin."));
            }
            if saida.len() >= MAX_ARQUIVOS_PLUGIN {
                return Err(ErroApi::novo(
                    413,
                    "plugin.pacote_grande_demais",
                    "O plugin passa do número de arquivos aceito.",
                    false,
                ));
            }
            let bytes = match arquivos::ler_regular_confinado(
                raiz,
                &format!("{pasta_rel}/{rel}"),
                MAX_BYTES_ARQUIVO_PLUGIN + 1,
            ) {
                Ok(b) => b,
                // Sumiu (ou deixou de ser arquivo comum) depois do `statat`: não entra no pacote.
                Err(rustix::io::Errno::NOENT) => continue,
                Err(_) => {
                    return Err(invalido(
                        "Arquivo do plugin não pôde ser lido (link ou fora da área).",
                    ));
                }
            };
            total = total.saturating_add(bytes.len());
            if total > MAX_BYTES_PACOTE_PLUGIN {
                return Err(ErroApi::novo(
                    413,
                    "plugin.pacote_grande_demais",
                    "O plugin passa do tamanho aceito.",
                    false,
                ));
            }
            saida.push(ArquivoPacotePlugin {
                caminho_rel: rel,
                bytes,
            });
        }
    }
    saida.sort_by(|a, b| a.caminho_rel.cmp(&b.caminho_rel));
    Ok((saida, ocultos))
}

/// Grava os bytes inspecionados no estágio privado (`0700`).
fn gravar_estagio(destino: &Path, arquivos: &[ArquivoPacotePlugin]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let mut db = std::fs::DirBuilder::new();
    db.recursive(true).mode(0o700);
    db.create(destino).map_err(|e| e.to_string())?;
    for a in arquivos {
        let alvo = destino.join(&a.caminho_rel);
        if let Some(pai) = alvo.parent() {
            db.create(pai).map_err(|e| e.to_string())?;
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&alvo)
            .map_err(|e| e.to_string())?;
        f.write_all(&a.bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn inspecionar_plugin(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_aparelho_que_muta(&cred)?;
    exigir_completo(nucleo, &ator).await?;
    exigir_chave_geral(nucleo, false).await?;
    let c: CorpoInspecionar = json_corpo(&corpo)?;
    let (reg, _) = nucleo
        .areas_srv
        .autorizar_ativa(&ator, &c.area, false)
        .await?;
    conferir_teto_inspecao(nucleo, &ator.pessoa)?;
    let pasta =
        arquivos::validar_caminho_relativo(c.pasta_rel.trim().trim_end_matches('/'), false)?;
    if arquivos::classificar_sensivel(&pasta) != NivelSensivel::Normal {
        return Err(ErroApi::novo(
            403,
            "plugin.pasta_protegida",
            "Esta pasta é protegida e não pode virar plugin.",
            false,
        ));
    }
    //  M5: a conversa só entra na procedência se for da pessoa e da mesma área (antes bastava
    // ser da pessoa). O servidor não afirma autoria: diz a pasta e, se houver, a conversa.
    let (origem, conversa) = match c.conversa.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => {
            conversa_da_area(&srv, &ator, s, &reg.id).await?;
            ("agente", Some(s.to_owned()))
        }
        _ => ("proprio", None),
    };
    //  M9: limpa o vencido, descarta o estágio anterior desta pasta e só então confere o
    // teto de estágios vivos da pessoa.
    let agora_insp = agora_s();
    limpar_estagios_vencidos(nucleo, agora_insp).await?;
    descartar_estagios_da_pasta(nucleo, &ator.pessoa, &reg.id, &pasta).await?;
    let vivos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM plugins_quarentena \
          WHERE pessoa = ?1 AND consumido_em IS NULL AND expira_em > ?2",
    )
    .bind(&ator.pessoa)
    .bind(agora_insp)
    .fetch_one(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("contar estágios", e))?;
    if vivos >= MAX_ESTAGIOS_VIVOS_PESSOA {
        return Err(ErroApi::novo(
            429,
            "plugin.estagio_limite",
            "Há inspeções demais em aberto: instale ou espere elas vencerem.",
            true,
        )
        .com_detalhes(json!({ "maximo": MAX_ESTAGIOS_VIVOS_PESSOA })));
    }
    let raiz = PathBuf::from(&reg.caminho);
    let pasta_ler = pasta.clone();
    let (lidos, ocultos) = tokio::task::spawn_blocking(move || ler_pasta_plugin(&raiz, &pasta_ler))
        .await
        .map_err(|e| ErroApi::interno(&format!("plugins: leitura: {e}")))??;
    let inspecao = inspecionar_pacote_plugin(&lidos).map_err(erro_c4)?;
    //  N2: recusa estática, antes da revisão e sem custo (WebRTC, código dinâmico, texto
    // grande demais para o revisor ler).
    let motivos = recusas_estaticas(&lidos);
    if !motivos.is_empty() {
        return Err(ErroApi::novo(
            422,
            "plugin.pacote_recusado",
            "Este pacote usa algo que plugin não pode usar.",
            false,
        )
        .com_detalhes(json!({ "motivos": motivos })));
    }
    // Nível 3 (processo no servidor): só quem administra a instalação (F4).
    if inspecao.manifesto.processo.is_some() && !ator.admin() {
        return Err(crate::c4_plugins_n3::n3_so_admin());
    }

    let inspecao_id = id_aleatorio()?;
    let destino = pasta_estagio(nucleo, &inspecao_id);
    let destino_gravar = destino.clone();
    tokio::task::spawn_blocking(move || gravar_estagio(&destino_gravar, &lidos))
        .await
        .map_err(|e| ErroApi::interno(&format!("plugins: estágio: {e}")))?
        .map_err(|e| ErroApi::interno(&format!("plugins: estágio: {e}")))?;

    let agora = agora_s();
    let expira = agora + PRAZO_QUARENTENA_PLUGIN_S;
    let manifesto_json = serde_json::to_string(&inspecao.manifesto)
        .map_err(|e| ErroApi::interno(&format!("plugins: manifesto: {e}")))?;
    let arquivos_json = serde_json::to_string(&inspecao.arquivos_sha256)
        .map_err(|e| ErroApi::interno(&format!("plugins: hashes: {e}")))?;
    let gravou = sqlx::query(
        "INSERT INTO plugins_quarentena (inspecao_id, pessoa, area_id, pasta_rel, origem, \
         origem_conversa, manifesto_json, manifesto_sha256, arquivos_sha256_json, resumo_sha256, \
         criado_em, expira_em) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )
    .bind(&inspecao_id)
    .bind(&ator.pessoa)
    .bind(&reg.id)
    .bind(&pasta)
    .bind(origem)
    .bind(conversa.as_deref())
    .bind(&manifesto_json)
    .bind(&inspecao.manifesto_sha256)
    .bind(&arquivos_json)
    .bind(&inspecao.resumo_sha256)
    .bind(agora)
    .bind(expira)
    .execute(nucleo.pool_nucleo())
    .await;
    if let Err(e) = gravou {
        let _ = std::fs::remove_dir_all(&destino);
        return Err(erro_sqlx("gravar quarentena", e));
    }
    //  N2 + R3: a inspeção não manda nada ao revisor. Reaproveita parecer, se
    // houver, e diz para onde o pacote iria (`destino_revisao`); quem manda é a pessoa, em
    // `POST …/revisar`.
    let (revisao, destino_revisao) = revisao::ao_inspecionar(
        &srv,
        nucleo,
        &ator.pessoa,
        &reg.id,
        &inspecao_id,
        &inspecao.resumo_sha256,
        &inspecao.manifesto.id,
    )
    .await?;

    // Já instalado (mesma pessoa, área e slug): a tela mostra o que muda.
    let ja = sqlx::query(&format!(
        "SELECT {COLUNAS_PLUGIN} FROM plugins_instalados \
          WHERE area_id = ?1 AND escopo = 'pessoal' AND dono_pessoa = ?2 AND slug = ?3"
    ))
    .bind(&reg.id)
    .bind(&ator.pessoa)
    .bind(&inspecao.manifesto.id)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler plugin instalado", e))?;
    let ja_instalado = match ja.as_ref().map(plugin_de_linha).transpose()? {
        Some(p) => {
            let c = concessoes_de(nucleo, &p.uid).await?;
            json!({
                "uid": p.uid,
                "versao": p.versao,
                "ligado": p.ligado,
                "concessoes": c.iter().map(|(k, e)| concessao_json(k, e)).collect::<Vec<_>>(),
            })
        }
        None => Value::Null,
    };
    let mut alertas = inspecao.alertas.clone();
    if ocultos > 0 {
        alertas.push(format!(
            "{ocultos} arquivo(s) ou pasta(s) oculto(s) ficaram de fora do plugin."
        ));
    }
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "inspecao_id": inspecao_id,
            "expira_em": expira,
            "area": reg.id,
            "pasta_rel": pasta,
            "origem": origem,
            "origem_conversa": conversa,
            "procedencia": procedencia_json(&reg.id, &pasta, conversa.as_deref()),
            "resumo_sha256": inspecao.resumo_sha256,
            "manifesto_sha256": inspecao.manifesto_sha256,
            "manifesto": inspecao.manifesto,
            "nivel": inspecao.manifesto.nivel(),
            "permissoes": permissoes_declaradas_json(&inspecao.manifesto),
            "arquivos": inspecao.arquivos_sha256.len(),
            "bytes_total": inspecao.bytes_total,
            "alertas": alertas,
            "ja_instalado": ja_instalado,
            "revisao": revisao,
            "destino_revisao": destino_revisao,
        }),
    ))
}

// ------------------------------------------------------------ estágio: teto e limpeza (M9)

/// Inspeções por pessoa numa janela de 10 min.
const TETO_INSPECOES_JANELA: u32 = 10;
const JANELA_INSPECOES_S: i64 = 600;
/// Estágios vivos (não instalados e no prazo) por pessoa.
const MAX_ESTAGIOS_VIVOS_PESSOA: i64 = 3;
/// Estágios apagados por volta de limpeza.
const LOTE_LIMPEZA_ESTAGIOS: i64 = 200;

/// (pasta de dados do núcleo, `pessoa`) → (início da janela, inspeções na janela). A pasta separa
/// núcleos no mesmo processo (como `MOTORES` do revisor): dois `Srv` não dividem o teto.
type ChaveJanelaInspecao = (std::path::PathBuf, String);
static JANELA_INSPECAO: LazyLock<Mutex<HashMap<ChaveJanelaInspecao, (i64, u32)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Janela que começa na primeira inspeção e dura 10 min (não vira no relógio).
fn conferir_teto_inspecao(nucleo: &NucleoDominio, pessoa: &str) -> Result<(), ErroApi> {
    let agora = agora_s();
    let mut m = JANELA_INSPECAO
        .lock()
        .map_err(|_| ErroApi::interno("plugins: trava da janela de inspeção"))?;
    if m.len() > 10_000 {
        m.retain(|_, (ini, _)| agora - *ini < JANELA_INSPECOES_S);
    }
    let e = m
        .entry((nucleo.pasta_dados.clone(), pessoa.to_owned()))
        .or_insert((agora, 0));
    if agora - e.0 >= JANELA_INSPECOES_S {
        *e = (agora, 0);
    }
    if e.1 >= TETO_INSPECOES_JANELA {
        return Err(ErroApi::novo(
            429,
            "plugin.inspecao_limite",
            "Muitas inspeções de plugin agora; espere alguns minutos.",
            true,
        )
        .com_detalhes(json!({ "retry_after_s": JANELA_INSPECOES_S - (agora - e.0) })));
    }
    e.1 += 1;
    Ok(())
}

/// Apaga do disco e do banco os estágios em `ids` (pasta primeiro; pasta que já não existe conta
/// como apagada).
async fn apagar_estagios(nucleo: &NucleoDominio, ids: Vec<String>) -> Result<u64, ErroApi> {
    if ids.is_empty() {
        return Ok(0);
    }
    let pastas: Vec<PathBuf> = ids.iter().map(|i| pasta_estagio(nucleo, i)).collect();
    tokio::task::spawn_blocking(move || {
        for p in pastas {
            if let Err(e) = std::fs::remove_dir_all(&p)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                util::registrar(&format!("plugins: apagar estágio: {e}"));
            }
        }
    })
    .await
    .map_err(|e| ErroApi::interno(&format!("plugins: limpeza do estágio: {e}")))?;
    let mut n = 0u64;
    for id in &ids {
        //  N2: estágio que sai cancela a revisão dele, se ainda estava aberta.
        revisao::cancelar_da_inspecao(nucleo, id).await?;
        n += sqlx::query("DELETE FROM plugins_quarentena WHERE inspecao_id = ?1")
            .bind(id)
            .execute(nucleo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("apagar quarentena", e))?
            .rows_affected();
    }
    Ok(n)
}

/// Estágios vencidos (instalados ou não): saem do disco e do banco.
async fn limpar_estagios_vencidos(nucleo: &NucleoDominio, agora: i64) -> Result<u64, ErroApi> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT inspecao_id FROM plugins_quarentena WHERE expira_em <= ?1 \
          ORDER BY expira_em LIMIT ?2",
    )
    .bind(agora)
    .bind(LOTE_LIMPEZA_ESTAGIOS)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("listar estágios vencidos", e))?;
    apagar_estagios(nucleo, ids).await
}

/// Inspecionar de novo a mesma pasta descarta o estágio anterior ainda não instalado.
async fn descartar_estagios_da_pasta(
    nucleo: &NucleoDominio,
    pessoa: &str,
    area: &str,
    pasta: &str,
) -> Result<u64, ErroApi> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT inspecao_id FROM plugins_quarentena \
          WHERE pessoa = ?1 AND area_id = ?2 AND pasta_rel = ?3 AND consumido_em IS NULL",
    )
    .bind(pessoa)
    .bind(area)
    .bind(pasta)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("listar estágios da pasta", e))?;
    apagar_estagios(nucleo, ids).await
}

/// Na subida: pasta de estágio sem linha na quarentena (sobra de queda no meio) sai do disco.
async fn limpar_estagios_orfaos(nucleo: &NucleoDominio) -> Result<u64, ErroApi> {
    let conhecidos: BTreeSet<String> =
        sqlx::query_scalar::<_, String>("SELECT inspecao_id FROM plugins_quarentena")
            .fetch_all(nucleo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("listar quarentena", e))?
            .into_iter()
            .collect();
    let raiz = pasta_plugins(nucleo).join("estagio");
    tokio::task::spawn_blocking(move || {
        let Ok(entradas) = std::fs::read_dir(&raiz) else {
            return 0u64;
        };
        let mut n = 0u64;
        for e in entradas.flatten() {
            let nome = e.file_name().to_string_lossy().into_owned();
            // Só o que tem mais de 2 min: uma inspeção em curso grava a pasta antes da linha.
            let velho = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|d| d.as_secs() > 120);
            if velho && !conhecidos.contains(&nome) && std::fs::remove_dir_all(e.path()).is_ok() {
                n += 1;
            }
        }
        n
    })
    .await
    .map_err(|e| ErroApi::interno(&format!("plugins: órfãos do estágio: {e}")))
}

/// Rascunho em aberto que passou do prazo vira `vencido`; resolvido há mais de um dia sai
/// (a ligação com a mensagem fica na auditoria).
/// Rascunho em `enviando` há mais que isto volta a `pendente` (o processo caiu no meio do envio;
/// a chave de idempotência `plugin-rascunho-<id>` impede entregar duas vezes).
const PRAZO_ENVIANDO_RASCUNHO_S: i64 = 120;

async fn vencer_rascunhos(nucleo: &NucleoDominio, agora: i64) -> Result<(u64, u64), ErroApi> {
    // R3: `enviando` preso volta a `pendente` (sem registro de início = preso também).
    sqlx::query(
        "UPDATE plugins_rascunhos SET estado = 'pendente' \
          WHERE estado = 'enviando' AND id NOT IN ( \
                SELECT rascunho_id FROM plugins_rascunhos_envio WHERE desde > ?1)",
    )
    .bind(agora - PRAZO_ENVIANDO_RASCUNHO_S)
    .execute(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("recuperar rascunho em envio", e))?;
    // `enviando` não vence (contrato §1.12): só `pendente` no prazo.
    let vencidos = sqlx::query(
        "UPDATE plugins_rascunhos SET estado = 'vencido', resolvido_em = ?1 \
          WHERE estado = 'pendente' AND expira_em <= ?1",
    )
    .bind(agora)
    .execute(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("vencer rascunhos", e))?
    .rows_affected();
    let podados = sqlx::query(
        "DELETE FROM plugins_rascunhos \
          WHERE estado IN ('usado', 'dispensado', 'vencido') AND resolvido_em <= ?1",
    )
    .bind(agora - 86_400)
    .execute(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("podar rascunhos", e))?
    .rows_affected();
    Ok((vencidos, podados))
}

/// Subida (I-2): limpa estágios vencidos e órfãos.
pub(crate) async fn ao_subir(_srv: &Srv, nucleo: &NucleoDominio) -> Result<(), Recusa> {
    let agora = agora_s();
    let r = async {
        limpar_estagios_vencidos(nucleo, agora).await?;
        limpar_estagios_orfaos(nucleo).await?;
        vencer_rascunhos(nucleo, agora).await?;
        revisao::cancelar_abertas_na_subida(nucleo, agora).await?;
        Ok::<(), ErroApi>(())
    }
    .await;
    if let Err(e) = r {
        util::registrar(&format!("plugins: limpeza na subida: {}", e.mensagem));
    }
    Ok(())
}

/// A cada volta da manutenção (I-2): estágios vencidos, rascunhos vencidos e bilhetes vencidos.
pub(crate) async fn manutencao(
    _srv: &Srv,
    nucleo: &NucleoDominio,
    agora_ms: i64,
) -> Vec<(String, u64)> {
    let agora = agora_ms / 1000;
    let mut out = Vec::new();
    match limpar_estagios_vencidos(nucleo, agora).await {
        Ok(n) => out.push(("estagios_vencidos".to_owned(), n)),
        Err(e) => util::registrar(&format!("plugins: limpeza do estágio: {}", e.mensagem)),
    }
    match vencer_rascunhos(nucleo, agora).await {
        Ok((v, p)) => {
            out.push(("rascunhos_vencidos".to_owned(), v));
            out.push(("rascunhos_podados".to_owned(), p));
        }
        Err(e) => util::registrar(&format!("plugins: rascunhos: {}", e.mensagem)),
    }
    out.push(("bilhetes_podados".to_owned(), podar_bilhetes(agora)));
    match revisao::manutencao(nucleo, agora).await {
        Ok((v, p)) => {
            out.push(("revisoes_vencidas".to_owned(), v));
            out.push(("revisoes_podadas".to_owned(), p));
        }
        Err(e) => util::registrar(&format!("plugins: revisões: {}", e.mensagem)),
    }
    out
}

// ------------------------------------------------------------ instalar

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoInstalar {
    inspecao_id: String,
    resumo_sha256: String,
    ///  N2: o parecer que a pessoa viu (tem de ser `aprovado` para este resumo).
    revisao_id: String,
    #[serde(default)]
    concessoes: Vec<ConcessaoPedida>,
    /// Versão nova de um plugin já instalado (mesma pessoa, área e slug).
    #[serde(default)]
    substituir: bool,
    /// Nível 3 (`plugins.instalar_n3`): só para plugin com `processo`.
    #[serde(default)]
    desafio_id: Option<String>,
}

async fn instalar_plugin(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_aparelho_que_muta(&cred)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    exigir_completo(nucleo, &ator).await?;
    let c: CorpoInstalar = json_corpo(&corpo)?;
    if !hex32(&c.inspecao_id) || !hex64(&c.resumo_sha256) || !hex32(&c.revisao_id) {
        return Err(ErroApi::invalido(
            "inspecao_id, resumo_sha256 ou revisao_id fora do formato.",
        ));
    }
    exigir_chave_geral(nucleo, false).await?;
    let resumo = util::sha256_hex(&corpo);
    let rota = "/api/v1/plugins/instalar";
    com_idempotencia(&srv, &ator.pessoa, "POST", rota, &chave, &resumo, || {
        efeito_instalar(&srv, nucleo, &ator, &cred, c)
    })
    .await
}

struct QuarentenaLinha {
    area_id: String,
    pasta_rel: String,
    origem: String,
    origem_conversa: Option<String>,
    manifesto_json: String,
    manifesto_sha256: String,
    arquivos_sha256_json: String,
    resumo_sha256: String,
    expira_em: i64,
    consumido_em: Option<i64>,
}

/// Confere o estágio contra os hashes da quarentena e o move para a cópia instalada.
fn promover_estagio(
    estagio: &Path,
    destino: &Path,
    hashes: &BTreeMap<String, String>,
) -> Result<bool, String> {
    let mut achados = BTreeMap::new();
    let mut pilha = vec![PathBuf::new()];
    while let Some(rel) = pilha.pop() {
        for ent in std::fs::read_dir(estagio.join(&rel)).map_err(|e| e.to_string())? {
            let ent = ent.map_err(|e| e.to_string())?;
            let tipo = ent.file_type().map_err(|e| e.to_string())?;
            let r = rel.join(ent.file_name());
            if tipo.is_dir() {
                pilha.push(r);
            } else if tipo.is_file() {
                let bytes = std::fs::read(estagio.join(&r)).map_err(|e| e.to_string())?;
                let chave = r
                    .to_str()
                    .ok_or_else(|| "caminho não UTF-8 no estágio".to_owned())?
                    .to_owned();
                achados.insert(chave, util::sha256_hex(&bytes));
            } else {
                return Err("entrada estranha no estágio".to_owned());
            }
        }
    }
    if achados != *hashes {
        return Err("estágio diverge do que foi inspecionado".to_owned());
    }
    if destino.exists() {
        // Mesma versão já instalada (mesmo resumo): o conteúdo é idêntico.
        std::fs::remove_dir_all(estagio).map_err(|e| e.to_string())?;
        return Ok(false);
    }
    if let Some(pai) = destino.parent() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(pai)
            .map_err(|e| e.to_string())?;
    }
    std::fs::rename(estagio, destino).map_err(|e| e.to_string())?;
    Ok(true)
}

async fn efeito_instalar(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    c: CorpoInstalar,
) -> Result<Response, ErroApi> {
    let agora = agora_s();
    let linha = sqlx::query(
        "SELECT area_id, pasta_rel, origem, origem_conversa, manifesto_json, manifesto_sha256, \
                arquivos_sha256_json, resumo_sha256, expira_em, consumido_em \
           FROM plugins_quarentena WHERE inspecao_id = ?1 AND pessoa = ?2",
    )
    .bind(&c.inspecao_id)
    .bind(&ator.pessoa)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler quarentena", e))?;
    let nao_achou = || {
        ErroApi::novo(
            404,
            "plugin.inspecao_nao_encontrada",
            "Inspeção não encontrada: inspecione a pasta de novo.",
            false,
        )
    };
    let Some(r) = linha else {
        return Err(nao_achou());
    };
    let g = |e: sqlx::Error| erro_sqlx("ler quarentena", e);
    let q = QuarentenaLinha {
        area_id: r.try_get("area_id").map_err(g)?,
        pasta_rel: r.try_get("pasta_rel").map_err(g)?,
        origem: r.try_get("origem").map_err(g)?,
        origem_conversa: r.try_get("origem_conversa").map_err(g)?,
        manifesto_json: r.try_get("manifesto_json").map_err(g)?,
        manifesto_sha256: r.try_get("manifesto_sha256").map_err(g)?,
        arquivos_sha256_json: r.try_get("arquivos_sha256_json").map_err(g)?,
        resumo_sha256: r.try_get("resumo_sha256").map_err(g)?,
        expira_em: r.try_get("expira_em").map_err(g)?,
        consumido_em: r.try_get("consumido_em").map_err(g)?,
    };
    if q.consumido_em.is_some() {
        return Err(ErroApi::novo(
            409,
            "plugin.inspecao_usada",
            "Esta inspeção já foi usada: inspecione a pasta de novo.",
            false,
        ));
    }
    if q.expira_em <= agora {
        return Err(ErroApi::novo(
            409,
            "plugin.inspecao_vencida",
            "A inspeção venceu: inspecione a pasta de novo.",
            false,
        ));
    }
    if q.resumo_sha256 != c.resumo_sha256 {
        return Err(ErroApi::novo(
            409,
            "plugin.resumo_divergente",
            "O pacote mudou desde a revisão: inspecione de novo.",
            false,
        ));
    }
    // A pessoa ainda é da área (pode ter saído entre inspecionar e instalar).
    nucleo
        .areas_srv
        .autorizar_ativa(ator, &q.area_id, false)
        .await?;
    let manifesto: ManifestoPlugin = serde_json::from_str(&q.manifesto_json)
        .map_err(|e| ErroApi::interno(&format!("plugins: manifesto da quarentena: {e}")))?;
    let concedidas = conferir_concessoes(&manifesto, &c.concessoes).map_err(erro_c4)?;
    // : conversas escolhidas no escopo têm de ser da pessoa e da área do plugin.
    for k in &concedidas {
        if let EscopoConcedido::ConversasEscolhidas(l) =
            escopo_concedido(k.permissao, &k.escopo.to_string())
        {
            for cv in &l {
                if conversa_da_area(srv, ator, cv, &q.area_id).await.is_err() {
                    return Err(ErroApi::novo(
                        422,
                        "plugin.concessao_invalida",
                        "Conversa escolhida fora das tuas conversas desta área.",
                        false,
                    ));
                }
            }
        }
    }
    //  N2: parecer aprovado para este resumo, desta pessoa e área, na política em vigor.
    // Conferido antes de mexer no disco; o gatilho da 100 confere de novo na transação.
    revisao::exigir_aprovada(
        nucleo,
        &c.revisao_id,
        &ator.pessoa,
        &q.area_id,
        &q.resumo_sha256,
    )
    .await?;
    // Nível 3: administrador com Nível 3 para este pacote (antes de qualquer efeito).
    if manifesto.processo.is_some() {
        if !ator.admin() {
            return Err(crate::c4_plugins_n3::n3_so_admin());
        }
        exigir_nivel3(
            srv,
            nucleo,
            ator,
            cred,
            crate::c4_plugins_n3::ACAO_N3_INSTALAR,
            &json!({
                "slug": manifesto.id,
                "area": q.area_id,
                "resumo_sha256": q.resumo_sha256,
            }),
            c.desafio_id.as_deref(),
        )
        .await?;
    }
    let hashes: BTreeMap<String, String> = serde_json::from_str(&q.arquivos_sha256_json)
        .map_err(|e| ErroApi::interno(&format!("plugins: hashes da quarentena: {e}")))?;
    if resumo_pacote_plugin(&hashes) != q.resumo_sha256 {
        return Err(ErroApi::interno(
            "plugins: resumo da quarentena não confere",
        ));
    }

    let existente = sqlx::query(&format!(
        "SELECT {COLUNAS_PLUGIN} FROM plugins_instalados \
          WHERE area_id = ?1 AND escopo = 'pessoal' AND dono_pessoa = ?2 AND slug = ?3"
    ))
    .bind(&q.area_id)
    .bind(&ator.pessoa)
    .bind(&manifesto.id)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler plugin instalado", e))?
    .as_ref()
    .map(plugin_de_linha)
    .transpose()?;
    if let Some(p) = &existente
        && !c.substituir
    {
        return Err(ErroApi::novo(
            409,
            "plugin.ja_instalado",
            "Já existe um plugin com este id nesta área: confirme substituir.",
            false,
        )
        .com_detalhes(json!({ "uid": p.uid, "versao": p.versao })));
    }
    let concessoes_antes = match &existente {
        Some(p) => concessoes_de(nucleo, &p.uid).await?,
        None => BTreeMap::new(),
    };
    let uid = match &existente {
        Some(p) => p.uid.clone(),
        None => id_aleatorio()?,
    };

    // Disco: estágio conferido vira a cópia instalada imutável.
    let estagio = pasta_estagio(nucleo, &c.inspecao_id);
    let destino = pasta_instalada(nucleo, &uid).join(&q.resumo_sha256);
    let (est, dst, hs) = (estagio.clone(), destino.clone(), hashes.clone());
    let criou = tokio::task::spawn_blocking(move || promover_estagio(&est, &dst, &hs))
        .await
        .map_err(|e| ErroApi::interno(&format!("plugins: instalar: {e}")))?
        .map_err(|e| {
            // O motivo (caminho do disco, erro de E/S) fica só no registro do servidor.
            util::registrar(&format!("plugins: estágio divergente: {e}"));
            ErroApi::novo(
                409,
                "plugin.estagio_divergente",
                "Os arquivos inspecionados não estão mais iguais: inspecione de novo.",
                false,
            )
        })?;

    // Ligado só continua ligado se as concessões novas cabem nas antigas (: permissão e
    // escopo; nada se alarga sem a pessoa religar).
    let cabem = concedidas.iter().all(|k: &ConcessaoConferida| {
        concessoes_antes
            .get(k.permissao.as_str())
            .is_some_and(|antigo| {
                escopo_cabe(
                    &escopo_concedido(k.permissao, &k.escopo.to_string()),
                    &escopo_concedido(k.permissao, antigo),
                )
            })
    });
    // Nível 3: versão nova nunca continua ligada (subir a unidade de novo pede Nível 3 no ligar).
    let mesma_versao = existente
        .as_ref()
        .is_some_and(|p| p.resumo_sha256 == q.resumo_sha256);
    let mantem_ligado = existente.as_ref().is_some_and(|p| p.ligado)
        && cabem
        && (manifesto.processo.is_none() || mesma_versao);

    let resultado = gravar_instalacao(
        nucleo,
        ator,
        &c.inspecao_id,
        &c.revisao_id,
        &uid,
        &q,
        &manifesto,
        &concedidas,
        existente.as_ref(),
        mantem_ligado,
        agora,
    )
    .await;
    if let Err(e) = resultado {
        if criou {
            let _ = std::fs::remove_dir_all(&destino);
        }
        return Err(e);
    }
    // Versão anterior sai do disco depois do commit.
    if let Some(p) = &existente
        && p.resumo_sha256 != q.resumo_sha256
        && let Some(velha) = pasta_versao_instalada(&nucleo.pasta_dados, &p.uid, &p.resumo_sha256)
    {
        let _ = std::fs::remove_dir_all(velha);
    }
    drenar_auditoria(srv);

    let p = obter_plugin(nucleo, &uid)
        .await?
        .ok_or_else(|| ErroApi::interno("plugins: plugin instalado sumiu antes da resposta"))?;
    let conc = concessoes_de(nucleo, &uid).await?;
    let origem = crate::c4_ponte::origem_plugins_atual(srv).await;
    Ok(json_resp(
        StatusCode::CREATED,
        json!({
            "ok": true,
            "atualizado": existente.is_some(),
            "plugin": plugin_json(&p, &conc, origem.as_deref(), chave_geral(nucleo).await?)?,
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn gravar_instalacao(
    nucleo: &NucleoDominio,
    ator: &Ator,
    inspecao_id: &str,
    revisao_id: &str,
    uid: &str,
    q: &QuarentenaLinha,
    manifesto: &ManifestoPlugin,
    concedidas: &[ConcessaoConferida],
    existente: Option<&PluginLinha>,
    mantem_ligado: bool,
    agora: i64,
) -> Result<(), ErroApi> {
    let mut tx = nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sqlx("abrir transação", e))?;
    let usou = sqlx::query(
        "UPDATE plugins_quarentena SET consumido_em = ?1 \
          WHERE inspecao_id = ?2 AND pessoa = ?3 AND consumido_em IS NULL AND expira_em > ?1",
    )
    .bind(agora)
    .bind(inspecao_id)
    .bind(&ator.pessoa)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("consumir quarentena", e))?;
    if usou.rows_affected() != 1 {
        return Err(ErroApi::novo(
            409,
            "plugin.inspecao_usada",
            "Esta inspeção já foi usada ou venceu: inspecione a pasta de novo.",
            false,
        ));
    }
    let manifesto_json = serde_json::to_string(manifesto)
        .map_err(|e| ErroApi::interno(&format!("plugins: manifesto: {e}")))?;
    if existente.is_some() {
        sqlx::query(
            "UPDATE plugins_instalados SET origem = ?1, origem_conversa = ?2, nome = ?3, \
             versao = ?4, pasta_rel = ?5, manifesto_json = ?6, manifesto_sha256 = ?7, \
             arquivos_sha256_json = ?8, resumo_sha256 = ?9, ligado = ?10, atualizado_em = ?11, \
             desligado_por = CASE WHEN ?10 = 0 AND ligado = 1 THEN ?12 ELSE desligado_por END, \
             desligado_em = CASE WHEN ?10 = 0 AND ligado = 1 THEN ?11 ELSE desligado_em END \
             WHERE uid = ?13",
        )
        .bind(&q.origem)
        .bind(q.origem_conversa.as_deref())
        .bind(&manifesto.nome)
        .bind(&manifesto.versao)
        .bind(&q.pasta_rel)
        .bind(&manifesto_json)
        .bind(&q.manifesto_sha256)
        .bind(&q.arquivos_sha256_json)
        .bind(&q.resumo_sha256)
        .bind(i64::from(mantem_ligado))
        .bind(agora)
        .bind(&ator.pessoa)
        .bind(uid)
        .execute(&mut *tx)
        .await
        .map_err(|e| erro_sqlx("atualizar plugin", e))?;
        sqlx::query("DELETE FROM plugins_concessoes WHERE plugin_uid = ?1")
            .bind(uid)
            .execute(&mut *tx)
            .await
            .map_err(|e| erro_sqlx("limpar concessões", e))?;
    } else {
        sqlx::query(
            "INSERT INTO plugins_instalados (uid, slug, area_id, escopo, dono_pessoa, origem, \
             origem_conversa, nome, versao, pasta_rel, manifesto_json, manifesto_sha256, \
             arquivos_sha256_json, resumo_sha256, ligado, instalado_por, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'pessoal', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, ?4, ?14, ?14)",
        )
        .bind(uid)
        .bind(&manifesto.id)
        .bind(&q.area_id)
        .bind(&ator.pessoa)
        .bind(&q.origem)
        .bind(q.origem_conversa.as_deref())
        .bind(&manifesto.nome)
        .bind(&manifesto.versao)
        .bind(&q.pasta_rel)
        .bind(&manifesto_json)
        .bind(&q.manifesto_sha256)
        .bind(&q.arquivos_sha256_json)
        .bind(&q.resumo_sha256)
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| erro_sqlx("gravar plugin", e))?;
    }
    //  N2: o parecer que valeu nesta versão (o gatilho recusa o que não for aprovado).
    sqlx::query(
        "INSERT INTO plugins_revisao_instalada (uid, revisao_id, resumo_sha256, politica, \
         instalada_em) VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(uid) DO UPDATE SET revisao_id = excluded.revisao_id, \
         resumo_sha256 = excluded.resumo_sha256, politica = excluded.politica, \
         instalada_em = excluded.instalada_em",
    )
    .bind(uid)
    .bind(revisao_id)
    .bind(&q.resumo_sha256)
    .bind(POLITICA_REVISAO_PLUGIN)
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        if format!("{e}").contains("plugin.revisao_nao_aprovada") {
            revisao::nao_aprovada("ausente")
        } else {
            erro_sqlx("gravar parecer da instalação", e)
        }
    })?;
    for k in concedidas {
        sqlx::query(
            "INSERT INTO plugins_concessoes (plugin_uid, permissao, escopo_json, concedido_por, \
             concedido_em) VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(uid)
        .bind(k.permissao.as_str())
        .bind(k.escopo.to_string())
        .bind(&ator.pessoa)
        .bind(agora)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            // Recusa do gatilho (`trg_plugins_conc_declarada`): é pedido fora do manifesto, não
            // falha interna. `conferir_concessoes` já recusa antes; isto é a defesa do banco.
            if format!("{e}").contains("plugin.permissao_nao_declarada") {
                ErroApi::novo(
                    422,
                    "plugin.concessao_invalida",
                    "Permissão que o manifesto do plugin não declara.",
                    false,
                )
                .com_detalhes(json!({ "permissao": k.permissao.as_str() }))
            } else {
                erro_sqlx("gravar concessão", e)
            }
        })?;
    }
    crate::c4_plugins_n3::ajustar_processo_na_instalacao(
        &mut tx,
        uid,
        manifesto,
        &q.resumo_sha256,
        agora,
    )
    .await?;
    auditar_em(
        &mut tx,
        ator,
        if existente.is_some() {
            "plugin.atualizar"
        } else {
            "plugin.instalar"
        },
        uid,
        &json!({
            "slug": manifesto.id,
            "area": q.area_id,
            "versao": manifesto.versao,
            "resumo_sha256": q.resumo_sha256,
            "revisao_id": revisao_id,
            "origem": q.origem,
            "origem_conversa": q.origem_conversa,
            "concessoes": concedidas.iter().map(|k| json!({
                "permissao": k.permissao.as_str(),
                "escopo": k.escopo,
            })).collect::<Vec<_>>(),
            "ligado": mantem_ligado,
            "nivel": manifesto.nivel(),
        }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("confirmar instalação", e))?;
    Ok(())
}

// ------------------------------------------------------------ ligar / desligar / remover / revogar

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CorpoNivel3 {
    #[serde(default)]
    desafio_id: Option<String>,
}

/// Plugin da pessoa, ou (quando `admin_com_n3` diz a ação) de outra pessoa por administrador com
/// Nível 3. Qualquer outro caso: `403 plugin.sem_acesso`, igual para inexistente.
async fn plugin_para_mudar(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    uid: &str,
    admin_com_n3: Option<(&'static str, Option<&str>)>,
) -> Result<PluginLinha, ErroApi> {
    let Some(p) = obter_plugin(nucleo, uid).await? else {
        return Err(sem_acesso());
    };
    if p.dono_pessoa == ator.pessoa {
        return Ok(p);
    }
    match admin_com_n3 {
        Some((acao, desafio)) if ator.admin() => {
            exigir_nivel3(
                srv,
                nucleo,
                ator,
                cred,
                acao,
                &json!({ "plugin": p.uid }),
                desafio,
            )
            .await?;
            Ok(p)
        }
        _ => Err(sem_acesso()),
    }
}

struct Pedido<'a> {
    ator: Ator,
    nucleo: &'a Arc<NucleoDominio>,
    chave: String,
}

async fn pedido_mudanca<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
) -> Result<Pedido<'a>, ErroApi> {
    exigir_acao(cab)?;
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    exigir_aparelho_que_muta(cred)?;
    let chave = exigir_chave_idempotencia(cab)?;
    exigir_completo(nucleo, &ator).await?;
    Ok(Pedido {
        ator,
        nucleo,
        chave,
    })
}

async fn resposta_plugin(srv: &Srv, nucleo: &NucleoDominio, uid: &str) -> Result<Value, ErroApi> {
    let p = obter_plugin(nucleo, uid)
        .await?
        .ok_or_else(|| ErroApi::interno("plugins: plugin sumiu antes da resposta"))?;
    let c = concessoes_de(nucleo, uid).await?;
    let origem = crate::c4_ponte::origem_plugins_atual(srv).await;
    plugin_json(&p, &c, origem.as_deref(), chave_geral(nucleo).await?)
}

async fn ligar_plugin(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_mudanca(&srv, &ident, &cred, &cab).await?;
    // Nível 1 e 2: o `desafio_id` é ignorado; nível 3 (F4) pede Nível 3 e usa.
    let c: CorpoNivel3 = json_corpo(&corpo)?;
    let uid = id.trim().to_owned();
    let rota = format!("/api/v1/plugins/{uid}/ligar");
    let resumo = util::sha256_hex(&corpo);
    let (nucleo, ator) = (p.nucleo, &p.ator);
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &p.chave,
        &resumo,
        || async {
            // Ligar é só do dono (administrador não liga plugin de ninguém).
            let pl = plugin_para_mudar(&srv, nucleo, ator, &cred, &uid, None).await?;
            exigir_chave_geral(nucleo, false).await?;
            //  N2: só liga a versão com parecer aprovado na política em vigor.
            if !revisao::instalada_vale(pl.revisao_json.as_deref()) {
                return Err(revisao::nao_aprovada("ausente"));
            }
            nucleo
                .areas_srv
                .autorizar_ativa(ator, &pl.area_id, false)
                .await?;
            let manifesto: ManifestoPlugin = serde_json::from_str(&pl.manifesto_json)
                .map_err(|e| ErroApi::interno(&format!("plugins: manifesto gravado: {e}")))?;
            if manifesto.processo.is_none() {
                return mudar_ligado(&srv, nucleo, ator, &pl, true).await;
            }
            // Nível 3 (F4d): flag, admin, Nível 3 `plugins.ligar_n3`, ajudante pela trilha.
            c4_plugins_n3::ligar_n3(
                &srv,
                nucleo,
                ator,
                &cred,
                &c4_plugins_n3::PluginN3 {
                    uid: &pl.uid,
                    dono_pessoa: &pl.dono_pessoa,
                    manifesto: &manifesto,
                    resumo_sha256: &pl.resumo_sha256,
                },
                c.desafio_id.as_deref(),
            )
            .await?;
            let mut conn = nucleo
                .pool_nucleo()
                .acquire()
                .await
                .map_err(|e| erro_sqlx("auditoria", e))?;
            auditar_em(
                &mut conn,
                ator,
                "plugin.ligar",
                &pl.uid,
                &json!({
                    "slug": pl.slug, "area": pl.area_id, "dono": pl.dono_pessoa, "nivel": 3,
                    "resumo_sha256": pl.resumo_sha256,
                }),
            )
            .await?;
            drop(conn);
            drenar_auditoria(&srv);
            Ok(json_resp(
                StatusCode::OK,
                json!({ "ok": true, "plugin": resposta_plugin(&srv, nucleo, &pl.uid).await? }),
            ))
        },
    )
    .await
}

async fn desligar_plugin(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_mudanca(&srv, &ident, &cred, &cab).await?;
    let c: CorpoNivel3 = json_corpo(&corpo)?;
    let uid = id.trim().to_owned();
    let rota = format!("/api/v1/plugins/{uid}/desligar");
    let resumo = util::sha256_hex(&corpo);
    let (nucleo, ator) = (p.nucleo, &p.ator);
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &p.chave,
        &resumo,
        || async {
            let pl = plugin_para_mudar(
                &srv,
                nucleo,
                ator,
                &cred,
                &uid,
                Some(("plugins.desligar", c.desafio_id.as_deref())),
            )
            .await?;
            mudar_ligado(&srv, nucleo, ator, &pl, false).await
        },
    )
    .await
}

async fn mudar_ligado(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    ator: &Ator,
    pl: &PluginLinha,
    ligar: bool,
) -> Result<Response, ErroApi> {
    let agora = agora_s();
    let mut tx = nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sqlx("abrir transação", e))?;
    sqlx::query(
        "UPDATE plugins_instalados SET ligado = ?1, atualizado_em = ?2, \
         desligado_por = CASE WHEN ?1 = 0 THEN ?3 ELSE NULL END, \
         desligado_em = CASE WHEN ?1 = 0 THEN ?2 ELSE NULL END \
         WHERE uid = ?4",
    )
    .bind(i64::from(ligar))
    .bind(agora)
    .bind(&ator.pessoa)
    .bind(&pl.uid)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("ligar plugin", e))?;
    auditar_em(
        &mut tx,
        ator,
        if ligar {
            "plugin.ligar"
        } else {
            "plugin.desligar"
        },
        &pl.uid,
        &json!({ "slug": pl.slug, "area": pl.area_id, "dono": pl.dono_pessoa }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("confirmar ligar", e))?;
    if !ligar {
        // Nível 3: o gatilho da 099 pôs o processo em `parando`; o marcador sai já.
        c4_plugins_n3::drenar_fila(srv, nucleo).await;
    }
    drenar_auditoria(srv);
    Ok(json_resp(
        StatusCode::OK,
        json!({ "ok": true, "plugin": resposta_plugin(srv, nucleo, &pl.uid).await? }),
    ))
}

async fn remover_plugin(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let p = pedido_mudanca(&srv, &ident, &cred, &cab).await?;
    let c: CorpoNivel3 = json_corpo(&corpo)?;
    let uid = id.trim().to_owned();
    let rota = format!("/api/v1/plugins/{uid}");
    let resumo = util::sha256_hex(&corpo);
    let (nucleo, ator) = (p.nucleo, &p.ator);
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "DELETE",
        &rota,
        &p.chave,
        &resumo,
        || async {
            let pl = plugin_para_mudar(
                &srv,
                nucleo,
                ator,
                &cred,
                &uid,
                Some(("plugins.remover", c.desafio_id.as_deref())),
            )
            .await?;
            let mut tx = nucleo
                .pool_nucleo()
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| erro_sqlx("abrir transação", e))?;
            sqlx::query("DELETE FROM plugins_instalados WHERE uid = ?1")
                .bind(&pl.uid)
                .execute(&mut *tx)
                .await
                .map_err(|e| erro_sqlx("remover plugin", e))?;
            auditar_em(
                &mut tx,
                ator,
                "plugin.remover",
                &pl.uid,
                &json!({ "slug": pl.slug, "area": pl.area_id, "dono": pl.dono_pessoa }),
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| erro_sqlx("confirmar remoção", e))?;
            c4_plugins_n3::drenar_fila(&srv, nucleo).await;
            let _ = std::fs::remove_dir_all(pasta_instalada(nucleo, &pl.uid));
            drenar_auditoria(&srv);
            Ok(json_resp(
                StatusCode::OK,
                json!({ "ok": true, "uid": pl.uid, "removido": true }),
            ))
        },
    )
    .await
}

async fn revogar_concessao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxumPath((id, nome)): AxumPath<(String, String)>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let p = pedido_mudanca(&srv, &ident, &cred, &cab).await?;
    let Some(perm) = PermissaoPlugin::parsear(nome.trim()) else {
        return Err(ErroApi::invalido("Permissão desconhecida."));
    };
    let uid = id.trim().to_owned();
    let rota = format!("/api/v1/plugins/{uid}/concessoes/{}", perm.as_str());
    let resumo = util::sha256_hex(b"");
    let (nucleo, ator) = (p.nucleo, &p.ator);
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "DELETE",
        &rota,
        &p.chave,
        &resumo,
        || async {
            let pl = plugin_para_mudar(&srv, nucleo, ator, &cred, &uid, None).await?;
            let mut tx = nucleo
                .pool_nucleo()
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| erro_sqlx("abrir transação", e))?;
            let r = sqlx::query(
                "DELETE FROM plugins_concessoes WHERE plugin_uid = ?1 AND permissao = ?2",
            )
            .bind(&pl.uid)
            .bind(perm.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| erro_sqlx("revogar concessão", e))?;
            if r.rows_affected() == 0 {
                return Err(ErroApi::novo(
                    404,
                    "plugin.concessao_inexistente",
                    "Esta permissão não estava concedida.",
                    false,
                ));
            }
            auditar_em(
                &mut tx,
                ator,
                "plugin.revogar",
                &pl.uid,
                &json!({ "slug": pl.slug, "area": pl.area_id, "permissao": perm.as_str() }),
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| erro_sqlx("confirmar revogação", e))?;
            drenar_auditoria(&srv);
            Ok(json_resp(
                StatusCode::OK,
                json!({ "ok": true, "plugin": resposta_plugin(&srv, nucleo, &pl.uid).await? }),
            ))
        },
    )
    .await
}

// ------------------------------------------------------------ ponte

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPonte {
    acao: AcaoPontePlugin,
    #[serde(default)]
    args: Value,
}

/// `pessoa\0uid` → (minuto, chamadas no minuto).
type JanelaPonte = HashMap<String, (i64, u32)>;

static JANELA_PONTE: LazyLock<Mutex<JanelaPonte>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Pedidos da ponte em voo por pessoa e plugin (M3): o quinto simultâneo é `429`.
const MAX_EM_VOO_PONTE: u32 = 4;

static EM_VOO_PONTE: LazyLock<Mutex<HashMap<String, u32>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Vaga ocupada enquanto o pedido da ponte roda; solta ao sair (inclusive por erro).
struct VagaPonte(String);

impl Drop for VagaPonte {
    fn drop(&mut self) {
        if let Ok(mut m) = EM_VOO_PONTE.lock()
            && let Some(n) = m.get_mut(&self.0)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.0);
            }
        }
    }
}

fn tomar_vaga_ponte(pessoa: &str, uid: &str) -> Result<VagaPonte, ErroApi> {
    let chave = format!("{pessoa}\0{uid}");
    let mut m = EM_VOO_PONTE
        .lock()
        .map_err(|_| ErroApi::interno("plugins: trava dos pedidos em voo"))?;
    let n = m.entry(chave.clone()).or_insert(0);
    if *n >= MAX_EM_VOO_PONTE {
        return Err(ErroApi::novo(
            429,
            "plugin.ponte_em_voo",
            "Pedidos demais deste plugin ao mesmo tempo.",
            true,
        )
        .com_detalhes(json!({ "maximo": MAX_EM_VOO_PONTE, "retry_after_s": 1 })));
    }
    *n += 1;
    Ok(VagaPonte(chave))
}

/// Teto por pessoa e plugin, janela fixa de 60 s.
fn conferir_teto_ponte(pessoa: &str, uid: &str) -> Result<(), ErroApi> {
    let minuto = agora_s() / 60;
    let mut m = JANELA_PONTE
        .lock()
        .map_err(|_| ErroApi::interno("plugins: trava da janela da ponte"))?;
    if m.len() > 10_000 {
        m.retain(|_, (min, _)| *min == minuto);
    }
    let e = m.entry(format!("{pessoa}\0{uid}")).or_insert((minuto, 0));
    if e.0 != minuto {
        *e = (minuto, 0);
    }
    e.1 += 1;
    if e.1 > TETO_PONTE_MINUTO {
        return Err(ErroApi::novo(
            429,
            "plugin.ponte_limite",
            "Muitas chamadas deste plugin agora; espere um minuto.",
            true,
        )
        .com_detalhes(json!({ "retry_after_s": 60 - agora_s().rem_euclid(60) })));
    }
    Ok(())
}

/// Conversa da pessoa, na área do plugin. Fora disso, `403 plugin.conversa_fora` (sem dizer se
/// a conversa existe).
async fn conversa_da_area(
    srv: &Srv,
    ator: &Ator,
    conversa: &str,
    area: &str,
) -> Result<Value, ErroApi> {
    let fora = || {
        ErroApi::novo(
            403,
            "plugin.conversa_fora",
            "Conversa fora do alcance deste plugin.",
            false,
        )
    };
    let s = api::sessao_autorizada(srv, ator, conversa, false)
        .await
        .map_err(|_| fora())?;
    if !api::sessao_na_area(srv, &s, area) {
        return Err(fora());
    }
    Ok(s)
}

async fn ponte_plugin(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    if corpo.len() > MAX_CORPO_PONTE {
        return Err(ErroApi::novo(
            413,
            "plugin.ponte_corpo_grande",
            "Pedido do plugin grande demais.",
            false,
        ));
    }
    let c: CorpoPonte = json_corpo(&corpo)?;
    let uid = id.trim().to_owned();
    // Inexistente ou de outra pessoa: a mesma recusa (nem o administrador usa plugin alheio).
    let Some(pl) = obter_plugin(nucleo, &uid).await? else {
        return Err(sem_acesso());
    };
    if pl.dono_pessoa != ator.pessoa {
        return Err(sem_acesso());
    }
    conferir_teto_ponte(&ator.pessoa, &pl.uid)?;
    let _vaga = tomar_vaga_ponte(&ator.pessoa, &pl.uid)?;
    if !pl.ligado {
        return Err(ErroApi::novo(
            403,
            "plugin.desligado",
            "Este plugin está desligado.",
            false,
        ));
    }
    // A ponte só existe para a vista (nível 2).
    exigir_chave_geral(nucleo, true).await?;
    nucleo
        .areas_srv
        .autorizar_ativa(&ator, &pl.area_id, false)
        .await?;
    //  B4: recusa de permissão, de arquivo e de conversa também vai para a auditoria (é o
    // sinal de plugin sondando); o resto das recusas é de formato e não diz nada do plugin.
    match executar_ponte(&srv, nucleo, &ator, &pl, &c).await {
        Ok((resposta, detalhe)) => {
            auditar_ponte(&srv, nucleo, &ator, &pl, c.acao, None, &detalhe).await?;
            Ok(json_resp(StatusCode::OK, resposta))
        }
        Err(e) => {
            if matches!(
                e.codigo.as_str(),
                "plugin.permissao_negada"
                    | "plugin.arquivo_fora"
                    | "plugin.conversa_fora"
                    | "plugin.rascunho_pendente"
            ) {
                auditar_ponte(
                    &srv,
                    nucleo,
                    &ator,
                    &pl,
                    c.acao,
                    Some(e.codigo.as_str()),
                    &Value::Null,
                )
                .await?;
            }
            Err(e)
        }
    }
}

/// Toda chamada atendida (e as recusas que importam) vai para a auditoria, sem o conteúdo.
async fn auditar_ponte(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    ator: &Ator,
    pl: &PluginLinha,
    acao: AcaoPontePlugin,
    recusa: Option<&str>,
    detalhe: &Value,
) -> Result<(), ErroApi> {
    let mut conn = nucleo
        .pool_nucleo()
        .acquire()
        .await
        .map_err(|e| erro_sqlx("auditoria", e))?;
    let nome = match recusa {
        None => format!("plugin.ponte.{}", acao.as_str()),
        Some(_) => format!("plugin.ponte_recusa.{}", acao.as_str()),
    };
    auditar_em(
        &mut conn,
        ator,
        &nome,
        &pl.uid,
        &json!({ "area": pl.area_id, "slug": pl.slug, "detalhe": detalhe, "recusa": recusa }),
    )
    .await?;
    drop(conn);
    drenar_auditoria(srv);
    Ok(())
}

async fn executar_ponte(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    ator: &Ator,
    pl: &PluginLinha,
    c: &CorpoPonte,
) -> Result<(Value, Value), ErroApi> {
    // `app.chamar` (nível 3) não usa concessão: confere processo, flag e dono admin; o escopo
    // fica `Nenhum` (não alcança conversa nem arquivo).
    //  (N2/v3): o escopo concedido é conferido em toda chamada (forma inválida = nada).
    let escopo = match c.acao.permissao() {
        None => EscopoConcedido::Nenhum,
        Some(permissao) => {
            let escopo: Option<String> = sqlx::query_scalar(
                "SELECT escopo_json FROM plugins_concessoes WHERE plugin_uid = ?1 AND permissao = ?2",
            )
            .bind(&pl.uid)
            .bind(permissao.as_str())
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("ler concessão", e))?;
            let escopo = escopo.ok_or_else(|| {
                ErroApi::novo(
                    403,
                    "plugin.permissao_negada",
                    "Este plugin não tem essa permissão.",
                    false,
                )
                .com_detalhes(json!({ "permissao": permissao.as_str() }))
            })?;
            escopo_concedido(permissao, &escopo)
        }
    };
    //  M3: `args` conferidos campo a campo por ação (campo desconhecido, tipo errado ou
    // `limite` fora de 1..50 → `400 plugin.args_invalidos`).
    let args = conferir_args_ponte(c.acao, &c.args).map_err(erro_c4)?;
    let conversa_no_escopo = |cv: &str| -> Result<(), ErroApi> {
        if escopo.alcanca_conversa(cv) {
            Ok(())
        } else {
            Err(ErroApi::novo(
                403,
                "plugin.conversa_fora",
                "Conversa fora do escopo concedido a este plugin.",
                false,
            ))
        }
    };

    Ok(match args {
        ArgsPontePlugin::AppChamar { args } => {
            c4_plugins_n3::chamar_app(srv, nucleo, ator, &pl.uid, &args).await?
        }
        ArgsPontePlugin::ConversasListar { limite } => {
            let limite = limite
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(MAX_CONVERSAS_PONTE);
            let todas: Vec<(String, Value)> = srv
                .banco
                .listar(crate::banco::SESSOES)
                .map_err(|e| ErroApi::interno(&e))?;
            let mut lista: Vec<Value> = todas
                .into_iter()
                .map(|(_, s)| s)
                .filter(|s| s["dono_sessao"].as_str() == Some(ator.pessoa.as_str()))
                .filter(|s| api::sessao_na_area(srv, s, &pl.area_id))
                .filter(|s| {
                    s["sessao"]
                        .as_str()
                        .is_some_and(|id| escopo.alcanca_conversa(id))
                })
                .collect();
            lista.sort_by(|a, b| {
                let k = |s: &Value| {
                    s["ultima_atividade"]
                        .as_str()
                        .or_else(|| s["criada_em"].as_str())
                        .unwrap_or_default()
                        .to_owned()
                };
                k(b).cmp(&k(a))
            });
            let conversas: Vec<Value> = lista
                .iter()
                .take(limite)
                .map(|s| {
                    json!({
                        "conversa": s["sessao"],
                        "titulo": s.get("titulo").cloned().unwrap_or(Value::Null),
                        "estado": s["estado"],
                        "agente": s["agente"],
                        "criada_em": s["criada_em"],
                        "ultima_atividade": s["ultima_atividade"],
                    })
                })
                .collect();
            let n = conversas.len();
            (
                json!({ "ok": true, "conversas": conversas }),
                json!({ "quantas": n }),
            )
        }
        ArgsPontePlugin::ConversaAbrir { conversa } => {
            conversa_no_escopo(&conversa)?;
            let s = conversa_da_area(srv, ator, &conversa, &pl.area_id).await?;
            //  M3: o servidor não navega nada; devolve o pedido para a tela, que só abre
            // depois de um clique da pessoa num aviso do próprio portal (nunca sozinha).
            (
                json!({
                    "ok": true,
                    "abrir": {
                        "conversa": conversa,
                        "titulo": s.get("titulo").cloned().unwrap_or(Value::Null),
                        "requer_clique_humano": true,
                    }
                }),
                json!({ "conversa": conversa }),
            )
        }
        ArgsPontePlugin::MensagemRascunho { texto, conversa } => {
            if let Some(cv) = conversa.as_deref() {
                conversa_no_escopo(cv)?;
                conversa_da_area(srv, ator, cv, &pl.area_id).await?;
            }
            let sinais = conferir_rascunho_plugin(&texto).map_err(erro_c4)?;
            let r = gravar_rascunho(nucleo, ator, pl, &texto, conversa.as_deref()).await?;
            let bytes = texto.len();
            (
                //  A2: o texto não volta pela ponte. A tela busca por id
                // (`GET /plugins/rascunhos/{id}`) e mostra num cartão próprio; o envio é do
                // servidor (`POST /plugins/rascunhos/{id}/enviar`).
                json!({
                    "ok": true,
                    "rascunho": {
                        "id": r.0,
                        "expira_em": r.1,
                        "conversa": conversa,
                        "bytes": bytes,
                        "sinais_m73": sinais,
                    }
                }),
                json!({ "rascunho": r.0, "conversa": conversa, "bytes": bytes }),
            )
        }
        ArgsPontePlugin::ArquivoLer { caminho } => {
            let cam = arquivos::validar_caminho_relativo(&caminho, false)?;
            if !escopo.alcanca_arquivo(&cam)
                || arquivos::classificar_sensivel(&cam) != NivelSensivel::Normal
            {
                let (pastas, padroes) = match &escopo {
                    EscopoConcedido::Arquivos { pastas, padroes } => {
                        (pastas.clone(), padroes.clone())
                    }
                    _ => (Vec::new(), Vec::new()),
                };
                return Err(ErroApi::novo(
                    403,
                    "plugin.arquivo_fora",
                    "Arquivo fora das pastas e tipos concedidos a este plugin.",
                    false,
                )
                .com_detalhes(json!({ "pastas": pastas, "padroes": padroes })));
            }
            let raiz = nucleo
                .areas_srv
                .caminho_area_sync(&pl.area_id)
                .map(PathBuf::from)
                .ok_or_else(|| ErroApi::interno("plugins: área sem caminho"))?;
            let cam_ler = cam.clone();
            let lido = tokio::task::spawn_blocking(move || {
                arquivos::ler_regular_confinado(&raiz, &cam_ler, MAX_BYTES_LEITURA_PLUGIN + 1)
            })
            .await
            .map_err(|e| ErroApi::interno(&format!("plugins: leitura: {e}")))?;
            // R3: link simbólico (ELOOP) ou caminho que escapa da área (EXDEV) é
            // `arquivo_fora`, como arquivo fora do escopo; o resto é "não encontrado".
            let bytes = lido.map_err(|e| {
                if e == rustix::io::Errno::LOOP || e == rustix::io::Errno::XDEV {
                    ErroApi::novo(
                        403,
                        "plugin.arquivo_fora",
                        "Arquivo fora das pastas e tipos concedidos a este plugin.",
                        false,
                    )
                } else {
                    ErroApi::novo(
                        404,
                        "plugin.arquivo_nao_encontrado",
                        "Arquivo não encontrado.",
                        false,
                    )
                }
            })?;
            if bytes.len() > MAX_BYTES_LEITURA_PLUGIN {
                return Err(ErroApi::novo(
                    413,
                    "plugin.arquivo_grande_demais",
                    "Arquivo grande demais para o plugin ler.",
                    false,
                ));
            }
            let texto = String::from_utf8(bytes).map_err(|_| {
                ErroApi::novo(
                    415,
                    "plugin.arquivo_binario",
                    "O plugin só lê arquivo de texto.",
                    false,
                )
            })?;
            let sinais = nucleo_agenda::c6::redacao::detectar_sinais_m73(&texto);
            let n = texto.len();
            (
                json!({
                    "ok": true,
                    "arquivo": { "caminho": cam, "texto": texto, "bytes": n, "sinais_m73": sinais }
                }),
                json!({ "caminho": cam, "bytes": n }),
            )
        }
    })
}

// ------------------------------------------------------------ rascunho por id (A2)

/// Prazo do rascunho de plugin (como `apps_rascunhos`).
const PRAZO_RASCUNHO_PLUGIN_S: i64 = 600;

fn rascunho_inexistente() -> ErroApi {
    ErroApi::novo(
        404,
        "plugin.rascunho_inexistente",
        "Rascunho não encontrado.",
        false,
    )
}

/// Grava o rascunho pedido pela ponte. Um em aberto por plugin: o segundo é `409
/// plugin.rascunho_pendente` (o plugin não troca o texto debaixo do clique da pessoa).
///  N5: depois de dispensar, o mesmo plugin fica este tempo sem criar rascunho.
const PAUSA_RASCUNHO_DISPENSADO_S: i64 = 30;

async fn gravar_rascunho(
    nucleo: &NucleoDominio,
    ator: &Ator,
    pl: &PluginLinha,
    texto: &str,
    conversa: Option<&str>,
) -> Result<(String, i64), ErroApi> {
    let agora = agora_s();
    let id = id_aleatorio()?;
    let expira = agora + PRAZO_RASCUNHO_PLUGIN_S;
    let mut tx = nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sqlx("abrir transação", e))?;
    sqlx::query(
        "UPDATE plugins_rascunhos SET estado = 'vencido', resolvido_em = ?1 \
          WHERE plugin_uid = ?2 AND estado = 'pendente' AND expira_em <= ?1",
    )
    .bind(agora)
    .bind(&pl.uid)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("vencer rascunho", e))?;
    let aberto: Option<String> = sqlx::query_scalar(
        "SELECT id FROM plugins_rascunhos \
          WHERE plugin_uid = ?1 AND estado IN ('pendente', 'enviando')",
    )
    .bind(&pl.uid)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("ler rascunho aberto", e))?;
    if let Some(r) = aberto {
        return Err(ErroApi::novo(
            409,
            "plugin.rascunho_pendente",
            "Já há um rascunho deste plugin esperando a pessoa.",
            false,
        )
        .com_detalhes(json!({ "rascunho": r })));
    }
    //  N5: a pessoa dispensou há pouco: o plugin espera antes de mostrar outro cartão (não
    // volta em laço).
    let dispensado: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(resolvido_em) FROM plugins_rascunhos \
          WHERE plugin_uid = ?1 AND estado = 'dispensado' AND resolvido_em > ?2",
    )
    .bind(&pl.uid)
    .bind(agora - PAUSA_RASCUNHO_DISPENSADO_S)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("ler rascunho dispensado", e))?;
    if let Some(em) = dispensado {
        return Err(ErroApi::novo(
            429,
            "plugin.rascunho_pausa",
            "A pessoa acabou de dispensar um rascunho deste plugin: espere um pouco.",
            true,
        )
        .com_detalhes(
            json!({ "retry_after_s": (em + PAUSA_RASCUNHO_DISPENSADO_S - agora).max(1) }),
        ));
    }
    sqlx::query(
        "INSERT INTO plugins_rascunhos (id, plugin_uid, pessoa, texto, texto_sha256, conversa, \
         criado_em, expira_em) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(&id)
    .bind(&pl.uid)
    .bind(&ator.pessoa)
    .bind(texto)
    .bind(util::sha256_hex(texto.as_bytes()))
    .bind(conversa)
    .bind(agora)
    .bind(expira)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("gravar rascunho", e))?;
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("confirmar rascunho", e))?;
    Ok((id, expira))
}

struct RascunhoLinha {
    id: String,
    plugin_uid: String,
    texto: String,
    texto_sha256: String,
    conversa: Option<String>,
    estado: String,
    criado_em: i64,
    expira_em: i64,
}

/// `id, plugin_uid, texto, texto_sha256, conversa, estado, criado_em, expira_em`.
type TuplaRascunho = (
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    i64,
    i64,
);

/// Rascunho da própria pessoa (de outra pessoa ou inexistente: o mesmo `404`).
async fn obter_rascunho(
    nucleo: &NucleoDominio,
    ator: &Ator,
    id: &str,
) -> Result<RascunhoLinha, ErroApi> {
    if !hex32(id) {
        return Err(rascunho_inexistente());
    }
    let r: Option<TuplaRascunho> = sqlx::query_as(
        "SELECT id, plugin_uid, texto, texto_sha256, conversa, estado, criado_em, expira_em \
               FROM plugins_rascunhos WHERE id = ?1 AND pessoa = ?2",
    )
    .bind(id)
    .bind(&ator.pessoa)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler rascunho", e))?;
    let Some((id, plugin_uid, texto, texto_sha256, conversa, estado, criado_em, expira_em)) = r
    else {
        return Err(rascunho_inexistente());
    };
    Ok(RascunhoLinha {
        id,
        plugin_uid,
        texto,
        texto_sha256,
        conversa,
        estado,
        criado_em,
        expira_em,
    })
}

/// `GET /plugins/rascunhos/{id}`: o texto para o cartão "do plugin {nome} · Usar / Dispensar".
async fn ler_rascunho(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    let r = obter_rascunho(nucleo, &ator, id.trim()).await?;
    let Some(pl) = obter_plugin(nucleo, &r.plugin_uid).await? else {
        return Err(rascunho_inexistente());
    };
    nucleo
        .areas_srv
        .autorizar_ativa(&ator, &pl.area_id, false)
        .await?;
    let estado = if r.estado == "pendente" && r.expira_em <= agora_s() {
        "vencido".to_owned()
    } else {
        r.estado.clone()
    };
    let sinais = nucleo_agenda::c6::redacao::detectar_sinais_m73(&r.texto);
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "rascunho": {
                "id": r.id,
                "plugin": { "uid": pl.uid, "nome": pl.nome, "slug": pl.slug },
                "texto": r.texto,
                "texto_sha256": r.texto_sha256,
                "bytes": r.texto.len(),
                "conversa": r.conversa,
                "estado": estado,
                "criado_em": r.criado_em,
                "expira_em": r.expira_em,
                "sinais_m73": sinais,
                "origem": "plugin",
                "conta_como_prova_cm28": false,
            }
        }),
    ))
}

/// `(id, plugin_uid, nome, slug, conversa, bytes, criado_em, expira_em)`.
type LinhaRascunhoLista = (
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    i64,
    i64,
);

/// Teto da lista de rascunhos pendentes (um em aberto por plugin; folga para muitos plugins).
const MAX_RASCUNHOS_LISTA: i64 = 50;

/// `GET /plugins/rascunhos?area=` (pedido das telas): os rascunhos **pendentes** e no
/// prazo da pessoa na área, para a tela reabrir os cartões depois de recarregar. Sem texto (o
/// texto vem por [`ler_rascunho`], que é o que o cartão mostra). Plugin desligado, de outra pessoa
/// ou com a chave geral desligada não aparece (o envio seria recusado do mesmo jeito).
async fn listar_rascunhos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    uri: Uri,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    let q = api::consulta(&uri);
    let Some(area) = api::param(&q, "area")
        .map(str::trim)
        .filter(|a| !a.is_empty())
    else {
        return Err(ErroApi::invalido("Informe ?area=."));
    };
    let (reg, _) = nucleo.areas_srv.autorizar_ativa(&ator, area, false).await?;
    let mut rascunhos = Vec::new();
    if chave_geral(nucleo).await?.plugins {
        let linhas: Vec<LinhaRascunhoLista> = sqlx::query_as(
            "SELECT r.id, p.uid, p.nome, p.slug, r.conversa, length(CAST(r.texto AS BLOB)), \
                        r.criado_em, r.expira_em \
                   FROM plugins_rascunhos r JOIN plugins_instalados p ON p.uid = r.plugin_uid \
                  WHERE r.pessoa = ?1 AND p.dono_pessoa = ?1 AND p.area_id = ?2 \
                    AND p.escopo = 'pessoal' AND p.ligado = 1 \
                    AND r.estado = 'pendente' AND r.expira_em > ?3 \
                  ORDER BY r.criado_em DESC, r.id \
                  LIMIT ?4",
        )
        .bind(&ator.pessoa)
        .bind(&reg.id)
        .bind(agora_s())
        .bind(MAX_RASCUNHOS_LISTA)
        .fetch_all(nucleo.pool_nucleo())
        .await
        .map_err(|e| erro_sqlx("listar rascunhos", e))?;
        for (id, uid, nome, slug, conversa, bytes, criado_em, expira_em) in linhas {
            rascunhos.push(json!({
                "id": id,
                "plugin": { "uid": uid, "nome": nome, "slug": slug },
                "conversa": conversa,
                "bytes": bytes,
                "criado_em": criado_em,
                "expira_em": expira_em,
            }));
        }
    }
    Ok(json_resp(
        StatusCode::OK,
        json!({ "ok": true, "area": reg.id, "rascunhos": rascunhos }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEnviarRascunho {
    conversa: String,
    texto_sha256: String,
}

/// `POST /plugins/rascunhos/{id}/enviar` (clique da pessoa no cartão). O servidor manda o texto
/// guardado, cercado como conteúdo de terceiro com o nome do plugin, pela mesma
/// `api::enviar_na_sessao` da rota de mensagens, sem `visto_ate` (nunca é prova CM-28), e liga
/// plugin, rascunho e mensagem na auditoria (`plugin.rascunho.enviar`).
async fn enviar_rascunho(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    exigir_completo(nucleo, &ator).await?;
    let c: CorpoEnviarRascunho = json_corpo(&corpo)?;
    let id = id.trim().to_owned();
    let rota = format!("/api/v1/plugins/rascunhos/{id}/enviar");
    let resumo = util::sha256_hex(&corpo);
    let ator = &ator;
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        &rota,
        &chave,
        &resumo,
        || async { efeito_enviar_rascunho(&srv, nucleo, ator, &id, c).await },
    )
    .await
}

async fn efeito_enviar_rascunho(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    ator: &Ator,
    id: &str,
    c: CorpoEnviarRascunho,
) -> Result<Response, ErroApi> {
    let r = obter_rascunho(nucleo, ator, id).await?;
    if r.estado != "pendente" {
        return Err(ErroApi::novo(
            409,
            "plugin.rascunho_resolvido",
            "Este rascunho já foi usado, dispensado ou venceu.",
            false,
        )
        .com_detalhes(json!({ "estado": r.estado })));
    }
    let agora = agora_s();
    if r.expira_em <= agora {
        vencer_rascunhos(nucleo, agora).await?;
        return Err(ErroApi::novo(
            410,
            "plugin.rascunho_vencido",
            "Este rascunho venceu; peça outro ao plugin.",
            false,
        ));
    }
    if c.texto_sha256 != r.texto_sha256 {
        return Err(ErroApi::novo(
            409,
            "plugin.rascunho_divergente",
            "O texto mostrado não é o guardado; abra o rascunho de novo.",
            false,
        ));
    }
    let conversa = c.conversa.trim().to_owned();
    if r.conversa.as_deref().is_some_and(|x| x != conversa) {
        return Err(ErroApi::novo(
            409,
            "plugin.rascunho_outra_conversa",
            "Este rascunho é de outra conversa.",
            false,
        )
        .com_detalhes(json!({ "conversa": r.conversa })));
    }
    let Some(pl) = obter_plugin(nucleo, &r.plugin_uid).await? else {
        return Err(rascunho_inexistente());
    };
    if pl.dono_pessoa != ator.pessoa {
        return Err(rascunho_inexistente());
    }
    if !pl.ligado {
        return Err(ErroApi::novo(
            403,
            "plugin.desligado",
            "Este plugin está desligado.",
            false,
        ));
    }
    exigir_chave_geral(nucleo, false).await?;
    nucleo
        .areas_srv
        .autorizar_ativa(ator, &pl.area_id, false)
        .await?;
    conversa_da_area(srv, ator, &conversa, &pl.area_id).await?;
    // : a conversa tem de estar no escopo de `mensagem.rascunho` (revogada: nada alcança).
    let escopo_rascunho: Option<String> = sqlx::query_scalar(
        "SELECT escopo_json FROM plugins_concessoes WHERE plugin_uid = ?1 AND permissao = ?2",
    )
    .bind(&pl.uid)
    .bind(PermissaoPlugin::MensagemRascunho.as_str())
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler concessão do rascunho", e))?;
    let alcanca = escopo_rascunho.is_some_and(|e| {
        escopo_concedido(PermissaoPlugin::MensagemRascunho, &e).alcanca_conversa(&conversa)
    });
    if !alcanca {
        return Err(ErroApi::novo(
            403,
            "plugin.conversa_fora",
            "Conversa fora do escopo concedido a este plugin.",
            false,
        ));
    }

    // Toma o rascunho (pendente → enviando): dois cliques não mandam duas vezes. R3:
    // guarda desde quando, para a manutenção devolver a `pendente` se o processo cair no meio.
    let mut tx = nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sqlx("abrir transação", e))?;
    let tomou = sqlx::query(
        "UPDATE plugins_rascunhos SET estado = 'enviando' WHERE id = ?1 AND estado = 'pendente'",
    )
    .bind(&r.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("tomar rascunho", e))?
    .rows_affected();
    if tomou == 1 {
        sqlx::query(
            "INSERT INTO plugins_rascunhos_envio (rascunho_id, desde) VALUES (?1, ?2) \
             ON CONFLICT(rascunho_id) DO UPDATE SET desde = excluded.desde",
        )
        .bind(&r.id)
        .bind(agora_s())
        .execute(&mut *tx)
        .await
        .map_err(|e| erro_sqlx("marcar envio do rascunho", e))?;
    }
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("confirmar tomada do rascunho", e))?;
    if tomou == 0 {
        return Err(ErroApi::novo(
            409,
            "plugin.rascunho_resolvido",
            "Este rascunho já está sendo enviado.",
            false,
        ));
    }
    let origem = format!("plugin {} ({}), rascunho {}", pl.nome, pl.slug, r.id);
    let texto = nucleo_codemode::codemode::cercar_conteudo_terceiro(&origem, &r.texto);
    let mut cab_envio = HeaderMap::new();
    // A mesma chave para o mesmo rascunho: o nó nunca recebe o rascunho duas vezes.
    if let Ok(v) = HeaderValue::from_str(&format!("plugin-rascunho-{}", r.id)) {
        cab_envio.insert("idempotency-key", v);
    }
    let envio =
        api::enviar_na_sessao(srv, ator, &conversa, &json!({ "texto": texto }), &cab_envio).await;
    let (entrega, resposta_no) = match envio {
        Ok(v) => ("aceita", v),
        // O nó recebeu e ainda não respondeu: conta como enviado (a mesma chave não repete).
        Err(resp) if resp.status() == StatusCode::ACCEPTED => ("pendente", Value::Null),
        Err(resp) => {
            // Não saiu: o rascunho volta a pendente para a pessoa tentar de novo.
            let _ = sqlx::query(
                "UPDATE plugins_rascunhos SET estado = 'pendente' \
                  WHERE id = ?1 AND estado = 'enviando'",
            )
            .bind(&r.id)
            .execute(nucleo.pool_nucleo())
            .await;
            return Ok(*resp);
        }
    };
    //  N5: a mensagem já saiu. Marcar `usado` e auditar vão juntos; se o banco falhar,
    // tenta de novo (a resposta é `200` porque a mensagem saiu; o registro diz o que faltou).
    let evento = resposta_no.get("evento_id").cloned().unwrap_or(Value::Null);
    let mut falha = None;
    for tentativa in 0..3u64 {
        if tentativa > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(200 * tentativa)).await;
        }
        let feito = async {
            let mut tx = nucleo
                .pool_nucleo()
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| erro_sqlx("abrir transação", e))?;
            let marcou = sqlx::query(
                "UPDATE plugins_rascunhos SET estado = 'usado', resolvido_em = ?1, \
                 enviado_conversa = ?2 WHERE id = ?3 AND estado = 'enviando'",
            )
            .bind(agora_s())
            .bind(&conversa)
            .bind(&r.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| erro_sqlx("marcar rascunho usado", e))?
            .rows_affected();
            if marcou != 1 {
                // O rascunho saiu de `enviando` por outro caminho (plugin removido, por
                // exemplo): a mensagem saiu do mesmo jeito e a auditoria diz isso.
                util::registrar(&format!(
                    "plugins: rascunho {} enviado mas não estava mais em envio",
                    r.id
                ));
            }
            auditar_em(
                &mut tx,
                ator,
                "plugin.rascunho.enviar",
                &pl.uid,
                &json!({
                    "area": pl.area_id,
                    "slug": pl.slug,
                    "rascunho": r.id,
                    "conversa": conversa,
                    "texto_sha256": r.texto_sha256,
                    "entrega": entrega,
                    "evento": evento,
                    "marcado_usado": marcou == 1,
                }),
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| erro_sqlx("confirmar envio do rascunho", e))?;
            Ok::<(), ErroApi>(())
        }
        .await;
        match feito {
            Ok(()) => {
                falha = None;
                break;
            }
            Err(e) => falha = Some(e.mensagem),
        }
    }
    if let Some(m) = falha {
        util::registrar(&format!(
            "plugins: rascunho {} enviado, mas marcar e auditar falhou: {m}",
            r.id
        ));
    }
    drenar_auditoria(srv);
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "rascunho": { "id": r.id, "estado": "usado", "conversa": conversa },
            "entrega": entrega,
            "conta_como_prova_cm28": false,
        }),
    ))
}

/// `POST /plugins/rascunhos/{id}/dispensar`: a pessoa descarta o cartão.
async fn dispensar_rascunho(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    let r = obter_rascunho(nucleo, &ator, id.trim()).await?;
    let mut tx = nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sqlx("abrir transação", e))?;
    let n = sqlx::query(
        "UPDATE plugins_rascunhos SET estado = 'dispensado', resolvido_em = ?1 \
          WHERE id = ?2 AND estado = 'pendente'",
    )
    .bind(agora_s())
    .bind(&r.id)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("dispensar rascunho", e))?
    .rows_affected();
    if n == 0 {
        return Err(ErroApi::novo(
            409,
            "plugin.rascunho_resolvido",
            "Este rascunho já foi usado, dispensado ou venceu.",
            false,
        )
        .com_detalhes(json!({ "estado": r.estado })));
    }
    auditar_em(
        &mut tx,
        &ator,
        "plugin.rascunho.dispensar",
        &r.plugin_uid,
        &json!({ "rascunho": r.id }),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("confirmar dispensa", e))?;
    drenar_auditoria(&srv);
    Ok(json_resp(
        StatusCode::OK,
        json!({ "ok": true, "rascunho": { "id": r.id, "estado": "dispensado" } }),
    ))
}

// ------------------------------------------------------------ abrir a vista (A1)

/// `POST /plugins/{id}/abrir`: bilhete de uso único (60 s) e a URL da casca intermediária. Só o
/// dono, plugin ligado, chave geral com vistas, ainda membro da área.
async fn abrir_vista(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    AxumPath(id): AxumPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_humano(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    let Some(pl) = obter_plugin(nucleo, id.trim()).await? else {
        return Err(sem_acesso());
    };
    if pl.dono_pessoa != ator.pessoa {
        return Err(sem_acesso());
    }
    if !pl.ligado {
        return Err(ErroApi::novo(
            403,
            "plugin.desligado",
            "Este plugin está desligado.",
            false,
        ));
    }
    exigir_chave_geral(nucleo, true).await?;
    nucleo
        .areas_srv
        .autorizar_ativa(&ator, &pl.area_id, false)
        .await?;
    let m = manifesto_de(&pl)?;
    let Some(vista) = m.vista.as_ref() else {
        return Err(ErroApi::novo(
            404,
            "plugin.sem_vista",
            "Este plugin não tem vista.",
            false,
        ));
    };
    let Some(origem) = crate::c4_ponte::origem_plugins_atual(&srv).await else {
        return Err(ErroApi::novo(
            503,
            "plugin.origem_indisponivel",
            "A origem dos plugins não está configurada neste servidor.",
            true,
        ));
    };
    let (bilhete, expira) =
        emitir_bilhete(&ator.pessoa, &pl.uid, &pl.resumo_sha256, &vista.entrada)?;
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "casca_url": format!("{origem}/c/{}/{}?b={bilhete}", pl.uid, pl.resumo_sha256),
            "origem": origem,
            "expira_em": expira,
            "uso_unico": true,
        }),
    ))
}

// ------------------------------------------------------------ administrador (M8)

/// `GET /plugins/admin`: chave geral e todos os plugins da instalação (dono, nome, versão,
/// `ligado`, concessões), sem URL de vista. Só administrador.
async fn admin_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Result<Response, ErroApi> {
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    exigir_completo(nucleo, &ator).await?;
    let chave = chave_geral(nucleo).await?;
    let linhas = sqlx::query(&format!(
        "SELECT {COLUNAS_PLUGIN} FROM plugins_instalados ORDER BY area_id, dono_pessoa, nome, uid"
    ))
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("listar plugins (admin)", e))?;
    let mut plugins = Vec::with_capacity(linhas.len());
    for r in &linhas {
        let p = plugin_de_linha(r)?;
        let c = concessoes_de(nucleo, &p.uid).await?;
        plugins.push(json!({
            "uid": p.uid,
            "slug": p.slug,
            "area": p.area_id,
            "dono": p.dono_pessoa,
            "nome": p.nome,
            "versao": p.versao,
            "ligado": p.ligado,
            "procedencia": procedencia_json(&p.area_id, &p.pasta_rel, p.origem_conversa.as_deref()),
            "concessoes": c.iter().map(|(k, e)| concessao_json(k, e)).collect::<Vec<_>>(),
            "revisao": revisao::revisao_instalada_json(p.revisao_json.as_deref()),
            "criado_em": p.criado_em,
            "atualizado_em": p.atualizado_em,
        }));
    }
    Ok(json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "instalacao": chave.json(),
            "revisor": revisao::revisor_json(nucleo).await?,
            "plugins": plugins,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoChaveGeral {
    plugins_ligados: bool,
    vistas_ligadas: bool,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `POST /plugins/admin/chave`: o administrador liga ou desliga a chave geral. Desligar não pede
/// Nível 3 (só fecha); religar pede (`plugins.chave_ligar`, alvo `{ plugins_ligados,
/// vistas_ligadas }`).
async fn admin_chave(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    exigir_acao(&cab)?;
    let (ator, nucleo) = exigir_admin_pessoa(&srv, &ident)?;
    exigir_aparelho_que_muta(&cred)?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    exigir_completo(nucleo, &ator).await?;
    let c: CorpoChaveGeral = json_corpo(&corpo)?;
    if c.vistas_ligadas && !c.plugins_ligados {
        return Err(ErroApi::novo(
            422,
            "pedido.invalido",
            "Vistas ligadas exigem plugins ligados.",
            false,
        ));
    }
    let resumo = util::sha256_hex(&corpo);
    let ator = &ator;
    com_idempotencia(
        &srv,
        &ator.pessoa,
        "POST",
        "/api/v1/plugins/admin/chave",
        &chave_idem,
        &resumo,
        || async {
            let antes = chave_geral(nucleo).await?;
            let liga = (c.plugins_ligados && !antes.plugins) || (c.vistas_ligadas && !antes.vistas);
            if liga {
                exigir_nivel3(
                    &srv,
                    nucleo,
                    ator,
                    &cred,
                    "plugins.chave_ligar",
                    &json!({
                        "plugins_ligados": c.plugins_ligados,
                        "vistas_ligadas": c.vistas_ligadas,
                    }),
                    c.desafio_id.as_deref(),
                )
                .await?;
            }
            let mut tx = nucleo
                .pool_nucleo()
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| erro_sqlx("abrir transação", e))?;
            sqlx::query(
                "INSERT INTO plugins_config (id, plugins_ligados, vistas_ligadas, atualizado_por, \
                 atualizado_em) VALUES (1, ?1, ?2, ?3, ?4) \
                 ON CONFLICT(id) DO UPDATE SET plugins_ligados = excluded.plugins_ligados, \
                 vistas_ligadas = excluded.vistas_ligadas, \
                 atualizado_por = excluded.atualizado_por, atualizado_em = excluded.atualizado_em",
            )
            .bind(i64::from(c.plugins_ligados))
            .bind(i64::from(c.vistas_ligadas))
            .bind(&ator.pessoa)
            .bind(agora_s())
            .execute(&mut *tx)
            .await
            .map_err(|e| erro_sqlx("gravar chave geral", e))?;
            auditar_em(
                &mut tx,
                ator,
                "plugin.chave_geral",
                "instalacao",
                &json!({
                    "antes": antes.json(),
                    "depois": { "plugins_ligados": c.plugins_ligados, "vistas_ligadas": c.vistas_ligadas },
                }),
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| erro_sqlx("confirmar chave geral", e))?;
            drenar_auditoria(&srv);
            Ok(json_resp(
                StatusCode::OK,
                json!({ "ok": true, "instalacao": chave_geral(nucleo).await?.json() }),
            ))
        },
    )
    .await
}

// ------------------------------------------------------------ origem das vistas (F1c)

/// Quem pediu a vista: domínio do portal (para `frame-ancestors`) e o host de plugins (fonte da
/// CSP, porque o documento roda em origem opaca).
#[derive(Clone, Copy)]
struct Vista<'a> {
    portal: Option<&'a str>,
    host: &'a str,
}

/// Cabeçalhos de toda resposta da origem de plugins: CSP sem rede (`connect-src 'none'`,
/// `form-action 'none'`) e com `sandbox allow-scripts` (origem opaca: nenhum storage, cookie ou
/// service worker compartilhado entre plugins), só emoldurável pelo portal; nenhum cookie lido ou
/// escrito. O documento opaco busca os próprios arquivos como pedido de outra origem (`null`):
/// `Access-Control-Allow-Origin: *` e `Cross-Origin-Resource-Policy: cross-origin` (não há cookie
/// nem credencial nesta origem). `Service-Worker-Allowed` nunca sai.
/// Origem do portal para `frame-ancestors` (`https://<portal>`, nunca outra coisa: A3).
fn origem_portal_da_vista(v: Vista<'_>) -> Option<String> {
    v.portal
        .map(|p| format!("https://{p}"))
        .filter(|o| crate::config::origem_app_valida(o))
}

/// Origem de plugins (`https://plugins.<dominio_apps>`), se bem formada.
fn origem_propria_da_vista(v: Vista<'_>) -> Option<String> {
    Some(format!("https://{}", v.host)).filter(|o| crate::config::origem_app_valida(o))
}

/// CSP da vista (arquivo do pacote). A1: a vista é emoldurada pela casca dentro do
/// portal. N1: sem `frame-ancestors` (a casca é opaca e não casaria com fonte nenhuma);
/// o emolduramento fica seguro pelo bilhete, pelo `Sec-Fetch-Dest: iframe` do HTML de entrada
/// ([`servir_vista`]) e pelo `frame-ancestors` da casca ([`servir_casca`]).
fn csp_da_vista(v: Vista<'_>) -> String {
    match origem_propria_da_vista(v) {
        Some(propria) => csp_plugin(&propria),
        None => "default-src 'none'; sandbox".to_owned(),
    }
}

fn cabecalhos_vista(r: &mut Response, v: Vista<'_>, tipo: &'static str, cache: &str) {
    cabecalhos_vista_com(r, &csp_da_vista(v), tipo, cache);
}

fn cabecalhos_vista_com(r: &mut Response, csp: &str, tipo: &'static str, cache: &str) {
    let csp = HeaderValue::from_str(csp).unwrap_or_else(|_| {
        HeaderValue::from_static("default-src 'none'; sandbox; frame-ancestors 'none'")
    });
    let h = r.headers_mut();
    h.remove(header::SET_COOKIE);
    h.remove(HeaderName::from_static("service-worker-allowed"));
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(tipo));
    h.insert(header::CONTENT_SECURITY_POLICY, csp);
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(crate::web::PERMISSIONS_POLICY),
    );
    h.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    // Aberta direto numa aba: corta o `window.opener` de quem abriu.
    h.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if let Ok(v) = HeaderValue::from_str(cache) {
        h.insert(header::CACHE_CONTROL, v);
    }
}

/// `sha256-<base64>` de um texto embutido (fonte CSP por hash).
fn hash_csp(texto: &str) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    let d = sha2::Sha256::digest(texto.as_bytes());
    format!(
        "sha256-{}",
        base64::engine::general_purpose::STANDARD.encode(&d[..])
    )
}

/// `sha256-<base64>` do script fixo da casca (vai no `script-src` dela).
static HASH_SCRIPT_CASCA: LazyLock<String> = LazyLock::new(|| hash_csp(SCRIPT_CASCA_PLUGIN));

/// Plugin que a origem de plugins pode servir agora: existe, ligado e a chave geral deixa vista
/// (uma consulta só, por chave primária: o `404` não diz qual dos três faltou). Devolve
/// `(resumo_sha256, arquivos_sha256_json, manifesto_json)`.
async fn plugin_servivel(nucleo: &NucleoDominio, uid: &str) -> Option<(String, String, String)> {
    match sqlx::query_as(
        "SELECT p.resumo_sha256, p.arquivos_sha256_json, p.manifesto_json \
           FROM plugins_instalados p \
          WHERE p.uid = ?1 AND p.ligado = 1 \
            AND COALESCE((SELECT c.plugins_ligados = 1 AND c.vistas_ligadas = 1 \
                            FROM plugins_config c WHERE c.id = 1), 0) = 1",
    )
    .bind(uid)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    {
        Ok(l) => l,
        Err(e) => {
            util::registrar(&format!("plugins: ler plugin para a vista: {e}"));
            None
        }
    }
}

/// `b=` da consulta (o bilhete). Ausente: texto vazio (nunca confere).
fn bilhete_da_consulta(consulta: Option<&str>) -> String {
    consulta
        .unwrap_or_default()
        .split('&')
        .find_map(|kv| kv.strip_prefix("b="))
        .unwrap_or_default()
        .to_owned()
}

/// `GET /c/<uid>/<resumo>?b=<bilhete>`: a casca intermediária (A1). HTML fixo do núcleo
/// ([`html_casca_plugin`]) com a CSP de [`csp_casca_plugin`]: `frame-src` só o caminho do pacote,
/// `sandbox allow-scripts`, só o portal emoldura. O bilhete é conferido aqui sem gastar; quem o
/// gasta é o pedido do HTML de entrada que a casca faz logo em seguida.
async fn servir_casca(
    srv: &Srv,
    v: Vista<'_>,
    metodo: &Method,
    resto: &str,
    consulta: Option<&str>,
) -> Response {
    if metodo != Method::GET {
        return vista_404(v);
    }
    let mut partes = resto.split('/');
    let (Some(uid), Some(resumo), None) = (partes.next(), partes.next(), partes.next()) else {
        return vista_404(v);
    };
    if !hex32(uid) || !hex64(resumo) {
        return vista_404(v);
    }
    let Some(nucleo) = srv.nucleo() else {
        return vista_404(v);
    };
    let Some((resumo_atual, _, manifesto_json)) = plugin_servivel(nucleo, uid).await else {
        return vista_404(v);
    };
    if resumo_atual != resumo {
        return vista_404(v);
    }
    let b = bilhete_da_consulta(consulta);
    let Some(entrada) = conferir_bilhete(&b, uid, resumo, None) else {
        return vista_404(v);
    };
    let (Some(portal), Some(propria)) = (origem_portal_da_vista(v), origem_propria_da_vista(v))
    else {
        return vista_404(v);
    };
    //  (telas): o tema do plugin pinta a casca (o portal não aplica token de plugin).
    let estilo = serde_json::from_str::<ManifestoPlugin>(&manifesto_json)
        .ok()
        .and_then(|m| estilo_casca_plugin(m.contribui.tema.as_ref()));
    let Some(html) = html_casca_plugin(
        &format!("/p/{uid}/{resumo}/{entrada}?b={b}"),
        estilo.as_deref(),
    ) else {
        return vista_404(v);
    };
    let hash_estilo = estilo.as_deref().map(hash_csp);
    let csp = csp_casca_plugin(
        &portal,
        &format!("{propria}/p/{uid}/{resumo}/"),
        &HASH_SCRIPT_CASCA,
        hash_estilo.as_deref(),
    );
    let mut r = (StatusCode::OK, html).into_response();
    cabecalhos_vista_com(&mut r, &csp, "text/html; charset=utf-8", "no-store");
    r
}

/// `404` uniforme: plugin inexistente, desligado, versão trocada ou arquivo fora do pacote.
fn vista_404(v: Vista<'_>) -> Response {
    let mut r = (StatusCode::NOT_FOUND, "Não encontrado.").into_response();
    cabecalhos_vista(&mut r, v, "text/plain; charset=utf-8", "no-store");
    r
}

/// Servidor da origem `plugins.<dominio_apps>` (chamado pelo filtro de `seguranca.rs` antes de
/// qualquer autenticação do portal, como o conteúdo de publicado do E1).
///
/// `GET /c/<uid>/<resumo>?b=` é a casca intermediária ([`servir_casca`], A1). Fora
/// dela, só `GET`/`HEAD` em `/p/<uid>/<resumo_sha256>/<caminho>`. A cada pedido o banco confere
/// que o plugin existe, está **ligado**, que a chave geral deixa vista e que `resumo_sha256` é a
/// versão instalada agora (desligar ou trocar de versão derruba a vista na hora); o arquivo sai da
/// cópia instalada por leitura confinada e só se o SHA-256 bater com o gravado na instalação. O
/// HTML só sai com bilhete de uso único e só se for a entrada; navegação para arquivo que não é
/// HTML é `404` (`Sec-Fetch-Dest`). Cache: `no-store` no HTML e `no-cache` com `ETag` no resto
/// (M7; nada de `immutable`). Nenhum redirecionamento sai desta origem. O `404` é o
/// mesmo (corpo, cabeçalhos e uma consulta só ao banco) para uid inexistente, plugin desligado e
/// `resumo_sha256` velho: os três saem logo depois da mesma leitura de uma linha por chave
/// primária. Nenhum cookie é lido nem escrito; a vista não tem rede (`connect-src 'none'`) e fala
/// com o núcleo só por `postMessage` para a casca, que repassa ao portal pela porta que ele
/// entregou; o portal chama a ponte com a sessão da pessoa.
pub(crate) async fn servir_vista(
    srv: &Srv,
    portal: Option<&str>,
    host: &str,
    metodo: &Method,
    uri: &Uri,
    cab: &HeaderMap,
) -> Response {
    let v = Vista { portal, host };
    // Plugin não registra service worker: o navegador marca o pedido do script do SW com
    // `Service-Worker: script` (além do `worker-src 'none'` da CSP).
    if cab.contains_key(HeaderName::from_static("service-worker")) {
        let mut r = (StatusCode::FORBIDDEN, "Service worker não é permitido.").into_response();
        cabecalhos_vista(&mut r, v, "text/plain; charset=utf-8", "no-store");
        return r;
    }
    if metodo != Method::GET && metodo != Method::HEAD {
        let mut r = (StatusCode::METHOD_NOT_ALLOWED, "Método não permitido.").into_response();
        cabecalhos_vista(&mut r, v, "text/plain; charset=utf-8", "no-store");
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    if let Some(resto) = uri.path().strip_prefix("/c/") {
        return servir_casca(srv, v, metodo, resto, uri.query()).await;
    }
    let Some(resto) = uri.path().strip_prefix("/p/") else {
        return vista_404(v);
    };
    let mut partes = resto.splitn(3, '/');
    let (Some(uid), Some(resumo), Some(caminho)) = (partes.next(), partes.next(), partes.next())
    else {
        return vista_404(v);
    };
    if !hex32(uid) || !hex64(resumo) || !caminho_plugin_valido(caminho) {
        return vista_404(v);
    }
    let Some(tipo) = tipo_arquivo_plugin(caminho) else {
        return vista_404(v);
    };
    let Some(nucleo) = srv.nucleo() else {
        return vista_404(v);
    };
    //  A1: navegação (documento ou iframe) só para o HTML de entrada, e só com o bilhete.
    // Um arquivo que não é HTML não abre como documento (só como recurso da própria vista).
    let destino = cab
        .get(HeaderName::from_static("sec-fetch-dest"))
        .and_then(|x| x.to_str().ok())
        .unwrap_or_default();
    let e_html = tipo.starts_with("text/html");
    let navegacao = matches!(
        destino,
        "document" | "iframe" | "frame" | "embed" | "object"
    );
    if navegacao && !e_html {
        return vista_404(v);
    }
    //  N1: sem `frame-ancestors` na vista, o HTML de entrada só sai para quem pede como
    // quadro (`iframe`, o que a casca cria). Aba, `document`, `embed`, `object` ou cabeçalho
    // ausente dão `404` mesmo com bilhete válido (e o bilhete não é gasto).
    if e_html && destino != "iframe" {
        return vista_404(v);
    }
    let Some((resumo_atual, hashes_json, _)) = plugin_servivel(nucleo, uid).await else {
        return vista_404(v);
    };
    if resumo_atual != resumo {
        return vista_404(v);
    }
    if e_html {
        let bilhete = bilhete_da_consulta(uri.query());
        if metodo != Method::GET || conferir_bilhete(&bilhete, uid, resumo, Some(caminho)).is_none()
        {
            return vista_404(v);
        }
    }
    let Some(esperado) = serde_json::from_str::<BTreeMap<String, String>>(&hashes_json)
        .ok()
        .and_then(|m| m.get(caminho).cloned())
    else {
        return vista_404(v);
    };
    let Some(dir) = pasta_versao_instalada(&nucleo.pasta_dados, uid, resumo) else {
        return vista_404(v);
    };
    let etag = format!("\"{esperado}\"");
    //  M7: nada de `immutable`. O HTML de entrada sai `no-store` (o bilhete é de uso
    // único); o resto, `no-cache` com `ETag`: o navegador pergunta a cada uso e o plugin
    // desligado dá `404` no pedido seguinte.
    let cache = if e_html { "no-store" } else { "no-cache" };
    let bate_etag = !e_html
        && cab
            .get_all(header::IF_NONE_MATCH)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|v| v.trim() == etag || v.trim() == "*");
    if bate_etag {
        let mut r = StatusCode::NOT_MODIFIED.into_response();
        cabecalhos_vista(&mut r, v, tipo, cache);
        if let Ok(v) = HeaderValue::from_str(&etag) {
            r.headers_mut().insert(header::ETAG, v);
        }
        return r;
    }
    let cam = caminho.to_owned();
    let lido = tokio::task::spawn_blocking(move || {
        arquivos::ler_regular_confinado(&dir, &cam, MAX_BYTES_ARQUIVO_PLUGIN + 1)
    })
    .await;
    let bytes = match lido {
        Ok(Ok(b)) if b.len() <= MAX_BYTES_ARQUIVO_PLUGIN => b,
        _ => return vista_404(v),
    };
    if util::sha256_hex(&bytes) != esperado {
        util::registrar(&format!(
            "plugins: arquivo instalado diverge do hash gravado (plugin {uid})"
        ));
        return vista_404(v);
    }
    let n = bytes.len();
    let corpo = if metodo == Method::HEAD {
        axum::body::Body::empty()
    } else {
        axum::body::Body::from(bytes)
    };
    let mut r = (StatusCode::OK, corpo).into_response();
    cabecalhos_vista(&mut r, v, tipo, cache);
    let h = r.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(n));
    r
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes_pasta_plugin {
    use super::*;

    fn fds_abertos() -> usize {
        std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
    }

    fn area_com_plugin() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let area = t.path().join("area");
        std::fs::create_dir_all(area.join("plugins/p")).unwrap();
        std::fs::write(area.join("plugins/p/nucleo-plugin.json"), "{}").unwrap();
        (t, area)
    }

    ///  B1: 200 subpastas (o teto) não seguram 200 descritores; fica um de subpasta por
    /// vez. O guardar-o-fd-de-cada-pendente de antes passava de 200 aqui.
    #[test]
    fn duzentas_subpastas_nao_seguram_um_descritor_cada() {
        let (_t, area) = area_com_plugin();
        for i in 0..MAX_ARQUIVOS_PLUGIN {
            std::fs::create_dir_all(area.join(format!("plugins/p/d{i:03}"))).unwrap();
        }
        std::fs::write(area.join("plugins/p/d007/a.txt"), "a").unwrap();
        let antes = fds_abertos();
        PICO_FDS_PASTA.with(|p| p.set(0));
        let (lidos, _) = ler_pasta_plugin(&area, "plugins/p").unwrap();
        let pico = PICO_FDS_PASTA.with(std::cell::Cell::get);
        assert!(pico > 0, "a amostra rodou");
        // Folga para descritores de outros testes que rodam em paralelo no mesmo processo.
        assert!(
            pico.saturating_sub(antes) < 100,
            "pico {pico}, antes {antes}: a inspeção não pode segurar um fd por subpasta"
        );
        let nomes: Vec<&str> = lidos.iter().map(|a| a.caminho_rel.as_str()).collect();
        assert_eq!(nomes, vec!["d007/a.txt", "nucleo-plugin.json"]);
    }

    #[test]
    fn pastas_demais_dao_413() {
        let (_t, area) = area_com_plugin();
        for i in 0..=MAX_ARQUIVOS_PLUGIN {
            std::fs::create_dir_all(area.join(format!("plugins/p/d{i:03}"))).unwrap();
        }
        let e = ler_pasta_plugin(&area, "plugins/p").expect_err("413");
        assert_eq!(e.status, 413);
        assert_eq!(e.codigo, "plugin.pacote_grande_demais");
    }

    #[test]
    fn pasta_que_e_arquivo_da_422_e_link_ou_inexistente_da_404() {
        let (t, area) = area_com_plugin();
        std::fs::write(area.join("arquivo.txt"), "x").unwrap();
        let e = ler_pasta_plugin(&area, "arquivo.txt").expect_err("422");
        assert_eq!(
            (e.status, e.codigo.as_str()),
            (422, "plugin.pacote_invalido")
        );
        std::fs::create_dir_all(t.path().join("fora/p")).unwrap();
        std::os::unix::fs::symlink(t.path().join("fora"), area.join("x")).unwrap();
        for p in ["nao-existe", "x", "x/p", "../fora/p"] {
            let e = ler_pasta_plugin(&area, p).expect_err("404");
            assert_eq!(
                (e.status, e.codigo.as_str()),
                (404, "plugin.pasta_nao_encontrada"),
                "{p}"
            );
        }
    }

    /// Entrada que some entre o `readdir` e o `statat` conta como inexistente (antes: `500`).
    #[test]
    fn entrada_que_sumiu_conta_como_inexistente() {
        let (_t, area) = area_com_plugin();
        let fd = abrir_pasta_plugin(
            &rustix::fs::openat(
                rustix::fs::CWD,
                &area,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY,
                rustix::fs::Mode::empty(),
            )
            .unwrap(),
            "plugins/p",
        )
        .unwrap();
        assert!(tipo_da_entrada(&fd, "sumiu.txt").unwrap().is_none());
        assert_eq!(
            tipo_da_entrada(&fd, "nucleo-plugin.json").unwrap(),
            Some(rustix::fs::FileType::RegularFile)
        );
    }
}
