//! A1 (onda das ações N4): pedidos de conector em `/api/v1`, sobre o `ServicoConectores` legado.
//!
//! Até aqui os pedidos de permissão de conector (`conector_chamadas` em `pendente`, criados quando
//! o agente chama uma ferramenta que muda coisa num conector `aprovar`) só tinham rota no caminho
//! antigo (`/api/orq/conectores/pedidos*`, `nucleo_rotas_api.rs`). Este módulo dá à tela N4
//! (`Conexões › Conectores`, W-65) a lista e a resposta no `/api/v1`, sem mexer no legado.
//!
//! ## Contrato (TELA-N4 W-65 e tabela de rotas :213; nenhum caderno de backend define estas rotas)
//!
//! | Método | Caminho | Quem | Entrada → saída |
//! |---|---|---|---|
//! | GET | `/api/v1/conexoes/conectores/pedidos` | pessoa, conta `completo` | → 200 `{ok, pedidos:[{pedido_id, agente, acao, conector, conector_slug, parametros{}, resumo, leitura, conversa_id, conversa_titulo, criado_em, pode_responder}]}` |
//! | POST | `/api/v1/conexoes/conectores/pedidos/{id}/responder` | pessoa dona do pedido, `X-Nucleo-Acao: 1`, `Idempotency-Key` | `{decisao:"permitir"\|"negar", resumo, pedido_id?, motivo?}` → 200 `{ok, pedido:{pedido_id, decisao, estado, entregue}}` |
//!
//! - **S-24:** `tipo_ator == pessoa` (serviço → `403`), `quem` nunca vem do cliente (`quem` no
//!   corpo → `422 contrato.campo_proibido`) e o `resumo` tem de ser **o exato** que o `GET` deu
//!   (comparação em tempo constante; outro → `409 conector.resumo_divergente`). O resumo é montado
//!   pelo servidor: `"<ferramenta> em <conector_slug> · <16 hex>"`, com os 16 hex do
//!   `sha256("c7-conector-pedido-v1\0" id \0 conector_id \0 ferramenta \0 argumentos)`, de modo que
//!   a decisão fica presa ao pedido, à ferramenta e aos argumentos que a pessoa viu.
//! - **Prova:** nenhuma. O caderno (TELA-N4 :85, :213, :219) pede só sessão de pessoa, dona da
//!   chamada e `resumo` exato. O `desafio_id?` que a tabela da tela (`ROTAS-FALTANDO-N4T.md` §3)
//!   prevê não existe no caderno: o corpo recusa campo desconhecido (`400`). Se o Leo quiser prova,
//!   a ação seria `conexoes.conectores.pedidos.responder` com alvo `{pedido_id, decisao}`.
//! - **Isolamento:** o pedido é da pessoa (`conector_chamadas.email` = e-mail da identidade
//!   resolvida, como o legado) e da área da conversa que o originou (vazia = área da casa; subchat
//!   sem área = a da mãe). A lista mostra só os pedidos da pessoa nas áreas ativas que ela vê; a
//!   resposta exige escrita na área (`somente_leitura` → `403 acesso.somente_leitura`, com o
//!   pedido visível). Inexistente, de outra pessoa ou de área que ela não vê: o mesmo
//!   `404 conector.pedido_nao_encontrado`. O administrador não tem acesso extra (o caderno não dá).
//! - **Conta:** `so_apps` → `403 acesso.somente_apps`; conta ausente de `auth_contas` → `401`
//!   (o mesmo que `c7_conexoes::quem`). Aparelho `leitura` lê a lista mas não responde
//!   (`403 auth.aparelho_somente_leitura`).
//! - **Ordem no POST:** pessoa e conta, `X-Nucleo-Acao`, `Idempotency-Key`, id do caminho, corpo;
//!   depois, dentro de `com_idempotencia`, as conferências baratas (existe? é meu? área? já
//!   decidido? resumo?) e só então o domínio (`aprovar` roda a ferramenta; `negar` só grava). O
//!   replay com a mesma chave e o mesmo corpo devolve a resposta guardada.
//! - **Resposta sem segredo:** a resposta do POST não traz o resultado nem o erro da ferramenta
//!   (texto de serviço de fora; vai só para a conversa do agente, cercado pelo domínio).
//! - **Evento:** `conector.pedido_decidido` no aviso `orq.atualizado` da área, para a pessoa (o
//!   mesmo do legado), com `{id, decisao}`.
//!
//! ## S3: cadastro de conectores e integrações na tela (W-65.1, W-65.2)
//!
//! | Método | Caminho | Quem | Entrada → saída |
//! |---|---|---|---|
//! | GET | `/api/v1/conexoes/conectores` | pessoa, conta `completo` | → 200 `{ok, conectores:[{id, slug, nome, estado, escopo:"equipe", host, permissoes{slug: nivel}, nivel_sem_funcionario, permitidas{slug: [nome]}, permitidas_sem_funcionario, ferramentas, ferramentas_disponiveis:[{nome, descricao}], chave_nome, modos, conferido_em, atualizado_em, etag}], funcionarios:[{id, slug, nome}]}` |
//! | GET | `/api/v1/conexoes/conectores/usos` | pessoa, conta `completo` | → 200 `{ok, usos:[{id, hora, agente, conector, conector_slug, acao, leitura, resultado}]}` |
//! | PUT | `/api/v1/conexoes/conectores/{id}/permissoes` | administrador pessoa, `X-Nucleo-Acao`, `Idempotency-Key` | `{permissoes{slug: nivel}, etag_base?, permitidas?: [nome] \| ["*"] \| []}` → 200 `{ok, conector:{id, etag}, mudados}` |
//! | PUT | `/api/v1/conexoes/conectores/{id}/chaves` | administrador pessoa, `X-Nucleo-Acao`, `Idempotency-Key` | `{onde, nome, chave_id\|null}` → 200 `{ok, id, ligada}`; chave sem `conector:<slug>` nos alvos → 409 (migração 085) |
//! | PUT | `/api/v1/conexoes/conectores/{id}/modo` | administrador pessoa, `X-Nucleo-Acao`, `Idempotency-Key` | `{nivel: "conector"\|"area"\|"conversa", alvo?, modo: "codigo"\|"direto"\|null, ferramentas?}` → 200 `{ok, id, modos:[{nivel, alvo, modo, ferramentas}]}`; direto com mais de 8 ferramentas → 422 (migração 086) |
//! | DELETE | `/api/v1/conexoes/conectores/{id}` | administrador pessoa, `X-Nucleo-Acao`, `Idempotency-Key` | `{}` → 200 `{ok, id, pedidos_negados}` |
//! | GET | `/api/v1/conexoes/integracoes` | pessoa, conta `completo` | → 200 `{ok, integracoes:[{id, nome, slug, tipo:"endereco", alvo, escopo:"equipe", ligada, estado, ferramentas[{nome, descricao, ligada}], usada_por[], chave_nome, somente_leitura:true, etag}]}` |
//!
//! - **Nível da tela ↔ domínio:** `leitura` ↔ `leitura`, `pede_aprovacao` ↔ `aprovar`,
//!   `leitura_escrita` ↔ `livre`, `nao` apaga o vínculo. O `PUT` muda só os funcionários do mapa;
//!   sem `permitidas` no corpo mantém as do vínculo (o novo nasce com `["*"]`, todas, como no
//!   antigo; só `[]` explícito nega tudo); com `permitidas`, grava a lista em cada
//!   funcionário do mapa que não fica `nao`, depois de conferir cada nome contra as ferramentas do
//!   conector (`400 conector.ferramenta_desconhecida`; `"*"` só sozinho). Tudo numa transação
//!   `BEGIN IMMEDIATE` (releitura do etag, conferência, gravações e etag devolvido): slug
//!   desconhecido ou de funcionário desligado → `422 conector.funcionario_desconhecido` antes de
//!   gravar; `etag_base` diferente → `409 conector.etag_divergente`; qualquer erro desfaz tudo.
//! - **Sem segredo:** nunca `cabecalhos`, `segredos`, `segredos_resumo` (guarda o fim do valor),
//!   `erro` do serviço, argumentos nem resultado. Do endereço sai só a origem
//!   (`esquema://host[:porta]`): caminho e consulta podem levar token.
//! - **Integrações** são o mesmo registro (`conectores`, servidor MCP por endereço): o núcleo não
//!   tem integração por comando local, escopo pessoal nem liga/desliga por ferramenta, então a
//!   lista sai `somente_leitura` e as escritas de `/conexoes/integracoes*` ficam fora.
//! - **Prova:** nenhuma, como no legado (`exigir_admin`); a tela não pede desafio nestas ações e
//!   `desafio_id` no corpo é campo desconhecido (`400`). Nível 3 aqui é decisão pendente.
//! - **Fora (dependem de serviço de fora):** `POST /conexoes/conectores` (a tela pede fluxo OAuth,
//!   que o núcleo não tem) e `POST /conexoes/conectores/{id}/testar` (fala com o servidor MCP).
//!
//! Erros do domínio (`Recusa`): `409` (conector apagado, nível mudou, decidido em outro clique) →
//! `409 conector.pedido_conflito` com a mensagem do domínio; `403`/`404` → o `404` do pedido; o
//! resto pelo `recusa_para_erro`.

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
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use nucleo_conectores::conectores::PessoaConector;
use nucleo_fundacao::Recusa;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::Row;
use sqlx::sqlite::SqliteConnection;
use subtle::ConstantTimeEq;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::i2_comum::{
    agora_ms, com_idempotencia, exigir_acao, exigir_chave_idempotencia, exigir_humano,
};
use crate::nucleo::{NucleoDominio, recusa_para_erro};
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco A1 de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/conexoes/conectores/pedidos"),
    ("POST", "/api/v1/conexoes/conectores/pedidos/{id}/responder"),
    ("GET", "/api/v1/conexoes/conectores"),
    ("GET", "/api/v1/conexoes/conectores/usos"),
    ("PUT", "/api/v1/conexoes/conectores/{id}/permissoes"),
    ("PUT", "/api/v1/conexoes/conectores/{id}/chaves"),
    ("PUT", "/api/v1/conexoes/conectores/{id}/modo"),
    ("DELETE", "/api/v1/conexoes/conectores/{id}"),
    ("GET", "/api/v1/conexoes/integracoes"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login: nenhum.
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/conexoes/conectores/pedidos", get(listar_pedidos))
        .route(
            "/api/v1/conexoes/conectores/pedidos/{id}/responder",
            post(responder_pedido),
        )
        .route("/api/v1/conexoes/conectores", get(listar_conectores))
        .route("/api/v1/conexoes/conectores/usos", get(listar_usos))
        .route(
            "/api/v1/conexoes/conectores/{id}/permissoes",
            put(definir_permissoes),
        )
        .route(
            "/api/v1/conexoes/conectores/{id}/chaves",
            put(ligar_chave_conector),
        )
        .route(
            "/api/v1/conexoes/conectores/{id}/modo",
            put(definir_modo_conector),
        )
        .route("/api/v1/conexoes/conectores/{id}", delete(apagar_conector))
        .route("/api/v1/conexoes/integracoes", get(listar_integracoes))
}

/// Teto de pedidos devolvidos pela lista (os mais novos primeiro).
const TETO_LISTA: i64 = 200;
/// Teto de `argumentos` devolvidos por pedido (o `MAX_ARGUMENTOS_REGISTRO` do domínio).
const MAX_ARGUMENTOS_PEDIDO: usize = 20_000;
/// Teto do `resumo` aceito no corpo (o do servidor tem bem menos).
const MAX_RESUMO: usize = 1_024;
/// Teto do `motivo` da negação (o mesmo do domínio).
const MAX_MOTIVO: usize = 500;
/// Rótulo do resumo do pedido (S-24).
const ROTULO_RESUMO: &str = "c7-conector-pedido-v1";

// ------------------------------------------------------------ quem chama

/// Pessoa com conta `completo`, o domínio e o e-mail da identidade (a chave de `conector_chamadas`).
struct Quem<'a> {
    ator: Ator,
    nucleo: &'a Arc<NucleoDominio>,
    email: String,
    aparelho_leitura: bool,
}

async fn quem<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
) -> Result<Quem<'a>, ErroApi> {
    // S-24: serviço (ponte, token de máquina) nunca lê nem decide pedido de conector.
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let escopo: Option<String> =
        sqlx::query_scalar("SELECT escopo_acesso FROM auth_contas WHERE pessoa = ?1")
            .bind(&ator.pessoa)
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("c7_conectores: consultar conta: {e}")))?;
    match escopo.as_deref() {
        Some("completo") => {}
        Some(_) => {
            return Err(ErroApi::novo(
                403,
                "acesso.somente_apps",
                "Contas com escopo so_apps não usam conectores.",
                false,
            ));
        }
        None => {
            return Err(ErroApi::novo(
                401,
                "acesso.nao_autenticado",
                "Conta ausente.",
                false,
            ));
        }
    }
    // Sem token de aparelho (sessão web ou token configurado), vale a sessão; aparelho `leitura`
    // só lê (C3-08).
    let aparelho_leitura = match cred.escopo_aparelho.as_deref() {
        None | Some("operacao" | "admin") => false,
        Some("leitura") => true,
        Some(_) => return Err(ErroApi::proibido("Escopo de aparelho inválido.")),
    };
    // C-B1: a mesma chave que o legado grava em `conector_chamadas.email`.
    let email = nucleo
        .areas_srv
        .resolver_identidade_sync(&ator.pessoa)
        .map_err(recusa_para_erro)?
        .email;
    Ok(Quem {
        ator,
        nucleo,
        email,
        aparelho_leitura,
    })
}

/// Áreas ativas que a pessoa vê, com `true` onde ela escreve (papel diferente de `somente_leitura`).
async fn areas_da_pessoa(q: &Quem<'_>) -> Result<HashMap<String, bool>, ErroApi> {
    let lista = q.nucleo.areas_srv.listar_para_ator(&q.ator, false).await?;
    Ok(lista
        .into_iter()
        .filter(|(a, papel, _)| !a.arquivada && papel.is_some())
        .map(|(a, papel, _)| {
            let escreve = papel.as_deref().is_some_and(|p| p != "somente_leitura");
            (a.id, escreve)
        })
        .collect())
}

/// Área do pedido como o legado a situa (vazia = área da casa).
pub(crate) fn area_efetiva(nucleo: &NucleoDominio, area: &str) -> String {
    let a = area.trim();
    if a.is_empty() {
        nucleo.area_casa.clone()
    } else {
        a.to_owned()
    }
}

// ------------------------------------------------------------ apoio

fn resposta(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

fn pedido_nao_encontrado() -> ErroApi {
    ErroApi::novo(
        404,
        "conector.pedido_nao_encontrado",
        "Pedido de conector não encontrado.",
        false,
    )
}

fn corpo_invalido() -> ErroApi {
    ErroApi::novo(
        400,
        "pedido.invalido",
        "Corpo JSON inválido, com tipo errado ou campo desconhecido.",
        false,
    )
}

fn iguais_ct(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Id do caminho: só dígitos ASCII (1..=19) e positivo; fora disso, o `404` do pedido.
fn id_do_caminho(id: &str) -> Result<i64, ErroApi> {
    if id.is_empty() || id.len() > 19 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(pedido_nao_encontrado());
    }
    match id.parse::<i64>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(pedido_nao_encontrado()),
    }
}

/// Resumo do pedido (S-24), montado só pelo servidor. Ver o cabeçalho do módulo.
fn resumo_pedido(
    id: i64,
    conector_id: i64,
    slug: &str,
    ferramenta: &str,
    argumentos: &str,
) -> String {
    let base = format!("{ROTULO_RESUMO}\0{id}\0{conector_id}\0{ferramenta}\0{argumentos}");
    let h = util::sha256_hex(base.as_bytes());
    let curto = h.get(..16).unwrap_or(h.as_str());
    let slug = if slug.is_empty() {
        "conector apagado"
    } else {
        slug
    };
    format!("{ferramenta} em {slug} · {curto}")
}

/// Argumentos do pedido para a tela: objeto JSON; enorme vai só com o tamanho (como o legado).
pub(crate) fn parametros(argumentos: &str) -> Value {
    if argumentos.chars().count() > MAX_ARGUMENTOS_PEDIDO {
        return json!({ "cortado": true, "tamanho": argumentos.len() });
    }
    match serde_json::from_str::<Value>(argumentos) {
        Ok(Value::Object(m)) => Value::Object(m),
        _ => json!({}),
    }
}

/// Linha de `conector_chamadas` que estas rotas leem.
pub(crate) struct Pedido {
    pub(crate) id: i64,
    pub(crate) conector_id: i64,
    pub(crate) slug: String,
    pub(crate) ferramenta: String,
    pub(crate) argumentos: String,
    pub(crate) estado: String,
    pub(crate) area: String,
}

impl Pedido {
    /// Também é o `resumo` do envio do Por ti (`n3a_por_ti.rs`): a mesma decisão, a mesma trava.
    pub(crate) fn resumo(&self) -> String {
        resumo_pedido(
            self.id,
            self.conector_id,
            &self.slug,
            &self.ferramenta,
            &self.argumentos,
        )
    }
}

/// Colunas comuns (pedido, conector e área da conversa, com a da mãe para subchat sem área).
pub(crate) const SQL_COLUNAS: &str = "SELECT p.id, p.conector_id, COALESCE(co.slug, '') AS conector_slug, \
            COALESCE(co.nome, '') AS conector_nome, p.ferramenta, p.argumentos, p.leitura, \
            p.estado, p.conversa_id, p.criado_em, COALESCE(f.slug, c.agente, '') AS agente, \
            COALESCE(c.titulo, '') AS conversa_titulo, \
            COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') AS area \
     FROM conector_chamadas p \
     LEFT JOIN conectores co ON co.id = p.conector_id \
     LEFT JOIN funcionarios f ON f.id = p.funcionario_id \
     LEFT JOIN conversas c ON c.id = p.conversa_id \
     LEFT JOIN conversas mae ON mae.id = c.mae_id";

pub(crate) fn pedido_da_linha(r: &sqlx::sqlite::SqliteRow) -> Pedido {
    Pedido {
        id: r.try_get("id").unwrap_or(0),
        conector_id: r.try_get("conector_id").unwrap_or(0),
        slug: r.try_get("conector_slug").unwrap_or_default(),
        ferramenta: r.try_get("ferramenta").unwrap_or_default(),
        argumentos: r.try_get("argumentos").unwrap_or_default(),
        estado: r.try_get("estado").unwrap_or_default(),
        area: r.try_get("area").unwrap_or_default(),
    }
}

// ------------------------------------------------------------ GET /conexoes/conectores/pedidos

/// `GET /conexoes/conectores/pedidos`: os pedidos pendentes da pessoa nas áreas que ela vê.
async fn listar_pedidos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred).await?;
    let areas = areas_da_pessoa(&q).await?;
    let sql = format!(
        "{SQL_COLUNAS} WHERE p.email = ?1 AND p.estado = 'pendente' ORDER BY p.id DESC LIMIT ?2"
    );
    let linhas = sqlx::query(&sql)
        .bind(&q.email)
        .bind(TETO_LISTA)
        .fetch_all(q.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("c7_conectores: listar pedidos: {e}")))?;
    let mut pedidos = Vec::with_capacity(linhas.len());
    for r in &linhas {
        let p = pedido_da_linha(r);
        let area = area_efetiva(q.nucleo, &p.area);
        let Some(&escreve) = areas.get(&area) else {
            continue;
        };
        let nome: String = r.try_get("conector_nome").unwrap_or_default();
        let conector = if nome.is_empty() {
            p.slug.clone()
        } else {
            nome
        };
        let resumo = p.resumo();
        pedidos.push(json!({
            "pedido_id": p.id.to_string(),
            "agente": r.try_get::<String, _>("agente").unwrap_or_default(),
            "acao": &p.ferramenta,
            "conector": conector,
            "conector_slug": &p.slug,
            "parametros": parametros(&p.argumentos),
            "resumo": resumo,
            "leitura": r.try_get::<i64, _>("leitura").unwrap_or(0) != 0,
            "conversa_id": r.try_get::<Option<i64>, _>("conversa_id").ok().flatten(),
            "conversa_titulo": r.try_get::<String, _>("conversa_titulo").unwrap_or_default(),
            "criado_em": r.try_get::<i64, _>("criado_em").unwrap_or(0),
            "pode_responder": escreve && !q.aparelho_leitura,
        }));
    }
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "pedidos": pedidos }),
    ))
}

// ------------------------------------------------------------ POST …/pedidos/{id}/responder

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Decisao {
    Permitir,
    Negar,
}

impl Decisao {
    fn rotulo(self) -> &'static str {
        match self {
            Decisao::Permitir => "permitir",
            Decisao::Negar => "negar",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoResponder {
    decisao: Decisao,
    resumo: String,
    /// W-65 manda `{ pedido_id, resumo, decisao }`: se vier, tem de ser o do caminho.
    #[serde(default)]
    pedido_id: Option<String>,
    /// Motivo da negação (o domínio leva à conversa do agente). Só com `negar`.
    #[serde(default)]
    motivo: Option<String>,
}

/// Corpo do `responder`: objeto JSON; `quem` → `422` (S-24); o resto com `deny_unknown_fields`.
fn ler_corpo(corpo: &Bytes, id: i64) -> Result<CorpoResponder, ErroApi> {
    let mapa: Map<String, Value> = serde_json::from_slice(corpo).map_err(|_| corpo_invalido())?;
    if mapa.contains_key("quem") {
        return Err(ErroApi::novo(
            422,
            "contrato.campo_proibido",
            "Quem responde vem da sessão: o corpo não leva 'quem'.",
            false,
        ));
    }
    let c: CorpoResponder =
        serde_json::from_value(Value::Object(mapa)).map_err(|_| corpo_invalido())?;
    let resumo = c.resumo.as_str();
    if resumo.is_empty() || resumo.chars().count() > MAX_RESUMO {
        return Err(corpo_invalido());
    }
    if let Some(p) = c.pedido_id.as_deref()
        && p != id.to_string()
    {
        return Err(ErroApi::novo(
            400,
            "pedido.invalido",
            "O pedido_id do corpo não é o do caminho.",
            false,
        ));
    }
    if let Some(m) = c.motivo.as_deref()
        && (c.decisao != Decisao::Negar
            || m.chars().count() > MAX_MOTIVO
            || m.chars().any(|ch| ch.is_control() && ch != '\n'))
    {
        return Err(ErroApi::novo(
            400,
            "pedido.invalido",
            "Motivo só com 'negar', até 500 caracteres e sem caracteres de controle.",
            false,
        ));
    }
    Ok(c)
}

/// `Recusa` do domínio para o S-44 desta rota.
fn erro_decisao(r: Recusa) -> ErroApi {
    match r.status {
        403 | 404 => pedido_nao_encontrado(),
        409 => ErroApi::novo(409, "conector.pedido_conflito", &r.mensagem, false),
        _ => recusa_para_erro(r),
    }
}

/// Conferências baratas, nesta ordem: existe e é da pessoa (`404`), área visível (`404`) e com
/// escrita (`403`), ainda pendente (`409`) e o `resumo` exato (`409`, tempo constante).
async fn conferir_pedido(q: &Quem<'_>, id: i64, resumo: &str) -> Result<Pedido, ErroApi> {
    let sql = format!("{SQL_COLUNAS} WHERE p.id = ?1 AND p.email = ?2");
    let linha = sqlx::query(&sql)
        .bind(id)
        .bind(&q.email)
        .fetch_optional(q.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("c7_conectores: ler pedido: {e}")))?
        .ok_or_else(pedido_nao_encontrado)?;
    let p = pedido_da_linha(&linha);
    let areas = areas_da_pessoa(q).await?;
    match areas.get(&area_efetiva(q.nucleo, &p.area)) {
        None => return Err(pedido_nao_encontrado()),
        Some(false) => {
            return Err(ErroApi::novo(
                403,
                "acesso.somente_leitura",
                "Na área deste pedido tu só lê: quem escreve nela é que responde.",
                false,
            ));
        }
        Some(true) => {}
    }
    match p.estado.as_str() {
        "pendente" => {}
        "vencido" => {
            return Err(ErroApi::novo(
                409,
                "conector.pedido_vencido",
                "Esse pedido venceu (ficou mais de 24 h sem decisão).",
                false,
            ));
        }
        _ => {
            return Err(ErroApi::novo(
                409,
                "conector.pedido_ja_decidido",
                "Esse pedido já foi decidido.",
                false,
            ));
        }
    }
    if !iguais_ct(&p.resumo(), resumo) {
        return Err(ErroApi::novo(
            409,
            "conector.resumo_divergente",
            "O pedido não é mais o que a tela mostrou: recarregue e confira antes de responder.",
            false,
        ));
    }
    Ok(p)
}

/// `POST /conexoes/conectores/pedidos/{id}/responder`: permitir (roda a ferramenta) ou negar.
async fn responder_pedido(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred).await?;
    exigir_acao(&cab)?;
    if q.aparelho_leitura {
        return Err(ErroApi::novo(
            403,
            "auth.aparelho_somente_leitura",
            "Aparelho com escopo leitura não responde pedido de conector.",
            false,
        ));
    }
    let chave = exigir_chave_idempotencia(&cab)?;
    let id = id_do_caminho(&id)?;
    let c = ler_corpo(&corpo, id)?;
    // Corpo sem segredo: sha256 do corpo cru.
    let resumo_idem = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/conectores/pedidos/{id}/responder");
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    com_idempotencia(
        srv_r,
        &pessoa,
        "POST",
        &rota,
        &chave,
        &resumo_idem,
        || async move {
            let p = conferir_pedido(&q, id, &c.resumo).await?;
            let pc = PessoaConector {
                email: q.email.clone(),
                nome: q.ator.nome.clone(),
                via: "tela".to_owned(),
            };
            let t = agora_ms();
            let res = match c.decisao {
                Decisao::Permitir => q.nucleo.conectores.aprovar(&pc, p.id, t).await,
                Decisao::Negar => {
                    q.nucleo
                        .conectores
                        .negar(&pc, p.id, c.motivo.as_deref(), t)
                        .await
                }
            }
            .map_err(erro_decisao)?;
            q.nucleo.emitir_aviso_orq(
                "conector.pedido_decidido",
                &area_efetiva(q.nucleo, &p.area),
                Some(q.email.clone()),
                json!({ "id": p.id, "decisao": c.decisao.rotulo() }),
            );
            Ok(resposta(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "pedido": {
                        "pedido_id": p.id.to_string(),
                        "decisao": c.decisao.rotulo(),
                        "estado": res.estado,
                        "entregue": res.entregue,
                    },
                }),
            ))
        },
    )
    .await
}

// ------------------------------------------------------------ S3: cadastro de conectores na tela

/// Teto de conectores e de usos devolvidos (os mais novos primeiro, nos usos).
const TETO_CONECTORES: i64 = 500;
const TETO_USOS: i64 = 100;
/// Teto de funcionários num `PUT …/permissoes` (o mesmo da lista de funcionários da tela).
const TETO_PERMISSOES: usize = 500;
/// Teto de ferramentas e de texto de ferramenta devolvidos por integração (texto do serviço de
/// fora: dado, nunca ordem; a tela o mostra cercado).
const TETO_FERRAMENTAS: usize = 200;
const TETO_DESCRICAO_FERRAMENTA: usize = 500;
/// Rótulo do etag do conector (nível por funcionário incluído).
const ROTULO_ETAG: &str = "c7-conector-etag-v1";

fn conector_nao_encontrado() -> ErroApi {
    ErroApi::novo(
        404,
        "conector.nao_encontrado",
        "Conector não encontrado.",
        false,
    )
}

/// Id de conector no caminho: só dígitos ASCII (1..=19) e positivo; fora disso, o `404`.
fn id_conector(id: &str) -> Result<i64, ErroApi> {
    id_do_caminho(id).map_err(|_| conector_nao_encontrado())
}

/// Nível do domínio (`conectores_funcionario.nivel`) → nível da tela (W-65.1).
fn nivel_para_tela(nivel: &str) -> Option<&'static str> {
    match nivel {
        "nao" => Some("nao"),
        "leitura" => Some("leitura"),
        "aprovar" => Some("pede_aprovacao"),
        "livre" => Some("leitura_escrita"),
        _ => None,
    }
}

/// Nível da tela → nível do domínio (`""` apaga o vínculo: "Não usa").
fn nivel_da_tela(nivel: &str) -> Option<&'static str> {
    match nivel {
        "nao" => Some(""),
        "leitura" => Some("leitura"),
        "pede_aprovacao" => Some("aprovar"),
        "leitura_escrita" => Some("livre"),
        _ => None,
    }
}

/// Só a origem do endereço (`esquema://host[:porta]`), sem credencial, caminho, consulta nem
/// fragmento: o endereço de um servidor MCP pode levar token no caminho ou na consulta.
fn origem_do_endereco(url: &str) -> String {
    let u = url.trim();
    let Some((esquema, resto)) = u.split_once("://") else {
        return String::new();
    };
    let esquema = esquema.to_ascii_lowercase();
    if esquema != "https" && esquema != "http" {
        return String::new();
    }
    let autoridade = resto.split(['/', '?', '#']).next().unwrap_or_default();
    let host = autoridade.rsplit('@').next().unwrap_or_default();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return String::new();
    }
    format!("{esquema}://{}", host.to_ascii_lowercase())
}

/// Linha de `conectores` que a tela lê. Nunca `cabecalhos`, `segredos` nem `segredos_resumo`
/// (este último guarda o fim do valor), nem `erro` (texto do serviço de fora).
struct ConectorLido {
    id: i64,
    slug: String,
    nome: String,
    url: String,
    estado: String,
    ferramentas: String,
    conferido_em: Option<i64>,
    atualizado_em: i64,
}

/// Vínculo conector × funcionário (`funcionario_id = 0`: conversa sem funcionário).
struct VinculoLido {
    conector_id: i64,
    funcionario_id: i64,
    slug: String,
    nivel: String,
    permitidas: String,
    atualizado_em: i64,
}

fn conector_da_linha(r: &sqlx::sqlite::SqliteRow) -> ConectorLido {
    ConectorLido {
        id: r.try_get("id").unwrap_or(0),
        slug: r.try_get("slug").unwrap_or_default(),
        nome: r.try_get("nome").unwrap_or_default(),
        url: r.try_get("url").unwrap_or_default(),
        estado: r.try_get("estado").unwrap_or_default(),
        ferramentas: r.try_get("ferramentas").unwrap_or_default(),
        conferido_em: r.try_get::<Option<i64>, _>("conferido_em").ok().flatten(),
        atualizado_em: r.try_get("atualizado_em").unwrap_or(0),
    }
}

fn vinculo_da_linha(r: &sqlx::sqlite::SqliteRow) -> VinculoLido {
    VinculoLido {
        conector_id: r.try_get("conector_id").unwrap_or(0),
        funcionario_id: r.try_get("funcionario_id").unwrap_or(0),
        slug: r.try_get("slug").unwrap_or_default(),
        nivel: r.try_get("nivel").unwrap_or_default(),
        permitidas: r.try_get("permitidas").unwrap_or_default(),
        atualizado_em: r.try_get("atualizado_em").unwrap_or(0),
    }
}

/// Conectores (todos ou um) e os vínculos deles, lidos numa conexão só: a do pool (lista) ou a
/// transação do `PUT …/permissoes` (releitura do etag e estado gravado).
async fn ler_conectores_em(
    conn: &mut SqliteConnection,
    so_id: Option<i64>,
) -> Result<(Vec<ConectorLido>, Vec<VinculoLido>), ErroApi> {
    let linhas = sqlx::query(
        "SELECT id, slug, nome, url, estado, ferramentas, conferido_em, atualizado_em \
         FROM conectores WHERE (?1 IS NULL OR id = ?1) ORDER BY nome ASC, id ASC LIMIT ?2",
    )
    .bind(so_id)
    .bind(TETO_CONECTORES)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| ErroApi::interno(&format!("c7_conectores: listar conectores: {e}")))?;
    let conectores = linhas.iter().map(conector_da_linha).collect();
    let linhas = sqlx::query(
        "SELECT cf.conector_id, cf.funcionario_id, COALESCE(f.slug, '') AS slug, cf.nivel, \
                cf.permitidas, cf.atualizado_em \
         FROM conectores_funcionario cf \
         LEFT JOIN funcionarios f ON f.id = cf.funcionario_id \
         WHERE (?1 IS NULL OR cf.conector_id = ?1) \
         ORDER BY cf.conector_id ASC, cf.funcionario_id ASC",
    )
    .bind(so_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| ErroApi::interno(&format!("c7_conectores: listar vínculos: {e}")))?;
    let vinculos = linhas.iter().map(vinculo_da_linha).collect();
    Ok((conectores, vinculos))
}

async fn ler_conectores(
    q: &Quem<'_>,
    so_id: Option<i64>,
) -> Result<(Vec<ConectorLido>, Vec<VinculoLido>), ErroApi> {
    let mut conn = q
        .nucleo
        .pool_nucleo()
        .acquire()
        .await
        .map_err(|e| ErroApi::interno(&format!("c7_conectores: conexão: {e}")))?;
    ler_conectores_em(&mut conn, so_id).await
}

/// Etag do conector: muda quando o conector ou qualquer vínculo dele muda.
fn etag_conector(c: &ConectorLido, vinculos: &[&VinculoLido]) -> String {
    let mut base = format!("{ROTULO_ETAG}\0{}\0{}\0{}", c.id, c.atualizado_em, c.estado);
    for v in vinculos {
        base.push_str(&format!(
            "\0{}:{}:{}:{}",
            v.funcionario_id, v.nivel, v.permitidas, v.atualizado_em
        ));
    }
    let h = util::sha256_hex(base.as_bytes());
    format!("c7c-{}", h.get(..32).unwrap_or(h.as_str()))
}

/// `nome` e `descricao` das ferramentas guardadas (`conectores.ferramentas`, camelCase do domínio).
fn ferramentas_lidas(cru: &str) -> Vec<(String, String)> {
    let Ok(Value::Array(lista)) = serde_json::from_str::<Value>(cru) else {
        return Vec::new();
    };
    lista
        .iter()
        .filter_map(|f| {
            let nome = f.get("nome")?.as_str()?.to_owned();
            let descricao: String = f
                .get("descricao")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .chars()
                .take(TETO_DESCRICAO_FERRAMENTA)
                .collect();
            Some((nome, descricao))
        })
        .take(TETO_FERRAMENTAS)
        .collect()
}

/// `permitidas` gravadas de um vínculo, como a tela vê (`[]` = nenhuma ferramenta, `["*"]` =
/// todas). Texto que não é array de textos vale `[]`: é o que `ferramenta_permitida` aplica.
fn permitidas_lidas(cru: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(cru).unwrap_or_default()
}

fn vinculos_de(vinculos: &[VinculoLido], conector_id: i64) -> Vec<&VinculoLido> {
    vinculos
        .iter()
        .filter(|v| v.conector_id == conector_id)
        .collect()
}

/// `GET /conexoes/conectores`: conectores, nível por funcionário e funcionários ativos.
async fn listar_conectores(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred).await?;
    let (conectores, vinculos) = ler_conectores(&q, None).await?;
    // Chaves do cofre ligadas (migração 085): o nome da primeira vai em `chave_nome`. Nunca o valor.
    let ligadas = q
        .nucleo
        .conectores
        .chaves_ligadas()
        .await
        .map_err(recusa_para_erro)?;
    // Modo código ou direto por nível (migração 086); sem regra = código.
    let modos = q
        .nucleo
        .conectores
        .todos_os_modos()
        .await
        .map_err(recusa_para_erro)?;
    let lista: Vec<Value> = conectores
        .iter()
        .map(|c| {
            let meus = vinculos_de(&vinculos, c.id);
            let mut permissoes = Map::new();
            let mut permitidas = Map::new();
            let mut sem_funcionario = Value::Null;
            let mut permitidas_sem_funcionario = Value::Null;
            for v in &meus {
                let Some(nivel) = nivel_para_tela(&v.nivel) else {
                    continue;
                };
                if v.funcionario_id == 0 {
                    sem_funcionario = json!(nivel);
                    permitidas_sem_funcionario = json!(permitidas_lidas(&v.permitidas));
                } else if !v.slug.is_empty() {
                    permissoes.insert(v.slug.clone(), json!(nivel));
                    permitidas.insert(v.slug.clone(), json!(permitidas_lidas(&v.permitidas)));
                }
            }
            let disponiveis: Vec<Value> = ferramentas_lidas(&c.ferramentas)
                .into_iter()
                .map(|(nome, descricao)| json!({ "nome": nome, "descricao": descricao }))
                .collect();
            json!({
                "id": c.id.to_string(),
                "slug": &c.slug,
                "nome": &c.nome,
                "estado": &c.estado,
                "escopo": "equipe",
                "host": origem_do_endereco(&c.url),
                "permissoes": permissoes,
                "nivel_sem_funcionario": sem_funcionario,
                "permitidas": permitidas,
                "permitidas_sem_funcionario": permitidas_sem_funcionario,
                "ferramentas": disponiveis.len(),
                "ferramentas_disponiveis": disponiveis,
                "chave_nome": ligadas
                    .get(&c.id)
                    .and_then(|l| l.first())
                    .map_or(Value::Null, |(_, _, chave)| json!(chave)),
                "modos": modos.get(&c.id).cloned().unwrap_or_default(),
                "conferido_em": c.conferido_em,
                "atualizado_em": c.atualizado_em,
                "etag": etag_conector(c, &meus),
            })
        })
        .collect();
    let linhas = sqlx::query(
        "SELECT id, slug, nome FROM funcionarios WHERE ativo != 0 ORDER BY slug ASC LIMIT ?1",
    )
    .bind(TETO_PERMISSOES as i64)
    .fetch_all(q.nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("c7_conectores: listar funcionários: {e}")))?;
    let funcionarios: Vec<Value> = linhas
        .iter()
        .map(|r| {
            json!({
                "id": r.try_get::<i64, _>("id").unwrap_or(0).to_string(),
                "slug": r.try_get::<String, _>("slug").unwrap_or_default(),
                "nome": r.try_get::<String, _>("nome").unwrap_or_default(),
            })
        })
        .collect();
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "conectores": lista, "funcionarios": funcionarios }),
    ))
}

/// Teto de linhas lidas por estado em `…/usos` (5 estados: até 2.500 ids lidos no total).
const TETO_USOS_POR_ESTADO: i64 = 500;

/// `…/usos`: um ramo por estado fora de `pendente` (`feito`, `erro`, `negado`, `vencido`,
/// `executando`, os que o domínio grava). Cada ramo anda o índice `conector_chamadas_estado`
/// `(email, estado)` de trás pra frente pelo rowid e para no teto, sem ordenação temporária
/// (conferido com `EXPLAIN QUERY PLAN` sobre as migrações 046..049). O filtro de área vai na
/// consulta (área vazia = a da casa, subchat sem área = a da mãe, como `area_efetiva`), antes do
/// `LIMIT` final: só falta linha se, entre as últimas 500 de cada estado, sobrarem menos de 100
/// em área que a pessoa vê.
const SQL_USOS: &str = "SELECT p.id, p.conector_id, COALESCE(co.slug, '') AS conector_slug, \
            COALESCE(co.nome, '') AS conector_nome, p.ferramenta, p.leitura, p.estado, \
            p.criado_em, COALESCE(f.slug, c.agente, '') AS agente \
     FROM ( \
       SELECT id FROM (SELECT id FROM conector_chamadas WHERE email = ?1 AND estado = 'feito' ORDER BY id DESC LIMIT ?2) \
       UNION ALL SELECT id FROM (SELECT id FROM conector_chamadas WHERE email = ?1 AND estado = 'erro' ORDER BY id DESC LIMIT ?2) \
       UNION ALL SELECT id FROM (SELECT id FROM conector_chamadas WHERE email = ?1 AND estado = 'negado' ORDER BY id DESC LIMIT ?2) \
       UNION ALL SELECT id FROM (SELECT id FROM conector_chamadas WHERE email = ?1 AND estado = 'vencido' ORDER BY id DESC LIMIT ?2) \
       UNION ALL SELECT id FROM (SELECT id FROM conector_chamadas WHERE email = ?1 AND estado = 'executando' ORDER BY id DESC LIMIT ?2)) u \
     JOIN conector_chamadas p ON p.id = u.id \
     LEFT JOIN conectores co ON co.id = p.conector_id \
     LEFT JOIN funcionarios f ON f.id = p.funcionario_id \
     LEFT JOIN conversas c ON c.id = p.conversa_id \
     LEFT JOIN conversas mae ON mae.id = c.mae_id \
     WHERE COALESCE(NULLIF(TRIM(COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '')), ''), ?3) \
           IN (SELECT value FROM json_each(?4)) \
     ORDER BY p.id DESC LIMIT ?5";

/// `GET /conexoes/conectores/usos`: as últimas chamadas da pessoa (fora as pendentes), nas áreas
/// que ela vê. Sem argumentos, resultado nem erro (texto de serviço de fora).
async fn listar_usos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred).await?;
    let mapa = areas_da_pessoa(&q).await?;
    let areas: Vec<&String> = mapa.keys().collect();
    let areas = serde_json::to_string(&areas)
        .map_err(|e| ErroApi::interno(&format!("c7_conectores: áreas: {e}")))?;
    let linhas = sqlx::query(SQL_USOS)
        .bind(&q.email)
        .bind(TETO_USOS_POR_ESTADO)
        .bind(&q.nucleo.area_casa)
        .bind(&areas)
        .bind(TETO_USOS)
        .fetch_all(q.nucleo.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("c7_conectores: listar usos: {e}")))?;
    let mut usos = Vec::with_capacity(linhas.len());
    for r in &linhas {
        let p = pedido_da_linha(r);
        let nome: String = r.try_get("conector_nome").unwrap_or_default();
        let conector = if nome.is_empty() {
            p.slug.clone()
        } else {
            nome
        };
        usos.push(json!({
            "id": p.id.to_string(),
            "hora": r.try_get::<i64, _>("criado_em").unwrap_or(0),
            "agente": r.try_get::<String, _>("agente").unwrap_or_default(),
            "conector": conector,
            "conector_slug": &p.slug,
            "acao": &p.ferramenta,
            "leitura": r.try_get::<i64, _>("leitura").unwrap_or(0) != 0,
            "resultado": &p.estado,
        }));
    }
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "usos": usos }),
    ))
}

/// `GET /conexoes/integracoes`: o registro de servidores de ferramentas que o servidor tem (a
/// tabela `conectores`, MCP por endereço), visto como integração. Sem tabela paralela: o núcleo
/// não tem integração por comando local nem escopo pessoal; tudo aqui é `endereco` e `equipe`.
async fn listar_integracoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem(&srv, &ident, &cred).await?;
    let (conectores, vinculos) = ler_conectores(&q, None).await?;
    // Chaves do cofre ligadas (migração 085): o nome da primeira vai em `chave_nome`. Nunca o valor.
    let ligadas = q
        .nucleo
        .conectores
        .chaves_ligadas()
        .await
        .map_err(recusa_para_erro)?;
    let lista: Vec<Value> = conectores
        .iter()
        .map(|c| {
            let meus = vinculos_de(&vinculos, c.id);
            let usada_por: Vec<&str> = meus
                .iter()
                .filter(|v| v.funcionario_id > 0 && !v.slug.is_empty())
                .map(|v| v.slug.as_str())
                .collect();
            let ferramentas: Vec<Value> = ferramentas_lidas(&c.ferramentas)
                .into_iter()
                .map(|(nome, descricao)| {
                    json!({ "nome": nome, "descricao": descricao, "ligada": true })
                })
                .collect();
            json!({
                "id": c.id.to_string(),
                "nome": &c.nome,
                "slug": &c.slug,
                "tipo": "endereco",
                "alvo": origem_do_endereco(&c.url),
                "escopo": "equipe",
                "ligada": c.estado != "desligado",
                "estado": &c.estado,
                "ferramentas": ferramentas,
                "usada_por": usada_por,
                "chave_nome": ligadas
                    .get(&c.id)
                    .and_then(|l| l.first())
                    .map_or(Value::Null, |(_, _, chave)| json!(chave)),
                "somente_leitura": true,
                "etag": etag_conector(c, &meus),
            })
        })
        .collect();
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "integracoes": lista }),
    ))
}

/// Administrador pessoa, conta `completo`, aparelho fora de `leitura` e `X-Nucleo-Acao`.
async fn quem_administra<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
) -> Result<Quem<'a>, ErroApi> {
    let q = quem(srv, ident, cred).await?;
    if !q.ator.admin() {
        return Err(ErroApi::novo(
            403,
            "acesso.requer_administrador",
            "Só administrador muda conector.",
            false,
        ));
    }
    exigir_acao(cab)?;
    if q.aparelho_leitura {
        return Err(ErroApi::novo(
            403,
            "auth.aparelho_somente_leitura",
            "Aparelho com escopo leitura não muda conector.",
            false,
        ));
    }
    Ok(q)
}

fn pessoa_conector(q: &Quem<'_>) -> PessoaConector {
    PessoaConector {
        email: q.email.clone(),
        nome: q.ator.nome.clone(),
        via: "tela".to_owned(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPermissoes {
    #[serde(default)]
    permissoes: BTreeMap<String, String>,
    #[serde(default)]
    etag_base: Option<String>,
    /// Ferramentas liberadas (F0a) para cada funcionário do mapa que não fica `nao`:
    /// nomes das ferramentas do conector, `["*"]` (todas, sozinho) ou `[]` (nenhuma, só quando
    /// vem explícito). Ausente: o vínculo que já existe mantém as dele e o novo nasce com `["*"]`
    /// (paridade com o antigo "livre = todas", decisão da coordenação).
    #[serde(default)]
    permitidas: Option<Vec<String>>,
    /// Nível para conversas gerais sem funcionário (`funcionario_id = 0`).
    #[serde(default)]
    nivel_sem_funcionario: Option<String>,
    /// Ferramentas liberadas para conversas gerais sem funcionário (`funcionario_id = 0`).
    #[serde(default)]
    permitidas_sem_funcionario: Option<Vec<String>>,
}

fn validar_lista_permitidas(lista: &[String]) -> Result<(), ErroApi> {
    let forma_ok = lista.len() <= TETO_FERRAMENTAS
        && lista.iter().all(|n| {
            !n.is_empty()
                && n.len() <= 128
                && !n.chars().any(char::is_control)
                && (n == "*" || !n.contains('*'))
        });
    let estrela_sozinha = !lista.iter().any(|n| n == "*") || lista.len() == 1;
    if !forma_ok || !estrela_sozinha {
        return Err(ErroApi::novo(
            400,
            "pedido.invalido",
            "permitidas: nomes de ferramenta do conector, [\"*\"] sozinho para todas, ou [] para nenhuma.",
            false,
        ));
    }
    Ok(())
}

fn ler_corpo_permissoes(corpo: &Bytes) -> Result<CorpoPermissoes, ErroApi> {
    let c: CorpoPermissoes = serde_json::from_slice(corpo).map_err(|_| corpo_invalido())?;
    if c.permissoes.len() > TETO_PERMISSOES {
        return Err(corpo_invalido());
    }
    for (slug, nivel) in &c.permissoes {
        if slug.is_empty()
            || slug.len() > 64
            || !slug
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || nivel_da_tela(nivel).is_none()
        {
            return Err(ErroApi::novo(
                400,
                "pedido.invalido",
                "Permissões: funcionário pelo slug e nível em nao, leitura, pede_aprovacao ou leitura_escrita.",
                false,
            ));
        }
    }
    if let Some(ref nivel_sem) = c.nivel_sem_funcionario
        && nivel_da_tela(nivel_sem).is_none()
    {
        return Err(ErroApi::novo(
            400,
            "pedido.invalido",
            "nivel_sem_funcionario deve ser nao, leitura, pede_aprovacao ou leitura_escrita.",
            false,
        ));
    }
    if let Some(e) = c.etag_base.as_deref()
        && (e.is_empty() || e.len() > 128)
    {
        return Err(corpo_invalido());
    }
    if let Some(lista) = &c.permitidas {
        validar_lista_permitidas(lista)?;
    }
    if let Some(lista) = &c.permitidas_sem_funcionario {
        validar_lista_permitidas(lista)?;
    }
    Ok(c)
}

/// `permitidas` pedida, conferida contra as ferramentas que o conector declara (nome fora da lista
/// → `400 conector.ferramenta_desconhecida`). Devolve o JSON a gravar (ordenado, sem repetição).
fn permitidas_conferidas(lista: &[String], conector: &ConectorLido) -> Result<String, ErroApi> {
    let nomes: Vec<String> = if lista.len() == 1 && lista[0] == "*" {
        vec!["*".to_owned()]
    } else {
        let declaradas: BTreeSet<String> = ferramentas_lidas(&conector.ferramentas)
            .into_iter()
            .map(|(nome, _)| nome)
            .collect();
        let pedidas: BTreeSet<String> = lista.iter().cloned().collect();
        if let Some(fora) = pedidas.iter().find(|n| !declaradas.contains(*n)) {
            return Err(ErroApi::novo(
                400,
                "conector.ferramenta_desconhecida",
                "Ferramenta que este conector não declara.",
                false,
            )
            .com_detalhes(json!({ "ferramenta": fora })));
        }
        pedidas.into_iter().collect()
    };
    serde_json::to_string(&nomes)
        .map_err(|e| ErroApi::interno(&format!("c7_conectores: permitidas: {e}")))
}

/// `PUT /conexoes/conectores/{id}/permissoes`: o nível de cada funcionário listado (os de fora do
/// mapa ficam como estão). Sem `permitidas` no corpo, mantém as do vínculo que já existia e dá
/// `["*"]` ao novo.
async fn definir_permissoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem_administra(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let id = id_conector(&id)?;
    let c = ler_corpo_permissoes(&corpo)?;
    let resumo_idem = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/conectores/{id}/permissoes");
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    com_idempotencia(
        srv_r,
        &pessoa,
        "PUT",
        &rota,
        &chave,
        &resumo_idem,
        || async move {
            let pc = pessoa_conector(&q);
            let t = agora_ms();
            let (etag, mudancas) = gravar_permissoes(&q, id, &c, t).await?;
            if !mudancas.is_empty() {
                // O registro mora em `eventos.db`: fica fora da transação, como no `definir_uso`.
                q.nucleo
                    .conectores
                    .anotar_uso_tela(&pc, id, &mudancas.join("; "), t)
                    .await
                    .map_err(recusa_para_erro)?;
            }
            Ok(resposta(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "conector": { "id": id.to_string(), "etag": etag },
                    "mudados": mudancas.len(),
                }),
            ))
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoChaveConector {
    /// `cabecalho` ou `consulta`.
    onde: String,
    nome: String,
    /// Id da chave do cofre; `null` solta a ligação.
    chave_id: Option<String>,
}

/// `PUT /conexoes/conectores/{id}/chaves`: liga um cabeçalho ou parâmetro do conector a uma chave
/// do cofre (`{onde, nome, chave_id}`), ou solta (`chave_id: null`). Administrador. A chave tem
/// de trazer `conector:<slug>` nos alvos (409 se não traz). Nunca recebe nem devolve valor.
async fn ligar_chave_conector(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem_administra(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let id = id_conector(&id)?;
    let c: CorpoChaveConector = serde_json::from_slice(&corpo).map_err(|_| corpo_invalido())?;
    let onde = match c.onde.as_str() {
        "cabecalho" => nucleo_conectores::conectores_catalogo::OndeSegredo::Cabecalho,
        "consulta" => nucleo_conectores::conectores_catalogo::OndeSegredo::Consulta,
        _ => return Err(corpo_invalido()),
    };
    let resumo_idem = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/conectores/{id}/chaves");
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    com_idempotencia(
        srv_r,
        &pessoa,
        "PUT",
        &rota,
        &chave,
        &resumo_idem,
        || async move {
            let pc = pessoa_conector(&q);
            let t = agora_ms();
            let svc = &q.nucleo.conectores;
            let (ligada, detalhe) = match c.chave_id.as_deref() {
                Some(k) => {
                    svc.ligar_chave(&pc, id, onde, &c.nome, k, t)
                        .await
                        .map_err(recusa_para_erro)?;
                    (
                        true,
                        format!("chave do cofre ligada em {} {}", c.onde, c.nome),
                    )
                }
                None => {
                    svc.soltar_chave(id, onde, &c.nome)
                        .await
                        .map_err(recusa_para_erro)?;
                    (
                        false,
                        format!("chave do cofre solta de {} {}", c.onde, c.nome),
                    )
                }
            };
            svc.anotar_uso_tela(&pc, id, &detalhe, t)
                .await
                .map_err(recusa_para_erro)?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "id": id.to_string(), "ligada": ligada }),
            ))
        },
    )
    .await
}

/// `PUT /conexoes/conectores/{id}/modo`: modo código (padrão) ou direto num nível
/// (`{nivel: "conector"|"area"|"conversa", alvo?, modo: "codigo"|"direto"|null, ferramentas?}`).
/// Administrador. `direto` leva de 1 a 8 ferramentas do conector (a nona → 422); `modo: null`
/// tira a regra do nível. Devolve as regras do conector.
async fn definir_modo_conector(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem_administra(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let id = id_conector(&id)?;
    let entrada: nucleo_conectores::conectores::EntradaModoConector =
        serde_json::from_slice(&corpo).map_err(|_| corpo_invalido())?;
    let resumo_idem = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/conectores/{id}/modo");
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    com_idempotencia(
        srv_r,
        &pessoa,
        "PUT",
        &rota,
        &chave,
        &resumo_idem,
        || async move {
            let pc = pessoa_conector(&q);
            let t = agora_ms();
            let svc = &q.nucleo.conectores;
            let modos = svc
                .definir_modo(&pc, id, &entrada, t)
                .await
                .map_err(recusa_para_erro)?;
            let alvo: String = entrada
                .alvo
                .as_deref()
                .unwrap_or("")
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            let detalhe = format!(
                "modo no nível {} {alvo}: {}",
                entrada.nivel.trim().chars().take(16).collect::<String>(),
                match entrada.modo.as_deref() {
                    Some(m) => m.trim().chars().take(16).collect::<String>(),
                    None => "regra tirada".to_owned(),
                }
            );
            svc.anotar_uso_tela(&pc, id, &detalhe, t)
                .await
                .map_err(recusa_para_erro)?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "id": id.to_string(), "modos": modos }),
            ))
        },
    )
    .await
}

fn etag_divergente() -> ErroApi {
    ErroApi::novo(
        409,
        "conector.etag_divergente",
        "Os níveis mudaram enquanto você olhava: recarregue e confira.",
        false,
    )
}

/// Uma transação `BEGIN IMMEDIATE` (a trava de escrita sai antes da leitura: dois `PUT` com o
/// mesmo `etag_base` se enfileiram e o segundo relê o estado do primeiro): relê o conector e os
/// vínculos, confere o `etag_base` (`409`), resolve os slugs entre os funcionários ativos (`422`
/// antes de gravar qualquer um), grava todas as mudanças e devolve o etag do estado gravado, lido
/// dentro da mesma transação. Qualquer erro desfaz tudo (a transação cai sem `commit`). As SQL de
/// gravação são as de `ServicoConectores::definir_uso`; as `permitidas` saem do vínculo atual.
async fn gravar_permissoes(
    q: &Quem<'_>,
    id: i64,
    c: &CorpoPermissoes,
    agora: i64,
) -> Result<(String, Vec<String>), ErroApi> {
    let falha = |e: sqlx::Error| ErroApi::interno(&format!("c7_conectores: permissões: {e}"));
    let mut tx = q
        .nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(falha)?;
    let (conectores, vinculos) = ler_conectores_em(&mut tx, Some(id)).await?;
    let conector = conectores.first().ok_or_else(conector_nao_encontrado)?;
    let meus = vinculos_de(&vinculos, id);
    if let Some(base) = c.etag_base.as_deref()
        && !iguais_ct(base, &etag_conector(conector, &meus))
    {
        return Err(etag_divergente());
    }
    let pedidas = c
        .permitidas
        .as_deref()
        .map(|l| permitidas_conferidas(l, conector))
        .transpose()?;
    let pedidas_sem = c
        .permitidas_sem_funcionario
        .as_deref()
        .map(|l| permitidas_conferidas(l, conector))
        .transpose()?;
    // Slugs → ids (só funcionário ativo: o desligado some da lista e não recebe nível).
    let sem_func_ativo = match c.nivel_sem_funcionario.as_deref().and_then(nivel_da_tela) {
        Some(n) => !n.is_empty(),
        None => meus
            .iter()
            .any(|v| v.funcionario_id == 0 && !v.nivel.is_empty() && v.nivel != "nao"),
    };
    let mut plano: Vec<(i64, &str, &'static str, String)> = Vec::new();
    for (slug, nivel_tela) in &c.permissoes {
        let fid: Option<i64> =
            sqlx::query_scalar("SELECT id FROM funcionarios WHERE slug = ?1 AND ativo != 0")
                .bind(slug)
                .fetch_optional(&mut *tx)
                .await
                .map_err(falha)?;
        let Some(fid) = fid else {
            return Err(ErroApi::novo(
                422,
                "conector.funcionario_desconhecido",
                "Funcionário desconhecido ou desligado no mapa de permissões.",
                false,
            )
            .com_detalhes(json!({ "funcionario": slug })));
        };
        let nivel = if nivel_tela == "nao" && sem_func_ativo {
            "nao"
        } else {
            nivel_da_tela(nivel_tela).unwrap_or_default()
        };
        let atual = meus.iter().find(|v| v.funcionario_id == fid);
        // Sem `permitidas` no corpo: o vínculo existente mantém as dele (se ilegíveis, `[]`, fecha
        // em falha); o novo nasce com `["*"]` (: paridade com o antigo "livre = todas").
        let atuais = match atual {
            Some(v) => Some(v.permitidas.clone())
                .filter(|p| serde_json::from_str::<Vec<String>>(p).is_ok())
                .unwrap_or_else(|| "[]".to_owned()),
            None => "[\"*\"]".to_owned(),
        };
        let permitidas = if nivel == "nao" {
            "[]".to_owned()
        } else {
            match (&pedidas, nivel.is_empty()) {
                (Some(p), false) => p.clone(),
                _ => atuais.clone(),
            }
        };
        if atual.map(|v| v.nivel.as_str()).unwrap_or_default() == nivel && permitidas == atuais {
            continue;
        }
        plano.push((fid, slug.as_str(), nivel, permitidas));
    }
    if let Some(ref nivel_tela_sem) = c.nivel_sem_funcionario {
        let nivel = nivel_da_tela(nivel_tela_sem).unwrap_or_default();
        let atual = meus.iter().find(|v| v.funcionario_id == 0);
        let atuais = match atual {
            Some(v) => Some(v.permitidas.clone())
                .filter(|p| serde_json::from_str::<Vec<String>>(p).is_ok())
                .unwrap_or_else(|| "[]".to_owned()),
            None => "[\"*\"]".to_owned(),
        };
        let permitidas = match (pedidas_sem.as_ref().or(pedidas.as_ref()), nivel.is_empty()) {
            (Some(p), false) => p.clone(),
            _ => atuais.clone(),
        };
        if atual.map(|v| v.nivel.as_str()).unwrap_or_default() != nivel || permitidas != atuais {
            plano.push((0, "", nivel, permitidas));
        }
    }
    for (fid, _, nivel, permitidas) in &plano {
        if nivel.is_empty() {
            sqlx::query(
                "DELETE FROM conectores_funcionario WHERE conector_id = ?1 AND funcionario_id = ?2",
            )
            .bind(id)
            .bind(*fid)
            .execute(&mut *tx)
            .await
            .map_err(falha)?;
            continue;
        }
        let r = sqlx::query(
            "UPDATE conectores_funcionario SET nivel = ?1, permitidas = ?2, atualizado_em = ?3 \
             WHERE conector_id = ?4 AND funcionario_id = ?5",
        )
        .bind(*nivel)
        .bind(permitidas.as_str())
        .bind(agora)
        .bind(id)
        .bind(*fid)
        .execute(&mut *tx)
        .await
        .map_err(falha)?;
        if r.rows_affected() == 0 {
            sqlx::query(
                "INSERT INTO conectores_funcionario \
                 (conector_id, funcionario_id, nivel, permitidas, criado_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            )
            .bind(id)
            .bind(*fid)
            .bind(*nivel)
            .bind(permitidas.as_str())
            .bind(agora)
            .execute(&mut *tx)
            .await
            .map_err(falha)?;
        }
    }
    let (conectores, vinculos) = ler_conectores_em(&mut tx, Some(id)).await?;
    let conector = conectores.first().ok_or_else(conector_nao_encontrado)?;
    let etag = etag_conector(conector, &vinculos_de(&vinculos, id));
    let mudancas = plano
        .iter()
        .map(|(fid, slug, nivel, permitidas)| {
            let alvo = if *fid == 0 {
                "sem funcionário".to_owned()
            } else {
                format!("@{slug}")
            };
            if nivel.is_empty() || *nivel == "nao" {
                return format!("{} · {alvo} · não usa", conector.slug);
            }
            let ferramentas = match permitidas_lidas(permitidas).as_slice() {
                [] => "nenhuma ferramenta".to_owned(),
                [um] if um == "*" => "todas as ferramentas".to_owned(),
                l => l.join(", "),
            };
            format!("{} · {alvo} · {nivel} · {ferramentas}", conector.slug)
        })
        .collect();
    tx.commit().await.map_err(falha)?;
    Ok((etag, mudancas))
}

/// `Recusa` do domínio de cadastro para o S-44 destas rotas.
fn erro_conector(r: Recusa) -> ErroApi {
    match r.status {
        404 => conector_nao_encontrado(),
        _ => recusa_para_erro(r),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoVazio {}

/// `DELETE /conexoes/conectores/{id}`: apaga o conector e os vínculos; os pedidos pendentes dele
/// viram `negado` (o domínio avisa as conversas). O valor guardado some com a linha.
async fn apagar_conector(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let q = quem_administra(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let id = id_conector(&id)?;
    if !corpo.iter().all(u8::is_ascii_whitespace) {
        let _: CorpoVazio = serde_json::from_slice(&corpo).map_err(|_| corpo_invalido())?;
    }
    let resumo_idem = util::sha256_hex(b"{}");
    let rota = format!("/api/v1/conexoes/conectores/{id}");
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    com_idempotencia(
        srv_r,
        &pessoa,
        "DELETE",
        &rota,
        &chave,
        &resumo_idem,
        || async move {
            let negados = q
                .nucleo
                .conectores
                .apagar(&pessoa_conector(&q), id, agora_ms())
                .await
                .map_err(erro_conector)?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "id": id.to_string(), "pedidos_negados": negados }),
            ))
        },
    )
    .await
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn origem_do_endereco_tira_credencial_caminho_e_consulta() {
        assert_eq!(
            origem_do_endereco("https://u:segredo@MCP.Exemplo.invalid:8443/sse/tok?k=v#f"),
            "https://mcp.exemplo.invalid:8443"
        );
        assert_eq!(
            origem_do_endereco("https://mcp.exemplo.invalid?token=x"),
            "https://mcp.exemplo.invalid"
        );
        assert_eq!(origem_do_endereco("file:///etc/passwd"), "");
        assert_eq!(origem_do_endereco("sem esquema"), "");
        assert_eq!(origem_do_endereco("https://"), "");
    }

    #[test]
    fn niveis_ida_e_volta() {
        for (tela, dom) in [
            ("leitura", "leitura"),
            ("pede_aprovacao", "aprovar"),
            ("leitura_escrita", "livre"),
        ] {
            assert_eq!(nivel_da_tela(tela), Some(dom));
            assert_eq!(nivel_para_tela(dom), Some(tela));
        }
        assert_eq!(nivel_da_tela("nao"), Some(""));
        assert_eq!(nivel_da_tela("livre"), None);
        assert_eq!(nivel_para_tela(""), None);
    }

    #[test]
    fn corpo_de_permissoes_confere_slug_nivel_e_campos() {
        let b = |s: &str| Bytes::from(s.to_owned());
        assert!(ler_corpo_permissoes(&b(r#"{"permissoes":{"redator":"leitura"}}"#)).is_ok());
        for ruim in [
            r#"{"permissoes":{"redator":"livre"}}"#,
            r#"{"permissoes":{"":"leitura"}}"#,
            r#"{"permissoes":{"a b":"leitura"}}"#,
            r#"{"permissoes":{},"desafio_id":"d"}"#,
            r#"{"permissoes":{},"etag_base":""}"#,
            r#"{"permissoes":[]}"#,
        ] {
            assert_eq!(
                ler_corpo_permissoes(&b(ruim)).err().map(|e| e.status),
                Some(400),
                "{ruim}"
            );
        }
    }

    #[test]
    fn ferramentas_lidas_so_nome_e_descricao() {
        let l = ferramentas_lidas(
            r#"[{"nome":"criar_issue","descricao":"Cria","leitura":false,"esquema":{}},{"x":1}]"#,
        );
        assert_eq!(l, vec![("criar_issue".to_owned(), "Cria".to_owned())]);
        assert!(ferramentas_lidas("lixo").is_empty());
    }

    #[test]
    fn id_do_caminho_so_aceita_positivo_em_digitos() {
        assert_eq!(id_do_caminho("42").ok(), Some(42));
        for ruim in ["", "0", "-1", "1a", " 1", "99999999999999999999", "x1"] {
            assert_eq!(
                id_do_caminho(ruim).err().map(|e| e.status),
                Some(404),
                "{ruim:?}"
            );
        }
    }

    #[test]
    fn resumo_prende_id_ferramenta_e_argumentos() {
        let a = resumo_pedido(1, 7, "github", "criar_issue", r#"{"t":"x"}"#);
        assert!(a.starts_with("criar_issue em github · "));
        assert_eq!(
            a,
            resumo_pedido(1, 7, "github", "criar_issue", r#"{"t":"x"}"#)
        );
        assert_ne!(
            a,
            resumo_pedido(2, 7, "github", "criar_issue", r#"{"t":"x"}"#)
        );
        assert_ne!(
            a,
            resumo_pedido(1, 7, "github", "criar_issue", r#"{"t":"y"}"#)
        );
        assert_ne!(
            a,
            resumo_pedido(1, 8, "github", "criar_issue", r#"{"t":"x"}"#)
        );
    }

    #[test]
    fn corpo_recusa_quem_campo_desconhecido_e_motivo_em_permitir() {
        let b = |s: &str| Bytes::from(s.to_owned());
        let e = ler_corpo(&b(r#"{"decisao":"permitir","resumo":"r","quem":"ana"}"#), 1);
        assert_eq!(e.err().map(|e| e.status), Some(422));
        let e = ler_corpo(
            &b(r#"{"decisao":"permitir","resumo":"r","desafio_id":"d"}"#),
            1,
        );
        assert_eq!(e.err().map(|e| e.status), Some(400));
        let e = ler_corpo(&b(r#"{"decisao":"aprovar","resumo":"r"}"#), 1);
        assert_eq!(e.err().map(|e| e.status), Some(400));
        let e = ler_corpo(&b(r#"{"decisao":"permitir","resumo":"r","motivo":"m"}"#), 1);
        assert_eq!(e.err().map(|e| e.status), Some(400));
        let e = ler_corpo(&b(r#"{"decisao":"negar","resumo":"r","pedido_id":"2"}"#), 1);
        assert_eq!(e.err().map(|e| e.status), Some(400));
        let e = ler_corpo(&b(r#"{"decisao":"negar","resumo":""}"#), 1);
        assert_eq!(e.err().map(|e| e.status), Some(400));
        let ok = ler_corpo(
            &b(r#"{"decisao":"negar","resumo":"r","pedido_id":"1","motivo":"não"}"#),
            1,
        )
        .ok()
        .unwrap();
        assert_eq!(ok.decisao, Decisao::Negar);
    }
}
