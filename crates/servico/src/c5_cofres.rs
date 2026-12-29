//! I-2g: C5 cofres externos, chaves, pedidos de chave e descoberta de integrações.
//!
//! Fatia I-2g sobre o esqueleto da zero (PLANO-I2 §3.3): o conjunto (método, caminho) de
//! `rotas()` continua igual a `ROTAS`. Repositório só por `nucleo.c5`; cifra só pela
//! `nucleo_fundacao::cofre::Cofre` do domínio (`nucleo.cofre`), nunca derivação à mão.
//!
//! ## O que está ligado
//!
//! - `GET /conexoes/cofres`, `GET /conexoes/chaves`, `GET /conexoes/chaves/pedidos`: metadados
//!   seguros do repositório (nunca credencial nem valor; chave só com `sufixo_mascarado`).
//! - `POST /conexoes/chaves/pedidos/{id}/dispensar`: CAS do repositório, com `Idempotency-Key`.
//! - `POST /conexoes/cofres/{id}/testar`: cofre `local_hkdf` testa a chave-mestra (cifra e abre uma
//!   sonda no escopo do cofre) e grava o resultado (`marcar_teste_cofre`, Z8 K4); cofre externo
//!   fica `501` (a rota não chama serviço de fora nem CLI).
//! - **Z8 (N4):** gravações de cofre e chave com a prova real de `i2_comum`: cofre/chave
//!   `pessoal` e `guardar` sem app → reautenticação do titular (`exigir_titular`, `C5-04.1.5`);
//!   `time`/`restrito`/`app` e `acessos` → Nível 3 administrativo (`exigir_nivel3`, `CM-27`).
//!   Ligadas: `POST /cofres` (só `local_hkdf`), `DELETE /cofres/{id}`, `PUT /cofres/{id}/acessos`,
//!   `POST /chaves`, `DELETE /chaves/{id}`, `POST /chaves/pedidos/{id}/guardar` e, desde a B1,
//!   `PUT /chaves/{id}` (trocar o valor ou mover de cofre, um por pedido; ver `atualizar_chave`). O
//!   `desafio_id` vem no corpo (nos `DELETE`, corpo opcional `{ "desafio_id": "…" }`); o `alvo` é
//!   montado pelo servidor (está no comentário de cada handler) e nunca leva segredo. A prova é
//!   pedida dentro de `com_idempotencia`: replay não queima confirmação nova.
//! - **Idempotência (M14):** todas as gravações por `i2_comum::com_idempotencia`; corpo com
//!   segredo (`credencial`, `valor`) usa `resumo_corpo_idempotencia` (HMAC do servidor), nunca
//!   `sha256` do corpo. As respostas guardadas só têm metadados.
//! - Gravação que vai ao outbox do C5 (`criar_cofre`, `guardar`, `dispensar`) chama
//!   `i2_manutencao::cutucar_dreno` depois do commit.
//!
//! ## O que fica em `501 servidor.nao_ligado` (falha fechada)
//!
//! Sempre ANTES de pedir a prova (não queima a confirmação), com `detalhes.prova_exigida` e
//! `detalhes.motivo`:
//! - **Cofre externo** (1Password, Proton Pass): criar e trocar credencial exigem o teste real
//!   contra o provedor (`C5-40.2`), que esta rota não faz.
//! - `PUT /conexoes/chaves/{id}` em chave de cofre externo, ou mover para cofre externo: a troca é
//!   no provedor.
//! - `GET /conexoes/integracoes/estado` (INT-02): o C5 não tem fonte; o estado real dos
//!   conectores mora no `ServicoConectores` legado → fica `nao_ligado` (pedido para a I-3).
//!
//! ## Assinaturas usadas (`crates/arquivos-eventos/src/c5/…`, conferidas por leitura)
//!
//! - `repositorio.rs:10391` `listar_cofres_visiveis(&self, &ContextoAutorizacaoC5, &str) -> Result<Vec<CofreMetadados>, ErroC5>`
//! - `repositorio.rs:11039` `listar_chaves_visiveis(&self, &ContextoAutorizacaoC5, &str) -> Result<Vec<ChaveMetadados>, ErroC5>`
//! - `repositorio.rs:11386` `listar_pedidos_chave_pendentes(&self, &ContextoAutorizacaoC5, &str, i64) -> Result<Vec<PedidoChaveMetadados>, ErroC5>`
//! - `repositorio.rs:11795` `dispensar_pedido_chave_cas(&self, &ContextoAutorizacaoC5, &str, &str, i64) -> Result<PedidoChaveMetadados, ErroC5>`
//! - `repositorio.rs:11935` `expirar_pedidos_chave(&self, i64) -> Result<u64, ErroC5>`
//! - `repositorio.rs:3368` `validar_nome_chave(&str) -> Result<String, ErroC5>`; `:3389` `validar_valor_segredo(&str) -> Result<(), ErroC5>`
//! - `arquivos_e_previas.rs:240` `ContextoAutorizacaoC5`; `:291` `validar_autorizacao_c5(&ContextoAutorizacaoC5, TipoOperacaoC5, bool, bool) -> Result<(), ErroC5>`
//! - `fundacao/src/cofre.rs:154` `Cofre::pronto`; `:168` `cifrar_no_escopo(&EscopoCofre, &str) -> Result<String, Recusa>`; `:209` `abrir_no_escopo(&EscopoCofre, &str) -> Option<String>`
//! - Gravações (Z8, todas com `reauth_titular_ok: bool` e/ou `ctx.nivel3_confirmado`):
//!   `:10200` `criar_cofre`, `:10456` `remover_cofre`, `:10551` `rotacionar_credencial_cofre`
//!   (não chamada: só cofre externo), `:10699` `marcar_teste_cofre`, `:10789`
//!   `atualizar_acessos_cofre`, `:10896` `remover_chave_cofre`, `:10976` `salvar_chave_cofre`,
//!   `:11511` `guardar_pedido_chave_cas`; B1: `conferir_troca_valor_chave`,
//!   `rotacionar_valor_chave`, `conferir_mover_chave` e `mover_chave_cofre`.
//!
//! `manutencao`: `expirar_pedidos_chave`. O valor de chave nunca volta, nem em log nem em
//! auditoria: o handler não registra corpo, os erros de corpo têm texto fixo (sem o trecho do
//! `serde`), e a idempotência só grava respostas `2xx`, que aqui nunca carregam segredo.
//!
//! ## Contrato
//!
//! Fonte: `operacao/nucleo-novo-20261127/cadernos/CADERNO-5-*.md` (linha da tabela de rotas em
//! "fonte"). "Na zero" diz o que o filtro exige hoje (`login` ou `público`); a permissão fina, a
//! entrada e a saída são as do caderno, resumidas. Todo erro sai no formato único S-44.
//! Toda mutação exige `X-Nucleo-Acao: 1` (`i2_comum::exigir_acao`), salvo as públicas.
//!
//! | Método | Caminho | Na zero | Permissão (caderno) | Entrada → saída (caderno) | Fonte |
//! |---|---|---|---|---|---|
//! | GET | `/api/v1/conexoes/cofres` | login | C5-04 (so_apps → 403) | Lista cofres visíveis + ordem de busca efetiva (C5-42.2). Nunca retorna credencial. | C5:529 |
//! | POST | `/api/v1/conexoes/cofres` | login | C5-04; pessoal: titular + reautenticação C5-04.1.5; time/restrito: Nível 3 administrativo; Idempotency-Key | { nome, provedor, escopo, prioridade?, credencial, lista_acesso? } — testa antes de salvar (15 s). 201, 400, 403, 422 (>20 restritos), 502 (falha teste). | C5:530 |
//! | DELETE | `/api/v1/conexoes/cofres/{id}` | login | C5-04; pessoal: titular + reautenticação C5-04.1.5; time/restrito: Nível 3 administrativo; Idempotency-Key | Desconecta cofre e apaga credencial_enc. 200, 403, 404, 409 cofre.tem_chaves (chaves dependentes, ON DELETE RESTRICT, C5-40.4). | C5:534 |
//! | POST | `/api/v1/conexoes/cofres/{id}/testar` | login | C5-04 (dono ou administrador) | Testa autenticação/listagem do cofre e atualiza estado/ultimo_teste_em. 200, 403, 404, 502. | C5:531 |
//! | PUT | `/api/v1/conexoes/cofres/{id}/acessos` | login | Nível 3 administrativo (administrador + tipo_ator == pessoa + aparelho admin + CM-27), Idempotency-Key | { lista_acesso: [...], prioridade?, etag_base }. 200, 403, 404, 409. | C5:533 |
//! | PUT | `/api/v1/conexoes/cofres/{id}/credencial` | login | C5-04; pessoal: titular + reautenticação C5-04.1.5; time/restrito: Nível 3 administrativo; Idempotency-Key | { credencial, etag_base } — testa conexão antes de substituir credencial_enc (HKDF-v2). 200, 400, 403, 404, 409, 502. | C5:532 |
//! | GET | `/api/v1/conexoes/chaves` | login | C5-04 | Lista metadados e sufixo_mascarado das chaves acessíveis (zero valores). 403. | C5:535 |
//! | POST | `/api/v1/conexoes/chaves` | login | C5-04; pessoal: titular + reautenticação C5-04.1.5; time/restrito/app: Nível 3 administrativo; Idempotency-Key | { nome, escopo, dono_ou_app_id?, cofre_id, valor, servico?, finalidade?, expira_em? }. 201, 400, 403, 409. | C5:536 |
//! | PUT | `/api/v1/conexoes/chaves/{id}` | login | C5-04; pessoal: titular + reautenticação C5-04.1.5; time/restrito/app: Nível 3 administrativo; Idempotency-Key | Rotaciona valor / move cofre / apaga chave (informa dependentes; devolve 409 com a conta de agente dependente se referenciada em agentes_contas.chave_cofre_id, EP10-11). 200, 403, 404, 409. | C5:537 |
//! | DELETE | `/api/v1/conexoes/chaves/{id}` | login | C5-04; pessoal: titular + reautenticação C5-04.1.5; time/restrito/app: Nível 3 administrativo; Idempotency-Key | Rotaciona valor / move cofre / apaga chave (informa dependentes; devolve 409 com a conta de agente dependente se referenciada em agentes_contas.chave_cofre_id, EP10-11). 200, 403, 404, 409. | C5:537 |
//! | GET | `/api/v1/conexoes/chaves/pedidos` | login | C5-04 (tipo_ator == pessoa) | Lista pedidos pedir_chave pendentes do titular (TTL 24 h). 403. | C5:538 |
//! | POST | `/api/v1/conexoes/chaves/pedidos/{id}/guardar` | login | C5-04 (pessoa == pessoa_alvo, tela segura CM-43.2); sem app: reautenticação do titular C5-04.1.5; com app: Nível 3 administrativo; Idempote… | { valor, cofre_id } → grava cifrado HKDF e avisa agente só do nome. 200, 400, 403, 404, 410. | C5:539 |
//! | POST | `/api/v1/conexoes/chaves/pedidos/{id}/dispensar` | login | C5-04 (pessoa == pessoa_alvo), Idempotency-Key | Recusa pedido e notifica sessão. 200, 403, 404. | C5:540 |
//! | GET | `/api/v1/conexoes/integracoes/estado` | login | C5-04 | Estado real de conectores alcançáveis (INT-02, cache 2 min). 403, 429. | C5:541 |
//! | GET | `/api/v1/areas/{area}/chaves/soltas` | login | C5-04, S-22 | Nomes de variáveis sensíveis em .env* fora das versões (INT-14, zero valores, até 3 locais). 403. | C5:543 |
//! | GET | `/api/v1/areas/{area}/integracoes/descoberta` | login | C5-04, S-22 | Sinais de integrações não registradas (INT-05, só nomes + até 3 locais). 403. | C5:542 |

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
    ContextoAutorizacaoC5, EscopoAcessoConta, EscopoAparelho, FetchSite, PapelArea, TipoOperacaoC5,
    validar_autorizacao_c5,
};
use nucleo_arquivos_eventos::c5::repositorio::{
    AQuemConcessao, CasChave, ChaveMetadados, CofreMetadados, EscopoChaveC5, EscopoCofreC5,
    MAX_CAMPOS_ITEM_COFRE, ModeloItemCofre, OpcoesSalvarChaveExtras, PedidoConcessaoCofre,
    PedidoCriarCofre, PedidoMoverChave, PedidoSalvarChave, ProvedorCofre, TipoItemCofre,
    TipoValorChave, UsoItemCofre, campos_padrao_para_tipo, validar_chave_campo,
    validar_nome_chave, validar_valor_segredo,
};
use nucleo_arquivos_eventos::c5::{ErroC5, PapelConta, TipoAtor as TipoAtorC5};
use nucleo_fundacao::Recusa;
use nucleo_fundacao::cofre::EscopoCofre;
use nucleo_fundacao::confinado::openat2_confinado;
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, RawDir, ResolveFlags, fstat, openat, statat,
};
use rustix::io::Errno;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::api::ErroApi;
use crate::arquivos::{NivelSensivel, classificar_sensivel, validar_caminho_relativo};
use crate::autenticacao::Ator;
use crate::config::Papel;
use crate::i2_comum::{
    agora_ms, com_idempotencia, erro_c5, erro_nao_ligado, exigir_acao, exigir_chave_idempotencia,
    exigir_humano, exigir_nivel3, exigir_titular, resumo_corpo_idempotencia,
};
use crate::i2_manutencao::cutucar_dreno;
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, travar, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2g de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/conexoes/cofres"),
    ("POST", "/api/v1/conexoes/cofres"),
    ("PATCH", "/api/v1/conexoes/cofres/{id}"),
    ("DELETE", "/api/v1/conexoes/cofres/{id}"),
    ("POST", "/api/v1/conexoes/cofres/{id}/testar"),
    ("GET", "/api/v1/conexoes/cofres/{id}/itens"),
    ("PUT", "/api/v1/conexoes/cofres/{id}/acessos"),
    ("PUT", "/api/v1/conexoes/cofres/{id}/credencial"),
    ("PUT", "/api/v1/conexoes/cofres/{id}/preferido"),
    ("GET", "/api/v1/conexoes/chaves"),
    ("POST", "/api/v1/conexoes/chaves"),
    ("PUT", "/api/v1/conexoes/chaves/{id}"),
    ("DELETE", "/api/v1/conexoes/chaves/{id}"),
    ("GET", "/api/v1/conexoes/chaves/pedidos"),
    ("POST", "/api/v1/conexoes/chaves/pedidos/{id}/guardar"),
    ("POST", "/api/v1/conexoes/chaves/pedidos/{id}/dispensar"),
    ("PUT", "/api/v1/conexoes/chaves/{id}/modelo"),
    ("GET", "/api/v1/conexoes/chaves/{id}/concessoes"),
    ("POST", "/api/v1/conexoes/chaves/{id}/concessoes"),
    ("DELETE", "/api/v1/conexoes/chaves/concessoes/{id}"),
    ("GET", "/api/v1/conexoes/integracoes/estado"),
    ("GET", "/api/v1/areas/{area}/chaves/soltas"),
    ("GET", "/api/v1/areas/{area}/integracoes/descoberta"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route(
            "/api/v1/conexoes/cofres",
            get(listar_cofres).post(criar_cofre),
        )
        .route(
            "/api/v1/conexoes/cofres/{id}",
            patch(editar_cofre).delete(remover_cofre),
        )
        .route("/api/v1/conexoes/cofres/{id}/testar", post(testar_cofre))
        .route("/api/v1/conexoes/cofres/{id}/itens", get(listar_itens_cofre))
        .route(
            "/api/v1/conexoes/cofres/{id}/acessos",
            put(atualizar_acessos_cofre),
        )
        .route(
            "/api/v1/conexoes/cofres/{id}/credencial",
            put(trocar_credencial_cofre),
        )
        .route(
            "/api/v1/conexoes/cofres/{id}/preferido",
            put(definir_cofre_preferido),
        )
        .route(
            "/api/v1/conexoes/chaves",
            get(listar_chaves).post(criar_chave),
        )
        .route(
            "/api/v1/conexoes/chaves/{id}",
            put(atualizar_chave).delete(remover_chave),
        )
        .route("/api/v1/conexoes/chaves/{id}/modelo", put(definir_modelo))
        .route(
            "/api/v1/conexoes/chaves/{id}/concessoes",
            get(listar_concessoes).post(conceder),
        )
        .route(
            "/api/v1/conexoes/chaves/concessoes/{id}",
            delete(revogar_concessao),
        )
        .route("/api/v1/conexoes/chaves/pedidos", get(listar_pedidos))
        .route(
            "/api/v1/conexoes/chaves/pedidos/{id}/guardar",
            post(guardar_pedido),
        )
        .route(
            "/api/v1/conexoes/chaves/pedidos/{id}/dispensar",
            post(dispensar_pedido),
        )
        // INT-02: resumo dos cofres, chaves e proxies conectados neste núcleo.
        .route(
            "/api/v1/conexoes/integracoes/estado",
            get(estado_integracoes),
        )
        .route("/api/v1/areas/{area}/chaves/soltas", get(chaves_soltas))
        .route(
            "/api/v1/areas/{area}/integracoes/descoberta",
            get(integracoes_descoberta),
        )
}

/// Configuração da fatia (`[cadernos.c5_cofres]`): rotação da chave-mestra do cofre.
///
/// Cada versão mora num arquivo (`cofre.key` = 1, `cofre-v<N>.key`), procurado na credencial do
/// systemd (`$CREDENTIALS_DIRECTORY`) e depois na pasta de dados. Para trocar: grava
/// `cofre-v2.key`, põe `versao_ativa = 2` e `versoes_anteriores = [1]`, sobe; a manutenção
/// re-cifra em lotes e registra quantos faltam; com zero, tira a 1 das anteriores.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC5Cofres {
    /// Versão que cifra (0 ou ausente = 1).
    pub versao_ativa: u16,
    /// Versões que só abrem, até a re-cifra zerar.
    pub versoes_anteriores: Vec<u16>,
    /// Valores re-cifrados por volta de manutenção (0 ou ausente = 50).
    pub lote_recifra: u32,
}

/// Lote padrão de re-cifra por volta de manutenção (30 s).
pub const LOTE_RECIFRA_PADRAO: u32 = 50;

impl ConfigC5Cofres {
    /// Conferência na subida (`Config::conferir`).
    pub fn conferir(&self) -> Result<(), String> {
        let ativa = self.versao_ativa_efetiva();
        if self.versoes_anteriores.contains(&ativa) {
            return Err(format!(
                "versao_ativa {ativa} não pode estar também em versoes_anteriores."
            ));
        }
        if self.versoes_anteriores.contains(&0) {
            return Err("versoes_anteriores: as versões começam em 1.".to_owned());
        }
        if self.lote_recifra > 1000 {
            return Err("lote_recifra: no máximo 1000 por volta.".to_owned());
        }
        Ok(())
    }

    pub fn versao_ativa_efetiva(&self) -> u16 {
        self.versao_ativa.max(1)
    }

    pub fn lote_recifra_efetivo(&self) -> u32 {
        if self.lote_recifra == 0 {
            LOTE_RECIFRA_PADRAO
        } else {
            self.lote_recifra
        }
    }
}

/// Chamada uma vez, na primeira volta do laço `i2_manutencao` (núcleo já aberto). Nada a fazer.
pub(crate) async fn ao_subir(_srv: &Srv, _nucleo: &NucleoDominio) -> Result<(), Recusa> {
    Ok(())
}

/// A cada 30 s: expira os pedidos `pedir_chave` vencidos (TTL de 24 h, `C5-41.1`).
/// Não drena o outbox (`eventos_outbox` é do dreno central da Z, ADENDO 2b).
pub(crate) async fn manutencao(
    _srv: &Srv,
    nucleo: &NucleoDominio,
    agora_ms: i64,
) -> Vec<(String, u64)> {
    match nucleo
        .c5
        .expirar_pedidos_chave(agora_ms.div_euclid(1000))
        .await
    {
        Ok(0) => Vec::new(),
        Ok(n) => vec![("c5_cofres.pedidos_chave_expirados".to_owned(), n)],
        Err(e) => {
            // Só o código estável: o erro do repositório não carrega valor, mas não arriscamos.
            util::registrar(&format!("c5_cofres: expirar_pedidos_chave: {}", e.codigo));
            Vec::new()
        }
    }
    .into_iter()
    .chain(recifrar_lote(nucleo).await)
    .collect()
}

/// Rotação da chave-mestra: com versões anteriores na configuração, re-cifra um lote para a
/// ativa (chaves do cofre, cofres externos e segredos de conector) e registra quantos faltam.
async fn recifrar_lote(nucleo: &NucleoDominio) -> Vec<(String, u64)> {
    if nucleo.cofre_recifra_lote == 0 {
        return Vec::new();
    }
    let lote = nucleo.cofre_recifra_lote;
    let mut r = nucleo_arquivos_eventos::c5::repositorio::ResumoRecifra::default();
    match nucleo.c5.recifrar_lote_c5(&nucleo.cofre, lote).await {
        Ok(x) => r.somar(x),
        Err(e) => util::registrar(&format!("c5_cofres: recifrar_lote_c5: {}", e.codigo)),
    }
    match nucleo.conectores.recifrar_lote_conectores(lote).await {
        Ok(x) => r.somar(x),
        Err(e) => util::registrar(&format!(
            "c5_cofres: recifrar_lote_conectores: {}",
            e.status
        )),
    }
    if r.recifrados == 0 && r.falhas == 0 && r.faltam == 0 {
        return Vec::new();
    }
    vec![
        ("c5_cofres.recifrados".to_owned(), r.recifrados),
        ("c5_cofres.recifra_falhas".to_owned(), r.falhas),
        ("c5_cofres.recifra_faltam".to_owned(), r.faltam),
    ]
}

// ------------------------------------------------------------ quem chama (C5-04)

/// Ator humano, domínio e o contexto `C5-04` montado a partir da identidade, da credencial, dos
/// cabeçalhos, de `auth_contas.escopo_acesso` e, quando há área, do papel real nela
/// (mesma forma de `c5_conteudo.rs`, I-2f).
struct Quem<'a> {
    ator: Ator,
    nucleo: &'a Arc<NucleoDominio>,
    ctx: ContextoAutorizacaoC5,
}

async fn quem<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    area: Option<&str>,
) -> Result<(Quem<'a>, Option<crate::areas::AreaRegistro>), ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    let escopo_acesso = escopo_acesso_conta(srv, &ator.pessoa).await?;
    if escopo_acesso == EscopoAcessoConta::SoApps {
        // W-98: `so_apps` recebe 403 em 100% das rotas, antes de qualquer consulta de área.
        return Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Conta com escopo so_apps não tem acesso a cofres e chaves.",
            false,
        ));
    }
    let (papel_area, area_arquivada, reg) = match area {
        Some(a) => {
            let (reg, papel) = nucleo.areas_srv.autorizar(&ator, a).await?;
            (Some(papel_area_de(&papel)), reg.arquivada, Some(reg))
        }
        None => (None, false, None),
    };
    let papel_conta = match ator.papel {
        Papel::Administrador => PapelConta::Administrador,
        Papel::Usuario => PapelConta::Usuario,
    };
    // Sem token de aparelho (sessão web ou token configurado), o aparelho vale pelo papel.
    let escopo_aparelho = match cred.escopo_aparelho.as_deref() {
        Some("leitura") => EscopoAparelho::Leitura,
        Some("operacao") => EscopoAparelho::Operacao,
        Some("admin") => EscopoAparelho::Admin,
        Some(_) => return Err(ErroApi::proibido("Escopo de aparelho inválido.")),
        None if papel_conta.eh_administrador() => EscopoAparelho::Admin,
        None => EscopoAparelho::Operacao,
    };
    let fetch_site =
        FetchSite::parsear_cabecalho(cab.get("sec-fetch-site").and_then(|v| v.to_str().ok()));
    let ctx = ContextoAutorizacaoC5 {
        autenticado: true,
        // O filtro já recusou cookie legado e credencial na query (CM-18) antes da rota.
        cookie_legado_ou_auxiliar: false,
        parametro_proibido_na_query: false,
        autenticado_por_cookie: cred.modo == "cookie",
        origem_nativa_com_cookie: false,
        // O filtro (`conferir_origem`, S-6/C-15) já exigiu `Origin` da lista nas mutações.
        origem_valida: true,
        fetch_site,
        tipo_ator: TipoAtorC5::Pessoa,
        papel_conta,
        escopo_acesso,
        escopo_aparelho,
        // Z8: só [`provar`] liga, depois de `i2_comum::exigir_nivel3` aceitar a confirmação.
        nivel3_confirmado: false,
        papel_area,
        area_arquivada,
        autorizado_no_s22: true,
    };
    Ok((Quem { ator, nucleo, ctx }, reg))
}

/// `auth_contas.escopo_acesso`; conta sem linha falha fechado.
async fn escopo_acesso_conta(srv: &Srv, pessoa: &str) -> Result<EscopoAcessoConta, ErroApi> {
    let p = pessoa.trim().to_ascii_lowercase();
    let escopo: Option<String> = sqlx::query_scalar(
        "SELECT escopo_acesso FROM auth_contas WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
    )
    .bind(&p)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("c5_cofres: consultar escopo_acesso: {e}")))?;
    match escopo.as_deref() {
        Some("completo") => Ok(EscopoAcessoConta::Completo),
        Some("so_apps") => Ok(EscopoAcessoConta::SoApps),
        _ => Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Conta sem escopo de acesso registrado.",
            false,
        )),
    }
}

fn papel_area_de(papel: &str) -> PapelArea {
    match papel {
        "administrador" => PapelArea::Administrador,
        "operador" => PapelArea::Operador,
        // Qualquer valor desconhecido vale o mínimo (falha fechado).
        _ => PapelArea::SomenteLeitura,
    }
}

fn conferir(ctx: &ContextoAutorizacaoC5, op: TipoOperacaoC5, area: bool) -> Result<(), ErroApi> {
    validar_autorizacao_c5(ctx, op, area, false).map_err(erro_c5)
}

/// Comum a toda mutação: 401 antes de tudo, `X-Nucleo-Acao`, pessoa, C5-04 de mutação
/// (aparelho `leitura` → 403) e, quando o caderno pede, `Idempotency-Key`.
async fn quem_muta<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
) -> Result<Quem<'a>, ErroApi> {
    ident.ator()?;
    exigir_acao(cab)?;
    let (q, _) = quem(srv, ident, cred, cab, None).await?;
    conferir(&q.ctx, TipoOperacaoC5::Mutacao, false)?;
    Ok(q)
}

// ------------------------------------------------------------ prova (Z8: N4, C5-04.1.5)

/// A prova que o caderno pede para gravar (`C5-04.1.5`).
#[derive(Clone, Copy)]
enum Prova {
    /// Cofre/chave `pessoal` do próprio titular e `guardar` sem app: Passkey do titular.
    ReautenticacaoTitular,
    /// `time`/`restrito`/`app` e `acessos`: administrador + aparelho `admin` + desafio `CM-27`.
    Nivel3Admin,
}

impl Prova {
    fn rotulo(self) -> &'static str {
        match self {
            Prova::ReautenticacaoTitular => "reautenticacao_titular",
            Prova::Nivel3Admin => "nivel3_admin",
        }
    }
}

/// Gravação que segue sem executor (cofre externo, rotação de chave): `501 servidor.nao_ligado`
/// com a prova que a rota vai pedir e o porquê. Sai ANTES de pedir a prova (não queima a
/// confirmação da pessoa numa ação que não vai rodar).
fn nao_ligado_com_prova(prova: Prova, motivo: &str) -> ErroApi {
    erro_nao_ligado().com_detalhes(json!({
        "prova_exigida": prova.rotulo(),
        "motivo": motivo,
    }))
}

/// Códigos de ação das confirmações (`auth_desafios.acao_codigo`). A tela cria o desafio com
/// este código e o mesmo `alvo` que a rota monta (ver cada handler); o hash confere os dois.
const ACAO_COFRE_CRIAR: &str = "conexoes.cofres.criar";
const ACAO_COFRE_EDITAR: &str = "conexoes.cofres.editar";
const ACAO_COFRE_REMOVER: &str = "conexoes.cofres.remover";
const ACAO_COFRE_ACESSOS: &str = "conexoes.cofres.acessos";
const ACAO_COFRE_CREDENCIAL: &str = "conexoes.cofres.credencial";
const ACAO_CHAVE_CRIAR: &str = "conexoes.chaves.criar";
const ACAO_CHAVE_REMOVER: &str = "conexoes.chaves.remover";
const ACAO_CHAVE_TROCAR: &str = "conexoes.chaves.trocar";
const ACAO_CHAVE_MOVER: &str = "conexoes.chaves.mover";
const ACAO_PEDIDO_GUARDAR: &str = "conexoes.chaves.pedidos.guardar";
const ACAO_CHAVE_MODELO: &str = "conexoes.chaves.modelo";
const ACAO_CHAVE_CONCEDER: &str = "conexoes.chaves.conceder";

/// Prova real (Z2, `i2_comum`): reautenticação do titular ou Nível 3, com o `alvo` montado pelo
/// SERVIDOR. Devolve `reauth_titular_ok` para o repositório; no Nível 3 liga
/// `ctx.nivel3_confirmado` (o C5 confere administrador + aparelho `admin` + confirmação).
/// Chamada dentro de `com_idempotencia`: o replay de um pedido já feito não pede a prova de novo
/// (a confirmação é de uso único).
async fn provar(
    srv: &Srv,
    q: &mut Quem<'_>,
    cred: &Credencial,
    prova: Prova,
    acao: &str,
    alvo: &Value,
    desafio_id: Option<&str>,
) -> Result<bool, ErroApi> {
    match prova {
        Prova::ReautenticacaoTitular => {
            exigir_titular(srv, q.nucleo, &q.ator, cred, acao, alvo, desafio_id).await?;
            Ok(true)
        }
        Prova::Nivel3Admin => {
            exigir_nivel3(srv, q.nucleo, &q.ator, cred, acao, alvo, desafio_id).await?;
            q.ctx.nivel3_confirmado = true;
            Ok(false)
        }
    }
}

/// Corpo opcional de `DELETE` (só `desafio_id`); vazio vale sem desafio.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoDesafio {
    #[serde(default)]
    desafio_id: Option<String>,
}

fn corpo_desafio(corpo: &Bytes) -> Result<CorpoDesafio, ErroApi> {
    if corpo.iter().all(u8::is_ascii_whitespace) {
        return Ok(CorpoDesafio::default());
    }
    corpo_sem_eco(corpo)
}

fn agora_s() -> i64 {
    agora_ms().div_euclid(1000)
}

/// `time`/`restrito`/`app` só por administrador (matriz §9: membro → 403).
fn exigir_admin_para(ator: &Ator, eh_pessoal: bool) -> Result<Prova, ErroApi> {
    if eh_pessoal {
        return Ok(Prova::ReautenticacaoTitular);
    }
    if !ator.admin() {
        return Err(ErroApi::novo(
            403,
            "acesso.requer_nivel3_admin",
            "Cofres e chaves do time, restritos ou de app só são geridos por administrador com Nível 3.",
            false,
        ));
    }
    Ok(Prova::Nivel3Admin)
}

const MOTIVO_COFRE_EXTERNO: &str = "cofre_externo: o teste contra o provedor (C5-40.2) não roda nesta rota; nada é chamado fora do servidor";

fn cli_provedor_externo(provedor: ProvedorCofre) -> Option<&'static str> {
    match provedor {
        ProvedorCofre::LocalHkdf => None,
        ProvedorCofre::ProtonPass => Some("pass-cli"),
        ProvedorCofre::OnePassword => Some("op"),
        ProvedorCofre::LastPass => Some("lpass"),
        ProvedorCofre::Bitwarden => Some("bw"),
    }
}

fn executavel_em_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        if dir.join(bin).is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            if dir.join(format!("{bin}.exe")).is_file()
                || dir.join(format!("{bin}.cmd")).is_file()
                || dir.join(format!("{bin}.bat")).is_file()
            {
                return true;
            }
        }
        false
    })
}

fn escopo_hkdf_do_cofre(cofre: &CofreMetadados) -> EscopoCofre {
    match cofre.escopo {
        EscopoCofreC5::Pessoal => {
            EscopoCofre::Pessoa(cofre.dono_pessoa.clone().unwrap_or_default())
        }
        EscopoCofreC5::Time => EscopoCofre::Time(cofre.id.clone()),
        EscopoCofreC5::Restrito => EscopoCofre::Personalizado {
            escopo: "cofre_restrito".to_owned(),
            id: cofre.id.clone(),
        },
    }
}

// ------------------------------------------------------------ pedido e resposta

/// Corpo JSON com possível segredo: erro de texto fixo, nunca o trecho do `serde` (que pode
/// citar o valor recebido). Corpo vazio é inválido.
fn corpo_sem_eco<T: DeserializeOwned>(corpo: &Bytes) -> Result<T, ErroApi> {
    serde_json::from_slice(corpo).map_err(|_| {
        ErroApi::novo(
            400,
            "pedido.invalido",
            "Corpo JSON inválido, com tipo errado ou campo desconhecido.",
            false,
        )
    })
}

fn campo_invalido(campo: &str) -> ErroApi {
    ErroApi::novo(
        400,
        "entrada.campo_invalido",
        &format!("Campo '{campo}' vazio, longo demais ou com caracteres de controle."),
        false,
    )
}

/// Texto curto de metadado (nunca segredo): aparado, `1..=max` bytes, sem controle.
fn texto_curto(v: &str, campo: &str, max: usize) -> Result<String, ErroApi> {
    let t = v.trim();
    if t.is_empty() || t.len() > max || t.chars().any(char::is_control) {
        return Err(campo_invalido(campo));
    }
    Ok(t.to_owned())
}

fn texto_opcional(v: Option<&str>, campo: &str, max: usize) -> Result<Option<String>, ErroApi> {
    match v.map(str::trim) {
        None | Some("") => Ok(None),
        Some(t) => texto_curto(t, campo, max).map(Some),
    }
}

fn lista_pessoas(lista: &[String]) -> Result<(), ErroApi> {
    if lista.len() > 200 {
        return Err(campo_invalido("lista_acesso"));
    }
    for p in lista {
        texto_curto(p, "lista_acesso", 128)?;
    }
    Ok(())
}

fn prioridade_valida(p: Option<i64>) -> Result<(), ErroApi> {
    match p {
        Some(v) if !(0..=1_000_000).contains(&v) => Err(campo_invalido("prioridade")),
        _ => Ok(()),
    }
}

/// Nome de chave em `^[A-Z0-9_]{2,64}$` (400 `chave.nome_invalido`).
fn nome_chave(nome: &str) -> Result<String, ErroApi> {
    validar_nome_chave(nome).map_err(erro_c5)
}

/// Valor de segredo: linha única de `1..=8.192` bytes. A mensagem do C5 é fixa (sem o valor).
fn valor_segredo(valor: &str) -> Result<(), ErroApi> {
    validar_valor_segredo(valor).map_err(erro_c5)
}

fn eh_char_pat_pref(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn eh_char_pat_suf(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'=')
}

/// Extrai o Personal Access Token (`pst_<id>::<segredo>`) quando o usuário cola o texto completo
/// de instruções do `pass-cli` do Proton Pass (ou `PROTON_PASS_PERSONAL_ACCESS_TOKEN="..."`).
fn extrair_pat_proton_pass(bruto: &str) -> Option<&str> {
    let bytes = bruto.as_bytes();
    let mut i = 0;
    while i + 4 < bytes.len() {
        let Some(rel) = bruto[i..].find("pst_") else {
            break;
        };
        let ini = i + rel;
        let antes_ok = ini == 0 || !eh_char_pat_pref(bytes[ini - 1]);
        if antes_ok {
            let mut j = ini + 4;
            while j < bytes.len() && eh_char_pat_pref(bytes[j]) {
                j += 1;
            }
            if j - (ini + 4) >= 8 && j + 2 < bytes.len() && &bytes[j..j + 2] == b"::" {
                let seg_ini = j + 2;
                let mut k = seg_ini;
                while k < bytes.len() && eh_char_pat_suf(bytes[k]) {
                    k += 1;
                }
                let depois_ok = k == bytes.len() || !eh_char_pat_suf(bytes[k]);
                if k - seg_ini >= 8 && depois_ok {
                    return Some(&bruto[ini..k]);
                }
            }
        }
        i = ini + 4;
    }
    const CHAVE_ENV: &str = "PROTON_PASS_PERSONAL_ACCESS_TOKEN=";
    let mut pos = 0;
    while let Some(rel) = bruto[pos..].find(CHAVE_ENV) {
        let mut v_ini = pos + rel + CHAVE_ENV.len();
        while v_ini < bytes.len() && matches!(bytes[v_ini], b' ' | b'\t') {
            v_ini += 1;
        }
        let aspa = if v_ini < bytes.len() && matches!(bytes[v_ini], b'"' | b'\'') {
            let q = bytes[v_ini];
            v_ini += 1;
            Some(q)
        } else {
            None
        };
        let mut v_fim = v_ini;
        while v_fim < bytes.len() {
            let b = bytes[v_fim];
            if Some(b) == aspa || b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'`') {
                break;
            }
            v_fim += 1;
        }
        if v_fim.saturating_sub(v_ini) >= 8 {
            return Some(&bruto[v_ini..v_fim]);
        }
        pos = v_fim.max(pos + rel + CHAVE_ENV.len());
    }
    None
}

/// Igualdade de identificadores em tempo constante (o tamanho pode vazar; o conteúdo não).
fn iguais_ct(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Identificador vindo do caminho: curto e só ASCII visível; fora disso, o 404 do recurso.
fn id_do_caminho(id: &str, erro_404: fn() -> ErroApi) -> Result<(), ErroApi> {
    if id.is_empty() || id.len() > 128 || !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(erro_404());
    }
    Ok(())
}

fn cofre_nao_encontrado() -> ErroApi {
    ErroApi::novo(404, "cofre.nao_encontrado", "Cofre não encontrado.", false)
}

fn chave_nao_encontrada() -> ErroApi {
    ErroApi::novo(404, "chave.nao_encontrada", "Chave não encontrada.", false)
}

fn pedido_nao_encontrado() -> ErroApi {
    ErroApi::novo(
        404,
        "chave.pedido_nao_encontrado",
        "Pedido de chave não encontrado.",
        false,
    )
}

/// O C5 dá `403 chave.pedido_alheio` para pedido de outra pessoa: aqui vira o mesmo 404 do
/// inexistente (sem oráculo de existência).
fn erro_pedido(e: ErroC5) -> ErroApi {
    if e.codigo == "chave.pedido_alheio" || e.codigo == "chave.pedido_nao_encontrado" {
        return pedido_nao_encontrado();
    }
    erro_c5(e)
}

fn resposta(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

/// Cofre visível ao ator (pessoal próprio, time, restrito com acesso; admin vê time e restritos).
/// Inexistente e alheio dão o mesmo 404.
async fn cofre_visivel(q: &Quem<'_>, id: &str) -> Result<CofreMetadados, ErroApi> {
    id_do_caminho(id, cofre_nao_encontrado)?;
    let lista = q
        .nucleo
        .c5
        .listar_cofres_visiveis(&q.ctx, &q.ator.pessoa)
        .await
        .map_err(erro_c5)?;
    lista
        .into_iter()
        .find(|c| iguais_ct(&c.id, id))
        .ok_or_else(cofre_nao_encontrado)
}

// ------------------------------------------------------------ cofres

fn chave_meta_cofre_preferido(pessoa: &str) -> String {
    format!("cofre_preferido_pessoa:{}", pessoa.trim().to_ascii_lowercase())
}

async fn ler_cofre_preferido(srv: &Srv, pessoa: &str) -> Result<Option<String>, ErroApi> {
    let chave = chave_meta_cofre_preferido(pessoa);
    let bruto: Option<String> =
        sqlx::query_scalar("SELECT valor_json FROM servico_meta WHERE chave = ?1")
            .bind(&chave)
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("c5_cofres: ler cofre preferido: {e}")))?;
    Ok(bruto.and_then(|s| serde_json::from_str::<String>(&s).ok()))
}

async fn gravar_cofre_preferido(
    srv: &Srv,
    pessoa: &str,
    cofre_id: Option<&str>,
    agora_ms_val: i64,
) -> Result<(), ErroApi> {
    let chave = chave_meta_cofre_preferido(pessoa);
    match cofre_id {
        Some(id) => {
            let valor_json = serde_json::to_string(id)
                .map_err(|e| ErroApi::interno(&format!("c5_cofres: serializar preferido: {e}")))?;
            sqlx::query(
                "INSERT INTO servico_meta (chave, valor_json, atualizado_em) \
                 VALUES (?1, ?2, ?3) \
                 ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
            )
            .bind(&chave)
            .bind(&valor_json)
            .bind(agora_ms_val)
            .execute(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&format!("c5_cofres: gravar cofre preferido: {e}")))?;
        }
        None => {
            sqlx::query("DELETE FROM servico_meta WHERE chave = ?1")
                .bind(&chave)
                .execute(srv.banco.pool_nucleo())
                .await
                .map_err(|e| {
                    ErroApi::interno(&format!("c5_cofres: limpar cofre preferido: {e}"))
                })?;
        }
    }
    Ok(())
}

async fn listar_cofres(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let (q, _) = quem(&srv, &ident, &cred, &cab, None).await?;
    conferir(&q.ctx, TipoOperacaoC5::Leitura, false)?;
    let cofres = q
        .nucleo
        .c5
        .listar_cofres_visiveis(&q.ctx, &q.ator.pessoa)
        .await
        .map_err(erro_c5)?;
    // A lista já vem na ordem de resolução (pessoal → restritos por prioridade → time, C5-42.2).
    let ordem: Vec<&str> = cofres.iter().map(|c| c.id.as_str()).collect();
    let preferido_id = ler_cofre_preferido(&srv, &q.ator.pessoa)
        .await?
        .filter(|id| cofres.iter().any(|c| c.id == *id));
    Ok(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "cofres": cofres,
            "ordem_busca": ordem,
            "cofre_preferido_id": preferido_id,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarCofre {
    nome: String,
    provedor: ProvedorCofre,
    escopo: EscopoCofreC5,
    #[serde(default)]
    prioridade: Option<i64>,
    #[serde(default)]
    credencial: Option<String>,
    #[serde(default)]
    lista_acesso: Vec<String>,
    #[serde(default)]
    cofres_visiveis: Vec<String>,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `POST /conexoes/cofres`. Prova: `conexoes.cofres.criar`, `alvo`
/// `{ nome (aparado), provedor, escopo, lista_acesso }`. Aceita cofre local (`local_hkdf`)
/// e cofres externos (`proton_pass`, `onepassword`, `lastpass`, `bitwarden`) cifrando a
/// credencial com a chave-mestra HKDF do servidor.
async fn criar_cofre(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    // Desestruturado: o bloco `async` abaixo captura variáveis inteiras.
    let CorpoCriarCofre {
        nome,
        provedor,
        escopo,
        prioridade,
        credencial,
        lista_acesso,
        cofres_visiveis,
        desafio_id,
    } = corpo_sem_eco(&corpo)?;
    let credencial = credencial.map(|raw| {
        let bruto = Zeroizing::new(raw);
        if provedor == ProvedorCofre::ProtonPass {
            if let Some(tok) = extrair_pat_proton_pass(&bruto) {
                return Zeroizing::new(tok.to_owned());
            }
        }
        bruto
    });
    let nome = texto_curto(&nome, "nome", 64)?;
    prioridade_valida(prioridade)?;
    lista_pessoas(&lista_acesso)?;
    if escopo != EscopoCofreC5::Restrito && !lista_acesso.is_empty() {
        return Err(campo_invalido("lista_acesso"));
    }
    if cofres_visiveis.len() > 100 {
        return Err(campo_invalido("cofres_visiveis"));
    }
    for v in &cofres_visiveis {
        texto_curto(v, "cofres_visiveis", 128)?;
    }
    let externo = match provedor {
        ProvedorCofre::LocalHkdf => {
            if credencial.is_some() {
                return Err(ErroApi::novo(
                    400,
                    "cofre.credencial_inesperada",
                    "Cofre local não recebe credencial.",
                    false,
                ));
            }
            false
        }
        ProvedorCofre::ProtonPass
        | ProvedorCofre::OnePassword
        | ProvedorCofre::LastPass
        | ProvedorCofre::Bitwarden => {
            let Some(cr) = credencial.as_deref() else {
                return Err(ErroApi::novo(
                    400,
                    "cofre.credencial_obrigatoria",
                    "Cofre externo exige credencial válida.",
                    false,
                ));
            };
            valor_segredo(cr)?;
            true
        }
    };
    let prova = exigir_admin_para(&q.ator, escopo == EscopoCofreC5::Pessoal)?;
    // O corpo pode trazer credencial (recusada acima só no local): resumo por HMAC (M14).
    let resumo = resumo_corpo_idempotencia(&srv, &corpo)?;
    let alvo = json!({
        "nome": nome,
        "provedor": provedor.as_str(),
        "escopo": escopo.as_str(),
        "lista_acesso": lista_acesso,
    });
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "POST",
        "/api/v1/conexoes/cofres",
        &chave,
        &resumo,
        || async move {
            let mut q = q;
            let reauth = provar(
                srv_r,
                &mut q,
                cred_r,
                prova,
                ACAO_COFRE_CRIAR,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let pedido = PedidoCriarCofre {
                nome,
                provedor,
                escopo,
                prioridade: prioridade.unwrap_or(PRIORIDADE_COFRE_PADRAO),
                credencial: credencial.as_deref().map(|s| s.as_str().to_owned()),
                cofres_visiveis,
                lista_acesso,
            };
            let cofre = q
                .nucleo
                .c5
                .criar_cofre(
                    &q.ctx,
                    &q.ator.pessoa,
                    reauth,
                    &q.nucleo.cofre,
                    &pedido,
                    externo.then_some(true),
                    agora_s(),
                )
                .await
                .map_err(erro_c5)?;
            // `criar_cofre` grava no outbox do C5 (mesma transação): acorda o dreno central.
            cutucar_dreno(srv_r);
            Ok(resposta(
                StatusCode::CREATED,
                json!({ "ok": true, "cofre": cofre }),
            ))
        },
    )
    .await
}

/// Prioridade de cofre quando o corpo não diz (a mesma de `PedidoCriarCofre` por `serde`).
const PRIORIDADE_COFRE_PADRAO: i64 = 100;

/// `DELETE /conexoes/cofres/{id}`. Corpo opcional `{ desafio_id }`. Prova:
/// `conexoes.cofres.remover`, `alvo` `{ cofre_id }`.
async fn remover_cofre(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let desafio_id = corpo_desafio(&corpo)?.desafio_id;
    let cofre = cofre_visivel(&q, &id).await?;
    let prova = exigir_admin_para(&q.ator, cofre.escopo == EscopoCofreC5::Pessoal)?;
    let resumo = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/cofres/{}", cofre.id);
    let alvo = json!({ "cofre_id": cofre.id });
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "DELETE",
        &rota,
        &chave,
        &resumo,
        || async move {
            let mut q = q;
            let reauth = provar(
                srv_r,
                &mut q,
                cred_r,
                prova,
                ACAO_COFRE_REMOVER,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            // 409 `cofre.tem_chaves` sai do repositório.
            q.nucleo
                .c5
                .remover_cofre(&q.ctx, &q.ator.pessoa, reauth, &cofre.id, agora_s())
                .await
                .map_err(erro_c5)?;
            q.nucleo.c5.invalidar_cache_proton(&cofre.id).await;
            if let Ok(valor_json) = serde_json::to_string(&cofre.id) {
                let _ = sqlx::query(
                    "DELETE FROM servico_meta WHERE chave LIKE 'cofre_preferido_pessoa:%' AND valor_json = ?1",
                )
                .bind(&valor_json)
                .execute(srv_r.banco.pool_nucleo())
                .await;
            }
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "id": cofre.id }),
            ))
        },
    )
    .await
}

async fn testar_cofre(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let cofre = cofre_visivel(&q, &id).await?;
    // C5-04: dono (cofre pessoal próprio) ou administrador.
    if cofre.escopo != EscopoCofreC5::Pessoal && !q.ator.admin() {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Só o dono ou um administrador testa este cofre.",
            false,
        ));
    }
    match cofre.provedor {
        ProvedorCofre::ProtonPass => {
            let c = &q.nucleo.cofre;
            let testado_em = agora_s();
            if !c.pronto() {
                let gravado = q
                    .nucleo
                    .c5
                    .marcar_teste_cofre_com_detalhe(
                        &q.ctx,
                        &q.ator.pessoa,
                        &cofre.id,
                        false,
                        Some("Chave mestra HKDF indisponível."),
                        testado_em,
                    )
                    .await;
                if let Err(e) = &gravado {
                    util::registrar(&format!(
                        "aviso: c5_cofres: marcar_teste_cofre falhou em cofre proton_pass: \
                         cofre_id={} status={} codigo={}",
                        cofre.id, e.status, e.codigo
                    ));
                }
                return Err(ErroApi::novo(
                    503,
                    "cofre.chave_mestra_indisponivel",
                    "Chave mestra HKDF indisponível para abrir credencial do cofre.",
                    true,
                ));
            }
            let resultado = q
                .nucleo
                .c5
                .testar_cofre_proton(c, &cofre.id)
                .await
                .map_err(erro_c5)?;
            q.nucleo
                .c5
                .marcar_teste_cofre_com_detalhe(
                    &q.ctx,
                    &q.ator.pessoa,
                    &cofre.id,
                    resultado.ok,
                    (!resultado.ok).then_some(resultado.detalhe.as_str()),
                    testado_em,
                )
                .await
                .map_err(erro_c5)?;
            let estado = if resultado.ok { "ativo" } else { "erro" };
            Ok(sem_cache(resposta(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "cofre_id": cofre.id,
                    "provedor": cofre.provedor.as_str(),
                    "resultado": if resultado.ok { "ok" } else { "erro" },
                    "estado": estado,
                    "cli": "pass-cli",
                    "cli_encontrado": resultado.cli_encontrado,
                    "cli_versao": resultado.cli_versao,
                    "cofres_remotos": resultado.cofres,
                    "detalhe": resultado.detalhe,
                    "testado_em": testado_em,
                }),
            )))
        }
        ProvedorCofre::OnePassword
        | ProvedorCofre::LastPass
        | ProvedorCofre::Bitwarden => {
            let c = &q.nucleo.cofre;
            let cred_enc: Option<Option<String>> =
                sqlx::query_scalar("SELECT credencial_enc FROM cofres_externos WHERE id = ?1")
                    .bind(&cofre.id)
                    .fetch_optional(srv.banco.pool_nucleo())
                    .await
                    .map_err(|_| ErroApi::interno("Falha ao ler credencial cifrada do cofre."))?;
            let escopo = escopo_hkdf_do_cofre(&cofre);
            let credencial_legivel = c.pronto()
                && cred_enc
                    .flatten()
                    .and_then(|enc| c.abrir_no_escopo(&escopo, &enc))
                    .is_some_and(|aberto| !aberto.trim().is_empty());
            let cli = cli_provedor_externo(cofre.provedor).unwrap_or("");
            let cli_encontrado = !cli.is_empty() && executavel_em_path(cli);
            let ok = c.pronto() && credencial_legivel && cli_encontrado;
            let testado_em = agora_s();
            let gravado = q
                .nucleo
                .c5
                .marcar_teste_cofre(&q.ctx, &q.ator.pessoa, &cofre.id, ok, testado_em)
                .await;
            if !c.pronto() {
                if let Err(e) = &gravado {
                    util::registrar(&format!(
                        "aviso: c5_cofres: marcar_teste_cofre falhou em cofre externo: \
                         cofre_id={} status={} codigo={}",
                        cofre.id, e.status, e.codigo
                    ));
                }
                return Err(ErroApi::novo(
                    503,
                    "cofre.chave_mestra_indisponivel",
                    "Chave mestra HKDF indisponível para abrir credencial do cofre.",
                    true,
                ));
            }
            gravado.map_err(erro_c5)?;
            let estado = if ok { "ativo" } else { "erro" };
            let detalhe = if !credencial_legivel {
                "Credencial cifrada ausente ou ilegível para este cofre.".to_owned()
            } else if !cli_encontrado {
                format!(
                    "Credencial validada no HKDF, mas o CLI \"{cli}\" não foi encontrado no PATH deste servidor."
                )
            } else {
                format!("Credencial validada e CLI \"{cli}\" disponível no servidor.")
            };
            Ok(resposta(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "cofre_id": cofre.id,
                    "provedor": cofre.provedor.as_str(),
                    "resultado": if ok { "ok" } else { "erro" },
                    "estado": estado,
                    "cli": cli,
                    "cli_encontrado": cli_encontrado,
                    "detalhe": detalhe,
                    "testado_em": testado_em,
                }),
            ))
        }
        ProvedorCofre::LocalHkdf => {
            // Teste do cofre local: a chave-mestra cifra e abre uma sonda no escopo do cofre.
            let escopo = EscopoCofre::Personalizado {
                escopo: "teste_cofre".to_owned(),
                id: cofre.id.clone(),
            };
            const SONDA: &str = "sonda-teste-cofre-local";
            let c = &q.nucleo.cofre;
            let ok = c.pronto()
                && c.cifrar_no_escopo(&escopo, SONDA)
                    .ok()
                    .and_then(|cif| c.abrir_no_escopo(&escopo, &cif))
                    .is_some_and(|aberto| aberto == SONDA);
            let testado_em = agora_s();
            // Z8 K4: o resultado fica no cofre (`estado`, `ultimo_teste_em`), ok ou não. Falha
            // ao gravar não esconde o resultado do teste: a chave-mestra indisponível continua
            // `503`, e a gravação que falha vira o erro do C5.
            let gravado = q
                .nucleo
                .c5
                .marcar_teste_cofre(&q.ctx, &q.ator.pessoa, &cofre.id, ok, testado_em)
                .await;
            if !ok {
                // O 503 é o resultado do teste; a falha ao gravar esse resultado não pode sumir
                // (Z8): log estruturado só com status e código do C5 (sem segredo,
                // sem mensagem livre).
                if let Err(e) = &gravado {
                    util::registrar(&format!(
                        "aviso: c5_cofres: marcar_teste_cofre falhou com teste ruim: \
                         cofre_id={} status={} codigo={}",
                        cofre.id, e.status, e.codigo
                    ));
                }
                return Err(ErroApi::novo(
                    503,
                    "cofre.chave_mestra_indisponivel",
                    "Chave mestra do cofre local indisponível.",
                    true,
                ));
            }
            gravado.map_err(erro_c5)?;
            Ok(resposta(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "cofre_id": cofre.id,
                    "provedor": cofre.provedor.as_str(),
                    "resultado": "ok",
                    "testado_em": testado_em,
                }),
            ))
        }
    }
}

/// `GET /conexoes/cofres/{id}/itens`: lista apenas METADADOS (títulos, URLs e nomes de campos,
/// zero segredos) dos itens visíveis em um cofre Proton Pass para escolha de referências `pass://`.
/// Aceita `?atualizar=1` para ignorar o cache em memória (TTL 5 min) e reler direto do `pass-cli`.
async fn listar_itens_cofre(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    uri: axum::http::Uri,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let (q, _) = quem(&srv, &ident, &cred, &cab, None).await?;
    conferir(&q.ctx, TipoOperacaoC5::Leitura, false)?;
    let cofre = cofre_visivel(&q, &id).await?;
    if cofre.provedor != ProvedorCofre::ProtonPass {
        return Err(erro_nao_ligado().com_detalhes(json!({
            "motivo": "cofre.listagem_nao_suportada",
            "provedor": cofre.provedor.as_str(),
        })));
    }
    let forcar_atualizar = uri.query().is_some_and(|qs| {
        qs.split('&').any(|par| {
            matches!(
                par.split_once('='),
                Some(("atualizar", "1" | "true" | "sim"))
            )
        })
    });
    let (itens, em_cache) = q
        .nucleo
        .c5
        .listar_itens_cofre_proton_atualizando(&q.nucleo.cofre, &cofre.id, forcar_atualizar)
        .await
        .map_err(erro_c5)?;
    Ok(sem_cache(resposta(
        StatusCode::OK,
        json!({
            "ok": true,
            "cofre_id": cofre.id,
            "provedor": cofre.provedor.as_str(),
            "itens": itens,
            "total": itens.len(),
            "em_cache": em_cache,
        }),
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAcessos {
    lista_acesso: Vec<String>,
    #[serde(default)]
    prioridade: Option<i64>,
    etag_base: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `PUT /conexoes/cofres/{id}/acessos` (só administrador). Prova: `conexoes.cofres.acessos`
/// (Nível 3), `alvo` `{ cofre_id, lista_acesso, prioridade }` (a lista como veio).
async fn atualizar_acessos_cofre(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    // Rota só de administrador: 403 antes de qualquer consulta (sem oráculo).
    let prova = exigir_admin_para(&q.ator, false)?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let CorpoAcessos {
        lista_acesso,
        prioridade,
        etag_base,
        desafio_id,
    } = corpo_sem_eco(&corpo)?;
    lista_pessoas(&lista_acesso)?;
    prioridade_valida(prioridade)?;
    let etag = texto_curto(&etag_base, "etag_base", 128)?;
    let cofre = cofre_visivel(&q, &id).await?;
    let resumo = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/cofres/{}/acessos", cofre.id);
    let alvo = json!({
        "cofre_id": cofre.id,
        "lista_acesso": lista_acesso,
        "prioridade": prioridade,
    });
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "PUT",
        &rota,
        &chave,
        &resumo,
        || async move {
            let mut q = q;
            provar(
                srv_r,
                &mut q,
                cred_r,
                prova,
                ACAO_COFRE_ACESSOS,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let atualizado = q
                .nucleo
                .c5
                .atualizar_acessos_cofre(
                    &q.ctx,
                    &q.ator.pessoa,
                    &cofre.id,
                    &lista_acesso,
                    prioridade,
                    &etag,
                    agora_s(),
                )
                .await
                .map_err(erro_c5)?;
            q.nucleo.c5.invalidar_cache_proton(&cofre.id).await;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "cofre": atualizado }),
            ))
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCredencial {
    credencial: String,
    etag_base: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `PUT /conexoes/cofres/{id}/credencial`: rotaciona a credencial cifrada em HKDF de cofre
/// externo (`proton_pass`, `onepassword`, `lastpass`, `bitwarden`). Prova: `conexoes.cofres.credencial`.
async fn trocar_credencial_cofre(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let CorpoCredencial {
        credencial: raw_credencial,
        etag_base,
        desafio_id,
    } = corpo_sem_eco(&corpo)?;
    let credencial_bruta = Zeroizing::new(raw_credencial);
    let etag = texto_curto(&etag_base, "etag_base", 128)?;
    let cofre = cofre_visivel(&q, &id).await?;
    if cofre.provedor == ProvedorCofre::LocalHkdf {
        return Err(ErroApi::novo(
            400,
            "cofre.credencial_inesperada",
            "Cofre local não tem credencial.",
            false,
        ));
    }
    let credencial = if cofre.provedor == ProvedorCofre::ProtonPass {
        if let Some(tok) = extrair_pat_proton_pass(&credencial_bruta) {
            Zeroizing::new(tok.to_owned())
        } else {
            credencial_bruta
        }
    } else {
        credencial_bruta
    };
    valor_segredo(&credencial)?;
    let prova = exigir_admin_para(&q.ator, cofre.escopo == EscopoCofreC5::Pessoal)?;
    let resumo = resumo_corpo_idempotencia(&srv, &corpo)?;
    let alvo = json!({ "cofre_id": cofre.id });
    let pessoa = q.ator.pessoa.clone();
    let rota = format!("/api/v1/conexoes/cofres/{}/credencial", cofre.id);
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "PUT",
        &rota,
        &chave,
        &resumo,
        || async move {
            let mut q = q;
            let reauth = provar(
                srv_r,
                &mut q,
                cred_r,
                prova,
                ACAO_COFRE_CREDENCIAL,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let atualizado = q
                .nucleo
                .c5
                .rotacionar_credencial_cofre(
                    &q.ctx,
                    &q.ator.pessoa,
                    reauth,
                    &q.nucleo.cofre,
                    &cofre.id,
                    &credencial,
                    &etag,
                    true,
                    agora_s(),
                )
                .await
                .map_err(erro_c5)?;
            q.nucleo.c5.invalidar_cache_proton(&cofre.id).await;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "cofre": atualizado }),
            ))
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEditarCofre {
    #[serde(default)]
    nome: Option<String>,
    #[serde(default)]
    cofres_visiveis: Option<Vec<String>>,
    #[serde(default)]
    credencial: Option<String>,
    etag_base: String,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `PATCH /conexoes/cofres/{id}`: edita nome, cofres visíveis e/ou rotaciona a credencial de um
/// cofre numa única confirmação (`conexoes.cofres.editar`). O segredo nunca entra no `alvo` nem
/// em logs/auditoria.
async fn editar_cofre(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let CorpoEditarCofre {
        nome,
        cofres_visiveis,
        credencial: raw_credencial,
        etag_base,
        desafio_id,
    } = corpo_sem_eco(&corpo)?;
    let nome = match nome {
        Some(n) => Some(texto_curto(&n, "nome", 64)?),
        None => None,
    };
    if let Some(vis) = &cofres_visiveis {
        if vis.len() > 100 {
            return Err(campo_invalido("cofres_visiveis"));
        }
        for v in vis {
            texto_curto(v, "cofres_visiveis", 128)?;
        }
    }
    let etag = texto_curto(&etag_base, "etag_base", 128)?;
    let cofre = cofre_visivel(&q, &id).await?;
    if nome.is_none() && cofres_visiveis.is_none() && raw_credencial.is_none() {
        return Err(ErroApi::novo(
            400,
            "pedido.invalido",
            "Informe ao menos um campo para editar o cofre.",
            false,
        ));
    }
    let credencial = match raw_credencial {
        Some(raw) => {
            if cofre.provedor == ProvedorCofre::LocalHkdf {
                return Err(ErroApi::novo(
                    400,
                    "cofre.credencial_inesperada",
                    "Cofre local não tem credencial.",
                    false,
                ));
            }
            let bruto = Zeroizing::new(raw);
            let limpo = if cofre.provedor == ProvedorCofre::ProtonPass {
                if let Some(tok) = extrair_pat_proton_pass(&bruto) {
                    Zeroizing::new(tok.to_owned())
                } else {
                    bruto
                }
            } else {
                bruto
            };
            valor_segredo(&limpo)?;
            Some(limpo)
        }
        None => None,
    };
    let prova = exigir_admin_para(&q.ator, cofre.escopo == EscopoCofreC5::Pessoal)?;
    let resumo = resumo_corpo_idempotencia(&srv, &corpo)?;
    let alvo = json!({
        "cofre_id": cofre.id,
        "nome": nome,
        "cofres_visiveis": cofres_visiveis,
        "trocar_credencial": credencial.is_some(),
    });
    let pessoa = q.ator.pessoa.clone();
    let rota = format!("/api/v1/conexoes/cofres/{}", cofre.id);
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "PATCH",
        &rota,
        &chave,
        &resumo,
        || async move {
            let mut q = q;
            let reauth = provar(
                srv_r,
                &mut q,
                cred_r,
                prova,
                ACAO_COFRE_EDITAR,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let atualizado = q
                .nucleo
                .c5
                .atualizar_cofre(
                    &q.ctx,
                    &q.ator.pessoa,
                    reauth,
                    &q.nucleo.cofre,
                    &cofre.id,
                    nome.as_deref(),
                    cofres_visiveis.as_deref(),
                    credencial.as_deref().map(|s| s.as_str()),
                    &etag,
                    agora_s(),
                )
                .await
                .map_err(erro_c5)?;
            q.nucleo.c5.invalidar_cache_proton(&cofre.id).await;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "cofre": atualizado }),
            ))
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPreferido {
    #[serde(default = "preferido_padrao")]
    preferido: bool,
}

const fn preferido_padrao() -> bool {
    true
}

/// `PUT /conexoes/cofres/{id}/preferido`: marca ou desmarca o cofre preferido da pessoa atual
/// (salvo em `servico_meta`, usado como padrão ao adicionar chaves e guardar segredos).
async fn definir_cofre_preferido(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let preferido = if corpo.is_empty() {
        true
    } else {
        corpo_sem_eco::<CorpoPreferido>(&corpo)?.preferido
    };
    let cofre = cofre_visivel(&q, &id).await?;
    let novo_preferido = if preferido {
        gravar_cofre_preferido(&srv, &q.ator.pessoa, Some(&cofre.id), agora_ms()).await?;
        Some(cofre.id)
    } else {
        let atual = ler_cofre_preferido(&srv, &q.ator.pessoa).await?;
        if atual.as_deref() == Some(cofre.id.as_str()) {
            gravar_cofre_preferido(&srv, &q.ator.pessoa, None, agora_ms()).await?;
            None
        } else {
            atual
        }
    };
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "cofre_preferido_id": novo_preferido }),
    ))
}

// ------------------------------------------------------------ chaves

async fn listar_chaves(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let (q, _) = quem(&srv, &ident, &cred, &cab, None).await?;
    conferir(&q.ctx, TipoOperacaoC5::Leitura, false)?;
    // `ChaveMetadados` não tem valor nem `valor_enc` (C5-41.3): só nome, escopo, sufixo
    // mascarado e datas.
    let chaves = q
        .nucleo
        .c5
        .listar_chaves_visiveis(&q.ctx, &q.ator.pessoa)
        .await
        .map_err(erro_c5)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "chaves": chaves }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriarChave {
    nome: String,
    escopo: EscopoChaveC5,
    #[serde(default)]
    dono_ou_app_id: Option<String>,
    cofre_id: String,
    #[serde(default)]
    valor: String,
    #[serde(default)]
    campos: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    tipo: Option<TipoItemCofre>,
    #[serde(default)]
    uso: Option<UsoItemCofre>,
    #[serde(default)]
    alvos: Option<Vec<String>>,
    #[serde(default)]
    servico: Option<String>,
    #[serde(default)]
    finalidade: Option<String>,
    #[serde(default)]
    expira_em: Option<i64>,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// Valida o mapa opcional `campos` e confere se existe ao menos um valor principal válido
/// (`valor` ou um dos campos) antes de gastar a confirmação da passkey.
fn validar_valor_ou_campos(
    valor: &str,
    campos: Option<std::collections::BTreeMap<String, String>>,
) -> Result<std::collections::BTreeMap<String, String>, ErroApi> {
    let mut limpos = std::collections::BTreeMap::new();
    if let Some(mapa) = campos {
        if mapa.len() > MAX_CAMPOS_ITEM_COFRE {
            return Err(ErroApi::novo(
                400,
                "chave.campos_excesso",
                &format!("No máximo {MAX_CAMPOS_ITEM_COFRE} campos por item."),
                false,
            ));
        }
        for (k, v) in mapa {
            let chave_ok = validar_chave_campo(&k).map_err(erro_c5)?;
            if v.trim().is_empty() {
                continue;
            }
            valor_segredo(&v)?;
            limpos.insert(chave_ok, v);
        }
    }
    if !valor.trim().is_empty() {
        valor_segredo(valor)?;
    } else if limpos.is_empty() {
        valor_segredo(valor)?;
    }
    Ok(limpos)
}

fn validar_alvos_e_modelo_antes_prova(
    tipo: Option<TipoItemCofre>,
    uso: Option<UsoItemCofre>,
    alvos: Option<&[String]>,
) -> Result<Option<Vec<String>>, ErroApi> {
    let tipo_eff = tipo.unwrap_or_default();
    let uso_eff = uso.unwrap_or_default();
    if tipo_eff == TipoItemCofre::Senha && uso_eff == UsoItemCofre::Processo {
        return Err(ErroApi::novo(
            400,
            "chave.senha_nao_vai_a_processo",
            "Senha de site é preenchida pelo servidor no navegador; não vai a processo do agente.",
            false,
        ));
    }
    if let Some(lista) = alvos {
        let mut norm: Vec<String> = lista
            .iter()
            .map(|a| a.trim().to_owned())
            .filter(|a| !a.is_empty())
            .collect();
        norm.sort();
        norm.dedup();
        Ok(Some(norm))
    } else {
        Ok(None)
    }
}

/// `POST /conexoes/chaves`. Prova: `conexoes.chaves.criar`, `alvo`
/// `{ nome (normalizado), escopo, cofre_id (aparado), dono_ou_app_id (aparado ou null) }`
/// (ou incluindo `tipo`, `uso`, `alvos` quando o cliente já define o modelo na criação, em 1 única
/// passkey). Nunca o valor nem os valores de `campos`.
async fn criar_chave(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let CorpoCriarChave {
        nome,
        escopo,
        dono_ou_app_id,
        cofre_id,
        valor,
        campos,
        tipo,
        uso,
        alvos,
        servico,
        finalidade,
        expira_em,
        desafio_id,
    } = corpo_sem_eco(&corpo)?;
    let mut valor = Zeroizing::new(valor);
    let nome = nome_chave(&nome)?;
    let campos_limpos = validar_valor_ou_campos(&valor, campos)?;
    let alvos_norm = validar_alvos_e_modelo_antes_prova(tipo, uso, alvos.as_deref())?;
    let servico = texto_opcional(servico.as_deref(), "servico", 80)?;
    let finalidade = texto_opcional(finalidade.as_deref(), "finalidade", 240)?;
    if let Some(exp) = expira_em
        && exp <= agora_s()
    {
        return Err(campo_invalido("expira_em"));
    }
    let eh_pessoal = escopo == EscopoChaveC5::Pessoal;
    let dono = texto_opcional(dono_ou_app_id.as_deref(), "dono_ou_app_id", 128)?;
    if eh_pessoal
        && let Some(d) = dono.as_deref()
        && !iguais_ct(d, &q.ator.pessoa)
    {
        // Chave pessoal só do próprio titular.
        return Err(ErroApi::novo(
            403,
            "cofre.acesso_negado",
            "Chave pessoal só pode ser gravada pelo próprio titular.",
            false,
        ));
    }
    if escopo == EscopoChaveC5::App && dono.is_none() {
        return Err(campo_invalido("dono_ou_app_id"));
    }
    let prova = exigir_admin_para(&q.ator, eh_pessoal)?;
    let cofre = cofre_visivel(&q, cofre_id.trim()).await?;
    // Corpo com segredo: resumo por HMAC, nunca `sha256` do corpo (M14).
    let resumo = resumo_corpo_idempotencia(&srv, &corpo)?;
    let tem_modelo = tipo.is_some() || uso.is_some() || alvos_norm.is_some();
    let alvo = if tem_modelo {
        let tipo_eff = tipo.unwrap_or_default();
        let uso_eff = uso.unwrap_or_default();
        let alvos_prova = alvos_norm.clone().unwrap_or_default();
        json!({
            "nome": nome,
            "escopo": escopo.as_str(),
            "cofre_id": cofre.id,
            "dono_ou_app_id": dono,
            "tipo": tipo_eff.as_str(),
            "uso": uso_eff.as_str(),
            "alvos": alvos_prova,
        })
    } else {
        json!({
            "nome": nome,
            "escopo": escopo.as_str(),
            "cofre_id": cofre.id,
            "dono_ou_app_id": dono,
        })
    };
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "POST",
        "/api/v1/conexoes/chaves",
        &chave,
        &resumo,
        || async move {
            let mut q = q;
            let reauth = provar(
                srv_r,
                &mut q,
                cred_r,
                prova,
                ACAO_CHAVE_CRIAR,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let mut pedido = PedidoSalvarChave {
                nome,
                escopo,
                dono_ou_app_id: dono,
                cofre_id: cofre.id,
                // O valor sai do `Zeroizing` só para o pedido, e é zerado logo depois da chamada.
                valor: std::mem::take(&mut *valor),
                servico: servico.unwrap_or_default(),
                finalidade: finalidade.unwrap_or_default(),
                expira_em,
            };
            let definicoes_campos = if tipo == Some(TipoItemCofre::Senha)
                || campos_limpos.contains_key("usuario")
                || campos_limpos.contains_key("totp")
            {
                campos_padrao_para_tipo(TipoItemCofre::Senha)
            } else {
                Vec::new()
            };
            let mut extras = OpcoesSalvarChaveExtras {
                tipo,
                uso,
                alvos: alvos_norm,
                campos: campos_limpos,
                definicoes_campos,
            };
            let r = q
                .nucleo
                .c5
                .salvar_chave_cofre_com_opcoes(
                    &q.ctx,
                    &q.ator.pessoa,
                    reauth,
                    &q.nucleo.cofre,
                    &pedido,
                    &extras,
                    agora_s(),
                )
                .await;
            pedido.valor.zeroize();
            for v in extras.campos.values_mut() {
                v.zeroize();
            }
            let meta = r.map_err(erro_c5)?;
            Ok(resposta(
                StatusCode::CREATED,
                json!({ "ok": true, "chave": meta }),
            ))
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoAtualizarChave {
    #[serde(default)]
    valor: Option<String>,
    #[serde(default)]
    cofre_id: Option<String>,
    etag_base: String,
    #[serde(default)]
    ampliar_acesso: bool,
    #[serde(default)]
    desafio_id: Option<String>,
}

async fn chave_visivel(q: &Quem<'_>, id: &str) -> Result<ChaveMetadados, ErroApi> {
    id_do_caminho(id, chave_nao_encontrada)?;
    let lista = q
        .nucleo
        .c5
        .listar_chaves_visiveis(&q.ctx, &q.ator.pessoa)
        .await
        .map_err(erro_c5)?;
    lista
        .into_iter()
        .find(|k| iguais_ct(&k.id, id))
        .ok_or_else(chave_nao_encontrada)
}

/// Resposta que não pode ficar em cache nenhum (o pedido levou segredo): `Cache-Control: no-store`.
/// Vale também para o replay da idempotência.
fn sem_cache(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Um `PUT /conexoes/chaves/{id}` faz uma coisa só.
enum Mudanca {
    /// Valor novo (fica em `Zeroizing` até a cifra).
    Trocar(Zeroizing<String>),
    /// `cofre_id` de destino (aparado).
    Mover(String),
}

/// O que o `PUT /conexoes/chaves/{id}` já conferiu fora da idempotência e leva para dentro.
struct PutChave<'a> {
    srv: &'a Srv,
    cred: &'a Credencial,
    chave: ChaveMetadados,
    idem: String,
    resumo: String,
    rota: String,
    etag: String,
    desafio_id: Option<String>,
}

/// `PUT /conexoes/chaves/{id}` (C5:537, `C5-41.3`): troca o valor **ou** move de cofre, um por
/// pedido (os dois juntos, ou nenhum, dão `400 pedido.invalido`).
///
/// - Trocar: `{ valor, etag_base, desafio_id? }`. Prova `conexoes.chaves.trocar`, `alvo`
///   `{ chave_id }` (nunca o valor).
/// - Mover: `{ cofre_id, etag_base, ampliar_acesso?, desafio_id? }`. Prova
///   `conexoes.chaves.mover`, `alvo` `{ chave_id, cofre_origem_id, cofre_destino_id,
///   ampliar_acesso }`.
///
/// Prova pelo escopo (`pessoal` do próprio titular → reautenticação do titular; `time`/
/// `restrito`/`app`, ou mover entre `pessoal` e outro escopo → Nível 3). Antes da prova, fora da
/// idempotência: corpo, chave e destino visíveis (alheio e inexistente: o mesmo `404`), papel e
/// cofre externo (`501`). Dentro, antes da prova: a conferência do repositório (`etag_base`,
/// destino aceita o escopo, ampliação de acesso, conta de agente ou servidor SSH que usa a
/// chave). O corpo leva segredo: resumo por HMAC, resposta sem valor e `no-store`.
async fn atualizar_chave(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let idem = exigir_chave_idempotencia(&cab)?;
    let CorpoAtualizarChave {
        valor,
        cofre_id,
        etag_base,
        ampliar_acesso,
        desafio_id,
    } = corpo_sem_eco(&corpo)?;
    let valor = valor.map(Zeroizing::new);
    let destino = texto_opcional(cofre_id.as_deref(), "cofre_id", 128)?;
    let etag = texto_curto(&etag_base, "etag_base", 128)?;
    let mudanca = match (valor, destino) {
        (Some(v), None) if !ampliar_acesso => Mudanca::Trocar(v),
        (None, Some(d)) => Mudanca::Mover(d),
        _ => {
            return Err(ErroApi::novo(
                400,
                "pedido.invalido",
                "Informe 'valor' (trocar) ou 'cofre_id' (mover), um por pedido; 'ampliar_acesso' só no mover.",
                false,
            ));
        }
    };
    if let Mudanca::Trocar(v) = &mudanca {
        valor_segredo(v)?;
    }
    let chave = chave_visivel(&q, &id).await?;
    let p = PutChave {
        srv: &srv,
        cred: &cred,
        rota: format!("/api/v1/conexoes/chaves/{}", chave.id),
        chave,
        idem,
        // Corpo com segredo: resumo por HMAC, nunca `sha256` do corpo (M14).
        resumo: resumo_corpo_idempotencia(&srv, &corpo)?,
        etag,
        desafio_id,
    };
    let r = match mudanca {
        Mudanca::Trocar(v) => trocar_valor_chave(q, p, v).await,
        Mudanca::Mover(d) => mover_chave(q, p, &d, ampliar_acesso).await,
    };
    r.map(sem_cache)
}

async fn trocar_valor_chave(
    q: Quem<'_>,
    p: PutChave<'_>,
    valor: Zeroizing<String>,
) -> Result<Response, ErroApi> {
    let prova = exigir_admin_para(&q.ator, p.chave.escopo == EscopoChaveC5::Pessoal)?;
    if p.chave.tipo_valor != TipoValorChave::SecretoLocal {
        return Err(nao_ligado_com_prova(prova, MOTIVO_COFRE_EXTERNO));
    }
    let alvo = json!({ "chave_id": p.chave.id });
    let pessoa = q.ator.pessoa.clone();
    let PutChave {
        srv,
        cred,
        chave,
        idem,
        resumo,
        rota,
        etag,
        desafio_id,
    } = p;
    com_idempotencia(srv, &pessoa, "PUT", &rota, &idem, &resumo, || async move {
        let mut q = q;
        let cas = CasChave {
            chave_id: &chave.id,
            etag_base: &etag,
            agora_s: agora_s(),
        };
        // Conferência barata (CAS, dependentes) antes de gastar a prova.
        q.nucleo
            .c5
            .conferir_troca_valor_chave(&q.ctx, &q.ator.pessoa, &cas)
            .await
            .map_err(erro_chave)?;
        let reauth = provar(
            srv,
            &mut q,
            cred,
            prova,
            ACAO_CHAVE_TROCAR,
            &alvo,
            desafio_id.as_deref(),
        )
        .await?;
        let meta = q
            .nucleo
            .c5
            .rotacionar_valor_chave(
                &q.ctx,
                &q.ator.pessoa,
                reauth,
                &q.nucleo.cofre,
                &valor,
                &cas,
            )
            .await
            .map_err(erro_chave)?;
        drop(valor);
        Ok(resposta(
            StatusCode::OK,
            json!({ "ok": true, "chave": meta }),
        ))
    })
    .await
}

async fn mover_chave(
    q: Quem<'_>,
    p: PutChave<'_>,
    destino_id: &str,
    ampliar_acesso: bool,
) -> Result<Response, ErroApi> {
    let destino = cofre_visivel(&q, destino_id).await?;
    let os_dois_pessoais =
        p.chave.escopo == EscopoChaveC5::Pessoal && destino.escopo == EscopoCofreC5::Pessoal;
    let prova = exigir_admin_para(&q.ator, os_dois_pessoais)?;
    if p.chave.tipo_valor != TipoValorChave::SecretoLocal
        || destino.provedor != ProvedorCofre::LocalHkdf
    {
        return Err(nao_ligado_com_prova(prova, MOTIVO_COFRE_EXTERNO));
    }
    let alvo = json!({
        "chave_id": p.chave.id,
        "cofre_origem_id": p.chave.cofre_id,
        "cofre_destino_id": destino.id,
        "ampliar_acesso": ampliar_acesso,
    });
    let pessoa = q.ator.pessoa.clone();
    let PutChave {
        srv,
        cred,
        chave,
        idem,
        resumo,
        rota,
        etag,
        desafio_id,
    } = p;
    com_idempotencia(srv, &pessoa, "PUT", &rota, &idem, &resumo, || async move {
        let mut q = q;
        let pedido = PedidoMoverChave {
            cas: CasChave {
                chave_id: &chave.id,
                etag_base: &etag,
                agora_s: agora_s(),
            },
            cofre_destino_id: &destino.id,
            ampliar_acesso,
        };
        // Conferência barata (destino aceita o escopo, CAS, ampliação, conta de agente) antes de
        // gastar a prova.
        q.nucleo
            .c5
            .conferir_mover_chave(&q.ctx, &q.ator.pessoa, &pedido)
            .await
            .map_err(erro_chave)?;
        let reauth = provar(
            srv,
            &mut q,
            cred,
            prova,
            ACAO_CHAVE_MOVER,
            &alvo,
            desafio_id.as_deref(),
        )
        .await?;
        let meta = q
            .nucleo
            .c5
            .mover_chave_cofre(&q.ctx, &q.ator.pessoa, reauth, &q.nucleo.cofre, &pedido)
            .await
            .map_err(erro_chave)?;
        Ok(resposta(
            StatusCode::OK,
            json!({ "ok": true, "chave": meta }),
        ))
    })
    .await
}

/// Erros do repositório no `PUT`: a chave que sumiu entre a lista e a transação dá o mesmo `404`
/// do inexistente; o resto sai como o C5 mandou (mensagens fixas, sem valor).
fn erro_chave(e: ErroC5) -> ErroApi {
    if e.codigo == "chave.nao_encontrada" {
        return chave_nao_encontrada();
    }
    erro_c5(e)
}

/// `DELETE /conexoes/chaves/{id}`. Corpo opcional `{ desafio_id }`. Prova:
/// `conexoes.chaves.remover`, `alvo` `{ chave_id }`.
async fn remover_chave(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let chave_idem = exigir_chave_idempotencia(&cab)?;
    let desafio_id = corpo_desafio(&corpo)?.desafio_id;
    let chave = chave_visivel(&q, &id).await?;
    let prova = exigir_admin_para(&q.ator, chave.escopo == EscopoChaveC5::Pessoal)?;
    let resumo = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/chaves/{}", chave.id);
    let alvo = json!({ "chave_id": chave.id });
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "DELETE",
        &rota,
        &chave_idem,
        &resumo,
        || async move {
            let mut q = q;
            let reauth = provar(
                srv_r,
                &mut q,
                cred_r,
                prova,
                ACAO_CHAVE_REMOVER,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            // 409 com a conta de agente dependente (EP10-11) sai do repositório.
            q.nucleo
                .c5
                .remover_chave_cofre(&q.ctx, &q.ator.pessoa, reauth, &chave.id, agora_s())
                .await
                .map_err(erro_c5)?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "id": chave.id }),
            ))
        },
    )
    .await
}

// ------------------------------------------------------------ item do cofre para agentes (084)

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoModelo {
    tipo: TipoItemCofre,
    uso: UsoItemCofre,
    #[serde(default)]
    alvos: Vec<String>,
    #[serde(default)]
    area_id: Option<String>,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `PUT /conexoes/chaves/{id}/modelo`: tipo, uso, alvos e área do item (sem valor). Mesma prova
/// de trocar a chave: o dono reautentica na pessoal; administrador com Nível 3 nas outras.
/// `uso = processo` é a escolha em que o agente consegue ler o valor: a tela avisa antes.
async fn definir_modelo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let idem = exigir_chave_idempotencia(&cab)?;
    let CorpoModelo {
        tipo,
        uso,
        alvos,
        area_id,
        desafio_id,
    } = corpo_sem_eco(&corpo)?;
    let chave = chave_visivel(&q, &id).await?;
    let prova = exigir_admin_para(&q.ator, chave.escopo == EscopoChaveC5::Pessoal)?;
    let resumo = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/chaves/{}/modelo", chave.id);
    // O desafio aprovado amarra também para onde o segredo pode sair (`alvos`) e a área: o
    // mesmo `desafio_id` não vale para outro destino (lista em ordem, sem repetição).
    let mut alvos_prova: Vec<String> = alvos.iter().map(|a| a.trim().to_owned()).collect();
    alvos_prova.sort();
    alvos_prova.dedup();
    let alvo = json!({
        "chave_id": chave.id,
        "tipo": tipo.as_str(),
        "uso": uso.as_str(),
        "alvos": alvos_prova,
        "area_id": area_id,
    });
    let pessoa = q.ator.pessoa.clone();
    let modelo = ModeloItemCofre {
        tipo,
        uso,
        alvos,
        area_id,
    };
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "PUT",
        &rota,
        &idem,
        &resumo,
        || async move {
            let mut q = q;
            provar(
                srv_r,
                &mut q,
                cred_r,
                prova,
                ACAO_CHAVE_MODELO,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            q.nucleo
                .c5
                .definir_modelo_item(
                    &q.ator.pessoa,
                    q.ctx.papel_conta,
                    &chave.id,
                    &modelo,
                    agora_s(),
                )
                .await
                .map_err(erro_c5)?;
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "id": chave.id, "modelo": modelo }),
            ))
        },
    )
    .await
}

/// `GET /conexoes/chaves/{id}/concessoes`: quem pode usar o item além do dono (vivas e
/// revogadas). Só quem gere a chave.
async fn listar_concessoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let (q, _) = quem(&srv, &ident, &cred, &cab, None).await?;
    conferir(&q.ctx, TipoOperacaoC5::Leitura, false)?;
    let chave = chave_visivel(&q, &id).await?;
    let lista = q
        .nucleo
        .c5
        .listar_concessoes_item(&q.ator.pessoa, q.ctx.papel_conta, &chave.id)
        .await
        .map_err(erro_c5)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "concessoes": lista }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConceder {
    a_quem: AQuemConcessao,
    #[serde(default)]
    area_id: Option<String>,
    #[serde(default)]
    expira_em: Option<i64>,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `POST /conexoes/chaves/{id}/concessoes`: libera o uso do item a uma pessoa ou a um agente
/// (`a_quem: {tipo: "pessoa"|"funcionario", id}`), com área e prazo opcionais. Prova do dono
/// (pessoal) ou Nível 3 (time/restrito/app).
async fn conceder(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let idem = exigir_chave_idempotencia(&cab)?;
    let CorpoConceder {
        a_quem,
        area_id,
        expira_em,
        desafio_id,
    } = corpo_sem_eco(&corpo)?;
    let chave = chave_visivel(&q, &id).await?;
    let prova = exigir_admin_para(&q.ator, chave.escopo == EscopoChaveC5::Pessoal)?;
    let resumo = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/chaves/{}/concessoes", chave.id);
    // O desafio amarra também a área e o prazo da concessão (o mesmo `desafio_id` não vale
    // para uma concessão mais larga).
    let alvo = json!({
        "chave_id": chave.id,
        "a_quem": a_quem,
        "area_id": area_id,
        "expira_em": expira_em,
    });
    let pessoa = q.ator.pessoa.clone();
    let pedido = PedidoConcessaoCofre {
        a_quem,
        area_id,
        expira_em,
    };
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "POST",
        &rota,
        &idem,
        &resumo,
        || async move {
            let mut q = q;
            provar(
                srv_r,
                &mut q,
                cred_r,
                prova,
                ACAO_CHAVE_CONCEDER,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let c = q
                .nucleo
                .c5
                .conceder_item(
                    &q.ator.pessoa,
                    q.ctx.papel_conta,
                    &chave.id,
                    &pedido,
                    agora_s(),
                )
                .await
                .map_err(erro_c5)?;
            Ok(resposta(
                StatusCode::CREATED,
                json!({ "ok": true, "concessao": c }),
            ))
        },
    )
    .await
}

/// `DELETE /conexoes/chaves/concessoes/{id}`: revoga. Revoga quem concedeu, quem recebeu ou
/// administrador; sem prova extra (tirar acesso nunca espera confirmação). Efeito na próxima
/// abertura do valor.
async fn revogar_concessao(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let idem = exigir_chave_idempotencia(&cab)?;
    let _ = corpo_desafio(&corpo)?;
    let resumo = util::sha256_hex(&corpo);
    let rota = format!("/api/v1/conexoes/chaves/concessoes/{id}");
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    com_idempotencia(
        srv_r,
        &pessoa,
        "DELETE",
        &rota,
        &idem,
        &resumo,
        || async move {
            q.nucleo
                .c5
                .revogar_concessao_item(&q.ator.pessoa, q.ctx.papel_conta, &id, agora_s())
                .await
                .map_err(erro_c5)?;
            Ok(resposta(StatusCode::OK, json!({ "ok": true, "id": id })))
        },
    )
    .await
}

// ------------------------------------------------------------ pedidos `pedir_chave`

async fn listar_pedidos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let (q, _) = quem(&srv, &ident, &cred, &cab, None).await?;
    conferir(&q.ctx, TipoOperacaoC5::Leitura, false)?;
    let pedidos = q
        .nucleo
        .c5
        .listar_pedidos_chave_pendentes(&q.ctx, &q.ator.pessoa, agora_s())
        .await
        .map_err(erro_c5)?;
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "pedidos": pedidos }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoGuardar {
    #[serde(default)]
    valor: String,
    #[serde(default)]
    campos: Option<std::collections::BTreeMap<String, String>>,
    #[serde(alias = "cofre_destino_id")]
    cofre_id: String,
    #[serde(default)]
    tipo: Option<TipoItemCofre>,
    #[serde(default)]
    uso: Option<UsoItemCofre>,
    #[serde(default)]
    alvos: Option<Vec<String>>,
    #[serde(default)]
    desafio_id: Option<String>,
}

/// `POST /conexoes/chaves/pedidos/{id}/guardar`. Prova: sem app, `conexoes.chaves.pedidos.guardar`
/// do titular; com app, Nível 3. `alvo`: `{ pedido_id, cofre_id }` (legado) ou
/// `{ pedido_id, cofre_id, tipo, uso, alvos }` quando o cliente já envia o modelo para aplicar
/// tudo em 1 única passkey (nunca valores de segredo).
async fn guardar_pedido(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    let CorpoGuardar {
        valor,
        campos,
        cofre_id,
        tipo,
        uso,
        alvos,
        desafio_id,
    } = corpo_sem_eco(&corpo)?;
    let valor = Zeroizing::new(valor);
    let campos_limpos = validar_valor_ou_campos(&valor, campos)?;
    let alvos_norm = validar_alvos_e_modelo_antes_prova(tipo, uso, alvos.as_deref())?;
    id_do_caminho(&id, pedido_nao_encontrado)?;
    // Só os pendentes do próprio titular: alheio, inexistente e já resolvido dão o mesmo 404.
    let pedidos = q
        .nucleo
        .c5
        .listar_pedidos_chave_pendentes(&q.ctx, &q.ator.pessoa, agora_s())
        .await
        .map_err(erro_c5)?;
    let pedido = pedidos
        .into_iter()
        .find(|p| iguais_ct(&p.id, &id))
        .ok_or_else(pedido_nao_encontrado)?;
    // Pedido de app exige administrador+Nível 3 antes mesmo de inspecionar o cofre (sem oráculo).
    if pedido.app_slug.is_some() {
        let _ = exigir_admin_para(&q.ator, false)?;
    }
    let cofre = cofre_visivel(&q, cofre_id.trim()).await?;
    // Cofre pessoal (sem app) exige reautenticação do titular; cofre de time/restrito ou app
    // exige administrador com confirmação Nível 3 (mesma regra de `guardar_pedido_chave_completo_cas`, CM-27).
    let eh_pessoal = pedido.app_slug.is_none() && cofre.escopo == EscopoCofreC5::Pessoal;
    let prova = exigir_admin_para(&q.ator, eh_pessoal)?;
    // Corpo com segredo: resumo por HMAC (M14).
    let resumo = resumo_corpo_idempotencia(&srv, &corpo)?;
    let rota = format!("/api/v1/conexoes/chaves/pedidos/{}/guardar", pedido.id);
    let tem_modelo = tipo.is_some() || uso.is_some() || alvos_norm.is_some();
    let alvo = if tem_modelo {
        let tipo_eff = tipo.unwrap_or_default();
        let uso_eff = uso.unwrap_or_default();
        let alvos_prova = alvos_norm.clone().unwrap_or_default();
        json!({
            "pedido_id": pedido.id,
            "cofre_id": cofre.id,
            "tipo": tipo_eff.as_str(),
            "uso": uso_eff.as_str(),
            "alvos": alvos_prova,
        })
    } else {
        json!({ "pedido_id": pedido.id, "cofre_id": cofre.id })
    };
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    let cred_r = &cred;
    com_idempotencia(
        srv_r,
        &pessoa,
        "POST",
        &rota,
        &chave,
        &resumo,
        || async move {
            let mut q = q;
            let reauth = provar(
                srv_r,
                &mut q,
                cred_r,
                prova,
                ACAO_PEDIDO_GUARDAR,
                &alvo,
                desafio_id.as_deref(),
            )
            .await?;
            let definicoes_campos = if !pedido.campos.is_empty() {
                pedido.campos.clone()
            } else if tipo == Some(TipoItemCofre::Senha)
                || campos_limpos.contains_key("usuario")
                || campos_limpos.contains_key("totp")
            {
                campos_padrao_para_tipo(TipoItemCofre::Senha)
            } else {
                Vec::new()
            };
            let mut extras = OpcoesSalvarChaveExtras {
                tipo,
                uso,
                alvos: alvos_norm,
                campos: campos_limpos,
                definicoes_campos,
            };
            let res = q
                .nucleo
                .c5
                .guardar_pedido_chave_completo_cas(
                    &q.ctx,
                    &q.ator.pessoa,
                    reauth,
                    &q.nucleo.cofre,
                    &pedido.id,
                    &cofre.id,
                    &valor,
                    &extras,
                    agora_s(),
                )
                .await;
            for v in extras.campos.values_mut() {
                v.zeroize();
            }
            let (pedido, meta) = res.map_err(erro_pedido)?;
            // `chave.resolvida` (sem valor) foi para o outbox do C5: acorda o dreno central.
            cutucar_dreno(srv_r);
            // Ao agente vai só `{ nome, guardada }` (pelo evento); aqui, só metadados.
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "pedido": pedido, "chave": meta }),
            ))
        },
    )
    .await
}

/// `POST /conexoes/chaves/pedidos/{id}/dispensar`: sem corpo (o resumo é o do corpo vazio;
/// nada de segredo), sem prova (`C5-04`, pessoa == pessoa_alvo).
async fn dispensar_pedido(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(id): AxPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let q = quem_muta(&srv, &ident, &cred, &cab).await?;
    let chave = exigir_chave_idempotencia(&cab)?;
    id_do_caminho(&id, pedido_nao_encontrado)?;
    let rota = format!("/api/v1/conexoes/chaves/pedidos/{id}/dispensar");
    let resumo = util::sha256_hex(b"");
    let pessoa = q.ator.pessoa.clone();
    let srv_r: &Srv = &srv;
    com_idempotencia(
        srv_r,
        &pessoa,
        "POST",
        &rota,
        &chave,
        &resumo,
        || async move {
            let pedido = q
                .nucleo
                .c5
                .dispensar_pedido_chave_cas(&q.ctx, &q.ator.pessoa, &id, agora_s())
                .await
                .map_err(erro_pedido)?;
            // O aviso à sessão foi para o outbox do C5: acorda o dreno central.
            cutucar_dreno(srv_r);
            Ok(resposta(
                StatusCode::OK,
                json!({ "ok": true, "pedido": pedido }),
            ))
        },
    )
    .await
}

// ------------------------------------------------------------ varredura da área (INT-05, INT-14)

const PRAZO_VARREDURA: Duration = Duration::from_secs(5);
const VALIDADE_CACHE: Duration = Duration::from_secs(120);
const TETO_CACHE: usize = 64;
const TETO_ENTRADAS: usize = 50_000;
const TETO_ARQUIVO_BYTES: u64 = 1024 * 1024;
const TETO_SINAIS: usize = 500;
const LOCAIS_POR_SINAL: usize = 3;

const RESOLVE_CONFINADO: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Pastas que a varredura não desce (C5-43.2, mais as pastas de build usuais).
const PASTAS_PULAR: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".cache",
];

/// Variáveis públicas que nunca são sinal (C5-43.2).
const PREFIXOS_PUBLICOS: &[&str] = &["PUBLIC_", "NEXT_PUBLIC_", "VITE_"];
const NOMES_PUBLICOS: &[&str] = &["NODE_ENV", "PORT", "HOST", "TZ"];

const SINAL_ENV: &str = "env";
const SINAL_OP: &str = "referencia_1password";
const SINAL_PASS: &str = "referencia_proton_pass";
const SINAL_ORQ_CHAVE: &str = "orq_chave";

/// Resultado da varredura: só nomes, tipo de sinal e até 3 locais (`caminho`, `linha`).
struct Varredura {
    sinais: BTreeMap<(String, &'static str), Vec<(String, usize)>>,
    truncado: bool,
}

impl Varredura {
    fn anotar(&mut self, nome: &str, tipo: &'static str, rel: &str, linha: usize) {
        let k = (nome.to_owned(), tipo);
        if !self.sinais.contains_key(&k) && self.sinais.len() >= TETO_SINAIS {
            self.truncado = true;
            return;
        }
        let locais = self.sinais.entry(k).or_default();
        if locais.len() < LOCAIS_POR_SINAL && !locais.iter().any(|(r, l)| r == rel && *l == linha) {
            locais.push((rel.to_owned(), linha));
        }
    }
}

type CacheVarredura = HashMap<String, (Instant, Arc<Varredura>)>;

/// Cache de 2 min por raiz de área (C5-43.2). A trava `std` só vive em funções síncronas.
static CACHE: LazyLock<Mutex<CacheVarredura>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// No máximo duas varreduras de disco ao mesmo tempo no servidor inteiro.
static VAGAS: LazyLock<tokio::sync::Semaphore> = LazyLock::new(|| tokio::sync::Semaphore::new(2));

fn cache_ler(raiz: &str) -> Option<Arc<Varredura>> {
    let mut c = travar(&*CACHE);
    c.retain(|_, (quando, _)| quando.elapsed() < VALIDADE_CACHE);
    c.get(raiz).map(|(_, v)| Arc::clone(v))
}

fn cache_gravar(raiz: String, v: Arc<Varredura>) {
    let mut c = travar(&*CACHE);
    if c.len() >= TETO_CACHE {
        c.clear();
    }
    c.insert(raiz, (Instant::now(), v));
}

async fn varredura_da_area(raiz: &str) -> Result<Arc<Varredura>, ErroApi> {
    if let Some(v) = cache_ler(raiz) {
        return Ok(v);
    }
    let vaga = VAGAS.try_acquire().map_err(|_| {
        ErroApi::novo(
            429,
            "varredura.ocupada",
            "Outra varredura de área está em andamento; tente de novo em instantes.",
            true,
        )
    })?;
    let raiz_pb = PathBuf::from(raiz);
    let v = tokio::task::spawn_blocking(move || {
        let _vaga = vaga;
        varrer_area(&raiz_pb)
    })
    .await
    .map_err(|_| ErroApi::interno("c5_cofres: tarefa de varredura interrompida"))??;
    let v = Arc::new(v);
    cache_gravar(raiz.to_owned(), Arc::clone(&v));
    Ok(v)
}

/// Varre a área confinada no kernel (`openat2` com `RESOLVE_BENEATH | NO_SYMLINKS |
/// NO_MAGICLINKS | NO_XDEV`, C5-06): nunca segue link, nunca sai da montagem, nunca desce em
/// `.git`, pasta trancada (C5-07.3) nem pasta de build; pula arquivo > 1 MiB, não regular,
/// binário ou não UTF-8. Para no prazo de 5 s (resultado parcial, `truncado`).
fn varrer_area(raiz: &Path) -> Result<Varredura, ErroApi> {
    let raiz_fd = openat(
        CWD,
        raiz,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT | Errno::NOTDIR => ErroApi::novo(
            404,
            "area.raiz_indisponivel",
            "Pasta raiz da área não encontrada.",
            false,
        ),
        _ => ErroApi::interno(&format!("c5_cofres: abrir raiz da área: {e}")),
    })?;
    let prazo = Instant::now() + PRAZO_VARREDURA;
    let mut out = Varredura {
        sinais: BTreeMap::new(),
        truncado: false,
    };
    let mut fila: Vec<String> = vec![String::new()];
    let mut visitados: usize = 0;
    let mut buf = Vec::<u8>::with_capacity(32 * 1024);

    while let Some(pai_rel) = fila.pop() {
        if Instant::now() >= prazo || visitados >= TETO_ENTRADAS {
            out.truncado = true;
            break;
        }
        let alvo = if pai_rel.is_empty() {
            "."
        } else {
            pai_rel.as_str()
        };
        let Ok(dir_fd) = openat2_confinado(
            &raiz_fd,
            alvo,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_CONFINADO,
        ) else {
            continue;
        };
        let mut iter = RawDir::new(&dir_fd, buf.spare_capacity_mut());
        while let Some(res) = iter.next() {
            if Instant::now() >= prazo || visitados >= TETO_ENTRADAS {
                out.truncado = true;
                break;
            }
            let Ok(ent) = res else { break };
            let nome_cstr = ent.file_name();
            let raw = nome_cstr.to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            visitados += 1;
            // Nome não UTF-8 não vira sinal nem caminho.
            let Ok(nome) = std::str::from_utf8(raw) else {
                continue;
            };
            let nome_min = nome.to_lowercase();
            let rel = if pai_rel.is_empty() {
                nome.to_owned()
            } else {
                format!("{pai_rel}/{nome}")
            };
            if validar_caminho_relativo(&rel, false).is_err() {
                continue;
            }
            let Ok(st) = statat(&dir_fd, nome_cstr, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            let nivel = classificar_sensivel(&rel);
            if matches!(nivel, NivelSensivel::OcultoGit) {
                continue;
            }
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory => {
                    if PASTAS_PULAR.contains(&nome_min.as_str())
                        || matches!(nivel, NivelSensivel::Trancado)
                    {
                        continue;
                    }
                    if fila.len() < TETO_ENTRADAS {
                        fila.push(rel);
                    } else {
                        out.truncado = true;
                    }
                }
                FileType::RegularFile => {
                    let tamanho = u64::try_from(st.st_size).unwrap_or(u64::MAX);
                    if tamanho > TETO_ARQUIVO_BYTES {
                        continue;
                    }
                    if eh_env(&nome_min) {
                        ler_e_anotar(&raiz_fd, &rel, true, &mut out);
                    } else if eh_script(&nome_min) && !matches!(nivel, NivelSensivel::Trancado) {
                        ler_e_anotar(&raiz_fd, &rel, false, &mut out);
                    }
                }
                // Link, FIFO, socket, dispositivo: nunca abertos.
                _ => {}
            }
        }
        // `dir_fd` fecha aqui, antes de desempilhar a próxima pasta.
    }
    Ok(out)
}

/// `.env`, `.env.*`, `*.env`, `.envrc`; nunca os modelos (`.example`, `.sample`, `.template`, `.dist`).
fn eh_env(nome_min: &str) -> bool {
    let modelo = [".example", ".sample", ".template", ".dist"]
        .iter()
        .any(|s| nome_min.ends_with(s));
    !modelo && (nome_min.starts_with(".env") || nome_min.ends_with(".env"))
}

/// Scripts e configurações onde se procura `op://`, `pass://` e `orq-chave` (C5-43.2).
fn eh_script(nome_min: &str) -> bool {
    const EXT: &[&str] = &[
        ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".toml", ".yml",
        ".yaml",
    ];
    const NOMES: &[&str] = &["makefile", "justfile", "procfile", "dockerfile"];
    EXT.iter().any(|e| nome_min.ends_with(e)) || NOMES.contains(&nome_min)
}

/// Lê o arquivo confinado (regular, ≤ 1 MiB, UTF-8, sem NUL) num buffer zerado ao sair e anota
/// só nomes. O valor de cada linha só é olhado para saber se está vazio ou se é referência.
fn ler_e_anotar(raiz_fd: &rustix::fd::OwnedFd, rel: &str, env: bool, out: &mut Varredura) {
    let Ok(fd) = openat2_confinado(
        raiz_fd,
        rel,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE_CONFINADO,
    ) else {
        return;
    };
    let Ok(st) = fstat(&fd) else { return };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || u64::try_from(st.st_size).unwrap_or(u64::MAX) > TETO_ARQUIVO_BYTES
    {
        return;
    }
    let arquivo = std::fs::File::from(fd);
    // Capacidade certa de saída: sem realocação, nenhuma cópia do conteúdo fica sem zerar.
    let cap = usize::try_from(st.st_size.max(0))
        .unwrap_or(0)
        .min(1024 * 1024)
        + 1;
    let mut bytes: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(cap));
    if arquivo
        .take(TETO_ARQUIVO_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || u64::try_from(bytes.len()).unwrap_or(u64::MAX) > TETO_ARQUIVO_BYTES
        || bytes.contains(&0)
    {
        return;
    }
    let Ok(texto) = std::str::from_utf8(&bytes) else {
        return;
    };
    for (i, linha) in texto.lines().enumerate() {
        let n = i + 1;
        if env {
            if let Some((nome, valor)) = atribuicao(linha, false)
                && !eh_publica(nome)
            {
                match classificar_valor(valor) {
                    Valor::Vazio | Valor::RefCofre => {}
                    Valor::Solto => out.anotar(nome, SINAL_ENV, rel, n),
                    Valor::RefOp => out.anotar(nome, SINAL_OP, rel, n),
                    Valor::RefPass => out.anotar(nome, SINAL_PASS, rel, n),
                }
            }
        } else {
            anotar_script(linha, rel, n, out);
        }
    }
}

enum Valor {
    Vazio,
    Solto,
    RefOp,
    RefPass,
    RefCofre,
}

fn classificar_valor(bruto: &str) -> Valor {
    let v = bruto.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if v.is_empty() {
        Valor::Vazio
    } else if v.starts_with("op://") {
        Valor::RefOp
    } else if v.starts_with("pass://") {
        Valor::RefPass
    } else if v.starts_with("cofre://") {
        Valor::RefCofre
    } else {
        Valor::Solto
    }
}

/// `NOME=valor` (ou `export NOME=valor`; com `yaml`, também `NOME: valor`). Devolve o nome e o
/// resto da linha, que o chamador só classifica.
fn atribuicao(linha: &str, yaml: bool) -> Option<(&str, &str)> {
    let l = linha.trim_start();
    if l.starts_with('#') {
        return None;
    }
    let l = l.strip_prefix("export ").map(str::trim_start).unwrap_or(l);
    let (nome, resto) = match l.split_once('=') {
        Some(p) => p,
        None if yaml => l.split_once(':')?,
        None => return None,
    };
    let nome = nome.trim_end();
    nome_variavel_valido(nome).then_some((nome, resto))
}

fn nome_variavel_valido(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn eh_publica(nome: &str) -> bool {
    let n = nome.to_ascii_uppercase();
    NOMES_PUBLICOS.contains(&n.as_str()) || PREFIXOS_PUBLICOS.iter().any(|p| n.starts_with(p))
}

/// Em script: `orq-chave NOME` e `NOME=op://…` / `NOME: pass://…`. Nunca anota o caminho da
/// referência (que descreve o cofre), só o nome da variável.
fn anotar_script(linha: &str, rel: &str, n: usize, out: &mut Varredura) {
    for (pos, _) in linha.match_indices("orq-chave") {
        let resto = linha.get(pos + "orq-chave".len()..).unwrap_or_default();
        if !resto.starts_with([' ', '\t']) {
            continue;
        }
        let token: String = resto
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
            .collect();
        if validar_nome_chave(&token).is_ok() {
            out.anotar(&token, SINAL_ORQ_CHAVE, rel, n);
        }
    }
    if (linha.contains("op://") || linha.contains("pass://"))
        && let Some((nome, valor)) = atribuicao(linha, true)
        && !eh_publica(nome)
    {
        match classificar_valor(valor) {
            Valor::RefOp => out.anotar(nome, SINAL_OP, rel, n),
            Valor::RefPass => out.anotar(nome, SINAL_PASS, rel, n),
            Valor::Vazio | Valor::Solto | Valor::RefCofre => {}
        }
    }
}

/// Serviço provável pelo prefixo do nome (só sugestão para a tela).
fn servico_inferido(nome: &str) -> Option<&'static str> {
    const TABELA: &[(&str, &str)] = &[
        ("OPENAI", "openai"),
        ("OPENROUTER", "openrouter"),
        ("ANTHROPIC", "anthropic"),
        ("CLAUDE", "anthropic"),
        ("GITHUB", "github"),
        ("GH_", "github"),
        ("STRIPE", "stripe"),
        ("AWS_", "aws"),
        ("GOOGLE", "google"),
        ("GCP_", "google"),
        ("GEMINI", "google"),
        ("SUPABASE", "supabase"),
        ("SLACK", "slack"),
        ("TWILIO", "twilio"),
        ("SENDGRID", "sendgrid"),
        ("RESEND", "resend"),
        ("CLOUDFLARE", "cloudflare"),
        ("CF_", "cloudflare"),
        ("R2_", "cloudflare"),
        ("VERCEL", "vercel"),
        ("NOTION", "notion"),
        ("DISCORD", "discord"),
        ("TELEGRAM", "telegram"),
        ("GROQ", "groq"),
        ("MISTRAL", "mistral"),
        ("HUGGINGFACE", "huggingface"),
        ("HF_", "huggingface"),
        ("SENTRY", "sentry"),
        ("MAILGUN", "mailgun"),
        ("SHOPIFY", "shopify"),
        ("COMPOSIO", "composio"),
        ("DATABASE_URL", "banco"),
        ("POSTGRES", "postgres"),
        ("REDIS", "redis"),
        ("MONGO", "mongodb"),
    ];
    let n = nome.to_ascii_uppercase();
    TABELA
        .iter()
        .find(|(p, _)| n.starts_with(p))
        .map(|(_, s)| *s)
}

fn locais_json(locais: &[(String, usize)]) -> Vec<Value> {
    locais
        .iter()
        .map(|(c, l)| json!({ "caminho": c, "linha": l }))
        .collect()
}

/// `GET /api/v1/conexoes/integracoes/estado`: resumo dos cofres, chaves e proxies visíveis.
async fn estado_integracoes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    ident.ator()?;
    let (q, _) = quem(&srv, &ident, &cred, &cab, None).await?;
    conferir(&q.ctx, TipoOperacaoC5::Leitura, false)?;
    let cofres = q
        .nucleo
        .c5
        .listar_cofres_visiveis(&q.ctx, &q.ator.pessoa)
        .await
        .map_err(erro_c5)?;
    let chaves = q
        .nucleo
        .c5
        .listar_chaves_visiveis(&q.ctx, &q.ator.pessoa)
        .await
        .map_err(erro_c5)?;
    let proxies_ativos: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM proxies_conectados WHERE habilitado = 1")
            .fetch_one(q.nucleo.pool_nucleo())
            .await
            .unwrap_or(0);
    let res = json!({
        "ok": true,
        "cofres_qtd": cofres.len(),
        "chaves_qtd": chaves.len(),
        "proxies_ativos_qtd": proxies_ativos,
        "integracoes": [
            {
                "id": "cofre_local",
                "nome": "Cofre de segredos",
                "estado": "ativo",
                "total": cofres.len(),
            },
            {
                "id": "chaves_servico",
                "nome": "Chaves cadastradas",
                "estado": if chaves.is_empty() { "vazio" } else { "ativo" },
                "total": chaves.len(),
            },
            {
                "id": "proxies",
                "nome": "Proxies conectados",
                "estado": if proxies_ativos > 0 { "ativo" } else { "sem_proxies" },
                "total": proxies_ativos,
            },
        ],
        "atualizado_em": agora_s(),
    });
    Ok(resposta(StatusCode::OK, res))
}

/// Área (C5-04 passo 6: membro sem área → 403 sem oráculo) e a varredura dela.
async fn area_e_varredura<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    area: &str,
) -> Result<(Quem<'a>, String, Arc<Varredura>), ErroApi> {
    ident.ator()?;
    let (q, reg) = quem(srv, ident, cred, cab, Some(area)).await?;
    conferir(&q.ctx, TipoOperacaoC5::Leitura, true)?;
    let Some(reg) = reg else {
        return Err(ErroApi::proibido("Sem acesso autorizado à área informada."));
    };
    let v = varredura_da_area(&reg.caminho).await?;
    Ok((q, reg.id, v))
}

async fn chaves_soltas(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(area): AxPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let (q, area_id, v) = area_e_varredura(&srv, &ident, &cred, &cab, &area).await?;
    let registradas = nomes_registrados(&q).await?;
    let itens: Vec<Value> = v
        .sinais
        .iter()
        .filter(|((_, tipo), _)| *tipo == SINAL_ENV)
        .map(|((nome, tipo), locais)| {
            json!({
                "nome_variavel": nome,
                "servico_inferido": servico_inferido(nome),
                "tipo_sinal": tipo,
                "registrada": registradas.contains(nome),
                "locais": locais_json(locais),
            })
        })
        .collect();
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "area": area_id, "chaves": itens, "truncado": v.truncado }),
    ))
}

async fn integracoes_descoberta(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    AxPath(area): AxPath<String>,
    cab: HeaderMap,
) -> Result<Response, ErroApi> {
    let (q, area_id, v) = area_e_varredura(&srv, &ident, &cred, &cab, &area).await?;
    // "Não registradas" (INT-05): some o que já é chave visível à pessoa no cofre.
    let registradas = nomes_registrados(&q).await?;
    let itens: Vec<Value> = v
        .sinais
        .iter()
        .filter(|((nome, _), _)| !registradas.contains(nome))
        .map(|((nome, tipo), locais)| {
            json!({
                "servico_inferido": servico_inferido(nome),
                "nome_variavel": nome,
                "tipo_sinal": tipo,
                "locais": locais_json(locais),
            })
        })
        .collect();
    Ok(resposta(
        StatusCode::OK,
        json!({ "ok": true, "area": area_id, "sinais": itens, "truncado": v.truncado }),
    ))
}

async fn nomes_registrados(q: &Quem<'_>) -> Result<HashSet<String>, ErroApi> {
    // A leitura de chaves confere o C5-04 sem área (o papel na área já foi conferido antes).
    let chaves = q
        .nucleo
        .c5
        .listar_chaves_visiveis(&q.ctx, &q.ator.pessoa)
        .await
        .map_err(erro_c5)?;
    Ok(chaves.into_iter().map(|k| k.nome).collect())
}

// ------------------------------------------------------------ operador local

/// O que o `servico operar cofre gravar` faria ou fez com a chave (nunca o valor).
fn saida_cofre_operador(meta: &ChaveMetadados, acao: &str) -> Value {
    json!({
        "ok": true,
        "nome": meta.nome,
        "escopo": meta.escopo.as_str(),
        "versao": meta.etag,
        "acao": acao,
    })
}

/// `servico operar cofre gravar --nome X --escopo pessoal|time [--substituir]`: grava um
/// segredo no cofre local do núcleo pelo mesmo repositório da tela (`salvar_chave_cofre` do
/// `POST /conexoes/chaves`, ou `rotacionar_valor_chave` do `PUT /conexoes/chaves/{id}` com
/// `--substituir`), com a prova Nível 3 gerada pelo operador local (`conexoes.chaves.criar` ou
/// `conexoes.chaves.trocar`, o mesmo `alvo` das rotas, sem o valor). A pessoa do operador é a
/// titular da chave `pessoal`; `time` pede administradora, que o operador já exige.
///
/// O valor chega só pela entrada padrão do cliente (nunca como argumento), fica em `Zeroizing`
/// até a cifra e não volta em resposta, erro, auditoria nem log: a saída leva só nome, escopo,
/// versão (o `etag` da chave, que muda a cada gravação) e se criou ou substituiu. O nome passa
/// por `validar_nome_chave` do C5 e o valor por `validar_valor_segredo` (uma linha, até 8 KiB).
/// Sem `--substituir`, nome que já existe no escopo dá `409 chave.ja_existe`, sem gravar.
///
/// O cofre de destino é o cofre local (`local_hkdf`) do escopo: o pessoal da pessoa ou o do
/// time, o de menor `prioridade` (a mesma ordem da resolução por nome); sem ele, `409
/// cofre.sem_cofre_local` (crie pela tela). `ensaiar` confere tudo e diz o que faria.
pub(crate) async fn gravar_pelo_operador(
    srv: &Srv,
    nucleo: &Arc<NucleoDominio>,
    pessoa: &str,
    dados: &Value,
    valor: Zeroizing<String>,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    if let Some(app) = dados["escopo"]
        .as_str()
        .map(str::trim)
        .and_then(|e| e.strip_prefix("app:"))
    {
        return gravar_app_pelo_operador(srv, nucleo, pessoa, app, dados, valor, ensaiar).await;
    }
    let nome = nome_chave(dados["nome"].as_str().unwrap_or("").trim())?;
    let escopo = match dados["escopo"].as_str().map(str::trim) {
        Some("pessoal") => EscopoChaveC5::Pessoal,
        Some("time") => EscopoChaveC5::Time,
        _ => {
            return Err(ErroApi::invalido(
                "--escopo é pessoal, time ou app:<app> (restrito, pela tela).",
            ));
        }
    };
    let substituir = dados["substituir"].as_bool().unwrap_or(false);
    if valor.is_empty() {
        return Err(ErroApi::invalido(
            "Valor vazio: mande o segredo pela entrada padrão.",
        ));
    }
    valor_segredo(&valor)?;
    let pessoa = pessoa.trim().to_ascii_lowercase();
    let eh_pessoal = escopo == EscopoChaveC5::Pessoal;
    let dono = if eh_pessoal {
        pessoa.clone()
    } else {
        "_".to_owned()
    };
    let mut ctx = ContextoAutorizacaoC5::admin_valido(false);
    ctx.autenticado_por_cookie = false;
    ctx.papel_area = None;
    let cofre = nucleo
        .c5
        .listar_cofres_visiveis(&ctx, &pessoa)
        .await
        .map_err(erro_c5)?
        .into_iter()
        .filter(|c| c.provedor == ProvedorCofre::LocalHkdf)
        .filter(|c| match escopo {
            EscopoChaveC5::Pessoal => {
                c.escopo == EscopoCofreC5::Pessoal
                    && c.dono_pessoa
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case(&pessoa))
            }
            _ => c.escopo == EscopoCofreC5::Time,
        })
        .min_by(|a, b| (a.prioridade, &a.id).cmp(&(b.prioridade, &b.id)))
        .ok_or_else(|| {
            ErroApi::novo(
                409,
                "cofre.sem_cofre_local",
                "Não há cofre local deste escopo; crie o cofre pela tela antes.",
                false,
            )
        })?;
    let existente: Option<(String, String, String)> = sqlx::query_as(
        "SELECT id, etag, tipo_valor FROM chaves_cofre \
          WHERE nome = ?1 AND escopo = ?2 AND dono_ou_app_id = ?3",
    )
    .bind(&nome)
    .bind(escopo.as_str())
    .bind(&dono)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler chaves_cofre: {e}")))?;
    match (&existente, substituir) {
        (Some(_), false) => {
            return Err(ErroApi::novo(
                409,
                "chave.ja_existe",
                "Já existe uma chave com este nome neste escopo; use --substituir para trocar o valor.",
                false,
            )
            .com_detalhes(json!({ "nome": nome, "escopo": escopo.as_str() })));
        }
        (Some((_, _, tipo)), true) if tipo != TipoValorChave::SecretoLocal.as_str() => {
            return Err(ErroApi::novo(
                409,
                "chave.cofre_externo",
                "A chave existente aponta para cofre externo; troque pela tela.",
                false,
            ));
        }
        _ => {}
    }
    if ensaiar {
        let acao_ensaio = if existente.is_some() {
            "substituiria"
        } else {
            "criaria"
        };
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "nome": nome,
            "escopo": escopo.as_str(),
            "cofre_id": cofre.id,
            "acao": acao_ensaio,
        }));
    }
    let agora = agora_s();
    let meta = if let Some((chave_id, etag, _)) = existente {
        let alvo = json!({ "chave_id": chave_id });
        crate::c3_pessoas::prova_nivel3_operador_local(
            srv,
            nucleo,
            &pessoa,
            ACAO_CHAVE_TROCAR,
            &alvo,
        )
        .await?;
        ctx.nivel3_confirmado = true;
        let cas = CasChave {
            chave_id: &chave_id,
            etag_base: &etag,
            agora_s: agora,
        };
        let meta = nucleo
            .c5
            .rotacionar_valor_chave(&ctx, &pessoa, eh_pessoal, &nucleo.cofre, &valor, &cas)
            .await
            .map_err(erro_chave)?;
        drop(valor);
        saida_cofre_operador(&meta, "substituida")
    } else {
        // O mesmo `alvo` do `POST /conexoes/chaves` (nunca o valor).
        let dono_alvo: Option<&str> = eh_pessoal.then_some(pessoa.as_str());
        let alvo = json!({
            "nome": nome,
            "escopo": escopo.as_str(),
            "cofre_id": cofre.id,
            "dono_ou_app_id": dono_alvo,
        });
        crate::c3_pessoas::prova_nivel3_operador_local(
            srv,
            nucleo,
            &pessoa,
            ACAO_CHAVE_CRIAR,
            &alvo,
        )
        .await?;
        ctx.nivel3_confirmado = true;
        let mut valor = valor;
        let mut pedido = PedidoSalvarChave {
            nome,
            escopo,
            dono_ou_app_id: eh_pessoal.then(|| pessoa.clone()),
            cofre_id: cofre.id,
            valor: std::mem::take(&mut *valor),
            servico: String::new(),
            finalidade: String::new(),
            expira_em: None,
        };
        let r = nucleo
            .c5
            .salvar_chave_cofre(&ctx, &pessoa, eh_pessoal, &nucleo.cofre, &pedido, agora)
            .await;
        pedido.valor.zeroize();
        saida_cofre_operador(&r.map_err(erro_c5)?, "criada")
    };
    Ok(meta)
}

/// `cofre gravar --escopo app:<app>`: grava no cofre do app (`chaves_cofre` de escopo
/// `app`, `dono_ou_app_id = <app>`, cifra HKDF no escopo `app:<app>`), onde o `app publicar`
/// confere as chaves obrigatórias e o C6 abre as dos `app_timer`. Mesmas regras do escopo
/// pessoal/time: valor só pela entrada padrão, `--substituir` explícito, prova Nível 3 do
/// operador na ação da tela, `409 chave.ja_existe`, `409 cofre.sem_cofre_local` (o cofre local
/// do time guarda as chaves de app, como na tela e no `chaves importar`).
///
/// O app tem de existir: registrado no núcleo, ou com `--manifesto` cujo `nome` é o app
/// (`c4_apps::app_para_chave_do_operador`). O nome tem de estar declarado no manifesto, salvo o
/// reservado [`crate::c4_apps::NOME_CHAVE_IDENTIDADE_APP`]: o segredo de identidade com que o
/// processo vivo do app já valida (`app publicar` o adota em vez de gerar outro; com o app já
/// registrado, passa a valer na hora). Esse valor tem de ter ao menos 32 bytes.
async fn gravar_app_pelo_operador(
    srv: &Srv,
    nucleo: &Arc<NucleoDominio>,
    pessoa: &str,
    app: &str,
    dados: &Value,
    valor: Zeroizing<String>,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    use nucleo_subir::c4::ciclo_vida_e_ponte::validar_nome_chave_app;
    use nucleo_subir::c4::manifesto_e_acesso::MIN_SEGREDO_HMAC_BYTES;
    let nome = nome_chave(dados["nome"].as_str().unwrap_or("").trim())?;
    let substituir = dados["substituir"].as_bool().unwrap_or(false);
    let manifesto = dados["manifesto"].as_str().filter(|m| !m.is_empty());
    let (slug, declaradas, registrado) =
        crate::c4_apps::app_para_chave_do_operador(nucleo, app, manifesto.map(str::as_bytes))
            .await?;
    let identidade = nome == crate::c4_apps::NOME_CHAVE_IDENTIDADE_APP;
    if !identidade {
        if validar_nome_chave_app(&nome).is_err() {
            return Err(ErroApi::invalido(
                "Nome de chave de app inválido ou reservado (NUCLEO_*).",
            ));
        }
        if !declaradas.contains(&nome) {
            let mut lista: Vec<&String> = declaradas.iter().collect();
            lista.sort();
            return Err(ErroApi::novo(
                409,
                "app.chave_nao_declarada",
                "A chave não está declarada no manifesto do app.",
                false,
            )
            .com_detalhes(json!({ "app": slug, "nome": nome, "declaradas": lista })));
        }
    }
    if valor.is_empty() {
        return Err(ErroApi::invalido(
            "Valor vazio: mande o segredo pela entrada padrão.",
        ));
    }
    valor_segredo(&valor)?;
    if identidade && valor.len() < MIN_SEGREDO_HMAC_BYTES {
        return Err(ErroApi::invalido(
            "O segredo de identidade do app tem de ter ao menos 32 bytes.",
        ));
    }
    let pessoa = pessoa.trim().to_ascii_lowercase();
    let mut ctx = ContextoAutorizacaoC5::admin_valido(false);
    ctx.autenticado_por_cookie = false;
    ctx.papel_area = None;
    let cofre = nucleo
        .c5
        .listar_cofres_visiveis(&ctx, &pessoa)
        .await
        .map_err(erro_c5)?
        .into_iter()
        .filter(|c| c.provedor == ProvedorCofre::LocalHkdf && c.escopo == EscopoCofreC5::Time)
        .min_by(|a, b| (a.prioridade, &a.id).cmp(&(b.prioridade, &b.id)))
        .ok_or_else(|| {
            ErroApi::novo(
                409,
                "cofre.sem_cofre_local",
                "Não há cofre local do time (que guarda as chaves de app); crie pela tela antes.",
                false,
            )
        })?;
    let existente: Option<(String, String, String)> = sqlx::query_as(
        "SELECT id, etag, tipo_valor FROM chaves_cofre \
          WHERE nome = ?1 AND escopo = 'app' AND dono_ou_app_id = ?2",
    )
    .bind(&nome)
    .bind(&slug)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("ler chaves_cofre: {e}")))?;
    match (&existente, substituir) {
        (Some(_), false) => {
            return Err(ErroApi::novo(
                409,
                "chave.ja_existe",
                "Já existe uma chave com este nome neste escopo; use --substituir para trocar o valor.",
                false,
            )
            .com_detalhes(json!({ "nome": nome, "escopo": format!("app:{slug}") })));
        }
        (Some((_, _, tipo)), true) if tipo != TipoValorChave::SecretoLocal.as_str() => {
            return Err(ErroApi::novo(
                409,
                "chave.cofre_externo",
                "A chave existente aponta para cofre externo; troque pela tela.",
                false,
            ));
        }
        _ => {}
    }
    let escopo_txt = format!("app:{slug}");
    if ensaiar {
        let acao_ensaio = if existente.is_some() {
            "substituiria"
        } else {
            "criaria"
        };
        let mut r = json!({
            "ok": true,
            "ensaio": true,
            "nome": nome,
            "escopo": escopo_txt,
            "cofre_id": cofre.id,
            "acao": acao_ensaio,
        });
        if identidade {
            r["identidade"] = json!(true);
            r["adotaria_no_app"] = json!(registrado);
        }
        return Ok(r);
    }
    let agora = agora_s();
    let meta = if let Some((chave_id, etag, _)) = existente {
        let alvo = json!({ "chave_id": chave_id });
        crate::c3_pessoas::prova_nivel3_operador_local(
            srv,
            nucleo,
            &pessoa,
            ACAO_CHAVE_TROCAR,
            &alvo,
        )
        .await?;
        ctx.nivel3_confirmado = true;
        let cas = CasChave {
            chave_id: &chave_id,
            etag_base: &etag,
            agora_s: agora,
        };
        let meta = nucleo
            .c5
            .rotacionar_valor_chave(&ctx, &pessoa, false, &nucleo.cofre, &valor, &cas)
            .await
            .map_err(erro_chave)?;
        drop(valor);
        (meta, "substituida")
    } else {
        // O mesmo `alvo` do `POST /conexoes/chaves` (nunca o valor).
        let alvo = json!({
            "nome": nome,
            "escopo": EscopoChaveC5::App.as_str(),
            "cofre_id": cofre.id,
            "dono_ou_app_id": slug,
        });
        crate::c3_pessoas::prova_nivel3_operador_local(
            srv,
            nucleo,
            &pessoa,
            ACAO_CHAVE_CRIAR,
            &alvo,
        )
        .await?;
        ctx.nivel3_confirmado = true;
        let mut valor = valor;
        let mut pedido = PedidoSalvarChave {
            nome,
            escopo: EscopoChaveC5::App,
            dono_ou_app_id: Some(slug.clone()),
            cofre_id: cofre.id,
            valor: std::mem::take(&mut *valor),
            servico: String::new(),
            finalidade: if identidade {
                "Segredo de identidade do app (fase dupla)".to_owned()
            } else {
                String::new()
            },
            expira_em: None,
        };
        let r = nucleo
            .c5
            .salvar_chave_cofre(&ctx, &pessoa, false, &nucleo.cofre, &pedido, agora)
            .await;
        pedido.valor.zeroize();
        (r.map_err(erro_c5)?, "criada")
    };
    let (meta, acao) = meta;
    let mut saida = json!({
        "ok": true,
        "nome": meta.nome,
        "escopo": escopo_txt,
        "versao": meta.etag,
        "acao": acao,
    });
    if identidade {
        saida["identidade"] = json!(true);
        saida["adotado_no_app"] =
            json!(crate::c4_apps::adotar_segredo_identidade(nucleo, &slug).await?);
    }
    Ok(saida)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn env_e_modelos() {
        assert!(eh_env(".env"));
        assert!(eh_env(".env.local"));
        assert!(eh_env("prod.env"));
        assert!(eh_env(".envrc"));
        assert!(!eh_env(".env.example"));
        assert!(!eh_env(".env.sample"));
        assert!(!eh_env("env.txt"));
    }

    #[test]
    fn atribuicao_so_nome() {
        assert_eq!(
            atribuicao("export OPENAI_API_KEY=sk-123", false).map(|(n, _)| n),
            Some("OPENAI_API_KEY")
        );
        assert!(atribuicao("# X=1", false).is_none());
        assert!(atribuicao("1X=1", false).is_none());
        assert_eq!(
            atribuicao("TOKEN: op://V/I/c", true).map(|(n, _)| n),
            Some("TOKEN")
        );
        assert!(eh_publica("NEXT_PUBLIC_URL"));
        assert!(eh_publica("node_env"));
        assert!(!eh_publica("STRIPE_KEY"));
    }

    #[test]
    fn script_orq_chave_e_referencia() {
        let mut v = Varredura {
            sinais: BTreeMap::new(),
            truncado: false,
        };
        anotar_script("TOK=$(orq-chave GITHUB_TOKEN)", "a.sh", 1, &mut v);
        anotar_script(
            "export STRIPE_SECRET=op://Cofre/Stripe/secret",
            "a.sh",
            2,
            &mut v,
        );
        anotar_script("echo orq-chave --listar", "a.sh", 3, &mut v);
        let nomes: Vec<&str> = v.sinais.keys().map(|(n, _)| n.as_str()).collect();
        assert_eq!(nomes, vec!["GITHUB_TOKEN", "STRIPE_SECRET"]);
        // Nunca guarda o caminho da referência.
        assert!(!format!("{:?}", v.sinais).contains("Cofre/Stripe"));
    }

    #[test]
    fn valor_classificado_sem_guardar() {
        assert!(matches!(classificar_valor("  "), Valor::Vazio));
        assert!(matches!(classificar_valor("\"\""), Valor::Vazio));
        assert!(matches!(classificar_valor("sk-x"), Valor::Solto));
        assert!(matches!(
            classificar_valor("cofre://time/X"),
            Valor::RefCofre
        ));
    }

    #[test]
    fn iguais_em_tempo_constante() {
        assert!(iguais_ct("abc", "abc"));
        assert!(!iguais_ct("abc", "abd"));
        assert!(!iguais_ct("abc", "abcd"));
    }

    #[test]
    fn extrai_pat_proton_pass_do_bloco_de_instrucoes() {
        let token = "pst_0123456789abcdef0123456789abcdef::AbCdEfGhIjKlMnOpQrStUvWxYz_012345";
        let bloco = format!(
            "# How to use pass-cli\nPROTON_PASS_PERSONAL_ACCESS_TOKEN=\"\" pass-cli login\n- CRITICAL: Save the PAT token (`{token}`) in a safe place.\n"
        );
        assert_eq!(extrair_pat_proton_pass(&bloco), Some(token));
        assert_eq!(extrair_pat_proton_pass(token), Some(token));
        assert_eq!(
            extrair_pat_proton_pass("PROTON_PASS_PERSONAL_ACCESS_TOKEN=\"tok_personal_123456\""),
            Some("tok_personal_123456")
        );
        assert_eq!(
            extrair_pat_proton_pass("PROTON_PASS_PERSONAL_ACCESS_TOKEN=\"\" pass-cli login"),
            None
        );
    }
}
