//! I-2·0: peças comuns das fatias I-2a..I-2o (PLANO-I2 §3.2, item 2).
//!
//! **Dono único (fatia Z2 do PLANO-Z):** as fatias de módulo só chamam o que está aqui; se faltar
//! algo, pedem à Z (não escrevem aqui).
//!
//! - [`nao_ligado`] e [`nao_ligado_publico`]: handlers do esqueleto (`501 servidor.nao_ligado`);
//! - `erro_c3` … `erro_c11`: erro de cada caderno para o formato único S-44 ([`ErroApi`]);
//! - [`exigir_ator`], [`exigir_humano`], [`exigir_admin_pessoa`]: quem chama mais o domínio;
//! - [`exigir_acao`]: `X-Nucleo-Acao: 1` em toda mutação (lição A1 da Onda 3);
//! - [`chave_idempotencia`], [`exigir_chave_idempotencia`], [`json_corpo`], [`agora_ms`];
//! - Z2 (PLANO-Z §2.0): [`guardar_confirmacao`], [`exigir_nivel3`], [`exigir_titular`] (prova de
//!   Nível 3 `CM-27` e reautenticação do titular `C3-12.2`, uso único em memória, Q2) e
//!   [`resumo_corpo_idempotencia`], [`com_idempotencia`] (`CM-31`, `M14`).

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
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Bytes;
use axum::extract::Extension;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, KeyInit, Mac};
use nucleo_agenda::c6::repositorio::ErroRepositorioC6;
use nucleo_arquivos_eventos::c5::ErroC5;
use nucleo_equipe::c3::autenticacao_2fa::{
    DesafioConfirmacaoDom, EstadoDesafioAuth, calcular_acao_hash_confirmacao,
};
use nucleo_equipe::c3::{ErroC3, EscopoAcesso, EstadoConta, PapelContaS4, TipoDesafioConfirmacao};
use nucleo_navegadores::c7::ErroC7;
use nucleo_regras::c11::ErroC11;
use nucleo_subir::c4::ErroC4;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Srv, travar};

/// O que a Z6 usa do verificador WebAuthn (`crates/clientes-nativos/src/passkey_webauthn.rs`).
///
/// Lista fechada de propósito. Desde a `057` (`M1-WIRE-1b-a`) `webauthn_challenges_consumidos` é
/// tabela oficial, então entra `consumir_autenticacao_passkey_atomica`: o segundo passo da ordem
/// Z13b (validar → política/CAS do C3 → consumir), que consome em memória
/// ([`passkey::RegistroChallengesWebAuthn`]) e depois de forma durável no banco (replay barrado
/// também depois de reinício). **Segue de fora `concluir_autenticacao_passkey_atomica`**, que valida
/// e consome de uma vez, antes da política do C3. O uso único que vale continua sendo o CAS do
/// desafio no C3. Ninguém importa `nucleo_clientes_nativos::passkey_webauthn` direto no `servico`:
/// só por aqui.
pub mod passkey {
    pub use nucleo_clientes_nativos::ErroClienteNativo;
    pub use nucleo_clientes_nativos::passkey_webauthn::{
        ChavePublicaPasskey, ConfigWebAuthn, OpcoesAutenticacaoPasskey, OpcoesRegistroPasskey,
        PasskeyRegistrada, ProvaPasskeyNivel3Envelope, RegistroChallengesWebAuthn,
        RespostaAutenticacaoPasskey, RespostaRegistroPasskey, ResultadoAutenticacaoPasskey,
        VinculoNivel3Passkey, WEBAUTHN_TTL_PADRAO_S, concluir_autenticacao_passkey,
        concluir_registro_passkey, consumir_autenticacao_passkey,
        consumir_autenticacao_passkey_atomica, iniciar_autenticacao_passkey,
        iniciar_registro_passkey, validar_autenticacao_passkey_sem_consumir,
    };
}

type HmacSha256 = Hmac<Sha256>;

/// Código estável das rotas previstas na I-2 e ainda não ligadas.
pub const CODIGO_NAO_LIGADO: &str = "servidor.nao_ligado";

/// `501 servidor.nao_ligado` (as telas tratam como "ainda não ligado").
pub fn erro_nao_ligado() -> ErroApi {
    ErroApi::novo(
        501,
        CODIGO_NAO_LIGADO,
        "Rota prevista no núcleo e ainda não ligada.",
        false,
    )
}

/// Esqueleto de rota com login: sem credencial válida, `401 acesso.nao_autenticado`
/// (a mesma resposta que a rota ligada dará); com credencial, `501 servidor.nao_ligado`.
pub async fn nao_ligado(Extension(ident): Extension<Identidade>) -> Response {
    match ident.ator() {
        Ok(_) => erro_nao_ligado().into_response(),
        Err(e) => e.into_response(),
    }
}

/// Esqueleto de rota sem login no filtro (pré-login, HMAC de app, `Bearer` da extensão,
/// webhook e as rotas fora de `/api/v1`, que não recebem `Identidade`): sempre `501`.
pub async fn nao_ligado_publico() -> Response {
    erro_nao_ligado().into_response()
}

// ------------------------------------------------------------ erros dos cadernos (S-44)

fn com_regra(mut err: ErroApi, regra: Option<String>) -> ErroApi {
    if let Some(r) = regra {
        err.regra = Some(Box::new(Value::String(r)));
    }
    err
}

/// `regra` fixa do caderno nos erros montados aqui (Z2).
pub(crate) trait ComRegra {
    fn com_regra_texto(self, regra: &str) -> Self;
}

impl ComRegra for ErroApi {
    fn com_regra_texto(self, regra: &str) -> Self {
        com_regra(self, Some(regra.to_owned()))
    }
}

/// `ErroC3` (`crates/equipe/src/c3/mod.rs:33`). `retry_after_s` vai em `detalhes`, se não houver outro.
pub fn erro_c3(e: ErroC3) -> ErroApi {
    let err = ErroApi::novo(e.status, &e.codigo, &e.mensagem, e.pode_repetir);
    let mut err = com_regra(err, e.regra);
    match (e.detalhes, e.retry_after_s) {
        (Some(d), _) => err.detalhes = Some(d),
        (None, Some(s)) => err.detalhes = Some(Box::new(json!({ "retry_after_s": s }))),
        (None, None) => {}
    }
    err
}

/// `ErroC4` (`crates/subir/src/c4/mod.rs:93`), como `apps.rs::erro_c4_para_api`, mais `campo` em `detalhes`.
pub fn erro_c4(e: ErroC4) -> ErroApi {
    let err = ErroApi::novo(e.status, &e.codigo, &e.mensagem, e.pode_repetir);
    let mut err = com_regra(err, e.regra);
    if let Some(c) = e.campo {
        err.detalhes = Some(Box::new(json!({ "campo": c })));
    }
    err
}

/// `ErroC5` (`crates/arquivos-eventos/src/c5/mod.rs:45`): sem `regra`.
pub fn erro_c5(e: ErroC5) -> ErroApi {
    let mut err = ErroApi::novo(e.status, &e.codigo, &e.mensagem, e.pode_repetir);
    if let Some(d) = e.detalhes {
        err.detalhes = Some(d);
    }
    err
}

/// `ErroRepositorioC6` (`crates/agenda/src/c6/repositorio.rs:238`): `status_http` e sem
/// `pode_repetir` (vale `true` só em `429` e `5xx`).
pub fn erro_c6(e: ErroRepositorioC6) -> ErroApi {
    let pode_repetir = e.status_http == 429 || e.status_http >= 500;
    let err = ErroApi::novo(e.status_http, &e.codigo, &e.mensagem, pode_repetir);
    com_regra(err, e.regra)
}

/// `ErroC7` (`crates/navegadores/src/c7/mod.rs:90`).
pub fn erro_c7(e: ErroC7) -> ErroApi {
    let err = ErroApi::novo(e.status, &e.codigo, &e.mensagem, e.pode_repetir);
    com_regra(err, e.regra)
}

/// `ErroC11` (`crates/regras/src/c11/mod.rs:116`).
pub fn erro_c11(e: ErroC11) -> ErroApi {
    let err = ErroApi::novo(e.status, &e.codigo, &e.mensagem, e.pode_repetir);
    let mut err = com_regra(err, e.regra);
    if let Some(d) = e.detalhes {
        err.detalhes = Some(d);
    }
    err
}

// ------------------------------------------------------------ quem chama

pub(crate) fn dominio(srv: &Srv) -> Result<&Arc<NucleoDominio>, ErroApi> {
    srv.nucleo().ok_or_else(|| {
        ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
    })
}

/// Qualquer ator autenticado (pessoa ou serviço) e o domínio do núcleo.
pub fn exigir_ator<'a>(
    srv: &'a Srv,
    ident: &Identidade,
) -> Result<(Ator, &'a Arc<NucleoDominio>), ErroApi> {
    let ator = ident.ator()?;
    Ok((ator, dominio(srv)?))
}

/// Pessoa (`tipo_ator == pessoa`) autenticada e o domínio (como `apps.rs::exigir_humano_e_nucleo`).
pub fn exigir_humano<'a>(
    srv: &'a Srv,
    ident: &Identidade,
) -> Result<(Ator, &'a Arc<NucleoDominio>), ErroApi> {
    let ator = ident.ator()?;
    if !ator.humano() {
        return Err(ErroApi::proibido("Esta rota exige sessão de pessoa."));
    }
    Ok((ator, dominio(srv)?))
}

/// `administrador` + `tipo_ator == pessoa`. O Nível 3 (`CM-27`), quando o caderno pede, é
/// conferido pela fatia (desafio C3), não aqui.
pub fn exigir_admin_pessoa<'a>(
    srv: &'a Srv,
    ident: &Identidade,
) -> Result<(Ator, &'a Arc<NucleoDominio>), ErroApi> {
    let (ator, nucleo) = exigir_humano(srv, ident)?;
    if !ator.admin() {
        return Err(ErroApi::proibido("Esta rota exige administrador."));
    }
    Ok((ator, nucleo))
}

/// `X-Nucleo-Acao: 1` obrigatório em toda mutação de sessão humana (A1 da Onda 3).
pub fn exigir_acao(cab: &HeaderMap) -> Result<(), ErroApi> {
    crate::navegador::validar_cabecalho_acao(cab)
}

// ------------------------------------------------------------ pedido

/// `Idempotency-Key` do pedido, validada como em `comandos::validar_chave_http` (CM-31).
/// Ausente ou vazia → `None`.
pub fn chave_idempotencia(cab: &HeaderMap) -> Result<Option<String>, ErroApi> {
    let Some(v) = cab.get("idempotency-key") else {
        return Ok(None);
    };
    let bruta = v.to_str().map_err(|_| {
        ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "Idempotency-Key inválida.",
            false,
        )
    })?;
    let k = bruta.trim();
    if k.is_empty() {
        return Ok(None);
    }
    Ok(Some(crate::comandos::validar_chave_http(k)?.to_owned()))
}

/// Como [`chave_idempotencia`], mas a chave é obrigatória (`400` sem ela).
pub fn exigir_chave_idempotencia(cab: &HeaderMap) -> Result<String, ErroApi> {
    chave_idempotencia(cab)?.ok_or_else(|| {
        ErroApi::novo(
            400,
            "contrato.campo_invalido",
            "Idempotency-Key obrigatória nesta rota.",
            false,
        )
    })
}

/// Corpo JSON tipado; corpo vazio vale `{}` (como `apps.rs::parsear_json_corpo`).
pub fn json_corpo<T: DeserializeOwned>(corpo: &Bytes) -> Result<T, ErroApi> {
    let bytes: &[u8] = if corpo.is_empty() { b"{}" } else { &corpo[..] };
    serde_json::from_slice(bytes).map_err(|e| ErroApi::invalido(&format!("JSON inválido: {e}")))
}

/// Milissegundos Unix (mesmo relógio do domínio N2).
pub fn agora_ms() -> i64 {
    crate::nucleo::agora_ms()
}

// ------------------------------------------------------------ Z2: Nível 3 e titular (CM-27, C3-12)
//
// Desenho (PLANO-Z §Z2, decisão Q2 do Leo: sem migração):
//
// 1. `POST .../desafios/{id}/confirmar` (Z6) verifica a prova (Passkey UV ou chave de hardware) e
//    consome o desafio no C3 por CAS (`confirmar_e_consumir_desafio_confirmacao`). O
//    `DesafioConfirmacaoDom` devolvido vai para [`guardar_confirmacao`].
// 2. A confirmação fica em memória do processo, por domínio (`NucleoDominio`), até
//    `consumido_em + 120 s`, com teto de entradas e poda por prazo. Reinício = confirmar de novo
//    (falha fechada).
// 3. A rota de ação chama [`exigir_nivel3`] ou [`exigir_titular`] com o `alvo` montado pelo
//    SERVIDOR. As travas de quem pede vêm antes; depois a entrada é queimada sob a trava (uso
//    único: marcada `usada` e mantida até vencer, para o mesmo id não ser guardado de novo) e só
//    então tipo, prazo, ação e hash são conferidos (hash em tempo constante).
//
// Nenhuma trava `std::sync` atravessa `.await`; nada de id de desafio, hash ou corpo em log.

/// Validade da confirmação guardada, contada de `consumido_em` (`C3-12`: `TTL <= 120 s`).
pub const PRAZO_CONFIRMACAO_S: i64 = 120;
/// Teto global de confirmações guardadas (todas as instâncias de domínio do processo).
const TETO_CONFIRMACOES: usize = 4_096;
/// Teto por pessoa: acima dele sai a confirmação dela que vence primeiro.
const TETO_CONFIRMACOES_PESSOA: usize = 16;
/// Tamanho máximo aceito de `desafio_id` vindo do pedido (o C3 gera ids opacos curtos).
const DESAFIO_ID_MAX: usize = 128;

/// Qual prova a rota de ação exige (`C3-12.1` × `C3-12.2`): um tipo nunca vale pelo outro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TipoProva {
    /// `admin_nivel3` (`CM-27`).
    Nivel3,
    /// `titular_reauth` (`C3-12.2`, `C5-04.1.5`).
    Titular,
}

impl TipoProva {
    const fn tipo_c3(self) -> TipoDesafioConfirmacao {
        match self {
            TipoProva::Nivel3 => TipoDesafioConfirmacao::AdminNivel3,
            TipoProva::Titular => TipoDesafioConfirmacao::TitularReauth,
        }
    }

    const fn rotulo(self) -> &'static str {
        match self {
            TipoProva::Nivel3 => "admin_nivel3",
            TipoProva::Titular => "titular_reauth",
        }
    }
}

/// Prova consumida por uma ação: o que ela grava em auditoria (por exemplo `desafio_n3_id` e
/// `desafio_n3_hash` do convite, `C3-31.1`). Nunca vai para log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvaUsada {
    pub desafio_id: String,
    pub acao_hash: String,
}

/// Confirmação guardada, à espera da ação (uso único).
#[derive(Clone)]
struct Confirmacao {
    tipo: TipoDesafioConfirmacao,
    pessoa: String,
    acao_codigo: String,
    acao_hash: String,
    expira_em: i64,
    /// Já apresentada a uma ação (com sucesso ou não): vale como inexistente, e fica no mapa até
    /// `expira_em` só para [`guardar_confirmacao`] recusar o mesmo id.
    usada: bool,
}

/// Chave do mapa: (endereço do `NucleoDominio`, `desafio_id`). O endereço separa domínios do mesmo
/// processo (testes); um endereço reaproveitado depois de um domínio cair só acharia ids opacos
/// aleatórios dele, e esses vencem em 120 s.
type ChaveConfirmacao = (usize, String);
type MapaConfirmacoes = HashMap<ChaveConfirmacao, Confirmacao>;

fn confirmacoes() -> &'static Mutex<MapaConfirmacoes> {
    static MAPA: OnceLock<Mutex<MapaConfirmacoes>> = OnceLock::new();
    MAPA.get_or_init(|| Mutex::new(HashMap::new()))
}

fn id_dominio(nucleo: &NucleoDominio) -> usize {
    std::ptr::from_ref(nucleo) as usize
}

fn podar_vencidas(mapa: &mut MapaConfirmacoes, agora_s: i64) {
    mapa.retain(|_, c| c.expira_em > agora_s);
}

fn pessoa_norm(p: &str) -> String {
    p.trim().to_ascii_lowercase()
}

/// Guarda a confirmação recém-consumida no C3 (só o `/confirmar` chama, depois do CAS).
///
/// Em produção `agora_s` é `util::agora_unix()`, o mesmo `agora_s` do CAS. Ele só pode ENCURTAR a
/// janela: a validade é `min(consumido_em, agora_s, relógio do processo) + 120 s`, e a recusa por
/// vencimento olha o maior entre `agora_s` e o relógio do processo (adiantado = recusa). Relógio de
/// banco ou de cliente, atrasado ou adiantado, nunca estica os 120 s; a poda do mapa usa só o
/// relógio do processo.
///
/// Recusa (sem guardar) desafio que não esteja `consumido` com `consumido_em` (`503`), vencido ou
/// com id já guardado neste domínio, mesmo que usado (`403 auth.desafio_expirado`): a ação que
/// vier depois dá `403`. Mapa cheio mesmo depois da poda: `503 servidor.ocupado` (a pessoa
/// confirma de novo; nunca expulsa confirmação de outra pessoa).
pub fn guardar_confirmacao(
    nucleo: &NucleoDominio,
    d: &DesafioConfirmacaoDom,
    agora_s: i64,
) -> Result<(), ErroApi> {
    guardar_confirmacao_com_prazo(nucleo, d, agora_s).map(|_| ())
}

/// Como [`guardar_confirmacao`], mas devolve o `expira_em` (Unix, segundos) efetivamente guardado
/// no mapa, para a rota responder o prazo real da prova (já encurtado pelos relógios).
pub fn guardar_confirmacao_com_prazo(
    nucleo: &NucleoDominio,
    d: &DesafioConfirmacaoDom,
    agora_s: i64,
) -> Result<i64, ErroApi> {
    let Some(consumido_em) = d.consumido_em else {
        return Err(ErroApi::interno(
            "guardar_confirmacao: desafio sem consumido_em",
        ));
    };
    if d.estado != EstadoDesafioAuth::Consumido {
        return Err(ErroApi::interno(
            "guardar_confirmacao: desafio não consumido",
        ));
    }
    let agora_processo = crate::util::agora_unix();
    let agora = agora_s.max(agora_processo);
    let expira_em = consumido_em
        .min(agora_s)
        .min(agora_processo)
        .saturating_add(PRAZO_CONFIRMACAO_S);
    if expira_em <= agora {
        return Err(erro_desafio_vencido());
    }
    let id = d.id.trim();
    if id.is_empty() || id.len() > DESAFIO_ID_MAX {
        return Err(ErroApi::interno("guardar_confirmacao: id fora do formato"));
    }
    let pessoa = pessoa_norm(&d.pessoa_titular);
    let nova = Confirmacao {
        tipo: d.tipo,
        pessoa: pessoa.clone(),
        acao_codigo: d.acao_codigo.trim().to_owned(),
        acao_hash: d.acao_hash_sha256.trim().to_ascii_lowercase(),
        expira_em,
        usada: false,
    };
    let chave = (id_dominio(nucleo), id.to_owned());
    let mut mapa = travar(confirmacoes());
    // Poda global só pelo relógio do processo: um `agora_s` adiantado não apaga a prova de ninguém.
    podar_vencidas(&mut mapa, agora_processo);
    if mapa.contains_key(&chave) {
        return Err(erro_desafio_vencido());
    }
    // Teto por pessoa (só as dela): sai primeiro uma já usada (a que vence primeiro); só sem
    // nenhuma usada sai a viva que vence primeiro. Entrada morta não derruba prova de outra aba.
    let dom = chave.0;
    let das_dela: Vec<(ChaveConfirmacao, bool, i64)> = mapa
        .iter()
        .filter(|(k, c)| k.0 == dom && c.pessoa == pessoa)
        .map(|(k, c)| (k.clone(), !c.usada, c.expira_em))
        .collect();
    if das_dela.len() >= TETO_CONFIRMACOES_PESSOA
        && let Some((vitima, _, _)) = das_dela.iter().min_by_key(|(_, viva, e)| (*viva, *e))
    {
        mapa.remove(vitima);
    }
    if mapa.len() >= TETO_CONFIRMACOES {
        return Err(ErroApi::novo(
            503,
            "servidor.ocupado",
            "Confirmações demais em andamento; tente de novo em instantes.",
            true,
        ));
    }
    mapa.insert(chave, nova);
    Ok(expira_em)
}

fn erro_desafio_vencido() -> ErroApi {
    ErroApi::novo(
        403,
        "auth.desafio_expirado",
        "A confirmação não existe, venceu ou já foi usada; confirme de novo.",
        false,
    )
    .com_regra_texto("C3-12")
}

fn erro_obrigatorio(tipo: TipoProva, acao: &str) -> ErroApi {
    let (codigo, msg, regra) = match tipo {
        TipoProva::Nivel3 => (
            "auth.nivel3_obrigatorio",
            "Esta ação exige confirmação Nível 3.",
            "C3-12.1",
        ),
        TipoProva::Titular => (
            "auth.reauth_titular_obrigatoria",
            "Esta ação exige reautenticação do titular.",
            "C3-12.2",
        ),
    };
    ErroApi::novo(403, codigo, msg, false)
        .com_regra_texto(regra)
        .com_detalhes(json!({ "acao": acao, "tipo": tipo.rotulo() }))
}

/// `C3-12.1`: administrador pessoa, `escopo_acesso = completo`, conta ativa, aparelho `admin`
/// (Web/PWA sem escopo de aparelho). Escopo de aparelho desconhecido é recusado.
async fn travas_nivel3(
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
) -> Result<(), ErroApi> {
    let recusa_admin = || {
        ErroApi::novo(
            403,
            "auth.nivel3_requer_administrador",
            "Nível 3 exige pessoa administradora ativa com acesso completo.",
            false,
        )
        .com_regra_texto("C3-12.1")
    };
    if !ator.humano() || !ator.admin() {
        return Err(recusa_admin());
    }
    match cred.escopo_aparelho.as_deref() {
        None | Some("admin") => {}
        Some(_) => {
            return Err(ErroApi::novo(
                403,
                "auth.aparelho_requer_admin",
                "Nível 3 em aparelho exige escopo admin.",
                false,
            )
            .com_regra_texto("C3-12.1"));
        }
    }
    match nucleo.c3.obter_conta(&ator.pessoa).await.map_err(erro_c3)? {
        Some(c)
            if c.papel == PapelContaS4::Administrador
                && c.escopo_acesso == EscopoAcesso::Completo
                && c.estado == EstadoConta::Ativa =>
        {
            Ok(())
        }
        _ => Err(recusa_admin()),
    }
}

/// `C3-12.2`: pessoa (inclusive membro e `so_apps`), conta ativa, aparelho `operacao` ou `admin`
/// (Web/PWA sem escopo). `leitura` e escopo desconhecido são recusados.
async fn travas_titular(
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
) -> Result<(), ErroApi> {
    if !ator.humano() {
        return Err(ErroApi::novo(
            403,
            "auth.tipo_ator_proibido",
            "Reautenticação do titular exige pessoa.",
            false,
        )
        .com_regra_texto("C3-12.2"));
    }
    match cred.escopo_aparelho.as_deref() {
        None | Some("operacao" | "admin") => {}
        Some(_) => {
            return Err(ErroApi::novo(
                403,
                "auth.aparelho_somente_leitura",
                "Este aparelho não confirma ações do titular.",
                false,
            )
            .com_regra_texto("C3-12.2"));
        }
    }
    match nucleo.c3.obter_conta(&ator.pessoa).await.map_err(erro_c3)? {
        Some(c) if c.estado == EstadoConta::Ativa => Ok(()),
        _ => Err(ErroApi::novo(
            403,
            "auth.conta_inativa",
            "Reautenticação do titular exige conta ativa.",
            false,
        )
        .com_regra_texto("C3-12.2")),
    }
}

/// Hash que o C3 gravou no desafio para esta ação, recalculado com o `alvo` do servidor: o mesmo
/// resumo canônico de `c3_pessoas::criar_desafio` (`{"acao", "alvo"}`, chaves ordenadas).
fn hash_esperado(tipo: TipoProva, pessoa: &str, acao: &str, alvo: &Value) -> String {
    let resumo = crate::agentes_contas::json_canonico(&json!({ "acao": acao, "alvo": alvo }));
    calcular_acao_hash_confirmacao(tipo.tipo_c3(), pessoa, acao, &resumo)
}

fn iguais_tempo_constante(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Queima a confirmação (uso único, sob a trava) e confere tipo, pessoa, prazo, ação e hash.
/// Função síncrona: a trava vive só aqui dentro.
fn consumir_confirmacao(
    nucleo: &NucleoDominio,
    tipo: TipoProva,
    pessoa: &str,
    acao: &str,
    esperado: &str,
    desafio_id: &str,
    agora_s: i64,
) -> Result<ProvaUsada, ErroApi> {
    let chave = (id_dominio(nucleo), desafio_id.to_owned());
    let tirada = {
        let mut mapa = travar(confirmacoes());
        podar_vencidas(&mut mapa, agora_s);
        match mapa.get_mut(&chave) {
            // De outra pessoa: fica como está (o id de alguém não queima a prova dela) e a
            // resposta é a mesma de "não existe" (sem oráculo). Já usada: idem.
            Some(c) if c.pessoa != pessoa || c.usada => None,
            Some(c) => {
                c.usada = true;
                Some(c.clone())
            }
            None => None,
        }
    };
    let Some(c) = tirada else {
        return Err(erro_desafio_vencido());
    };
    if c.expira_em <= agora_s {
        return Err(erro_desafio_vencido());
    }
    if c.tipo != tipo.tipo_c3() {
        return Err(ErroApi::novo(
            403,
            "auth.dominio_desafio_invalido",
            "Esta confirmação é de outro tipo e não vale para esta ação.",
            false,
        )
        .com_regra_texto("C3-12.2"));
    }
    let acao_ok = iguais_tempo_constante(&c.acao_codigo, acao);
    let hash_ok = iguais_tempo_constante(&c.acao_hash, esperado);
    if !(acao_ok & hash_ok) {
        return Err(ErroApi::novo(
            403,
            "auth.desafio_acao_divergente",
            "A confirmação não corresponde a esta ação; confirme de novo.",
            false,
        )
        .com_regra_texto("C3-12"));
    }
    Ok(ProvaUsada {
        desafio_id: chave.1,
        acao_hash: c.acao_hash,
    })
}

async fn exigir_prova(
    nucleo: &NucleoDominio,
    tipo: TipoProva,
    ator: &Ator,
    cred: &Credencial,
    acao: &str,
    alvo: &Value,
    desafio_id: Option<&str>,
) -> Result<ProvaUsada, ErroApi> {
    // 1. Travas de quem pede (antes de tocar no mapa: recusa aqui não queima a prova).
    match tipo {
        TipoProva::Nivel3 => travas_nivel3(nucleo, ator, cred).await?,
        TipoProva::Titular => travas_titular(nucleo, ator, cred).await?,
    }
    // 2. `alvo` do servidor: objeto (ausente vale `{}`, como em `criar_desafio`).
    let vazio = Value::Object(serde_json::Map::new());
    let alvo = match alvo {
        Value::Null => &vazio,
        Value::Object(_) => alvo,
        _ => {
            return Err(ErroApi::interno(
                "exigir_prova: alvo do servidor não é objeto",
            ));
        }
    };
    let acao = acao.trim();
    if acao.is_empty() {
        return Err(ErroApi::interno("exigir_prova: acao vazia"));
    }
    // 3. Sem desafio: diz qual prova pedir.
    let Some(id) = desafio_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(erro_obrigatorio(tipo, acao));
    };
    if id.len() > DESAFIO_ID_MAX || !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(erro_desafio_vencido());
    }
    // 4. Uso único: queima e confere (nada de `.await` daqui em diante).
    let pessoa = pessoa_norm(&ator.pessoa);
    let esperado = hash_esperado(tipo, &pessoa, acao, alvo);
    consumir_confirmacao(
        nucleo,
        tipo,
        &pessoa,
        acao,
        &esperado,
        id,
        crate::util::agora_unix(),
    )
}

/// Prova de Nível 3 (`CM-27`, `C3-12.1`) de uma ação, com o `alvo` montado pelo servidor.
///
/// Recusas (todas `403`): `auth.nivel3_requer_administrador` (não é administrador pessoa ativo com
/// acesso completo), `auth.aparelho_requer_admin` (aparelho fora de `admin`),
/// `auth.nivel3_obrigatorio` com `detalhes { acao, tipo }` (sem `desafio_id`),
/// `auth.desafio_expirado` (não existe, de outra pessoa, vencido ou já usado),
/// `auth.dominio_desafio_invalido` (confirmação `titular_reauth`) e `auth.desafio_acao_divergente`
/// (outra ação ou outro `alvo`). `503` se o domínio cair na leitura da conta.
pub async fn exigir_nivel3(
    _srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    acao: &str,
    alvo: &Value,
    desafio_id: Option<&str>,
) -> Result<ProvaUsada, ErroApi> {
    exigir_prova(
        nucleo,
        TipoProva::Nivel3,
        ator,
        cred,
        acao,
        alvo,
        desafio_id,
    )
    .await
}

/// Reautenticação do titular (`C3-12.2`, `C5-04.1.5`) de uma ação, com o `alvo` do servidor.
///
/// Recusas (todas `403`): `auth.tipo_ator_proibido` (serviço), `auth.aparelho_somente_leitura`
/// (aparelho `leitura` ou escopo desconhecido), `auth.conta_inativa`,
/// `auth.reauth_titular_obrigatoria` com `detalhes { acao, tipo }` (sem `desafio_id`),
/// `auth.desafio_expirado`, `auth.dominio_desafio_invalido` (confirmação `admin_nivel3`) e
/// `auth.desafio_acao_divergente`.
pub async fn exigir_titular(
    _srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    acao: &str,
    alvo: &Value,
    desafio_id: Option<&str>,
) -> Result<ProvaUsada, ErroApi> {
    exigir_prova(
        nucleo,
        TipoProva::Titular,
        ator,
        cred,
        acao,
        alvo,
        desafio_id,
    )
    .await
}

/// Só as travas de quem pede (`C3-12.1` ou `C3-12.2`), sem desafio de reconfirmação.
///
/// Para ações que o Leo dispensou de reconfirmar (12/12/2026: criar conta de agente e
/// conectar conta do Colab): a sessão autenticada basta, mas continua valendo quem pode pedir
/// (pessoa, conta ativa, escopo do aparelho e, no Nível 3, administrador com acesso completo).
pub async fn exigir_travas_sem_desafio(
    nucleo: &NucleoDominio,
    tipo: TipoProva,
    ator: &Ator,
    cred: &Credencial,
) -> Result<(), ErroApi> {
    match tipo {
        TipoProva::Nivel3 => travas_nivel3(nucleo, ator, cred).await,
        TipoProva::Titular => travas_titular(nucleo, ator, cred).await,
    }
}

// ------------------------------------------------------------ Z2: idempotência (CM-31, M14)

/// Rótulo da subchave HMAC desta peça. Nenhuma mensagem de `agentes_url::impressao_identidade`
/// (que começa com `orq-c10-identidade-v1\0`) tem este prefixo: a subchave nunca é publicada.
const ROTULO_SUBCHAVE_IDEM: &[u8] = b"nucleo-i2-idem-chave-v1\0";
const ROTULO_CORPO_IDEM: &[u8] = b"nucleo-i2-idem-corpo-v1\0";
/// Teto da resposta guardada para replay (as respostas de mutação são JSON pequeno).
const RESPOSTA_IDEM_MAX: usize = 256 * 1024;
/// Teto de travas de chave em voo.
const TETO_EM_VOO: usize = 8_192;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Resumo do corpo para `idempotencia_http.corpo_sha256` quando o corpo tem segredo: HMAC-SHA256
/// com subchave do servidor, `HMAC(chave_identidade, "nucleo-i2-idem-chave-v1\0")`, sobre
/// `"nucleo-i2-idem-corpo-v1\0" || dados_canonicos`. Nunca `sha256` puro (um digest simples de um
/// código curto se inverte por força bruta). 64 hex minúsculos.
///
/// Contrato da §2.0 com uma mudança: devolve `Result` (falha fechada, `503`, se o HMAC não
/// inicializar) em vez de cair para `sha256`.
pub fn resumo_corpo_idempotencia(srv: &Srv, dados_canonicos: &[u8]) -> Result<String, ErroApi> {
    let falha = || ErroApi::interno("resumo_corpo_idempotencia: HMAC indisponível");
    let mut k = <HmacSha256 as KeyInit>::new_from_slice(srv.agentes.chave_identidade())
        .map_err(|_| falha())?;
    k.update(ROTULO_SUBCHAVE_IDEM);
    let subchave = Zeroizing::new(k.finalize().into_bytes().to_vec());
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(subchave.as_slice()).map_err(|_| falha())?;
    mac.update(ROTULO_CORPO_IDEM);
    mac.update(dados_canonicos);
    Ok(hex(mac.finalize().into_bytes().as_slice()))
}

fn resumo_valido(r: &str) -> bool {
    r.len() == 64
        && r.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Uma trava assíncrona por (pessoa, método, rota, chave): dois pedidos iguais ao mesmo tempo não
/// executam a ação duas vezes. A trava `std` só vive dentro desta função.
type TravaChave = Arc<tokio::sync::Mutex<()>>;

fn trava_em_voo(chave: String) -> Result<TravaChave, ErroApi> {
    static EM_VOO: OnceLock<Mutex<HashMap<String, TravaChave>>> = OnceLock::new();
    let mut mapa = travar(EM_VOO.get_or_init(|| Mutex::new(HashMap::new())));
    if mapa.len() >= TETO_EM_VOO / 2 {
        mapa.retain(|_, v| Arc::strong_count(v) > 1);
    }
    if let Some(t) = mapa.get(&chave) {
        return Ok(Arc::clone(t));
    }
    if mapa.len() >= TETO_EM_VOO {
        return Err(ErroApi::novo(
            503,
            "servidor.ocupado",
            "Pedidos demais em andamento; tente de novo em instantes.",
            true,
        ));
    }
    let t = Arc::new(tokio::sync::Mutex::new(()));
    mapa.insert(chave, Arc::clone(&t));
    Ok(t)
}

fn resposta_guardada(status: u16, json_txt: &str) -> Result<Response, ErroApi> {
    let v: Value = serde_json::from_str(json_txt)
        .map_err(|_| ErroApi::interno("com_idempotencia: resposta guardada ilegível"))?;
    let st = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    Ok((st, axum::Json(v)).into_response())
}

/// Embrulha uma mutação com `Idempotency-Key` (`CM-31`), como `apps.rs` faz à mão:
///
/// - mesma chave e mesmo `corpo_resumo` com resposta `2xx` guardada: devolve a guardada sem rodar `f`;
/// - mesma chave com outro corpo: `409 contrato.conflito_idempotencia`;
/// - senão roda `f`; resposta `2xx` com corpo JSON (até 256 KiB) é guardada. Erros e respostas
///   não JSON não são guardados (o próximo pedido roda de novo).
///
/// `corpo_resumo` tem de ser 64 hex minúsculos: `util::sha256_hex(corpo)` para corpo sem segredo,
/// [`resumo_corpo_idempotencia`] para corpo com segredo. Pedidos iguais simultâneos esperam um ao
/// outro (trava `tokio` por chave). `pessoa` é a do ator (`ator.pessoa`).
pub async fn com_idempotencia<F, Fut>(
    srv: &Srv,
    pessoa: &str,
    metodo: &str,
    rota: &str,
    chave: &str,
    corpo_resumo: &str,
    f: F,
) -> Result<Response, ErroApi>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Response, ErroApi>>,
{
    if !resumo_valido(corpo_resumo) {
        return Err(ErroApi::interno(
            "com_idempotencia: corpo_resumo fora do formato",
        ));
    }
    let chave = crate::comandos::validar_chave_http(chave)?.to_owned();
    let trava = trava_em_voo(format!("{pessoa}\0{metodo}\0{rota}\0{chave}"))?;
    let _guarda = trava.lock_owned().await;

    if let Some((st, txt)) = crate::comandos::verificar_idempotencia_http(
        srv,
        pessoa,
        metodo,
        rota,
        &chave,
        corpo_resumo,
    )? {
        return resposta_guardada(st, &txt);
    }

    let resp = f().await?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Ok(resp);
    }
    let (partes, corpo) = resp.into_parts();
    let bytes = axum::body::to_bytes(corpo, usize::MAX)
        .await
        .map_err(|_| ErroApi::interno("com_idempotencia: corpo da resposta ilegível"))?;
    if bytes.len() <= RESPOSTA_IDEM_MAX
        && let Ok(txt) = std::str::from_utf8(&bytes)
        && serde_json::from_str::<Value>(txt).is_ok()
    {
        crate::comandos::salvar_idempotencia_http(
            srv,
            pessoa,
            metodo,
            rota,
            &chave,
            corpo_resumo,
            status,
            txt,
        );
    }
    Ok(Response::from_parts(partes, axum::body::Body::from(bytes)))
}
