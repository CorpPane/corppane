//! I-2c: C3 áreas (leitura e membros, com cascatas), backup R2 e ajudante.
//!
//! Fatia I-2c (PLANO-I2 §4). O conjunto (método, caminho) de `rotas()` é o de `ROTAS`, sem
//! caminho a mais nem a menos. Repositório só por `nucleo.c3` (aberto em `nucleo_estado.rs`).
//! Dona também de `areas.rs`, onde ficam as cascatas (`cascata_arquivamento_area`,
//! `cascata_membros_area`), chamadas pelo arquivar/desarquivar e pelo `PATCH` de área de hoje
//! e pelas rotas de membros daqui.
//!
//! ## Ligadas
//!
//! - `GET /api/v1/areas/{id}`: pelo `ServicoAreas` (P3: o serviço de hoje manda nas rotas), com
//!   `so_apps` recusado pelo C3 (`acesso.somente_apps`) e área arquivada em `403` sem oráculo para
//!   quem não é administrador. A lista de membros só vai para administrador ou `papel_area ==
//!   administrador`; `raiz_rel`/`caminho` só para administrador.
//! - `GET /api/v1/config/backup`: C3 `obter_config_backup_r2_publica` mais as últimas 30 linhas de
//!   `backup_execucoes` (SELECT direto: o C3 não tem função de listagem). Zero credencial.
//! - `GET /api/v1/config/ajudante/operacoes`: trilha `ajudante_operacoes`, paginada por cursor
//!   (SELECT direto, sem `parametros_sanitizados_json` nem `desafio_n3_*`).
//!
//! ## Nível 3 e o que segue em 501
//!
//! - Z6 (N4): `PUT /api/v1/areas/{id}/membros` e `DELETE /api/v1/areas/{id}/membros/{pessoa}`
//!   pedem a prova de Nível 3 central (`i2_comum::exigir_nivel3`, ações `areas.membros_definir` e
//!   `areas.membro_remover`), depois das travas (administrador pessoa, `X-Nucleo-Acao`,
//!   `Idempotency-Key`, entrada validada).
//! - A4: `PUT /api/v1/areas/{id}/membros` troca a lista inteira com CAS. `etag_base` obrigatório
//!   no corpo, igual ao `etag_membros` que `GET /api/v1/areas` e `GET /api/v1/areas/{id}` dão ao
//!   administrador (hash do conteúdo da lista, `c3::pessoas_e_areas::etag_membros_area`; a `etag`
//!   da área continua sendo só a do `PATCH`). Diferente → `409 area.conflito_versao` com
//!   `detalhes.etag_atual`, conferido antes da prova (não gasta a confirmação) e de novo na
//!   transação `BEGIN IMMEDIATE` do C3 (`substituir_membros_area_cas`), que é a que vale. A
//!   resposta (e a do `DELETE`) traz `etag_membros` novo, lido na mesma transação. O `DELETE`
//!   (A4b) tira todas as chaves da pessoa numa transação só, com `etag_base` opcional no corpo
//!   (veio e diverge → o mesmo `409`; sem ele, remoção pontual sem CAS). Depois do `COMMIT`,
//!   cache e cascatas são melhor esforço registrado: a resposta é `200` com o que foi gravado.
//!   `etag_membros` só vai para administrador pessoa (quem pode fazer o `PUT`).
//! - `PUT /api/v1/config/backup`, `POST /api/v1/config/backup/{agora,restaurar}`,
//!   `POST /api/v1/config/ajudante/pacotes` e `POST /api/v1/config/ajudante/isolamento/conferir`:
//!   passam pelas mesmas travas e pelas de Nível 3 (aparelho `admin`, conta de administrador
//!   ativa e completa) e respondem 501 sem pedir nem consumir a prova (`travas_sem_efeito`).
//! - Backup R2 (N4e, executor em `backup_r2_exec.rs`): `PUT /config/backup` consome o Nível 3
//!   (`backup.configurar`), faz a sonda no bucket (listar, gravar, reler e apagar um objeto) e só
//!   então grava; na primeira configuração gera a chave mestra (arquivo `0600` na pasta de dados)
//!   e a devolve uma única vez (a repetição pela `Idempotency-Key` volta sem ela). `POST
//!   /config/backup/agora` consome o Nível 3 (`backup.agora`) e responde `202` com o `backup_id`
//!   (`409 backup.em_andamento` se outro roda; `409 backup.nao_configurado`).
//! - Mesmo com o Nível 3, continuam 501 (sem efeito escrito): `POST /config/backup/restaurar`
//!   (troca a quente os bancos do serviço no ar; a restauração verificada em pasta vazia é a CLI
//!   `servico backup restaurar|testar-restauracao`), `POST
//!   /config/ajudante/{pacotes,isolamento/conferir}` (o cliente do ajudante existe desde a C0,
//!   mas nenhuma ação pela API está ligada nesta fatia).
//! - `GET /api/v1/config/ajudante/estado` (onda das ações, fatia C0): administrador pessoa; consulta
//!   de estado pelo cliente UDS (`ajudante_cliente.rs`). Sempre `200` para o administrador:
//!   `{ok, ligado, motivo, versao, protocolo, operacoes[{verbo, modos[]}]}`. Sem soquete
//!   configurado (`[cadernos.c3_admin.ajudante]`) ou sem resposta, `ligado: false` com `motivo`
//!   tipado. Nada sensível: sem caminho do soquete, sem `uid`, sem texto do outro lado. O
//!   `hidepid`, a conformidade de membros e as últimas operações do `C3:360` ficam fora: o
//!   `hidepid` sai do `isolamento_conferir` (Nível 3) e as operações já têm a rota própria.
//!
//! ## Executor
//!
//! `manutencao` só dispara o backup agendado (`[cadernos.c3_admin] backup_agendado = true`, P12) no
//! `horario_cron` de `backup_config`; o dreno do outbox do C3 (`drenar_eventos_outbox`) fica para
//! a fatia Z (C3, C4, C5 e C6 drenam a mesma `eventos_outbox`, adendo 2b). Uma execução por vez:
//! `INSERT … WHERE NOT EXISTS (… 'rodando')`, e a linha `rodando` que não é deste processo (o
//! serviço caiu no meio) vira `falhou` antes do próximo.
//!
//! ## Assinaturas usadas
//!
//! - `crates/equipe/src/c3/repositorio.rs`: `obter_conta` :2628, `definir_membro_area` :5189,
//!   `remover_membro_area` :5228, `obter_config_backup_r2_publica` :6221, `pool_nucleo` :2354.
//! - `crates/equipe/src/c3/backup_r2.rs`: `validar_backup_id` :519, `PoliticaRetencaoBackup`
//!   :1499 (`validar` :1516), `ConfigBackupR2Publica` :1577, `validar_endpoint_r2_ssrf` :1596.
//! - `crates/equipe/src/c3/pessoas_e_areas.rs`: `PapelArea` :1090; `c3/mod.rs`: `EscopoAcesso`,
//!   `EstadoConta`, `PapelContaS4` :160-180.
//! - Cascatas em `areas.rs`: C5 `revogar_sessoes_terminal_area` (`c5/repositorio.rs:7708`), C6
//!   `arquivar_area_agenda` :5536, `desarquivar_area_agenda` :5635, `restaurar_membro_area_agenda`
//!   :5721, `remover_ou_rebaixar_membro_area_agenda` :5786 (`c6/repositorio.rs`).
//! - Tabelas lidas direto (049-banco-unico.sql): `backup_execucoes` :616, `ajudante_operacoes`
//!   :533.
//!
//! ## Contrato
//!
//! Fonte: `operacao/nucleo-novo-20261127/cadernos/CADERNO-3-*.md` (linha da tabela de rotas em
//! "fonte"). "Na zero" diz o que o filtro exige hoje (`login` ou `público`); a permissão fina, a
//! entrada e a saída são as do caderno, resumidas. Todo erro sai no formato único S-44.
//! Toda mutação exige `X-Nucleo-Acao: 1` (`i2_comum::exigir_acao`), salvo as públicas.
//!
//! | Método | Caminho | Na zero | Permissão (caderno) | Entrada → saída (caderno) | Fonte |
//! |---|---|---|---|---|---|
//! | GET | `/api/v1/areas/{id}` | login | Autorizado na área (membro fora → 403 sem oráculo) | Detalhes da área e membros (lista completa de membros somente para administrador ou papel_area == 'administrador'). | C3:282 |
//! | PUT | `/api/v1/areas/{id}/membros` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key, etag_base (A4) | Substitui/atualiza lista de { pessoa, papel_area }, recusa so_apps (409), propaga no ajudante e derruba acessos removidos ≤ 2 s. A4: `etag_base` velho → 409 area.conflito_versao. | C3:284 + A4 |
//! | DELETE | `/api/v1/areas/{id}/membros/{pessoa}` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | Remove membro da área, reaplica ACL via ajudante e derruba PTY/uploads/fluxos ≤ 2 s. 200, 403, 404. | C3:285 |
//! | GET | `/api/v1/config/backup` | login | administrador + tipo_ator == pessoa | Estado do backup, retenção, última execução, últimas 30 execuções (zero credenciais R2 nem chave de backup). 403. | C3:412 |
//! | PUT | `/api/v1/config/backup` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | Configura R2 (testa antes de salvar sob R12), devolve chave_backup_mestra 1× se gerada agora (no-store, CM-43.2). 200, 400, 403, 502. | C3:413 |
//! | POST | `/api/v1/config/backup/agora` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | Dispara backup unificado imediato com progresso via SSE (backup.etapa). 202, 403, 409 (já rodando). | C3:414 |
//! | POST | `/api/v1/config/backup/restaurar` | login | administrador + tipo_ator == pessoa + Nível 3 (CM-27), Idempotency-Key | { backup_id, chave_backup, confirmar_substituicao: true } → executa C3-37 + C3-38 (< 5 min). 202, 400, 403, 422 (chave/HMAC inválida). | C3:415 |
//! | GET | `/api/v1/config/ajudante/estado` | login | administrador + tipo_ator == pessoa | Saúde da conexão UDS, versão, hidepid ativo, conformidade de membros e últimas 50 operações. 403, 503. | C3:360 |
//! | GET | `/api/v1/config/ajudante/operacoes` | login | administrador + tipo_ator == pessoa | Lista paginada da trilha ajudante_operacoes (sem segredos; inclui toda operação das 15 fechadas — inclusive isolamento_conferir { verificar }, receita_aplicar { verificar } e rede_ler pedida por administrador —, com exc… | C3:363 |
//! | POST | `/api/v1/config/ajudante/pacotes` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | { pacotes: [...] } → pacote_instalar_allowlist. Pacote fora da allowlist → 403 ajudante.pacote_nao_permitido. | C3:362 |
//! | POST | `/api/v1/config/ajudante/isolamento/conferir` | login | administrador + tipo_ator == pessoa + Nível 3, Idempotency-Key | Executa isolamento_conferir (verificar ou aplicar_hidepid). 200, 403, 503. | C3:361 |

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use nucleo_equipe::c3::autenticacao_2fa::SegredoTexto;
use nucleo_equipe::c3::autenticacao_2fa::igualdade_tempo_constante;
use nucleo_equipe::c3::backup_r2::{
    ConfigBackupR2Entrada, PoliticaRetencaoBackup, TipoArtefatoBackup, escopo_cofre_backup_r2,
    validar_backup_id, validar_endpoint_r2_ssrf,
};
use nucleo_equipe::c3::pessoas_e_areas::PapelArea;
use nucleo_equipe::c3::repositorio::ConclusaoExecucaoBackup;
use nucleo_equipe::c3::repositorio::{MembrosAreaGravados, SubstituirMembrosArea};
use nucleo_equipe::c3::{EscopoAcesso, EstadoConta, PapelContaS4};
use nucleo_fundacao::Recusa;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::Row;

use crate::api::ErroApi;
use crate::areas::{
    self, MembroArea, cascata_membros_area, diferenca_membros, erro_recusa, obter_servico_areas,
    serializar_area,
};
use crate::autenticacao::Ator;
use crate::backup_r2_exec::{
    BancoOrigem, DestinoR2, PASTA_STAGING, PedidoBackup, caminho_chave_mestra, executar_backup,
    gerar_chave_mestra, gravar_chave_mestra_nova, ler_chave_mestra_arquivo, novo_backup_id,
};
use crate::backup_r2_s3::{ClienteS3, CredenciaisR2, TransporteR2};
use crate::config::validar_area_id;
use crate::i2_comum::{
    CODIGO_NAO_LIGADO, ProvaUsada, agora_ms, erro_c3, exigir_acao, exigir_admin_pessoa,
    exigir_chave_idempotencia,
};
use crate::nucleo::NucleoDominio;
use crate::seguranca::{Credencial, Identidade};
use crate::{Publico, Srv, comandos, util};

/// Rotas `/api/v1` desta fatia (método, caminho), na mesma ordem do bloco I-2c de `api_v1::ROTAS`.
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/areas/{id}"),
    ("PUT", "/api/v1/areas/{id}/membros"),
    ("DELETE", "/api/v1/areas/{id}/membros/{pessoa}"),
    ("GET", "/api/v1/config/backup"),
    ("PUT", "/api/v1/config/backup"),
    ("POST", "/api/v1/config/backup/agora"),
    ("POST", "/api/v1/config/backup/restaurar"),
    ("GET", "/api/v1/config/ajudante/estado"),
    ("GET", "/api/v1/config/ajudante/operacoes"),
    ("POST", "/api/v1/config/ajudante/pacotes"),
    ("POST", "/api/v1/config/ajudante/isolamento/conferir"),
];

/// Subconjunto de [`ROTAS`] em que o filtro não exige login (a fatia autentica por conta própria).
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

/// Sub-roteador da fatia, juntado em `api_v1::rotas()`.
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/areas/{id}", get(detalhe_area))
        .route("/api/v1/areas/{id}/membros", put(definir_membros))
        .route(
            "/api/v1/areas/{id}/membros/{pessoa}",
            delete(remover_membro),
        )
        .route(
            "/api/v1/config/backup",
            get(obter_backup).put(configurar_backup),
        )
        .route("/api/v1/config/backup/agora", post(backup_agora))
        .route("/api/v1/config/backup/restaurar", post(backup_restaurar))
        .route("/api/v1/config/ajudante/estado", get(ajudante_estado))
        .route("/api/v1/config/ajudante/operacoes", get(ajudante_operacoes))
        .route("/api/v1/config/ajudante/pacotes", post(ajudante_pacotes))
        .route(
            "/api/v1/config/ajudante/isolamento/conferir",
            post(ajudante_isolamento),
        )
}

/// Configuração da fatia (`[cadernos.c3_admin]`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC3Admin {
    /// Backup automático no R2 (P12, `C3-36.3`): com `true`, o laço de manutenção dispara o
    /// backup no `horario_cron` gravado em `backup_config` (UTC), se o backup estiver configurado
    /// (`PUT /api/v1/config/backup`) e a chave mestra estiver na pasta de dados.
    #[serde(default)]
    pub backup_agendado: bool,
    /// Z6 (N8, decisão Q5): `PATCH`, `arquivar` e `desarquivar` de área (`areas.rs`) pedem Nível
    /// 3 (`areas.editar`, `areas.arquivar`, `areas.desarquivar`). Desligado (padrão) até existir
    /// a tela de confirmação por Passkey no portal; a tela de hoje chama essas rotas sem prova.
    #[serde(default)]
    pub areas_exigem_nivel3: bool,
    /// Onda das ações, C0: cliente UDS do ajudante. Sem `soquete`, "não ligado".
    #[serde(default)]
    pub ajudante: crate::ajudante_cliente::ConfigAjudanteCliente,
}

impl ConfigC3Admin {
    /// Conferência na subida (`Config::conferir`).
    pub fn conferir(&self) -> Result<(), String> {
        self.ajudante.conferir()
    }
}

/// Chamada uma vez, na primeira volta do laço `i2_manutencao`. Nada a fazer na I-2c.
pub(crate) async fn ao_subir(_srv: &Srv, _nucleo: &NucleoDominio) -> Result<(), Recusa> {
    Ok(())
}

/// Chamada a cada 30 s pelo laço `i2_manutencao`. O dreno do outbox do C3 é da fatia Z (adendo
/// 2b); aqui só o backup agendado (`backup_agendado = true`), que roda em segundo plano.
pub(crate) async fn manutencao(
    srv: &Srv,
    nucleo: &Arc<NucleoDominio>,
    agora_ms: i64,
) -> Vec<(String, u64)> {
    if !srv.cfg.cadernos.c3_admin.backup_agendado {
        return Vec::new();
    }
    match talvez_backup_agendado(nucleo, agora_ms).await {
        Ok(true) => vec![("backup_r2_disparado".to_owned(), 1)],
        Ok(false) => Vec::new(),
        Err(e) => {
            crate::util::registrar(&format!("backup agendado: {}", erro_curto(&e)));
            Vec::new()
        }
    }
}

// ------------------------------------------------------------ comuns

fn responder(r: Result<Response, ErroApi>) -> Response {
    match r {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

fn nao_ligado_parcial(m: &str) -> ErroApi {
    ErroApi::novo(501, CODIGO_NAO_LIGADO, m, false)
}

fn invalido(codigo: &str, m: &str) -> ErroApi {
    ErroApi::novo(400, codigo, m, false)
}

/// `403` sem oráculo da área (mesmo texto de `ServicoAreas::autorizar`).
fn area_proibida() -> ErroApi {
    ErroApi::novo(
        403,
        "acesso.proibido",
        "Sem permissão para esta área.",
        false,
    )
}

/// Identificador de pessoa vindo do corpo ou do caminho: 1..=128 bytes, sem controle (o C3
/// normaliza em minúsculas e recusa acima de 128).
fn validar_pessoa(bruta: &str) -> Result<String, ErroApi> {
    let p = bruta.trim().to_ascii_lowercase();
    if p.is_empty() || p.len() > 128 || p.chars().any(char::is_control) {
        return Err(invalido(
            "conta.pessoa_invalida",
            "Identificador de pessoa inválido.",
        ));
    }
    Ok(p)
}

/// Corpo JSON como objeto; o `desafio_id` (Nível 3) sai à parte. Erro sem eco do corpo (pode
/// trazer credencial ou chave de backup).
fn objeto_corpo(corpo: &Bytes) -> Result<(Option<String>, Map<String, Value>), ErroApi> {
    let bytes: &[u8] = if corpo.is_empty() { b"{}" } else { &corpo[..] };
    let v: Value = serde_json::from_slice(bytes)
        .map_err(|_| invalido("contrato.campo_invalido", "Corpo JSON inválido."))?;
    let Value::Object(mut m) = v else {
        return Err(invalido(
            "contrato.campo_invalido",
            "O corpo tem que ser um objeto JSON.",
        ));
    };
    let desafio = match m.remove("desafio_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if (1..=128).contains(&s.trim().len()) => Some(s.trim().to_owned()),
        Some(_) => {
            return Err(invalido("contrato.campo_invalido", "desafio_id inválido."));
        }
    };
    Ok((desafio, m))
}

/// Corpo tipado, sem eco do conteúdo no erro.
fn tipado<T: serde::de::DeserializeOwned>(m: &Map<String, Value>) -> Result<T, ErroApi> {
    serde_json::from_value(Value::Object(m.clone())).map_err(|_| {
        invalido(
            "contrato.campo_invalido",
            "Corpo fora do contrato desta rota.",
        )
    })
}

/// Mutação administrativa pronta: administrador pessoa, `X-Nucleo-Acao`, `Idempotency-Key`
/// válida e, se a mesma chave já concluiu com o mesmo corpo, a resposta gravada.
struct Mutacao<'a> {
    srv: &'a Srv,
    nucleo: &'a Arc<NucleoDominio>,
    ator: Ator,
    metodo: &'static str,
    rota: String,
    chave: String,
    corpo_sha256: String,
}

enum Preparo<'a> {
    Repetido(Response),
    Seguir(Box<Mutacao<'a>>),
}

struct ReplayIdempotencia {
    status: StatusCode,
    corpo: Value,
    ator_pessoa: String,
    chave: String,
    corpo_sha256: String,
    pasta_dados: std::path::PathBuf,
}

enum PreparoRaw<'a> {
    Repetido(ReplayIdempotencia),
    Seguir(Box<Mutacao<'a>>),
}

fn preparar_mutacao<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cab: &HeaderMap,
    metodo: &'static str,
    rota: String,
    corpo: &Bytes,
) -> Result<Preparo<'a>, ErroApi> {
    match preparar_mutacao_raw(srv, ident, cab, metodo, rota, corpo)? {
        PreparoRaw::Repetido(r) => Ok(Preparo::Repetido(
            (r.status, axum::Json(r.corpo)).into_response(),
        )),
        PreparoRaw::Seguir(m) => Ok(Preparo::Seguir(m)),
    }
}

fn preparar_mutacao_raw<'a>(
    srv: &'a Srv,
    ident: &Identidade,
    cab: &HeaderMap,
    metodo: &'static str,
    rota: String,
    corpo: &Bytes,
) -> Result<PreparoRaw<'a>, ErroApi> {
    let (ator, nucleo) = exigir_admin_pessoa(srv, ident)?;
    exigir_acao(cab)?;
    let chave = exigir_chave_idempotencia(cab)?;
    let corpo_sha256 = util::sha256_hex(corpo);
    if let Some((st, txt)) = comandos::verificar_idempotencia_http(
        srv,
        &ator.pessoa,
        metodo,
        &rota,
        &chave,
        &corpo_sha256,
    )? {
        let val: Value = serde_json::from_str(&txt).unwrap_or_else(|_| json!({ "ok": true }));
        let status = StatusCode::from_u16(st).unwrap_or(StatusCode::OK);
        return Ok(PreparoRaw::Repetido(ReplayIdempotencia {
            status,
            corpo: val,
            ator_pessoa: ator.pessoa,
            chave,
            corpo_sha256,
            pasta_dados: nucleo.pasta_dados.clone(),
        }));
    }
    Ok(PreparoRaw::Seguir(Box::new(Mutacao {
        srv,
        nucleo,
        ator,
        metodo,
        rota,
        chave,
        corpo_sha256,
    })))
}

impl Mutacao<'_> {
    /// Grava a resposta para a repetição (`idempotencia_http`, só `2xx`) e a devolve.
    fn concluir(&self, resposta: Value) -> Response {
        comandos::salvar_idempotencia_http(
            self.srv,
            &self.ator.pessoa,
            self.metodo,
            &self.rota,
            &self.chave,
            &self.corpo_sha256,
            200,
            &resposta.to_string(),
        );
        (StatusCode::OK, axum::Json(resposta)).into_response()
    }
}

// ------------------------------------------------------------ Nível 3

/// `CM-13`: Nível 3 por aparelho só com escopo `admin` (Web/PWA não tem escopo de aparelho).
fn conferir_aparelho_admin(cred: &Credencial) -> Result<(), ErroApi> {
    match cred.escopo_aparelho.as_deref() {
        None | Some("admin") => Ok(()),
        Some(_) => Err(ErroApi::proibido(
            "Operação Nível 3 exige aparelho com escopo admin.",
        )),
    }
}

/// `C3-12.1`: administrador, `escopo_acesso = completo` e conta ativa em `auth_contas`.
async fn conferir_conta_admin_nivel3(nucleo: &NucleoDominio, pessoa: &str) -> Result<(), ErroApi> {
    match nucleo.c3.obter_conta(pessoa).await.map_err(erro_c3)? {
        Some(c)
            if c.papel == PapelContaS4::Administrador
                && c.escopo_acesso == EscopoAcesso::Completo
                && c.estado == EstadoConta::Ativa =>
        {
            Ok(())
        }
        _ => Err(ErroApi::proibido(
            "Nível 3 exige conta de administrador ativa com acesso completo.",
        )),
    }
}

/// Prova de Nível 3 (`CM-27`) de uma ação: Z6 (N4) liga o auxiliar central
/// `i2_comum::exigir_nivel3` (travas de quem pede, confirmação guardada pelo `/confirmar`, uso
/// único, ação e `alvo` do servidor conferidos pelo hash). Os dados são os de sempre: titular,
/// `acao`, `alvo` (corpo sem `desafio_id`, mais o parâmetro do caminho) e `desafio_id`.
async fn consumir_nivel3(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    acao: &str,
    alvo: &Value,
    desafio_id: Option<&str>,
) -> Result<ProvaUsada, ErroApi> {
    crate::i2_comum::exigir_nivel3(srv, nucleo, ator, cred, acao, alvo, desafio_id).await
}

/// Ação com Nível 3 cujo efeito ainda não existe no `servico` (backup R2, ajudante): só as
/// travas de quem pede (aparelho `admin`, conta de administrador ativa e completa), e a rota
/// responde o seu `501` em seguida. A prova NÃO é pedida nem consumida: uma confirmação da
/// pessoa não se perde numa rota sem efeito. Quando o efeito existir, troca por
/// [`consumir_nivel3`] com os mesmos argumentos.
async fn travas_sem_efeito(
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    _acao: &str,
    _alvo: &Value,
    _desafio_id: Option<&str>,
) -> Result<(), ErroApi> {
    conferir_aparelho_admin(cred)?;
    conferir_conta_admin_nivel3(nucleo, &ator.pessoa).await
}

// ------------------------------------------------------------ GET /api/v1/areas/{id}

async fn detalhe_area(
    State(srv): State<Arc<Srv>>,
    AxumPath(id): AxumPath<String>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(detalhe_area_interno(&srv, &id, &ident).await)
}

async fn detalhe_area_interno(
    srv: &Srv,
    id: &str,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let ator = ident.ator()?;
    let svc = obter_servico_areas(srv)?;
    if let Some(n) = srv.nucleo() {
        // C3-18.2: conta `so_apps` não vê área nenhuma. Conta fora de `auth_contas` (token de
        // configuração, serviço) segue para o pertencimento de sempre.
        match n.c3.obter_conta(&ator.pessoa).await {
            Ok(Some(c)) if c.escopo_acesso == EscopoAcesso::SoApps => {
                return Err(ErroApi::novo(
                    403,
                    "acesso.somente_apps",
                    "Conta so_apps não tem acesso a áreas.",
                    false,
                ));
            }
            Ok(_) => {}
            Err(e) if e.status >= 500 => return Err(erro_c3(e)),
            Err(_) => {}
        }
    }
    let eh_admin = ator.admin() && ator.humano();
    let (area, papel) = match svc.autorizar(&ator, id).await {
        Ok((a, p)) => (a, Some(p)),
        // C3-23.2: o administrador vê toda área na gestão, mesmo sem ser membro dela.
        Err(e) if e.status == 403 && eh_admin => {
            let a = svc
                .obter_area(id.trim())
                .await
                .map_err(erro_recusa)?
                .ok_or_else(|| {
                    ErroApi::novo(404, "recurso.nao_encontrado", "Área não encontrada.", false)
                })?;
            (a, None)
        }
        Err(e) => return Err(e),
    };
    // C3-23.2: para quem não é administrador, área arquivada é igual a área alheia.
    if area.arquivada && !eh_admin {
        return Err(area_proibida());
    }
    let membros = svc.listar_membros(&area.id).await.map_err(erro_recusa)?;
    let mut obj = serializar_area(&area, papel.as_deref(), &membros, eh_admin);
    if eh_admin {
        let raizes = svc.listar_raizes_nos_da_area(&area.id).await;
        areas::anexar_raizes_nos(&mut obj, &area.caminho, &raizes);
    }
    areas::anexar_etag_membros(&mut obj, &membros, &ator);
    if !eh_admin && papel.as_deref() == Some("administrador") {
        obj["membros"] = json!(membros);
    }
    obj["papel_area"] = json!(papel);
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "area": obj })),
    )
        .into_response())
}

// ------------------------------------------------------------ membros (Nível 3)

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntradaMembroC3 {
    pessoa: String,
    papel_area: PapelArea,
}

/// `etag_base` é obrigatório (A4): é o `etag_membros` que `GET /api/v1/areas` ou
/// `GET /api/v1/areas/{id}` deram ao administrador. Sem ele a troca da lista inteira apagaria,
/// calada, quem outra aba ou um agente acabou de pôr.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoMembros {
    etag_base: String,
    membros: Vec<EntradaMembroC3>,
}

/// Corpo do `DELETE .../membros/{pessoa}` (além do `desafio_id`): `etag_base` opcional (A4b).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRemoverMembro {
    #[serde(default)]
    etag_base: Option<String>,
}

const MAX_ETAG_BASE: usize = 128;

fn conflito_membros(etag_atual: &str) -> ErroApi {
    ErroApi::novo(
        409,
        "area.conflito_versao",
        "Os membros da área mudaram desde que foram lidos; recarregue antes de salvar.",
        false,
    )
    .com_detalhes(json!({ "etag_atual": etag_atual }))
}

const MAX_MEMBROS_AREA: usize = 500;

fn area_nao_encontrada() -> ErroApi {
    ErroApi::novo(404, "area.nao_encontrada", "Área não encontrada.", false)
}

/// Área existente e ativa para mudar membros: `404` se não existe, `409` se arquivada.
async fn area_para_membros(
    svc: &areas::ServicoAreas,
    id: &str,
) -> Result<areas::AreaRegistro, ErroApi> {
    if !validar_area_id(id) {
        return Err(invalido(
            "area.identificador_invalido",
            "Identificador de área inválido.",
        ));
    }
    let area = svc
        .obter_area(id)
        .await
        .map_err(erro_recusa)?
        .ok_or_else(area_nao_encontrada)?;
    if area.arquivada {
        return Err(ErroApi::novo(
            409,
            "recurso.conflito",
            "Esta área está arquivada.",
            false,
        ));
    }
    Ok(area)
}

/// `C3-24.3`: só conta existente, e nunca `so_apps` (`409 area.so_apps_proibido`; o C3 recusa de
/// novo dentro da transação e o gatilho SQLite por último).
async fn conferir_contas_membros(
    nucleo: &NucleoDominio,
    membros: &[(String, PapelArea)],
) -> Result<(), ErroApi> {
    for (pessoa, _) in membros {
        match nucleo.c3.obter_conta(pessoa).await.map_err(erro_c3)? {
            None => {
                return Err(ErroApi::novo(
                    404,
                    "conta.nao_encontrada",
                    "Conta não encontrada.",
                    false,
                ));
            }
            Some(c) if c.escopo_acesso == EscopoAcesso::SoApps => {
                return Err(ErroApi::novo(
                    409,
                    "area.so_apps_proibido",
                    "Conta so_apps não pode ser membro de área.",
                    false,
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Chaves todas com que o membro dá acesso (conta, e-mail, `usuario`) mais a gravada.
fn chaves_para_tirar(svc: &areas::ServicoAreas, membro: &MembroArea) -> Vec<String> {
    let mut chaves = svc.chaves_de_membro(&membro.pessoa);
    let gravada = membro.pessoa.trim().to_ascii_lowercase();
    if !chaves.contains(&gravada) {
        chaves.push(gravada);
    }
    chaves
}

async fn definir_membros(
    State(srv): State<Arc<Srv>>,
    AxumPath(id): AxumPath<String>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(definir_membros_interno(&srv, &id, &ident, &cred, &cab, &corpo).await)
}

async fn definir_membros_interno(
    srv: &Srv,
    id: &str,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let rota = format!("/api/v1/areas/{}/membros", id.trim());
    let m = match preparar_mutacao(srv, ident, cab, "PUT", rota, corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    let svc = obter_servico_areas(srv)?;
    let (desafio_id, mapa) = objeto_corpo(corpo)?;
    let pedido: CorpoMembros = tipado(&mapa)?;
    if pedido.membros.len() > MAX_MEMBROS_AREA {
        return Err(invalido(
            "contrato.campo_invalido",
            "Lista de membros longa demais.",
        ));
    }
    let etag_base = pedido.etag_base.trim();
    if etag_base.is_empty() || etag_base.len() > MAX_ETAG_BASE {
        return Err(invalido("contrato.campo_invalido", "etag_base inválido."));
    }
    let area = area_para_membros(&svc, id.trim()).await?;
    // Cada nome vira a chave canônica (C-B1); repetido fica com o primeiro papel.
    let mut vistos = HashSet::new();
    let mut novos: Vec<(String, PapelArea)> = Vec::with_capacity(pedido.membros.len());
    for e in &pedido.membros {
        let p = svc.chave_canonica_membro(&validar_pessoa(&e.pessoa)?);
        if vistos.insert(p.clone()) {
            novos.push((p, e.papel_area));
        }
    }
    conferir_contas_membros(m.nucleo, &novos).await?;

    // A4: CAS antes da prova (uma lista velha não gasta a confirmação da pessoa). A mesma
    // conferência volta dentro da transação do C3, que é a que vale; esta só poupa a prova.
    let antes = svc.listar_membros(&area.id).await.map_err(erro_recusa)?;
    let etag_lida = areas::etag_membros(&antes);
    if !igualdade_tempo_constante(etag_base.as_bytes(), etag_lida.as_bytes()) {
        return Err(conflito_membros(&etag_lida));
    }

    // Z6 (N4): prova de Nível 3 central (`i2_comum::exigir_nivel3`), uso único.
    let mut alvo = mapa;
    alvo.insert("area".to_owned(), json!(area.id));
    consumir_nivel3(
        m.srv,
        m.nucleo,
        &m.ator,
        cred,
        "areas.membros_definir",
        &Value::Object(alvo),
        desafio_id.as_deref(),
    )
    .await?;

    let agora = agora_ms();
    // Quem sai sai por todas as chaves com que dava acesso (conta, e-mail, `usuario`). A lista
    // `antes` é a da `etag_base`: a transação do C3 recusa com `409` se ela já não for a atual,
    // então quem sai e quem fica são calculados sobre o que a pessoa viu.
    let ficam: HashSet<&str> = novos.iter().map(|(p, _)| p.as_str()).collect();
    let mut tirar: Vec<String> = Vec::new();
    for antigo in &antes {
        if !ficam.contains(svc.chave_canonica_membro(&antigo.pessoa).as_str()) {
            for chave in chaves_para_tirar(&svc, antigo) {
                if !ficam.contains(chave.as_str()) && !tirar.contains(&chave) {
                    tirar.push(chave);
                }
            }
        }
    }
    // A prova já foi gasta: se outra escrita passou entre o CAS de cima e esta transação, o
    // `409 area.conflito_versao` (com `etag_atual`) sai daqui, sem nada gravado, e a pessoa
    // confirma de novo. Juntar prova e CAS numa transação mexeria no `i2_comum` (fora da A4).
    let gravados = m
        .nucleo
        .c3
        .substituir_membros_area_cas(&SubstituirMembrosArea {
            area_id: &area.id,
            etag_esperada: Some(&etag_lida),
            definir: &novos,
            tirar: &tirar,
            adicionado_por: &m.ator.pessoa,
            agora_s: agora.div_euclid(1000),
        })
        .await
        .map_err(erro_c3)?;
    concluir_membros(&m, &svc, &area.id, &antes, gravados, agora).await
}

async fn remover_membro(
    State(srv): State<Arc<Srv>>,
    AxumPath((id, pessoa)): AxumPath<(String, String)>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(remover_membro_interno(&srv, &id, &pessoa, &ident, &cred, &cab, &corpo).await)
}

async fn remover_membro_interno(
    srv: &Srv,
    id: &str,
    pessoa: &str,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let pessoa = validar_pessoa(pessoa)?;
    let rota = format!("/api/v1/areas/{}/membros/{pessoa}", id.trim());
    let m = match preparar_mutacao(srv, ident, cab, "DELETE", rota, corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    let svc = obter_servico_areas(srv)?;
    let (desafio_id, mapa) = objeto_corpo(corpo)?;
    let pedido: CorpoRemoverMembro = tipado(&mapa)?;
    let etag_base = match pedido.etag_base.as_deref().map(str::trim) {
        None => None,
        Some(e) if !e.is_empty() && e.len() <= MAX_ETAG_BASE => Some(e),
        Some(_) => return Err(invalido("contrato.campo_invalido", "etag_base inválido.")),
    };
    let area = area_para_membros(&svc, id.trim()).await?;
    let antes = svc.listar_membros(&area.id).await.map_err(erro_recusa)?;
    let canon = svc.chave_canonica_membro(&pessoa);
    let Some(alvo_membro) = antes
        .iter()
        .find(|mb| svc.chave_canonica_membro(&mb.pessoa) == canon)
        .cloned()
    else {
        return Err(ErroApi::novo(
            404,
            "area.membro_nao_encontrado",
            "Essa pessoa não é membro da área.",
            false,
        ));
    };

    // A4b: `etag_base` opcional. Veio e diverge → `409` antes da prova; e o C3 confere de novo na
    // transação. Sem ele, a remoção é só desta pessoa (não apaga ninguém calado), sem CAS.
    let etag_lida = areas::etag_membros(&antes);
    if let Some(e) = etag_base
        && !igualdade_tempo_constante(e.as_bytes(), etag_lida.as_bytes())
    {
        return Err(conflito_membros(&etag_lida));
    }

    // Z6 (N4): prova de Nível 3 central (`i2_comum::exigir_nivel3`), uso único. O `alvo` não
    // leva `etag_base` (continua `{ area, pessoa }`).
    consumir_nivel3(
        m.srv,
        m.nucleo,
        &m.ator,
        cred,
        "areas.membro_remover",
        &json!({ "area": area.id, "pessoa": canon }),
        desafio_id.as_deref(),
    )
    .await?;

    // Todas as chaves da pessoa saem numa transação só (`BEGIN IMMEDIATE` do C3).
    let agora = agora_ms();
    let tirar = chaves_para_tirar(&svc, &alvo_membro);
    let gravados = m
        .nucleo
        .c3
        .substituir_membros_area_cas(&SubstituirMembrosArea {
            area_id: &area.id,
            etag_esperada: etag_base.map(|_| etag_lida.as_str()),
            definir: &[],
            tirar: &tirar,
            adicionado_por: &m.ator.pessoa,
            agora_s: agora.div_euclid(1000),
        })
        .await
        .map_err(erro_c3)?;
    concluir_membros(&m, &svc, &area.id, &antes, gravados, agora).await
}

/// Depois do `COMMIT` dos membros: cache, cascatas (`≤ 2 s`), aviso e resposta. Nada aqui
/// devolve erro: o efeito já está gravado, então a resposta é `200` com a lista e a `etag` lidas
/// na transação, e o que falhar depois fica registrado (como as etapas de
/// `areas::cascata_membros_area`, que viram `pendencias` sem desfazer nada). O ajudante
/// (`area_aplicar_acessos`) segue pendência fixa: o `servico` não tem cliente dele.
async fn concluir_membros(
    m: &Mutacao<'_>,
    svc: &areas::ServicoAreas,
    area: &str,
    antes: &[MembroArea],
    gravados: MembrosAreaGravados,
    agora_ms: i64,
) -> Result<Response, ErroApi> {
    if let Err(e) = svc.recarregar_cache().await {
        util::registrar(&format!(
            "membros da área {area} gravados; recarga do cache falhou ({})",
            e.status
        ));
    }
    let membros: Vec<MembroArea> = gravados
        .membros
        .into_iter()
        .map(|(pessoa, papel_area, adicionado_em)| MembroArea {
            pessoa,
            papel_area,
            adicionado_em,
        })
        .collect();
    let depois: Vec<(String, String)> = membros
        .iter()
        .map(|mb| (mb.pessoa.clone(), mb.papel_area.clone()))
        .collect();
    let mudanca = diferenca_membros(svc, antes, &depois);
    let cascata = cascata_membros_area(m.srv, area, &mudanca, agora_ms).await;
    m.srv.avisar(
        "area.alterada",
        json!({ "area": area, "acao": "membros" }),
        Publico::Area {
            area: area.to_owned(),
            pessoa: None,
        },
    );
    Ok(m.concluir(json!({
        "ok": true,
        "area": area,
        "etag_membros": gravados.etag,
        "membros": membros,
        "cascata": cascata,
        "ajudante": "pendente",
    })))
}

// ------------------------------------------------------------ backup

const EXECUCOES_BACKUP_NA_TELA: i64 = 30;
/// `horario_cron` quando o `PUT` não traz um e não há configuração anterior (`049`).
const HORARIO_BACKUP_PADRAO: &str = "0 4 * * *";

/// Backups em curso neste processo. Linha `rodando` no banco que não está aqui é resto de um
/// processo que caiu no meio: vira `falhou` antes do próximo começar.
fn backups_em_curso() -> &'static std::sync::Mutex<HashSet<String>> {
    static EM_CURSO: std::sync::OnceLock<std::sync::Mutex<HashSet<String>>> =
        std::sync::OnceLock::new();
    EM_CURSO.get_or_init(|| std::sync::Mutex::new(HashSet::new()))
}

fn marcar_em_curso(id: &str, ligado: bool) {
    let mut g = backups_em_curso()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if ligado {
        g.insert(id.to_owned());
    } else {
        g.remove(id);
    }
}

fn em_curso_aqui(id: &str) -> bool {
    backups_em_curso()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(id)
}

/// Linha de `backup_config` que o executor usa (credenciais ainda cifradas).
struct ConfigBackupLida {
    habilitado: bool,
    endpoint_url: String,
    bucket: String,
    prefixo: String,
    credenciais_enc: Option<String>,
    politica: PoliticaRetencaoBackup,
    horario_cron: String,
    atualizado_em: i64,
}

async fn ler_config_backup(nucleo: &NucleoDominio) -> Result<Option<ConfigBackupLida>, String> {
    let linha = sqlx::query(
        "SELECT habilitado, endpoint_url, bucket, prefixo, credenciais_enc, retencao_diarios, \
                retencao_semanais, retencao_mensais, horario_cron, atualizado_em \
           FROM backup_config WHERE id = 1",
    )
    .fetch_optional(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| format!("ler backup_config: {e}"))?;
    let Some(r) = linha else {
        return Ok(None);
    };
    let e = |e: sqlx::Error| format!("ler backup_config: {e}");
    let u32_de = |v: i64| u32::try_from(v).unwrap_or(0);
    Ok(Some(ConfigBackupLida {
        habilitado: r.try_get::<i64, _>("habilitado").map_err(e)? == 1,
        endpoint_url: r.try_get("endpoint_url").map_err(e)?,
        bucket: r.try_get("bucket").map_err(e)?,
        prefixo: r.try_get("prefixo").map_err(e)?,
        credenciais_enc: r.try_get("credenciais_enc").map_err(e)?,
        politica: PoliticaRetencaoBackup {
            retencao_diarios: u32_de(r.try_get("retencao_diarios").map_err(e)?),
            retencao_semanais: u32_de(r.try_get("retencao_semanais").map_err(e)?),
            retencao_mensais: u32_de(r.try_get("retencao_mensais").map_err(e)?),
        },
        horario_cron: r.try_get("horario_cron").map_err(e)?,
        atualizado_em: r.try_get("atualizado_em").map_err(e)?,
    }))
}

#[derive(Deserialize)]
struct CredenciaisCifradas {
    access_key_id: String,
    secret_access_key: String,
}

/// Monta o destino R2 da configuração gravada, abrindo as credenciais no cofre.
fn destino_da_config(
    nucleo: &NucleoDominio,
    cfg: &ConfigBackupLida,
    transporte: TransporteR2,
) -> Result<DestinoR2, ErroApi> {
    let enc = cfg.credenciais_enc.as_deref().unwrap_or_default();
    let aberto = zeroize::Zeroizing::new(
        nucleo
            .cofre
            .abrir_no_escopo(&escopo_cofre_backup_r2(), enc)
            .ok_or_else(|| {
                ErroApi::novo(
                    503,
                    "backup.cofre_indisponivel",
                    "As credenciais do backup não abrem com a chave do cofre desta instalação.",
                    false,
                )
            })?,
    );
    let mut c: CredenciaisCifradas = serde_json::from_str(&aberto)
        .map_err(|_| ErroApi::interno("credenciais do backup em formato desconhecido"))?;
    let cred = CredenciaisR2 {
        access_key_id: zeroize::Zeroizing::new(std::mem::take(&mut c.access_key_id)),
        secret_access_key: zeroize::Zeroizing::new(std::mem::take(&mut c.secret_access_key)),
    };
    let cliente = ClienteS3::novo(&cfg.endpoint_url, &cfg.bucket, cred, transporte);
    Ok(DestinoR2::novo(cliente, &cfg.prefixo))
}

fn nao_configurado() -> ErroApi {
    ErroApi::novo(
        409,
        "backup.nao_configurado",
        "O backup ainda não foi configurado (PUT /api/v1/config/backup).",
        false,
    )
}

fn erro_curto(e: &str) -> String {
    e.chars().take(480).collect()
}

/// Reserva a execução (uma por vez) e põe o backup para rodar em segundo plano. Devolve o
/// `backup_id`. `409 backup.em_andamento` se já houver um rodando.
pub(crate) async fn disparar_backup(
    nucleo: &Arc<NucleoDominio>,
    tipo: &'static str,
    iniciado_por: &str,
    transporte: TransporteR2,
) -> Result<String, ErroApi> {
    let cfg = ler_config_backup(nucleo)
        .await
        .map_err(|e| ErroApi::interno(&e))?
        .filter(|c| c.habilitado)
        .ok_or_else(nao_configurado)?;
    let chave =
        ler_chave_mestra_arquivo(&caminho_chave_mestra(&nucleo.pasta_dados)).map_err(|_| {
            ErroApi::novo(
                409,
                "backup.chave_mestra_ausente",
                "A chave de backup desta instalação não está na pasta de dados.",
                false,
            )
        })?;
    let destino = destino_da_config(nucleo, &cfg, transporte)?;
    let pool = nucleo.c3.pool_nucleo().clone();
    let agora = crate::util::agora_unix();

    // Restos de um processo que caiu no meio.
    let rodando: Vec<String> =
        sqlx::query_scalar("SELECT backup_id FROM backup_execucoes WHERE estado = 'rodando'")
            .fetch_all(&pool)
            .await
            .map_err(|e| ErroApi::interno(&format!("ler backup_execucoes: {e}")))?;
    for id in rodando.iter().filter(|id| !em_curso_aqui(id)) {
        sqlx::query(
            "UPDATE backup_execucoes SET estado = 'falhou', concluido_em = ?1, \
                    erro_sanitizado = 'interrompido: o serviço parou no meio do backup' \
              WHERE backup_id = ?2 AND estado = 'rodando'",
        )
        .bind(agora)
        .bind(id)
        .execute(&pool)
        .await
        .map_err(|e| ErroApi::interno(&format!("fechar backup interrompido: {e}")))?;
    }

    let backup_id = novo_backup_id(agora).map_err(|e| ErroApi::interno(&e))?;
    marcar_em_curso(&backup_id, true);
    let reservado = sqlx::query(
        "INSERT INTO backup_execucoes (backup_id, tipo, estado, iniciado_por, iniciado_em) \
         SELECT ?1, ?2, 'rodando', ?3, ?4 \
          WHERE NOT EXISTS (SELECT 1 FROM backup_execucoes WHERE estado = 'rodando')",
    )
    .bind(&backup_id)
    .bind(tipo)
    .bind(iniciado_por)
    .bind(agora)
    .execute(&pool)
    .await;
    match reservado {
        Ok(r) if r.rows_affected() == 1 => {}
        Ok(_) => {
            marcar_em_curso(&backup_id, false);
            return Err(ErroApi::novo(
                409,
                "backup.em_andamento",
                "Já há um backup rodando.",
                true,
            ));
        }
        Err(e) => {
            marcar_em_curso(&backup_id, false);
            return Err(ErroApi::interno(&format!("reservar backup: {e}")));
        }
    }

    let nucleo = Arc::clone(nucleo);
    let id = backup_id.clone();
    tokio::spawn(async move {
        let inicio = std::time::Instant::now();
        let bancos = vec![
            BancoOrigem {
                nome: "nucleo.db",
                tipo: TipoArtefatoBackup::BancoNucleo,
                pool: nucleo.bancos.nucleo.pool.clone(),
            },
            BancoOrigem {
                nome: "eventos.db",
                tipo: TipoArtefatoBackup::BancoEventos,
                pool: nucleo.bancos.eventos.pool.clone(),
            },
        ];
        let raiz = nucleo.pasta_dados.join(PASTA_STAGING);
        let pedido = PedidoBackup {
            backup_id: &id,
            criado_em_s: agora,
            bancos: &bancos,
            raiz_staging: &raiz,
            chave: &chave,
            versao_nucleo: env!("CARGO_PKG_VERSION"),
            politica: cfg.politica,
        };
        let r = executar_backup(&destino, &pedido).await;
        let duracao_ms = u64::try_from(inicio.elapsed().as_millis()).unwrap_or(u64::MAX);
        let conclusao = match &r {
            Ok(res) => {
                if let Some(aviso) = &res.aviso_retencao {
                    crate::util::registrar(&format!(
                        "backup {id}: enviado e conferido, mas a retenção falhou: {}",
                        erro_curto(aviso)
                    ));
                }
                ConclusaoExecucaoBackup {
                    backup_id: id.clone(),
                    estado: "ok".to_owned(),
                    manifesto_sha256: Some(res.manifesto_sha256.clone()),
                    manifesto_hmac: Some(res.manifesto_hmac.clone()),
                    tamanho_cifrado_bytes: Some(res.tamanho_cifrado_bytes),
                    bancos_qtd: res.bancos_qtd,
                    duracao_ms,
                    erro_sanitizado: None,
                    concluido_em: crate::util::agora_unix(),
                }
            }
            Err(e) => {
                crate::util::registrar(&format!("backup {id} falhou: {}", erro_curto(e)));
                ConclusaoExecucaoBackup {
                    backup_id: id.clone(),
                    estado: "falhou".to_owned(),
                    manifesto_sha256: None,
                    manifesto_hmac: None,
                    tamanho_cifrado_bytes: None,
                    bancos_qtd: 0,
                    duracao_ms,
                    erro_sanitizado: Some(erro_curto(e)),
                    concluido_em: crate::util::agora_unix(),
                }
            }
        };
        if let Err(e) = nucleo.c3.concluir_execucao_backup(&conclusao).await {
            crate::util::registrar(&format!("backup {id}: registrar conclusão: {}", e.mensagem));
        }
        marcar_em_curso(&id, false);
    });
    Ok(backup_id)
}

/// Hora de um backup agendado? `ultimo_ms` é o início do último automático (ou, sem nenhum, a
/// última gravação da configuração): devido quando a próxima casa do cron depois dele já passou.
/// Depois de uma parada longa, roda uma vez só (não recupera cada horário perdido).
pub fn backup_agendado_devido(horario_cron: &str, ultimo_ms: i64, agora_ms: i64) -> bool {
    nucleo_fundacao::cron::proxima_execucao_cron(
        horario_cron,
        nucleo_fundacao::cron::FusoCron::Utc,
        ultimo_ms,
    )
    .is_some_and(|proxima| proxima <= agora_ms)
}

async fn talvez_backup_agendado(
    nucleo: &Arc<NucleoDominio>,
    agora_ms: i64,
) -> Result<bool, String> {
    let Some(cfg) = ler_config_backup(nucleo).await? else {
        return Ok(false);
    };
    // Sem a chave mestra não há o que fazer: o `GET` mostra `chave_mestra_presente: false`, e o
    // laço não repete o mesmo erro no registro a cada volta.
    if !cfg.habilitado || !caminho_chave_mestra(&nucleo.pasta_dados).is_file() {
        return Ok(false);
    }
    let ultimo: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(iniciado_em) FROM backup_execucoes WHERE tipo = 'automatico'",
    )
    .fetch_one(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| format!("ler backup_execucoes: {e}"))?;
    let base_s = ultimo.unwrap_or(cfg.atualizado_em);
    if !backup_agendado_devido(&cfg.horario_cron, base_s.saturating_mul(1000), agora_ms) {
        return Ok(false);
    }
    match disparar_backup(nucleo, "automatico", "agendador", TransporteR2::sistema()).await {
        Ok(_) => Ok(true),
        Err(e) if e.status == 409 && e.codigo == "backup.em_andamento" => Ok(false),
        Err(e) => Err(e.mensagem),
    }
}

async fn obter_backup(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(obter_backup_interno(&srv, &ident).await)
}

async fn obter_backup_interno(srv: &Srv, ident: &Identidade) -> Result<Response, ErroApi> {
    let (_ator, nucleo) = exigir_admin_pessoa(srv, ident)?;
    let cfg = nucleo
        .c3
        .obter_config_backup_r2_publica()
        .await
        .map_err(erro_c3)?;
    let lida = ler_config_backup(nucleo)
        .await
        .map_err(|e| ErroApi::interno(&e))?;
    let linhas = sqlx::query(
        "SELECT backup_id, tipo, estado, manifesto_sha256, tamanho_cifrado_bytes, bancos_qtd, \
                duracao_ms, iniciado_por, iniciado_em, concluido_em, erro_sanitizado \
           FROM backup_execucoes \
          ORDER BY iniciado_em DESC, backup_id DESC \
          LIMIT ?1",
    )
    .bind(EXECUCOES_BACKUP_NA_TELA)
    .fetch_all(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar backup_execucoes: {e}")))?;
    let mut execucoes = Vec::with_capacity(linhas.len());
    for r in &linhas {
        execucoes.push(execucao_backup_json(r)?);
    }
    let rodando = execucoes.iter().any(|e| e["estado"] == "rodando");
    let habilitado = lida.as_ref().is_some_and(|c| c.habilitado);
    let chave_presente = caminho_chave_mestra(&nucleo.pasta_dados).is_file();
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "ok": true,
            "configurado": cfg.is_some(),
            "config": cfg,
            "horario_cron": lida.as_ref().map(|c| c.horario_cron.clone()),
            "agendado": srv.cfg.cadernos.c3_admin.backup_agendado && habilitado && chave_presente,
            "chave_mestra_presente": chave_presente,
            "em_andamento": rodando,
            "ultima_execucao": execucoes.first().cloned(),
            "execucoes": execucoes,
        })),
    )
        .into_response())
}

fn execucao_backup_json(r: &sqlx::sqlite::SqliteRow) -> Result<Value, ErroApi> {
    let erro = |e: sqlx::Error| ErroApi::interno(&format!("ler backup_execucoes: {e}"));
    Ok(json!({
        "backup_id": r.try_get::<String, _>("backup_id").map_err(erro)?,
        "tipo": r.try_get::<String, _>("tipo").map_err(erro)?,
        "estado": r.try_get::<String, _>("estado").map_err(erro)?,
        "manifesto_sha256": r.try_get::<Option<String>, _>("manifesto_sha256").map_err(erro)?,
        "tamanho_cifrado_bytes": r.try_get::<Option<i64>, _>("tamanho_cifrado_bytes").map_err(erro)?,
        "bancos_qtd": r.try_get::<i64, _>("bancos_qtd").map_err(erro)?,
        "duracao_ms": r.try_get::<Option<i64>, _>("duracao_ms").map_err(erro)?,
        "iniciado_por": r.try_get::<String, _>("iniciado_por").map_err(erro)?,
        "iniciado_em": r.try_get::<i64, _>("iniciado_em").map_err(erro)?,
        "concluido_em": r.try_get::<Option<i64>, _>("concluido_em").map_err(erro)?,
        "erro_sanitizado": r.try_get::<Option<String>, _>("erro_sanitizado").map_err(erro)?,
    }))
}

/// Entrada de `PUT /api/v1/config/backup`; as credenciais não saem daqui (nem em erro: `tipado`
/// não ecoa o corpo).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConfigBackup {
    endpoint_url: String,
    bucket: String,
    bucket_privado: bool,
    #[serde(default)]
    prefixo: Option<String>,
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    retencao: Option<PoliticaRetencaoBackup>,
    /// Cron de 5 campos em UTC do backup agendado (padrão: o gravado, ou `0 4 * * *`).
    #[serde(default)]
    horario_cron: Option<String>,
}

/// Sonda pré-persistência (`C3-36.2`): listar o prefixo, gravar um objeto-sonda, lê-lo de volta
/// igual e apagá-lo. Qualquer falha: `502 backup.sonda_r2_falhou`, nada é gravado.
async fn sondar_r2(destino: &DestinoR2) -> Result<(), String> {
    destino.cliente.listar(&destino.prefixo, Some(1)).await?;
    let conteudo: [u8; 32] = {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|_| "aleatório do sistema indisponível".to_owned())?;
        b
    };
    let sufixo: String = conteudo[..6].iter().map(|x| format!("{x:02x}")).collect();
    let chave = format!("{}.sonda-{sufixo}", destino.prefixo);
    destino.cliente.put(&chave, &conteudo).await?;
    let lido = destino.cliente.get(&chave, 4096).await;
    let apagado = destino.cliente.delete(&chave).await;
    match lido? {
        Some(b) if b == conteudo => {}
        _ => return Err("o objeto-sonda não voltou igual".to_owned()),
    }
    apagado
}

async fn configurar_backup(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(configurar_backup_interno(&srv, &ident, &cred, &cab, &corpo).await)
}

const AVISO_CHAVE_MESTRA: &str = "Guarde esta chave fora deste servidor: ela aparece só agora e, sem ela, nenhum \
backup pode ser restaurado.";
const TTL_CHAVE_MESTRA_IDEMPOTENCIA_S: i64 = 86_400;
const MAX_CHAVES_MESTRA_CACHE: usize = 64;

#[derive(Clone, Hash, PartialEq, Eq)]
struct ChaveMestraIdem {
    pasta_dados: std::path::PathBuf,
    pessoa: String,
    metodo: &'static str,
    rota: String,
    chave: String,
    corpo_sha256: String,
}

struct EntradaChaveMestraIdem {
    chave_mestra: zeroize::Zeroizing<String>,
    expira_em: i64,
}

fn cache_chaves_mestra_idempotencia()
-> &'static std::sync::Mutex<HashMap<ChaveMestraIdem, EntradaChaveMestraIdem>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<HashMap<ChaveMestraIdem, EntradaChaveMestraIdem>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn guardar_chave_mestra_idempotencia(
    chave_idem: ChaveMestraIdem,
    chave_mestra: zeroize::Zeroizing<String>,
    agora_s: i64,
) {
    let mut g = cache_chaves_mestra_idempotencia()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    g.retain(|_, v| v.expira_em > agora_s);
    if g.len() >= MAX_CHAVES_MESTRA_CACHE {
        g.clear();
    }
    g.insert(
        chave_idem,
        EntradaChaveMestraIdem {
            chave_mestra,
            expira_em: agora_s.saturating_add(TTL_CHAVE_MESTRA_IDEMPOTENCIA_S),
        },
    );
}

fn recuperar_chave_mestra_idempotencia(
    chave_idem: &ChaveMestraIdem,
    agora_s: i64,
) -> Option<zeroize::Zeroizing<String>> {
    let mut g = cache_chaves_mestra_idempotencia()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    g.retain(|_, v| v.expira_em > agora_s);
    g.get(chave_idem).map(|e| e.chave_mestra.clone())
}

fn resolver_prefixo_backup(pedido: Option<&str>, anterior: Option<&str>) -> String {
    pedido
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|| anterior.map_or_else(|| "nucleo/".to_owned(), str::to_owned))
}

async fn configurar_backup_interno(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let rota = "/api/v1/config/backup".to_owned();
    let m = match preparar_mutacao_raw(srv, ident, cab, "PUT", rota.clone(), corpo)? {
        PreparoRaw::Repetido(mut rep) => {
            let chave_idem = ChaveMestraIdem {
                pasta_dados: rep.pasta_dados.clone(),
                pessoa: rep.ator_pessoa.clone(),
                metodo: "PUT",
                rota: rota.clone(),
                chave: rep.chave.clone(),
                corpo_sha256: rep.corpo_sha256.clone(),
            };
            if let Some(t) =
                recuperar_chave_mestra_idempotencia(&chave_idem, crate::util::agora_unix())
            {
                rep.corpo["chave_backup_mestra"] = Value::String(t.as_str().to_owned());
                rep.corpo["aviso"] = Value::String(AVISO_CHAVE_MESTRA.to_owned());
            }
            return Ok((rep.status, axum::Json(rep.corpo)).into_response());
        }
        PreparoRaw::Seguir(m) => m,
    };
    let (desafio_id, mapa) = objeto_corpo(corpo)?;
    let pedido: CorpoConfigBackup = tipado(&mapa)?;
    let endpoint = validar_endpoint_r2_ssrf(&pedido.endpoint_url).map_err(erro_c3)?;
    if !pedido.bucket_privado {
        return Err(invalido(
            "backup.bucket_publico_proibido",
            "Backup R2 exige bucket estritamente privado.",
        ));
    }
    if pedido.bucket.trim().is_empty()
        || pedido.access_key_id.trim().is_empty()
        || pedido.secret_access_key.trim().is_empty()
    {
        return Err(invalido(
            "backup.credenciais_ausentes",
            "Informe bucket, access_key_id e secret_access_key.",
        ));
    }
    if let Some(r) = &pedido.retencao {
        r.validar().map_err(erro_c3)?;
    }
    let anterior = ler_config_backup(m.nucleo)
        .await
        .map_err(|e| ErroApi::interno(&e))?;
    let horario = match pedido.horario_cron.as_deref().map(str::trim) {
        Some(h) if nucleo_fundacao::cron::cron_valido(h) => h.to_owned(),
        Some(_) => {
            return Err(invalido(
                "backup.horario_invalido",
                "horario_cron tem de ser um cron de 5 campos (UTC).",
            ));
        }
        None => anterior.as_ref().map_or_else(
            || HORARIO_BACKUP_PADRAO.to_owned(),
            |c| c.horario_cron.clone(),
        ),
    };
    let prefixo = resolver_prefixo_backup(
        pedido.prefixo.as_deref(),
        anterior.as_ref().map(|c| c.prefixo.as_str()),
    );

    // O alvo da prova leva só o que não é segredo.
    let _prova = consumir_nivel3(
        srv,
        m.nucleo,
        &m.ator,
        cred,
        "backup.configurar",
        &json!({
            "endpoint_url": endpoint,
            "bucket": pedido.bucket.trim(),
            "prefixo": pedido.prefixo.as_deref().map(str::trim),
            "retencao": pedido.retencao,
            "horario_cron": pedido.horario_cron.as_deref().map(str::trim),
        }),
        desafio_id.as_deref(),
    )
    .await?;

    let entrada = ConfigBackupR2Entrada {
        endpoint_url: endpoint.clone(),
        bucket: pedido.bucket.trim().to_owned(),
        bucket_privado: true,
        prefixo: prefixo.clone(),
        access_key_id: SegredoTexto::novo(pedido.access_key_id.trim()),
        secret_access_key: SegredoTexto::novo(pedido.secret_access_key.trim()),
        retencao: pedido.retencao.unwrap_or_default(),
    };
    let cliente = ClienteS3::novo(
        &endpoint,
        entrada.bucket.as_str(),
        CredenciaisR2 {
            access_key_id: zeroize::Zeroizing::new(entrada.access_key_id.expor().to_owned()),
            secret_access_key: zeroize::Zeroizing::new(
                entrada.secret_access_key.expor().to_owned(),
            ),
        },
        TransporteR2::sistema(),
    );
    let destino = DestinoR2::novo(cliente, &prefixo);
    if let Err(e) = sondar_r2(&destino).await {
        return Err(ErroApi::novo(
            502,
            "backup.sonda_r2_falhou",
            &format!(
                "O teste no bucket falhou, nada foi gravado: {}",
                erro_curto(&e)
            ),
            true,
        ));
    }
    let publica = m
        .nucleo
        .c3
        .salvar_config_backup_r2(
            &m.nucleo.cofre,
            &entrada,
            true,
            &horario,
            crate::util::agora_unix(),
        )
        .await
        .map_err(erro_c3)?;

    // C3-35.1: chave mestra gerada na ativação, mostrada uma vez só.
    let caminho = caminho_chave_mestra(&m.nucleo.pasta_dados);
    let mut chave_nova: Option<zeroize::Zeroizing<String>> = None;
    if !caminho.is_file() {
        let (_chave, texto) = gerar_chave_mestra().map_err(|e| ErroApi::interno(&e))?;
        if gravar_chave_mestra_nova(&caminho, &texto).map_err(|e| ErroApi::interno(&e))? {
            chave_nova = Some(texto);
        }
    }
    let base = json!({
        "ok": true,
        "config": publica,
        "horario_cron": horario,
        "chave_backup_mestra_gerada": chave_nova.is_some(),
    });
    // A chave mestra nunca vai para o banco (`idempotencia_http` guarda apenas a base), mas
    // fica em `Zeroizing<String>` na memória ligada à chave de idempotência para o replay (BF-07).
    let agora_s = crate::util::agora_unix();
    comandos::salvar_idempotencia_http(
        m.srv,
        &m.ator.pessoa,
        m.metodo,
        &m.rota,
        &m.chave,
        &m.corpo_sha256,
        200,
        &base.to_string(),
    );
    let mut resposta = base;
    if let Some(t) = chave_nova {
        guardar_chave_mestra_idempotencia(
            ChaveMestraIdem {
                pasta_dados: m.nucleo.pasta_dados.clone(),
                pessoa: m.ator.pessoa.clone(),
                metodo: m.metodo,
                rota: m.rota.clone(),
                chave: m.chave.clone(),
                corpo_sha256: m.corpo_sha256.clone(),
            },
            t.clone(),
            agora_s,
        );
        resposta["chave_backup_mestra"] = Value::String(t.as_str().to_owned());
        resposta["aviso"] = Value::String(AVISO_CHAVE_MESTRA.to_owned());
    }
    Ok((StatusCode::OK, axum::Json(resposta)).into_response())
}

async fn backup_agora(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(backup_agora_interno(&srv, &ident, &cred, &cab, &corpo).await)
}

async fn backup_agora_interno(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let rota = "/api/v1/config/backup/agora".to_owned();
    let m = match preparar_mutacao(srv, ident, cab, "POST", rota, corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    let (desafio_id, mapa) = objeto_corpo(corpo)?;
    if !mapa.is_empty() {
        return Err(invalido(
            "contrato.campo_invalido",
            "Esta rota só aceita desafio_id no corpo.",
        ));
    }
    let _prova = consumir_nivel3(
        srv,
        m.nucleo,
        &m.ator,
        cred,
        "backup.agora",
        &json!({}),
        desafio_id.as_deref(),
    )
    .await?;

    let backup_id =
        disparar_backup(m.nucleo, "manual", &m.ator.pessoa, TransporteR2::sistema()).await?;
    let resposta = json!({ "ok": true, "backup_id": backup_id, "estado": "rodando" });
    comandos::salvar_idempotencia_http(
        m.srv,
        &m.ator.pessoa,
        m.metodo,
        &m.rota,
        &m.chave,
        &m.corpo_sha256,
        202,
        &resposta.to_string(),
    );
    Ok((StatusCode::ACCEPTED, axum::Json(resposta)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRestaurar {
    backup_id: String,
    chave_backup: String,
    confirmar_substituicao: bool,
}

async fn backup_restaurar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(backup_restaurar_interno(&srv, &ident, &cred, &cab, &corpo).await)
}

async fn backup_restaurar_interno(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let rota = "/api/v1/config/backup/restaurar".to_owned();
    let m = match preparar_mutacao(srv, ident, cab, "POST", rota, corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    let (desafio_id, mapa) = objeto_corpo(corpo)?;
    let pedido: CorpoRestaurar = tipado(&mapa)?;
    validar_backup_id(pedido.backup_id.trim()).map_err(erro_c3)?;
    if pedido.chave_backup.trim().is_empty() {
        return Err(invalido(
            "backup.chave_ausente",
            "Informe a chave de backup.",
        ));
    }
    if !pedido.confirmar_substituicao {
        return Err(invalido(
            "backup.confirmacao_ausente",
            "Restaurar substitui os dados atuais: confirme com confirmar_substituicao = true.",
        ));
    }

    // Z6: sem efeito escrito (501 logo abaixo): só as travas, sem pedir nem queimar a prova. A chave de backup nunca
    // entra no alvo.
    travas_sem_efeito(
        m.nucleo,
        &m.ator,
        cred,
        "backup.restaurar",
        &json!({ "backup_id": pedido.backup_id.trim(), "confirmar_substituicao": true }),
        desafio_id.as_deref(),
    )
    .await?;

    // C3-37: baixar do R2, decifrar, trocar os bancos e religar o serviço. Fora de rota na I-2c.
    Err(nao_ligado_parcial(
        "Restaurar pede baixar do R2, trocar os bancos e religar o serviço: ainda não ligado.",
    ))
}

// ------------------------------------------------------------ ajudante

fn ajudante_nao_ligado() -> ErroApi {
    nao_ligado_parcial(
        "Ações do ajudante pela API ainda não ligadas (a fatia C0 só consulta o estado).",
    )
}

async fn ajudante_estado(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(ajudante_estado_interno(&srv, &ident).await)
}

/// `GET /api/v1/config/ajudante/estado`: `200` com `ligado` e `motivo` (C0).
async fn ajudante_estado_interno(srv: &Srv, ident: &Identidade) -> Result<Response, ErroApi> {
    use crate::ajudante_cliente::{ClienteAjudante, ErroClienteAjudante};
    exigir_admin_pessoa(srv, ident)?;
    let consulta = match ClienteAjudante::de_config(&srv.cfg.cadernos.c3_admin.ajudante) {
        None => Err(ErroClienteAjudante::NaoLigado),
        Some(c) => c.consultar_estado().await,
    };
    let corpo = match consulta {
        Ok(e) => {
            let operacoes: Vec<Value> = e
                .operacoes
                .iter()
                .map(|o| json!({ "verbo": o.verbo, "modos": o.modos }))
                .collect();
            json!({
                "ok": true,
                "ligado": true,
                "motivo": Value::Null,
                "versao": e.versao,
                "protocolo": nucleo_equipe::c3::ajudante::VERSAO_PROTOCOLO_AJUDANTE,
                "operacoes": operacoes,
            })
        }
        Err(e) => json!({
            "ok": true,
            "ligado": false,
            "motivo": e.motivo(),
            "versao": Value::Null,
            "protocolo": Value::Null,
            "operacoes": [],
        }),
    };
    let mut r = (StatusCode::OK, axum::Json(corpo)).into_response();
    r.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(r)
}

const OPERACOES_PAGINA_PADRAO: i64 = 50;
const OPERACOES_PAGINA_MAX: i64 = 200;

/// Cursor `"<criado_em>.<id_operacao>"` da última linha da página anterior.
fn parsear_cursor_operacoes(c: &str) -> Result<(i64, String), ErroApi> {
    let erro = || invalido("contrato.campo_invalido", "cursor inválido.");
    let (em, id) = c.split_once('.').ok_or_else(erro)?;
    let em: i64 = em.parse().map_err(|_| erro())?;
    if !(16..=128).contains(&id.len()) || id.chars().any(char::is_control) {
        return Err(erro());
    }
    Ok((em, id.to_owned()))
}

async fn ajudante_operacoes(
    State(srv): State<Arc<Srv>>,
    Query(q): Query<HashMap<String, String>>,
    Extension(ident): Extension<Identidade>,
) -> Response {
    responder(ajudante_operacoes_interno(&srv, &q, &ident).await)
}

async fn ajudante_operacoes_interno(
    srv: &Srv,
    q: &HashMap<String, String>,
    ident: &Identidade,
) -> Result<Response, ErroApi> {
    let (_ator, nucleo) = exigir_admin_pessoa(srv, ident)?;
    let limite = match q.get("limite") {
        None => OPERACOES_PAGINA_PADRAO,
        Some(v) => v
            .parse::<i64>()
            .ok()
            .filter(|n| (1..=OPERACOES_PAGINA_MAX).contains(n))
            .ok_or_else(|| {
                invalido(
                    "contrato.campo_invalido",
                    "limite deve estar entre 1 e 200.",
                )
            })?,
    };
    let cursor = q
        .get("cursor")
        .filter(|c| !c.is_empty())
        .map(|c| parsear_cursor_operacoes(c.as_str()))
        .transpose()?;
    let (antes_em, antes_id) = match cursor {
        Some((em, id)) => (Some(em), id),
        None => (None, String::new()),
    };
    // Uma a mais para saber se há próxima página.
    let linhas = sqlx::query(
        "SELECT id_operacao, origem_autorizacao, acao, solicitante_pessoa, alvo, estado, \
                codigo_erro, resumo_sanitizado, duracao_ms, criado_em, concluido_em \
           FROM ajudante_operacoes \
          WHERE ?1 IS NULL OR criado_em < ?1 OR (criado_em = ?1 AND id_operacao < ?2) \
          ORDER BY criado_em DESC, id_operacao DESC \
          LIMIT ?3",
    )
    .bind(antes_em)
    .bind(&antes_id)
    .bind(limite + 1)
    .fetch_all(nucleo.c3.pool_nucleo())
    .await
    .map_err(|e| ErroApi::interno(&format!("listar ajudante_operacoes: {e}")))?;
    let tem_mais = i64::try_from(linhas.len()).unwrap_or(i64::MAX) > limite;
    let mut itens = Vec::with_capacity(linhas.len());
    for r in linhas.iter().take(usize::try_from(limite).unwrap_or(0)) {
        itens.push(operacao_ajudante_json(r)?);
    }
    let proximo = if tem_mais {
        itens.last().and_then(|u| {
            let em = u["criado_em"].as_i64()?;
            let id = u["id_operacao"].as_str()?;
            Some(format!("{em}.{id}"))
        })
    } else {
        None
    };
    Ok((
        StatusCode::OK,
        axum::Json(json!({ "ok": true, "itens": itens, "proximo_cursor": proximo })),
    )
        .into_response())
}

fn operacao_ajudante_json(r: &sqlx::sqlite::SqliteRow) -> Result<Value, ErroApi> {
    let erro = |e: sqlx::Error| ErroApi::interno(&format!("ler ajudante_operacoes: {e}"));
    Ok(json!({
        "id_operacao": r.try_get::<String, _>("id_operacao").map_err(erro)?,
        "origem_autorizacao": r.try_get::<String, _>("origem_autorizacao").map_err(erro)?,
        "acao": r.try_get::<String, _>("acao").map_err(erro)?,
        "solicitante_pessoa": r.try_get::<Option<String>, _>("solicitante_pessoa").map_err(erro)?,
        "alvo": r.try_get::<String, _>("alvo").map_err(erro)?,
        "estado": r.try_get::<String, _>("estado").map_err(erro)?,
        "codigo_erro": r.try_get::<Option<String>, _>("codigo_erro").map_err(erro)?,
        "resumo": r.try_get::<String, _>("resumo_sanitizado").map_err(erro)?,
        "duracao_ms": r.try_get::<Option<i64>, _>("duracao_ms").map_err(erro)?,
        "criado_em": r.try_get::<i64, _>("criado_em").map_err(erro)?,
        "concluido_em": r.try_get::<Option<i64>, _>("concluido_em").map_err(erro)?,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPacotes {
    pacotes: Vec<String>,
}

/// Forma do nome de pacote (`C3-29.3.6`); a allowlist é do ajudante (`ajudante.toml`), não daqui.
fn validar_nomes_pacotes(pacotes: &[String]) -> Result<(), ErroApi> {
    if pacotes.is_empty() || pacotes.len() > 20 {
        return Err(invalido(
            "ajudante.pacotes_quantidade_invalida",
            "Informe entre 1 e 20 pacotes.",
        ));
    }
    for p in pacotes {
        let b = p.as_bytes();
        let ok = (2..=64).contains(&b.len())
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && b[1..].iter().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'+' | b'-')
            });
        if !ok {
            return Err(invalido(
                "ajudante.pacote_invalido",
                "Nome de pacote inválido.",
            ));
        }
    }
    Ok(())
}

async fn ajudante_pacotes(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(ajudante_pacotes_interno(&srv, &ident, &cred, &cab, &corpo).await)
}

async fn ajudante_pacotes_interno(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let rota = "/api/v1/config/ajudante/pacotes".to_owned();
    let m = match preparar_mutacao(srv, ident, cab, "POST", rota, corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    let (desafio_id, mapa) = objeto_corpo(corpo)?;
    let pedido: CorpoPacotes = tipado(&mapa)?;
    validar_nomes_pacotes(&pedido.pacotes)?;

    // Z6: sem efeito escrito (501 logo abaixo): só as travas, sem pedir nem queimar a prova.
    travas_sem_efeito(
        m.nucleo,
        &m.ator,
        cred,
        "ajudante.pacotes",
        &Value::Object(mapa),
        desafio_id.as_deref(),
    )
    .await?;

    // `pacote_instalar_allowlist` roda no ajudante (processo com privilégio).
    Err(ajudante_nao_ligado())
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ModoIsolamentoPedido {
    Verificar,
    AplicarHidepid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoIsolamento {
    modo: ModoIsolamentoPedido,
}

async fn ajudante_isolamento(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    responder(ajudante_isolamento_interno(&srv, &ident, &cred, &cab, &corpo).await)
}

async fn ajudante_isolamento_interno(
    srv: &Srv,
    ident: &Identidade,
    cred: &Credencial,
    cab: &HeaderMap,
    corpo: &Bytes,
) -> Result<Response, ErroApi> {
    let rota = "/api/v1/config/ajudante/isolamento/conferir".to_owned();
    let m = match preparar_mutacao(srv, ident, cab, "POST", rota, corpo)? {
        Preparo::Repetido(r) => return Ok(r),
        Preparo::Seguir(m) => m,
    };
    let (desafio_id, mapa) = objeto_corpo(corpo)?;
    let pedido: CorpoIsolamento = tipado(&mapa)?;
    let modo = match pedido.modo {
        ModoIsolamentoPedido::Verificar => "verificar",
        ModoIsolamentoPedido::AplicarHidepid => "aplicar_hidepid",
    };

    if matches!(pedido.modo, ModoIsolamentoPedido::Verificar)
        && let Some(cli) =
            crate::ajudante_cliente::ClienteAjudante::de_config(&srv.cfg.cadernos.c3_admin.ajudante)
    {
        let prova = consumir_nivel3(
            srv,
            m.nucleo,
            &m.ator,
            cred,
            "ajudante.isolamento",
            &json!({ "modo": modo }),
            desafio_id.as_deref(),
        )
        .await?;

        let agora = crate::util::agora_unix();
        let id_op = crate::util::novo_id("iso").map_err(|e| ErroApi::interno(&e))?;
        let req = nucleo_equipe::c3::ajudante::RequisicaoAjudante {
            v: nucleo_equipe::c3::ajudante::VERSAO_PROTOCOLO_AJUDANTE,
            id_operacao: id_op,
            origem_autorizacao:
                nucleo_equipe::c3::ajudante::OrigemAutorizacaoAjudante::Nivel3Direto,
            convite_id: None,
            solicitante_pessoa: Some(m.ator.pessoa.clone()),
            desafio_n3_hash: Some(prova.acao_hash.clone()),
            acao: nucleo_equipe::c3::ajudante::AcaoAjudante::IsolamentoConferir {
                modo: nucleo_equipe::c3::ajudante::ModoIsolamento::Verificar,
            },
        };
        let ctx = nucleo_equipe::c3::ajudante::ContextoValidacaoAjudante {
            uid_servico_autorizado: rustix::process::getuid().as_raw(),
            allowlist_pacotes: vec![],
            apps_autorizados_pasta: vec![],
            versao_nucleo_atual: env!("CARGO_PKG_VERSION").to_owned(),
            versoes_mantidas_rollback: vec![],
            agora_s: agora,
            ultimo_warp_reinicio_em: None,
            ultimo_warp_recadastro_em: None,
            alteracao_rede_aberta_n3: false,
            bloqueios_auto_na_hora: 0,
            total_bloqueios_ativos: 0,
        };
        let resp = crate::ajudante_cliente::pedir_com_trilha(
            &cli,
            &m.nucleo.c3,
            &req,
            &ctx,
            Some(&prova.desafio_id),
            agora,
        )
        .await
        .map_err(|e| {
            use crate::ajudante_cliente::{ErroClienteAjudante, ErroPedidoAjudante};
            match e {
                ErroPedidoAjudante::Cliente(
                    ErroClienteAjudante::Ausente
                    | ErroClienteAjudante::NaoLigado
                    | ErroClienteAjudante::Prazo,
                ) => ErroApi::novo(
                    503,
                    "ajudante.indisponivel",
                    "Ajudante não conectado neste nó.",
                    true,
                ),
                ErroPedidoAjudante::Repetido => ErroApi::novo(
                    409,
                    "ajudante.repetido",
                    "Operação do ajudante repetida.",
                    false,
                ),
                _ => ErroApi::novo(
                    502,
                    "ajudante.falha",
                    "Falha ao executar conferência de isolamento no ajudante.",
                    true,
                ),
            }
        })?;
        match resp {
            nucleo_equipe::c3::ajudante_fio::RespostaAjudante::Concluida {
                dados: nucleo_equipe::c3::ajudante_fio::DadosOperacao::Isolamento(isolamento),
                duracao_ms,
                ..
            } => {
                let corpo_ok = json!({
                    "ok": true,
                    "modo": modo,
                    "duracao_ms": duracao_ms,
                    "isolamento": isolamento,
                });
                comandos::salvar_idempotencia_http(
                    m.srv,
                    &m.ator.pessoa,
                    m.metodo,
                    &m.rota,
                    &m.chave,
                    &m.corpo_sha256,
                    200,
                    &corpo_ok.to_string(),
                );
                return Ok((StatusCode::OK, axum::Json(corpo_ok)).into_response());
            }
            nucleo_equipe::c3::ajudante_fio::RespostaAjudante::NaoImplementada { .. } => {
                return Err(ErroApi::novo(
                    503,
                    "ajudante.indisponivel",
                    "Ajudante ainda não suporta esta conferência.",
                    true,
                ));
            }
            _ => {
                return Err(ErroApi::novo(
                    502,
                    "ajudante.falha",
                    "O ajudante recusou ou falhou na conferência de isolamento.",
                    true,
                ));
            }
        }
    }

    // Z6: sem efeito escrito (501 logo abaixo): só as travas, sem pedir nem queimar a prova.
    travas_sem_efeito(
        m.nucleo,
        &m.ator,
        cred,
        "ajudante.isolamento",
        &json!({ "modo": modo }),
        desafio_id.as_deref(),
    )
    .await?;

    // `isolamento_conferir` roda no ajudante (processo com privilégio).
    Err(ajudante_nao_ligado())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod testes {
    use super::*;

    #[test]
    fn bf23_resolver_prefixo_herda_anterior_quando_omitido() {
        assert_eq!(
            resolver_prefixo_backup(None, Some("equipe-a/")),
            "equipe-a/"
        );
        assert_eq!(
            resolver_prefixo_backup(Some("novo/"), Some("equipe-a/")),
            "novo/"
        );
        assert_eq!(resolver_prefixo_backup(None, None), "nucleo/");
    }

    #[test]
    fn bf07_chave_mestra_zeroizing_replay_e_expiracao() {
        let pasta = std::path::PathBuf::from("/tmp/bf07-teste");
        let segredo = zeroize::Zeroizing::new("CHAVE-MESTRA-EXEMPLO".to_owned());
        let chave = ChaveMestraIdem {
            pasta_dados: pasta,
            pessoa: "adm@exemplo.com".to_owned(),
            metodo: "PUT",
            rota: "/api/v1/config/backup".to_owned(),
            chave: "idem-1".to_owned(),
            corpo_sha256: "sha-1".to_owned(),
        };
        guardar_chave_mestra_idempotencia(chave.clone(), segredo, 1_700_000_000);
        let rec = recuperar_chave_mestra_idempotencia(&chave, 1_700_000_100)
            .expect("replay dentro do TTL devolve chave");
        assert_eq!(rec.as_str(), "CHAVE-MESTRA-EXEMPLO");

        let exp = recuperar_chave_mestra_idempotencia(&chave, 1_700_100_000);
        assert!(exp.is_none());
    }
}
