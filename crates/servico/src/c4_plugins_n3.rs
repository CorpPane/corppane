//! F4 da frente de plugins: plugins de nível 3, com processo próprio no
//! servidor. Desenho em `docs/apps-nivel3-desenho.md`; domínio em `nucleo_subir::c4::plugins`
//! (seção `processo`); banco na migração `099-plugins-processo.sql`.
//!
//! - **F4b:** instalar plugin com `processo` é só de administrador com Nível 3
//!   (`plugins.instalar_n3`), e a linha de `plugins_processo` acompanha a instalação (nasce
//!   `desligado`; versão nova desliga; plugin que deixa de ter `processo` perde a linha, e o
//!   gatilho põe a unidade publicada na fila de remoção).
//! - **F4d:** `[cadernos.c4_plugins_n3] ligado` (nasce `false`: ligar dá `409 plugin.n3_desligado`
//!   **sem chamar o ajudante**); ligar com a flag (admin + Nível 3 `plugins.ligar_n3`, credencial
//!   e `pedido.json`, `AppUnidadeGerir{publicar}` pela trilha); dreno da fila (marcador de parada,
//!   ouvinte fechado); varredura da flag na subida e a cada volta da manutenção; `app.chamar`
//!   (vista → processo, HTTP/1.1 por UDS com identidade assinada); ouvinte `nucleo.sock` por
//!   unidade (processo → núcleo, credencial + identidade) com dados chave → valor e cota.
//! - **R1:** canal sem pasta compartilhada com o `DynamicUser` (o `app.sock` é do
//!   systemd, ativação por soquete; o `nucleo.sock` fica sozinho na subpasta `canal`); intenção
//!   gravada antes do ajudante (`ligando` já conta como publicado) e `ligando` vencido vira
//!   parar + desligar + marcador na subida e na manutenção; teto de 120/min no `nucleo.sock` e
//!   cota dos dados por contador mantido pelos gatilhos (sem `sum()` nem transação longa).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{HashMap, VecDeque};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use nucleo_equipe::c3::ajudante::{
    AcaoAjudante, ContextoValidacaoAjudante, ModoAppUnidade, OrigemAutorizacaoAjudante,
    RequisicaoAjudante, VERSAO_PROTOCOLO_AJUDANTE,
};
use nucleo_equipe::c3::ajudante_fio::RespostaAjudante;
use nucleo_fundacao::Recusa;
use nucleo_subir::c4::manifesto_e_acesso::{
    DadosIdentidadeApp, PapelConta, construir_payload_identidade, emitir_identidade_assinada,
    verificar_identidade_assinada,
};
use nucleo_subir::c4::plugins::{
    ERRO_PLUGIN_N3_SO_ADMIN, ManifestoPlugin, eh_unidade_plugin_n3, unidade_plugin_n3,
};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::ajudante_cliente::{ClienteAjudante, pedir_com_trilha};
use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::i2_comum::{erro_c4, exigir_nivel3};
use crate::nucleo::NucleoDominio;
use crate::seguranca::Credencial;
use crate::{Srv, util};

/// Ação de Nível 3 que instala plugin com `processo` (`alvo`: `{ slug, area, resumo_sha256 }`).
pub const ACAO_N3_INSTALAR: &str = "plugins.instalar_n3";
/// Ação de Nível 3 que liga plugin com `processo` (`alvo`: `{ plugin, resumo_sha256 }`).
pub const ACAO_N3_LIGAR: &str = "plugins.ligar_n3";

/// Pasta de canal padrão (a mesma `pasta_run` do `[apps_n3]` do `ajudante.toml`).
pub const PASTA_RUN_PADRAO: &str = "/run/orquestrador/apps-n3";
/// Tetos da ponte com o processo: corpo de ida, resposta e prazo.
pub const MAX_CORPO_APP: usize = 32 * 1024;
pub const MAX_RESPOSTA_APP: usize = 256 * 1024;
const MAX_CABECALHOS_APP: usize = 8 * 1024;
pub const PRAZO_APP: Duration = Duration::from_secs(10);
/// Teto de um valor guardado pelo processo (o mesmo `CHECK` da 099).
pub const MAX_VALOR_DADOS: usize = 256 * 1024;
const MAX_CHAVES_LISTADAS: i64 = 200;
const NOME_SOQUETE_APP: &str = "app.sock";
const NOME_SOQUETE_NUCLEO: &str = "nucleo.sock";
const NOME_CREDENCIAL: &str = "credencial";
/// Subpasta montada na unidade (só o `nucleo.sock`); a mesma `PASTA_CANAL_N3` do gerador.
const PASTA_CANAL: &str = "canal";
/// Teto do `nucleo.sock` por unidade (M2; o desenho promete 120/min).
pub const TAXA_APP_POR_MIN: usize = 120;
const JANELA_TAXA_APP: Duration = Duration::from_secs(60);
/// `ligando` mais velho que isto (o ajudante tem prazo de no máximo 30 s por pedido) é órfão:
/// a manutenção para e desliga (M4).
pub const PRAZO_LIGANDO_S: i64 = 120;

/// `[cadernos.c4_plugins_n3]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigC4PluginsN3 {
    /// Trava do lado do `servico` (a do ajudante é `[apps_n3] ligado`). Padrão `false`.
    pub ligado: bool,
    /// Onde ficam a pasta de canal de cada unidade e os marcadores (`parar/<unidade>`).
    pub pasta_run: PathBuf,
}

impl Default for ConfigC4PluginsN3 {
    fn default() -> Self {
        Self {
            ligado: false,
            pasta_run: PathBuf::from(PASTA_RUN_PADRAO),
        }
    }
}

impl ConfigC4PluginsN3 {
    /// Conferência na subida: caminho absoluto, sem `..`, curto o bastante para o `sun_path`
    /// (`<pasta_run>/<32>/nucleo.sock` tem de caber em 108 bytes).
    pub fn conferir(&self) -> Result<(), String> {
        let t = self
            .pasta_run
            .to_str()
            .ok_or_else(|| "pasta_run fora de UTF-8".to_owned())?;
        let ok = t.starts_with('/')
            && t.len() <= 60
            && !t.ends_with('/')
            && t[1..].split('/').all(|seg| {
                !seg.is_empty()
                    && seg != "."
                    && seg != ".."
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            });
        if ok {
            Ok(())
        } else {
            Err("pasta_run deve ser caminho absoluto simples de até 60 bytes".to_owned())
        }
    }
}

/// `409 plugin.n3_desligado`: a instalação não liga processo de plugin (flag desligada).
pub fn n3_desligado() -> ErroApi {
    ErroApi::novo(
        409,
        "plugin.n3_desligado",
        "Plugins com processo no servidor estão desligados nesta instalação.",
        false,
    )
}

fn n3_parado() -> ErroApi {
    ErroApi::novo(
        409,
        "plugin.n3_parado",
        "O processo deste plugin não está rodando.",
        true,
    )
}

fn nao_autenticado() -> ErroApi {
    ErroApi::novo(
        401,
        "plugin.app_nao_autenticado",
        "Credencial do app ou identidade ausente, inválida ou vencida.",
        false,
    )
}

/// `403 plugin.n3_so_admin`: plugin de nível 3 por quem não administra a instalação.
pub fn n3_so_admin() -> ErroApi {
    ErroApi::novo(
        403,
        ERRO_PLUGIN_N3_SO_ADMIN,
        "Plugin com processo no servidor (nível 3) só quem administra a instalação instala e liga.",
        false,
    )
}

fn erro_sqlx(oque: &str, e: sqlx::Error) -> ErroApi {
    ErroApi::interno(&format!("plugins n3: {oque}: {e}"))
}

/// Dentro da transação da instalação, depois de gravar `plugins_instalados`: cria, atualiza ou
/// apaga a linha de `plugins_processo` conforme o manifesto novo.
///
/// - com `processo` e sem linha: cria `desligado` (o gatilho confere dono administrador);
/// - com `processo` e com linha: troca o `resumo_sha256` (o desligar da versão nova já pôs a
///   unidade em `parando` pelo gatilho de `ligado`);
/// - sem `processo` e com linha: apaga (o gatilho enfileira parar e remover se já subiu).
pub async fn ajustar_processo_na_instalacao(
    conn: &mut sqlx::SqliteConnection,
    uid: &str,
    manifesto: &ManifestoPlugin,
    resumo_sha256: &str,
    agora: i64,
) -> Result<(), ErroApi> {
    let tem: Option<String> =
        sqlx::query_scalar("SELECT estado FROM plugins_processo WHERE plugin_uid = ?1")
            .bind(uid)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| erro_sqlx("ler processo", e))?;
    // Cota dos dados em bytes, guardada na linha: os gatilhos da 099 conferem por ela.
    let cota = manifesto
        .processo
        .as_ref()
        .map(|p| i64::from(p.recursos.dados_mb).saturating_mul(1024 * 1024))
        .unwrap_or(0);
    match (manifesto.processo.is_some(), tem) {
        (true, None) => {
            let unidade = unidade_plugin_n3(uid)
                .ok_or_else(|| ErroApi::interno("plugins n3: uid fora da forma"))?;
            sqlx::query(
                "INSERT INTO plugins_processo (plugin_uid, unidade, resumo_sha256, \
                 dados_cota_bytes, criado_em, atualizado_em) VALUES (?1, ?2, ?3, ?5, ?4, ?4)",
            )
            .bind(uid)
            .bind(&unidade)
            .bind(resumo_sha256)
            .bind(agora)
            .bind(cota)
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                if e.to_string().contains(ERRO_PLUGIN_N3_SO_ADMIN) {
                    n3_so_admin()
                } else {
                    erro_sqlx("criar processo", e)
                }
            })?;
        }
        (true, Some(_)) => {
            sqlx::query(
                "UPDATE plugins_processo SET resumo_sha256 = ?1, atualizado_em = ?2, \
                 dados_cota_bytes = ?4 WHERE plugin_uid = ?3",
            )
            .bind(resumo_sha256)
            .bind(agora)
            .bind(uid)
            .bind(cota)
            .execute(&mut *conn)
            .await
            .map_err(|e| erro_sqlx("atualizar processo", e))?;
        }
        (false, Some(_)) => {
            sqlx::query("DELETE FROM plugins_processo WHERE plugin_uid = ?1")
                .bind(uid)
                .execute(&mut *conn)
                .await
                .map_err(|e| erro_sqlx("apagar processo", e))?;
        }
        (false, None) => {}
    }
    Ok(())
}

// ------------------------------------------------------------ caminhos

fn config_n3(srv: &Srv) -> &ConfigC4PluginsN3 {
    &srv.cfg.cadernos.c4_plugins_n3
}

/// `<pasta_run>/<unidade>` (`0700`, do `servico`): a credencial e o `app.sock` (criado pelo PID 1
/// com dono o `servico`, `0600`). Nada aqui é montado na unidade.
fn pasta_canal(c: &ConfigC4PluginsN3, unidade: &str) -> PathBuf {
    c.pasta_run.join(unidade)
}

/// `<pasta_run>/<unidade>/canal` (`0711`): só o `nucleo.sock` (`0666`). É a única coisa montada na
/// unidade (`/run/nucleo`); fora dela, a pasta da unidade (`0700`) fecha o caminho.
fn pasta_soquete_nucleo(c: &ConfigC4PluginsN3, unidade: &str) -> PathBuf {
    pasta_canal(c, unidade).join(PASTA_CANAL)
}

/// Uma pasta (um nível só, o pai tem de existir) com dono este processo e modo **exato** `modo`
/// . Nasce com `mkdir(modo)`, que a umask só fecha mais (nunca abre); depois abre por
/// descritor sem seguir link (`O_DIRECTORY | O_NOFOLLOW`), confere o dono com `fstat` e acerta o
/// modo com `fchmod` no mesmo descritor, e confere de novo. Pasta que já existe passa pelo mesmo
/// caminho; link, outro dono ou outro tipo: erro.
fn pasta_exata(p: &Path, modo: u32) -> std::io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    match std::fs::DirBuilder::new().mode(modo).create(p) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let fd = rustix::fs::open(
        p,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let eu = rustix::process::geteuid().as_raw();
    if rustix::fs::fstat(&fd)?.st_uid != eu {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} não é deste processo", p.display()),
        ));
    }
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(modo))?;
    let st = rustix::fs::fstat(&fd)?;
    if st.st_mode & 0o7777 != modo {
        return Err(std::io::Error::other(format!(
            "{}: modo {:o} em vez de {modo:o}",
            p.display(),
            st.st_mode & 0o7777
        )));
    }
    Ok(())
}

/// `<pasta_run>` (`0711`), `<pasta_run>/<unidade>` (`0700`) e a subpasta `canal` (`0711`), um nível
/// por vez com [`pasta_exata`]: nenhuma existe aberta nem por um instante. O pai de
/// `<pasta_run>` tem de existir (no host, o `tmpfiles.d`). O ajudante ainda recusa publicar se a
/// da unidade não estiver assim.
fn preparar_pastas_canal(c: &ConfigC4PluginsN3, unidade: &str) -> std::io::Result<()> {
    pasta_exata(&c.pasta_run, 0o711)?;
    pasta_exata(&pasta_canal(c, unidade), 0o700)?;
    pasta_exata(&pasta_soquete_nucleo(c, unidade), 0o711)
}

fn marcador(c: &ConfigC4PluginsN3, unidade: &str) -> PathBuf {
    c.pasta_run.join("parar").join(unidade)
}

/// `<pasta_dados>/plugins/n3/<unidade>/pedido.json` (o ajudante lê como não confiável).
pub fn caminho_pedido(pasta_dados: &Path, unidade: &str) -> PathBuf {
    pasta_dados
        .join("plugins")
        .join("n3")
        .join(unidade)
        .join("pedido.json")
}

fn criar_pasta(p: &Path, modo: u32) -> std::io::Result<()> {
    let mut db = std::fs::DirBuilder::new();
    db.recursive(true).mode(modo);
    db.create(p)
}

/// Grava `p` (`0600`) por troca atômica: temporário de nome aleatório na mesma pasta, criado com
/// `O_EXCL` (`create_new`), `fsync`, `rename` e `fsync` da pasta (B-R2-1).
fn escrever_privado(p: &Path, b: &[u8]) -> std::io::Result<()> {
    let pai = p
        .parent()
        .ok_or_else(|| std::io::Error::other("caminho sem pasta"))?;
    let nome = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::other("nome fora de UTF-8"))?;
    let sufixo: String = util::aleatorio::<12>()
        .map_err(std::io::Error::other)?
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    let tmp = pai.join(format!(".{nome}.{sufixo}.novo"));
    let gravar = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(b)?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)?;
        std::fs::File::open(pai)?.sync_all()
    };
    let r = gravar();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Cria o marcador de parada: o `orq-app-parar@<unidade>.path` do ajudante vê e para a unidade.
/// O `servico` só **para** por aqui; nunca inicia.
fn criar_marcador(c: &ConfigC4PluginsN3, unidade: &str) -> std::io::Result<()> {
    let m = marcador(c, unidade);
    pasta_exata(&c.pasta_run, 0o711)?;
    if let Some(pai) = m.parent() {
        pasta_exata(pai, 0o755)?;
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .open(&m)
        .map(|_| ())
}

fn apagar_marcador(c: &ConfigC4PluginsN3, unidade: &str) -> std::io::Result<()> {
    match std::fs::remove_file(marcador(c, unidade)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

// ------------------------------------------------------------ chave da identidade

/// Chave HMAC da identidade assinada que vai ao processo: aleatória por processo do `servico`.
static CHAVE_IDENTIDADE: OnceLock<[u8; 32]> = OnceLock::new();

fn chave_identidade() -> Result<&'static [u8; 32], ErroApi> {
    if let Some(k) = CHAVE_IDENTIDADE.get() {
        return Ok(k);
    }
    let k = util::aleatorio::<32>().map_err(|e| ErroApi::interno(&e))?;
    Ok(CHAVE_IDENTIDADE.get_or_init(|| k))
}

fn identidade_para(ator: &Ator, unidade: &str, agora: i64) -> Result<String, ErroApi> {
    identidade_de(&ator.pessoa, &ator.nome, unidade, agora)
}

/// `x-nucleo-identidade` para `unidade` (TTL 60 s, chave do processo). Público para os testes
/// assinarem como o `servico` assina.
pub fn identidade_de(
    pessoa: &str,
    nome: &str,
    unidade: &str,
    agora: i64,
) -> Result<String, ErroApi> {
    let sessao_ref: String = util::aleatorio::<8>()
        .map_err(|e| ErroApi::interno(&e))?
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    let payload = construir_payload_identidade(
        DadosIdentidadeApp {
            app: unidade.to_owned(),
            pessoa: pessoa.to_owned(),
            nome: nome.to_owned(),
            papel: PapelConta::Administrador,
            papel_app: "dono".to_owned(),
            usuario_so: None,
            areas: None,
            sessao_ref,
        },
        agora,
        Some(60),
    )
    .map_err(erro_c4)?;
    emitir_identidade_assinada(&payload, chave_identidade()?).map_err(erro_c4)
}

// ------------------------------------------------------------ ligar

/// O que a rota de ligar precisa do plugin.
pub struct PluginN3<'a> {
    pub uid: &'a str,
    pub dono_pessoa: &'a str,
    pub manifesto: &'a ManifestoPlugin,
    pub resumo_sha256: &'a str,
}

/// Liga plugin de nível 3 (a rota já conferiu: pedido de mudança, dono, área ativa).
///
/// 1. Flag desligada: `409 plugin.n3_desligado`, sem efeito e **sem chamar o ajudante**.
/// 2. Dono administrador (ativa e completa) com Nível 3 `plugins.ligar_n3`.
/// 3. Credencial nova (32 bytes; o banco guarda só o SHA-256), `pedido.json`, ouvinte do canal,
///    marcador apagado; `plugins_instalados.ligado = 1` e processo `ligando` (já com
///    `publicado = 1`: a intenção fica gravada **antes** do ajudante) na mesma transação.
/// 4. `AppUnidadeGerir{<unidade>, publicar}` pela trilha (`nivel3_direto`). Concluída e `ligando`
///    passado a `ligado`: ok. Qualquer outra coisa (resposta do ajudante, `ligando` que a
///    manutenção já venceu, erro ao gravar `ligado`): `falhou`, plugin desligado, marcador
///    criado e `502`. Se o `servico` cair entre 3 e 4, a subida acha o `ligando` órfão
///    ([`varrer_ligando_vencido`]) e faz o mesmo.
pub async fn ligar_n3(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    ator: &Ator,
    cred: &Credencial,
    pl: &PluginN3<'_>,
    desafio_id: Option<&str>,
) -> Result<(), ErroApi> {
    let c = config_n3(srv);
    if !c.ligado {
        return Err(n3_desligado());
    }
    if !ator.admin() || ator.pessoa != pl.dono_pessoa {
        return Err(n3_so_admin());
    }
    let processo = pl
        .manifesto
        .processo
        .as_ref()
        .ok_or_else(|| ErroApi::interno("plugins n3: ligar_n3 sem processo"))?;
    let prova = exigir_nivel3(
        srv,
        nucleo,
        ator,
        cred,
        ACAO_N3_LIGAR,
        &json!({ "plugin": pl.uid, "resumo_sha256": pl.resumo_sha256 }),
        desafio_id,
    )
    .await?;
    let unidade = unidade_plugin_n3(pl.uid)
        .ok_or_else(|| ErroApi::interno("plugins n3: uid fora da forma"))?;
    // Fixa o início deste processo antes de gravar `ligando` (a subida só vence o que veio antes).
    let _ = *INICIO_PROCESSO;
    let agora = util::agora_unix();

    // Credencial e pedido (arquivos do `servico`; o ajudante só lê).
    let credencial: String = util::aleatorio::<32>()
        .map_err(|e| ErroApi::interno(&e))?
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    let canal = pasta_canal(c, &unidade);
    let r = &processo.recursos;
    let pedido = json!({
        "v": 1,
        "uid": pl.uid,
        "resumo_sha256": pl.resumo_sha256,
        "runtime": processo.runtime.as_str(),
        "entrada": processo.entrada,
        "recursos": { "memoria_mb": r.memoria_mb, "cpu_pct": r.cpu_pct, "tarefas": r.tarefas },
    });
    let arq_pedido = caminho_pedido(&nucleo.pasta_dados, &unidade);
    let preparar = || -> std::io::Result<()> {
        preparar_pastas_canal(c, &unidade)?;
        escrever_privado(&canal.join(NOME_CREDENCIAL), credencial.as_bytes())?;
        if let Some(pai) = arq_pedido.parent() {
            criar_pasta(pai, 0o750)?;
        }
        escrever_privado(&arq_pedido, pedido.to_string().as_bytes())?;
        apagar_marcador(c, &unidade)
    };
    preparar().map_err(|e| ErroApi::interno(&format!("plugins n3: preparar canal: {e}")))?;

    let mut tx = nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sqlx("abrir transação", e))?;
    sqlx::query(
        "UPDATE plugins_instalados SET ligado = 1, atualizado_em = ?1, desligado_por = NULL, \
         desligado_em = NULL WHERE uid = ?2",
    )
    .bind(agora)
    .bind(pl.uid)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("ligar plugin", e))?;
    sqlx::query(
        "UPDATE plugins_processo SET estado = 'ligando', publicado = 1, credencial_sha256 = ?1, \
         ligado_por = ?2, ligado_em = ?3, motivo = NULL, atualizado_em = ?3 WHERE plugin_uid = ?4",
    )
    .bind(util::sha256_hex(credencial.as_bytes()))
    .bind(&ator.pessoa)
    .bind(agora)
    .bind(pl.uid)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        if e.to_string().contains(ERRO_PLUGIN_N3_SO_ADMIN) {
            n3_so_admin()
        } else {
            erro_sqlx("ligar processo", e)
        }
    })?;
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("confirmar ligar", e))?;

    abrir_ouvinte(srv, &unidade, pl.uid).await;

    let codigo = match ClienteAjudante::de_config(&srv.cfg.cadernos.c3_admin.ajudante) {
        None => "ajudante.nao_ligado".to_owned(),
        Some(cliente) => {
            let req = RequisicaoAjudante {
                v: VERSAO_PROTOCOLO_AJUDANTE,
                id_operacao: util::novo_id("n3").map_err(|e| ErroApi::interno(&e))?,
                origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
                convite_id: None,
                solicitante_pessoa: Some(ator.pessoa.clone()),
                desafio_n3_hash: Some(prova.acao_hash.clone()),
                acao: AcaoAjudante::AppUnidadeGerir {
                    app_slug: unidade.clone(),
                    modo: ModoAppUnidade::Publicar,
                    memoria_max_mb: Some(r.memoria_mb),
                    cpu_quota_pct: Some(r.cpu_pct),
                },
            };
            let ctx = ContextoValidacaoAjudante {
                uid_servico_autorizado: rustix::process::getuid().as_raw(),
                allowlist_pacotes: vec![],
                apps_autorizados_pasta: vec![unidade.clone()],
                versao_nucleo_atual: env!("CARGO_PKG_VERSION").to_owned(),
                versoes_mantidas_rollback: vec![],
                agora_s: agora,
                ultimo_warp_reinicio_em: None,
                ultimo_warp_recadastro_em: None,
                alteracao_rede_aberta_n3: false,
                bloqueios_auto_na_hora: 0,
                total_bloqueios_ativos: 0,
            };
            match pedir_com_trilha(
                &cliente,
                &nucleo.c3,
                &req,
                &ctx,
                Some(prova.desafio_id.as_str()),
                agora,
            )
            .await
            {
                Ok(RespostaAjudante::Concluida { .. }) => String::new(),
                Ok(RespostaAjudante::NaoImplementada { .. }) => {
                    "ajudante.nao_implementada".to_owned()
                }
                Ok(RespostaAjudante::Recusada { codigo, .. })
                | Ok(RespostaAjudante::Falhou { codigo, .. }) => codigo.como_str().to_owned(),
                Ok(_) => "ajudante.resposta_inesperada".to_owned(),
                Err(e) => e.codigo().to_owned(),
            }
        }
    };

    let agora = util::agora_unix();
    let codigo = if codigo.is_empty() {
        match sqlx::query(
            "UPDATE plugins_processo SET estado = 'ligado', publicado = 1, atualizado_em = ?1 \
             WHERE plugin_uid = ?2 AND estado = 'ligando'",
        )
        .bind(agora)
        .bind(pl.uid)
        .execute(nucleo.pool_nucleo())
        .await
        {
            Ok(r) if r.rows_affected() == 1 => return Ok(()),
            // A manutenção venceu o `ligando` (ou o gatilho já pôs `parando`): não fica de pé.
            Ok(_) => "nucleo.ligando_vencido".to_owned(),
            Err(e) => {
                util::registrar(&format!("plugins n3: gravar ligado {unidade}: {e}"));
                "nucleo.gravar_ligado".to_owned()
            }
        }
    } else {
        codigo
    };
    // Falhou: nada fica de pé. O marcador vale também se a unidade chegou a subir.
    fechar_ouvinte(&unidade);
    let _ = criar_marcador(c, &unidade);
    let mut tx = nucleo
        .pool_nucleo()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| erro_sqlx("abrir transação", e))?;
    sqlx::query(
        "UPDATE plugins_processo SET estado = 'falhou', motivo = 'falha_ajudante', \
         credencial_sha256 = NULL, atualizado_em = ?1 WHERE plugin_uid = ?2",
    )
    .bind(agora)
    .bind(pl.uid)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("processo falhou", e))?;
    sqlx::query(
        "UPDATE plugins_instalados SET ligado = 0, desligado_por = 'nucleo:falha_ajudante', \
         desligado_em = ?1, atualizado_em = ?1 WHERE uid = ?2",
    )
    .bind(agora)
    .bind(pl.uid)
    .execute(&mut *tx)
    .await
    .map_err(|e| erro_sqlx("desligar plugin", e))?;
    tx.commit()
        .await
        .map_err(|e| erro_sqlx("confirmar falha", e))?;
    let _ = std::fs::remove_file(pasta_canal(c, &unidade).join(NOME_CREDENCIAL));
    Err(ErroApi::novo(
        502,
        "plugin.n3_ajudante",
        "O ajudante não subiu o processo do plugin.",
        true,
    )
    .com_detalhes(json!({ "codigo": codigo })))
}

// ------------------------------------------------------------ fila, flag e manutenção

/// Drena os pedidos `parar` da fila: cria o marcador, fecha o ouvinte e põe `desligado`.
/// `remover` fica na fila (é do administrador com Nível 3). Devolve quantos drenou.
pub async fn drenar_fila(srv: &Srv, nucleo: &NucleoDominio) -> u64 {
    let c = config_n3(srv);
    let pend: Vec<(i64, String)> = match sqlx::query_as(
        "SELECT id, unidade FROM plugins_processo_fila \
         WHERE feito_em IS NULL AND pedido = 'parar' ORDER BY id LIMIT 256",
    )
    .fetch_all(nucleo.pool_nucleo())
    .await
    {
        Ok(v) => v,
        Err(e) => {
            util::registrar(&format!("plugins n3: ler fila: {e}"));
            return 0;
        }
    };
    let mut feitos = 0u64;
    for (id, unidade) in pend {
        if !eh_unidade_plugin_n3(&unidade) {
            continue;
        }
        // O ouvinte fecha mesmo se o marcador falhar: a ponte do app para já.
        fechar_ouvinte(&unidade);
        if let Err(e) = criar_marcador(c, &unidade) {
            util::registrar(&format!("plugins n3: marcador {unidade}: {e}"));
            continue;
        }
        let agora = util::agora_unix();
        let r = sqlx::query("UPDATE plugins_processo_fila SET feito_em = ?1 WHERE id = ?2")
            .bind(agora)
            .bind(id)
            .execute(nucleo.pool_nucleo())
            .await
            .and(
                sqlx::query(
                    "UPDATE plugins_processo SET estado = 'desligado', credencial_sha256 = NULL, \
                     atualizado_em = ?1 WHERE unidade = ?2 AND estado = 'parando'",
                )
                .bind(agora)
                .bind(&unidade)
                .execute(nucleo.pool_nucleo())
                .await,
            );
        match r {
            Ok(_) => {
                let _ = std::fs::remove_file(pasta_canal(c, &unidade).join(NOME_CREDENCIAL));
                feitos += 1;
            }
            Err(e) => util::registrar(&format!("plugins n3: fila {id}: {e}")),
        }
    }
    feitos
}

/// Flag desligada: todo processo `ligando`/`ligado` vai para `parando` (`flag_desligada`).
pub async fn varrer_flag(srv: &Srv, nucleo: &NucleoDominio) -> u64 {
    if config_n3(srv).ligado {
        return 0;
    }
    match sqlx::query(
        "UPDATE plugins_processo SET estado = 'parando', motivo = 'flag_desligada', \
         atualizado_em = ?1 WHERE estado IN ('ligando', 'ligado')",
    )
    .bind(util::agora_unix())
    .execute(nucleo.pool_nucleo())
    .await
    {
        Ok(r) => r.rows_affected(),
        Err(e) => {
            util::registrar(&format!("plugins n3: varrer flag: {e}"));
            0
        }
    }
}

/// Instante (s) em que este processo do `servico` tocou os plugins de nível 3 pela primeira vez.
/// `ligando` gravado antes disso é de um processo que caiu: nenhum `ligar_n3` deste processo
/// pode ter gravado antes dele (o primeiro a chamar fixa o valor).
static INICIO_PROCESSO: LazyLock<i64> = LazyLock::new(util::agora_unix);

/// `ligando` órfão (M4): o `servico` caiu (ou demorou além de [`PRAZO_LIGANDO_S`]) entre
/// gravar a intenção e gravar `ligado`. A unidade pode estar de pé com a credencial gravada, então
/// vira `parando` (`ligando_vencido`: o gatilho enfileira o marcador) e o plugin desliga, na mesma
/// transação; o dreno cria o marcador, apaga a credencial e põe `desligado`.
///
/// `na_subida`: vence todo `ligando` gravado antes deste processo começar; fora dela, só o que
/// passou do prazo. Devolve quantos venceu.
pub async fn varrer_ligando_vencido(nucleo: &NucleoDominio, na_subida: bool) -> u64 {
    let agora = util::agora_unix();
    let limite = if na_subida {
        *INICIO_PROCESSO
    } else {
        agora.saturating_sub(PRAZO_LIGANDO_S)
    };
    let feito = async {
        let mut tx = nucleo.pool_nucleo().begin_with("BEGIN IMMEDIATE").await?;
        let uids: Vec<String> = sqlx::query_scalar(
            "UPDATE plugins_processo SET estado = 'parando', motivo = 'ligando_vencido', \
             atualizado_em = ?1 WHERE estado = 'ligando' \
               AND (ligado_em IS NULL OR ligado_em < ?2) RETURNING plugin_uid",
        )
        .bind(agora)
        .bind(limite)
        .fetch_all(&mut *tx)
        .await?;
        for uid in &uids {
            sqlx::query(
                "UPDATE plugins_instalados SET ligado = 0, \
                 desligado_por = 'nucleo:ligando_vencido', desligado_em = ?1, atualizado_em = ?1 \
                 WHERE uid = ?2 AND ligado = 1",
            )
            .bind(agora)
            .bind(uid)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok::<u64, sqlx::Error>(u64::try_from(uids.len()).unwrap_or(u64::MAX))
    };
    match feito.await {
        Ok(n) => n,
        Err(e) => {
            util::registrar(&format!("plugins n3: varrer ligando: {e}"));
            0
        }
    }
}

/// Primeira volta da manutenção: varre a flag e o `ligando` órfão e drena. Com a flag ligada,
/// reabre o ouvinte das unidades `ligado` (o processo do `servico` reiniciou; a unidade continua
/// de pé).
pub async fn ao_subir(srv: &Arc<Srv>, nucleo: &NucleoDominio) -> Result<(), Recusa> {
    varrer_flag(srv, nucleo).await;
    varrer_ligando_vencido(nucleo, true).await;
    reconciliar_contador_dados(nucleo).await;
    drenar_fila(srv, nucleo).await;
    if config_n3(srv).ligado {
        let vivas: Vec<(String, String)> = sqlx::query_as(
            "SELECT unidade, plugin_uid FROM plugins_processo WHERE estado = 'ligado'",
        )
        .fetch_all(nucleo.pool_nucleo())
        .await
        .unwrap_or_default();
        for (unidade, uid) in vivas {
            abrir_ouvinte(srv, &unidade, &uid).await;
        }
    }
    Ok(())
}

/// A cada volta: varre a flag e o `ligando` vencido e drena a fila.
pub async fn manutencao(
    srv: &Arc<Srv>,
    nucleo: &NucleoDominio,
    _agora_ms: i64,
) -> Vec<(String, u64)> {
    let parados = varrer_flag(srv, nucleo).await;
    let vencidos = varrer_ligando_vencido(nucleo, false).await;
    let drenados = drenar_fila(srv, nucleo).await;
    vec![
        ("parados_pela_flag".to_owned(), parados),
        ("ligando_vencido".to_owned(), vencidos),
        ("fila_drenada".to_owned(), drenados),
    ]
}

// ------------------------------------------------------------ vista → processo (`app.chamar`)

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArgsChamar {
    caminho: String,
    #[serde(default)]
    corpo: Value,
}

/// Caminho do pedido ao processo: `/` + segmentos `[A-Za-z0-9._-]`, sem `..`, até 200 bytes.
pub fn caminho_app_valido(c: &str) -> bool {
    c.len() <= 200
        && c.starts_with('/')
        && c[1..].split('/').all(|s| {
            s != ".."
                && s != "."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// Linha de processo de um plugin cujo dono ainda administra (ativa e completa).
async fn processo_do_dono_admin(
    nucleo: &NucleoDominio,
    uid: &str,
) -> Result<Option<(String, String, String)>, ErroApi> {
    sqlx::query_as(
        "SELECT pp.unidade, pp.estado, p.dono_pessoa FROM plugins_processo pp \
         JOIN plugins_instalados p ON p.uid = pp.plugin_uid \
         JOIN auth_contas a ON a.pessoa = p.dono_pessoa \
         WHERE pp.plugin_uid = ?1 AND p.ligado = 1 AND a.papel = 'administrador' \
           AND a.estado = 'ativa' AND a.escopo_acesso = 'completo'",
    )
    .bind(uid)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler processo", e))
}

/// `app.chamar`: a rota da ponte já conferiu sessão, dono, plugin ligado, área e teto. Devolve
/// `(resposta, detalhe da auditoria)`.
pub async fn chamar_app(
    srv: &Srv,
    nucleo: &NucleoDominio,
    ator: &Ator,
    uid: &str,
    args: &Value,
) -> Result<(Value, Value), ErroApi> {
    if !config_n3(srv).ligado {
        return Err(n3_desligado());
    }
    let tem: Option<String> =
        sqlx::query_scalar("SELECT estado FROM plugins_processo WHERE plugin_uid = ?1")
            .bind(uid)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("ler processo", e))?;
    if tem.is_none() {
        return Err(ErroApi::novo(
            403,
            "plugin.n3_sem_processo",
            "Este plugin não tem processo no servidor.",
            false,
        ));
    }
    let Some((unidade, estado, dono)) = processo_do_dono_admin(nucleo, uid).await? else {
        return Err(n3_so_admin());
    };
    if dono != ator.pessoa {
        return Err(n3_so_admin());
    }
    if estado != "ligado" {
        return Err(n3_parado());
    }
    let a: ArgsChamar = serde_json::from_value(args.clone()).map_err(|_| {
        ErroApi::novo(
            400,
            "plugin.app_args_invalidos",
            "app.chamar espera { caminho, corpo? }.",
            false,
        )
    })?;
    if !caminho_app_valido(&a.caminho) {
        return Err(ErroApi::novo(
            400,
            "plugin.app_caminho_invalido",
            "Caminho do app deve começar com / e ter só [A-Za-z0-9._-] por segmento.",
            false,
        ));
    }
    let corpo = serde_json::to_vec(&a.corpo).map_err(|e| ErroApi::interno(&e.to_string()))?;
    if corpo.len() > MAX_CORPO_APP {
        return Err(ErroApi::novo(
            413,
            "plugin.ponte_corpo_grande",
            "Pedido do plugin grande demais.",
            false,
        ));
    }
    let identidade = identidade_para(ator, &unidade, util::agora_unix())?;
    let sock = pasta_canal(config_n3(srv), &unidade).join(NOME_SOQUETE_APP);
    let (status, bruto) = match trocar_http(&sock, &a.caminho, &identidade, &corpo).await {
        Err("prazo") => {
            return Err(ErroApi::novo(
                504,
                "plugin.app_prazo",
                "O app não respondeu a tempo.",
                true,
            ));
        }
        Err(motivo) => {
            return Err(ErroApi::novo(
                502,
                "plugin.app_indisponivel",
                "O app não respondeu direito.",
                true,
            )
            .com_detalhes(json!({ "motivo": motivo })));
        }
        Ok(x) => x,
    };
    let resposta: Value = if bruto.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bruto).map_err(|_| {
            ErroApi::novo(
                502,
                "plugin.app_resposta_invalida",
                "O app respondeu algo que não é JSON.",
                false,
            )
        })?
    };
    let n = bruto.len();
    Ok((
        json!({ "ok": true, "app": { "status": status, "corpo": resposta } }),
        json!({ "caminho": a.caminho, "status": status, "bytes": n }),
    ))
}

fn achar(h: &[u8], agulha: &[u8]) -> Option<usize> {
    h.windows(agulha.len()).position(|w| w == agulha)
}

/// `POST <caminho>` HTTP/1.1 com `Connection: close` por UDS, com o prazo [`PRAZO_APP`] dentro
/// (quem reusar não perde o freio; M2). Resposta com `Content-Length` ou até fechar;
/// `chunked` é recusado. Devolve `(status, corpo)` ou o motivo, curto e sem dado do app
/// (`"prazo"` quando estoura).
pub async fn trocar_http(
    sock: &Path,
    caminho: &str,
    identidade: &str,
    corpo: &[u8],
) -> Result<(u16, Vec<u8>), &'static str> {
    tokio::time::timeout(
        PRAZO_APP,
        trocar_http_sem_prazo(sock, caminho, identidade, corpo),
    )
    .await
    .map_err(|_| "prazo")?
}

async fn trocar_http_sem_prazo(
    sock: &Path,
    caminho: &str,
    identidade: &str,
    corpo: &[u8],
) -> Result<(u16, Vec<u8>), &'static str> {
    let mut s = UnixStream::connect(sock).await.map_err(|_| "conectar")?;
    let cab = format!(
        "POST {caminho} HTTP/1.1\r\nHost: app\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nx-nucleo-identidade: {identidade}\r\nConnection: close\r\n\r\n",
        corpo.len()
    );
    s.write_all(cab.as_bytes()).await.map_err(|_| "escrever")?;
    s.write_all(corpo).await.map_err(|_| "escrever")?;
    s.flush().await.map_err(|_| "escrever")?;
    let teto = MAX_RESPOSTA_APP + MAX_CABECALHOS_APP;
    let mut buf = Vec::new();
    (&mut s)
        .take(u64::try_from(teto + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .await
        .map_err(|_| "ler")?;
    if buf.len() > teto {
        return Err("resposta_grande");
    }
    let fim = achar(&buf, b"\r\n\r\n").ok_or("sem_cabecalho")?;
    if fim > MAX_CABECALHOS_APP {
        return Err("cabecalho_grande");
    }
    let cabecalho = std::str::from_utf8(&buf[..fim]).map_err(|_| "cabecalho_invalido")?;
    let mut linhas = cabecalho.split("\r\n");
    let status: u16 = linhas
        .next()
        .and_then(|l| l.strip_prefix("HTTP/1."))
        .and_then(|l| l.get(2..5))
        .and_then(|n| n.parse().ok())
        .filter(|n| (100..=599).contains(n))
        .ok_or("status_invalido")?;
    let mut tamanho: Option<usize> = None;
    for l in linhas {
        let Some((k, v)) = l.split_once(':') else {
            return Err("cabecalho_invalido");
        };
        let k = k.trim().to_ascii_lowercase();
        if k == "transfer-encoding" {
            return Err("chunked");
        }
        if k == "content-length" {
            tamanho = Some(v.trim().parse().map_err(|_| "tamanho_invalido")?);
        }
    }
    let mut corpo = buf.split_off(fim + 4);
    if let Some(t) = tamanho {
        if t > corpo.len() {
            return Err("corpo_curto");
        }
        corpo.truncate(t);
    }
    if corpo.len() > MAX_RESPOSTA_APP {
        return Err("resposta_grande");
    }
    Ok((status, corpo))
}

// ------------------------------------------------------------ processo → núcleo (`nucleo.sock`)

/// Ouvintes abertos (`unidade` → tarefa). Fechar aborta a tarefa e apaga o soquete.
static OUVINTES: LazyLock<Mutex<HashMap<String, tokio::task::AbortHandle>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Clone)]
struct CanalApp {
    srv: Arc<Srv>,
    unidade: String,
    uid: String,
}

/// Abre (ou reabre) o ouvinte `<pasta_run>/<unidade>/canal/nucleo.sock`. Falha só registra: sem
/// ouvinte o app não fala com o núcleo, e nada mais muda.
async fn abrir_ouvinte(srv: &Arc<Srv>, unidade: &str, uid: &str) {
    fechar_ouvinte(unidade);
    let c = config_n3(srv);
    let caminho = pasta_soquete_nucleo(c, unidade).join(NOME_SOQUETE_NUCLEO);
    let _ = std::fs::remove_file(&caminho);
    let l = match preparar_pastas_canal(c, unidade).and_then(|()| UnixListener::bind(&caminho)) {
        Ok(l) => l,
        Err(e) => {
            util::registrar(&format!("plugins n3: ouvinte {unidade}: {e}"));
            return;
        }
    };
    // `0666` no soquete, mas só a unidade chega a ele: fora dela o caminho passa por
    // `<pasta_run>/<unidade>` (`0700`); dentro, `BindPaths` monta só a subpasta `canal` (`0711`,
    // sem listar nem criar). Um app não vê o canal de outro (A1).
    let _ = std::fs::set_permissions(&caminho, std::fs::Permissions::from_mode(0o666));
    let estado = CanalApp {
        srv: Arc::clone(srv),
        unidade: unidade.to_owned(),
        uid: uid.to_owned(),
    };
    let app = Router::new()
        .route("/ponte", post(ponte_do_app))
        .with_state(estado);
    let tarefa = tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });
    if let Ok(mut m) = OUVINTES.lock() {
        if let Some(velho) = m.insert(unidade.to_owned(), tarefa.abort_handle()) {
            velho.abort();
        }
    } else {
        tarefa.abort();
    }
}

/// Fecha o ouvinte da unidade (se houver). Síncrono: serve dentro do dreno e da falha.
pub fn fechar_ouvinte(unidade: &str) {
    if let Ok(mut m) = OUVINTES.lock()
        && let Some(h) = m.remove(unidade)
    {
        h.abort();
    }
    if let Ok(mut t) = TAXA_APP.lock() {
        t.remove(unidade);
    }
}

/// Janela deslizante do `nucleo.sock` por unidade (M2).
static TAXA_APP: LazyLock<Mutex<HashMap<String, VecDeque<Instant>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Conta uma chamada da unidade; passou de [`TAXA_APP_POR_MIN`] nos últimos 60 s: `429
/// plugin.app_taxa`, antes de autenticar e de tocar no banco.
fn tomar_taxa_app(unidade: &str) -> Result<(), ErroApi> {
    let agora = Instant::now();
    let Ok(mut m) = TAXA_APP.lock() else {
        return Err(ErroApi::interno("plugins n3: taxa envenenada"));
    };
    let fila = m.entry(unidade.to_owned()).or_default();
    while fila
        .front()
        .is_some_and(|t| agora.duration_since(*t) >= JANELA_TAXA_APP)
    {
        fila.pop_front();
    }
    if fila.len() >= TAXA_APP_POR_MIN {
        return Err(ErroApi::novo(
            429,
            "plugin.app_taxa",
            "O app passou de 120 chamadas por minuto ao núcleo.",
            true,
        )
        .com_detalhes(json!({ "limite": TAXA_APP_POR_MIN, "janela_s": 60 })));
    }
    fila.push_back(agora);
    Ok(())
}

/// Há ouvinte aberto para a unidade? (Para os testes.)
pub fn ouvinte_aberto(unidade: &str) -> bool {
    OUVINTES
        .lock()
        .map(|m| m.contains_key(unidade))
        .unwrap_or(false)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PedidoDoApp {
    acao: String,
    #[serde(default)]
    args: Value,
}

/// Confere credencial (SHA-256 em tempo constante contra a linha `ligado`) e identidade (desta
/// unidade, no prazo, do dono que ainda administra). Devolve o dono.
async fn autenticar_app(
    canal: &CanalApp,
    nucleo: &NucleoDominio,
    cab: &HeaderMap,
) -> Result<String, ErroApi> {
    let credencial = cab
        .get("x-nucleo-credencial")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(nao_autenticado)?;
    let identidade = cab
        .get("x-nucleo-identidade")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(nao_autenticado)?;
    let gravada: Option<String> = sqlx::query_scalar::<_, Option<String>>(
        "SELECT credencial_sha256 FROM plugins_processo \
         WHERE plugin_uid = ?1 AND unidade = ?2 AND estado = 'ligado'",
    )
    .bind(&canal.uid)
    .bind(&canal.unidade)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    .map_err(|e| erro_sqlx("ler credencial", e))?
    .flatten();
    let Some(gravada) = gravada else {
        return Err(nao_autenticado());
    };
    let veio = util::sha256_hex(credencial.as_bytes());
    if !bool::from(veio.as_bytes().ct_eq(gravada.as_bytes())) {
        return Err(nao_autenticado());
    }
    let p = verificar_identidade_assinada(
        identidade,
        &canal.unidade,
        chave_identidade()?,
        util::agora_unix(),
    )
    .map_err(|_| nao_autenticado())?;
    let Some((_, _, dono)) = processo_do_dono_admin(nucleo, &canal.uid).await? else {
        return Err(nao_autenticado());
    };
    if p.pessoa != dono {
        return Err(nao_autenticado());
    }
    Ok(dono)
}

async fn ponte_do_app(
    State(canal): State<CanalApp>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Result<Response, ErroApi> {
    // Teto antes de tudo: nem a autenticação (que lê o banco) roda acima dele.
    tomar_taxa_app(&canal.unidade)?;
    let Some(nucleo) = canal.srv.nucleo().cloned() else {
        return Err(ErroApi::interno("plugins n3: núcleo indisponível"));
    };
    autenticar_app(&canal, &nucleo, &cab).await?;
    if corpo.len() > MAX_CORPO_APP + MAX_VALOR_DADOS {
        return Err(ErroApi::novo(
            413,
            "plugin.ponte_corpo_grande",
            "Pedido do app grande demais.",
            false,
        ));
    }
    let p: PedidoDoApp = serde_json::from_slice(&corpo).map_err(|_| {
        ErroApi::novo(
            400,
            "plugin.app_pedido_invalido",
            "Pedido do app fora do formato { acao, args }.",
            false,
        )
    })?;
    let r = dados(&nucleo, &canal.uid, &p.acao, &p.args).await?;
    Ok((StatusCode::OK, axum::Json(r)).into_response())
}

fn chave_valida(c: &str) -> bool {
    (1..=200).contains(&c.len())
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

fn arg_chave(args: &Value) -> Result<String, ErroApi> {
    args.get("chave")
        .and_then(Value::as_str)
        .filter(|c| chave_valida(c))
        .map(str::to_owned)
        .ok_or_else(|| {
            ErroApi::novo(
                400,
                "plugin.dados_chave_invalida",
                "chave deve ter de 1 a 200 caracteres [A-Za-z0-9._:/-].",
                false,
            )
        })
}

/// Dados do processo (`dados.ler`, `dados.gravar`, `dados.apagar`, `dados.listar`), com a cota
/// `processo.recursos.dados_mb` conferida na mesma transação que grava.
pub async fn dados(
    nucleo: &NucleoDominio,
    uid: &str,
    acao: &str,
    args: &Value,
) -> Result<Value, ErroApi> {
    match acao {
        "dados.ler" => {
            let chave = arg_chave(args)?;
            let v: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT valor FROM plugins_processo_dados WHERE plugin_uid = ?1 AND chave = ?2",
            )
            .bind(uid)
            .bind(&chave)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("ler dado", e))?;
            let valor = v.map(|b| String::from_utf8_lossy(&b).into_owned());
            Ok(json!({ "ok": true, "chave": chave, "valor": valor }))
        }
        "dados.gravar" => {
            let chave = arg_chave(args)?;
            let valor = args.get("valor").and_then(Value::as_str).ok_or_else(|| {
                ErroApi::novo(
                    400,
                    "plugin.dados_valor_invalido",
                    "valor deve ser texto.",
                    false,
                )
            })?;
            if valor.len() > MAX_VALOR_DADOS {
                return Err(ErroApi::novo(
                    413,
                    "plugin.dados_valor_grande",
                    "Valor passa de 256 KiB.",
                    false,
                ));
            }
            gravar_com_cota(nucleo, uid, &chave, valor.as_bytes()).await?;
            Ok(json!({ "ok": true, "chave": chave }))
        }
        "dados.apagar" => {
            let chave = arg_chave(args)?;
            let r = sqlx::query(
                "DELETE FROM plugins_processo_dados WHERE plugin_uid = ?1 AND chave = ?2",
            )
            .bind(uid)
            .bind(&chave)
            .execute(nucleo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("apagar dado", e))?;
            Ok(json!({ "ok": true, "chave": chave, "apagado": r.rows_affected() > 0 }))
        }
        "dados.listar" => {
            let prefixo = args
                .get("prefixo")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !prefixo.is_empty() && !chave_valida(prefixo) {
                return Err(ErroApi::novo(
                    400,
                    "plugin.dados_chave_invalida",
                    "prefixo fora da forma das chaves.",
                    false,
                ));
            }
            // `substr` em vez de `LIKE`/`GLOB`: o prefixo é literal.
            let chaves: Vec<String> = sqlx::query_scalar(
                "SELECT chave FROM plugins_processo_dados WHERE plugin_uid = ?1 \
                 AND substr(chave, 1, length(?2)) = ?2 ORDER BY chave LIMIT ?3",
            )
            .bind(uid)
            .bind(prefixo)
            .bind(MAX_CHAVES_LISTADAS)
            .fetch_all(nucleo.pool_nucleo())
            .await
            .map_err(|e| erro_sqlx("listar dados", e))?;
            Ok(json!({ "ok": true, "chaves": chaves }))
        }
        _ => Err(ErroApi::novo(
            400,
            "plugin.app_acao_desconhecida",
            "Ação do app fora da lista (dados.ler, dados.gravar, dados.apagar, dados.listar).",
            false,
        )),
    }
}

/// Grava `chave → valor` (M2): o contador `plugins_processo.dados_bytes` é
/// mantido pelos gatilhos da 099 na própria escrita, e o gatilho aborta se o valor novo passar
/// de `dados_cota_bytes` (`413 plugin.dados_cheio`, nada gravado). O banco recusa `INSERT` em
/// chave que já existe (é o que torna `INSERT OR REPLACE` impossível), então aqui é `UPDATE` e,
/// se a chave não existe, `INSERT`; se outro gravou a mesma chave no meio, volta ao `UPDATE` uma
/// vez. Cada comando é curto e sozinho: sem `BEGIN IMMEDIATE`, sem ler o manifesto, sem `sum()`.
pub async fn gravar_com_cota(
    nucleo: &NucleoDominio,
    uid: &str,
    chave: &str,
    valor: &[u8],
) -> Result<(), ErroApi> {
    let pool = nucleo.pool_nucleo();
    let agora = util::agora_unix();
    let atualizar = || {
        sqlx::query(
            "UPDATE plugins_processo_dados SET valor = ?3, atualizado_em = ?4 \
             WHERE plugin_uid = ?1 AND chave = ?2",
        )
        .bind(uid)
        .bind(chave)
        .bind(valor)
        .bind(agora)
    };
    let mut r = atualizar().execute(pool).await.map(|x| x.rows_affected());
    if matches!(r, Ok(0)) {
        r = sqlx::query(
            "INSERT INTO plugins_processo_dados (plugin_uid, chave, valor, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(uid)
        .bind(chave)
        .bind(valor)
        .bind(agora)
        .execute(pool)
        .await
        .map(|x| x.rows_affected());
        let corrida = matches!(&r, Err(e) if e.to_string().contains("plugin.dados_chave_existe"));
        if corrida {
            r = atualizar().execute(pool).await.map(|x| x.rows_affected());
        }
    }
    match r {
        Ok(_) => Ok(()),
        Err(e) if e.to_string().contains("plugin.dados_cheio") => {
            let cota: Option<i64> = sqlx::query_scalar(
                "SELECT dados_cota_bytes FROM plugins_processo WHERE plugin_uid = ?1",
            )
            .bind(uid)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            Err(ErroApi::novo(
                413,
                "plugin.dados_cheio",
                "Os dados deste plugin passariam da cota.",
                false,
            )
            .com_detalhes(json!({ "cota_mb": cota.unwrap_or(0) / (1024 * 1024) })))
        }
        Err(e) => Err(erro_sqlx("gravar dado", e)),
    }
}

/// Uma vez na subida: `dados_bytes` = soma real dos valores de cada plugin, num comando
/// só. Os gatilhos já mantêm o contador; isto só pega divergência que tenha entrado por fora (um
/// banco operado à mão, por exemplo) e registra cada plugin corrigido. Devolve quantos corrigiu.
pub async fn reconciliar_contador_dados(nucleo: &NucleoDominio) -> u64 {
    let r: Result<Vec<(String, i64)>, sqlx::Error> = sqlx::query_as(
        "UPDATE plugins_processo SET dados_bytes = ( \
             SELECT coalesce(sum(length(d.valor)), 0) FROM plugins_processo_dados d \
              WHERE d.plugin_uid = plugins_processo.plugin_uid) \
         WHERE dados_bytes <> ( \
             SELECT coalesce(sum(length(d.valor)), 0) FROM plugins_processo_dados d \
              WHERE d.plugin_uid = plugins_processo.plugin_uid) \
         RETURNING plugin_uid, dados_bytes",
    )
    .fetch_all(nucleo.pool_nucleo())
    .await;
    match r {
        Ok(v) => {
            for (uid, real) in &v {
                util::registrar(&format!(
                    "plugins n3: contador de dados de {uid} divergia; corrigido para {real} bytes"
                ));
            }
            u64::try_from(v.len()).unwrap_or(u64::MAX)
        }
        Err(e) => {
            util::registrar(&format!("plugins n3: reconciliar contador: {e}"));
            0
        }
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn caminhos_e_chaves() {
        for bom in ["/", "/x", "/api/v1/itens", "/a.b_c-d"] {
            assert!(caminho_app_valido(bom), "{bom}");
        }
        for ruim in ["", "x", "/../etc", "/a/./b", "/a b", "/a?b=1", "/a%2e"] {
            assert!(!caminho_app_valido(ruim), "{ruim}");
        }
        assert!(chave_valida("tarefas/2026:12"));
        assert!(!chave_valida(""));
        assert!(!chave_valida("a b"));
        assert!(!chave_valida(&"x".repeat(201)));
    }

    fn modo(p: &Path) -> u32 {
        std::fs::symlink_metadata(p)
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0)
    }

    #[test]
    fn pastas_de_canal_nascem_com_o_modo_certo_e_link_e_recusado() {
        // : cada nível com o modo exato logo depois de criar; pasta aberta volta a fechar;
        // link no lugar de qualquer nível é recusado (conferido por descritor, sem seguir).
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let c = ConfigC4PluginsN3 {
            pasta_run: tmp.path().join("run"),
            ..ConfigC4PluginsN3::default()
        };
        let u = "pl0123456789abcdef0123456789abcd";
        assert!(preparar_pastas_canal(&c, u).is_ok());
        assert_eq!(modo(&c.pasta_run), 0o711);
        assert_eq!(modo(&pasta_canal(&c, u)), 0o700);
        assert_eq!(modo(&pasta_soquete_nucleo(&c, u)), 0o711);

        assert!(
            std::fs::set_permissions(pasta_canal(&c, u), std::fs::Permissions::from_mode(0o777))
                .is_ok()
        );
        assert!(preparar_pastas_canal(&c, u).is_ok());
        assert_eq!(modo(&pasta_canal(&c, u)), 0o700);

        let canal = pasta_soquete_nucleo(&c, u);
        assert!(std::fs::remove_dir(&canal).is_ok());
        assert!(std::os::unix::fs::symlink(tmp.path(), &canal).is_ok());
        assert!(preparar_pastas_canal(&c, u).is_err(), "canal como link");
        // O alvo do link não foi mexido.
        assert_ne!(modo(tmp.path()), 0o711);

        // Pai de `pasta_run` ausente: erro, nada criado no caminho.
        let c2 = ConfigC4PluginsN3 {
            pasta_run: tmp.path().join("nao").join("existe"),
            ..ConfigC4PluginsN3::default()
        };
        assert!(preparar_pastas_canal(&c2, u).is_err());
        assert!(!tmp.path().join("nao").exists());
    }

    #[test]
    fn credencial_troca_atomica_sem_temporario_previsivel() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let p = tmp.path().join("credencial");
        // Um `credencial.novo` plantado não é usado nem apagado.
        assert!(std::fs::write(tmp.path().join("credencial.novo"), "isca").is_ok());
        assert!(escrever_privado(&p, b"um").is_ok());
        assert!(escrever_privado(&p, b"dois").is_ok());
        assert_eq!(std::fs::read(&p).ok(), Some(b"dois".to_vec()));
        assert_eq!(modo(&p), 0o600);
        let mut nomes: Vec<String> = std::fs::read_dir(tmp.path())
            .map(|l| {
                l.filter_map(Result::ok)
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default();
        nomes.sort();
        assert_eq!(nomes, ["credencial", "credencial.novo"]);
        assert_eq!(
            std::fs::read(tmp.path().join("credencial.novo")).ok(),
            Some(b"isca".to_vec())
        );
    }

    #[test]
    fn flag_nasce_desligada_e_pasta_e_conferida() {
        let c = ConfigC4PluginsN3::default();
        assert!(!c.ligado);
        assert!(c.conferir().is_ok());
        let ruins = vec![
            "rel".to_owned(),
            "/run/../x".to_owned(),
            "/run/a b".to_owned(),
            format!("/{}", "x".repeat(70)),
        ];
        for ruim in &ruins {
            let c = ConfigC4PluginsN3 {
                pasta_run: PathBuf::from(ruim),
                ..ConfigC4PluginsN3::default()
            };
            assert!(c.conferir().is_err(), "{ruim}");
        }
    }
}
