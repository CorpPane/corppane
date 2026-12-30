//! E1: publicado estático nos modos `foto` e `aovivo` (`C4-27.2`, `C4-27.3`, `C4-29`, `C4-30`, `C4-32`,
//! `TC4-31`).
//!
//! Duas metades, nenhuma rota nova em `/api/v1`:
//!
//! - **Cópia** ([`preparar_foto`], chamada pelo `POST /api/v1/publicados` do `c4_apps`): lê o
//!   arquivo principal e os vizinhos escolhidos a partir de um descritor da pasta do principal,
//!   aberto por `openat2` (`RESOLVE_BENEATH | NO_SYMLINKS | NO_MAGICLINKS | NO_XDEV`, `C5-06`)
//!   sobre a raiz da área; cada item é aberto com `O_NOFOLLOW` pelo mesmo `openat2`, conferido
//!   por `fstat` (só arquivo regular) e copiado do **mesmo descritor** (sem janela entre conferir e
//!   ler) para uma pasta de preparo `0700` em `<pasta_dados>/publicados/`. Tetos de `200`
//!   arquivos e `50 MiB` (`422`/`413`), além de `200` pastas, profundidade `16` e `10.000`
//!   entradas lidas. Links, ocultos, `.git`, trancados (`C5-07.3`) e `nucleo-play.json`: escolhidos
//!   à mão dão `400`/`403`; dentro de pasta escolhida ficam de fora (contados em `ignorados`).
//!   A pasta pronta vira `<pasta_dados>/publicados/<slug>/<origem_sha256>` por `rename`, onde
//!   `origem_sha256` resume caminho, tamanho e SHA-256 de cada arquivo: cópia imutável endereçada
//!   pelo conteúdo, a linha de `publicados` só aponta para ela.
//! - **Servidor de conteúdo** ([`servir`], chamado pelo filtro de `seguranca.rs` antes de
//!   qualquer autenticação do portal): responde no host isolado do publicado (Domínio 2 ou
//!   domínio próprio liberado) tudo que não é `/_nucleo/*`. Só `GET`/`HEAD`; caminho validado
//!   por `caminho_previa_confinado_valido` (zero `..`, `//`, `\`, `;`, controle/NUL, ocultos,
//!   trancados, `%` duplo) e decodificado uma única vez; aberto por `openat2` confinado com
//!   `O_NOFOLLOW` a partir do descritor da cópia; `404` uniforme para tudo que não existe ou não
//!   pode sair. A visibilidade é conferida **em todo pedido** contra a linha atual do banco
//!   (`PUB-15` fail-closed, [`exposicao`]): `publico` liberado sem sessão (e sem
//!   ler cookie nenhum); `senha` liberado com `__Host-pub_<slug>` válido (sem ele, `303` para
//!   `/_nucleo/pub-senha`); o resto como `time`: sessão `__Host-pub_<slug>` de pessoa com acesso
//!   atual à área (sem ela, `303` para o lançador do portal). `Range` de intervalo único, `If-Range`
//!   e `If-None-Match` pela mesma lógica de `arquivos.rs` (`PS-A11`, `C4-32.1`); streams por IP
//!   (`8`) e globais (`64`). `Content-Type` por lista fixa de extensões (o resto vai como
//!   `application/octet-stream` + `attachment`), `.md` vira HTML seguro (texto escapado).
//!
//! - **Ao vivo** (`aovivo`, `C4-27.3`): o mesmo servidor, sem cópia. `origem_rel` é a pasta
//!   da área e `/` é o `index.html` dela; o alcance vem de `arquivos_permitidos` (`["*"]` = pasta
//!   inteira; senão cada entrada vale por prefixo de segmento, [`aovivo_permite`]), conferido antes
//!   do disco, com oculto, trancado e os dois manifestos (o do núcleo e o legado) sempre fora. A área
//!   (não arquivada) é lida a cada pedido; pasta e arquivo saem por `openat2` confinado a partir da
//!   raiz dela (sem link em nenhum componente), com a queda para `openat` em `ENOSYS`. Pasta sem
//!   barra: `308` relativo para `<nome>/`. Sem leitura para o processo: `403 publicado.sem_leitura`
//!   (`chmod g+r`). Sem teto de tamanho (vídeo sai por `Range`).
//!
//! Nenhum segredo vai para registro nem para URL: o cookie é lido só pelo nome exato do publicado
//! e passado ao repositório (que guarda e compara apenas `SHA-256`); a senha nunca passa aqui.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::net::IpAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use nucleo_fundacao::confinado::openat2_confinado;
use nucleo_subir::c4::dominios_e_proxy::{
    contem_parametro_proibido_query, nome_cookie_sessao_caminho,
};
use nucleo_subir::c4::mcp_e_range::{
    CSP_PREVIA_ISOLADA, PERMISSIONS_POLICY_PREVIA_ISOLADA, RANGE_MAX_STREAMS_GLOBAIS,
    RANGE_MAX_STREAMS_SESSAO_OU_IP, caminho_previa_confinado_valido,
};
use nucleo_subir::c4::publicados::{
    EXTENSOES_PRINCIPAL_FOTO, ItemSnapshotFoto, MAX_ITENS_FOTO, MAX_TAMANHO_FOTO_BYTES,
    PRINCIPAL_AOVIVO, ResultadoExposicaoPublicado, VisibilidadePublicado, aovivo_permite,
    cabecalho_robots_publicado,
};
use nucleo_subir::c4::repositorio::PublicadoLinha;
use nucleo_subir::c4::{
    ERRO_HOSPEDAGEM_BILHETE_INVALIDO, ERRO_PUBLICADO_CAMINHO_PROIBIDO,
    ERRO_PUBLICADO_EXTENSAO_NAO_PERMITIDA, ERRO_PUBLICADO_LIMITE_ITENS,
    ERRO_PUBLICADO_ORIGEM_INVALIDA, ERRO_PUBLICADO_TAMANHO_EXCEDIDO,
};
use rustix::fd::OwnedFd;
use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, RawDir, ResolveFlags, fstat, fsync, mkdirat, openat,
    renameat, statat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::geteuid;
use sha2::{Digest, Sha256};

use crate::api::ErroApi;
use crate::arquivos::{
    FaixaResultado, StreamArquivo, analisar_range, casa_if_none_match, erro_429, etag_forte,
    if_range_permite,
};
use crate::c4_ponte::AlvoPublicado;
use crate::nucleo::NucleoDominio;
use crate::seguranca::chave_ip;
use crate::{Srv, travar, util};

// ------------------------------------------------------------ constantes

/// Confinamento do kernel (`C5-06`): o mesmo conjunto de `arquivos.rs`.
const RESOLVE_CONFINADO: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Leitura de um item: só leitura, sem seguir link no último componente, sem virar terminal.
const ABRIR_LEITURA: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOCTTY)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOFOLLOW);

/// Pastas atravessadas numa cópia (fora os `200` arquivos do caderno).
const MAX_PASTAS_FOTO: usize = 200;
/// Profundidade máxima de subpasta escolhida.
const MAX_PROFUNDIDADE_FOTO: usize = 16;
/// Entradas de pasta lidas numa cópia (pasta enorme não prende a thread).
const MAX_ENTRADAS_LIDAS_FOTO: usize = 10_000;
/// Vizinhos escolhidos num pedido.
const MAX_VIZINHOS_FOTO: usize = MAX_ITENS_FOTO;
/// Bloco de cópia.
const BLOCO_COPIA: usize = 64 * 1024;
/// Teto do `.md` convertido em HTML (o resto da cópia vai em streaming).
const MAX_MARKDOWN_BYTES: u64 = 1024 * 1024;
/// Tipo do SVG: a única imagem que vira documento com script quando navegada.
const TIPO_SVG: &str = "image/svg+xml";
/// CSP de resposta SVG navegada: sem script, sem rede, sem estilo inline (gate P10), em
/// `sandbox` (`E1b`); `nosniff` continua. Em `<img>` a CSP da resposta não se aplica.
const CSP_SVG: &str = "default-src 'none'; img-src data:; frame-ancestors 'none'; base-uri 'none'; \
                       form-action 'none'; sandbox";
/// Toque de `ultimo_uso_em` da sessão de publicado: no máximo um por sessão nesta janela.
const TOQUE_SESSAO_S: i64 = 60;
/// Pedidos de conteúdo por minuto por IP (`/64`), somando todos os publicados.
const TETO_CONTEUDO_IP_MIN: usize = 1_200;

// ------------------------------------------------------------ peças comuns

fn nao_encontrado() -> ErroApi {
    ErroApi::novo(404, "recurso.nao_encontrado", "Rota desconhecida.", false)
}

fn origem_invalida(m: &str) -> ErroApi {
    ErroApi::novo(400, ERRO_PUBLICADO_ORIGEM_INVALIDA, m, false)
}

fn caminho_proibido(m: &str) -> ErroApi {
    ErroApi::novo(403, ERRO_PUBLICADO_CAMINHO_PROIBIDO, m, false)
}

fn eh_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn slug_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 41
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.starts_with("pv")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Nome da pasta das cópias dentro de `<pasta_dados>` (`0700`, do usuário do servidor).
const PASTA_FOTOS: &str = "publicados";
/// Profundidade máxima que a remoção desce (a cópia tem no máximo `MAX_PROFUNDIDADE_FOTO`).
const MAX_PROFUNDIDADE_REMOCAO: usize = MAX_PROFUNDIDADE_FOTO + 4;

/// Pasta já aberta (sem seguir link) é das cópias: pasta de verdade, do usuário do servidor,
/// sem acesso de grupo nem de outros. Qualquer outra coisa: falha fechada (`EPERM`).
fn conferir_pasta_propria(fd: &OwnedFd) -> Result<(), Errno> {
    let st = fstat(fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != geteuid().as_raw()
        || st.st_mode & 0o077 != 0
    {
        return Err(Errno::PERM);
    }
    Ok(())
}

/// Abre (criando `0700` se `criar`) a pasta `nome` dentro de `dir`, sem seguir link em nenhum
/// componente, e confere dono e modo. `nome` é um único componente já validado.
fn pasta_em(dir: &OwnedFd, nome: &str, criar: bool) -> Result<OwnedFd, Errno> {
    if criar {
        match mkdirat(dir, nome, Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(e),
        }
    }
    let fd = openat2_confinado(
        dir,
        nome,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )?;
    conferir_pasta_propria(&fd)?;
    Ok(fd)
}

/// Descritor de `<pasta_dados>/publicados`. `<pasta_dados>` vem da configuração do servidor;
/// daí para baixo tudo é relativo a descritor, sem seguir link (`E1b`).
fn raiz_fotos_fd(pasta_dados: &Path, criar: bool) -> Result<OwnedFd, Errno> {
    let dados = openat(
        CWD,
        pasta_dados,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    pasta_em(&dados, PASTA_FOTOS, criar)
}

/// Nomes crus de uma pasta (sem `.`/`..`), lidos antes de qualquer remoção.
fn nomes_brutos(fd: &OwnedFd) -> Result<Vec<OsString>, Errno> {
    let mut nomes = Vec::new();
    let mut buf = Vec::<u8>::with_capacity(32 * 1024);
    let mut it = RawDir::new(fd, buf.spare_capacity_mut());
    while let Some(ent) = it.next() {
        let ent = ent?;
        let b = ent.file_name().to_bytes();
        if b == b"." || b == b".." {
            continue;
        }
        if nomes.len() >= MAX_ENTRADAS_LIDAS_FOTO {
            return Err(Errno::FBIG);
        }
        nomes.push(OsStr::from_bytes(b).to_os_string());
    }
    Ok(nomes)
}

/// Apaga `nome` dentro de `dir` sem nunca atravessar link: link e arquivo saem com
/// `unlinkat`; pasta é aberta com `O_NOFOLLOW|O_DIRECTORY` e esvaziada pelo descritor.
fn remover_em(dir: &OwnedFd, nome: &OsStr, prof: usize) -> Result<(), Errno> {
    let sub = match openat(
        dir,
        nome,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOTDIR | Errno::LOOP) => return unlinkat(dir, nome, AtFlags::empty()),
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e),
    };
    if prof > MAX_PROFUNDIDADE_REMOCAO {
        return Err(Errno::LOOP);
    }
    for filho in nomes_brutos(&sub)? {
        remover_em(&sub, &filho, prof + 1)?;
    }
    drop(sub);
    match unlinkat(dir, nome, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Apaga `<publicados>/<slug>/<sub>` (ou `<publicados>/<slug>` inteiro com `sub = None`).
fn remover_foto(pasta_dados: &Path, slug: &str, sub: Option<&str>) -> Result<(), Errno> {
    let raiz = match raiz_fotos_fd(pasta_dados, false) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e),
    };
    match sub {
        None => remover_em(&raiz, OsStr::new(slug), 0),
        Some(sub) => match pasta_em(&raiz, slug, false) {
            Ok(fd) => remover_em(&fd, OsStr::new(sub), 0),
            Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e),
        },
    }
}

fn visibilidade_de(s: &str) -> Option<VisibilidadePublicado> {
    match s {
        "time" => Some(VisibilidadePublicado::Time),
        "senha" => Some(VisibilidadePublicado::Senha),
        "publico" => Some(VisibilidadePublicado::Publico),
        _ => None,
    }
}

/// `PUB-15` (`C4-30.2`), fail-closed: exposição externa (senha, público, domínio próprio, embed,
/// indexação) só com `aprovacao_hash_sha256 = config_hash_sha256` gravados. É o mesmo teste de
/// `pub-senha`, do bilhete e da sessão no C4; o banco garante o resto (o `CHECK` prende a
/// aprovação ao hash e `trg_publicados_invalida_aprovacao` a zera quando coluna protegida muda).
/// Valor desconhecido na linha cai no mais fechado (`time`, nada externo).
pub(crate) fn exposicao(p: &PublicadoLinha) -> ResultadoExposicaoPublicado {
    let fechado = ResultadoExposicaoPublicado {
        exposicao_externa_autorizada: false,
        pendente_liberacao: true,
        visibilidade_efetiva: VisibilidadePublicado::Time,
        dominio_proprio_ativo: false,
        permitir_embed_midia_efetivo: false,
        permitir_indexacao_efetivo: false,
        config_hash_sha256: p.config_hash_sha256.clone(),
    };
    let Some(visibilidade) = visibilidade_de(&p.visibilidade) else {
        return fechado;
    };
    let externo = visibilidade != VisibilidadePublicado::Time || p.dominio_proprio.is_some();
    if !externo {
        return ResultadoExposicaoPublicado {
            exposicao_externa_autorizada: true,
            pendente_liberacao: false,
            ..fechado
        };
    }
    let aprovado = eh_hex64(&p.config_hash_sha256)
        && p.aprovacao_hash_sha256.as_deref() == Some(p.config_hash_sha256.as_str());
    if !aprovado {
        return fechado;
    }
    let publico = visibilidade == VisibilidadePublicado::Publico;
    ResultadoExposicaoPublicado {
        exposicao_externa_autorizada: true,
        pendente_liberacao: false,
        visibilidade_efetiva: visibilidade,
        dominio_proprio_ativo: p.dominio_proprio.is_some(),
        permitir_embed_midia_efetivo: publico && p.permitir_embed_midia != 0,
        permitir_indexacao_efetivo: publico && p.permitir_indexacao != 0,
        config_hash_sha256: p.config_hash_sha256.clone(),
    }
}

/// Domínio próprio que o publicado serve agora: liberado (`PUB-15`) e com TLS ativo (`C4-31.2`).
pub(crate) fn dominio_proprio_servido(
    p: &PublicadoLinha,
    exp: &ResultadoExposicaoPublicado,
) -> Option<String> {
    if exp.dominio_proprio_ativo && p.dominio_tls_estado == "ativo" {
        p.dominio_proprio.clone()
    } else {
        None
    }
}

/// Host e URL da troca (`POST …/_nucleo/entrar`) do publicado: o domínio próprio liberado com TLS
/// ativo (`C4-31.2`); senão, na hospedagem por caminho, o host único com
/// `/<slug>/_nucleo/entrar`; senão `<slug>.<dominio_publicados>`.
pub(crate) fn troca_publicado(
    p: &PublicadoLinha,
    dominio_publicados: &str,
    host_caminho: Option<&str>,
) -> (String, String) {
    if let Some(d) = dominio_proprio_servido(p, &exposicao(p)) {
        let url = format!("https://{d}/_nucleo/entrar");
        return (d, url);
    }
    match host_caminho {
        Some(h) => (
            h.to_owned(),
            format!("https://{h}/{}/_nucleo/entrar", p.slug),
        ),
        None => {
            let h = format!("{}.{dominio_publicados}", p.slug);
            let url = format!("https://{h}/_nucleo/entrar");
            (h, url)
        }
    }
}

// ------------------------------------------------------------ cópia (POST /publicados, foto)

/// Slugs com cópia em preparo neste processo: dois pedidos do mesmo slug não se cruzam (um
/// apagaria a pasta do outro ao falhar).
static EM_PREPARO: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

struct TravaPreparo(String);

impl TravaPreparo {
    /// Uma cópia em preparo por publicado DESTA instalação: a chave leva a pasta de dados, porque
    /// o conjunto é do processo e dois servidores no mesmo processo (testes) têm raízes distintas.
    fn pegar(pasta_dados: &Path, slug: &str) -> Option<Self> {
        let chave = format!("{}\0{slug}", pasta_dados.display());
        let set = EM_PREPARO.get_or_init(|| Mutex::new(HashSet::new()));
        // `then_some(TravaPreparo(..))` construiria a trava mesmo quando o slug já está em
        // preparo e a descartaria com o guard ainda de pé: o `Drop` dela trava o mesmo mutex
        // (deadlock do processo) e, sem o deadlock, soltaria a trava do outro pedido. Só nasce
        // `TravaPreparo` de quem de fato entrou no conjunto.
        let entrou = travar(set).insert(chave.clone());
        if entrou {
            Some(TravaPreparo(chave))
        } else {
            None
        }
    }
}

impl Drop for TravaPreparo {
    fn drop(&mut self) {
        if let Some(set) = EM_PREPARO.get() {
            travar(set).remove(&self.0);
        }
    }
}

/// Cópia pronta em `<raiz>/<slug>/<origem_sha256>`, ainda sem linha no banco. Quem chama grava
/// a linha e, se a gravação falhar, chama [`desfazer_foto`].
pub(crate) struct FotoPreparada {
    pub itens: Vec<ItemSnapshotFoto>,
    pub origem_sha256: String,
    pub ignorados: u64,
    pasta_dados: PathBuf,
    slug: String,
    /// `false` quando a mesma cópia (mesmo conteúdo) já existia: aí desfazer não apaga nada.
    criada: bool,
    _trava: TravaPreparo,
}

/// Validação lexical, sem tocar no disco: principal com extensão do caderno e caminhos
/// confinados (`C4-27.2`); vizinhos relativos à pasta do principal, sem repetição.
fn conferir_pedido_foto(origem_rel: &str, vizinhos: &[String]) -> Result<(), ErroApi> {
    if !caminho_previa_confinado_valido(origem_rel) || origem_rel.contains('%') {
        return Err(origem_invalida(
            "Arquivo principal inválido (caminho relativo à área, sem ocultos nem trancados).",
        ));
    }
    let nome = origem_rel.rsplit('/').next().unwrap_or_default();
    let ext = nome
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if !EXTENSOES_PRINCIPAL_FOTO.contains(&ext.as_str()) {
        return Err(ErroApi::novo(
            400,
            ERRO_PUBLICADO_EXTENSAO_NAO_PERMITIDA,
            "O arquivo principal precisa ser .html, .htm, .md, .pdf ou imagem.",
            false,
        ));
    }
    if vizinhos.len() > MAX_VIZINHOS_FOTO {
        return Err(ErroApi::novo(
            422,
            ERRO_PUBLICADO_LIMITE_ITENS,
            "Itens demais escolhidos para a cópia.",
            false,
        ));
    }
    let mut vistos = HashSet::new();
    for v in vizinhos {
        if !caminho_previa_confinado_valido(v) || v.contains('%') || v.ends_with('/') {
            return Err(caminho_proibido(
                "Item escolhido inválido (relativo à pasta do principal, sem ocultos nem trancados).",
            ));
        }
        if v == nome || !vistos.insert(v.as_str()) {
            return Err(ErroApi::invalido("Item escolhido repetido."));
        }
    }
    Ok(())
}

struct Coleta {
    preparo: OwnedFd,
    itens: Vec<(String, u64, String)>,
    total: u64,
    pastas: usize,
    lidas: usize,
    ignorados: u64,
    pastas_criadas: HashSet<String>,
    copiados: HashSet<String>,
}

fn erro_io(oque: &str, e: Errno) -> ErroApi {
    ErroApi::interno(&format!("e1 cópia do publicado ({oque}): {e}"))
}

fn limite_itens() -> ErroApi {
    ErroApi::novo(
        422,
        ERRO_PUBLICADO_LIMITE_ITENS,
        "A cópia passa de 200 arquivos.",
        false,
    )
}

fn limite_pastas() -> ErroApi {
    ErroApi::novo(
        422,
        ERRO_PUBLICADO_LIMITE_ITENS,
        "A cópia tem pastas demais, fundas demais ou grandes demais.",
        false,
    )
}

/// Nomes de uma pasta (sem `.`/`..`), em ordem. Nome não UTF-8 conta como ignorado.
fn nomes_da_pasta(fd: &OwnedFd, c: &mut Coleta) -> Result<Vec<String>, ErroApi> {
    let mut nomes = Vec::new();
    let mut buf = Vec::<u8>::with_capacity(32 * 1024);
    let mut it = RawDir::new(fd, buf.spare_capacity_mut());
    while let Some(ent) = it.next() {
        let ent = ent.map_err(|e| erro_io("ler pasta", e))?;
        let bruto = ent.file_name().to_bytes();
        if bruto == b"." || bruto == b".." {
            continue;
        }
        c.lidas += 1;
        if c.lidas > MAX_ENTRADAS_LIDAS_FOTO {
            return Err(limite_pastas());
        }
        match std::str::from_utf8(bruto) {
            Ok(s) => nomes.push(s.to_owned()),
            Err(_) => c.ignorados += 1,
        }
    }
    nomes.sort();
    Ok(nomes)
}

/// Cria na pasta de preparo as pastas-mãe de `rel` (`0700`, confinadas ao preparo).
fn criar_pastas_maes(c: &mut Coleta, rel: &str) -> Result<(), ErroApi> {
    let Some((pai, _)) = rel.rsplit_once('/') else {
        return Ok(());
    };
    let mut atual = String::new();
    for seg in pai.split('/') {
        if !atual.is_empty() {
            atual.push('/');
        }
        atual.push_str(seg);
        if c.pastas_criadas.contains(&atual) {
            continue;
        }
        match mkdirat(&c.preparo, atual.as_str(), Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(erro_io("criar pasta", e)),
        }
        c.pastas_criadas.insert(atual.clone());
    }
    Ok(())
}

fn escrever_tudo(fd: &OwnedFd, mut b: &[u8]) -> Result<(), ErroApi> {
    while !b.is_empty() {
        let n = rustix::io::write(fd, b).map_err(|e| erro_io("gravar", e))?;
        if n == 0 {
            return Err(ErroApi::interno("e1 cópia do publicado: gravação parou"));
        }
        b = &b[n..];
    }
    Ok(())
}

/// Copia um arquivo regular já aberto (o mesmo descritor conferido pelo `fstat`).
fn copiar_arquivo(c: &mut Coleta, origem: &OwnedFd, rel: &str, tam: u64) -> Result<(), ErroApi> {
    if c.itens.len() >= MAX_ITENS_FOTO {
        return Err(limite_itens());
    }
    let total = c.total.saturating_add(tam);
    if total > MAX_TAMANHO_FOTO_BYTES {
        return Err(ErroApi::novo(
            413,
            ERRO_PUBLICADO_TAMANHO_EXCEDIDO,
            "A cópia passa de 50 MiB.",
            false,
        ));
    }
    criar_pastas_maes(c, rel)?;
    let destino = openat2_confinado(
        &c.preparo,
        rel,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::CLOEXEC
            | OFlags::NOFOLLOW
            | OFlags::NOCTTY,
        Mode::RUSR,
        RESOLVE_CONFINADO,
    )
    .map_err(|e| erro_io("criar arquivo", e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; BLOCO_COPIA];
    let mut feito: u64 = 0;
    while feito < tam {
        let pedir = usize::try_from((tam - feito).min(BLOCO_COPIA as u64)).unwrap_or(BLOCO_COPIA);
        let n =
            rustix::io::pread(origem, &mut buf[..pedir], feito).map_err(|e| erro_io("ler", e))?;
        if n == 0 {
            // Encolheu durante a cópia: nada de completar com zeros.
            return Err(ErroApi::novo(
                409,
                "publicado.origem_mudou",
                "Um arquivo mudou durante a cópia; tente de novo.",
                true,
            ));
        }
        h.update(&buf[..n]);
        escrever_tudo(&destino, &buf[..n])?;
        feito = feito.saturating_add(n as u64);
    }
    fsync(&destino).map_err(|e| erro_io("fsync", e))?;
    c.total = total;
    c.itens.push((rel.to_owned(), tam, hex(&h.finalize())));
    c.copiados.insert(rel.to_owned());
    Ok(())
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Um item escolhido (`explicito`) ou achado dentro de pasta escolhida. Escolhido e inválido:
/// erro. Achado e inválido (link, oculto, trancado, FIFO, dispositivo): fica de fora.
fn copiar_item(
    c: &mut Coleta,
    base: &OwnedFd,
    rel: &str,
    explicito: bool,
    prof: usize,
) -> Result<(), ErroApi> {
    if c.copiados.contains(rel) {
        return Ok(());
    }
    if !caminho_previa_confinado_valido(rel) || rel.contains('%') {
        if explicito {
            return Err(caminho_proibido("Item escolhido proibido na cópia."));
        }
        c.ignorados += 1;
        return Ok(());
    }
    let fd = match openat2_confinado(base, rel, ABRIR_LEITURA, Mode::empty(), RESOLVE_CONFINADO) {
        Ok(fd) => fd,
        Err(e) if explicito => {
            return Err(match e {
                Errno::LOOP | Errno::XDEV => {
                    caminho_proibido("Link simbólico ou ponto de montagem não entra na cópia.")
                }
                Errno::NOENT | Errno::NOTDIR => {
                    origem_invalida("Item escolhido não existe na pasta do principal.")
                }
                Errno::ACCESS | Errno::PERM => {
                    caminho_proibido("Sem permissão para ler o item escolhido.")
                }
                outro => erro_io("abrir item", outro),
            });
        }
        Err(_) => {
            c.ignorados += 1;
            return Ok(());
        }
    };
    let st = fstat(&fd).map_err(|e| erro_io("fstat", e))?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => {
            let tam = u64::try_from(st.st_size).unwrap_or(u64::MAX);
            copiar_arquivo(c, &fd, rel, tam)
        }
        FileType::Directory => {
            c.pastas += 1;
            if c.pastas > MAX_PASTAS_FOTO || prof >= MAX_PROFUNDIDADE_FOTO {
                return Err(limite_pastas());
            }
            let nomes = nomes_da_pasta(&fd, c)?;
            drop(fd);
            for n in nomes {
                copiar_item(c, base, &format!("{rel}/{n}"), false, prof + 1)?;
            }
            Ok(())
        }
        _ if explicito => Err(caminho_proibido(
            "Só arquivos e pastas comuns entram na cópia.",
        )),
        _ => {
            c.ignorados += 1;
            Ok(())
        }
    }
}

/// `SHA-256` da cópia: caminho, tamanho e `SHA-256` de cada arquivo, em ordem.
fn resumo_da_copia(itens: &[(String, u64, String)]) -> String {
    let mut ord: Vec<&(String, u64, String)> = itens.iter().collect();
    ord.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256::new();
    h.update(b"pub-foto:v1\0");
    for (rel, tam, sha) in ord {
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(tam.to_string().as_bytes());
        h.update(b"\0");
        h.update(sha.as_bytes());
        h.update(b"\n");
    }
    hex(&h.finalize())
}

/// Itens copiados para a foto: `(caminho relativo, tamanho em bytes, sha256)`.
type ItensCopiados = Vec<(String, u64, String)>;
/// Resultado da parte bloqueante da cópia: itens, tamanho total, sha256 da foto e a marca que a
/// tarefa devolve junto.
type CopiaPronta = (ItensCopiados, u64, String, bool);

/// Parte bloqueante da cópia: `preparo` já existe (`0700`, aberta e conferida), o resto é
/// desta função.
fn copiar_para_preparo(
    raiz_area: &Path,
    preparo_fd: OwnedFd,
    origem_rel: &str,
    vizinhos: &[String],
) -> Result<(ItensCopiados, u64), ErroApi> {
    let raiz_fd = openat(
        CWD,
        raiz_area,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| origem_invalida("A pasta da área não está disponível."))?;
    let (pasta_rel, nome) = origem_rel.rsplit_once('/').unwrap_or(("", origem_rel));
    let base = openat2_confinado(
        &raiz_fd,
        if pasta_rel.is_empty() { "." } else { pasta_rel },
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .map_err(|_| origem_invalida("A pasta do arquivo principal não existe nesta área."))?;
    drop(raiz_fd);
    let mut c = Coleta {
        preparo: preparo_fd,
        itens: Vec::new(),
        total: 0,
        pastas: 0,
        lidas: 0,
        ignorados: 0,
        pastas_criadas: HashSet::new(),
        copiados: HashSet::new(),
    };
    // O principal tem de ser arquivo regular (nunca pasta inteira sem arquivo de entrada).
    let fd = openat2_confinado(&base, nome, ABRIR_LEITURA, Mode::empty(), RESOLVE_CONFINADO)
        .map_err(|e| match e {
            Errno::LOOP | Errno::XDEV => caminho_proibido("O arquivo principal é link simbólico."),
            _ => origem_invalida("O arquivo principal não existe nesta área."),
        })?;
    let st = fstat(&fd).map_err(|e| erro_io("fstat", e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(origem_invalida(
            "O arquivo principal precisa ser um arquivo.",
        ));
    }
    copiar_arquivo(
        &mut c,
        &fd,
        nome,
        u64::try_from(st.st_size).unwrap_or(u64::MAX),
    )?;
    drop(fd);
    for v in vizinhos {
        copiar_item(&mut c, &base, v, true, 0)?;
    }
    Ok((c.itens, c.ignorados))
}

/// A pasta `dir` tem cada item da cópia como arquivo regular, com o tamanho e o sha256
/// esperados. Qualquer falta, diferença ou erro de leitura: `false`.
fn copia_confere(dir: &OwnedFd, itens: &[(String, u64, String)]) -> bool {
    let mut buf = vec![0u8; BLOCO_COPIA];
    itens.iter().all(|(rel, tam, sha)| {
        let Ok(fd) = openat2_confinado(
            dir,
            rel.as_str(),
            ABRIR_LEITURA,
            Mode::empty(),
            RESOLVE_CONFINADO,
        ) else {
            return false;
        };
        let Ok(st) = fstat(&fd) else {
            return false;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || u64::try_from(st.st_size).ok() != Some(*tam)
        {
            return false;
        }
        let mut h = Sha256::new();
        let mut feito: u64 = 0;
        while feito < *tam {
            let pedir =
                usize::try_from((*tam - feito).min(BLOCO_COPIA as u64)).unwrap_or(BLOCO_COPIA);
            match rustix::io::pread(&fd, &mut buf[..pedir], feito) {
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    h.update(&buf[..n]);
                    feito = feito.saturating_add(n as u64);
                }
            }
        }
        hex(&h.finalize()) == *sha
    })
}

/// Copia o principal e os vizinhos para a cópia imutável do publicado (`C4-27.2`).
pub(crate) async fn preparar_foto(
    srv: &Srv,
    raiz_area: &Path,
    slug: &str,
    origem_rel: &str,
    vizinhos: &[String],
) -> Result<FotoPreparada, ErroApi> {
    if !slug_ok(slug) {
        return Err(ErroApi::invalido("Slug inválido."));
    }
    conferir_pedido_foto(origem_rel, vizinhos)?;
    let trava = TravaPreparo::pegar(&srv.cfg.pasta_dados, slug).ok_or_else(|| {
        ErroApi::novo(
            409,
            "publicado.em_preparo",
            "Já há uma cópia deste publicado em preparo.",
            true,
        )
    })?;
    let sufixo = util::novo_id("pp").map_err(|e| ErroApi::interno(&e))?;
    if !sufixo
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ErroApi::interno("e1 identificador de preparo"));
    }
    let nome_preparo = format!(".preparo-{slug}-{sufixo}");
    let pasta_dados = srv.cfg.pasta_dados.clone();
    let dados = pasta_dados.clone();
    let slug_dono = slug.to_owned();
    let raiz_area = raiz_area.to_path_buf();
    let origem_rel = origem_rel.to_owned();
    let vizinhos = vizinhos.to_vec();
    // Criar, renomear e apagar: tudo relativo ao descritor da raiz das cópias (`E1b`).
    let res = tokio::task::spawn_blocking(move || -> Result<CopiaPronta, ErroApi> {
        let raiz = raiz_fotos_fd(&dados, true).map_err(|e| erro_io("raiz das cópias", e))?;
        mkdirat(&raiz, nome_preparo.as_str(), Mode::RWXU)
            .map_err(|e| erro_io("criar preparo", e))?;
        let desfazer = |raiz: &OwnedFd| {
            if remover_em(raiz, OsStr::new(&nome_preparo), 0).is_err() {
                util::registrar("e1: pasta de preparo de publicado ficou no disco");
            }
        };
        let copiado = pasta_em(&raiz, &nome_preparo, false)
            .map_err(|e| erro_io("abrir preparo", e))
            .and_then(|fd| copiar_para_preparo(&raiz_area, fd, &origem_rel, &vizinhos));
        let (itens, ignorados) = match copiado {
            Ok(v) => v,
            Err(e) => {
                desfazer(&raiz);
                return Err(e);
            }
        };
        let sha = resumo_da_copia(&itens);
        let pasta_slug = match pasta_em(&raiz, &slug_dono, true) {
            Ok(fd) => fd,
            Err(e) => {
                desfazer(&raiz);
                return Err(erro_io("pasta do publicado", e));
            }
        };
        // Mesma cópia já no lugar (mesmo conteúdo): reaproveita só se for pasta de verdade e
        // tiver todos os itens, com tamanho e sha256 conferidos. Pasta que ficou pela metade
        // (apagar interrompido de uma cópia antiga que depois voltou a ser a pedida) sai, e a
        // cópia nova entra no lugar. O que não é pasta nunca é sobrescrito.
        //
        // Pasta refeita sai com `criada = false`: ela pode ser a cópia que está no ar (a linha
        // aponta para este sha), e `desfazer_foto` de um pedido que perder a transação não pode
        // apagá-la. Refeita, ela fica completa no disco de qualquer jeito.
        let mut existia = false;
        match statat(&pasta_slug, sha.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::Directory => {
                desfazer(&raiz);
                return Err(ErroApi::interno("e1 cópia existente não é pasta"));
            }
            Ok(_) => {
                let inteira = pasta_em(&pasta_slug, &sha, false)
                    .map(|fd| copia_confere(&fd, &itens))
                    .unwrap_or(false);
                if inteira {
                    desfazer(&raiz);
                    return Ok((itens, ignorados, sha, false));
                }
                util::registrar("e1: cópia de publicado incompleta no disco; refeita");
                if let Err(e) = remover_em(&pasta_slug, OsStr::new(&sha), 0) {
                    desfazer(&raiz);
                    return Err(erro_io("tirar cópia incompleta", e));
                }
                existia = true;
            }
            Err(Errno::NOENT) => {}
            Err(e) => {
                desfazer(&raiz);
                return Err(erro_io("conferir cópia", e));
            }
        }
        if let Err(e) = renameat(&raiz, nome_preparo.as_str(), &pasta_slug, sha.as_str()) {
            desfazer(&raiz);
            return Err(erro_io("publicar cópia", e));
        }
        Ok((itens, ignorados, sha, !existia))
    })
    .await
    .map_err(|e| ErroApi::interno(&format!("e1 cópia do publicado: {e}")))??;
    let (itens, ignorados, origem_sha256, criada) = res;
    Ok(FotoPreparada {
        itens: itens
            .into_iter()
            .map(|(caminho_rel, tamanho_bytes, _)| ItemSnapshotFoto {
                caminho_rel,
                tamanho_bytes,
                eh_symlink: false,
            })
            .collect(),
        origem_sha256,
        ignorados,
        pasta_dados,
        slug: slug.to_owned(),
        criada,
        _trava: trava,
    })
}

/// A linha não foi gravada: tira a cópia que este pedido criou (a que já existia fica).
pub(crate) async fn desfazer_foto(f: FotoPreparada) {
    if !f.criada {
        return;
    }
    let (dados, slug, sha) = (
        f.pasta_dados.clone(),
        f.slug.clone(),
        f.origem_sha256.clone(),
    );
    let r = tokio::task::spawn_blocking(move || remover_foto(&dados, &slug, Some(&sha))).await;
    if !matches!(r, Ok(Ok(()))) {
        util::registrar("e1: cópia de publicado não gravado ficou no disco");
    }
    drop(f);
}

/// Republicação gravada: apaga a cópia antiga (`<publicados>/<slug>/<sha_antigo>`) enquanto a
/// trava de preparo do slug ainda está com `f`, então nenhum outro preparo do mesmo publicado
/// corre junto. Quem já abriu um arquivo dela continua lendo pelo descritor; pedidos novos leem
/// o `origem_sha256` novo da linha. Mesmo conteúdo (`sha_antigo` igual ao novo) ou valor que
/// não é sha: não apaga nada. Falha só vai para o registro (a linha já aponta para a nova).
pub(crate) async fn apagar_foto_antiga(f: &FotoPreparada, sha_antigo: &str) {
    if sha_antigo == f.origem_sha256 || !eh_hex64(sha_antigo) || !slug_ok(&f.slug) {
        return;
    }
    let (dados, slug, sha) = (f.pasta_dados.clone(), f.slug.clone(), sha_antigo.to_owned());
    let r = tokio::task::spawn_blocking(move || remover_foto(&dados, &slug, Some(&sha))).await;
    if !matches!(r, Ok(Ok(()))) {
        util::registrar("e1: cópia antiga de publicado republicado ficou no disco");
    }
}

/// Publicado removido (`PUB-07`): apaga as cópias dele (nunca a origem na área).
pub(crate) async fn apagar_fotos(srv: &Srv, slug: &str) {
    if !slug_ok(slug) {
        return;
    }
    let dados = srv.cfg.pasta_dados.clone();
    let slug = slug.to_owned();
    let r = tokio::task::spawn_blocking(move || remover_foto(&dados, &slug, None)).await;
    if !matches!(r, Ok(Ok(()))) {
        util::registrar("e1: cópia de publicado removido não foi apagada");
    }
}

// ------------------------------------------------------------ servidor de conteúdo

/// Lista fixa de extensões (`C4-32`, `X-Content-Type-Options: nosniff` em toda resposta).
/// `None`: sai como `application/octet-stream` com `attachment`.
fn tipo_por_extensao(rel: &str) -> Option<&'static str> {
    let nome = rel.rsplit('/').next().unwrap_or_default();
    let ext = nome.rsplit_once('.')?.1.to_ascii_lowercase();
    Some(match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "svg" => TIPO_SVG,
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "pdf" => "application/pdf",
        _ => return None,
    })
}

fn eh_markdown(rel: &str) -> bool {
    rel.rsplit('/')
        .next()
        .and_then(|n| n.rsplit_once('.'))
        .is_some_and(|(_, e)| e.eq_ignore_ascii_case("md"))
}

fn midia_embutivel(tipo: &str) -> bool {
    tipo.starts_with("video/")
        || tipo.starts_with("audio/")
        || (tipo.starts_with("image/") && tipo != TIPO_SVG)
}

/// Decodifica `%XX` uma única vez. `None` se a sequência for inválida ou o resultado não UTF-8.
fn decodificar_uma_vez(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Caminho pedido → caminho relativo dentro da cópia. `/` é o arquivo principal; `x/` é
/// `x/index.html` (nunca listagem). `None` = `404`.
fn caminho_pedido(caminho_url: &str, nome_principal: &str) -> Option<String> {
    if caminho_url == "/" {
        return Some(nome_principal.to_owned());
    }
    let sem_barra = caminho_url.strip_prefix('/')?;
    let bruto = if sem_barra.ends_with('/') {
        format!("{sem_barra}index.html")
    } else {
        sem_barra.to_owned()
    };
    // Caminho relativo à cópia, sempre: `//etc/passwd` (ou `/%2Fetc`) viraria absoluto depois de
    // tirar a primeira barra, e segmento vazio no meio (`a//b`) não é nome de arquivo. O `openat2`
    // confinado já recusaria; aqui a recusa é antes de tocar o disco.
    let relativo = |c: &str| !c.starts_with('/') && !c.contains("//");
    if !relativo(&bruto) || !caminho_previa_confinado_valido(&bruto) {
        return None;
    }
    let rel = decodificar_uma_vez(&bruto)?;
    (relativo(&rel) && caminho_previa_confinado_valido(&rel) && !rel.contains('\0')).then_some(rel)
}

/// Cabeçalhos de toda resposta do host do publicado (`C4-05`, `C4-06.4` "demais respostas",
/// `C4-29.4`, `C4-32.2`), por cima do que a resposta trouxer.
struct Moldura {
    csp: &'static str,
    robots: Option<&'static str>,
    cache: &'static str,
    corp_cruzado: bool,
}

impl Moldura {
    const FECHADA: Moldura = Moldura {
        csp: CSP_PREVIA_ISOLADA,
        robots: Some("noindex, nofollow"),
        cache: "no-store",
        corp_cruzado: false,
    };
}

/// : moldura fechada (sem cookie, sem CORS, `no-store`, `noindex`) para as respostas do host
/// por caminho que não são conteúdo de publicado (`302`, `308`, `404`, `501`).
pub(crate) fn emoldurar_fechada(srv: &Srv, r: Response) -> Response {
    emoldurar(srv, r, &Moldura::FECHADA)
}

fn emoldurar(srv: &Srv, mut r: Response, m: &Moldura) -> Response {
    let h = r.headers_mut();
    let cors: Vec<header::HeaderName> = h
        .keys()
        .filter(|k| k.as_str().starts_with("access-control-"))
        .cloned()
        .collect();
    for k in cors {
        h.remove(k);
    }
    h.remove(header::SET_COOKIE);
    h.remove(header::CONTENT_ENCODING);
    h.remove(header::WWW_AUTHENTICATE);
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(m.csp),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static(if m.corp_cruzado {
            "cross-origin"
        } else {
            "same-origin"
        }),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        "permissions-policy",
        HeaderValue::from_static(PERMISSIONS_POLICY_PREVIA_ISOLADA),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(m.cache));
    match m.robots {
        Some(v) => {
            h.insert("x-robots-tag", HeaderValue::from_static(v));
        }
        None => {
            h.remove("x-robots-tag");
        }
    }
    if srv.cfg.tls_consumo.is_some() {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(crate::web::HSTS),
        );
    }
    r
}

fn redirecionar(status: StatusCode, destino: &str) -> Response {
    let mut r = status.into_response();
    if let Ok(v) = HeaderValue::from_str(destino) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

/// Quem pode ver agora: decisão já feita, ou a resposta (redirecionamento/erro) a devolver.
enum Acesso {
    Liberado,
    Recusado(Response),
}

/// `time`: conta ativa, escopo completo e acesso atual à área (o mesmo teste do C4 no bilhete e
/// na troca, `verificar_acesso_area_conn`), conferido a cada pedido. Devolve o papel da conta
/// (`"administrador"` ou `"usuario"`) quando o acesso está liberado.
pub(crate) async fn papel_pessoa_na_area(
    n: &NucleoDominio,
    pessoa: &str,
    area_id: &str,
) -> Result<Option<String>, ErroApi> {
    // (estado, escopo_acesso, papel, arquivada, politica_acesso, membro)
    let linha = sqlx::query_as::<_, (String, String, String, i64, String, i64)>(
        "SELECT c.estado, c.escopo_acesso, c.papel, a.arquivada, a.politica_acesso, \
                EXISTS (SELECT 1 FROM areas_membros m WHERE m.area_id = a.id AND m.pessoa = c.pessoa) \
           FROM auth_contas c JOIN areas a ON a.id = ?2 \
          WHERE c.pessoa = ?1",
    )
    .bind(pessoa)
    .bind(area_id)
    .fetch_optional(n.c4.nucleo())
    .await
    .map_err(|_| indisponivel())?;
    Ok(linha.and_then(|(estado, escopo, papel, arquivada, politica, membro)| {
        let pode = estado == "ativa"
            && escopo == "completo"
            && arquivada == 0
            && (papel == "administrador"
                || politica == "todos_membros"
                || (politica == "lista" && membro != 0));
        pode.then_some(papel)
    }))
}

async fn pessoa_ve_area(n: &NucleoDominio, pessoa: &str, area_id: &str) -> Result<bool, ErroApi> {
    Ok(papel_pessoa_na_area(n, pessoa, area_id).await?.is_some())
}

fn indisponivel() -> ErroApi {
    ErroApi::novo(
        503,
        "servico.indisponivel",
        "Serviço temporariamente ocupado; tente novamente.",
        true,
    )
}

async fn conferir_acesso(
    srv: &Srv,
    n: &NucleoDominio,
    alvo: &AlvoPublicado,
    p: &PublicadoLinha,
    vis: VisibilidadePublicado,
    cab: &HeaderMap,
) -> Result<Acesso, ErroApi> {
    if vis == VisibilidadePublicado::Publico {
        // Nenhum cookie é lido: a resposta é a mesma logado ou anônimo (`C4-05.4`).
        return Ok(Acesso::Liberado);
    }
    let sem_sessao = || -> Result<Acesso, ErroApi> {
        if vis == VisibilidadePublicado::Senha {
            return Ok(Acesso::Recusado(redirecionar(
                StatusCode::SEE_OTHER,
                "/_nucleo/pub-senha",
            )));
        }
        // `C4-29.1`: visitante sem sessão vai ao lançador do portal (slug inexistente já deu 404).
        match alvo.portal.as_deref() {
            Some(portal) => Ok(Acesso::Recusado(redirecionar(
                StatusCode::SEE_OTHER,
                &format!("https://{portal}/publicados/{}/abrir", p.slug),
            ))),
            None => Err(ErroApi::novo(
                401,
                "acesso.nao_autenticado",
                "Sessão do publicado ausente.",
                false,
            )),
        }
    };
    let nome_cookie = if alvo.por_caminho {
        nome_cookie_sessao_caminho(true, &p.slug)
    } else {
        format!("__Host-pub_{}", p.slug)
    };
    let Some(sid) = crate::c4_ponte::cookie(cab, &nome_cookie) else {
        return sem_sessao();
    };
    let epoca = srv
        .banco
        .epoca_seguranca_global()
        .map(|e| e.max(1))
        .map_err(|_| indisponivel())?;
    let s = match n
        .c4
        .validar_sessao_publicado_leitura(
            &sid,
            &alvo.host,
            epoca,
            util::agora_unix(),
            TOQUE_SESSAO_S,
        )
        .await
    {
        Ok(s) => s,
        Err(e) if e.status >= 500 => return Err(indisponivel()),
        Err(_) => return sem_sessao(),
    };
    if s.tipo_alvo != "publicado" || s.alvo_slug != p.slug {
        return sem_sessao();
    }
    if s.origem_tipo == "senha_pub" {
        // Sessão de senha só vale enquanto o publicado é `senha` liberado (o C4 confere a
        // `versao_senha`, o estado e a aprovação a cada uso).
        return if vis == VisibilidadePublicado::Senha {
            Ok(Acesso::Liberado)
        } else {
            sem_sessao()
        };
    }
    let Some(pessoa) = s.pessoa.as_deref() else {
        return sem_sessao();
    };
    if pessoa_ve_area(n, pessoa, &p.area_id).await? {
        Ok(Acesso::Liberado)
    } else {
        sem_sessao()
    }
}

/// Entrada do filtro: todo pedido fora de `/_nucleo/*` no host de um publicado.
pub(crate) async fn servir(
    srv: &Srv,
    ip: IpAddr,
    alvo: AlvoPublicado,
    metodo: &Method,
    uri: &Uri,
    cab: &HeaderMap,
) -> Response {
    match servir_interno(srv, ip, &alvo, metodo, uri, cab).await {
        Ok((r, m)) => emoldurar(srv, r, &m),
        Err(e) => {
            let status = e.status;
            let mut r = e.into_response();
            if status == 405 {
                r.headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            }
            emoldurar(srv, r, &Moldura::FECHADA)
        }
    }
}

async fn servir_interno(
    srv: &Srv,
    ip: IpAddr,
    alvo: &AlvoPublicado,
    metodo: &Method,
    uri: &Uri,
    cab: &HeaderMap,
) -> Result<(Response, Moldura), ErroApi> {
    // Ordem (`E1b`): o limitador por IP conta todo pedido, inclusive a host sem publicado (é
    // o que segura varredura); publicado inexistente ou inativo é `404` igual para qualquer
    // método e query; só depois vêm `405` e o `401` de segredo na URL.
    if let Err(espera) =
        srv.taxa
            .contar_anonimo(&chave_ip(ip), "pub_conteudo", TETO_CONTEUDO_IP_MIN)
    {
        return Ok((
            erro_429("Pedidos demais; tente de novo.", espera),
            Moldura::FECHADA,
        ));
    }
    let n = srv.nucleo().ok_or_else(indisponivel)?;
    let p = match n.c4.obter_publicado(&alvo.slug).await {
        Ok(Some(p)) => p,
        Ok(None) => return Err(nao_encontrado()),
        Err(e) if e.status >= 500 => return Err(indisponivel()),
        Err(_) => return Err(nao_encontrado()),
    };
    // Página ativa: a cópia (`foto`) ou a pasta da área lida a cada pedido (`aovivo`). `docker` e
    // `porta` têm processo e não passam por aqui.
    let ao_vivo = match p.modo.as_str() {
        "foto" => false,
        "aovivo" => true,
        _ => return Err(nao_encontrado()),
    };
    if p.estado != "ativo" {
        return Err(nao_encontrado());
    }
    let cabeca = *metodo == Method::HEAD;
    if !cabeca && *metodo != Method::GET {
        return Err(ErroApi::novo(
            405,
            "pedido.metodo_nao_permitido",
            "Publicado estático aceita só GET e HEAD.",
            false,
        ));
    }
    // Segredo na URL nunca é aceito nem ecoado (`C4-04.2`, `CM-18`). O resto da query é ignorado.
    if uri.query().is_some_and(contem_parametro_proibido_query) {
        return Err(ErroApi::novo(
            401,
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            "Bilhete ou segredo na query string é proibido.",
            false,
        ));
    }
    let exp = exposicao(&p);
    // Foto: o principal é o arquivo de `origem_rel`. Ao vivo: `origem_rel` é a pasta e o
    // principal é o `index.html` dela (`PRINCIPAL_AOVIVO`).
    let nome_principal = if ao_vivo {
        PRINCIPAL_AOVIVO
    } else {
        p.origem_rel.rsplit('/').next().unwrap_or_default()
    };
    let rel = caminho_pedido(uri.path(), nome_principal).ok_or_else(nao_encontrado)?;
    // Alcance do ao vivo (`C4-27.3`): fora de `arquivos_permitidos` (ou oculto, trancado,
    // manifesto) é o mesmo `404` de quem não existe, antes de olhar o disco.
    let permitidos: Vec<String> = if ao_vivo {
        serde_json::from_str(&p.arquivos_permitidos_json).map_err(|_| nao_encontrado())?
    } else {
        Vec::new()
    };
    if ao_vivo && !aovivo_permite(&rel, &permitidos) {
        return Err(nao_encontrado());
    }
    match dominio_proprio_servido(&p, &exp) {
        // Host padrão de publicado com domínio próprio servindo: `308` para ele (`C4-31.2`),
        // só com o caminho já validado e sem a query.
        Some(d) if d != alvo.host => {
            return Ok((
                redirecionar(
                    StatusCode::PERMANENT_REDIRECT,
                    &format!("https://{d}{}", uri.path()),
                ),
                Moldura::FECHADA,
            ));
        }
        Some(_) => {}
        None if p.dominio_proprio.as_deref() == Some(alvo.host.as_str()) => {
            return Err(nao_encontrado());
        }
        None => {}
    }
    let vis = exp.visibilidade_efetiva;
    // : pelo host por caminho a sessão é `__Secure-pub_<slug>` (`Path=/<slug>/`), vinda do
    // lançador do portal; a página de senha (`/_nucleo/pub-senha`) ainda não existe nesse modo.
    if alvo.por_caminho && vis == VisibilidadePublicado::Senha {
        return Err(ErroApi::novo(
            501,
            "hospedagem.caminho_sessao_pendente",
            "Publicado com senha ainda não é servido pela hospedagem por caminho.",
            false,
        ));
    }
    if let Acesso::Recusado(r) = conferir_acesso(srv, n, alvo, &p, vis, cab).await? {
        return Ok((r, Moldura::FECHADA));
    }
    let publico = vis == VisibilidadePublicado::Publico;
    let robots = cabecalho_robots_publicado(&exp);
    let cache = if publico { "no-cache" } else { "no-store" };

    let (fd, st) = if ao_vivo {
        // Área lida a cada pedido: arquivada (ou apagada) tira a página do ar na hora.
        let area = match n.areas_srv.obter_area(&p.area_id).await {
            Ok(Some(a)) if !a.arquivada => a,
            Ok(_) => return Err(nao_encontrado()),
            Err(_) => return Err(indisponivel()),
        };
        match abrir_ao_vivo(&area.caminho, &p, &rel) {
            AoVivo::Arquivo(fd, st) => (fd, st),
            // Pasta pedida sem a barra: vai para `<nome>/` (que pede o `index.html` dela). Relativo
            // ao último segmento, vale no host do publicado e no host por caminho.
            AoVivo::Pasta => {
                let ultimo = uri.path().rsplit('/').next().unwrap_or_default();
                return Ok((
                    redirecionar(StatusCode::PERMANENT_REDIRECT, &format!("{ultimo}/")),
                    Moldura::FECHADA,
                ));
            }
            AoVivo::SemLeitura => return Err(sem_leitura()),
            AoVivo::Nada => return Err(nao_encontrado()),
        }
    } else {
        abrir_na_foto(srv, &p, &rel).ok_or_else(nao_encontrado)?
    };
    let total = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    // A cópia tem teto (`C4-27.2`); o ao vivo serve vídeo de GB em streaming, sem teto.
    if !ao_vivo && total > MAX_TAMANHO_FOTO_BYTES {
        return Err(nao_encontrado());
    }
    let etag = etag_forte(&st);

    if eh_markdown(&rel) {
        if total > MAX_MARKDOWN_BYTES {
            return Err(nao_encontrado());
        }
        let etag_md = format!("\"md-{}", etag.trim_start_matches('"'));
        let moldura = Moldura {
            csp: CSP_PREVIA_ISOLADA,
            robots,
            cache,
            corp_cruzado: false,
        };
        if casa_if_none_match(cab, &etag_md) {
            let mut r = StatusCode::NOT_MODIFIED.into_response();
            inserir(&mut r, header::ETAG, &etag_md);
            return Ok((r, moldura));
        }
        let bruto = ler_tudo(&fd, total).ok_or_else(nao_encontrado)?;
        let titulo = if ao_vivo {
            p.titulo.as_str()
        } else {
            nome_principal
        };
        let html = markdown_para_html(&String::from_utf8_lossy(&bruto), titulo);
        let tam = html.len();
        let mut r = Response::new(if cabeca {
            Body::empty()
        } else {
            Body::from(html)
        });
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        inserir(&mut r, header::ETAG, &etag_md);
        inserir(&mut r, header::CONTENT_LENGTH, &tam.to_string());
        return Ok((r, moldura));
    }

    let tipo = tipo_por_extensao(&rel);
    let moldura = Moldura {
        // SVG navegado como documento não roda script (`E1b`); em `<img>` segue igual.
        csp: if tipo == Some(TIPO_SVG) {
            CSP_SVG
        } else {
            CSP_PREVIA_ISOLADA
        },
        robots,
        cache,
        corp_cruzado: exp.permitir_embed_midia_efetivo && tipo.is_some_and(midia_embutivel),
    };
    let base = |r: &mut Response| {
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(tipo.unwrap_or("application/octet-stream")),
        );
        if tipo.is_none() {
            h.insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment"),
            );
        }
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        inserir(r, header::ETAG, &etag);
    };
    if casa_if_none_match(cab, &etag) {
        let mut r = StatusCode::NOT_MODIFIED.into_response();
        base(&mut r);
        return Ok((r, moldura));
    }
    let range = cab.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (status, ini, len, faixa) = match range {
        Some(rc) if if_range_permite(cab, &etag) => match analisar_range(rc, total) {
            FaixaResultado::Insatisfazivel => {
                let mut r = Response::new(Body::empty());
                *r.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                base(&mut r);
                inserir(&mut r, header::CONTENT_RANGE, &format!("bytes */{total}"));
                return Ok((r, moldura));
            }
            FaixaResultado::Parcial { ini, fim } => (
                StatusCode::PARTIAL_CONTENT,
                ini,
                fim - ini + 1,
                Some(format!("bytes {ini}-{fim}/{total}")),
            ),
            FaixaResultado::Ignorar => (StatusCode::OK, 0, total, None),
        },
        _ => (StatusCode::OK, 0, total, None),
    };
    let corpo = if cabeca || len == 0 {
        Body::empty()
    } else {
        let chave = format!("pubc:ip:{}", chave_ip(ip));
        let Some(vaga_ip) = srv
            .streams_arquivos
            .pegar(&chave, RANGE_MAX_STREAMS_SESSAO_OU_IP)
        else {
            return Ok((
                erro_429("Downloads simultâneos demais.", 5),
                Moldura::FECHADA,
            ));
        };
        let Some(vaga_global) = srv
            .streams_arquivos
            .pegar("pubc:__global__", RANGE_MAX_STREAMS_GLOBAIS)
        else {
            return Ok((
                erro_429("Servidor ocupado; tente de novo.", 5),
                Moldura::FECHADA,
            ));
        };
        Body::from_stream(StreamArquivo::novo(
            File::from(fd),
            vaga_ip,
            vaga_global,
            ini,
            len,
        ))
    };
    let mut r = Response::new(corpo);
    *r.status_mut() = status;
    base(&mut r);
    if let Some(f) = faixa {
        inserir(&mut r, header::CONTENT_RANGE, &f);
    }
    inserir(&mut r, header::CONTENT_LENGTH, &len.to_string());
    Ok((r, moldura))
}

fn inserir(r: &mut Response, nome: header::HeaderName, valor: &str) {
    if let Ok(v) = HeaderValue::from_str(valor) {
        r.headers_mut().insert(nome, v);
    }
}

/// Abre `rel` dentro da cópia: raiz das cópias conferida (dono, modo, sem link) e
/// `<slug>/<sha>/<rel>` por `openat2` confinado com `O_NOFOLLOW`; só arquivo regular.
/// Qualquer falha: `None` (`404`).
fn abrir_na_foto(srv: &Srv, p: &PublicadoLinha, rel: &str) -> Option<(OwnedFd, rustix::fs::Stat)> {
    if !slug_ok(&p.slug) || !eh_hex64(&p.origem_sha256) {
        return None;
    }
    let raiz = raiz_fotos_fd(&srv.cfg.pasta_dados, false).ok()?;
    let caminho = format!("{}/{}/{rel}", p.slug, p.origem_sha256);
    let fd = openat2_confinado(
        &raiz,
        caminho.as_str(),
        ABRIR_LEITURA,
        Mode::empty(),
        RESOLVE_CONFINADO,
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    (FileType::from_raw_mode(st.st_mode) == FileType::RegularFile).then_some((fd, st))
}

/// O que abrir um caminho do ao vivo deu.
enum AoVivo {
    Arquivo(OwnedFd, rustix::fs::Stat),
    /// O caminho é uma pasta (pedida sem a barra final).
    Pasta,
    /// Existe, mas o processo do núcleo não lê (`EACCES`): `403` com o conserto.
    SemLeitura,
    /// Não existe, é link, atravessa montagem ou não é arquivo nem pasta: `404`.
    Nada,
}

/// `403` de arquivo que o núcleo não lê (como no contrato legado, reporte 306): sem isso o leitor
/// falharia no meio do corpo e a conexão cairia sem explicação.
fn sem_leitura() -> ErroApi {
    ErroApi::novo(
        403,
        "publicado.sem_leitura",
        "O núcleo não consegue ler este arquivo (só o dono lê). Quem publicou pode liberar a \
         leitura pro grupo: chmod g+r no arquivo.",
        false,
    )
}

/// Abre `rel` (já dentro do alcance, `aovivo_permite`) na pasta de origem de um publicado
/// `aovivo`, a cada pedido: raiz da área sem seguir link no último componente; pasta de origem e
/// `rel` por `openat2` confinado (`RESOLVE_BENEATH | NO_SYMLINKS | NO_MAGICLINKS | NO_XDEV`,
/// `C5-06`), com `O_NOFOLLOW`; o `openat2_confinado` cai para `openat` componente a componente com
/// `O_NOFOLLOW` se o kernel der `ENOSYS` (`RestrictSUIDSGID`). Pasta, arquivo regular ou nada.
fn abrir_ao_vivo(raiz_area: &str, p: &PublicadoLinha, rel: &str) -> AoVivo {
    let Ok(raiz) = openat(
        CWD,
        raiz_area,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) else {
        return AoVivo::Nada;
    };
    let pasta = match openat2_confinado(
        &raiz,
        p.origem_rel.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        RESOLVE_CONFINADO,
    ) {
        Ok(fd) => fd,
        Err(Errno::ACCESS) => return AoVivo::SemLeitura,
        Err(_) => return AoVivo::Nada,
    };
    let fd = match openat2_confinado(&pasta, rel, ABRIR_LEITURA, Mode::empty(), RESOLVE_CONFINADO) {
        Ok(fd) => fd,
        Err(Errno::ACCESS | Errno::PERM) => return AoVivo::SemLeitura,
        Err(_) => return AoVivo::Nada,
    };
    let Ok(st) = fstat(&fd) else {
        return AoVivo::Nada;
    };
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => AoVivo::Arquivo(fd, st),
        FileType::Directory => AoVivo::Pasta,
        _ => AoVivo::Nada,
    }
}

fn ler_tudo(fd: &OwnedFd, tam: u64) -> Option<Vec<u8>> {
    let tam = usize::try_from(tam).ok()?;
    let mut out = vec![0u8; tam];
    let mut feito = 0usize;
    while feito < tam {
        let n = rustix::io::pread(fd, &mut out[feito..], feito as u64).ok()?;
        if n == 0 {
            return None;
        }
        feito += n;
    }
    Some(out)
}

// ------------------------------------------------------------ Markdown seguro (C4-27.2, C-27)

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Destino de link ou imagem aceito: `http(s)`, `mailto`, âncora ou caminho relativo sem
/// esquema. `javascript:`, `data:`, `//host` e afins viram texto.
fn destino_seguro(u: &str) -> bool {
    let t = u.trim();
    if t.is_empty() || t.starts_with("//") || t.chars().any(|c| c.is_control() || c == ' ') {
        return false;
    }
    let l = t.to_ascii_lowercase();
    if l.starts_with("http://") || l.starts_with("https://") || l.starts_with("mailto:") {
        return true;
    }
    match t.find(':') {
        None => true,
        Some(i) => t[..i].contains('/') || t[..i].contains('?') || t[..i].contains('#'),
    }
}

/// Profundidade de aninhamento inline (negrito dentro de itálico dentro de link...).
const MAX_ANINHAMENTO_MD: usize = 4;

/// Próxima ocorrência de um marcador a partir de cada posição (tabela de `n + 1` entradas, `n` =
/// não há). Custo linear: o parser inline nunca volta a varrer o texto.
fn proximas(c: &[char], marca: &[char]) -> Vec<usize> {
    let n = c.len();
    let mut v = vec![n; n + 1];
    for k in (0..n).rev() {
        v[k] = if c[k..].starts_with(marca) {
            k
        } else {
            v[k + 1]
        };
    }
    v
}

fn achar(t: &[usize], de: usize) -> Option<usize> {
    let n = t.len().saturating_sub(1);
    t.get(de).copied().filter(|&k| k < n)
}

/// Inline: `código`, **negrito**, *itálico*, [texto](url) e ![alt](src). Tudo o mais é texto
/// escapado (HTML embutido sai literal).
fn inline(s: &str) -> String {
    inline_n(s, 0)
}

fn inline_n(s: &str, prof: usize) -> String {
    if prof > MAX_ANINHAMENTO_MD {
        return esc(s);
    }
    let c: Vec<char> = s.chars().collect();
    let crase = proximas(&c, &['`']);
    let duplo = proximas(&c, &['*', '*']);
    let simples = proximas(&c, &['*']);
    let meio = proximas(&c, &[']', '(']);
    let fecha = proximas(&c, &[')']);
    let trecho = |a: usize, b: usize| -> String { c[a..b].iter().collect() };
    let mut o = String::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '`'
            && let Some(f) = achar(&crase, i + 1)
        {
            o.push_str(&format!("<code>{}</code>", esc(&trecho(i + 1, f))));
            i = f + 1;
            continue;
        }
        if c[i..].starts_with(&['*', '*'])
            && let Some(f) = achar(&duplo, i + 2)
            && f > i + 2
        {
            o.push_str(&format!(
                "<strong>{}</strong>",
                inline_n(&trecho(i + 2, f), prof + 1)
            ));
            i = f + 2;
            continue;
        }
        if c[i] == '*'
            && let Some(f) = achar(&simples, i + 1)
            && f > i + 1
        {
            o.push_str(&format!(
                "<em>{}</em>",
                inline_n(&trecho(i + 1, f), prof + 1)
            ));
            i = f + 1;
            continue;
        }
        let imagem = c[i] == '!' && c.get(i + 1) == Some(&'[');
        let ini = if imagem { i + 1 } else { i };
        if c[ini] == '['
            && let Some(fe) = achar(&meio, ini + 1)
            && let Some(fu) = achar(&fecha, fe + 2)
        {
            let texto = trecho(ini + 1, fe);
            let url = trecho(fe + 2, fu);
            if destino_seguro(&url) {
                if imagem {
                    o.push_str(&format!(
                        "<img src=\"{}\" alt=\"{}\">",
                        esc(url.trim()),
                        esc(&texto)
                    ));
                } else {
                    o.push_str(&format!(
                        "<a href=\"{}\" rel=\"noopener noreferrer\">{}</a>",
                        esc(url.trim()),
                        inline_n(&texto, prof + 1)
                    ));
                }
                i = fu + 1;
                continue;
            }
        }
        o.push_str(&esc(&c[i].to_string()));
        i += 1;
    }
    o
}

/// Markdown → HTML no servidor, sem `<script>` nem atributo de evento: todo texto escapado.
/// Blocos: títulos `#`, listas `-`/`*`/`1.`, citação `>`, código cercado e regra `---`.
pub(crate) fn markdown_para_html(md: &str, titulo: &str) -> String {
    let mut corpo = String::new();
    let mut paragrafo: Vec<String> = Vec::new();
    let mut lista: Option<&'static str> = None;
    let mut codigo: Option<String> = None;
    let fechar_par = |p: &mut Vec<String>, o: &mut String| {
        if !p.is_empty() {
            o.push_str(&format!("<p>{}</p>\n", inline(&p.join(" "))));
            p.clear();
        }
    };
    let fechar_lista = |l: &mut Option<&'static str>, o: &mut String| {
        if let Some(t) = l.take() {
            o.push_str(&format!("</{t}>\n"));
        }
    };
    for linha in md.lines() {
        if let Some(bloco) = codigo.as_mut() {
            if linha.trim_start().starts_with("```") {
                corpo.push_str(&format!("<pre><code>{}</code></pre>\n", esc(bloco)));
                codigo = None;
            } else {
                bloco.push_str(linha);
                bloco.push('\n');
            }
            continue;
        }
        let t = linha.trim();
        if t.starts_with("```") {
            fechar_par(&mut paragrafo, &mut corpo);
            fechar_lista(&mut lista, &mut corpo);
            codigo = Some(String::new());
            continue;
        }
        if t.is_empty() {
            fechar_par(&mut paragrafo, &mut corpo);
            fechar_lista(&mut lista, &mut corpo);
            continue;
        }
        let nivel = t.chars().take_while(|&c| c == '#').count();
        if (1..=6).contains(&nivel) && t[nivel..].starts_with(' ') {
            fechar_par(&mut paragrafo, &mut corpo);
            fechar_lista(&mut lista, &mut corpo);
            corpo.push_str(&format!(
                "<h{nivel}>{}</h{nivel}>\n",
                inline(t[nivel..].trim())
            ));
            continue;
        }
        if t == "---" || t == "***" {
            fechar_par(&mut paragrafo, &mut corpo);
            fechar_lista(&mut lista, &mut corpo);
            corpo.push_str("<hr>\n");
            continue;
        }
        let item_ul = t.strip_prefix("- ").or_else(|| t.strip_prefix("* "));
        let item_ol = t
            .split_once(". ")
            .filter(|(n, _)| !n.is_empty() && n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit()))
            .map(|(_, r)| r);
        if let Some((tipo, resto)) = item_ul.map(|r| ("ul", r)).or(item_ol.map(|r| ("ol", r))) {
            fechar_par(&mut paragrafo, &mut corpo);
            if lista != Some(tipo) {
                fechar_lista(&mut lista, &mut corpo);
                corpo.push_str(&format!("<{tipo}>\n"));
                lista = Some(tipo);
            }
            corpo.push_str(&format!("<li>{}</li>\n", inline(resto)));
            continue;
        }
        if let Some(r) = t.strip_prefix('>') {
            fechar_par(&mut paragrafo, &mut corpo);
            fechar_lista(&mut lista, &mut corpo);
            corpo.push_str(&format!("<blockquote>{}</blockquote>\n", inline(r.trim())));
            continue;
        }
        fechar_lista(&mut lista, &mut corpo);
        paragrafo.push(t.to_owned());
    }
    if let Some(bloco) = codigo {
        corpo.push_str(&format!("<pre><code>{}</code></pre>\n", esc(&bloco)));
    }
    fechar_par(&mut paragrafo, &mut corpo);
    fechar_lista(&mut lista, &mut corpo);
    format!(
        "<!DOCTYPE html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{}</title><style>body{{font-family:system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;line-height:1.55}}pre{{overflow:auto;background:#f4f4f4;padding:.75rem}}img{{max-width:100%}}blockquote{{border-left:3px solid #ccc;margin-left:0;padding-left:1rem;color:#444}}</style></head><body>\n{corpo}</body></html>\n",
        esc(titulo)
    )
}

#[cfg(test)]
mod testes {
    use super::*;

    /// Segundo pedido do mesmo slug recebe `None` sem travar o processo nem soltar a trava do
    /// primeiro; depois que o primeiro sai, o slug volta a estar livre. Roda numa thread com
    /// prazo: o defeito antigo (`then_some` + `Drop` com o guard de pé) travava o mutex, e o
    /// teste tem de falhar, não ficar preso.
    #[test]
    fn trava_de_preparo_recusa_o_segundo_sem_deadlock() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let dados = Path::new("/teste/trava-de-preparo");
            let primeiro = TravaPreparo::pegar(dados, "rel");
            let segundo = TravaPreparo::pegar(dados, "rel");
            // O `None` do segundo não pode ter solto a trava do primeiro.
            let terceiro = TravaPreparo::pegar(dados, "rel");
            let outro_slug = TravaPreparo::pegar(dados, "outro");
            let r = (
                primeiro.is_some(),
                segundo.is_none(),
                terceiro.is_none(),
                outro_slug.is_some(),
            );
            drop(primeiro);
            let depois = TravaPreparo::pegar(dados, "rel").is_some();
            let _ = tx.send((r, depois));
        });
        let resultado = rx.recv_timeout(std::time::Duration::from_secs(10));
        assert!(
            resultado.is_ok(),
            "trava de preparo presa (deadlock): {resultado:?}"
        );
        if let Ok((r, depois)) = resultado {
            assert_eq!(r, (true, true, true, true));
            assert!(depois, "slug livre depois que o primeiro saiu");
        }
    }

    #[test]
    fn caminho_pedido_fecha_fugas() {
        assert_eq!(
            caminho_pedido("/", "index.html").as_deref(),
            Some("index.html")
        );
        assert_eq!(
            caminho_pedido("/a/b.css", "i.html").as_deref(),
            Some("a/b.css")
        );
        assert_eq!(
            caminho_pedido("/a/", "i.html").as_deref(),
            Some("a/index.html")
        );
        assert_eq!(
            caminho_pedido("/a%2Db.css", "i.html").as_deref(),
            Some("a-b.css")
        );
        for ruim in [
            "/../x",
            "/a/../x",
            "/%2e%2e/x",
            "/%252e%252e/x",
            "//etc/passwd",
            "/%2Fetc/passwd",
            "/a%2F%2Fb",
            "/a//b",
            "/a\\b",
            "/a%00b",
            "/a%5cb",
            "/.git/config",
            "/.env",
            "/x/.secrets/a",
            "/nucleo-play.json",
            "/chave.key",
            "/a;b",
            "/%zz",
            "/%ff",
        ] {
            assert_eq!(caminho_pedido(ruim, "i.html"), None, "{ruim}");
        }
    }

    #[test]
    fn pedido_de_foto_confere_principal_e_vizinhos() {
        assert!(conferir_pedido_foto("site/index.html", &["css".to_owned()]).is_ok());
        assert!(conferir_pedido_foto("site/leia.md", &[]).is_ok());
        assert_eq!(
            conferir_pedido_foto("site", &[]).err().map(|e| e.status),
            Some(400)
        );
        assert_eq!(
            conferir_pedido_foto("site/app.exe", &[])
                .err()
                .map(|e| e.status),
            Some(400)
        );
        assert!(conferir_pedido_foto("../x/index.html", &[]).is_err());
        assert!(conferir_pedido_foto(".git/index.html", &[]).is_err());
        assert!(conferir_pedido_foto("s/index.html", &["../fora".to_owned()]).is_err());
        assert!(conferir_pedido_foto("s/index.html", &[".env".to_owned()]).is_err());
        assert!(conferir_pedido_foto("s/index.html", &["index.html".to_owned()]).is_err());
        assert!(conferir_pedido_foto("s/index.html", &["a".to_owned(), "a".to_owned()]).is_err());
    }

    #[test]
    fn markdown_escapa_html_e_esquemas() {
        let h = markdown_para_html(
            "# Oi <b>\n\n<script>alert(1)</script>\n\n[x](javascript:alert(1)) [y](https://e.x/a) ![i](img/a.png)\n\n- **um**\n- `<i>`\n",
            "t<.md",
        );
        assert!(!h.contains("<script>"));
        assert!(!h.contains("<b>"));
        assert!(!h.contains("href=\"javascript:"));
        assert!(h.contains("&lt;script&gt;"));
        assert!(h.contains("<a href=\"https://e.x/a\""));
        assert!(h.contains("<img src=\"img/a.png\""));
        assert!(h.contains("<li><strong>um</strong></li>"));
        assert!(h.contains("<code>&lt;i&gt;</code>"));
        assert!(h.contains("<title>t&lt;.md</title>"));
    }

    #[test]
    fn markdown_esquemas_em_qualquer_caixa_viram_texto() {
        let h = markdown_para_html(
            "[a](JaVaScRiPt:alert(1)) [b](DATA:text/html,x) ![c](data:image/svg+xml,x) \
             ![d](JAVASCRIPT:x) [e](vbscript:x) [f](java\tscript:x)\n",
            "t.md",
        );
        let l = h.to_ascii_lowercase();
        assert!(!l.contains("href=\"javascript"), "{h}");
        assert!(!l.contains("href=\"data"), "{h}");
        assert!(!l.contains("src=\"data"), "{h}");
        assert!(!l.contains("src=\"javascript"), "{h}");
        assert!(!l.contains("href=\"vbscript"), "{h}");
        assert!(!l.contains("<img"), "{h}");
        assert!(!l.contains("<a "), "{h}");
        assert!(h.contains("JaVaScRiPt:alert(1)"), "vira texto: {h}");
    }

    #[test]
    fn tipos_por_lista_fixa() {
        assert_eq!(
            tipo_por_extensao("a/b.HTML"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(tipo_por_extensao("v.mp4"), Some("video/mp4"));
        assert_eq!(tipo_por_extensao("x.xml"), None);
        assert_eq!(tipo_por_extensao("semext"), None);
        assert!(midia_embutivel("image/png"));
        assert!(!midia_embutivel("image/svg+xml"));
    }

    #[test]
    fn resumo_da_copia_independe_da_ordem() {
        let a = vec![
            ("a".to_owned(), 1, "x".to_owned()),
            ("b".to_owned(), 2, "y".to_owned()),
        ];
        let mut b = a.clone();
        b.reverse();
        assert_eq!(resumo_da_copia(&a), resumo_da_copia(&b));
        assert!(eh_hex64(&resumo_da_copia(&a)));
    }
}
