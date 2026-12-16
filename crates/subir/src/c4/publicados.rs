#![forbid(unsafe_code)]

//! Domínio puro de Publicados (`C4-27`..`C4-31`):
//! - Validação de `slug`, modos `foto`, `aovivo`, `docker` e `porta` (`EP11-03` ampliada);
//! - Visibilidade (`time`/`senha`/`publico`), senha `6..=200` chars UTF-8, rate-limit IPv6 `/64`
//!   com normalização `::ffff:a.b.c.d` (`10` falhas / `900 s`) e `X-Robots-Tag`;
//! - Cálculo canônico de `config_hash_sha256` e avaliação fail-closed `PUB-15` em tempo constante;
//! - Domínio próprio com isolamento bidirecional/PSL contra os 3 domínios do núcleo e guarda
//!   anti-SSRF `R12` (incluindo `::ffff:0:0/96` e `64:ff9b::/96`).

use std::net::{IpAddr, Ipv6Addr};

use nucleo_fundacao::ip_privado_ou_reservado;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::c4::dominios_e_proxy::{
    DominiosHospedagemValidados, eh_igual_ou_subdominio_bidirecional, extrair_etld_mais_um,
    validar_fqdn_ascii,
};
use crate::c4::{
    ERRO_ACESSO_NAO_AUTENTICADO, ERRO_PUBLICADO_BIND_NAO_LOOPBACK, ERRO_PUBLICADO_CAMINHO_PROIBIDO,
    ERRO_PUBLICADO_COLISAO_PORTA, ERRO_PUBLICADO_COLISAO_SLUG,
    ERRO_PUBLICADO_CONFIRMACAO_SERVICO_OBRIGATORIA, ERRO_PUBLICADO_DOMINIO_EM_USO,
    ERRO_PUBLICADO_DOMINIO_INVALIDO, ERRO_PUBLICADO_DOMINIO_RESERVADO,
    ERRO_PUBLICADO_DOMINIO_SSRF_RECUSADO, ERRO_PUBLICADO_EMBED_MIDIA_NAO_PERMITIDO,
    ERRO_PUBLICADO_EXTENSAO_NAO_PERMITIDA, ERRO_PUBLICADO_HASH_DIVERGENTE,
    ERRO_PUBLICADO_INDEXACAO_NAO_PERMITIDA, ERRO_PUBLICADO_LIMITE_ITENS,
    ERRO_PUBLICADO_LIMITE_TENTATIVAS_SENHA, ERRO_PUBLICADO_NAO_ENCONTRADO,
    ERRO_PUBLICADO_ORIGEM_INVALIDA, ERRO_PUBLICADO_PORTA_INVALIDA, ERRO_PUBLICADO_PORTA_RESTRITA,
    ERRO_PUBLICADO_RECURSOS_INVALIDOS, ERRO_PUBLICADO_SENHA_INVALIDA, ERRO_PUBLICADO_SLUG_INVALIDO,
    ERRO_PUBLICADO_TAMANHO_EXCEDIDO, ERRO_PUBLICADO_TEXTO_INVALIDO, ErroC4, codificar_hex,
    eh_hex_minusculo_exato, igual_tempo_constante, tem_controle_ou_m73, validar_slug_com_max,
};

// ── Constantes normativas (`C4-27`..`C4-31`, `C11-16.3`/`C11-16.4`) ─────────────────────────

/// Limite de caracteres UTF-8 em `publicados.erro_sanitizado` (`BF-24`).
pub const MAX_ERRO_SANITIZADO_PUBLICADO_CHARS: usize = 200;

/// Remove caracteres de controle/ANSI, caminhos internos de filesystem, query strings e segredos
/// básicos antes de gravar `publicados.erro_sanitizado` (máximo 200 caracteres; BF-24).
pub fn sanitizar_erro_publicado(bruto: &str) -> String {
    let mut limpo = String::with_capacity(bruto.len().min(MAX_ERRO_SANITIZADO_PUBLICADO_CHARS));
    let mut chars = bruto.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for seq in chars.by_ref() {
                if seq.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        if c.is_control() {
            if !limpo.ends_with(' ') && !limpo.is_empty() {
                limpo.push(' ');
            }
            continue;
        }
        limpo.push(c);
    }
    let compacto = limpo.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut filtrado = String::with_capacity(compacto.len());
    for (idx, palavra) in compacto.split_whitespace().enumerate() {
        if idx > 0 {
            filtrado.push(' ');
        }
        let sem_query = match palavra.split_once('?') {
            Some((base, _)) if base.starts_with("http://") || base.starts_with("https://") => base,
            _ => palavra,
        };
        let lower = sem_query.to_ascii_lowercase();
        if sem_query.starts_with("/srv/")
            || sem_query.starts_with("/var/")
            || sem_query.starts_with("/home/")
            || sem_query.starts_with("/etc/")
            || lower.starts_with("c:\\")
            || lower.starts_with("d:\\")
            || lower.starts_with("e:\\")
            || lower.contains("token=")
            || lower.contains("senha=")
            || lower.contains("secret=")
            || lower.contains("bearer ")
        {
            filtrado.push_str("[redigido]");
        } else {
            filtrado.push_str(sem_query);
        }
    }
    let mut out = String::new();
    for ch in filtrado
        .trim()
        .chars()
        .take(MAX_ERRO_SANITIZADO_PUBLICADO_CHARS)
    {
        out.push(ch);
    }
    out
}

pub const MAX_SLUG_PUBLICADO: usize = 41;
pub const MAX_ITENS_FOTO: usize = 200;
pub const MAX_TAMANHO_FOTO_BYTES: u64 = 52_428_800; // 50 MiB

pub const PORTA_LOCAL_MIN: u16 = 1024;
pub const PORTA_LOCAL_MAX: u16 = 65535;
pub const DOCKER_MEMORIA_MIN_MB: u32 = 64;
pub const DOCKER_MEMORIA_MAX_MB: u32 = 4096;
pub const DOCKER_MEMORIA_PADRAO_MB: u32 = 512;
pub const DOCKER_CPU_MIN_PCT: u16 = 10;
pub const DOCKER_CPU_MAX_PCT: u16 = 400;
pub const DOCKER_CPU_PADRAO_PCT: u16 = 100;
pub const DOCKER_PIDS_LIMIT: u32 = 128;
pub const DOCKER_HIBERNACAO_S: i64 = 604_800; // 7 dias
pub const DOCKER_WAKE_TIMEOUT_S: u16 = 30;

pub const SENHA_PUBLICADO_MIN_CHARS: usize = 6;
pub const SENHA_PUBLICADO_MAX_CHARS: usize = 200;
pub const RATE_LIMIT_SENHA_MAX_FALHAS: u32 = 10;
pub const RATE_LIMIT_SENHA_JANELA_S: i64 = 900; // 15 minutos

/// Extensões permitidas para o arquivo principal de um publicado `foto` (`C4-27.2`).
pub const EXTENSOES_PRINCIPAL_FOTO: &[&str] = &[
    "html", "htm", "md", "pdf", "png", "jpg", "jpeg", "webp", "gif", "svg",
];

/// Portas de recusa absoluta (`CADERNO-11` `C11-16.3`, `C4-28.6` `EP11-03`):
/// API de contêiner sem TLS (`2375`, `4243`), etcd (`2379`, `2380`), kubelet (`10250`, `10255`).
pub const PORTAS_PROIBIDAS_ABSOLUTAS: &[u16] = &[2375, 2379, 2380, 4243, 10250, 10255];

/// Lista fechada de portas restritas (`CADERNO-11` `C11-16.4`, `C4-28.6` `EP11-03`):
/// bancos, caches, filas, painéis administrativos e serviços de arquivo/tela remota.
pub const PORTAS_RESTRITAS_C11_16_4: &[u16] = &[
    111, 445, 873, 1433, 1521, 2049, 2181, 2376, 3306, 5432, 5601, 5900, 5984, 6379, 6443, 7000,
    7001, 8086, 8088, 8200, 8500, 8983, 9042, 9090, 9092, 9200, 9300, 11211, 15672, 26257, 27017,
    27018, 27019,
];

// ── Enums centrais (`snake_case`) ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoPublicado {
    Foto,
    Aovivo,
    Docker,
    Porta,
}

impl ModoPublicado {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Foto => "foto",
            Self::Aovivo => "aovivo",
            Self::Docker => "docker",
            Self::Porta => "porta",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilidadePublicado {
    #[default]
    Time,
    Senha,
    Publico,
}

impl VisibilidadePublicado {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Time => "time",
            Self::Senha => "senha",
            Self::Publico => "publico",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoPublicado {
    Ativo,
    Desligado,
    Hibernado,
    ErroManifesto,
    Orfao,
}

// ── C4-27: Slug e modos `foto` / `aovivo` ───────────────────────────────────────────────────

/// Valida o identificador `slug` de um publicado (`C4-27.1`):
/// `1..=41` chars (`^[a-z0-9]([a-z0-9-]{0,39}[a-z0-9])?$`), proibidos slugs reservados, prefixo
/// `pv` (exclusivo de prévias isoladas) e colisões com apps ou outros publicados.
pub fn validar_slug_publicado(
    slug: &str,
    slugs_apps_existentes: &[String],
    slugs_publicados_existentes: &[String],
) -> Result<(), ErroC4> {
    if !validar_slug_com_max(slug, MAX_SLUG_PUBLICADO) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_SLUG_INVALIDO,
            format!("Slug de publicado inválido, reservado ou iniciado por pv: \"{slug}\"."),
        )
        .com_regra("C4-27.1"));
    }
    if slugs_apps_existentes.iter().any(|a| a == slug)
        || slugs_publicados_existentes.iter().any(|p| p == slug)
    {
        return Err(ErroC4::conflito(
            ERRO_PUBLICADO_COLISAO_SLUG,
            format!("Slug \"{slug}\" colide com app ou publicado já existente."),
        )
        .com_regra("C4-27.1"));
    }
    Ok(())
}

fn eh_chave_ssh_privada(n: &str) -> bool {
    if n.ends_with(".pub") {
        return false;
    }
    for pref in ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"] {
        if n == pref {
            return true;
        }
        if let Some(resto) = n.strip_prefix(pref)
            && resto.starts_with(['_', '-', '.'])
        {
            return true;
        }
    }
    false
}

fn componente_eh_trancado(n: &str, anterior: Option<&str>) -> bool {
    const PASTAS_OU_EXATOS: &[&str] = &[
        ".secrets",
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".password-store",
        ".env",
        ".envrc",
        ".npmrc",
        ".yarnrc.yml",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".git-credentials",
        ".pgpass",
        ".my.cnf",
        "auth.json",
    ];
    const EXTENSOES: &[&str] = &[
        ".env",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".kdbx",
        ".cookies",
    ];
    if PASTAS_OU_EXATOS.contains(&n) || EXTENSOES.iter().any(|e| n.ends_with(e)) {
        return true;
    }
    if n == "gcloud" && anterior == Some(".config") {
        return true;
    }
    if n == "settings.local.json" && anterior == Some(".claude") {
        return true;
    }
    if let Some(resto) = n.strip_prefix(".env.") {
        return !matches!(resto, "example" | "sample" | "template" | "dist");
    }
    if eh_chave_ssh_privada(n) {
        return true;
    }
    if n.ends_with(".json")
        && (n.starts_with("credentials")
            || n.ends_with("-credentials.json")
            || n.starts_with("service-account")
            || n.starts_with("token")
            || n.starts_with("cookies")
            || n.starts_with("storage-state")
            || n.starts_with("storagestate"))
    {
        return true;
    }
    false
}

/// Retorna `true` se o caminho contiver `.git`, `nucleo-play.json` ou qualquer caminho trancado
/// da lista fechada `C5-07.3` (`C4-27.2`, `C4-27.3`).
pub fn eh_caminho_proibido_publicado(rel: &str) -> bool {
    let mut anterior: Option<String> = None;
    for seg_cru in rel.split('/') {
        let seg = seg_cru.to_lowercase();
        if seg == ".git" || seg == "nucleo-play.json" {
            return true;
        }
        if componente_eh_trancado(&seg, anterior.as_deref()) {
            return true;
        }
        anterior = Some(seg);
    }
    false
}

fn sintaxe_caminho_relativo_basica_valida(rel: &str) -> bool {
    if rel.is_empty()
        || rel == "."
        || rel.len() > 1024
        || rel.starts_with('/')
        || rel.starts_with("./")
        || rel.starts_with("../")
        || rel.ends_with('/')
        || rel.ends_with("/.")
        || rel.contains("..")
        || rel.contains("/./")
        || rel.contains("//")
        || rel.contains('\\')
        || tem_controle_ou_m73(rel)
    {
        return false;
    }
    rel.split('/')
        .all(|s| !s.is_empty() && s != "." && s != "..")
}

/// Item candidato a entrar em um snapshot de publicado modo `foto` (`C4-27.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ItemSnapshotFoto {
    pub caminho_rel: String,
    pub tamanho_bytes: u64,
    #[serde(default)]
    pub eh_symlink: bool,
}

/// Valida um snapshot completo do modo `foto` (`C4-27.2`):
/// - arquivo principal com extensão permitida (`.html`/`.htm`/`.md`/`.pdf`/imagem);
/// - `1..=200` itens (`422` acima) e `<= 50 MiB` (`413` acima);
/// - recusa symlinks, `.git`, caminhos trancados (`C5-07.3`) e `nucleo-play.json`.
pub fn validar_snapshot_foto(origem_rel: &str, itens: &[ItemSnapshotFoto]) -> Result<u64, ErroC4> {
    if !sintaxe_caminho_relativo_basica_valida(origem_rel) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_ORIGEM_INVALIDA,
            format!("origem_rel inválido para modo foto: \"{origem_rel}\"."),
        )
        .com_regra("C4-27.2"));
    }
    if eh_caminho_proibido_publicado(origem_rel) {
        return Err(ErroC4::proibido(
            ERRO_PUBLICADO_CAMINHO_PROIBIDO,
            format!("origem_rel proibido (oculto, trancado ou manifesto): \"{origem_rel}\"."),
        )
        .com_regra("C4-27.2"));
    }
    let ext = origem_rel
        .rsplit('/')
        .next()
        .and_then(|nome| nome.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase());
    if !ext
        .as_deref()
        .is_some_and(|e| EXTENSOES_PRINCIPAL_FOTO.contains(&e))
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_EXTENSAO_NAO_PERMITIDA,
            format!("Extensão de arquivo principal não permitida no modo foto: \"{origem_rel}\"."),
        )
        .com_regra("C4-27.2"));
    }

    if itens.is_empty() {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_ORIGEM_INVALIDA,
            "Snapshot foto deve conter ao menos o arquivo principal.",
        )
        .com_regra("C4-27.2"));
    }
    if itens.len() > MAX_ITENS_FOTO {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_PUBLICADO_LIMITE_ITENS,
            format!("Snapshot foto excede o limite de {MAX_ITENS_FOTO} itens."),
        )
        .com_regra("C4-27.2"));
    }

    let mut total_bytes: u64 = 0;
    for item in itens {
        if item.eh_symlink {
            return Err(ErroC4::proibido(
                ERRO_PUBLICADO_CAMINHO_PROIBIDO,
                format!(
                    "Symlink recusado no snapshot foto: \"{}\".",
                    item.caminho_rel
                ),
            )
            .com_regra("C4-27.2"));
        }
        if !sintaxe_caminho_relativo_basica_valida(&item.caminho_rel) {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_ORIGEM_INVALIDA,
                format!(
                    "Caminho de item inválido no snapshot foto: \"{}\".",
                    item.caminho_rel
                ),
            )
            .com_regra("C4-27.2"));
        }
        if eh_caminho_proibido_publicado(&item.caminho_rel) {
            return Err(ErroC4::proibido(
                ERRO_PUBLICADO_CAMINHO_PROIBIDO,
                format!(
                    "Item proibido (.git, trancado ou nucleo-play.json) no snapshot foto: \"{}\".",
                    item.caminho_rel
                ),
            )
            .com_regra("C4-27.2"));
        }
        total_bytes = total_bytes.saturating_add(item.tamanho_bytes);
        if total_bytes > MAX_TAMANHO_FOTO_BYTES {
            return Err(ErroC4::payload_grande(
                ERRO_PUBLICADO_TAMANHO_EXCEDIDO,
                format!("Snapshot foto excede o teto de {MAX_TAMANHO_FOTO_BYTES} bytes (50 MiB)."),
            )
            .com_regra("C4-27.2"));
        }
    }

    Ok(total_bytes)
}

fn tem_segmento_oculto(rel: &str) -> bool {
    rel.split('/').any(|seg| seg.starts_with('.'))
}

/// Entrada principal de um publicado `aovivo`: o `index.html` da pasta de origem (a pasta pede
/// `index.html`, como na Ratoeira). Sempre servida, esteja ou não em `arquivos_permitidos`.
pub const PRINCIPAL_AOVIVO: &str = "index.html";

/// Marca de "pasta inteira" em `arquivos_permitidos` do modo `aovivo` (`C4-27.3`): só vale
/// sozinha (`["*"]`). Ver [`aovivo_permite`].
pub const AOVIVO_PASTA_INTEIRA: &str = "*";

/// Nome que nunca sai de um publicado, em qualquer segmento: o manifesto da Ratoeira (o do núcleo,
/// `nucleo-play.json`, já está em [`eh_caminho_proibido_publicado`]).
pub const MANIFESTO_RATOEIRA: &str = "ratoeira-play.json";

fn eh_manifesto_ratoeira(rel: &str) -> bool {
    rel.split('/')
        .any(|s| s.eq_ignore_ascii_case(MANIFESTO_RATOEIRA))
}

/// Valida `origem_rel` e `arquivos_permitidos` do modo `aovivo` (`C4-27.3`, `PUB-05`, `PUB-18`):
/// - `origem_rel` exige subpasta real (`instr(origem_rel, '/') > 0`), proibindo `./`, `../`,
///   `/./`, `/.`, `..`, `\`, segmentos ocultos iniciados por `.`, trancados e `nucleo-play.json`;
/// - `arquivos_permitidos` é `["*"]` (pasta inteira) ou uma lista de caminhos relativos à pasta
///   de origem, cada um valendo por prefixo de segmento ([`aovivo_permite`]); `"*"` misturado com
///   outros nomes é recusado (a intenção seria ambígua e o hash `PUB-15` teria duas formas para a
///   mesma configuração).
pub fn validar_origem_aovivo(
    origem_rel: &str,
    arquivos_permitidos: &[String],
) -> Result<(), ErroC4> {
    if !sintaxe_caminho_relativo_basica_valida(origem_rel)
        || !origem_rel.contains('/')
        || tem_segmento_oculto(origem_rel)
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_ORIGEM_INVALIDA,
            format!(
                "Modo aovivo exige origem_rel em subpasta real dedicada (sem raiz, ./, ../ ou ocultos): \"{origem_rel}\"."
            ),
        )
        .com_regra("C4-27.3"));
    }
    if eh_caminho_proibido_publicado(origem_rel) || eh_manifesto_ratoeira(origem_rel) {
        return Err(ErroC4::proibido(
            ERRO_PUBLICADO_CAMINHO_PROIBIDO,
            format!("origem_rel proibido no modo aovivo: \"{origem_rel}\"."),
        )
        .com_regra("C4-27.3"));
    }

    if arquivos_permitidos
        .iter()
        .any(|a| a == AOVIVO_PASTA_INTEIRA)
    {
        if arquivos_permitidos.len() == 1 {
            return Ok(());
        }
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_ORIGEM_INVALIDA,
            "Em arquivos_permitidos, \"*\" (pasta inteira) vale sozinho.",
        )
        .com_regra("C4-27.3"));
    }
    for arq in arquivos_permitidos {
        if !sintaxe_caminho_relativo_basica_valida(arq) || tem_segmento_oculto(arq) {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_ORIGEM_INVALIDA,
                format!("Entrada inválida ou oculta em arquivos_permitidos: \"{arq}\"."),
            )
            .com_regra("C4-27.3"));
        }
        if eh_caminho_proibido_publicado(arq) || eh_manifesto_ratoeira(arq) {
            return Err(ErroC4::proibido(
                ERRO_PUBLICADO_CAMINHO_PROIBIDO,
                format!("Entrada proibida em arquivos_permitidos: \"{arq}\"."),
            )
            .com_regra("C4-27.3"));
        }
    }

    Ok(())
}

/// Alcance de um publicado `aovivo` (`C4-27.3`): `rel` (relativo à pasta de origem, já
/// validado como caminho) pode sair?
///
/// **Decisão (C4-27.3, 15/12/2026):** `arquivos_permitidos` guarda **regras**, não a lista de
/// arquivos.
/// - `["*"]` = **pasta inteira**: tudo que está abaixo da pasta de origem, lido a cada pedido
///   (o que a Ratoeira faz com manifesto sem `modo`).
/// - qualquer outra lista = **por segmento**: cada entrada `e` libera `rel == e` e tudo abaixo de
///   `e/` (arquivo ou pasta). Um nome de um segmento (o `junto` da Ratoeira) libera aquele nome
///   da pasta, inteiro se for pasta; `a/b.css` libera só aquele caminho (e o que há abaixo dele).
/// - o principal ([`PRINCIPAL_AOVIVO`]) sai sempre.
///
/// Por quê: listar arquivo por arquivo (o `meta-ads` tem 828) congelaria a página no dia da
/// criação (arquivo novo na pasta daria `404`, ao contrário de "ao vivo"), incharia o JSON que
/// entra no `config_hash_sha256` e faria toda mudança de conteúdo pedir nova liberação `PUB-15`.
/// Com regras, o hash muda só quando muda o **alcance** (que é o que o administrador aprova), e
/// as travas que não dependem da lista continuam por cima, em qualquer regra: oculto, `.git`,
/// trancados (`C5-07.3`), `nucleo-play.json` e [`MANIFESTO_RATOEIRA`] dão `404` mesmo com `"*"`,
/// a origem segue proibida na raiz da área (`PUB-05`) e a abertura é por `openat2` confinado
/// sem seguir link (`C5-06`). O caderno diz "exclusivamente o arquivo principal e os subcaminhos
/// contidos em `arquivos_permitidos_json`": `"*"` é a regra que contém todos os subcaminhos da
/// pasta dedicada, e só ela.
pub fn aovivo_permite(rel: &str, arquivos_permitidos: &[String]) -> bool {
    if !sintaxe_caminho_relativo_basica_valida(rel)
        || tem_segmento_oculto(rel)
        || eh_caminho_proibido_publicado(rel)
        || eh_manifesto_ratoeira(rel)
    {
        return false;
    }
    if rel == PRINCIPAL_AOVIVO {
        return true;
    }
    if matches!(arquivos_permitidos, [unico] if unico == AOVIVO_PASTA_INTEIRA) {
        return true;
    }
    arquivos_permitidos.iter().any(|e| {
        e != AOVIVO_PASTA_INTEIRA
            && (rel == e
                || rel
                    .strip_prefix(e.as_str())
                    .is_some_and(|resto| resto.starts_with('/')))
    })
}

/// Valida o caminho relativo pedido em tempo de execução num publicado `aovivo`, devolvendo
/// sempre `404` uniforme sem oráculo para ocultos, travessias, trancados, `nucleo-play.json`,
/// [`MANIFESTO_RATOEIRA`] ou itens fora do alcance de `arquivos_permitidos` ([`aovivo_permite`],
/// `C4-27.3`).
pub fn validar_requisicao_aovivo(
    caminho_rel: &str,
    arquivos_permitidos: &[String],
) -> Result<(), ErroC4> {
    let limpo = caminho_rel.strip_prefix('/').unwrap_or(caminho_rel);
    if !aovivo_permite(limpo, arquivos_permitidos) {
        return Err(ErroC4::nao_encontrado(
            ERRO_PUBLICADO_NAO_ENCONTRADO,
            "Recurso não encontrado.",
        )
        .com_regra("C4-27.3"));
    }
    Ok(())
}

// ── C4-28: Modos `docker` e `porta` (`EP11-03` ampliada) ────────────────────────────────────

/// Retorna `true` se `porta` pertence às portas de recusa absoluta (`C11-16.3`) ou à lista
/// restrita de bancos/caches/filas/painéis (`C11-16.4`).
pub fn eh_porta_proibida_ou_restrita(porta: u16) -> bool {
    PORTAS_PROIBIDAS_ABSOLUTAS.contains(&porta) || PORTAS_RESTRITAS_C11_16_4.contains(&porta)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigPublicadoDocker {
    pub bind_host: String,
    pub porta_local: u16,
    pub container_nome: String,
    pub memoria_max_mb: u32,
    pub cpu_quota_pct: u16,
    #[serde(default = "padrao_hibernar_docker")]
    pub hibernar_inativo: bool,
}

const fn padrao_hibernar_docker() -> bool {
    true
}

fn eh_container_nome_valido(nome: &str) -> bool {
    let bytes = nome.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let Some(&primeiro) = bytes.first() else {
        return false;
    };
    if !primeiro.is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Valida um publicado de modo `docker` (`C4-28.1`):
/// - bind estrito em `127.0.0.1` (proibido `0.0.0.0` ou endereço não-loopback);
/// - `porta_local` em `1024..=65535` sem colisão;
/// - `memoria_max_mb` em `64..=4096` e `cpu_quota_pct` em `10..=400`.
pub fn validar_publicado_docker(
    cfg: &ConfigPublicadoDocker,
    portas_em_uso: &[u16],
) -> Result<(), ErroC4> {
    if cfg.bind_host != "127.0.0.1" {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_BIND_NAO_LOOPBACK,
            format!(
                "Publicado docker deve escutar exclusivamente em 127.0.0.1; recusado \"{}\".",
                cfg.bind_host
            ),
        )
        .com_regra("C4-28.1"));
    }
    if !(PORTA_LOCAL_MIN..=PORTA_LOCAL_MAX).contains(&cfg.porta_local) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_PORTA_INVALIDA,
            format!(
                "porta_local deve estar em {PORTA_LOCAL_MIN}..={PORTA_LOCAL_MAX}; recebido {}.",
                cfg.porta_local
            ),
        )
        .com_regra("C4-28.1"));
    }
    if portas_em_uso.contains(&cfg.porta_local) {
        return Err(ErroC4::conflito(
            ERRO_PUBLICADO_COLISAO_PORTA,
            format!(
                "Porta {} já está em uso por outro app ou publicado.",
                cfg.porta_local
            ),
        )
        .com_regra("C4-28.1"));
    }
    if !eh_container_nome_valido(&cfg.container_nome) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_ORIGEM_INVALIDA,
            format!("container_nome inválido: \"{}\".", cfg.container_nome),
        )
        .com_regra("C4-28.1"));
    }
    if !(DOCKER_MEMORIA_MIN_MB..=DOCKER_MEMORIA_MAX_MB).contains(&cfg.memoria_max_mb) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_RECURSOS_INVALIDOS,
            format!(
                "memoria_max_mb deve estar entre {DOCKER_MEMORIA_MIN_MB} e {DOCKER_MEMORIA_MAX_MB} MiB."
            ),
        )
        .com_regra("C4-28.1"));
    }
    if !(DOCKER_CPU_MIN_PCT..=DOCKER_CPU_MAX_PCT).contains(&cfg.cpu_quota_pct) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_RECURSOS_INVALIDOS,
            format!("cpu_quota_pct deve estar entre {DOCKER_CPU_MIN_PCT} e {DOCKER_CPU_MAX_PCT}%."),
        )
        .com_regra("C4-28.1"));
    }
    Ok(())
}

/// Avalia se um publicado deve hibernar por inatividade (`7 dias = 604_800 s`, `C4-28.2`).
/// Aplica-se exclusivamente a `modo == docker`, `estado == ativo` e `hibernar_inativo == true`
/// (nunca hiberna modo `porta`).
pub fn deve_hibernar_docker(
    modo: ModoPublicado,
    estado: EstadoPublicado,
    hibernar_inativo: bool,
    ultimo_acesso_em: Option<i64>,
    criado_em: i64,
    agora_unix_s: i64,
) -> bool {
    if modo != ModoPublicado::Docker || estado != EstadoPublicado::Ativo || !hibernar_inativo {
        return false;
    }
    let referencia = ultimo_acesso_em.unwrap_or(criado_em);
    referencia < agora_unix_s.saturating_sub(DOCKER_HIBERNACAO_S)
}

/// Gate de wake sob demanda de contêiner hibernado (`C4-28.3`):
/// exige autorização (`visibilidade` + `PUB-15`) **antes** de acordar o contêiner.
/// Visitante não autorizado devolve `401` e nunca dispara `docker start`.
pub fn pode_acordar_docker_hibernado(
    estado_aprovacao: &EstadoAprovacaoPublicado,
    estado_operacional: EstadoPublicado,
    visitante_autenticado_no_time: bool,
    senha_valida: bool,
) -> Result<bool, ErroC4> {
    let exposicao = exposicao_externa_autorizada(estado_aprovacao);
    let autorizado = match exposicao.visibilidade_efetiva {
        VisibilidadePublicado::Time => visitante_autenticado_no_time,
        VisibilidadePublicado::Senha => visitante_autenticado_no_time || senha_valida,
        VisibilidadePublicado::Publico => true,
    };
    if !autorizado {
        return Err(ErroC4::nao_autenticado(
            ERRO_ACESSO_NAO_AUTENTICADO,
            "Visitante não autorizado não pode acordar contêiner hibernado.",
        )
        .com_regra("C4-28.3"));
    }
    Ok(estado_aprovacao.config.modo == ModoPublicado::Docker
        && estado_operacional == EstadoPublicado::Hibernado)
}

/// Entrada para validação de publicado modo `porta` (`C4-28.6`, `EP11-03` ampliada).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigPublicadoPorta {
    pub bind_host: String,
    pub porta_local: u16,
    #[serde(default)]
    pub container_nome: Option<String>,
    pub visibilidade: VisibilidadePublicado,
    #[serde(default)]
    pub confirmar_servico_proprio_ou_publico: Option<bool>,
    #[serde(default)]
    pub hibernar_inativo_solicitado: Option<bool>,
}

/// Resultado normalizado de um publicado modo `porta` com `hibernar_inativo = false` forçado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PublicadoPortaValidado {
    pub bind_host: String,
    pub porta_local: u16,
    pub visibilidade: VisibilidadePublicado,
    pub hibernar_inativo: bool,
}

/// Valida integralmente um publicado de modo `porta` ("rota livre", `C4-28.6` / `EP11-03`):
/// - destino estrito `127.0.0.1` e `container_nome == None`;
/// - recusa portas proibidas (`C11-16.3`), restritas (`C11-16.4`) e reservadas do núcleo com
///   `400 publicado.porta_restrita` em **qualquer** visibilidade (inclusive `time`);
/// - exige `porta_local` em `1024..=65535` e livre de colisão com apps/publicados;
/// - exige `confirmar_servico_proprio_ou_publico == Some(true)` para `publico`/`senha`
///   (`422 publicado.confirmacao_servico_obrigatoria`);
/// - força sempre `hibernar_inativo = false`.
pub fn validar_publicado_porta(
    cfg: &ConfigPublicadoPorta,
    portas_nucleo_reservadas: &[u16],
    portas_itens_em_uso: &[u16],
) -> Result<PublicadoPortaValidado, ErroC4> {
    if cfg.bind_host != "127.0.0.1" {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_BIND_NAO_LOOPBACK,
            format!(
                "Modo porta aceita exclusivamente destino 127.0.0.1; recusado \"{}\".",
                cfg.bind_host
            ),
        )
        .com_regra("C4-28.6"));
    }
    if cfg.container_nome.is_some() {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_ORIGEM_INVALIDA,
            "container_nome deve ser ausente (NULL) no modo porta.",
        )
        .com_regra("C4-28.6"));
    }
    if eh_porta_proibida_ou_restrita(cfg.porta_local)
        || portas_nucleo_reservadas.contains(&cfg.porta_local)
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_PORTA_RESTRITA,
            format!(
                "Porta {} pertence à lista proibida/restrita (C11-16.3/C11-16.4) ou reservada do núcleo.",
                cfg.porta_local
            ),
        )
        .com_regra("C4-28.6"));
    }
    if !(PORTA_LOCAL_MIN..=PORTA_LOCAL_MAX).contains(&cfg.porta_local) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_PORTA_INVALIDA,
            format!(
                "porta_local deve estar na faixa não privilegiada {PORTA_LOCAL_MIN}..={PORTA_LOCAL_MAX}."
            ),
        )
        .com_regra("C4-28.6"));
    }
    if portas_itens_em_uso.contains(&cfg.porta_local) {
        return Err(ErroC4::conflito(
            ERRO_PUBLICADO_COLISAO_PORTA,
            format!(
                "Porta {} já pertence a app hospedado, app manual ou outro publicado.",
                cfg.porta_local
            ),
        )
        .com_regra("C4-28.6"));
    }

    if matches!(
        cfg.visibilidade,
        VisibilidadePublicado::Publico | VisibilidadePublicado::Senha
    ) && cfg.confirmar_servico_proprio_ou_publico != Some(true)
    {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_PUBLICADO_CONFIRMACAO_SERVICO_OBRIGATORIA,
            "Expor modo porta em publico ou senha exige confirmar_servico_proprio_ou_publico: true.",
        )
        .com_regra("C4-28.6"));
    }

    Ok(PublicadoPortaValidado {
        bind_host: "127.0.0.1".to_owned(),
        porta_local: cfg.porta_local,
        visibilidade: cfg.visibilidade,
        hibernar_inativo: false,
    })
}

// ── C4-34: título e descrição ───────────────────────────────────────────────────────────────

/// Teto de `publicados.titulo` (`CHECK (length(titulo) BETWEEN 1 AND 80)`, `C4` §6.1, `051`).
pub const PUBLICADO_TITULO_MAX_CHARS: usize = 80;
/// Teto de `publicados.descricao` (`CHECK (length(descricao) <= 300)`, `C4` §6.1, `051`).
pub const PUBLICADO_DESCRICAO_MAX_CHARS: usize = 300;

/// Título e descrição novos de um publicado (`PATCH /api/v1/publicados/{slug}`, `C4-34`); `None`
/// mantém o gravado. Não entram no `config_hash_sha256` nem em `trg_publicados_invalida_aprovacao`:
/// trocar só o texto não derruba a liberação `PUB-15`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextosPublicado {
    pub titulo: Option<String>,
    pub descricao: Option<String>,
}

/// Normaliza e valida [`TextosPublicado`] (mesmo molde de `apps_manuais`, `C4-12`): `titulo` sem
/// espaço nas pontas, `1..=80` caracteres; `descricao` sem espaço nas pontas, `0..=300`; nenhum dos
/// dois com controle C0/C1 (inclusive quebra de linha) nem sinal `M-73`. Devolve os textos limpos.
pub fn validar_textos_publicado(t: &TextosPublicado) -> Result<TextosPublicado, ErroC4> {
    let titulo = match t.titulo.as_deref() {
        None => None,
        Some(bruto) => {
            let limpo = bruto.trim();
            let n = limpo.chars().count();
            if n == 0 || n > PUBLICADO_TITULO_MAX_CHARS || tem_controle_ou_m73(limpo) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_PUBLICADO_TEXTO_INVALIDO,
                    format!(
                        "titulo deve ter de 1 a {PUBLICADO_TITULO_MAX_CHARS} caracteres, sem caractere de controle ou invisível."
                    ),
                )
                .com_regra("C4-34"));
            }
            Some(limpo.to_owned())
        }
    };
    let descricao = match t.descricao.as_deref() {
        None => None,
        Some(bruto) => {
            let limpo = bruto.trim();
            if limpo.chars().count() > PUBLICADO_DESCRICAO_MAX_CHARS || tem_controle_ou_m73(limpo) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_PUBLICADO_TEXTO_INVALIDO,
                    format!(
                        "descricao deve ter até {PUBLICADO_DESCRICAO_MAX_CHARS} caracteres, sem caractere de controle ou invisível."
                    ),
                )
                .com_regra("C4-34"));
            }
            Some(limpo.to_owned())
        }
    };
    Ok(TextosPublicado { titulo, descricao })
}

// ── C4-29: Visibilidade, senha, rate-limit IPv6 /64 e X-Robots-Tag ──────────────────────────

/// Valida senha de publicado (`6..=200` caracteres UTF-8, sem byte NUL, `C4-29.2`).
pub fn validar_senha_publicado(senha: &str) -> Result<(), ErroC4> {
    if senha.contains('\0') {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_SENHA_INVALIDA,
            "Senha não pode conter byte NUL.",
        )
        .com_regra("C4-29.2"));
    }
    let qtd = senha.chars().count();
    if !(SENHA_PUBLICADO_MIN_CHARS..=SENHA_PUBLICADO_MAX_CHARS).contains(&qtd) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_SENHA_INVALIDA,
            format!(
                "Senha do publicado deve ter entre {SENHA_PUBLICADO_MIN_CHARS} e {SENHA_PUBLICADO_MAX_CHARS} caracteres UTF-8."
            ),
        )
        .com_regra("C4-29.2"));
    }
    Ok(())
}

/// Valida flags `permitir_indexacao` e `permitir_embed_midia`: ambas são permitidas somente em
/// `visibilidade == publico` (`C4-29.4`, `C4-05.4`, DDL `publicados`).
pub fn validar_flags_visibilidade(
    visibilidade: VisibilidadePublicado,
    permitir_indexacao: bool,
    permitir_embed_midia: bool,
) -> Result<(), ErroC4> {
    if permitir_indexacao && visibilidade != VisibilidadePublicado::Publico {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_INDEXACAO_NAO_PERMITIDA,
            "permitir_indexacao só é permitido para publicados com visibilidade publico.",
        )
        .com_regra("C4-29.4"));
    }
    if permitir_embed_midia && visibilidade != VisibilidadePublicado::Publico {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_EMBED_MIDIA_NAO_PERMITIDO,
            "permitir_embed_midia só é permitido para publicados com visibilidade publico.",
        )
        .com_regra("C4-05.4"));
    }
    Ok(())
}

/// Calcula a chave de rate-limit por IP (`C4-29.2`, `CM-7.3`):
/// - IPv4 → endereço canônico (`a.b.c.d`);
/// - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) → normalizado para o IPv4 correspondente (`a.b.c.d`);
/// - IPv6 nativo → agrupamento por prefixo `/64` canônico (`xxxx:xxxx:xxxx:xxxx::/64`).
pub fn chave_rate_limit_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let s = v6.segments();
            let prefixo = Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            format!("{prefixo}/64")
        }
    }
}

/// Estado do contador de força bruta por `(pub_slug, ip_prefixo)` em janela deslizante de
/// `900 s` (`C4-29.2`: `10` falhas nos últimos `15 minutos`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EstadoTentativasSenha {
    #[serde(default)]
    pub falhas_em: Vec<i64>,
}

/// Resultado de avaliação da tentativa de senha (`C4-29.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct BloqueioRateLimitSenha {
    pub retry_after_s: i64,
    pub erro: ErroC4,
}

fn timestamps_ativos_janela(falhas_em: &[i64], agora_unix_s: i64) -> Vec<i64> {
    let mut ativos: Vec<i64> = falhas_em
        .iter()
        .copied()
        .filter_map(|ts| {
            // Fail-closed em recuo de relógio: `ts > agora` conta como `agora` (ativo) para que
            // recuos de relógio nunca zerem as 10 falhas acumuladas, mantendo `Retry-After` em 1..=900.
            let efetivo = ts.min(agora_unix_s);
            if agora_unix_s.saturating_sub(efetivo) < RATE_LIMIT_SENHA_JANELA_S {
                Some(efetivo)
            } else {
                None
            }
        })
        .collect();
    ativos.sort_unstable();
    ativos
}

/// Verifica antes de validar Argon2id se a chave `(slug, ip_prefixo)` está bloqueada por força
/// bruta em janela deslizante de `900 s` (`>= 10` falhas ativas, `C4-29.2`), tratando timestamps
/// futuros em recuo de relógio de forma fail-closed (`ts.min(agora)`) e limitando `Retry-After`
/// estritamente a `1..=900`.
pub fn verificar_bloqueio_senha(
    estado: Option<&EstadoTentativasSenha>,
    agora_unix_s: i64,
) -> Result<(), BloqueioRateLimitSenha> {
    let Some(est) = estado else {
        return Ok(());
    };
    let ativos = timestamps_ativos_janela(&est.falhas_em, agora_unix_s);
    let limite = RATE_LIMIT_SENHA_MAX_FALHAS as usize;
    if ativos.len() >= limite {
        let ts_limiar = ativos[ativos.len() - limite];
        let libera_em = ts_limiar.saturating_add(RATE_LIMIT_SENHA_JANELA_S);
        let retry_after_s = libera_em
            .saturating_sub(agora_unix_s)
            .clamp(1, RATE_LIMIT_SENHA_JANELA_S);
        return Err(BloqueioRateLimitSenha {
            retry_after_s,
            erro: ErroC4::muitas_requisicoes(
                ERRO_PUBLICADO_LIMITE_TENTATIVAS_SENHA,
                "Limite de 10 falhas em 15 minutos atingido para este IP.",
            )
            .com_regra("C4-29.2"),
        });
    }
    Ok(())
}

/// Registra uma falha de senha para `(slug, ip_prefixo)` na janela deslizante de `900 s`
/// (`C4-29.2`), retendo falhas ativas (fail-closed com `ts.min(agora)` em recuo de relógio).
pub fn registrar_falha_senha(
    estado_anterior: Option<&EstadoTentativasSenha>,
    agora_unix_s: i64,
) -> EstadoTentativasSenha {
    let mut ativos = estado_anterior
        .map(|est| timestamps_ativos_janela(&est.falhas_em, agora_unix_s))
        .unwrap_or_default();
    ativos.push(agora_unix_s);
    let limite = RATE_LIMIT_SENHA_MAX_FALHAS as usize;
    if ativos.len() > limite {
        let excesso = ativos.len() - limite;
        ativos.drain(..excesso);
    }
    EstadoTentativasSenha { falhas_em: ativos }
}

/// Retorna o valor obrigatório do cabeçalho `X-Robots-Tag` (`C4-29.4`):
/// somente um publicado `publico` devidamente liberado (`PUB-15`) com `permitir_indexacao = true`
/// omite `noindex, nofollow`.
pub fn cabecalho_robots_publicado(exposicao: &ResultadoExposicaoPublicado) -> Option<&'static str> {
    if exposicao.visibilidade_efetiva == VisibilidadePublicado::Publico
        && exposicao.permitir_indexacao_efetivo
    {
        None
    } else {
        Some("noindex, nofollow")
    }
}

// ── C4-30: `config_hash_sha256` e efetividade fail-closed `PUB-15` ──────────────────────────

/// Parâmetros protegidos que compõem `config_hash_sha256` (`C4-30.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigHashPublicado {
    pub slug: String,
    pub modo: ModoPublicado,
    pub visibilidade: VisibilidadePublicado,
    pub versao_senha: u64,
    #[serde(default)]
    pub dominio_proprio: Option<String>,
    pub origem_rel: String,
    #[serde(default)]
    pub arquivos_permitidos: Vec<String>,
    #[serde(default)]
    pub porta_local: Option<u16>,
    #[serde(default)]
    pub permitir_embed_midia: bool,
    #[serde(default)]
    pub permitir_indexacao: bool,
}

/// Estado de aprovação `PUB-15` persistido para um publicado (`C4-30.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EstadoAprovacaoPublicado {
    pub config: ConfigHashPublicado,
    #[serde(default)]
    pub aprovacao_hash_sha256: Option<String>,
}

/// Efetividade resolvida pelo proxy para um publicado sob a trava `PUB-15` (`C4-30.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoExposicaoPublicado {
    pub exposicao_externa_autorizada: bool,
    pub pendente_liberacao: bool,
    pub visibilidade_efetiva: VisibilidadePublicado,
    pub dominio_proprio_ativo: bool,
    pub permitir_embed_midia_efetivo: bool,
    pub permitir_indexacao_efetivo: bool,
    pub config_hash_sha256: String,
}

/// Canoniza e ordena `arquivos_permitidos` em JSON compacto determinístico (`C4-30.1`).
pub fn canonizar_arquivos_permitidos_json(arquivos: &[String]) -> String {
    let mut ordenados: Vec<&str> = arquivos.iter().map(String::as_str).collect();
    ordenados.sort_unstable();
    ordenados.dedup();
    serde_json::to_string(&ordenados).unwrap_or_else(|_| "[]".to_owned())
}

/// Calcula o hash canônico `config_hash_sha256` conforme a fórmula exata de `C4-30.1`:
/// `SHA-256("pub-config:v1\0" || slug || "\0" || modo || "\0" || visibilidade || "\0" ||
/// versao_senha || "\0" || COALESCE(dominio_proprio, "") || "\0" || origem_rel || "\0" ||
/// arquivos_permitidos_json || "\0" || COALESCE(porta_local, 0) || "\0" ||
/// permitir_embed_midia || "\0" || permitir_indexacao)`.
pub fn calcular_config_hash_sha256(cfg: &ConfigHashPublicado) -> String {
    let arquivos_json = canonizar_arquivos_permitidos_json(&cfg.arquivos_permitidos);
    let dominio = cfg.dominio_proprio.as_deref().unwrap_or("");
    let porta = cfg.porta_local.unwrap_or(0).to_string();
    let versao_senha = cfg.versao_senha.to_string();
    let embed = if cfg.permitir_embed_midia { "1" } else { "0" };
    let indexacao = if cfg.permitir_indexacao { "1" } else { "0" };

    let mut hasher = Sha256::new();
    hasher.update(b"pub-config:v1\0");
    hasher.update(cfg.slug.as_bytes());
    hasher.update(b"\0");
    hasher.update(cfg.modo.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(cfg.visibilidade.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(versao_senha.as_bytes());
    hasher.update(b"\0");
    hasher.update(dominio.as_bytes());
    hasher.update(b"\0");
    hasher.update(cfg.origem_rel.as_bytes());
    hasher.update(b"\0");
    hasher.update(arquivos_json.as_bytes());
    hasher.update(b"\0");
    hasher.update(porta.as_bytes());
    hasher.update(b"\0");
    hasher.update(embed.as_bytes());
    hasher.update(b"\0");
    hasher.update(indexacao.as_bytes());

    codificar_hex(&hasher.finalize())
}

/// Avalia fail-closed se a exposição externa do publicado está autorizada sob `PUB-15` (`C4-30.2`):
/// - compara `aprovacao_hash_sha256` contra `config_hash_sha256` em tempo constante;
/// - quando `visibilidade IN ('senha', 'publico')` ou `dominio_proprio.is_some()` e o hash
///   estiver ausente (`None`) ou divergente, cai efetivamente em `visibilidade_efetiva = Time`
///   com `pendente_liberacao = true` e bloqueia domínio próprio, embed e indexação.
pub fn exposicao_externa_autorizada(
    estado: &EstadoAprovacaoPublicado,
) -> ResultadoExposicaoPublicado {
    let config_hash_sha256 = calcular_config_hash_sha256(&estado.config);
    let pede_exposicao_externa = estado.config.visibilidade != VisibilidadePublicado::Time
        || estado.config.dominio_proprio.is_some();

    if !pede_exposicao_externa {
        return ResultadoExposicaoPublicado {
            exposicao_externa_autorizada: true,
            pendente_liberacao: false,
            visibilidade_efetiva: VisibilidadePublicado::Time,
            dominio_proprio_ativo: false,
            permitir_embed_midia_efetivo: false,
            permitir_indexacao_efetivo: false,
            config_hash_sha256,
        };
    }

    let aprovado = estado
        .aprovacao_hash_sha256
        .as_deref()
        .is_some_and(|aprov| {
            eh_hex_minusculo_exato(aprov, 64)
                && igual_tempo_constante(aprov.as_bytes(), config_hash_sha256.as_bytes())
        });

    if aprovado {
        let eh_publico = estado.config.visibilidade == VisibilidadePublicado::Publico;
        ResultadoExposicaoPublicado {
            exposicao_externa_autorizada: true,
            pendente_liberacao: false,
            visibilidade_efetiva: estado.config.visibilidade,
            dominio_proprio_ativo: estado.config.dominio_proprio.is_some(),
            permitir_embed_midia_efetivo: eh_publico && estado.config.permitir_embed_midia,
            permitir_indexacao_efetivo: eh_publico && estado.config.permitir_indexacao,
            config_hash_sha256,
        }
    } else {
        ResultadoExposicaoPublicado {
            exposicao_externa_autorizada: false,
            pendente_liberacao: true,
            visibilidade_efetiva: VisibilidadePublicado::Time,
            dominio_proprio_ativo: false,
            permitir_embed_midia_efetivo: false,
            permitir_indexacao_efetivo: false,
            config_hash_sha256,
        }
    }
}

/// Valida o hash enviado em `POST /api/v1/publicados/{slug}/liberar` (`C4-30`, `C4-34`):
/// devolve `409 publicado.hash_divergente` se a configuração mudou entre leitura e aprovação.
pub fn validar_liberacao_pub15(
    hash_solicitado: &str,
    config_atual: &ConfigHashPublicado,
) -> Result<String, ErroC4> {
    let hash_atual = calcular_config_hash_sha256(config_atual);
    if !eh_hex_minusculo_exato(hash_solicitado, 64)
        || !igual_tempo_constante(hash_solicitado.as_bytes(), hash_atual.as_bytes())
    {
        return Err(ErroC4::conflito(
            ERRO_PUBLICADO_HASH_DIVERGENTE,
            "A configuração do publicado mudou desde a leitura; releia antes de liberar.",
        )
        .com_regra("C4-30.2"));
    }
    Ok(hash_atual)
}

// ── C4-31: Domínio próprio opcional e guarda anti-SSRF (`PUB-14`, `R12`) ────────────────────

/// Retorna `true` para domínios locais/reservados proibidos em domínio próprio de publicado (`C4-31.1`).
pub fn eh_dominio_local_ou_especial(fqdn: &str) -> bool {
    let h = fqdn.trim().to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h == "local"
        || h.ends_with(".local")
        || h == "internal"
        || h.ends_with(".internal")
        || h == "invalid"
        || h.ends_with(".invalid")
        || h == "arpa"
        || h.ends_with(".arpa")
}

/// Retorna `true` se o endereço IP resolvido para um domínio próprio for proibido pela guarda
/// anti-SSRF `R12` / `C4-31.1`:
/// - todas as faixas privadas/reservadas/loopback/CGNAT/link-local/ULA/multicast;
/// - **todo** o prefixo IPv4-mapped IPv6 `::ffff:0:0/96` e **todo** o prefixo NAT64 `64:ff9b::/96`.
pub fn ip_proibido_dominio_proprio(ip: IpAddr) -> bool {
    if ip_privado_ou_reservado(ip) {
        return true;
    }
    if let IpAddr::V6(v6) = ip {
        // Recusa integral de ::ffff:0:0/96 (IPv4-mapped IPv6), mesmo quando encapsula IPv4 público.
        if v6.to_ipv4_mapped().is_some() {
            return true;
        }
        // Recusa integral de 64:ff9b::/96 (NAT64 well-known), mesmo quando encapsula IPv4 público.
        let segs = v6.segments();
        if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
            return true;
        }
    }
    false
}

/// Valida sintaxe, exclusividade, proibição de TLDs locais e isolamento bidirecional + PSL
/// (`eTLD+1`) de um domínio próprio de publicado contra os 3 domínios do núcleo (`C4-31.1`).
pub fn validar_sintaxe_e_isolamento_dominio_proprio(
    dominio_cru: &str,
    dominios_nucleo: &DominiosHospedagemValidados,
    dominios_proprios_existentes: &[String],
) -> Result<String, ErroC4> {
    let normalizado = validar_fqdn_ascii(dominio_cru).map_err(|e| {
        ErroC4::entrada_invalida(ERRO_PUBLICADO_DOMINIO_INVALIDO, e.mensagem).com_regra("C4-31.1")
    })?;

    if normalizado.len() < 4 {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_DOMINIO_INVALIDO,
            format!("Domínio próprio curto demais: \"{normalizado}\"."),
        )
        .com_regra("C4-31.1"));
    }

    if eh_dominio_local_ou_especial(&normalizado) {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_DOMINIO_SSRF_RECUSADO,
            format!("Domínio local/reservado recusado em publicado: \"{normalizado}\"."),
        )
        .com_regra("C4-31.1"));
    }

    if dominios_proprios_existentes
        .iter()
        .any(|d| d.trim().eq_ignore_ascii_case(&normalizado))
    {
        return Err(ErroC4::conflito(
            ERRO_PUBLICADO_DOMINIO_EM_USO,
            format!("Domínio próprio \"{normalizado}\" já está atribuído a outro publicado."),
        )
        .com_regra("C4-31.1"));
    }

    let etld1_cand = extrair_etld_mais_um(&normalizado).map_err(|e| {
        ErroC4::entrada_invalida(ERRO_PUBLICADO_DOMINIO_INVALIDO, e.mensagem).com_regra("C4-31.1")
    })?;

    let mut internos: Vec<(&str, &str)> = vec![
        (
            dominios_nucleo.dominio_portal.as_str(),
            dominios_nucleo.etld1_portal.as_str(),
        ),
        (
            dominios_nucleo.dominio_apps.as_str(),
            dominios_nucleo.etld1_apps.as_str(),
        ),
    ];
    if let (Some(dom_pub), Some(etld_pub)) = (
        dominios_nucleo.dominio_publicados.as_deref(),
        dominios_nucleo.etld1_publicados.as_deref(),
    ) {
        internos.push((dom_pub, etld_pub));
    }

    for (dom_interno, etld_interno) in internos {
        if eh_igual_ou_subdominio_bidirecional(&normalizado, dom_interno)
            || etld1_cand == etld_interno
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_DOMINIO_RESERVADO,
                format!(
                    "Domínio próprio \"{normalizado}\" colide ou compartilha eTLD+1 com domínio interno \"{dom_interno}\"."
                ),
            )
            .com_regra("C4-31.1"));
        }
    }

    Ok(normalizado)
}

/// Valida todos os IPs resolvidos (A/AAAA) de um domínio próprio contra a guarda anti-SSRF (`C4-31.1`).
/// Usada tanto na validação inicial quanto na revalidação anti-DNS-rebinding no instante da conexão.
pub fn validar_ips_dominio_proprio(ips_resolvidos: &[IpAddr]) -> Result<(), ErroC4> {
    if ips_resolvidos.is_empty() {
        return Err(ErroC4::entrada_invalida(
            ERRO_PUBLICADO_DOMINIO_SSRF_RECUSADO,
            "Resolução DNS do domínio próprio não retornou nenhum endereço IP válido.",
        )
        .com_regra("C4-31.1"));
    }
    for &ip in ips_resolvidos {
        if ip_proibido_dominio_proprio(ip) {
            return Err(ErroC4::entrada_invalida(
                ERRO_PUBLICADO_DOMINIO_SSRF_RECUSADO,
                format!("Endereço IP resolvido bloqueado pela guarda anti-SSRF R12: {ip}."),
            )
            .com_regra("C4-31.1"));
        }
    }
    Ok(())
}

/// Validação completa de cadastro/atualização de domínio próprio de publicado (`C4-31.1`):
/// sintaxe FQDN + TLDs locais + exclusividade + isolamento bidirecional/PSL + guarda anti-SSRF DNS.
pub fn validar_dominio_proprio_publicado(
    dominio_cru: &str,
    dominios_nucleo: &DominiosHospedagemValidados,
    dominios_proprios_existentes: &[String],
    ips_resolvidos: &[IpAddr],
) -> Result<String, ErroC4> {
    let normalizado = validar_sintaxe_e_isolamento_dominio_proprio(
        dominio_cru,
        dominios_nucleo,
        dominios_proprios_existentes,
    )?;
    validar_ips_dominio_proprio(ips_resolvidos)?;
    Ok(normalizado)
}

#[cfg(test)]
mod testes_aovivo {
    use super::*;

    fn v(x: &[&str]) -> Vec<String> {
        x.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn aovivo_pasta_inteira_serve_tudo_menos_o_trancado() {
        let tudo = v(&["*"]);
        for ok in [
            "index.html",
            "a.mp4",
            "img/x.png",
            "media/sub/y.jpg",
            "leia.md",
        ] {
            assert!(aovivo_permite(ok, &tudo), "{ok}");
        }
        let manifesto_maiusculo = format!("sub/{}", MANIFESTO_RATOEIRA.to_uppercase());
        for nao in [
            ".env",
            "img/.oculto",
            ".git/config",
            "nucleo-play.json",
            MANIFESTO_RATOEIRA,
            manifesto_maiusculo.as_str(),
            "chave.key",
            "a/../b",
            "",
            "/abs",
            "a//b",
        ] {
            assert!(!aovivo_permite(nao, &tudo), "{nao}");
        }
    }

    #[test]
    fn aovivo_por_segmento_vale_arquivo_e_pasta() {
        let junto = v(&["nunito.ttf", "midia", "css/app.css"]);
        let manifesto_em_midia = format!("midia/{MANIFESTO_RATOEIRA}");
        for ok in [
            "index.html",
            "nunito.ttf",
            "midia/a.mp4",
            "midia/sub/b.jpg",
            "midia",
            "css/app.css",
        ] {
            assert!(aovivo_permite(ok, &junto), "{ok}");
        }
        for nao in [
            "outro.html",
            "midiax/a.mp4",
            "nunito.ttf.bak",
            "css/outro.css",
            "css",
            "midia/.oculto",
            manifesto_em_midia.as_str(),
        ] {
            assert!(!aovivo_permite(nao, &junto), "{nao}");
        }
        // Só o principal quando a lista é vazia.
        assert!(aovivo_permite("index.html", &[]));
        assert!(!aovivo_permite("a.css", &[]));
        // `*` só vale sozinho: misturado não abre a pasta (e a validação recusa).
        assert!(!aovivo_permite("a.css", &v(&["*", "b.css"])));
    }

    #[test]
    fn aovivo_valida_a_lista() {
        assert!(validar_origem_aovivo("conteudo/pagina", &v(&["*"])).is_ok());
        assert!(validar_origem_aovivo("conteudo/pagina", &v(&["a.mp4", "img"])).is_ok());
        assert!(validar_origem_aovivo("conteudo/pagina", &[]).is_ok());
        let e = validar_origem_aovivo("conteudo/pagina", &v(&["*", "a.mp4"]));
        assert!(e.is_err_and(|e| e.status == 400));
        let e = validar_origem_aovivo("conteudo/pagina", &v(&[MANIFESTO_RATOEIRA]));
        assert!(e.is_err_and(|e| e.status == 403));
        let e = validar_origem_aovivo("conteudo/pagina", &v(&[".env"]));
        assert!(e.is_err_and(|e| e.status == 400));
        let e = validar_origem_aovivo("pagina", &v(&["*"]));
        assert!(e.is_err_and(|e| e.status == 400));
    }

    #[test]
    fn bf24_sanitizar_erro_publicado_remove_caminhos_controle_e_trunca() {
        let sujo = "falha\x1b[31m ao copiar\n/srv/nucleo/segredo.txt?token=abc https://site.com/a?token=secreto";
        let s = sanitizar_erro_publicado(sujo);
        assert!(!s.contains('\x1b'));
        assert!(!s.contains('\n'));
        assert!(!s.contains("/srv/"));
        assert!(!s.contains("secreto"));
        assert!(s.contains("[redigido]"));
        assert!(s.contains("https://site.com/a"));

        let longo = "a".repeat(350);
        assert_eq!(sanitizar_erro_publicado(&longo).chars().count(), 200);
    }
}
