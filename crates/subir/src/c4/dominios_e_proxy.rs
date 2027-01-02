#![forbid(unsafe_code)]

//! Domínio puro de Dois Domínios Separados, `One-Time POST Exchange`,
//! 5 Travas do Proxy e tabela fechada de CSP (`C4-02`..`C4-06`, `CM-18`..`CM-21`).

use std::collections::BTreeMap;
use std::hint::black_box;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::c4::{
    ERRO_APP_EMBUTIR_NAO_AUTORIZADO, ERRO_APP_WEBSOCKET_DESABILITADO,
    ERRO_HOSPEDAGEM_BILHETE_INVALIDO, ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
    ERRO_HOSPEDAGEM_COLISAO_DOMINIO_PUBLICADO, ERRO_HOSPEDAGEM_CONTENT_TYPE_NAO_SUPORTADO,
    ERRO_HOSPEDAGEM_CORPO_GRANDE_DEMAIS, ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
    ERRO_HOSPEDAGEM_DOMINIO_PUBLICADOS_AUSENTE, ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS,
    ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL, ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
    ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA, ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA, ErroC4, SegredoTexto,
    codificar_base64url_sem_padding, contem_segmento_ponto, sha256_hex, tem_controle_c0_c1,
    tem_controle_ou_m73, validar_slug_com_max,
};

// ── Constantes normativas (`C4-02`..`C4-06`) ────────────────────────────────────────────────

/// Tamanho do bilhete de troca (`256 bits` = `32` bytes CSPRNG, `C4-03.2`).
pub const BILHETE_TAMANHO_BYTES: usize = 32;
/// TTL mínimo, padrão e máximo do bilhete `One-Time POST Exchange` (`C4-03.2`).
pub const BILHETE_TTL_MIN_S: u16 = 30;
pub const BILHETE_TTL_PADRAO_S: u16 = 45;
pub const BILHETE_TTL_MAX_S: u16 = 60;
/// Teto do corpo em `POST /_nucleo/entrar` (`4 KiB`, `C4-04.1`).
pub const MAX_CORPO_ENTRAR_BYTES: usize = 4 * 1024;
/// Validade máxima do cookie `__Host-pub_<slug>` (`14 dias`, `C4-04.4`).
pub const MAX_AGE_COOKIE_PUBLICADO_S: u32 = 14 * 86_400;
/// Validade máxima do cookie `__Host-previa_<id>` (`12 horas`, `C4-04.4`).
pub const MAX_AGE_COOKIE_PREVIA_S: u32 = 12 * 3_600;
/// Comprimento máximo de `caminho_relativo` aceito no bilhete.
pub const MAX_CAMINHO_RELATIVO_BYTES: usize = 2_048;

/// Atributo `sandbox` obrigatório para `<iframe>` no palco da Web (`C4-06.1.5`, `CM-20.5`).
pub const SANDBOX_IFRAME_PALCO: &str = "allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox";

/// Atributo `sandbox` obrigatório para cartão embutido `APP-34` (`C4-06.1.5`, `CM-22.1`).
pub const SANDBOX_IFRAME_CARTAO: &str = "allow-scripts allow-same-origin allow-forms";

/// Lista central `PARAMETROS_PROIBIDOS` (`CM-18`, `C4-03.2`, `C4-04.2`):
/// nenhum segredo ou bilhete pode trafegar em query string.
pub const PARAMETROS_PROIBIDOS: &[&str] = &[
    "token",
    "access_token",
    "bearer",
    "auth",
    "authorization",
    "key",
    "secret",
    "senha",
    "password",
    "ticket",
    "bilhete",
    "code",
    "refresh_token",
    "id_token",
    "jwt",
    "api_key",
    "apikey",
    "codigo_pareamento",
    "device_token",
    "orq_at",
    "orq_rt",
    "session",
    "motor_web",
    "__host-motor_web",
];

/// Sufixos compostos da Public Suffix List (ICANN multi-nível e privados de hospedagem
/// multi-tenant) para cálculo determinístico de `eTLD+1` (`C4-02.4`, `C4-31.1`).
pub const SUFIXOS_PSL_COMPOSTOS: &[&str] = &[
    // Brasil (.br)
    "com.br",
    "org.br",
    "net.br",
    "gov.br",
    "edu.br",
    "mil.br",
    "app.br",
    "art.br",
    "adv.br",
    "bio.br",
    "blog.br",
    "cim.br",
    "cng.br",
    "cnt.br",
    "coop.br",
    "def.br",
    "des.br",
    "det.br",
    "dev.br",
    "ecn.br",
    "eco.br",
    "emp.br",
    "enf.br",
    "eng.br",
    "esp.br",
    "etc.br",
    "eti.br",
    "far.br",
    "flog.br",
    "fnd.br",
    "fot.br",
    "fst.br",
    "g12.br",
    "geo.br",
    "ggf.br",
    "imb.br",
    "ind.br",
    "inf.br",
    "jor.br",
    "jus.br",
    "leg.br",
    "lel.br",
    "log.br",
    "mat.br",
    "med.br",
    "mp.br",
    "mus.br",
    "nom.br",
    "not.br",
    "ntr.br",
    "odo.br",
    "ong.br",
    "ppg.br",
    "pro.br",
    "psc.br",
    "psi.br",
    "qsl.br",
    "radio.br",
    "rec.br",
    "seg.br",
    "slg.br",
    "srv.br",
    "taxi.br",
    "tc.br",
    "tec.br",
    "teo.br",
    "tmp.br",
    "trd.br",
    "tur.br",
    "tv.br",
    "vet.br",
    "vlog.br",
    "wiki.br",
    "zlg.br",
    // Reino Unido (.uk)
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "me.uk",
    "net.uk",
    "ltd.uk",
    "plc.uk",
    "nhs.uk",
    "police.uk",
    "sch.uk",
    // Austrália (.au)
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "asn.au",
    "id.au",
    // Japão (.jp)
    "co.jp",
    "or.jp",
    "ne.jp",
    "ac.jp",
    "ad.jp",
    "ed.jp",
    "go.jp",
    "gr.jp",
    "lg.jp",
    // América Latina & Europa & Ásia & África
    "com.ar",
    "org.ar",
    "net.ar",
    "gov.ar",
    "com.mx",
    "org.mx",
    "gob.mx",
    "com.co",
    "org.co",
    "gov.co",
    "com.pe",
    "org.pe",
    "com.pt",
    "org.pt",
    "edu.pt",
    "com.es",
    "org.es",
    "nom.es",
    "gob.es",
    "co.kr",
    "or.kr",
    "ne.kr",
    "go.kr",
    "co.in",
    "org.in",
    "net.in",
    "gov.in",
    "ac.in",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "com.hk",
    "org.hk",
    "net.hk",
    "gov.hk",
    "com.sg",
    "org.sg",
    "net.sg",
    "gov.sg",
    "com.tw",
    "org.tw",
    "net.tw",
    "gov.tw",
    "co.nz",
    "org.nz",
    "net.nz",
    "govt.nz",
    "co.za",
    "org.za",
    "net.za",
    "gov.za",
    "co.il",
    "org.il",
    "net.il",
    "gov.il",
    "com.tr",
    "org.tr",
    "net.tr",
    "gov.tr",
    "com.ua",
    "org.ua",
    "net.ua",
    "com.pl",
    "net.pl",
    "org.pl",
    "com.my",
    "org.my",
    "net.my",
    "com.ph",
    "org.ph",
    "co.id",
    "or.id",
    "ac.id",
    "go.id",
    "co.th",
    "or.th",
    "ac.th",
    "go.th",
    "com.vn",
    "org.vn",
    "net.vn",
    "com.uy",
    "org.uy",
    "com.py",
    "com.bo",
    "com.ec",
    "com.ve",
    "co.cl",
    "com.do",
    "com.gt",
    "com.pa",
    "co.cr",
    "com.sv",
    "com.hn",
    "com.ni",
    "com.ng",
    "co.ke",
    "co.tz",
    "com.eg",
    "com.sa",
    // Seção privada Mozilla PSL (hospedagem compartilhada multi-tenant)
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "fly.dev",
    "onrender.com",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "cloudfront.net",
    "s3.amazonaws.com",
    "azurewebsites.net",
    "blogspot.com",
    "r2.dev",
    "deno.dev",
    "up.railway.app",
    "surge.sh",
    "eu.org",
    "ddns.net",
    "duckdns.org",
    "ngrok.io",
    "trycloudflare.com",
    "ts.net",
];

// ── C4-02: Validação dos 3 domínios registráveis (PSL / eTLD+1) ─────────────────────────────

/// Entrada de configuração dos domínios de hospedagem (`C4-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfiguracaoDominiosHospedagem {
    pub dominio_portal: String,
    pub dominio_apps: String,
    #[serde(default)]
    pub dominio_publicados: Option<String>,
}

/// Configuração validada e normalizada em minúsculas ASCII com respectivos `eTLD+1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DominiosHospedagemValidados {
    pub dominio_portal: String,
    pub etld1_portal: String,
    pub dominio_apps: String,
    pub etld1_apps: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dominio_publicados: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etld1_publicados: Option<String>,
    /// Opção gravada `hospedagem_config.mesmo_site_aceito` com que estes domínios foram
    /// aceitos: ligada, portal, apps e publicados podem dividir o eTLD+1 se forem irmãos.
    #[serde(default)]
    pub mesmo_site_aceito: bool,
    /// Hospedagem por caminho (`hospedagem_config.host_hospedagem`): apps e publicados
    /// moram em `https://<host>/<nome>/`. Neste modo `dominio_apps` e `dominio_publicados`
    /// valem o próprio host, para que as checagens de colisão (domínio próprio de publicado,
    /// atalho externo) o tratem como interno; no banco eles ficam vazios.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_caminho: Option<String>,
}

fn eh_rotulo_fqdn_valido(rotulo: &str) -> bool {
    let bytes = rotulo.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn eh_tld_valido(tld: &str) -> bool {
    if tld.len() < 2 {
        return false;
    }
    if tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return true;
    }
    // TLD IDN em Punycode (`xn--...`) com pelo menos 1 caractere após o prefixo.
    if let Some(resto) = tld.strip_prefix("xn--") {
        return !resto.is_empty()
            && resto
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && resto.as_bytes().last() != Some(&b'-');
    }
    false
}

/// Valida e normaliza um FQDN ASCII/Punycode (`<= 253` chars, labels `1..=63`, sem porta,
/// sem caminho, sem curinga `*`, sem IP literal e sem sufixo público nu).
pub fn validar_fqdn_ascii(dominio: &str) -> Result<String, ErroC4> {
    if dominio.is_empty()
        || dominio.len() > 253
        || dominio.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || dominio.contains("://")
        || dominio.contains('/')
        || dominio.contains(':')
        || dominio.contains('*')
        || dominio.contains('?')
        || dominio.contains('#')
        || dominio.contains('@')
        || dominio.starts_with('.')
        || dominio.ends_with('.')
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
            format!("FQDN inválido: \"{dominio}\"."),
        )
        .com_regra("C4-02.4"));
    }

    let normalizado = dominio.to_ascii_lowercase();
    if normalizado.parse::<IpAddr>().is_ok() {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
            format!("Endereço IP literal não é permitido como domínio: \"{dominio}\"."),
        )
        .com_regra("C4-02.4"));
    }

    let partes: Vec<&str> = normalizado.split('.').collect();
    if partes.len() < 2 {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
            format!("Domínio deve conter ao menos dois rótulos: \"{dominio}\"."),
        )
        .com_regra("C4-02.4"));
    }

    for parte in &partes {
        if !eh_rotulo_fqdn_valido(parte) {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
                format!("Rótulo DNS inválido em \"{dominio}\"."),
            )
            .com_regra("C4-02.4"));
        }
    }

    let Some(tld) = partes.last() else {
        return Err(
            ErroC4::entrada_invalida(ERRO_HOSPEDAGEM_DOMINIO_INVALIDO, "FQDN sem TLD.")
                .com_regra("C4-02.4"),
        );
    };
    if !eh_tld_valido(tld) {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
            format!("TLD inválido em \"{dominio}\"."),
        )
        .com_regra("C4-02.4"));
    }

    if SUFIXOS_PSL_COMPOSTOS.contains(&normalizado.as_str()) {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
            format!("Sufixo público nu não é registrável: \"{dominio}\"."),
        )
        .com_regra("C4-02.4"));
    }

    Ok(normalizado)
}

/// Extrai o domínio registrável (`eTLD+1`) de um FQDN válido respeitando sufixos compostos PSL.
pub fn extrair_etld_mais_um(fqdn: &str) -> Result<String, ErroC4> {
    let normalizado = validar_fqdn_ascii(fqdn)?;
    let partes: Vec<&str> = normalizado.split('.').collect();
    let n = partes.len();

    // Procura o maior sufixo composto PSL (3 rótulos, depois 2 rótulos).
    for sufixo_len in [3usize, 2usize] {
        if n >= sufixo_len {
            let sufixo = partes[n - sufixo_len..].join(".");
            if SUFIXOS_PSL_COMPOSTOS.contains(&sufixo.as_str()) {
                if n == sufixo_len {
                    return Err(ErroC4::entrada_invalida(
                        ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
                        format!("Sufixo público nu sem rótulo registrável: \"{normalizado}\"."),
                    )
                    .com_regra("C4-02.4"));
                }
                return Ok(partes[n - (sufixo_len + 1)..].join("."));
            }
        }
    }

    // Caso padrão (TLD simples de 1 rótulo): últimos 2 rótulos.
    Ok(partes[n - 2..].join("."))
}

/// Verifica se dois domínios normalizados coincidem, mantêm relação bidirecional pai/subdomínio
/// ou compartilham o mesmo domínio registrável (`eTLD+1` via PSL).
pub fn dominios_colidem_ou_mesmo_etld(a: &str, b: &str) -> Result<bool, ErroC4> {
    let na = validar_fqdn_ascii(a)?;
    let nb = validar_fqdn_ascii(b)?;
    if eh_igual_ou_subdominio_bidirecional(&na, &nb) {
        return Ok(true);
    }
    Ok(extrair_etld_mais_um(&na)? == extrair_etld_mais_um(&nb)?)
}

pub(crate) fn eh_igual_ou_subdominio_bidirecional(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if let Some(prefixo) = a.strip_suffix(b)
        && prefixo.ends_with('.')
    {
        return true;
    }
    if let Some(prefixo) = b.strip_suffix(a)
        && prefixo.ends_with('.')
    {
        return true;
    }
    false
}

/// Valida os três domínios registráveis de hospedagem (`C4-02.4`):
/// - garante FQDNs válidos e `eTLD+1` mutuamente distintos (incluindo sufixos PSL compostos e
///   checagem bidirecional de subdomínio/domínio-pai) → `400 hospedagem.dominios_nao_distintos`;
/// - garante ausência de colisão com `dominios_proprios_publicados` →
///   `409 hospedagem.colisao_dominio_publicado`.
///
/// É a regra estrita (opção `mesmo_site_aceito` desligada); a gravada passa por
/// [`validar_dominios_hospedagem_com`].
pub fn validar_dominios_hospedagem(
    config: &ConfiguracaoDominiosHospedagem,
    dominios_proprios_publicados: &[String],
) -> Result<DominiosHospedagemValidados, ErroC4> {
    validar_dominios_hospedagem_com(config, dominios_proprios_publicados, false)
}

/// Pai de um FQDN já normalizado (tira o primeiro rótulo); `None` sem ponto.
fn pai_do_host(fqdn: &str) -> Option<&str> {
    fqdn.split_once('.').map(|(_, pai)| pai)
}

/// Dois hosts internos são irmãos quando têm o mesmo pai e nenhum é pai ou filho do outro:
/// `corppane.exemplo.com` e `apps.exemplo.com` são; `pub.apps.exemplo.com` e
/// `apps.exemplo.com` não (filho), nem `pub.apps.exemplo.com` e `corppane.exemplo.com`
/// (pais diferentes).
fn sao_hosts_irmaos(a: &str, b: &str) -> bool {
    !eh_igual_ou_subdominio_bidirecional(a, b)
        && matches!((pai_do_host(a), pai_do_host(b)), (Some(pa), Some(pb)) if pa == pb)
}

/// Um par de hosts internos é aceito quando não há relação pai/filho (nem igualdade) e, se dividem
/// o eTLD+1, só com a opção `mesmo_site_aceito` ligada e sendo irmãos.
fn par_interno_aceito(
    a: &str,
    etld_a: &str,
    b: &str,
    etld_b: &str,
    mesmo_site_aceito: bool,
) -> bool {
    if eh_igual_ou_subdominio_bidirecional(a, b) {
        return false;
    }
    if etld_a != etld_b {
        return true;
    }
    mesmo_site_aceito && sao_hosts_irmaos(a, b)
}

fn erro_par_nao_distinto(
    nome_a: &str,
    a: &str,
    etld_a: &str,
    nome_b: &str,
    b: &str,
    etld_b: &str,
    mesmo_site_aceito: bool,
) -> ErroC4 {
    let regra = if mesmo_site_aceito {
        "devem ter domínios registráveis distintos ou, no mesmo eTLD+1 (opção mesmo_site_aceito), ser hosts irmãos, sem relação de pai e filho"
    } else {
        "devem ter domínios registráveis distintos"
    };
    ErroC4::entrada_invalida(
        ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS,
        format!(
            "{nome_a} (\"{a}\", eTLD+1 \"{etld_a}\") e {nome_b} (\"{b}\", eTLD+1 \"{etld_b}\") {regra}."
        ),
    )
    .com_regra("C4-02.4")
}

/// [`validar_dominios_hospedagem`] com a opção gravada `hospedagem_config.mesmo_site_aceito`
/// . Desligada, é a regra estrita. Ligada, portal, apps e publicados podem
/// dividir o eTLD+1 só se forem hosts irmãos (mesmo pai); a regra bidirecional de pai e filho
/// continua recusando, e a colisão com domínio próprio de publicado continua estrita (mesmo
/// eTLD+1 de um interno recusa).
pub fn validar_dominios_hospedagem_com(
    config: &ConfiguracaoDominiosHospedagem,
    dominios_proprios_publicados: &[String],
    mesmo_site_aceito: bool,
) -> Result<DominiosHospedagemValidados, ErroC4> {
    let portal = validar_fqdn_ascii(&config.dominio_portal)?;
    let etld1_portal = extrair_etld_mais_um(&portal)?;

    let apps = validar_fqdn_ascii(&config.dominio_apps)?;
    let etld1_apps = extrair_etld_mais_um(&apps)?;

    let (publicados, etld1_publicados) = match config.dominio_publicados.as_deref() {
        None | Some("") => (None, None),
        Some(dom) => {
            let norm = validar_fqdn_ascii(dom)?;
            let etld = extrair_etld_mais_um(&norm)?;
            (Some(norm), Some(etld))
        }
    };

    // Pares internos: portal vs apps
    if !par_interno_aceito(
        &portal,
        &etld1_portal,
        &apps,
        &etld1_apps,
        mesmo_site_aceito,
    ) {
        return Err(erro_par_nao_distinto(
            "dominio_portal",
            &portal,
            &etld1_portal,
            "dominio_apps",
            &apps,
            &etld1_apps,
            mesmo_site_aceito,
        ));
    }

    if let (Some(pub_dom), Some(pub_etld)) = (&publicados, &etld1_publicados) {
        if !par_interno_aceito(&portal, &etld1_portal, pub_dom, pub_etld, mesmo_site_aceito) {
            return Err(erro_par_nao_distinto(
                "dominio_portal",
                &portal,
                &etld1_portal,
                "dominio_publicados",
                pub_dom,
                pub_etld,
                mesmo_site_aceito,
            ));
        }
        if !par_interno_aceito(&apps, &etld1_apps, pub_dom, pub_etld, mesmo_site_aceito) {
            return Err(erro_par_nao_distinto(
                "dominio_apps",
                &apps,
                &etld1_apps,
                "dominio_publicados",
                pub_dom,
                pub_etld,
                mesmo_site_aceito,
            ));
        }
    }

    // Colisão reversa contra domínios próprios já cadastrados em `publicados`
    let internos: Vec<(&str, &str)> = {
        let mut v = vec![
            (portal.as_str(), etld1_portal.as_str()),
            (apps.as_str(), etld1_apps.as_str()),
        ];
        if let (Some(pub_dom), Some(pub_etld)) = (&publicados, &etld1_publicados) {
            v.push((pub_dom.as_str(), pub_etld.as_str()));
        }
        v
    };

    for existente_cru in dominios_proprios_publicados {
        let existente = existente_cru.trim().to_ascii_lowercase();
        if existente.is_empty() {
            continue;
        }
        let etld_existente = extrair_etld_mais_um(&existente).ok();
        for &(dom_interno, etld_interno) in &internos {
            let colide_hierarquia = eh_igual_ou_subdominio_bidirecional(dom_interno, &existente);
            let colide_etld = etld_existente.as_deref() == Some(etld_interno);
            if colide_hierarquia || colide_etld {
                return Err(ErroC4::conflito(
                    ERRO_HOSPEDAGEM_COLISAO_DOMINIO_PUBLICADO,
                    format!(
                        "Domínio interno \"{dom_interno}\" colide com domínio próprio de publicado \"{existente}\"."
                    ),
                )
                .com_regra("C4-02.4"));
            }
        }
    }

    Ok(DominiosHospedagemValidados {
        dominio_portal: portal,
        etld1_portal,
        dominio_apps: apps,
        etld1_apps,
        dominio_publicados: publicados,
        etld1_publicados,
        mesmo_site_aceito,
        host_caminho: None,
    })
}

/// Hospedagem por caminho (dúvidas -): um host só (`app.exemplo.com`) serve
/// todo app e publicado em `/<nome>/`, e o portal fica no host dele.
/// - o host é FQDN válido e distinto do portal; nunca pai nem filho do portal nem de um host de
///   webhook (`hosts_proibidos`, a lista `[borda].hosts_webhook`, conferida por quem tem a
///   configuração do serviço);
/// - no mesmo eTLD+1 do portal, só irmão e só com `mesmo_site_aceito`
///   (`400 hospedagem.dominios_nao_distintos`);
/// - domínio próprio de publicado no mesmo eTLD+1 ou na hierarquia do host recusa
///   (`409 hospedagem.colisao_dominio_publicado`).
pub fn validar_hospedagem_por_caminho(
    dominio_portal: &str,
    host: &str,
    mesmo_site_aceito: bool,
    hosts_proibidos: &[String],
    dominios_proprios_publicados: &[String],
) -> Result<DominiosHospedagemValidados, ErroC4> {
    let portal = validar_fqdn_ascii(dominio_portal)?;
    let etld1_portal = extrair_etld_mais_um(&portal)?;
    let host = validar_fqdn_ascii(host)?;
    let etld1_host = extrair_etld_mais_um(&host)?;
    if !par_interno_aceito(
        &portal,
        &etld1_portal,
        &host,
        &etld1_host,
        mesmo_site_aceito,
    ) {
        return Err(erro_par_nao_distinto(
            "dominio_portal",
            &portal,
            &etld1_portal,
            "host_hospedagem",
            &host,
            &etld1_host,
            mesmo_site_aceito,
        ));
    }
    for cru in hosts_proibidos {
        let proibido = cru.trim().to_ascii_lowercase();
        if !proibido.is_empty() && eh_igual_ou_subdominio_bidirecional(&host, &proibido) {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS,
                format!(
                    "host_hospedagem (\"{host}\") não pode ser igual, pai nem filho do host de webhook \"{proibido}\"."
                ),
            )
            .com_regra("C4-02.4"));
        }
    }
    for cru in dominios_proprios_publicados {
        let existente = cru.trim().to_ascii_lowercase();
        if existente.is_empty() {
            continue;
        }
        let etld_existente = extrair_etld_mais_um(&existente).ok();
        for (interno, etld) in [(&portal, &etld1_portal), (&host, &etld1_host)] {
            if eh_igual_ou_subdominio_bidirecional(interno, &existente)
                || etld_existente.as_deref() == Some(etld.as_str())
            {
                return Err(ErroC4::conflito(
                    ERRO_HOSPEDAGEM_COLISAO_DOMINIO_PUBLICADO,
                    format!(
                        "Domínio interno \"{interno}\" colide com domínio próprio de publicado \"{existente}\"."
                    ),
                )
                .com_regra("C4-02.4"));
            }
        }
    }
    Ok(DominiosHospedagemValidados {
        dominio_portal: portal,
        etld1_portal,
        dominio_apps: host.clone(),
        etld1_apps: etld1_host.clone(),
        dominio_publicados: Some(host.clone()),
        etld1_publicados: Some(etld1_host),
        mesmo_site_aceito,
        host_caminho: Some(host),
    })
}

/// Garante que `dominio_publicados` está configurado antes de criar publicado ou emitir prévia
/// HTML isolada; caso contrário devolve `501 hospedagem.dominio_publicados_ausente` (`C4-02.4`).
pub fn exigir_dominio_publicados(config: &DominiosHospedagemValidados) -> Result<&str, ErroC4> {
    config.dominio_publicados.as_deref().ok_or_else(|| {
        ErroC4::nao_implementado(
            ERRO_HOSPEDAGEM_DOMINIO_PUBLICADOS_AUSENTE,
            "Domínio separado de publicados não configurado; não é possível publicar ou emitir prévia isolada.",
        )
        .com_regra("C4-02.4")
    })
}

// ── C4-03 / C4-04: One-Time POST Exchange, caminho_relativo e Set-Cookie ────────────────────

/// Tipo de alvo do bilhete `One-Time POST Exchange` (`C4-03.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAlvoBilhete {
    App,
    Publicado,
    PreviaIsolada,
}

/// Bilhete recém-gerado (`256 bits` CSPRNG, base64url sem padding + `SHA-256` hex para o banco).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BilheteGerado {
    pub bilhete_claro: SegredoTexto,
    pub bilhete_hash_sha256: String,
    pub ttl_s: u16,
    pub emitido_em: i64,
    pub expira_em: i64,
}

fn decodificar_porcento(s: &str, converter_mais: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let h1 = (bytes[i + 1] as char).to_digit(16);
                let h2 = (bytes[i + 2] as char).to_digit(16);
                if let (Some(a), Some(b)) = (h1, h2) {
                    out.push(((a << 4) | b) as u8);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' if converter_mais => out.push(b' '),
            x => out.push(x),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Retorna `true` se a query string contiver qualquer chave da lista `PARAMETROS_PROIBIDOS`
/// (`CM-18`, `C4-03.2`, `C4-04.2`), após decodificação `%XX`/`+` e comparação case-insensitive.
pub fn contem_parametro_proibido_query(query: &str) -> bool {
    let limpa = query.strip_prefix('?').unwrap_or(query);
    if limpa.is_empty() {
        return false;
    }
    limpa.split('&').any(|par| {
        let chave_bruta = par.split('=').next().unwrap_or("");
        let dec1 = decodificar_porcento(chave_bruta, true);
        let dec2 = decodificar_porcento(&dec1, false);
        for candidato in [chave_bruta, dec1.as_str(), dec2.as_str()] {
            let norm = candidato.trim().to_ascii_lowercase();
            if PARAMETROS_PROIBIDOS.contains(&norm.as_str())
                || norm.starts_with("__host-app_")
                || norm.starts_with("__host-pub_")
                || norm.starts_with("__host-previa_")
            {
                return true;
            }
        }
        false
    })
}

/// Valida `caminho_relativo` (`C4-03.2`):
/// - vazio ou `None` normaliza para `"/"`;
/// - exige `/` inicial único;
/// - recusa `//`, `\`, `..`, `%2e%2e`, controles `<= 0x1F` / `0x7F..=0x9F` / `M-73`,
///   esquemas `http:`/`https:`/`javascript:`/`data:`/`vbscript:`, `#` e `PARAMETROS_PROIBIDOS`.
pub fn validar_caminho_relativo(caminho: Option<&str>) -> Result<String, ErroC4> {
    let Some(cru) = caminho else {
        return Ok("/".to_owned());
    };
    if cru.is_empty() {
        return Ok("/".to_owned());
    }
    if cru.len() > MAX_CAMINHO_RELATIVO_BYTES {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
            "caminho_relativo excede o tamanho máximo permitido.",
        )
        .com_regra("C4-03.2"));
    }
    if tem_controle_ou_m73(cru) || cru.contains('#') {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
            "caminho_relativo contém caracteres de controle, M-73 ou fragmento.",
        )
        .com_regra("C4-03.2"));
    }
    if !cru.starts_with('/') || cru.starts_with("//") {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
            "caminho_relativo deve começar com exatamente uma barra '/'.",
        )
        .com_regra("C4-03.2"));
    }

    let cru_dec1 = decodificar_porcento(cru, false);
    let cru_dec2 = decodificar_porcento(&cru_dec1, false);

    for variante in [cru, cru_dec1.as_str(), cru_dec2.as_str()] {
        if tem_controle_c0_c1(variante)
            || variante.contains('\\')
            || variante.contains("//")
            || variante.contains("..")
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                "caminho_relativo contém travessia, barra invertida, barra dupla ou controle.",
            )
            .com_regra("C4-03.2"));
        }
        let lower = variante.to_ascii_lowercase();
        for esquema in [
            "http:",
            "https:",
            "javascript:",
            "data:",
            "vbscript:",
            "file:",
        ] {
            if lower.contains(esquema) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                    "caminho_relativo não pode conter esquema de URL.",
                )
                .com_regra("C4-03.2"));
            }
        }
    }

    if let Some((_parte_caminho, q)) = cru.split_once('?') {
        if contem_parametro_proibido_query(q) {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                "caminho_relativo contém parâmetro proibido (segredo/bilhete na URL).",
            )
            .com_regra("C4-03.2"));
        }
        let q_dec = decodificar_porcento(q, true);
        if tem_controle_c0_c1(&q_dec) {
            return Err(ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                "Query string de caminho_relativo contém controle decodificado.",
            )
            .com_regra("C4-03.2"));
        }
    }

    Ok(cru.to_owned())
}

/// Valida o TTL do bilhete `One-Time POST Exchange` (`30..=60 s`, padrão `45 s`, `C4-03.2`).
pub fn validar_ttl_bilhete(ttl_s: Option<u16>) -> Result<u16, ErroC4> {
    let ttl = ttl_s.unwrap_or(BILHETE_TTL_PADRAO_S);
    if !(BILHETE_TTL_MIN_S..=BILHETE_TTL_MAX_S).contains(&ttl) {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            format!(
                "TTL do bilhete deve estar entre {BILHETE_TTL_MIN_S} e {BILHETE_TTL_MAX_S} segundos."
            ),
        )
        .com_regra("C4-03.2"));
    }
    Ok(ttl)
}

/// Gera bilhete opaco CSPRNG de `256 bits` (32 bytes via `getrandom`), codificado em base64url
/// sem padding, retornando também `SHA-256` hex para persistência (`C4-03.2`).
pub fn gerar_bilhete_troca(agora_unix_s: i64, ttl_s: Option<u16>) -> Result<BilheteGerado, ErroC4> {
    let ttl = validar_ttl_bilhete(ttl_s)?;
    let mut entropia = [0u8; BILHETE_TAMANHO_BYTES];
    getrandom::fill(&mut entropia).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
            "Falha ao obter entropia CSPRNG para emissão do bilhete.",
        )
        .com_regra("C4-03.2")
    })?;

    let token_str = codificar_base64url_sem_padding(&entropia);
    entropia.fill(0);
    let _ = black_box(&mut entropia);

    let bilhete_hash_sha256 = sha256_hex(token_str.as_bytes());
    let expira_em = agora_unix_s.saturating_add(i64::from(ttl));

    Ok(BilheteGerado {
        bilhete_claro: SegredoTexto::novo(token_str),
        bilhete_hash_sha256,
        ttl_s: ttl,
        emitido_em: agora_unix_s,
        expira_em,
    })
}

/// Valida se `modo_embutido` pode ser emitido para o alvo e caminho informados (`C4-03.1/.2`).
pub fn validar_emissao_bilhete_embutido(
    tipo_alvo: TipoAlvoBilhete,
    modo_embutido: bool,
    palco_liberado: bool,
    cartoes_prefixos: &[String],
    caminho_relativo: &str,
) -> Result<(), ErroC4> {
    if !modo_embutido {
        return Ok(());
    }
    if tipo_alvo != TipoAlvoBilhete::App {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_EMBUTIR_NAO_AUTORIZADO,
            "modo_embutido é sempre recusado para publicados e prévias isoladas.",
        )
        .com_regra("C4-03.1"));
    }
    let casa_cartao = cartoes_prefixos
        .iter()
        .any(|pref| caminho_casa_prefixo(caminho_relativo, pref));
    if !palco_liberado && !casa_cartao {
        return Err(ErroC4::proibido(
            ERRO_APP_EMBUTIR_NAO_AUTORIZADO,
            "App fora da lista do palco e caminho fora de cartoes_prefixos.",
        )
        .com_regra("C4-03.2"));
    }
    Ok(())
}

/// Metadados de entrada de `POST /_nucleo/entrar` validados antes de qualquer código upstream (`C4-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RequisicaoEntrar {
    pub metodo: String,
    pub query: Option<String>,
    pub content_type: Option<String>,
    pub tamanho_corpo: usize,
    pub origin: Option<String>,
    pub sec_fetch_site: Option<String>,
    pub modo_embutido: bool,
    pub origem_portal: String,
    pub origem_propria_host: String,
}

fn extrair_media_type(content_type: &str) -> &str {
    content_type.split(';').next().unwrap_or("").trim()
}

/// Valida integralmente os pré-requisitos HTTP de `POST /_nucleo/entrar` (`C4-04.1`..`.3`):
/// - query string com segredo → `401`;
/// - método diferente de `POST` (ex.: `GET`) → `405`;
/// - `Content-Type` diferente de `application/x-www-form-urlencoded` ou `application/json` → `415`;
/// - corpo `> 4 KiB` → `413`;
/// - `Origin` exato do portal (`modo_embutido == false`) ou `Origin` exato do próprio app +
///   `Sec-Fetch-Site: same-origin` (`modo_embutido == true`) → `403`.
pub fn validar_requisicao_entrar(req: &RequisicaoEntrar) -> Result<(), ErroC4> {
    if let Some(q) = req.query.as_deref()
        && contem_parametro_proibido_query(q)
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            "Bilhete ou segredo na query string é proibido.",
        )
        .com_regra("C4-04.2"));
    }

    if !req.metodo.eq_ignore_ascii_case("POST") {
        return Err(ErroC4::metodo_nao_permitido(
            ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
            "/_nucleo/entrar aceita exclusivamente POST.",
        )
        .com_regra("C4-04.2"));
    }

    if let Some(q) = req.query.as_deref()
        && !q.trim().is_empty()
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            "/_nucleo/entrar não aceita parâmetros na URL.",
        )
        .com_regra("C4-04.2"));
    }

    let ct = req.content_type.as_deref().unwrap_or("");
    let media = extrair_media_type(ct);
    if !media.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        && !media.eq_ignore_ascii_case("application/json")
    {
        return Err(ErroC4::tipo_midia_nao_suportado(
            ERRO_HOSPEDAGEM_CONTENT_TYPE_NAO_SUPORTADO,
            "Content-Type deve ser application/x-www-form-urlencoded ou application/json.",
        )
        .com_regra("C4-04.1"));
    }

    if req.tamanho_corpo > MAX_CORPO_ENTRAR_BYTES {
        return Err(ErroC4::payload_grande(
            ERRO_HOSPEDAGEM_CORPO_GRANDE_DEMAIS,
            format!("Corpo excede o teto de {MAX_CORPO_ENTRAR_BYTES} bytes."),
        )
        .com_regra("C4-04.1"));
    }

    let Some(origin) = req.origin.as_deref().map(str::trim) else {
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA,
            "Cabeçalho Origin ausente em POST /_nucleo/entrar.",
        )
        .com_regra("C4-04.3"));
    };
    if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA,
            "Cabeçalho Origin nulo ou vazio em POST /_nucleo/entrar.",
        )
        .com_regra("C4-04.3"));
    }

    if req.modo_embutido {
        let sfs_ok = req
            .sec_fetch_site
            .as_deref()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("same-origin"));
        if origin != req.origem_propria_host || !sfs_ok {
            return Err(ErroC4::proibido(
                ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA,
                "Troca embutida exige Origin exato do próprio app e Sec-Fetch-Site: same-origin.",
            )
            .com_regra("C4-04.3"));
        }
    } else if origin != req.origem_portal {
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA,
            "Troca de nível superior exige Origin estritamente igual à origem do portal.",
        )
        .com_regra("C4-04.3"));
    }

    Ok(())
}

/// Extrai o bilhete em claro do corpo de `POST /_nucleo/entrar` (`form-urlencoded` ou `json`),
/// aplicando o teto de `4 KiB` (`C4-04.1`).
pub fn extrair_bilhete_corpo_entrar(
    content_type: &str,
    corpo: &[u8],
) -> Result<SegredoTexto, ErroC4> {
    if corpo.len() > MAX_CORPO_ENTRAR_BYTES {
        return Err(ErroC4::payload_grande(
            ERRO_HOSPEDAGEM_CORPO_GRANDE_DEMAIS,
            format!("Corpo excede o teto de {MAX_CORPO_ENTRAR_BYTES} bytes."),
        )
        .com_regra("C4-04.1"));
    }
    let media = extrair_media_type(content_type);
    let texto = std::str::from_utf8(corpo).map_err(|_| {
        ErroC4::nao_autenticado(
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            "Corpo da troca não é UTF-8 válido.",
        )
        .com_regra("C4-04.1")
    })?;

    let valor = if media.eq_ignore_ascii_case("application/json") {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        struct CorpoBilheteJson {
            bilhete: String,
        }
        let parsed: CorpoBilheteJson = serde_json::from_str(texto).map_err(|_| {
            ErroC4::nao_autenticado(
                ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                "JSON inválido ou campo bilhete ausente.",
            )
            .com_regra("C4-04.1")
        })?;
        parsed.bilhete
    } else if media.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        let mut encontrado: Option<String> = None;
        for par in texto.split('&') {
            if let Some((k, v)) = par.split_once('=')
                && decodificar_porcento(k, true) == "bilhete"
            {
                encontrado = Some(decodificar_porcento(v, true));
                break;
            }
        }
        encontrado.ok_or_else(|| {
            ErroC4::nao_autenticado(
                ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                "Campo bilhete ausente no formulário.",
            )
            .com_regra("C4-04.1")
        })?
    } else {
        return Err(ErroC4::tipo_midia_nao_suportado(
            ERRO_HOSPEDAGEM_CONTENT_TYPE_NAO_SUPORTADO,
            "Content-Type não suportado em /_nucleo/entrar.",
        )
        .com_regra("C4-04.1"));
    };

    if valor.is_empty()
        || valor.len() > 256
        || !valor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            "Formato de bilhete inválido.",
        )
        .com_regra("C4-04.5"));
    }

    Ok(SegredoTexto::novo(valor))
}

/// Valida `GET /_nucleo/embutir` (`C4-06.2 d1`, `C4-08`): zero query string, permitido apenas em
/// app com palco liberado ou cartão `APP-34`.
pub fn validar_requisicao_embutir(
    metodo: &str,
    query: Option<&str>,
    permitido_embutir: bool,
) -> Result<(), ErroC4> {
    if !permitido_embutir {
        return Err(ErroC4::nao_encontrado(
            ERRO_APP_EMBUTIR_NAO_AUTORIZADO,
            "/_nucleo/embutir indisponível para este host.",
        )
        .com_regra("C4-08"));
    }
    if !metodo.eq_ignore_ascii_case("GET") && !metodo.eq_ignore_ascii_case("HEAD") {
        return Err(ErroC4::metodo_nao_permitido(
            ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
            "/_nucleo/embutir aceita apenas GET ou HEAD.",
        )
        .com_regra("C4-08"));
    }
    if let Some(q) = query
        && !q.trim().is_empty()
    {
        if contem_parametro_proibido_query(q) {
            return Err(ErroC4::nao_autenticado(
                ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                "/_nucleo/embutir proíbe bilhete ou segredo na URL.",
            )
            .com_regra("C4-06.2"));
        }
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
            "/_nucleo/embutir exige URL sem parâmetros de query string (CM-22.1 d1).",
        )
        .com_regra("C4-06.2"));
    }
    Ok(())
}

/// Alvo do cookie de sessão `__Host-*` emitido por `POST /_nucleo/entrar` (`C4-04.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum AlvoCookieSessao {
    AppTopo {
        slug: String,
    },
    AppEmbutido {
        slug: String,
    },
    Publicado {
        slug: String,
        #[serde(default)]
        max_age_s: Option<u32>,
    },
    PreviaIsolada {
        id: String,
        #[serde(default)]
        max_age_s: Option<u32>,
    },
}

fn valor_cookie_seguro(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Formata exatamente o cabeçalho `Set-Cookie` isolado (`__Host-*`, sem `Domain`, `C4-04.4`).
pub fn formatar_set_cookie_sessao(alvo: &AlvoCookieSessao, sid: &str) -> Result<String, ErroC4> {
    if !valor_cookie_seguro(sid) {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            "Identificador de sessão inválido para Set-Cookie.",
        )
        .com_regra("C4-04.4"));
    }

    match alvo {
        AlvoCookieSessao::AppTopo { slug } => {
            if !validar_slug_com_max(slug, 32) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
                    "Slug de app inválido para cookie de sessão.",
                )
                .com_regra("C4-04.4"));
            }
            Ok(format!(
                "__Host-app_{slug}={sid}; HttpOnly; Secure; SameSite=Lax; Path=/"
            ))
        }
        AlvoCookieSessao::AppEmbutido { slug } => {
            if !validar_slug_com_max(slug, 32) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
                    "Slug de app inválido para cookie CHIPS.",
                )
                .com_regra("C4-04.4"));
            }
            Ok(format!(
                "{}={sid}; HttpOnly; Secure; SameSite=None; Partitioned; Path=/",
                nome_cookie_sessao_embutido_isolado(slug)
            ))
        }
        AlvoCookieSessao::Publicado { slug, max_age_s } => {
            if !validar_slug_com_max(slug, 41) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
                    "Slug de publicado inválido para cookie de sessão.",
                )
                .com_regra("C4-04.4"));
            }
            match max_age_s {
                Some(age) if *age == 0 || *age > MAX_AGE_COOKIE_PUBLICADO_S => {
                    Err(ErroC4::entrada_invalida(
                        ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                        "Max-Age de publicado excede 14 dias.",
                    )
                    .com_regra("C4-04.4"))
                }
                Some(age) => Ok(format!(
                    "__Host-pub_{slug}={sid}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={age}"
                )),
                None => Ok(format!(
                    "__Host-pub_{slug}={sid}; HttpOnly; Secure; SameSite=Lax; Path=/"
                )),
            }
        }
        AlvoCookieSessao::PreviaIsolada { id, max_age_s } => {
            let id_ok = !id.is_empty()
                && id.len() <= 48
                && id.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                });
            if !id_ok {
                return Err(ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
                    "Identificador de prévia isolada inválido para cookie.",
                )
                .com_regra("C4-04.4"));
            }
            match max_age_s {
                Some(age) if *age == 0 || *age > MAX_AGE_COOKIE_PREVIA_S => {
                    Err(ErroC4::entrada_invalida(
                        ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                        "Max-Age de prévia isolada excede 12 horas.",
                    )
                    .com_regra("C4-04.4"))
                }
                Some(age) => Ok(format!(
                    "__Host-previa_{id}={sid}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={age}"
                )),
                None => Ok(format!(
                    "__Host-previa_{id}={sid}; HttpOnly; Secure; SameSite=Lax; Path=/"
                )),
            }
        }
    }
}

/// Nome do cookie de sessão CHIPS (embutido em iframe) no host isolado: `__Host-app_emb_<slug>`.
/// Distinto de `__Host-app_<slug>` (aba própria, `SameSite=Lax` sem `Partitioned`) para evitar
/// que navegadores same-site enviem dois cookies com o mesmo nome no cabeçalho `Cookie`.
pub fn nome_cookie_sessao_embutido_isolado(slug: &str) -> String {
    format!("__Host-app_emb_{slug}")
}

/// Nome do cookie de sessão na hospedagem por caminho: `__Secure-app_<slug>` ou
/// `__Secure-pub_<slug>`. Todos os nomes dividem um host só; o `Path=/<slug>/` é que separa.
pub fn nome_cookie_sessao_caminho(publicado: bool, slug: &str) -> String {
    if publicado {
        format!("__Secure-pub_{slug}")
    } else {
        format!("__Secure-app_{slug}")
    }
}

/// Nome do cookie de sessão CHIPS (embutido em iframe) na hospedagem por caminho:
/// `__Secure-app_emb_<slug>`. Separado de `__Secure-app_<slug>` (aba própria, sem `Partitioned`)
/// porque em domínios same-site (ex.: portal + `app.<dominio>`) o navegador armazena cookies
/// particionados e não particionados em compartimentos separados e envia ambos quando têm o mesmo nome.
pub fn nome_cookie_sessao_embutido_caminho(slug: &str) -> String {
    format!("__Secure-app_emb_{slug}")
}

/// `Set-Cookie` de limpeza (`Max-Age=0`) para expirar o antigo cookie particionado emitido sob o
/// mesmo nome da sessão de aba própria (`__Secure-app_<slug>` / `__Host-app_<slug>`), sem tocar
/// no cookie não particionado da aba própria.
pub fn formatar_limpeza_cookie_embutido_legado(
    por_caminho: bool,
    slug: &str,
) -> Result<String, ErroC4> {
    if !validar_slug_com_max(slug, 32) {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
            "Slug inválido para limpeza de cookie embutido legado.",
        )
        .com_regra("C4-04.4"));
    }
    if por_caminho {
        Ok(format!(
            "{}=; HttpOnly; Secure; SameSite=None; Partitioned; Path=/{slug}/; Max-Age=0",
            nome_cookie_sessao_caminho(false, slug)
        ))
    } else {
        Ok(format!(
            "__Host-app_{slug}=; HttpOnly; Secure; SameSite=None; Partitioned; Path=/; Max-Age=0"
        ))
    }
}

/// `Set-Cookie` da sessão na hospedagem por caminho: `__Secure-{app,pub}_<slug>`,
/// `HttpOnly; Secure; SameSite=Lax; Path=/<slug>/` (ou `__Secure-app_emb_<slug>` com
/// `SameSite=None; Partitioned; Path=/<slug>/` para app embutido no palco do portal), sem `Domain`.
/// Prévia isolada não existe nesse modo.
pub fn formatar_set_cookie_sessao_caminho(
    alvo: &AlvoCookieSessao,
    sid: &str,
) -> Result<String, ErroC4> {
    if !valor_cookie_seguro(sid) {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            "Identificador de sessão inválido para Set-Cookie.",
        )
        .com_regra("C4-04.4"));
    }
    let slug_invalido = || {
        ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
            "Slug inválido para cookie de sessão por caminho.",
        )
        .com_regra("C4-04.4")
    };
    match alvo {
        AlvoCookieSessao::AppTopo { slug } => {
            if !validar_slug_com_max(slug, 32) {
                return Err(slug_invalido());
            }
            Ok(format!(
                "{}={sid}; HttpOnly; Secure; SameSite=Lax; Path=/{slug}/",
                nome_cookie_sessao_caminho(false, slug)
            ))
        }
        AlvoCookieSessao::AppEmbutido { slug } => {
            if !validar_slug_com_max(slug, 32) {
                return Err(slug_invalido());
            }
            Ok(format!(
                "{}={sid}; HttpOnly; Secure; SameSite=None; Partitioned; Path=/{slug}/",
                nome_cookie_sessao_embutido_caminho(slug)
            ))
        }
        AlvoCookieSessao::Publicado { slug, max_age_s } => {
            if !validar_slug_com_max(slug, 41) {
                return Err(slug_invalido());
            }
            let nome = nome_cookie_sessao_caminho(true, slug);
            match max_age_s {
                Some(age) if *age == 0 || *age > MAX_AGE_COOKIE_PUBLICADO_S => {
                    Err(ErroC4::entrada_invalida(
                        ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
                        "Max-Age de publicado excede 14 dias.",
                    )
                    .com_regra("C4-04.4"))
                }
                Some(age) => Ok(format!(
                    "{nome}={sid}; HttpOnly; Secure; SameSite=Lax; Path=/{slug}/; Max-Age={age}"
                )),
                None => Ok(format!(
                    "{nome}={sid}; HttpOnly; Secure; SameSite=Lax; Path=/{slug}/"
                )),
            }
        }
        AlvoCookieSessao::PreviaIsolada { .. } => Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            "Prévia isolada não existe na hospedagem por caminho.",
        )
        .com_regra("C4-04.4")),
    }
}

// ── C4-05: As 5 Travas Obrigatórias do Proxy ────────────────────────────────────────────────

/// Tipo de host servido pelo proxy nos Domínios 1 e 2 (`C4-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum TipoHostIsolado {
    App,
    Publicado { visibilidade_senha: bool },
    PreviaIsolada,
}

/// Tipo de subcaminho público declarado em `manifesto.rotas_publicas` (`C4-13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoRotaPublicaProxy {
    LeituraPublica,
    Webhook,
}

/// Regra compilada de rota pública usada pelo proxy nas travas `C4-05.1`, `C4-05.3` e `C4-13`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RotaPublicaProxy {
    pub prefixo: String,
    pub metodos: Vec<String>,
    pub tipo: TipoRotaPublicaProxy,
}

/// Decisão do verificador de mutações (`C4-05.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisaoMutacaoProxy {
    PermitidaMetodoSeguro,
    PermitidaMesmaOrigem,
    ExcecaoEntrar,
    ExcecaoPubSenha,
    ExcecaoWebhookSemCredenciais,
}

/// Contexto de requisição para o verificador de mutações (`C4-05.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ContextoMutacaoProxy {
    pub metodo: String,
    pub caminho: String,
    pub origem_propria_host: String,
    pub origin: Option<String>,
    pub sec_fetch_site: Option<String>,
    pub tipo_host: TipoHostIsolado,
    #[serde(default)]
    pub rotas_publicas: Vec<RotaPublicaProxy>,
}

/// Verifica se `caminho` casa com `prefixo` respeitando fronteira de segmento `/` e rejeitando
/// travessias, parâmetros de caminho e segmentos de ponto (`.`, `..`, `//`, `\`, `;`, `%2e`,
/// `%252e`).
pub fn caminho_casa_prefixo(caminho: &str, prefixo: &str) -> bool {
    if !caminho.starts_with('/')
        || !prefixo.starts_with('/')
        || prefixo == "/"
        || prefixo.contains(';')
        || prefixo.contains('%')
        || contem_segmento_ponto(prefixo)
    {
        return false;
    }
    let sem_query = caminho.split('?').next().unwrap_or("");
    let dec1 = decodificar_porcento(sem_query, false);
    let dec2 = decodificar_porcento(&dec1, false);
    for v in [sem_query, dec1.as_str(), dec2.as_str()] {
        if v.contains("..")
            || v.contains("//")
            || v.contains('\\')
            || v.contains(';')
            || tem_controle_c0_c1(v)
            || contem_segmento_ponto(v)
        {
            return false;
        }
    }

    if prefixo.ends_with('/') {
        sem_query.starts_with(prefixo)
    } else if sem_query == prefixo {
        true
    } else if let Some(resto) = sem_query.strip_prefix(prefixo) {
        resto.starts_with('/')
    } else {
        false
    }
}

/// Retorna `true` (fail-closed) para caminhos `OPTIONS` que atinjam `/_nucleo` / `/_nucleo/ponte`
/// (inclusive sem caixa ou percent-codificados) ou que contenham segmentos `.`/`..`, `//`, `\`,
/// `;` ou controles (`B1`).
fn caminho_options_bloqueado_cross_origin(caminho_sem_query: &str) -> bool {
    if !caminho_sem_query.starts_with('/') {
        return true;
    }
    let dec1 = decodificar_porcento(caminho_sem_query, false);
    let dec2 = decodificar_porcento(&dec1, false);
    for v in [caminho_sem_query, dec1.as_str(), dec2.as_str()] {
        if v.contains("..")
            || v.contains("//")
            || v.contains('\\')
            || v.contains(';')
            || tem_controle_c0_c1(v)
            || contem_segmento_ponto(v)
        {
            return true;
        }
        let lower = v.to_ascii_lowercase();
        if lower == "/_nucleo" || lower.starts_with("/_nucleo/") {
            return true;
        }
    }
    false
}

fn eh_mesma_origem_proxy(
    origem_propria_host: &str,
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
) -> bool {
    if let Some(sfs) = sec_fetch_site.map(str::trim).filter(|s| !s.is_empty()) {
        if !sfs.eq_ignore_ascii_case("same-origin") {
            return false;
        }
        // Defesa em profundidade: se Origin também vier, precisa bater exatamente.
        if let Some(orig) = origin.map(str::trim)
            && orig != origem_propria_host
        {
            return false;
        }
        return true;
    }
    match origin.map(str::trim) {
        Some(orig) if !orig.is_empty() && !orig.eq_ignore_ascii_case("null") => {
            orig == origem_propria_host
        }
        _ => false,
    }
}

/// Trava 1 do proxy (`C4-05.1`): verifica mutações fora de `GET`/`HEAD`/`OPTIONS` (e `OPTIONS`
/// cross-origin em `/_nucleo/ponte/*`) com exatamente as 3 exceções previstas no caderno.
pub fn verificar_mutacao_proxy(ctx: &ContextoMutacaoProxy) -> Result<DecisaoMutacaoProxy, ErroC4> {
    let metodo = ctx.metodo.trim().to_ascii_uppercase();
    let caminho_sem_query = ctx.caminho.split('?').next().unwrap_or("");

    // `OPTIONS` cross-origin em `/_nucleo/*` ou caminhos anômalos (`.`, `..`, `//`, `%2e`, `%252e`,
    // `;`) falha fechado com 403 (`C4-06.4`, `C4-21.1`).
    if metodo == "OPTIONS" && caminho_options_bloqueado_cross_origin(caminho_sem_query) {
        if !eh_mesma_origem_proxy(
            &ctx.origem_propria_host,
            ctx.origin.as_deref(),
            ctx.sec_fetch_site.as_deref(),
        ) {
            return Err(ErroC4::proibido(
                ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA,
                "CORS/OPTIONS cross-origin proibido em /_nucleo/* ou caminho anômalo.",
            )
            .com_regra("C4-06.4"));
        }
        return Ok(DecisaoMutacaoProxy::PermitidaMetodoSeguro);
    }

    if matches!(metodo.as_str(), "GET" | "HEAD" | "OPTIONS") {
        return Ok(DecisaoMutacaoProxy::PermitidaMetodoSeguro);
    }

    // Exceção 1: `POST /_nucleo/entrar` (validado em detalhe por `C4-04.3`).
    if metodo == "POST" && caminho_sem_query == "/_nucleo/entrar" {
        return Ok(DecisaoMutacaoProxy::ExcecaoEntrar);
    }

    // Exceção 2: `POST /_nucleo/pub-senha` em publicado `visibilidade == 'senha'`, ainda exigindo
    // `Sec-Fetch-Site: same-origin` ou `Origin` exato do publicado.
    if metodo == "POST"
        && caminho_sem_query == "/_nucleo/pub-senha"
        && matches!(
            ctx.tipo_host,
            TipoHostIsolado::Publicado {
                visibilidade_senha: true
            }
        )
    {
        if eh_mesma_origem_proxy(
            &ctx.origem_propria_host,
            ctx.origin.as_deref(),
            ctx.sec_fetch_site.as_deref(),
        ) {
            return Ok(DecisaoMutacaoProxy::ExcecaoPubSenha);
        }
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA,
            "POST /_nucleo/pub-senha exige mesma origem do publicado.",
        )
        .com_regra("C4-05.1"));
    }

    // Exceção 3: subcaminho casado em `rotas_publicas` do tipo `webhook` (somente em App).
    if matches!(ctx.tipo_host, TipoHostIsolado::App) {
        for rota in &ctx.rotas_publicas {
            if rota.tipo == TipoRotaPublicaProxy::Webhook
                && caminho_casa_prefixo(caminho_sem_query, &rota.prefixo)
                && rota.metodos.iter().any(|m| m.eq_ignore_ascii_case(&metodo))
            {
                return Ok(DecisaoMutacaoProxy::ExcecaoWebhookSemCredenciais);
            }
        }
    }

    // Regra geral: mutação exige `Sec-Fetch-Site: same-origin` (ou `Origin` exato quando ausente).
    if eh_mesma_origem_proxy(
        &ctx.origem_propria_host,
        ctx.origin.as_deref(),
        ctx.sec_fetch_site.as_deref(),
    ) {
        return Ok(DecisaoMutacaoProxy::PermitidaMesmaOrigem);
    }

    Err(ErroC4::proibido(
        ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA,
        "Mutação bloqueada pelas travas contra host irmão/cross-site (C4-05.1).",
    )
    .com_regra("C4-05.1"))
}

/// Trava 2 do proxy (`C4-05.2`, `C4-14`): valida upgrade WebSocket em host de app.
pub fn verificar_upgrade_websocket(
    websocket_habilitado: bool,
    origem_propria_host: &str,
    origin: Option<&str>,
    sessao_valida: bool,
    query: Option<&str>,
) -> Result<(), ErroC4> {
    if !websocket_habilitado {
        return Err(ErroC4::proibido(
            ERRO_APP_WEBSOCKET_DESABILITADO,
            "WebSocket não habilitado para este app.",
        )
        .com_regra("C4-05.2"));
    }
    if let Some(q) = query
        && contem_parametro_proibido_query(q)
    {
        return Err(ErroC4::nao_autenticado(
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            "Credencial ou bilhete em query string de WebSocket é proibido.",
        )
        .com_regra("C4-14.2"));
    }
    let origem_ok = origin
        .map(str::trim)
        .is_some_and(|o| o == origem_propria_host && !o.eq_ignore_ascii_case("null"));
    if !origem_ok {
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA,
            "Handshake WebSocket exige Origin estritamente igual à origem do app.",
        )
        .com_regra("C4-05.2"));
    }
    if !sessao_valida {
        return Err(ErroC4::nao_autenticado(
            ERRO_HOSPEDAGEM_BILHETE_INVALIDO,
            "Sessão __Host-app_<slug> válida é obrigatória para WebSocket.",
        )
        .com_regra("C4-14.2"));
    }
    Ok(())
}

/// Entrada da avaliação de precedência `rotas_publicas` vs palco/cartão e modo de erro `401`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ContextoMolduraEErro401 {
    pub tipo_host: TipoHostIsolado,
    pub metodo: String,
    pub caminho: String,
    pub origem_portal: String,
    pub palco_liberado: bool,
    #[serde(default)]
    pub cartoes_prefixos: Vec<String>,
    #[serde(default)]
    pub rotas_publicas: Vec<RotaPublicaProxy>,
    pub sec_fetch_dest: Option<String>,
    pub sec_fetch_mode: Option<String>,
}

/// Decisão combinada da Trava 3 (`C4-05.3`) e do escopo da página de erro `401` (`C4-06.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PoliticaMolduraEErro401 {
    pub em_rota_publica: bool,
    pub frame_ancestors: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_frame_options: Option<String>,
    pub permite_pagina_erro_401: bool,
    pub remover_todos_cookies_e_identidade: bool,
}

/// Trava 3 (`C4-05.3`) + modo de erro `401` (`C4-06.3`) com precedência absoluta de
/// `rotas_publicas` sobre `palco_liberado` e `cartoes_prefixos`.
pub fn avaliar_politica_moldura_e_erro401(
    ctx: &ContextoMolduraEErro401,
) -> PoliticaMolduraEErro401 {
    let caminho_sem_query = ctx.caminho.split('?').next().unwrap_or("");

    // Precedência absoluta: `rotas_publicas` sobrepõe sempre palco e cartões (`C4-05.3`, `C4-13.1`).
    if matches!(ctx.tipo_host, TipoHostIsolado::App)
        && ctx
            .rotas_publicas
            .iter()
            .any(|r| caminho_casa_prefixo(caminho_sem_query, &r.prefixo))
    {
        return PoliticaMolduraEErro401 {
            em_rota_publica: true,
            frame_ancestors: "'none'".to_owned(),
            x_frame_options: Some("DENY".to_owned()),
            permite_pagina_erro_401: false,
            remover_todos_cookies_e_identidade: true,
        };
    }

    let em_cartao = matches!(ctx.tipo_host, TipoHostIsolado::App)
        && ctx
            .cartoes_prefixos
            .iter()
            .any(|p| caminho_casa_prefixo(caminho_sem_query, p));
    let moldura_portal =
        matches!(ctx.tipo_host, TipoHostIsolado::App) && (ctx.palco_liberado || em_cartao);

    if moldura_portal {
        let eh_get_ou_head =
            ctx.metodo.eq_ignore_ascii_case("GET") || ctx.metodo.eq_ignore_ascii_case("HEAD");
        let eh_iframe = ctx
            .sec_fetch_dest
            .as_deref()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("iframe"));
        let eh_navigate = ctx
            .sec_fetch_mode
            .as_deref()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("navigate"));
        let eh_rota_nucleo = caminho_sem_query.eq_ignore_ascii_case("/_nucleo")
            || caminho_sem_query
                .to_ascii_lowercase()
                .starts_with("/_nucleo/");

        return PoliticaMolduraEErro401 {
            em_rota_publica: false,
            frame_ancestors: ctx.origem_portal.clone(),
            x_frame_options: None,
            permite_pagina_erro_401: eh_get_ou_head && eh_iframe && eh_navigate && !eh_rota_nucleo,
            remover_todos_cookies_e_identidade: false,
        };
    }

    PoliticaMolduraEErro401 {
        em_rota_publica: false,
        frame_ancestors: "'none'".to_owned(),
        x_frame_options: Some("DENY".to_owned()),
        permite_pagina_erro_401: false,
        remover_todos_cookies_e_identidade: false,
    }
}

/// Retorna `true` para cookies reservados de sessão do núcleo (`C4-04.4`, `C4-05.5`, `C4-11.1`,
/// `C5-13.3`) que jamais podem ser repassados ao upstream nem redefinidos pelo upstream.
pub(crate) fn eh_cookie_reservado_nucleo(nome_lower: &str) -> bool {
    nome_lower.starts_with("__host-app_")
        || nome_lower.starts_with("__host-pub_")
        || nome_lower.starts_with("__host-previa_")
        || nome_lower == "__host-motor_web"
        || nome_lower.starts_with("__secure-app_")
        || nome_lower.starts_with("__secure-pub_")
        || nome_lower == "__secure-motor_midia"
}

/// Trava 5 — entrada (`C4-05.5`, `C4-11.1`, `TC4-04`):
/// - quando `remover_todos == true` (`rotas_publicas` ou mídia pública com embed), remove `100%`;
/// - remove sempre cookies reservados do núcleo (`__Host-app_*`, `__Host-pub_*`,
///   `__Host-previa_*`, `__Host-motor_web`, `__Secure-motor_midia`);
/// - preserva demais cookies `__Host-*` próprios do app (ex.: `__Host-csrf`), pois são
///   host-locked pelo navegador e não podem ser plantados por host irmão;
/// - para cookies **sem** prefixo `__Host-` (inclusive `__Secure-*`), preserva somente se o nome
///   constar explicitamente em `cookies_proprios`.
pub fn filtrar_cookies_entrada(
    cookie_header: Option<&str>,
    cookies_proprios: &[String],
    remover_todos: bool,
) -> Option<String> {
    if remover_todos {
        return None;
    }
    let header = cookie_header?;
    let mut mantidos = Vec::new();
    for parte in header.split(';') {
        let par = parte.trim();
        if par.is_empty() {
            continue;
        }
        let Some((nome_cru, _valor)) = par.split_once('=') else {
            continue;
        };
        let nome = nome_cru.trim();
        if nome.is_empty() {
            continue;
        }
        let nome_lower = nome.to_ascii_lowercase();
        if eh_cookie_reservado_nucleo(&nome_lower) {
            continue;
        }
        if nome_lower.starts_with("__host-") || cookies_proprios.iter().any(|c| c == nome) {
            mantidos.push(par);
        }
    }
    if mantidos.is_empty() {
        None
    } else {
        Some(mantidos.join("; "))
    }
}

/// Trava 5 — saída (`C4-05.5`): filtra cabeçalhos `Set-Cookie` devolvidos pelo upstream,
/// removendo qualquer diretiva contendo atributo `Domain=` ou tentando redefinir cookies
/// reservados do núcleo (`__Host-app_*`, `__Host-pub_*`, `__Host-previa_*`, `__Host-motor_web`).
pub fn filtrar_set_cookies_saida(set_cookies: &[String]) -> Vec<String> {
    let mut seguros = Vec::new();
    for valor in set_cookies {
        if tem_controle_c0_c1(valor) {
            continue;
        }
        let mut partes = valor.split(';');
        let Some(primeira) = partes.next() else {
            continue;
        };
        let Some((nome_cru, _)) = primeira.split_once('=') else {
            continue;
        };
        let nome_lower = nome_cru.trim().to_ascii_lowercase();
        if nome_lower.is_empty() || eh_cookie_reservado_nucleo(&nome_lower) {
            continue;
        }

        let tem_domain = partes.any(|attr| {
            let chave = attr.split('=').next().unwrap_or("").trim();
            chave.eq_ignore_ascii_case("domain")
        });
        if tem_domain {
            continue;
        }

        seguros.push(valor.clone());
    }
    seguros
}

// ── C4-06.4: Tabela fechada de Content-Security-Policy e cabeçalhos (`CM-21`) ───────────────

/// Classes fechadas de rota previstas na tabela `C4-06.4` (`CM-21` + `C5-15.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "classe", rename_all = "snake_case")]
pub enum ClasseRotaCsp {
    LancadorApp {
        host_app_exato: String,
        csp_web_base: String,
    },
    LancadorPublicado {
        host_publicado_exato: String,
        csp_web_base: String,
    },
    LancadorPreviaIsolada {
        host_previa_exato: String,
        csp_web_base: String,
    },
    TrocaEntrar,
    PaginaEmbutir {
        hash_script_sha256: String,
        origem_portal: String,
    },
    PaginaErro401 {
        hash_script_sha256: String,
        origem_portal: String,
    },
    PonteApp,
    AtivosPonte,
    PubSenha {
        hash_style_sha256: String,
    },
    PreviaEstado,
    RespostaNormal {
        #[serde(default)]
        permitir_frame_portal: Option<String>,
        em_rota_publica: bool,
        corp_cross_origin: bool,
        coop_popups: bool,
        #[serde(default)]
        cache_control_seguro_upstream: Option<String>,
    },
}

/// Conjunto normativo de cabeçalhos de resposta gerado pela tabela `C4-06.4`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CabecalhosRespostaSegura {
    pub cabecalhos: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_forcado: Option<u16>,
    pub proibir_www_authenticate: bool,
    pub proibir_cors: bool,
    pub remover_x_frame_options: bool,
}

impl CabecalhosRespostaSegura {
    pub fn obter(&self, nome: &str) -> Option<&str> {
        self.cabecalhos.get(nome).map(String::as_str)
    }
}

fn validar_valor_diretiva_csp(valor: &str, campo: &str) -> Result<(), ErroC4> {
    if valor.is_empty()
        || tem_controle_c0_c1(valor)
        || valor.contains(';')
        || valor.contains(',')
        || valor.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
            format!("Valor inválido para diretiva CSP em \"{campo}\"."),
        )
        .com_regra("C4-06.4"));
    }
    Ok(())
}

fn substituir_form_action_csp(csp_base: &str, destino_https: &str) -> Result<String, ErroC4> {
    if tem_controle_c0_c1(csp_base) {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_DOMINIO_INVALIDO,
            "CSP base contém caracteres de controle.",
        )
        .com_regra("C4-06.4"));
    }
    let mut diretivas: Vec<String> = Vec::new();
    let mut substituiu = false;
    for parte in csp_base.split(';') {
        let trimmed = parte.trim();
        if trimmed.is_empty() {
            continue;
        }
        let nome = trimmed.split_whitespace().next().unwrap_or("");
        if nome.eq_ignore_ascii_case("form-action") {
            diretivas.push(format!("form-action {destino_https}"));
            substituiu = true;
        } else {
            diretivas.push(trimmed.to_owned());
        }
    }
    if !substituiu {
        diretivas.push(format!("form-action {destino_https}"));
    }
    Ok(diretivas.join("; "))
}

fn gerar_cabecalhos_lancador(
    host_exato: &str,
    csp_web_base: &str,
) -> Result<CabecalhosRespostaSegura, ErroC4> {
    let host_norm = validar_fqdn_ascii(host_exato)?;
    let destino = format!("https://{host_norm}");
    let csp = substituir_form_action_csp(csp_web_base, &destino)?;
    let mut map = BTreeMap::new();
    map.insert("Content-Security-Policy".to_owned(), csp);
    map.insert("Referrer-Policy".to_owned(), "strict-origin".to_owned());
    map.insert("Cache-Control".to_owned(), "no-store".to_owned());
    map.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());
    Ok(CabecalhosRespostaSegura {
        cabecalhos: map,
        status_forcado: None,
        proibir_www_authenticate: false,
        proibir_cors: true,
        remover_x_frame_options: false,
    })
}

/// Gera os cabeçalhos obrigatórios e a `Content-Security-Policy` fechada da tabela `C4-06.4` (`CM-21`).
pub fn gerar_cabecalhos_seguros(
    classe: &ClasseRotaCsp,
) -> Result<CabecalhosRespostaSegura, ErroC4> {
    match classe {
        ClasseRotaCsp::LancadorApp {
            host_app_exato,
            csp_web_base,
        } => gerar_cabecalhos_lancador(host_app_exato, csp_web_base),
        ClasseRotaCsp::LancadorPublicado {
            host_publicado_exato,
            csp_web_base,
        } => gerar_cabecalhos_lancador(host_publicado_exato, csp_web_base),
        ClasseRotaCsp::LancadorPreviaIsolada {
            host_previa_exato,
            csp_web_base,
        } => gerar_cabecalhos_lancador(host_previa_exato, csp_web_base),
        ClasseRotaCsp::TrocaEntrar => {
            let mut map = BTreeMap::new();
            map.insert(
                "Content-Security-Policy".to_owned(),
                "default-src 'none'; frame-ancestors 'none'".to_owned(),
            );
            map.insert("Cache-Control".to_owned(), "no-store".to_owned());
            map.insert("Referrer-Policy".to_owned(), "no-referrer".to_owned());
            map.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());
            map.insert("X-Frame-Options".to_owned(), "DENY".to_owned());
            Ok(CabecalhosRespostaSegura {
                cabecalhos: map,
                status_forcado: None,
                proibir_www_authenticate: false,
                proibir_cors: true,
                remover_x_frame_options: false,
            })
        }
        ClasseRotaCsp::PaginaEmbutir {
            hash_script_sha256,
            origem_portal,
        } => {
            validar_valor_diretiva_csp(hash_script_sha256, "hash_script_sha256")?;
            validar_valor_diretiva_csp(origem_portal, "origem_portal")?;
            let mut map = BTreeMap::new();
            map.insert(
                "Content-Security-Policy".to_owned(),
                format!(
                    "default-src 'none'; script-src 'sha256-{hash_script_sha256}'; form-action 'self'; base-uri 'none'; frame-ancestors {origem_portal}"
                ),
            );
            map.insert("Cache-Control".to_owned(), "no-store".to_owned());
            map.insert("Referrer-Policy".to_owned(), "same-origin".to_owned());
            map.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());
            Ok(CabecalhosRespostaSegura {
                cabecalhos: map,
                status_forcado: None,
                proibir_www_authenticate: false,
                proibir_cors: true,
                remover_x_frame_options: true,
            })
        }
        ClasseRotaCsp::PaginaErro401 {
            hash_script_sha256,
            origem_portal,
        } => {
            validar_valor_diretiva_csp(hash_script_sha256, "hash_script_sha256")?;
            validar_valor_diretiva_csp(origem_portal, "origem_portal")?;
            let mut map = BTreeMap::new();
            map.insert(
                "Content-Security-Policy".to_owned(),
                format!(
                    "default-src 'none'; script-src 'sha256-{hash_script_sha256}'; form-action 'none'; base-uri 'none'; frame-ancestors {origem_portal}"
                ),
            );
            map.insert("Cache-Control".to_owned(), "no-store".to_owned());
            map.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());
            map.insert("Referrer-Policy".to_owned(), "no-referrer".to_owned());
            Ok(CabecalhosRespostaSegura {
                cabecalhos: map,
                status_forcado: Some(401),
                proibir_www_authenticate: true,
                proibir_cors: true,
                remover_x_frame_options: true,
            })
        }
        ClasseRotaCsp::PonteApp => {
            let mut map = BTreeMap::new();
            map.insert(
                "Content-Security-Policy".to_owned(),
                "default-src 'none'; frame-ancestors 'none'".to_owned(),
            );
            map.insert("Cache-Control".to_owned(), "no-store".to_owned());
            map.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());
            map.insert("X-Frame-Options".to_owned(), "DENY".to_owned());
            Ok(CabecalhosRespostaSegura {
                cabecalhos: map,
                status_forcado: None,
                proibir_www_authenticate: false,
                proibir_cors: true,
                remover_x_frame_options: false,
            })
        }
        ClasseRotaCsp::AtivosPonte => {
            let mut map = BTreeMap::new();
            map.insert(
                "Content-Security-Policy".to_owned(),
                "default-src 'none'; frame-ancestors 'none'".to_owned(),
            );
            map.insert(
                "Cross-Origin-Resource-Policy".to_owned(),
                "same-origin".to_owned(),
            );
            map.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());
            map.insert("X-Frame-Options".to_owned(), "DENY".to_owned());
            Ok(CabecalhosRespostaSegura {
                cabecalhos: map,
                status_forcado: None,
                proibir_www_authenticate: false,
                proibir_cors: true,
                remover_x_frame_options: false,
            })
        }
        ClasseRotaCsp::PubSenha { hash_style_sha256 } => {
            validar_valor_diretiva_csp(hash_style_sha256, "hash_style_sha256")?;
            let mut map = BTreeMap::new();
            map.insert(
                "Content-Security-Policy".to_owned(),
                format!(
                    "default-src 'none'; style-src 'sha256-{hash_style_sha256}'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
                ),
            );
            map.insert("X-Frame-Options".to_owned(), "DENY".to_owned());
            map.insert("Cache-Control".to_owned(), "no-store".to_owned());
            map.insert("Referrer-Policy".to_owned(), "same-origin".to_owned());
            map.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());
            Ok(CabecalhosRespostaSegura {
                cabecalhos: map,
                status_forcado: None,
                proibir_www_authenticate: false,
                proibir_cors: true,
                remover_x_frame_options: false,
            })
        }
        ClasseRotaCsp::PreviaEstado => {
            let mut map = BTreeMap::new();
            map.insert(
                "Content-Security-Policy".to_owned(),
                "default-src 'none'; frame-ancestors 'none'".to_owned(),
            );
            map.insert("Cache-Control".to_owned(), "no-store".to_owned());
            map.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());
            map.insert("X-Frame-Options".to_owned(), "DENY".to_owned());
            Ok(CabecalhosRespostaSegura {
                cabecalhos: map,
                status_forcado: None,
                proibir_www_authenticate: false,
                proibir_cors: true,
                remover_x_frame_options: false,
            })
        }
        ClasseRotaCsp::RespostaNormal {
            permitir_frame_portal,
            em_rota_publica,
            corp_cross_origin,
            coop_popups,
            cache_control_seguro_upstream,
        } => {
            let mut map = BTreeMap::new();
            let remover_xfo = if *em_rota_publica {
                map.insert(
                    "Content-Security-Policy".to_owned(),
                    "frame-ancestors 'none'".to_owned(),
                );
                map.insert("X-Frame-Options".to_owned(), "DENY".to_owned());
                false
            } else if let Some(portal) = permitir_frame_portal {
                validar_valor_diretiva_csp(portal, "permitir_frame_portal")?;
                map.insert(
                    "Content-Security-Policy".to_owned(),
                    format!("frame-ancestors {portal}"),
                );
                true
            } else {
                map.insert(
                    "Content-Security-Policy".to_owned(),
                    "frame-ancestors 'none'".to_owned(),
                );
                map.insert("X-Frame-Options".to_owned(), "DENY".to_owned());
                false
            };

            let corp = if *corp_cross_origin {
                "cross-origin"
            } else {
                "same-origin"
            };
            let coop = if *coop_popups {
                "same-origin-allow-popups"
            } else {
                "same-origin"
            };
            map.insert("Cross-Origin-Resource-Policy".to_owned(), corp.to_owned());
            map.insert("Cross-Origin-Opener-Policy".to_owned(), coop.to_owned());
            map.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());

            let cache = match cache_control_seguro_upstream.as_deref().map(str::trim) {
                Some(cc) if !cc.is_empty() && !tem_controle_c0_c1(cc) => cc.to_owned(),
                _ => "no-store".to_owned(),
            };
            map.insert("Cache-Control".to_owned(), cache);

            Ok(CabecalhosRespostaSegura {
                cabecalhos: map,
                status_forcado: None,
                proibir_www_authenticate: false,
                proibir_cors: false,
                remover_x_frame_options: remover_xfo,
            })
        }
    }
}
