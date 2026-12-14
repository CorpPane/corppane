#![forbid(unsafe_code)]

//! Validação estrutural de URLs (`W-2` / `M-13`), lançador de uso único `/apps/{slug}/abrir`
//! (`D-8.2` / `CM-19.2` / `R1-DSK-09`) e interceptação estrita de `/conversas/nova#rascunho=<id>`
//! (`D-8.3` / `CM-22.4` / `R1-DSK-09`).
//!
//! Todas as decisões de navegação usam exclusivamente parser estruturado `url::Url` + IDNA
//! e inspeção estrutural da autoridade, com **zero** `starts_with`/`hasPrefix` sobre URLs.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use nucleo_fundacao::ssrf::host_interno;
use nucleo_subir::c4::SegredoTexto;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::{Host, Url};

use crate::desktop_core::{
    ErroDesktop, codificar_base64_padrao, eh_id_opaco_128bits, tem_controle_c0_c1,
};

/// Cabeçalho obrigatório do lançador e da página local de envio automático (`CM-19.2`, `D-8.2`).
pub const REFERRER_POLICY_LANCADOR: &str = "strict-origin";

const SCRIPT_ENVIO_AUTOMATICO: &str = "document.forms[0].submit();";

/// Motivo estruturado de bloqueio de uma URL pela guarda `W-2` / `M-13`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoBloqueioUrl {
    SintaxeInvalida,
    EsquemaProibido,
    MaiusculaEmEsquemaOuHost,
    UserinfoProibido,
    PercentEncodingNoHost,
    PortaInvalidaOuVazia,
    HomografoOuIdnSuspeito,
    HostInternoOuLocalBloqueado,
    HostNaoAutorizado,
    OrigemPortalBloqueadaNaFilha,
    TraversalOuEncodingNoCaminho,
    ControleOuEspacoProibido,
}

/// Política de hosts confiáveis do App Desktop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoliticaUrlDesktop {
    pub host_portal: String,
    pub porta_portal: Option<u16>,
    pub dominio_apps: String,
}

impl PoliticaUrlDesktop {
    pub fn nova(
        host_portal: impl Into<String>,
        porta_portal: Option<u16>,
        dominio_apps: impl Into<String>,
    ) -> Result<Self, ErroDesktop> {
        let hp = host_portal.into();
        let da = dominio_apps.into();
        if !eh_host_dns_canonico(&hp) || !eh_host_dns_canonico(&da) {
            return Err(ErroDesktop::entrada_invalida(
                "url.politica_invalida",
                "Hosts da política Desktop devem ser nomes DNS ASCII minúsculos canônicos.",
            )
            .com_regra("W-2"));
        }
        Ok(Self {
            host_portal: hp,
            porta_portal,
            dominio_apps: da,
        })
    }

    pub fn host_app(&self, slug: &str) -> Result<String, ErroDesktop> {
        if !eh_slug_app_valido(slug) {
            return Err(ErroDesktop::entrada_invalida(
                "url.slug_app_invalido",
                "Slug de aplicativo inválido.",
            )
            .com_regra("D-8.2"));
        }
        Ok(format!("{slug}.{}", self.dominio_apps))
    }

    pub fn origem_portal(&self) -> String {
        match self.porta_portal {
            None | Some(443) => format!("https://{}", self.host_portal),
            Some(p) => format!("https://{}:{p}", self.host_portal),
        }
    }
}

/// URL já validada estruturalmente por `W-2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlSeguraValidada {
    pub host: String,
    pub porta: Option<u16>,
    pub caminho: String,
    pub query: Option<String>,
    pub fragmento: Option<String>,
    pub url_canonica: String,
}

/// Decisão de navegação retornada para `on_navigation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisaoNavegacao {
    Permitir(UrlSeguraValidada),
    Bloquear(MotivoBloqueioUrl),
}

/// Resultado de `on_new_window` numa webview filha (`D-8.3`, `R1-DSK-09`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisaoJanelaNovaFilha {
    /// Interceptação estrita de `https://<portal>/conversas/nova#rascunho=<id>` extraindo só `id`.
    AbrirRascunhoNoPrincipal(RascunhoInterceptado),
    /// Outro link externo válido segundo `W-2` (nunca abre a origem do portal na filha).
    AbrirNoNavegadorExterno(UrlSeguraValidada),
    /// Vetor bloqueado pela `W-2` ou origem do portal fora da rota de rascunho.
    Bloquear(MotivoBloqueioUrl),
}

/// Somente o identificador do rascunho extraído com segurança (`D-8.3`, `CM-22.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RascunhoInterceptado {
    pub id: String,
}

fn eh_slug_app_valido(slug: &str) -> bool {
    let b = slug.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn eh_host_dns_canonico(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return false;
    }
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        return false;
    }
    let mut qtd_rotulos = 0usize;
    for rotulo in host.split('.') {
        qtd_rotulos = qtd_rotulos.saturating_add(1);
        let b = rotulo.as_bytes();
        if b.is_empty()
            || b.len() > 63
            || b.first() == Some(&b'-')
            || b.last() == Some(&b'-')
            || !b
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return false;
        }
    }
    // Exige pelo menos 2 rótulos (FQDN) para recusar hosts internos de rótulo único (ex.: https://intranet/).
    qtd_rotulos >= 2
}

fn eh_rotulo_punycode(rotulo: &str) -> bool {
    matches!(rotulo.as_bytes().get(..4), Some(b"xn--"))
}

fn eh_host_local_ou_interno_bloqueado(host: &str) -> bool {
    if host == "localhost"
        || host == "tauri.localhost"
        || host == "ipc.localhost"
        || host == "127.0.0.1"
        || host == "0.0.0.0"
        || host.rsplit('.').next() == Some("localhost")
        || host_interno(host)
    {
        return true;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    false
}

fn caminho_tem_traversal_ou_encoding_proibido(caminho_bruto: &str) -> bool {
    if caminho_bruto.contains('\\') {
        return true;
    }
    if caminho_bruto
        .split('/')
        .any(|seg| seg == "." || seg == "..")
    {
        return true;
    }
    let lower = caminho_bruto.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00")
}

/// Validação estrutural completa `W-2` / `M-13` sobre `url::Url` + IDNA.
///
/// Bloqueia explicitamente todos os 13 vetores maliciosos (`<host>.evil`, `<host>@evil`, `%2e`,
/// maiúsculas em esquema/host, porta `:444` ou vazia `:`, `http://`, `javascript:`, `data:`,
/// `blob:`, `file:`, `intent://`, esquemas próprios, homógrafo IDN) e hosts locais/Tauri
/// (`tauri.localhost`, `ipc.localhost`, `sub.localhost`, `127.0.0.1`, `*.localhost`).
pub fn validar_url_estrita_w2(
    url_bruta: &str,
    host_esperado: Option<&str>,
    porta_esperada: Option<u16>,
) -> Result<UrlSeguraValidada, MotivoBloqueioUrl> {
    if url_bruta.is_empty()
        || url_bruta.len() > 8192
        || tem_controle_c0_c1(url_bruta)
        || url_bruta.chars().any(char::is_whitespace)
    {
        return Err(MotivoBloqueioUrl::ControleOuEspacoProibido);
    }

    // 1. Separação estrutural de esquema e autoridade na entrada bruta (zero starts_with).
    let Some((esquema_bruto, apos_sep)) = url_bruta.split_once("://") else {
        return Err(MotivoBloqueioUrl::EsquemaProibido);
    };

    if esquema_bruto.bytes().any(|b| b.is_ascii_uppercase()) {
        if esquema_bruto.eq_ignore_ascii_case("https") {
            return Err(MotivoBloqueioUrl::MaiusculaEmEsquemaOuHost);
        }
        return Err(MotivoBloqueioUrl::EsquemaProibido);
    }

    if esquema_bruto != "https" {
        return Err(MotivoBloqueioUrl::EsquemaProibido);
    }

    let autoridade_bruta = apos_sep.split(['/', '?', '#']).next().unwrap_or("");
    if autoridade_bruta.is_empty() {
        return Err(MotivoBloqueioUrl::SintaxeInvalida);
    }
    if autoridade_bruta.contains('@') {
        return Err(MotivoBloqueioUrl::UserinfoProibido);
    }
    if autoridade_bruta.contains('%') {
        return Err(MotivoBloqueioUrl::PercentEncodingNoHost);
    }
    if autoridade_bruta.contains('\\') {
        return Err(MotivoBloqueioUrl::SintaxeInvalida);
    }
    if !autoridade_bruta.is_ascii() {
        return Err(MotivoBloqueioUrl::HomografoOuIdnSuspeito);
    }
    if autoridade_bruta.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(MotivoBloqueioUrl::MaiusculaEmEsquemaOuHost);
    }
    if autoridade_bruta.contains('[') || autoridade_bruta.contains(']') {
        return Err(MotivoBloqueioUrl::HostInternoOuLocalBloqueado);
    }

    let (host_bruto, porta_bruta_opt) = match autoridade_bruta.split_once(':') {
        Some((h, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(MotivoBloqueioUrl::PortaInvalidaOuVazia);
            }
            let porta_num = p
                .parse::<u16>()
                .map_err(|_| MotivoBloqueioUrl::PortaInvalidaOuVazia)?;
            if porta_num == 0 {
                return Err(MotivoBloqueioUrl::PortaInvalidaOuVazia);
            }
            (h, Some(porta_num))
        }
        None => (autoridade_bruta, None),
    };

    if host_bruto.is_empty() || host_bruto.split('.').any(eh_rotulo_punycode) {
        return Err(MotivoBloqueioUrl::HomografoOuIdnSuspeito);
    }

    // Conferência de caminho bruto antes da normalização de `url::Url` (pega `%2e` e `..`).
    let resto_pos_aut = &apos_sep[autoridade_bruta.len()..];
    let caminho_bruto = resto_pos_aut.split(['?', '#']).next().unwrap_or("");
    if caminho_tem_traversal_ou_encoding_proibido(caminho_bruto) {
        return Err(MotivoBloqueioUrl::TraversalOuEncodingNoCaminho);
    }

    // 2. Parse canônico RFC 3986 + IDNA sobre `url::Url`.
    let parsed = Url::parse(url_bruta).map_err(|_| MotivoBloqueioUrl::SintaxeInvalida)?;
    if parsed.scheme() != "https" {
        return Err(MotivoBloqueioUrl::EsquemaProibido);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(MotivoBloqueioUrl::UserinfoProibido);
    }

    let host_idna = match parsed.host() {
        Some(Host::Domain(d)) => d.to_string(),
        Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)) => {
            return Err(MotivoBloqueioUrl::HostInternoOuLocalBloqueado);
        }
        None => return Err(MotivoBloqueioUrl::SintaxeInvalida),
    };

    if host_idna != host_bruto {
        return Err(MotivoBloqueioUrl::HomografoOuIdnSuspeito);
    }
    if host_idna.split('.').any(eh_rotulo_punycode) {
        return Err(MotivoBloqueioUrl::HomografoOuIdnSuspeito);
    }
    if !eh_host_dns_canonico(&host_idna) {
        return Err(MotivoBloqueioUrl::SintaxeInvalida);
    }
    if eh_host_local_ou_interno_bloqueado(&host_idna) {
        return Err(MotivoBloqueioUrl::HostInternoOuLocalBloqueado);
    }

    // 3. Conferência estrita de porta contra a política esperada.
    match (porta_esperada, porta_bruta_opt, parsed.port()) {
        (None, None, None) => {}
        (Some(esp), Some(bruta), Some(p)) if esp == bruta && esp == p => {}
        (Some(443), None, None) => {}
        (Some(443), Some(443), None) => {}
        _ => return Err(MotivoBloqueioUrl::PortaInvalidaOuVazia),
    }

    // 4. Conferência de caminho pós-parse.
    if caminho_tem_traversal_ou_encoding_proibido(parsed.path()) {
        return Err(MotivoBloqueioUrl::TraversalOuEncodingNoCaminho);
    }

    // 5. Comparação exata de host quando há destino fechado (portal ou app).
    if let Some(esperado) = host_esperado
        && host_idna != esperado
    {
        return Err(MotivoBloqueioUrl::HostNaoAutorizado);
    }

    Ok(UrlSeguraValidada {
        host: host_idna,
        porta: parsed.port().or(porta_bruta_opt),
        caminho: parsed.path().to_string(),
        query: parsed.query().map(str::to_owned),
        fragmento: parsed.fragment().map(str::to_owned),
        url_canonica: parsed.as_str().to_string(),
    })
}

/// Validação `on_navigation` da webview `principal` (`D-20`, `M-13`): aceita apenas o host exato
/// do portal sob `W-2`.
pub fn validar_navegacao_principal(
    url_bruta: &str,
    politica: &PoliticaUrlDesktop,
) -> DecisaoNavegacao {
    match validar_url_estrita_w2(
        url_bruta,
        Some(&politica.host_portal),
        politica.porta_portal,
    ) {
        Ok(u) => DecisaoNavegacao::Permitir(u),
        Err(m) => DecisaoNavegacao::Bloquear(m),
    }
}

/// Validação `on_navigation` de webview filha de app hospedado (`D-8.2`, `D-8.3`, `R1-DSK-09`).
///
/// Recusa expressamente `tauri.localhost`, `ipc.localhost`, `*.localhost`, `127.0.0.1`, esquemas
/// internos, todos os 13 vetores `W-2` e a origem do portal (impedindo que o app redirecione a
/// webview filha para `/apps/{outro}/abrir` ou qualquer rota do portal).
pub fn validar_navegacao_filha_app(
    url_bruta: &str,
    politica: &PoliticaUrlDesktop,
    slug_app: &str,
) -> DecisaoNavegacao {
    let Ok(host_app) = politica.host_app(slug_app) else {
        return DecisaoNavegacao::Bloquear(MotivoBloqueioUrl::HostNaoAutorizado);
    };
    match validar_url_estrita_w2(url_bruta, None, None) {
        Ok(u) if u.host == politica.host_portal => {
            DecisaoNavegacao::Bloquear(MotivoBloqueioUrl::OrigemPortalBloqueadaNaFilha)
        }
        Ok(u) if u.host == host_app => DecisaoNavegacao::Permitir(u),
        Ok(_) => DecisaoNavegacao::Bloquear(MotivoBloqueioUrl::HostNaoAutorizado),
        Err(m) => DecisaoNavegacao::Bloquear(m),
    }
}

/// Validação `on_navigation` de webview filha de app combinada ao lançador de uso único (`D-8`,
/// `D-8.2`, `R1-DSK-09`).
///
/// Libera **exclusivamente** a URL canônica exata `lancador.url_lancador()` (sem query nem
/// fragmento, com `lancador.slug() == slug_app`) **enquanto** `lancador.esta_armado() == true`.
/// Assim que o lançador é desarmado no 1º consumo, qualquer navegação para a origem do portal
/// volta a ser bloqueada por `validar_navegacao_filha_app`.
pub fn validar_navegacao_filha_app_com_lancador(
    url_bruta: &str,
    politica: &PoliticaUrlDesktop,
    slug_app: &str,
    lancador: &LancadorUsoUnico,
) -> DecisaoNavegacao {
    if lancador.esta_armado()
        && lancador.slug() == slug_app
        && let Ok(u) = validar_url_estrita_w2(
            url_bruta,
            Some(&politica.host_portal),
            politica.porta_portal,
        )
        && u.query.is_none()
        && u.fragmento.is_none()
        && u.url_canonica == lancador.url_lancador()
    {
        return DecisaoNavegacao::Permitir(u);
    }
    validar_navegacao_filha_app(url_bruta, politica, slug_app)
}

/// Validação `on_navigation` de webview filha para site externo (`D-9`, `R1-DSK-09`).
///
/// Bloqueia todos os 13 vetores `W-2`, hosts locais (`tauri.localhost`, `ipc.localhost`,
/// `sub.localhost`, `127.0.0.1`), esquemas internos e também a origem do portal.
pub fn validar_navegacao_filha_externa(
    url_bruta: &str,
    politica: &PoliticaUrlDesktop,
) -> DecisaoNavegacao {
    match validar_url_estrita_w2(url_bruta, None, None) {
        Ok(u) if u.host == politica.host_portal => {
            DecisaoNavegacao::Bloquear(MotivoBloqueioUrl::OrigemPortalBloqueadaNaFilha)
        }
        Ok(u) => DecisaoNavegacao::Permitir(u),
        Err(m) => DecisaoNavegacao::Bloquear(m),
    }
}

/// Validação de `navegacao.abrirExterno(url)` (`D-20`, `CM-41.2`, `M-13`).
/// Bloqueia todos os 13 vetores `W-2` e hosts locais/Tauri (`tauri.localhost`, `ipc.localhost`,
/// `sub.localhost`, `127.0.0.1`).
pub fn validar_abrir_externo(url_bruta: &str) -> Result<UrlSeguraValidada, MotivoBloqueioUrl> {
    validar_url_estrita_w2(url_bruta, None, None)
}

/// Resposta HTML local gerada para o `POST Exchange` sob a URL exata do lançador (`D-8.2`).
#[derive(Clone, PartialEq, Eq)]
pub struct RespostaLancadorHtml {
    pub status: u16,
    pub cabecalhos: BTreeMap<String, String>,
    pub html: String,
    pub destino_entrar: String,
}

impl fmt::Debug for RespostaLancadorHtml {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RespostaLancadorHtml")
            .field("status", &self.status)
            .field("cabecalhos", &self.cabecalhos)
            .field("destino_entrar", &self.destino_entrar)
            .field("html", &"[REDACTED_POST_EXCHANGE_FORM]")
            .finish()
    }
}

/// Máquina de estado **uso único** (atômica) do lançador `/apps/{slug}/abrir` (`D-8.2`, `CM-19.2`,
/// `R1-DSK-09`).
///
/// Nasce armada no clique do usuário e desarma atomicamente (`compare_exchange`) no 1º consumo.
/// Qualquer tentativa subsequente devolve `403` e impede redirecionamento cruzado entre apps.
pub struct LancadorUsoUnico {
    armado: AtomicBool,
    politica: PoliticaUrlDesktop,
    slug: String,
    url_lancador_esperada: String,
    destino_entrar: String,
    origem_app: String,
    bilhete: SegredoTexto,
    expira_em_s: i64,
}

impl fmt::Debug for LancadorUsoUnico {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LancadorUsoUnico")
            .field("armado", &self.esta_armado())
            .field("slug", &self.slug)
            .field("url_lancador_esperada", &self.url_lancador_esperada)
            .field("destino_entrar", &self.destino_entrar)
            .field("bilhete", &"[REDACTED]")
            .field("expira_em_s", &self.expira_em_s)
            .finish()
    }
}

fn escapar_html_atributo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

impl LancadorUsoUnico {
    /// Arma o lançador de uso único para um app específico após obter o bilhete `POST Exchange`.
    pub fn armar(
        politica: PoliticaUrlDesktop,
        slug: impl Into<String>,
        bilhete: SegredoTexto,
        expira_em_s: i64,
    ) -> Result<Self, ErroDesktop> {
        let slug_str = slug.into();
        let host_app = politica.host_app(&slug_str)?;
        if bilhete.len() < 22 || tem_controle_c0_c1(bilhete.expor()) {
            return Err(ErroDesktop::entrada_invalida(
                "lancador.bilhete_invalido",
                "Bilhete de troca inválido ou curto demais.",
            )
            .com_regra("CM-19.1/D-8.2"));
        }

        let origem_portal = politica.origem_portal();
        let url_lancador_esperada = format!("{origem_portal}/apps/{slug_str}/abrir");
        let origem_app = format!("https://{host_app}");
        let destino_entrar = format!("{origem_app}/_nucleo/entrar");

        Ok(Self {
            armado: AtomicBool::new(true),
            politica,
            slug: slug_str,
            url_lancador_esperada,
            destino_entrar,
            origem_app,
            bilhete,
            expira_em_s,
        })
    }

    pub fn esta_armado(&self) -> bool {
        self.armado.load(Ordering::Acquire)
    }

    pub fn url_lancador(&self) -> &str {
        &self.url_lancador_esperada
    }

    pub fn slug(&self) -> &str {
        &self.slug
    }

    /// Consome atomicamente o lançador ao interceptar a URL exata `/apps/{slug}/abrir`.
    ///
    /// - Rejeita URL diferente da esperada (incluindo `/apps/{outro}/abrir`, query ou fragmento).
    /// - Rejeita se o bilhete estiver vencido (`agora_s > expira_em_s`), desarmando o estado.
    /// - Garante consumo único via `AtomicBool::compare_exchange`: a 2ª chamada sempre falha com `403`.
    /// - Emite `Referrer-Policy: strict-origin` e CSP com `form-action` travado na origem exata do app.
    pub fn consumir_para_url(
        &self,
        url_requisitada: &str,
        agora_s: i64,
    ) -> Result<RespostaLancadorHtml, ErroDesktop> {
        let validada = validar_url_estrita_w2(
            url_requisitada,
            Some(&self.politica.host_portal),
            self.politica.porta_portal,
        )
        .map_err(|m| {
            ErroDesktop::proibido(
                "lancador.url_bloqueada",
                format!("URL recusada no lançador: {m:?}"),
            )
            .com_regra("D-8.2/R1-DSK-09")
        })?;

        let caminho_esperado = format!("/apps/{}/abrir", self.slug);
        if validada.caminho != caminho_esperado
            || validada.query.is_some()
            || validada.fragmento.is_some()
        {
            return Err(ErroDesktop::proibido(
                "lancador.rota_incompativel",
                "Interceptação do lançador exige exatamente a URL /apps/{slug}/abrir sem query nem fragmento.",
            )
            .com_regra("D-8.2/R1-DSK-09"));
        }

        if self
            .armado
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ErroDesktop::proibido(
                "lancador.ja_consumido",
                "Lançador de uso único já foi consumido e desarmado.",
            )
            .com_regra("D-8.2/R1-DSK-09"));
        }

        if agora_s > self.expira_em_s {
            return Err(ErroDesktop::nao_autenticado(
                "lancador.bilhete_expirado",
                "Bilhete do lançador expirou antes do consumo.",
            )
            .com_regra("CM-19.1/D-8.2"));
        }

        let hash_script =
            codificar_base64_padrao(&Sha256::digest(SCRIPT_ENVIO_AUTOMATICO.as_bytes()));
        let csp = format!(
            "default-src 'none'; script-src 'sha256-{hash_script}'; form-action {}; base-uri 'none'; frame-ancestors 'none'",
            self.origem_app
        );

        let mut cabecalhos = BTreeMap::new();
        cabecalhos.insert(
            "Content-Type".to_string(),
            "text/html; charset=utf-8".to_string(),
        );
        cabecalhos.insert(
            "Referrer-Policy".to_string(),
            REFERRER_POLICY_LANCADOR.to_string(),
        );
        cabecalhos.insert("Cache-Control".to_string(), "no-store".to_string());
        cabecalhos.insert("X-Content-Type-Options".to_string(), "nosniff".to_string());
        cabecalhos.insert("Content-Security-Policy".to_string(), csp);

        let destino_esc = escapar_html_atributo(&self.destino_entrar);
        let bilhete_esc = escapar_html_atributo(self.bilhete.expor());
        let html = format!(
            "<!doctype html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"strict-origin\"><title>Abrindo aplicativo</title></head><body><form method=\"POST\" action=\"{destino_esc}\"><input type=\"hidden\" name=\"bilhete\" value=\"{bilhete_esc}\"></form><script>{SCRIPT_ENVIO_AUTOMATICO}</script></body></html>"
        );

        Ok(RespostaLancadorHtml {
            status: 200,
            cabecalhos,
            html,
            destino_entrar: self.destino_entrar.clone(),
        })
    }
}

/// Extrai exclusivamente o `id` de `https://<portal>/conversas/nova#rascunho=<id>` sob `W-2`
/// (`D-8.3`, `CM-22.4`, `R1-DSK-09`).
///
/// Rejeita qualquer outra rota, presença de query string, fragmento fora do formato exato
/// `rascunho=<id>` ou `id` com menos de 128 bits (`< 22` caracteres em `[A-Za-z0-9_-]`).
pub fn extrair_rascunho_url_portal(
    url_bruta: &str,
    politica: &PoliticaUrlDesktop,
) -> Result<RascunhoInterceptado, ErroDesktop> {
    let validada = validar_url_estrita_w2(
        url_bruta,
        Some(&politica.host_portal),
        politica.porta_portal,
    )
    .map_err(|m| {
        ErroDesktop::proibido(
            "rascunho.url_recusada_w2",
            format!("URL de rascunho recusada pela validação W-2: {m:?}"),
        )
        .com_regra("D-8.3/R1-DSK-09")
    })?;

    if validada.caminho != "/conversas/nova" {
        return Err(ErroDesktop::proibido(
            "rascunho.caminho_invalido",
            "Interceptação de rascunho exige exatamente o caminho /conversas/nova.",
        )
        .com_regra("D-8.3/R1-DSK-09"));
    }

    if validada.query.is_some() {
        return Err(ErroDesktop::proibido(
            "rascunho.query_proibida",
            "URL de rascunho não pode carregar parâmetros em query string.",
        )
        .com_regra("D-8.3/CM-22.4"));
    }

    let Some(frag) = validada.fragmento.as_deref() else {
        return Err(ErroDesktop::entrada_invalida(
            "rascunho.fragmento_ausente",
            "Fragmento #rascunho=<id> ausente.",
        )
        .com_regra("D-8.3"));
    };

    let Some((chave, id)) = frag.split_once('=') else {
        return Err(ErroDesktop::entrada_invalida(
            "rascunho.fragmento_invalido",
            "Fragmento deve ter exatamente o formato rascunho=<id>.",
        )
        .com_regra("D-8.3"));
    };

    if chave != "rascunho" || !eh_id_opaco_128bits(id) {
        return Err(ErroDesktop::entrada_invalida(
            "rascunho.id_invalido",
            "Identificador de rascunho deve ser opaco (>= 128 bits / >= 22 caracteres seguros).",
        )
        .com_regra("D-8.3/CM-22.4/R1-DSK-09"));
    }

    Ok(RascunhoInterceptado { id: id.to_string() })
}

/// Decide o destino de um pedido `on_new_window` disparado por uma webview filha (`D-8.3`, `R1-DSK-09`).
///
/// - Se for exatamente `https://<portal>/conversas/nova#rascunho=<id>` válido → extrai **somente `id`**
///   para encaminhar à webview `principal`.
/// - Qualquer outra URL da origem do portal → **bloqueada** (nunca abre o portal na filha).
/// - Qualquer outro link externo válido por `W-2` → encaminhado ao navegador externo.
/// - Qualquer vetor malicioso `W-2` → **bloqueado**.
pub fn interceptar_janela_nova_filha(
    url_bruta: &str,
    politica: &PoliticaUrlDesktop,
) -> DecisaoJanelaNovaFilha {
    if let Ok(rascunho) = extrair_rascunho_url_portal(url_bruta, politica) {
        return DecisaoJanelaNovaFilha::AbrirRascunhoNoPrincipal(rascunho);
    }

    match validar_url_estrita_w2(url_bruta, None, None) {
        Ok(u) if u.host == politica.host_portal => {
            DecisaoJanelaNovaFilha::Bloquear(MotivoBloqueioUrl::OrigemPortalBloqueadaNaFilha)
        }
        Ok(u) => DecisaoJanelaNovaFilha::AbrirNoNavegadorExterno(u),
        Err(m) => DecisaoJanelaNovaFilha::Bloquear(m),
    }
}
