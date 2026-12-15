//! Endereço do portal da instalação e decisão de navegação da janela `principal` (`D2-C`,
//! escopo "só a tela").
//!
//! A casca não traz endereço embutido: na 1ª abertura mostra a tela local `configurar.html`,
//! cujo formulário (sem script) envia `GET /salvar-endereco?portal=…` para a própria origem
//! local. A casca intercepta essa navegação em `on_navigation`, normaliza o endereço aqui,
//! grava `portal.json` de forma atômica e leva a janela ao portal. Nenhum comando IPC novo.
//!
//! Tudo aqui é puro e portável (Linux e Windows): a casca só liga.

use std::fs;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use url::Url;

/// Arquivo do endereço guardado, na pasta de configuração do app.
pub const ARQUIVO_ENDERECO_PORTAL: &str = "portal.json";
/// Página local da 1ª abertura (e de "Trocar endereço do portal").
pub const PAGINA_CONFIGURAR: &str = "configurar.html";
/// Mesma página, com o aviso de endereço recusado.
pub const PAGINA_CONFIGURAR_ERRO: &str = "configurar-erro.html";
/// Caminho local que o formulário de `configurar.html` usa; nunca chega a carregar.
pub const ROTA_SALVAR_ENDERECO: &str = "/salvar-endereco";
/// Campo do formulário.
pub const CAMPO_PORTAL: &str = "portal";
/// Teto do `portal.json` lido do disco.
pub const MAX_ENDERECO_GUARDADO_BYTES: u64 = 4 * 1024;
/// Teto do texto digitado.
const MAX_ENDERECO_DIGITADO: usize = 512;
const VERSAO_ARQUIVO: u32 = 1;

/// Por que um endereço digitado não serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotivoEnderecoPortal {
    Vazio,
    Longo,
    Invalido,
    NaoHttps,
    ComUsuario,
    SemDominio,
}

impl MotivoEnderecoPortal {
    pub fn como_texto(self) -> &'static str {
        match self {
            Self::Vazio => "endereço vazio",
            Self::Longo => "endereço longo demais",
            Self::Invalido => "endereço inválido",
            Self::NaoHttps => "o portal tem que ser https",
            Self::ComUsuario => "endereço com usuário ou senha",
            Self::SemDominio => "o portal precisa de um domínio (sem IP nem localhost)",
        }
    }
}

/// Normaliza o que a pessoa digitou para a origem do portal: `https://host[:porta]/`.
///
/// Aceita sem esquema (`corppane.empresa.com.br` vira `https://…`). Recusa `http`, usuário ou
/// senha na URL, IP literal, `localhost` e nome sem ponto. Caminho, consulta e fragmento caem:
/// a janela fica presa à origem, não a uma página.
pub fn normalizar_endereco_portal(bruto: &str) -> Result<Url, MotivoEnderecoPortal> {
    let texto = bruto.trim();
    if texto.is_empty() {
        return Err(MotivoEnderecoPortal::Vazio);
    }
    if texto.len() > MAX_ENDERECO_DIGITADO {
        return Err(MotivoEnderecoPortal::Longo);
    }
    if texto.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(MotivoEnderecoPortal::Invalido);
    }
    let com_esquema = if texto.contains("://") {
        texto.to_string()
    } else {
        format!("https://{texto}")
    };
    let url = Url::parse(&com_esquema).map_err(|_| MotivoEnderecoPortal::Invalido)?;
    if url.scheme() != "https" {
        return Err(MotivoEnderecoPortal::NaoHttps);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(MotivoEnderecoPortal::ComUsuario);
    }
    let Some(dominio) = url.domain() else {
        return Err(MotivoEnderecoPortal::SemDominio);
    };
    let dominio = dominio.to_ascii_lowercase();
    if !dominio.contains('.')
        || dominio.ends_with('.')
        || dominio == "localhost"
        || dominio.ends_with(".localhost")
    {
        return Err(MotivoEnderecoPortal::SemDominio);
    }
    let origem = match url.port() {
        Some(porta) => format!("https://{dominio}:{porta}/"),
        None => format!("https://{dominio}/"),
    };
    Url::parse(&origem).map_err(|_| MotivoEnderecoPortal::Invalido)
}

/// Mesmo esquema `https`, mesmo host exato e mesma porta do portal, sem usuário na URL.
pub fn mesma_origem_portal(url: &Url, portal: &Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.host_str().is_some()
        && url.host_str() == portal.host_str()
        && url.port_or_known_default() == portal.port_or_known_default()
}

/// Origem das páginas locais da casca: `http://tauri.localhost` no Windows (WebView2 com
/// `useHttpsScheme: false`) e `tauri://localhost` nos demais.
pub fn e_origem_tela_local(url: &Url) -> bool {
    let host = url.host_str();
    url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && ((url.scheme() == "http" && host == Some("tauri.localhost"))
            || (url.scheme() == "tauri" && host == Some("localhost")))
}

/// URL de uma página local na origem da casca (`windows`: WebView2 com `useHttpsScheme: false`).
pub fn url_tela_local(pagina: &str, windows: bool) -> Option<Url> {
    let origem = if windows {
        "http://tauri.localhost/"
    } else {
        "tauri://localhost/"
    };
    let url = Url::parse(origem).ok()?.join(pagina).ok()?;
    e_origem_tela_local(&url).then_some(url)
}

/// O que a janela `principal` faz com uma navegação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisaoTela {
    /// Página do portal (mesma origem) ou página local de configuração: segue.
    Permitir,
    /// Envio do formulário de configuração: grava (se `Ok`) e leva a janela ao portal.
    SalvarEndereco(Result<Url, MotivoEnderecoPortal>),
    /// Fora do portal: cancela aqui e oferece ao navegador padrão.
    AbrirNoNavegador,
    /// Local desconhecido ou esquema estranho: cancela.
    Recusar,
}

/// Decide a navegação da janela `principal` contra o portal guardado (se houver).
///
/// `em_configuracao` só é `true` enquanto a janela está na tela local de configuração
/// (`configurar.html` / `configurar-erro.html`), impedindo que uma página remota do portal
/// redirecione para `tauri.localhost/salvar-endereco` e sobrescreva `portal.json`.
pub fn decidir_navegacao_tela(
    url: &Url,
    portal: Option<&Url>,
    em_configuracao: bool,
) -> DecisaoTela {
    if e_origem_tela_local(url) {
        if !em_configuracao {
            return DecisaoTela::Recusar;
        }
        if url.path() == ROTA_SALVAR_ENDERECO {
            let valor = url
                .query_pairs()
                .find(|(chave, _)| chave == CAMPO_PORTAL)
                .map(|(_, valor)| valor.into_owned())
                .unwrap_or_default();
            return DecisaoTela::SalvarEndereco(normalizar_endereco_portal(&valor));
        }
        let pagina = url.path().trim_start_matches('/');
        if pagina == PAGINA_CONFIGURAR || pagina == PAGINA_CONFIGURAR_ERRO {
            return DecisaoTela::Permitir;
        }
        return DecisaoTela::Recusar;
    }
    if portal.is_some_and(|p| mesma_origem_portal(url, p)) {
        return DecisaoTela::Permitir;
    }
    if url.scheme() == "https" {
        return DecisaoTela::AbrirNoNavegador;
    }
    DecisaoTela::Recusar
}

/// O que fazer com `window.open` / `target=_blank` vindo do portal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisaoJanelaNovaTela {
    /// Mesma origem: abre na própria janela (a sessão por cookie é a da janela).
    NavegarNaPrincipal,
    /// Fora do portal: navegador padrão.
    AbrirNoNavegador,
    /// Nada.
    Recusar,
}

/// Janela solta nunca nasce: mesma origem navega na principal, `https` de fora vai ao navegador.
pub fn decidir_janela_nova_tela(url: &Url, portal: Option<&Url>) -> DecisaoJanelaNovaTela {
    if portal.is_some_and(|p| mesma_origem_portal(url, p)) {
        return DecisaoJanelaNovaTela::NavegarNaPrincipal;
    }
    if url.scheme() == "https" {
        return DecisaoJanelaNovaTela::AbrirNoNavegador;
    }
    DecisaoJanelaNovaTela::Recusar
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArquivoEnderecoPortal {
    versao: u32,
    portal: String,
}

/// Lê o endereço guardado. Arquivo ausente, grande, torto ou com endereço que não passa mais
/// na normalização vale como "sem endereço" (a casca volta a pedir).
pub fn carregar_endereco_portal(caminho: &Path) -> Option<Url> {
    let meta = fs::symlink_metadata(caminho).ok()?;
    if !meta.is_file() || meta.len() > MAX_ENDERECO_GUARDADO_BYTES {
        return None;
    }
    let bytes = fs::read(caminho).ok()?;
    let arquivo: ArquivoEnderecoPortal = serde_json::from_slice(&bytes).ok()?;
    if arquivo.versao != VERSAO_ARQUIVO {
        return None;
    }
    let url = normalizar_endereco_portal(&arquivo.portal).ok()?;
    (url.as_str() == arquivo.portal).then_some(url)
}

/// Grava o endereço (já normalizado) de forma atômica: temporário, `sync`, `rename`.
pub fn salvar_endereco_portal(caminho: &Path, portal: &Url) -> std::io::Result<()> {
    let normalizado = normalizar_endereco_portal(portal.as_str())
        .map_err(|m| std::io::Error::new(std::io::ErrorKind::InvalidInput, m.como_texto()))?;
    let arquivo = ArquivoEnderecoPortal {
        versao: VERSAO_ARQUIVO,
        portal: normalizado.to_string(),
    };
    let json = serde_json::to_vec(&arquivo).map_err(std::io::Error::other)?;
    if let Some(pasta) = caminho.parent() {
        fs::create_dir_all(pasta)?;
    }
    let temporario = caminho.with_extension("json.tmp");
    let gravado = (|| {
        let mut f = fs::File::create(&temporario)?;
        f.write_all(&json)?;
        f.sync_all()?;
        fs::rename(&temporario, caminho)
    })();
    if gravado.is_err() {
        let _ = fs::remove_file(&temporario);
    }
    gravado
}
