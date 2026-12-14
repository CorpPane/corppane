//! Plugins feitos pela pessoa ou pelo agente dela (F1 da frente de plugins).
//!
//! Domínio puro (sem banco, sem disco, sem rede): o manifesto `nucleo-plugin.json`, a lista fechada
//! de permissões, a inspeção de um pacote já lido (hashes, limites, alertas) e a conferência das
//! concessões contra o manifesto. As rotas, o banco (`098-plugins.sql`) e o disco ficam em
//! `crates/servico/src/c4_plugins.rs`.
//!
//! Dois níveis nesta entrega:
//! - **1, declarativo** (`contribui`): itens de menu que abrem a vista do plugin, atalhos `https` e
//!   tema por tokens de uma lista fechada (só cor `#rgb`/`#rrggbb`). Nada disso executa código.
//! - **2, vista isolada** (`vista`): HTML/CSS/JS estático servido na origem de plugins
//!   (`plugins.<dominio_apps>`), num iframe `sandbox="allow-scripts"` sem `allow-same-origin`,
//!   com a CSP [`csp_plugin`] (`connect-src 'none'`: sem rede). O plugin só fala com o núcleo pela
//!   ponte (postMessage para o portal, que chama `POST /api/v1/plugins/{uid}/ponte`), e o servidor
//!   confere a concessão a cada chamada.
//!
//! - **3, processo** (`processo`, F4): um back-end próprio que roda no servidor
//!   na unidade `orq-app@<unidade>` (sem rede, sem disco persistente, sem área montada). A vista
//!   é a mesma do nível 2 e fala com ele pela ponte (`app.chamar`); ele fala com o núcleo pela
//!   mesma ponte, com credencial própria e a identidade assinada da pessoa. Só quem administra a
//!   instalação instala e liga. Desenho em `docs/apps-nivel3-desenho.md`.
//!
//! O que nenhum manifesto consegue: pedir permissão fora de [`PermissaoPlugin`], dar ferramenta a
//! agente, ler segredo, falar com a rede ou pôr código na origem do portal. Texto de plugin é dado:
//! nesta entrega ele só chega ao agente se a pessoa mandar (o rascunho vai para o campo de
//! mensagem e sai com `origem_entrada = compartilhar`, que nunca conta como prova humana CM-28).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::c4::{ErroC4, sha256_hex};

/// Nome do manifesto, na raiz da pasta do plugin.
pub const NOME_MANIFESTO_PLUGIN: &str = "nucleo-plugin.json";
/// Única versão de formato aceita. (N2/v3): `2` traz escopo em cada permissão; o `1`
/// (lista de nomes com `pastas_leitura` solto) é recusado.
pub const FORMATO_MANIFESTO_PLUGIN: u32 = 2;

/// Tetos do pacote (inspeção).
pub const MAX_ARQUIVOS_PLUGIN: usize = 200;
pub const MAX_BYTES_ARQUIVO_PLUGIN: usize = 2 * 1024 * 1024;
pub const MAX_BYTES_PACOTE_PLUGIN: usize = 10 * 1024 * 1024;
pub const MAX_BYTES_MANIFESTO_PLUGIN: usize = 32 * 1024;
const MAX_PROFUNDIDADE_PLUGIN: usize = 8;
const MAX_CAMINHO_PLUGIN: usize = 200;

/// Tetos das contribuições declarativas.
pub const MAX_ITENS_MENU_PLUGIN: usize = 3;
pub const MAX_ATALHOS_PLUGIN: usize = 10;
pub const MAX_PASTAS_LEITURA_PLUGIN: usize = 8;
/// : padrões de nome de arquivo por `arquivos.ler`.
pub const MAX_PADROES_PLUGIN: usize = 8;
/// : teto de `maximo` no escopo `conversas: "escolhidas"`.
pub const MAX_CONVERSAS_ESCOLHIDAS_PLUGIN: u32 = 20;
/// Tamanho de um id de conversa na concessão (como na ponte).
const MAX_BYTES_ID_CONVERSA_PLUGIN: usize = 128;

/// Prazo da quarentena (inspecionar → instalar), em segundos (o CHECK da 098 aceita até 1800).
pub const PRAZO_QUARENTENA_PLUGIN_S: i64 = 30 * 60;

pub const ERRO_PLUGIN_MANIFESTO_INVALIDO: &str = "plugin.manifesto_invalido";
pub const ERRO_PLUGIN_PACOTE_INVALIDO: &str = "plugin.pacote_invalido";
pub const ERRO_PLUGIN_PACOTE_GRANDE: &str = "plugin.pacote_grande_demais";
pub const ERRO_PLUGIN_CONCESSAO_INVALIDA: &str = "plugin.concessao_invalida";

/// Extensões servidas (e o tipo de cada uma). Qualquer outro arquivo recusa o pacote.
const TIPOS_PLUGIN: &[(&str, &str)] = &[
    ("html", "text/html; charset=utf-8"),
    ("css", "text/css; charset=utf-8"),
    ("js", "text/javascript; charset=utf-8"),
    ("mjs", "text/javascript; charset=utf-8"),
    ("json", "application/json"),
    ("txt", "text/plain; charset=utf-8"),
    ("md", "text/plain; charset=utf-8"),
    ("svg", "image/svg+xml"),
    ("png", "image/png"),
    ("jpg", "image/jpeg"),
    ("jpeg", "image/jpeg"),
    ("webp", "image/webp"),
    ("gif", "image/gif"),
    ("ico", "image/x-icon"),
    ("woff2", "font/woff2"),
];

/// Extensões que são texto (conferidas como UTF-8 sem anomalia e varridas pelos alertas).
const TEXTO_PLUGIN: &[&str] = &["html", "css", "js", "mjs", "json", "txt", "md", "svg"];

/// Tokens de tema aceitos (todos de cor). (telas): quem aplica é a **casca**
/// ([`estilo_casca_plugin`]); o portal não aplica token de plugin em lugar nenhum.
pub const TOKENS_TEMA_PLUGIN: &[&str] = &[
    "acento",
    "acento_texto",
    "fundo",
    "superficie",
    "texto",
    "texto_suave",
    "borda",
];

/// CSP de todo arquivo servido na origem de plugins.
///
/// - `sandbox allow-scripts`: o documento roda em origem **opaca**, mesmo que a tela
///   esqueça o atributo `sandbox` do iframe ou que a URL seja aberta direto. Todos os plugins
///   servem de `plugins.<dominio_apps>`; sem origem opaca um plugin leria o `localStorage`, o
///   IndexedDB e o Cache de outro e poderia registrar service worker na origem comum. Sem
///   `allow-same-origin`, `allow-forms`, `allow-popups` nem `allow-top-navigation`.
/// - Origem opaca não casa com `'self'` em todo navegador: as fontes listam também
///   `origem_plugins` (os arquivos do próprio pacote, servidos com
///   `Access-Control-Allow-Origin: *`).
/// - `connect-src 'none'` e `form-action 'none'` tiram a rede; `worker-src 'none'`. Não muda por
///   plugin.
/// - **Sem `frame-ancestors`** (N1): quem emoldura a vista é a casca, que roda em origem
///   opaca, e o Chrome não casa origem opaca com nenhuma fonte de `frame-ancestors` (nem `*`):
///   com a diretiva a vista não abria. Quem segura o emolduramento é o bilhete de uso único, o
///   `Sec-Fetch-Dest: iframe` exigido no HTML de entrada e o `frame-ancestors` da **casca**
///   ([`csp_casca_plugin`]). A guarda `scripts/guarda-ponte-nativa.mjs` (bloco 4) recusa a
///   diretiva de volta aqui.
/// - `webrtc 'block'` fica para os motores que a implementam; o Chrome ignora (N2: a
///   tranca contra WebRTC é escopo + revisão, não a CSP).
pub fn csp_plugin(origem_plugins: &str) -> String {
    let fonte = format!("'self' {origem_plugins}");
    format!(
        "default-src {fonte}; script-src {fonte}; style-src {fonte}; img-src {fonte} data:; \
         font-src {fonte}; media-src {fonte}; connect-src 'none'; form-action 'none'; \
         base-uri 'none'; object-src 'none'; worker-src 'none'; manifest-src 'none'; \
         frame-src 'none'; child-src 'none'; webrtc 'block'; sandbox allow-scripts"
    )
}

/// Tipo servido para `caminho_rel`, ou `None` se a extensão não é aceita.
pub fn tipo_arquivo_plugin(caminho_rel: &str) -> Option<&'static str> {
    let ext = extensao(caminho_rel)?;
    TIPOS_PLUGIN
        .iter()
        .find(|(e, _)| *e == ext)
        .map(|(_, t)| *t)
}

fn extensao(caminho_rel: &str) -> Option<String> {
    let nome = caminho_rel.rsplit('/').next()?;
    let (base, ext) = nome.rsplit_once('.')?;
    if base.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

// ── Permissões ───────────────────────────────────────────────────────────────────────────────

/// Lista fechada de permissões (a 098 tem o mesmo CHECK).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PermissaoPlugin {
    /// Listar as conversas da pessoa na área do plugin (só id, título, estado, agente e horas).
    #[serde(rename = "conversas.ler")]
    ConversasLer,
    /// Pedir ao portal que abra uma conversa da pessoa na área do plugin.
    #[serde(rename = "conversa.abrir")]
    ConversaAbrir,
    /// Pôr um texto no campo de mensagem (a pessoa revisa e manda; nunca conta como digitado).
    #[serde(rename = "mensagem.rascunho")]
    MensagemRascunho,
    /// Ler arquivo de texto da área, só dentro das `pastas_leitura` concedidas.
    #[serde(rename = "arquivos.ler")]
    ArquivosLer,
}

impl PermissaoPlugin {
    pub const TODAS: [PermissaoPlugin; 4] = [
        PermissaoPlugin::ConversasLer,
        PermissaoPlugin::ConversaAbrir,
        PermissaoPlugin::MensagemRascunho,
        PermissaoPlugin::ArquivosLer,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            PermissaoPlugin::ConversasLer => "conversas.ler",
            PermissaoPlugin::ConversaAbrir => "conversa.abrir",
            PermissaoPlugin::MensagemRascunho => "mensagem.rascunho",
            PermissaoPlugin::ArquivosLer => "arquivos.ler",
        }
    }

    pub fn parsear(s: &str) -> Option<Self> {
        Self::TODAS.into_iter().find(|p| p.as_str() == s)
    }

    /// O que a tela mostra para a pessoa decidir (texto fixo nosso, nunca do plugin), junto do
    /// texto do escopo ([`texto_escopo_declarado`], [`texto_escopo_concedido`]).: o
    /// rascunho não vai ao campo de mensagem (contrato §3.5) e a leitura diz a verdade sobre o
    /// WebRTC em Chrome (§2.2).
    pub const fn descricao(self) -> &'static str {
        match self {
            PermissaoPlugin::ConversasLer => {
                "Ver a lista das tuas conversas no escopo abaixo (título, estado e horário; não o \
                 conteúdo). O que o plugin vê pode sair do teu navegador: o núcleo revisou o \
                 código procurando isso."
            }
            PermissaoPlugin::ConversaAbrir => {
                "Pedir para abrir uma conversa do escopo abaixo; só abre se tu clicares."
            }
            PermissaoPlugin::MensagemRascunho => {
                "Propor um texto para uma conversa do escopo abaixo. Aparece num cartão à parte, \
                 fora do campo de mensagem, e só vai se tu clicares em Usar."
            }
            PermissaoPlugin::ArquivosLer => {
                "Ler arquivos de texto das pastas e tipos abaixo. O que o plugin lê pode sair do \
                 teu navegador: o núcleo revisou o código procurando isso."
            }
        }
    }

    /// Permissão que lê ou mira conversas (escopo `conversas`).
    pub const fn de_conversas(self) -> bool {
        !matches!(self, PermissaoPlugin::ArquivosLer)
    }
}

// ── Escopo das permissões (N2/v3) ───────────────────────────────────────────────────

/// Que conversas uma permissão de conversa alcança.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModoConversasPlugin {
    /// A pessoa escolhe, na instalação, até `maximo` conversas dela na área do plugin.
    #[serde(rename = "escolhidas")]
    Escolhidas,
    /// Todas as conversas da pessoa na área do plugin (alerta "escopo amplo").
    #[serde(rename = "todas_da_area")]
    TodasDaArea,
}

/// Escopo declarado no manifesto. `arquivos.ler` usa `pastas` + `padroes`; as permissões de
/// conversa usam `conversas` (+ `maximo` em `escolhidas`). Campo de outra permissão recusa.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscopoPlugin {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pastas: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub padroes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversas: Option<ModoConversasPlugin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximo: Option<u32>,
}

/// Uma permissão do manifesto com o escopo **obrigatório**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissaoDeclarada {
    pub permissao: PermissaoPlugin,
    pub escopo: EscopoPlugin,
}

/// Padrão de nome de arquivo: 1..=64 de `[a-z0-9._-]` e no máximo um `*`; sem `/`, sem começar
/// por `.`; `*` e `*.*` sozinhos não servem (o escopo tem de dizer que arquivo). Devolve em
/// minúsculas (a comparação não diferencia caixa).
pub fn normalizar_padrao_arquivo(bruto: &str) -> Result<String, ErroC4> {
    let p = bruto.trim().to_ascii_lowercase();
    let ok = !p.is_empty()
        && p.len() <= 64
        && !p.starts_with('.')
        && p.bytes().filter(|c| *c == b'*').count() <= 1
        && p != "*"
        && p != "*.*"
        && p.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-' | b'*')
        });
    if ok {
        Ok(p)
    } else {
        Err(erro_manifesto(format!(
            "arquivos.ler: padrão \"{}\" não serve (nome de arquivo com no máximo um *, como \
             *.md; * sozinho não).",
            cortar(bruto, 40)
        )))
    }
}

/// O nome do arquivo (último componente de `rel`) casa com algum dos `padroes`?
pub fn nome_casa_padroes(rel: &str, padroes: &[String]) -> bool {
    let nome = rel
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    padroes.iter().any(|p| match p.split_once('*') {
        None => nome == *p,
        Some((antes, depois)) => {
            nome.len() >= antes.len() + depois.len()
                && nome.starts_with(antes)
                && nome.ends_with(depois)
        }
    })
}

fn validar_escopo(permissao: PermissaoPlugin, e: &EscopoPlugin) -> Result<EscopoPlugin, ErroC4> {
    let nome = permissao.as_str();
    if permissao == PermissaoPlugin::ArquivosLer {
        if e.conversas.is_some() || e.maximo.is_some() {
            return Err(erro_manifesto(format!(
                "{nome}: o escopo é pastas + padroes (conversas não vale aqui)."
            )));
        }
        if e.pastas.is_empty() || e.pastas.len() > MAX_PASTAS_LEITURA_PLUGIN {
            return Err(erro_manifesto(format!(
                "{nome}: escopo.pastas de 1 a {MAX_PASTAS_LEITURA_PLUGIN}."
            )));
        }
        if e.padroes.is_empty() || e.padroes.len() > MAX_PADROES_PLUGIN {
            return Err(erro_manifesto(format!(
                "{nome}: escopo.padroes de 1 a {MAX_PADROES_PLUGIN}."
            )));
        }
        let mut pastas = BTreeSet::new();
        for p in &e.pastas {
            pastas.insert(normalizar_pasta_leitura(p)?);
        }
        let mut padroes = BTreeSet::new();
        for p in &e.padroes {
            padroes.insert(normalizar_padrao_arquivo(p)?);
        }
        return Ok(EscopoPlugin {
            pastas: pastas.into_iter().collect(),
            padroes: padroes.into_iter().collect(),
            conversas: None,
            maximo: None,
        });
    }
    if !e.pastas.is_empty() || !e.padroes.is_empty() {
        return Err(erro_manifesto(format!(
            "{nome}: o escopo é conversas (pastas e padroes só valem para arquivos.ler)."
        )));
    }
    match (e.conversas, e.maximo) {
        (Some(ModoConversasPlugin::Escolhidas), Some(n))
            if (1..=MAX_CONVERSAS_ESCOLHIDAS_PLUGIN).contains(&n) =>
        {
            Ok(EscopoPlugin {
                conversas: Some(ModoConversasPlugin::Escolhidas),
                maximo: Some(n),
                ..EscopoPlugin::default()
            })
        }
        (Some(ModoConversasPlugin::TodasDaArea), None) => Ok(EscopoPlugin {
            conversas: Some(ModoConversasPlugin::TodasDaArea),
            ..EscopoPlugin::default()
        }),
        _ => Err(erro_manifesto(format!(
            "{nome}: escopo.conversas \"escolhidas\" com maximo 1..\
             {MAX_CONVERSAS_ESCOLHIDAS_PLUGIN}, ou \"todas_da_area\" sem maximo."
        ))),
    }
}

/// Texto do núcleo para o escopo declarado (o que a tela mostra na inspeção e na lista).
pub fn texto_escopo_declarado(d: &PermissaoDeclarada) -> String {
    let e = &d.escopo;
    match (d.permissao, e.conversas) {
        (PermissaoPlugin::ArquivosLer, _) => format!(
            "Pastas {}; arquivos {}.",
            e.pastas.join(", "),
            e.padroes.join(", ")
        ),
        (_, Some(ModoConversasPlugin::TodasDaArea)) => {
            "Todas as tuas conversas desta área (escopo amplo).".to_owned()
        }
        (_, _) => format!(
            "Só as conversas que tu escolheres (até {}).",
            e.maximo.unwrap_or(0)
        ),
    }
}

/// Escopo de uma concessão gravada (`plugins_concessoes.escopo_json`), lido para a ponte. Forma
/// inválida ou de outra permissão vira [`EscopoConcedido::Nenhum`] (falha fechada).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscopoConcedido {
    Arquivos {
        pastas: Vec<String>,
        padroes: Vec<String>,
    },
    ConversasEscolhidas(Vec<String>),
    ConversasDaArea,
    Nenhum,
}

impl EscopoConcedido {
    /// A conversa está no escopo?
    pub fn alcanca_conversa(&self, conversa: &str) -> bool {
        match self {
            EscopoConcedido::ConversasDaArea => true,
            EscopoConcedido::ConversasEscolhidas(l) => l.iter().any(|c| c == conversa),
            _ => false,
        }
    }

    /// O arquivo (`rel`, já validado pelo núcleo) está no escopo?
    pub fn alcanca_arquivo(&self, rel: &str) -> bool {
        match self {
            // R3: componente oculto (`.env`, `.git/…`) nunca casa, mesmo com `*.env`.
            EscopoConcedido::Arquivos { pastas, padroes } => {
                !rel.split('/').any(|c| c.starts_with('.'))
                    && dentro_das_pastas(rel, pastas)
                    && nome_casa_padroes(rel, padroes)
            }
            _ => false,
        }
    }
}

/// Lê o `escopo_json` gravado de uma concessão de `permissao`.
pub fn escopo_concedido(permissao: PermissaoPlugin, escopo_json: &str) -> EscopoConcedido {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(escopo_json) else {
        return EscopoConcedido::Nenhum;
    };
    let lista = |campo: &str| -> Option<Vec<String>> {
        v.get(campo)?.as_array().map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
    };
    if permissao == PermissaoPlugin::ArquivosLer {
        let pastas: Vec<String> = lista("pastas")
            .unwrap_or_default()
            .iter()
            .filter_map(|p| normalizar_pasta_leitura(p).ok())
            .collect();
        let padroes: Vec<String> = lista("padroes")
            .unwrap_or_default()
            .iter()
            .filter_map(|p| normalizar_padrao_arquivo(p).ok())
            .collect();
        if pastas.is_empty() || padroes.is_empty() {
            return EscopoConcedido::Nenhum;
        }
        return EscopoConcedido::Arquivos { pastas, padroes };
    }
    if v.get("todas_da_area").and_then(serde_json::Value::as_bool) == Some(true) {
        return EscopoConcedido::ConversasDaArea;
    }
    match lista("conversas") {
        Some(l) if !l.is_empty() => EscopoConcedido::ConversasEscolhidas(l),
        _ => EscopoConcedido::Nenhum,
    }
}

/// Texto do núcleo para o escopo concedido.
pub fn texto_escopo_concedido(e: &EscopoConcedido) -> String {
    match e {
        EscopoConcedido::Arquivos { pastas, padroes } => {
            format!(
                "Pastas {}; arquivos {}.",
                pastas.join(", "),
                padroes.join(", ")
            )
        }
        EscopoConcedido::ConversasEscolhidas(l) if l.len() == 1 => {
            "Só a conversa que escolheste.".to_owned()
        }
        EscopoConcedido::ConversasEscolhidas(l) => {
            format!("Só as {} conversas que escolheste.", l.len())
        }
        EscopoConcedido::ConversasDaArea => {
            "Todas as tuas conversas desta área (escopo amplo).".to_owned()
        }
        EscopoConcedido::Nenhum => "Nenhum (concessão sem escopo válido).".to_owned(),
    }
}

/// `escopo_json` na forma de API (`pastas`/`padroes`, `conversas`, `todas_da_area`).
pub fn escopo_concedido_json(e: &EscopoConcedido) -> serde_json::Value {
    match e {
        EscopoConcedido::Arquivos { pastas, padroes } => {
            serde_json::json!({ "pastas": pastas, "padroes": padroes })
        }
        EscopoConcedido::ConversasEscolhidas(l) => serde_json::json!({ "conversas": l }),
        EscopoConcedido::ConversasDaArea => serde_json::json!({ "todas_da_area": true }),
        EscopoConcedido::Nenhum => serde_json::json!({}),
    }
}

/// A concessão nova cabe na antiga (mesma permissão)? Usado para decidir se uma versão nova
/// continua ligada: só se não alarga nada.
pub fn escopo_cabe(novo: &EscopoConcedido, antigo: &EscopoConcedido) -> bool {
    match (novo, antigo) {
        (
            EscopoConcedido::Arquivos { pastas, padroes },
            EscopoConcedido::Arquivos {
                pastas: pa,
                padroes: pda,
            },
        ) => pastas.iter().all(|p| pa.contains(p)) && padroes.iter().all(|p| pda.contains(p)),
        (EscopoConcedido::ConversasEscolhidas(n), EscopoConcedido::ConversasEscolhidas(a)) => {
            n.iter().all(|c| a.contains(c))
        }
        (EscopoConcedido::ConversasEscolhidas(_), EscopoConcedido::ConversasDaArea)
        | (EscopoConcedido::ConversasDaArea, EscopoConcedido::ConversasDaArea) => true,
        _ => false,
    }
}

impl ManifestoPlugin {
    /// A permissão declarada (com escopo), se houver.
    pub fn declarada(&self, p: PermissaoPlugin) -> Option<&PermissaoDeclarada> {
        self.permissoes.iter().find(|d| d.permissao == p)
    }

    /// Nomes das permissões declaradas, em ordem.
    pub fn nomes_permissoes(&self) -> Vec<PermissaoPlugin> {
        self.permissoes.iter().map(|d| d.permissao).collect()
    }
}

// ── Manifesto ────────────────────────────────────────────────────────────────────────────────

/// `nucleo-plugin.json` (campo desconhecido recusa).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestoPlugin {
    pub formato: u32,
    pub id: String,
    pub nome: String,
    #[serde(default)]
    pub descricao: String,
    pub versao: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vista: Option<VistaPlugin>,
    /// : cada permissão com o escopo dela (obrigatório).
    #[serde(default)]
    pub permissoes: Vec<PermissaoDeclarada>,
    #[serde(default)]
    pub contribui: ContribuicoesPlugin,
    /// Nível 3: processo no servidor. Ausente nos níveis 1 e 2 (e fora do JSON gravado deles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processo: Option<ProcessoPlugin>,
}

impl ManifestoPlugin {
    /// 3 com `processo`, 2 com `vista`, senão 1.
    pub const fn nivel(&self) -> u8 {
        if self.processo.is_some() {
            3
        } else if self.vista.is_some() {
            2
        } else {
            1
        }
    }
}

/// Vista do plugin (nível 2): o HTML de entrada, relativo à pasta do plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VistaPlugin {
    pub entrada: String,
    #[serde(default)]
    pub titulo: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContribuicoesPlugin {
    /// Itens de menu; cada um abre a vista do plugin (exige `vista`).
    #[serde(default)]
    pub menu: Vec<ItemMenuPlugin>,
    #[serde(default)]
    pub atalhos: Vec<AtalhoPlugin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tema: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemMenuPlugin {
    pub rotulo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtalhoPlugin {
    pub rotulo: String,
    pub url: String,
}

// ── Nível 3: processo ────────────────────────────────────────────────────────────────────────

/// Plugin de nível 3 pedido por quem não administra a instalação.
pub const ERRO_PLUGIN_N3_SO_ADMIN: &str = "plugin.n3_so_admin";
/// Prefixo das unidades de plugin (`orq-app@pl<30 hex>`); reservado no slug de app do C4.
pub const PREFIXO_UNIDADE_N3: &str = "pl";

/// Padrões e tetos dos recursos do processo (o ajudante poda de novo pelos tetos dele).
pub const MEMORIA_PADRAO_N3_MB: u32 = 256;
pub const MEMORIA_TETO_N3_MB: u32 = 512;
pub const CPU_PADRAO_N3_PCT: u16 = 50;
pub const CPU_TETO_N3_PCT: u16 = 100;
pub const TAREFAS_PADRAO_N3: u32 = 32;
pub const TAREFAS_TETO_N3: u32 = 64;
/// Dados persistentes do app (cota no núcleo, `plugins_processo_dados`).
pub const DADOS_PADRAO_N3_MB: u32 = 16;
pub const DADOS_TETO_N3_MB: u32 = 64;

/// Runtimes aceitos (lista fechada). O binário vem da configuração do ajudante, nunca daqui.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuntimeProcesso {
    #[serde(rename = "node")]
    Node,
}

impl RuntimeProcesso {
    pub const fn as_str(self) -> &'static str {
        match self {
            RuntimeProcesso::Node => "node",
        }
    }

    /// Runtime com JIT não roda com `MemoryDenyWriteExecute=yes`.
    pub const fn precisa_jit(self) -> bool {
        match self {
            RuntimeProcesso::Node => true,
        }
    }

    /// Extensões aceitas na `entrada`.
    pub const fn extensoes(self) -> &'static [&'static str] {
        match self {
            RuntimeProcesso::Node => &["mjs", "js"],
        }
    }
}

const fn memoria_padrao_n3() -> u32 {
    MEMORIA_PADRAO_N3_MB
}
const fn cpu_padrao_n3() -> u16 {
    CPU_PADRAO_N3_PCT
}
const fn tarefas_padrao_n3() -> u32 {
    TAREFAS_PADRAO_N3
}
const fn dados_padrao_n3() -> u32 {
    DADOS_PADRAO_N3_MB
}

/// Recursos pedidos pelo manifesto (cada um em `1..=teto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecursosProcesso {
    #[serde(default = "memoria_padrao_n3")]
    pub memoria_mb: u32,
    #[serde(default = "cpu_padrao_n3")]
    pub cpu_pct: u16,
    #[serde(default = "tarefas_padrao_n3")]
    pub tarefas: u32,
    #[serde(default = "dados_padrao_n3")]
    pub dados_mb: u32,
}

impl Default for RecursosProcesso {
    fn default() -> Self {
        Self {
            memoria_mb: MEMORIA_PADRAO_N3_MB,
            cpu_pct: CPU_PADRAO_N3_PCT,
            tarefas: TAREFAS_PADRAO_N3,
            dados_mb: DADOS_PADRAO_N3_MB,
        }
    }
}

/// Seção `processo` do manifesto (nível 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessoPlugin {
    pub runtime: RuntimeProcesso,
    /// Arquivo do pacote que o runtime executa (relativo, sem argumento).
    pub entrada: String,
    #[serde(default)]
    pub recursos: RecursosProcesso,
}

/// Nome da unidade de um plugin de nível 3: `pl` + os 30 primeiros hex do `uid` (cabe nos 32 do
/// `nome_unidade_app_permitida`). `None` se o `uid` não é 32 hex minúsculos.
pub fn unidade_plugin_n3(uid: &str) -> Option<String> {
    (uid.len() == 32
        && uid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| format!("{PREFIXO_UNIDADE_N3}{}", &uid[..30]))
}

/// `pl` + 30 hex minúsculos: forma das unidades de plugin (e slug que nenhum app do C4 usa).
pub fn eh_unidade_plugin_n3(s: &str) -> bool {
    s.len() == 32
        && s.starts_with(PREFIXO_UNIDADE_N3)
        && s[2..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validar_processo(p: ProcessoPlugin) -> Result<ProcessoPlugin, ErroC4> {
    let entrada = p.entrada.trim().to_owned();
    let ext_ok = extensao(&entrada).is_some_and(|e| p.runtime.extensoes().contains(&e.as_str()));
    if !caminho_plugin_valido(&entrada) || !ext_ok {
        return Err(erro_manifesto(format!(
            "processo.entrada: caminho relativo de um arquivo {} do plugin.",
            p.runtime
                .extensoes()
                .iter()
                .map(|e| format!(".{e}"))
                .collect::<Vec<_>>()
                .join(" ou ")
        )));
    }
    let r = p.recursos;
    let faixa = |nome: &str, v: u64, teto: u64| {
        if (1..=teto).contains(&v) {
            Ok(())
        } else {
            Err(erro_manifesto(format!(
                "processo.recursos.{nome}: de 1 a {teto}."
            )))
        }
    };
    faixa(
        "memoria_mb",
        u64::from(r.memoria_mb),
        u64::from(MEMORIA_TETO_N3_MB),
    )?;
    faixa("cpu_pct", u64::from(r.cpu_pct), u64::from(CPU_TETO_N3_PCT))?;
    faixa("tarefas", u64::from(r.tarefas), u64::from(TAREFAS_TETO_N3))?;
    faixa(
        "dados_mb",
        u64::from(r.dados_mb),
        u64::from(DADOS_TETO_N3_MB),
    )?;
    Ok(ProcessoPlugin {
        runtime: p.runtime,
        entrada,
        recursos: r,
    })
}

fn erro_manifesto(msg: impl Into<String>) -> ErroC4 {
    ErroC4::entidade_improcesavel(ERRO_PLUGIN_MANIFESTO_INVALIDO, msg)
}

/// Slug do plugin: `[a-z0-9-]`, 1..=32, sem hífen nas pontas.
pub fn slug_plugin_valido(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Texto de uma linha: sem controle, sem caractere invisível ou de direção (M-73), aparado.
fn texto_uma_linha(valor: &str, campo: &str, min: usize, max: usize) -> Result<String, ErroC4> {
    let t = valor.trim();
    let n = t.chars().count();
    if n < min || n > max {
        return Err(erro_manifesto(format!(
            "{campo} deve ter entre {min} e {max} caracteres."
        )));
    }
    if t.chars().any(char::is_control) || tem_invisivel(t) {
        return Err(erro_manifesto(format!(
            "{campo} tem caractere de controle ou invisível."
        )));
    }
    Ok(t.to_owned())
}

/// Nomes e rótulos que imitam a navegação do portal (M2). Comparação sem acento, sem
/// caixa e sem o que não é letra ou número: "Sair", "SAIR!", "Configurações" e "configuracoes"
/// caem todos.
pub const ROTULOS_RESERVADOS_PLUGIN: &[&str] = &[
    "sistema",
    "nucleo",
    "orquestrador",
    "portal",
    "sair",
    "entrar",
    "login",
    "logout",
    "senha",
    "conta",
    "minhaconta",
    "perfil",
    "configuracoes",
    "configuracao",
    "ajustes",
    "preferencias",
    "administracao",
    "admin",
    "seguranca",
    "privacidade",
    "ajuda",
    "suporte",
    "plugins",
    "conversas",
    "arquivos",
    "aplicativos",
    "apps",
    "inicio",
    "atualizar",
    "atualizacao",
];

/// Forma de comparação dos rótulos reservados: minúsculas, sem acento, só letra e número.
pub fn forma_comparacao_rotulo(t: &str) -> String {
    t.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'á' | 'à' | 'â' | 'ã' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' => 'o',
            'ú' | 'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            'ñ' => 'n',
            outro => outro,
        })
        .filter(|c| c.is_alphanumeric())
        .collect()
}

fn texto_nao_reservado(valor: String, campo: &str) -> Result<String, ErroC4> {
    if ROTULOS_RESERVADOS_PLUGIN.contains(&forma_comparacao_rotulo(&valor).as_str()) {
        return Err(erro_manifesto(format!(
            "{campo} \"{valor}\" é reservado (imita item do portal)."
        )));
    }
    Ok(valor)
}

/// Caracteres de direção, de largura zero e de controle de formatação (a família do M-73).
fn tem_invisivel(t: &str) -> bool {
    t.chars().any(|c| {
        matches!(
            c as u32,
            0x00A0
                | 0x00AD
                | 0x034F
                | 0x061C
                | 0x115F
                | 0x1160
                | 0x17B4
                | 0x17B5
                | 0x180B..=0x180F
                | 0x2800
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFFA0
                | 0xE0000..=0xE007F
                | 0xE0100..=0xE01EF
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x2064
                | 0x2066..=0x2069
                | 0xFEFF
                | 0xFFF9..=0xFFFB
        )
    })
}

/// Caminho relativo do pacote: `[A-Za-z0-9._-]` por componente, sem `.`/`..`, sem componente
/// começando por `.`, até 8 níveis e 200 bytes.
pub fn caminho_plugin_valido(rel: &str) -> bool {
    if rel.is_empty() || rel.len() > MAX_CAMINHO_PLUGIN || rel.starts_with('/') {
        return false;
    }
    let partes: Vec<&str> = rel.split('/').collect();
    partes.len() <= MAX_PROFUNDIDADE_PLUGIN
        && partes.iter().all(|p| {
            !p.is_empty()
                && !p.starts_with('.')
                && p.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        })
}

/// Pasta da área que o plugin pede para ler: relativa, sem `..`, sem componente oculto (`.git`,
/// `.env`...), sem barra no fim. Devolve a forma normalizada.
pub fn normalizar_pasta_leitura(bruto: &str) -> Result<String, ErroC4> {
    let t = bruto.trim().trim_end_matches('/');
    if t.is_empty() || t.len() > 200 || t.starts_with('/') || t.contains('\\') || t.contains('\0') {
        return Err(erro_manifesto(format!(
            "pastas_leitura: \"{}\" não é pasta relativa válida.",
            cortar(bruto, 60)
        )));
    }
    for parte in t.split('/') {
        if parte.is_empty() || parte == "." || parte == ".." || parte.starts_with('.') {
            return Err(erro_manifesto(format!(
                "pastas_leitura: \"{}\" tem componente vazio, \"..\" ou oculto.",
                cortar(bruto, 60)
            )));
        }
        if parte.chars().any(char::is_control) || tem_invisivel(parte) {
            return Err(erro_manifesto(
                "pastas_leitura: caractere de controle ou invisível.",
            ));
        }
    }
    Ok(t.to_owned())
}

/// `rel` (caminho de arquivo relativo à área, já validado pelo núcleo) está dentro de alguma pasta
/// de `pastas`?
pub fn dentro_das_pastas(rel: &str, pastas: &[String]) -> bool {
    pastas.iter().any(|p| {
        rel.len() > p.len() && rel.starts_with(p.as_str()) && rel.as_bytes()[p.len()] == b'/'
    })
}

fn cortar(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn cor_valida(v: &str) -> bool {
    let b = v.as_bytes();
    (b.len() == 4 || b.len() == 7) && b[0] == b'#' && b[1..].iter().all(u8::is_ascii_hexdigit)
}

fn versao_valida(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 32
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'+'))
}

fn url_atalho_valida(u: &str) -> bool {
    let Some(resto) = u.strip_prefix("https://") else {
        return false;
    };
    let host = resto.split(['/', '?', '#']).next().unwrap_or_default();
    u.len() <= 500
        && !host.is_empty()
        && !host.contains('@')
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':'))
        && !u.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Lê e valida o manifesto. Devolve a forma normalizada (textos aparados, permissões e pastas
/// sem repetição e em ordem), que é a que se grava e se mostra.
pub fn parsear_manifesto_plugin(bytes: &[u8]) -> Result<ManifestoPlugin, ErroC4> {
    if bytes.len() > MAX_BYTES_MANIFESTO_PLUGIN {
        return Err(erro_manifesto(format!(
            "{NOME_MANIFESTO_PLUGIN} passa de {MAX_BYTES_MANIFESTO_PLUGIN} bytes."
        )));
    }
    // : o formato vem antes da forma, para o manifesto antigo ouvir o motivo certo.
    let bruto: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| erro_manifesto(format!("{NOME_MANIFESTO_PLUGIN} inválido: {e}")))?;
    match bruto.get("formato").and_then(serde_json::Value::as_u64) {
        Some(f) if f == u64::from(FORMATO_MANIFESTO_PLUGIN) => {}
        Some(1) => {
            return Err(erro_manifesto(
                "formato 1 não declara escopo: use formato 2, com escopo em cada permissão.",
            ));
        }
        _ => {
            return Err(erro_manifesto(format!(
                "formato não suportado (use {FORMATO_MANIFESTO_PLUGIN})."
            )));
        }
    }
    let m: ManifestoPlugin = serde_json::from_value(bruto)
        .map_err(|e| erro_manifesto(format!("{NOME_MANIFESTO_PLUGIN} inválido: {e}")))?;
    validar_manifesto_plugin(m)
}

/// Confere um manifesto já desserializado e devolve a forma normalizada.
pub fn validar_manifesto_plugin(m: ManifestoPlugin) -> Result<ManifestoPlugin, ErroC4> {
    if m.formato != FORMATO_MANIFESTO_PLUGIN {
        return Err(erro_manifesto(format!(
            "formato {} não suportado (use {FORMATO_MANIFESTO_PLUGIN}).",
            m.formato
        )));
    }
    let id = m.id.trim().to_owned();
    if !slug_plugin_valido(&id) {
        return Err(erro_manifesto(
            "id: use letras minúsculas, números e hífen (1 a 32).",
        ));
    }
    let nome = texto_nao_reservado(texto_uma_linha(&m.nome, "nome", 1, 60)?, "nome")?;
    let descricao = if m.descricao.trim().is_empty() {
        String::new()
    } else {
        texto_uma_linha(&m.descricao, "descricao", 1, 300)?
    };
    let versao = m.versao.trim().to_owned();
    if !versao_valida(&versao) {
        return Err(erro_manifesto(
            "versao: até 32 caracteres entre letras, números, '.', '-' e '+'.",
        ));
    }
    let vista = match m.vista {
        None => None,
        Some(v) => {
            let entrada = v.entrada.trim().to_owned();
            if !caminho_plugin_valido(&entrada) || extensao(&entrada).as_deref() != Some("html") {
                return Err(erro_manifesto(
                    "vista.entrada: caminho relativo de um arquivo .html do plugin.",
                ));
            }
            let titulo = if v.titulo.trim().is_empty() {
                nome.clone()
            } else {
                texto_uma_linha(&v.titulo, "vista.titulo", 1, 60)?
            };
            Some(VistaPlugin { entrada, titulo })
        }
    };
    //  (N2/v3): cada permissão uma vez só, com escopo conferido e normalizado.
    let mut por_permissao = BTreeMap::new();
    for d in &m.permissoes {
        let escopo = validar_escopo(d.permissao, &d.escopo)?;
        if por_permissao.insert(d.permissao, escopo).is_some() {
            return Err(erro_manifesto(format!(
                "{} declarada duas vezes (um escopo por permissão).",
                d.permissao.as_str()
            )));
        }
    }
    let permissoes: Vec<PermissaoDeclarada> = por_permissao
        .into_iter()
        .map(|(permissao, escopo)| PermissaoDeclarada { permissao, escopo })
        .collect();
    if !permissoes.is_empty() && vista.is_none() {
        return Err(erro_manifesto(
            "permissoes só valem para plugin com vista (quem usa a ponte é a vista).",
        ));
    }

    let processo = match m.processo {
        None => None,
        Some(p) => {
            if vista.is_none() {
                return Err(erro_manifesto(
                    "processo exige vista (a tela do app é a vista do plugin).",
                ));
            }
            Some(validar_processo(p)?)
        }
    };

    let c = m.contribui;
    if c.menu.len() > MAX_ITENS_MENU_PLUGIN {
        return Err(erro_manifesto(format!(
            "contribui.menu: no máximo {MAX_ITENS_MENU_PLUGIN} itens."
        )));
    }
    if !c.menu.is_empty() && vista.is_none() {
        return Err(erro_manifesto(
            "contribui.menu abre a vista do plugin: declare vista.",
        ));
    }
    let mut menu = Vec::with_capacity(c.menu.len());
    for item in &c.menu {
        menu.push(ItemMenuPlugin {
            rotulo: texto_nao_reservado(
                texto_uma_linha(&item.rotulo, "contribui.menu.rotulo", 1, 40)?,
                "contribui.menu.rotulo",
            )?,
        });
    }
    if c.atalhos.len() > MAX_ATALHOS_PLUGIN {
        return Err(erro_manifesto(format!(
            "contribui.atalhos: no máximo {MAX_ATALHOS_PLUGIN}."
        )));
    }
    let mut atalhos = Vec::with_capacity(c.atalhos.len());
    for a in &c.atalhos {
        let url = a.url.trim().to_owned();
        if !url_atalho_valida(&url) {
            return Err(erro_manifesto(format!(
                "contribui.atalhos: \"{}\" não é endereço https válido.",
                cortar(&url, 60)
            )));
        }
        atalhos.push(AtalhoPlugin {
            rotulo: texto_nao_reservado(
                texto_uma_linha(&a.rotulo, "contribui.atalhos.rotulo", 1, 40)?,
                "contribui.atalhos.rotulo",
            )?,
            url,
        });
    }
    let tema = match c.tema {
        None => None,
        Some(t) => {
            for (k, v) in &t {
                if !TOKENS_TEMA_PLUGIN.contains(&k.as_str()) {
                    return Err(erro_manifesto(format!(
                        "contribui.tema: token \"{}\" desconhecido (aceitos: {}).",
                        cortar(k, 30),
                        TOKENS_TEMA_PLUGIN.join(", ")
                    )));
                }
                if !cor_valida(v) {
                    return Err(erro_manifesto(format!(
                        "contribui.tema.{k}: use cor #rgb ou #rrggbb."
                    )));
                }
            }
            Some(
                t.into_iter()
                    .map(|(k, v)| (k, v.to_ascii_lowercase()))
                    .collect(),
            )
        }
    };

    Ok(ManifestoPlugin {
        formato: FORMATO_MANIFESTO_PLUGIN,
        id,
        nome,
        descricao,
        versao,
        vista,
        permissoes,
        contribui: ContribuicoesPlugin {
            menu,
            atalhos,
            tema,
        },
        processo,
    })
}

// ── Inspeção do pacote ───────────────────────────────────────────────────────────────────────

/// Um arquivo do pacote, já lido do disco pelo núcleo (leitura confinada à área).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArquivoPacotePlugin {
    pub caminho_rel: String,
    pub bytes: Vec<u8>,
}

/// Resultado da inspeção: o que vai para a quarentena e para a tela de revisão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspecaoPlugin {
    pub manifesto: ManifestoPlugin,
    pub manifesto_sha256: String,
    pub arquivos_sha256: BTreeMap<String, String>,
    pub resumo_sha256: String,
    pub bytes_total: usize,
    /// Avisos para a pessoa (não impedem instalar).
    pub alertas: Vec<String>,
}

/// Resumo do pacote: SHA-256 das linhas `caminho\0sha256\n` em ordem de caminho.
pub fn resumo_pacote_plugin(arquivos_sha256: &BTreeMap<String, String>) -> String {
    let mut buf = Vec::new();
    for (c, h) in arquivos_sha256 {
        buf.extend_from_slice(c.as_bytes());
        buf.push(0);
        buf.extend_from_slice(h.as_bytes());
        buf.push(b'\n');
    }
    sha256_hex(&buf)
}

fn erro_pacote(msg: impl Into<String>) -> ErroC4 {
    ErroC4::entidade_improcesavel(ERRO_PLUGIN_PACOTE_INVALIDO, msg)
}

/// Inspeciona um pacote lido: limites, caminhos, tipos, UTF-8 dos textos, manifesto na raiz e a
/// vista presente. Alertas (não impedem): endereço de rede no código (vai ser bloqueado pela CSP) e
/// `<script>` embutido no HTML (a CSP não roda script inline).
pub fn inspecionar_pacote_plugin(
    arquivos: &[ArquivoPacotePlugin],
) -> Result<InspecaoPlugin, ErroC4> {
    if arquivos.is_empty() {
        return Err(erro_pacote(format!(
            "Pasta vazia: falta {NOME_MANIFESTO_PLUGIN}."
        )));
    }
    if arquivos.len() > MAX_ARQUIVOS_PLUGIN {
        return Err(ErroC4::payload_grande(
            ERRO_PLUGIN_PACOTE_GRANDE,
            format!("O plugin passa de {MAX_ARQUIVOS_PLUGIN} arquivos."),
        ));
    }
    let mut total = 0usize;
    let mut hashes = BTreeMap::new();
    let mut manifesto_bytes: Option<&[u8]> = None;
    let mut alertas = BTreeSet::new();
    for a in arquivos {
        if !caminho_plugin_valido(&a.caminho_rel) {
            return Err(erro_pacote(format!(
                "Caminho não aceito no plugin: \"{}\" (letras, números, '.', '_' e '-'; nada oculto).",
                cortar(&a.caminho_rel, 80)
            )));
        }
        let Some(ext) = extensao(&a.caminho_rel) else {
            return Err(erro_pacote(format!(
                "Arquivo sem extensão: \"{}\".",
                cortar(&a.caminho_rel, 80)
            )));
        };
        if tipo_arquivo_plugin(&a.caminho_rel).is_none() {
            return Err(erro_pacote(format!(
                "Tipo de arquivo não aceito no plugin: .{ext} (\"{}\").",
                cortar(&a.caminho_rel, 80)
            )));
        }
        if a.bytes.len() > MAX_BYTES_ARQUIVO_PLUGIN {
            return Err(ErroC4::payload_grande(
                ERRO_PLUGIN_PACOTE_GRANDE,
                format!(
                    "\"{}\" passa de {MAX_BYTES_ARQUIVO_PLUGIN} bytes.",
                    cortar(&a.caminho_rel, 80)
                ),
            ));
        }
        total = total.saturating_add(a.bytes.len());
        if total > MAX_BYTES_PACOTE_PLUGIN {
            return Err(ErroC4::payload_grande(
                ERRO_PLUGIN_PACOTE_GRANDE,
                format!("O plugin passa de {MAX_BYTES_PACOTE_PLUGIN} bytes."),
            ));
        }
        if TEXTO_PLUGIN.contains(&ext.as_str()) {
            let Ok(txt) = std::str::from_utf8(&a.bytes) else {
                return Err(erro_pacote(format!(
                    "\"{}\" não é texto UTF-8.",
                    cortar(&a.caminho_rel, 80)
                )));
            };
            if tem_invisivel(txt) {
                alertas.insert(format!(
                    "\"{}\" tem caractere invisível ou de direção de texto.",
                    cortar(&a.caminho_rel, 80)
                ));
            }
            let baixo = txt.to_ascii_lowercase();
            if baixo.contains("http://")
                || baixo.contains("https://")
                || baixo.contains("ws://")
                || baixo.contains("wss://")
            {
                alertas.insert(
                    "O código cita endereços da internet: a vista não tem rede (a CSP bloqueia)."
                        .to_owned(),
                );
            }
            //  M1: saídas estreitas que a CSP pode não fechar em todo motor.
            for (agulha, oque) in [
                ("rtcpeerconnection", "RTCPeerConnection"),
                ("dns-prefetch", "dns-prefetch"),
                ("preconnect", "preconnect"),
                ("location", "navegação (location)"),
                ("window.open", "window.open"),
            ] {
                if baixo.contains(agulha) {
                    alertas.insert(format!(
                        "O código usa {oque}: a vista fica presa ao próprio pacote e sem rede, \
                         mas isso é tentativa de saída."
                    ));
                }
            }
            if ext == "html" && tem_script_embutido(&baixo) {
                alertas.insert(format!(
                    "\"{}\" tem <script> embutido: não roda (use arquivo .js).",
                    cortar(&a.caminho_rel, 80)
                ));
            }
        }
        if a.caminho_rel == NOME_MANIFESTO_PLUGIN {
            manifesto_bytes = Some(&a.bytes);
        }
        if hashes
            .insert(a.caminho_rel.clone(), sha256_hex(&a.bytes))
            .is_some()
        {
            return Err(erro_pacote(format!(
                "Arquivo repetido: \"{}\".",
                cortar(&a.caminho_rel, 80)
            )));
        }
    }
    let Some(mb) = manifesto_bytes else {
        return Err(erro_pacote(format!(
            "Falta {NOME_MANIFESTO_PLUGIN} na raiz da pasta do plugin."
        )));
    };
    let manifesto = parsear_manifesto_plugin(mb)?;
    for d in &manifesto.permissoes {
        if d.escopo.conversas == Some(ModoConversasPlugin::TodasDaArea) {
            alertas.insert(format!(
                "{} pede todas as tuas conversas desta área (escopo amplo).",
                d.permissao.as_str()
            ));
        }
    }
    if let Some(v) = &manifesto.vista
        && !hashes.contains_key(&v.entrada)
    {
        return Err(erro_manifesto(format!(
            "vista.entrada \"{}\" não está na pasta do plugin.",
            v.entrada
        )));
    }
    if let Some(p) = &manifesto.processo {
        if !hashes.contains_key(&p.entrada) {
            return Err(erro_manifesto(format!(
                "processo.entrada \"{}\" não está na pasta do plugin.",
                p.entrada
            )));
        }
        alertas.insert(
            "Este plugin roda um processo no servidor (nível 3): só quem administra a instalação \
             instala e liga, e o processo não tem rede nem disco próprio."
                .to_owned(),
        );
    }
    let manifesto_sha256 = sha256_hex(mb);
    let resumo_sha256 = resumo_pacote_plugin(&hashes);
    Ok(InspecaoPlugin {
        manifesto,
        manifesto_sha256,
        arquivos_sha256: hashes,
        resumo_sha256,
        bytes_total: total,
        alertas: alertas.into_iter().collect(),
    })
}

/// `<script` sem `src=` na mesma tag (aproximação textual, só para alerta).
fn tem_script_embutido(html_minusculo: &str) -> bool {
    let mut resto = html_minusculo;
    while let Some(i) = resto.find("<script") {
        let depois = &resto[i..];
        let fim = depois.find('>').unwrap_or(depois.len());
        if !depois[..fim].contains("src=") {
            return true;
        }
        resto = &depois[fim..];
    }
    false
}

// ── Concessões ───────────────────────────────────────────────────────────────────────────────

/// O que a pessoa concede na instalação (só o que o manifesto declara, dentro do escopo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConcessaoPedida {
    pub permissao: PermissaoPlugin,
    /// Só para `arquivos.ler`: subconjunto não vazio das `pastas` do escopo.
    #[serde(default)]
    pub pastas: Vec<String>,
    /// : só para escopo `escolhidas`: 1..`maximo` conversas da pessoa na área (o núcleo
    /// confere que são dela e da área; aqui só a forma).
    #[serde(default)]
    pub conversas: Vec<String>,
}

/// Concessão conferida, pronta para gravar (`escopo` vai em `plugins_concessoes.escopo_json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConcessaoConferida {
    pub permissao: PermissaoPlugin,
    pub escopo: serde_json::Value,
}

fn erro_concessao(msg: impl Into<String>) -> ErroC4 {
    ErroC4::entidade_improcesavel(ERRO_PLUGIN_CONCESSAO_INVALIDA, msg)
}

/// Confere as concessões pedidas contra o manifesto: nada fora do declarado, sem repetição e
/// dentro do escopo declarado. Devolve o `escopo` a gravar
/// (`plugins_concessoes.escopo_json`): `{ pastas, padroes }`, `{ conversas }` ou
/// `{ todas_da_area: true }`.
pub fn conferir_concessoes(
    manifesto: &ManifestoPlugin,
    pedidas: &[ConcessaoPedida],
) -> Result<Vec<ConcessaoConferida>, ErroC4> {
    let mut vistas = BTreeSet::new();
    let mut saida = Vec::with_capacity(pedidas.len());
    for c in pedidas {
        let nome = c.permissao.as_str();
        let Some(d) = manifesto.declarada(c.permissao) else {
            return Err(erro_concessao(format!(
                "{nome} não está nas permissões do manifesto."
            )));
        };
        if !vistas.insert(c.permissao) {
            return Err(erro_concessao(format!("{nome} repetida.")));
        }
        let escopo = if c.permissao == PermissaoPlugin::ArquivosLer {
            if !c.conversas.is_empty() {
                return Err(erro_concessao(format!("{nome}: conversas não vale aqui.")));
            }
            //  M6: lista vazia nega (falha fechada); a tela manda sempre a lista explícita.
            if c.pastas.is_empty() {
                return Err(erro_concessao(
                    "arquivos.ler exige pastas: escolha ao menos uma do escopo.",
                ));
            }
            let mut ps = BTreeSet::new();
            for p in &c.pastas {
                let n = normalizar_pasta_leitura(p).map_err(|e| erro_concessao(e.mensagem))?;
                if !d.escopo.pastas.contains(&n) {
                    return Err(erro_concessao(format!(
                        "arquivos.ler: \"{n}\" não está nas pastas do escopo do manifesto."
                    )));
                }
                ps.insert(n);
            }
            serde_json::json!({
                "pastas": ps.into_iter().collect::<Vec<_>>(),
                "padroes": d.escopo.padroes,
            })
        } else {
            if !c.pastas.is_empty() {
                return Err(erro_concessao(format!(
                    "{nome}: pastas só valem para arquivos.ler."
                )));
            }
            match (d.escopo.conversas, d.escopo.maximo) {
                (Some(ModoConversasPlugin::TodasDaArea), _) => {
                    if !c.conversas.is_empty() {
                        return Err(erro_concessao(format!(
                            "{nome}: escopo todas_da_area não leva conversas."
                        )));
                    }
                    serde_json::json!({ "todas_da_area": true })
                }
                (Some(ModoConversasPlugin::Escolhidas), Some(maximo)) => {
                    let mut cs = BTreeSet::new();
                    for cv in &c.conversas {
                        let t = cv.trim();
                        if t.is_empty()
                            || t.len() > MAX_BYTES_ID_CONVERSA_PLUGIN
                            || t.chars().any(char::is_control)
                        {
                            return Err(erro_concessao(format!(
                                "{nome}: id de conversa inválido."
                            )));
                        }
                        cs.insert(t.to_owned());
                    }
                    let n = u32::try_from(cs.len()).unwrap_or(u32::MAX);
                    if n == 0 || n > maximo {
                        return Err(erro_concessao(format!(
                            "{nome}: escolha de 1 a {maximo} conversas."
                        )));
                    }
                    serde_json::json!({ "conversas": cs.into_iter().collect::<Vec<_>>() })
                }
                _ => {
                    return Err(erro_concessao(format!(
                        "{nome}: o manifesto não declara escopo válido."
                    )));
                }
            }
        };
        saida.push(ConcessaoConferida {
            permissao: c.permissao,
            escopo,
        });
    }
    saida.sort_by_key(|c| c.permissao);
    Ok(saida)
}

/// Pastas concedidas de `arquivos.ler`, lidas do `escopo_json` gravado (forma inválida → nenhuma).
pub fn pastas_do_escopo(escopo_json: &str) -> Vec<String> {
    serde_json::from_str::<serde_json::Value>(escopo_json)
        .ok()
        .and_then(|v| {
            v.get("pastas")?.as_array().map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .filter_map(|p| normalizar_pasta_leitura(p).ok())
                    .collect()
            })
        })
        .unwrap_or_default()
}

// ── Ponte ────────────────────────────────────────────────────────────────────────────────────

/// Ações da ponte (lista fechada) e a permissão que cada uma exige.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcaoPontePlugin {
    #[serde(rename = "conversas.listar")]
    ConversasListar,
    #[serde(rename = "conversa.abrir")]
    ConversaAbrir,
    #[serde(rename = "mensagem.rascunho")]
    MensagemRascunho,
    #[serde(rename = "arquivo.ler")]
    ArquivoLer,
    /// Nível 3 (F4): a vista chama o processo do próprio plugin. Sem concessão: vale só para
    /// plugin com `processo` ligado, do dono administrador.
    #[serde(rename = "app.chamar")]
    AppChamar,
}

impl AcaoPontePlugin {
    /// Permissão concedida que a ação exige. `None`: a ação não usa concessão (`app.chamar`).
    pub const fn permissao(self) -> Option<PermissaoPlugin> {
        match self {
            AcaoPontePlugin::ConversasListar => Some(PermissaoPlugin::ConversasLer),
            AcaoPontePlugin::ConversaAbrir => Some(PermissaoPlugin::ConversaAbrir),
            AcaoPontePlugin::MensagemRascunho => Some(PermissaoPlugin::MensagemRascunho),
            AcaoPontePlugin::ArquivoLer => Some(PermissaoPlugin::ArquivosLer),
            AcaoPontePlugin::AppChamar => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            AcaoPontePlugin::ConversasListar => "conversas.listar",
            AcaoPontePlugin::ConversaAbrir => "conversa.abrir",
            AcaoPontePlugin::MensagemRascunho => "mensagem.rascunho",
            AcaoPontePlugin::ArquivoLer => "arquivo.ler",
            AcaoPontePlugin::AppChamar => "app.chamar",
        }
    }
}

/// Teto do texto de rascunho (como `apps_rascunhos`).
pub const MAX_BYTES_RASCUNHO_PLUGIN: usize = 16 * 1024;
/// Teto da leitura de arquivo pela ponte.
pub const MAX_BYTES_LEITURA_PLUGIN: usize = 256 * 1024;

/// Texto de rascunho vindo do plugin: 1..=16 KiB, sem NUL. Devolve os sinais M-73 achados (a tela
/// mostra; não recusa, porque quem decide mandar é a pessoa).
pub fn conferir_rascunho_plugin(texto: &str) -> Result<Vec<&'static str>, ErroC4> {
    if texto.trim().is_empty() || texto.len() > MAX_BYTES_RASCUNHO_PLUGIN || texto.contains('\0') {
        return Err(ErroC4::entidade_improcesavel(
            "plugin.rascunho_invalido",
            format!("Rascunho deve ter de 1 a {MAX_BYTES_RASCUNHO_PLUGIN} bytes, sem NUL."),
        ));
    }
    Ok(nucleo_agenda::c6::redacao::detectar_sinais_m73(texto))
}

// ------------------------------------------------------------ argumentos da ponte (M3)

/// Teto de `limite` em `conversas.listar`: fora de `1..=50` é `400`, não ajuste silencioso.
pub const MAX_LIMITE_CONVERSAS_PONTE: u64 = 50;
/// Teto do id de conversa em `args.conversa`.
pub const MAX_BYTES_CONVERSA_PONTE: usize = 128;
/// Teto do caminho em `args.caminho`.
pub const MAX_BYTES_CAMINHO_PONTE: usize = 512;
/// Código de `args` fora do esquema da ação.
pub const ERRO_PLUGIN_ARGS_INVALIDOS: &str = "plugin.args_invalidos";

/// Argumentos já conferidos, por ação. O servidor usa só isto (nunca o `Value` cru).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgsPontePlugin {
    ConversasListar {
        limite: Option<u64>,
    },
    ConversaAbrir {
        conversa: String,
    },
    MensagemRascunho {
        texto: String,
        conversa: Option<String>,
    },
    ArquivoLer {
        caminho: String,
    },
    /// Nível 3 (F4): só as chaves aceitas (`caminho`, `corpo`); o servidor confere o resto ao
    /// repassar ao processo do plugin.
    AppChamar {
        args: serde_json::Value,
    },
}

fn erro_args(msg: impl Into<String>) -> ErroC4 {
    ErroC4::entrada_invalida(ERRO_PLUGIN_ARGS_INVALIDOS, msg)
}

fn texto_arg(
    m: &serde_json::Map<String, serde_json::Value>,
    campo: &str,
    max: usize,
    obrigatorio: bool,
) -> Result<Option<String>, ErroC4> {
    match m.get(campo) {
        None | Some(serde_json::Value::Null) if !obrigatorio => Ok(None),
        None | Some(serde_json::Value::Null) => {
            Err(erro_args(format!("args.{campo} é obrigatório."))
                .com_campo(format!("args.{campo}")))
        }
        Some(serde_json::Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() && obrigatorio {
                return Err(erro_args(format!("args.{campo} é obrigatório."))
                    .com_campo(format!("args.{campo}")));
            }
            if t.len() > max || t.contains('\0') {
                return Err(erro_args(format!("args.{campo} passa de {max} bytes."))
                    .com_campo(format!("args.{campo}")));
            }
            Ok((!t.is_empty()).then(|| t.to_owned()))
        }
        Some(_) => {
            Err(erro_args(format!("args.{campo} tem de ser texto."))
                .com_campo(format!("args.{campo}")))
        }
    }
}

/// `args` de cada ação, campo a campo (M3): objeto (ou ausente), só os campos da ação,
/// tipos e tetos fixos. Campo desconhecido, tipo errado ou `limite` fora de `1..=50` → `400
/// plugin.args_invalidos` (antes nada disso era recusado: `limite` era ajustado em silêncio).
/// O texto do rascunho mantém o próprio código (`plugin.rascunho_invalido`, `422`).
pub fn conferir_args_ponte(
    acao: AcaoPontePlugin,
    args: &serde_json::Value,
) -> Result<ArgsPontePlugin, ErroC4> {
    let vazio = serde_json::Map::new();
    let m = match args {
        serde_json::Value::Null => &vazio,
        serde_json::Value::Object(m) => m,
        _ => return Err(erro_args("args tem de ser objeto.")),
    };
    let aceitos: &[&str] = match acao {
        AcaoPontePlugin::ConversasListar => &["limite"],
        AcaoPontePlugin::ConversaAbrir => &["conversa"],
        AcaoPontePlugin::MensagemRascunho => &["texto", "conversa"],
        AcaoPontePlugin::ArquivoLer => &["caminho"],
        AcaoPontePlugin::AppChamar => &["caminho", "corpo"],
    };
    if let Some(k) = m.keys().find(|k| !aceitos.contains(&k.as_str())) {
        return Err(erro_args(format!(
            "args.{} não existe em {}.",
            cortar(k, 40),
            acao.as_str()
        )));
    }
    Ok(match acao {
        AcaoPontePlugin::ConversasListar => {
            let limite = match m.get("limite") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(n) if (1..=MAX_LIMITE_CONVERSAS_PONTE).contains(&n) => Some(n),
                    _ => {
                        return Err(erro_args(format!(
                            "args.limite tem de ser inteiro de 1 a {MAX_LIMITE_CONVERSAS_PONTE}."
                        ))
                        .com_campo("args.limite"));
                    }
                },
            };
            ArgsPontePlugin::ConversasListar { limite }
        }
        AcaoPontePlugin::ConversaAbrir => ArgsPontePlugin::ConversaAbrir {
            conversa: texto_arg(m, "conversa", MAX_BYTES_CONVERSA_PONTE, true)?.unwrap_or_default(),
        },
        AcaoPontePlugin::MensagemRascunho => {
            let texto = match m.get("texto") {
                Some(serde_json::Value::String(s)) => s.clone(),
                None | Some(serde_json::Value::Null) => String::new(),
                Some(_) => {
                    return Err(erro_args("args.texto tem de ser texto.").com_campo("args.texto"));
                }
            };
            conferir_rascunho_plugin(&texto)?;
            ArgsPontePlugin::MensagemRascunho {
                texto,
                conversa: texto_arg(m, "conversa", MAX_BYTES_CONVERSA_PONTE, false)?,
            }
        }
        AcaoPontePlugin::AppChamar => ArgsPontePlugin::AppChamar {
            args: serde_json::Value::Object(m.clone()),
        },
        AcaoPontePlugin::ArquivoLer => ArgsPontePlugin::ArquivoLer {
            caminho: texto_arg(m, "caminho", MAX_BYTES_CAMINHO_PONTE, true)?.unwrap_or_default(),
        },
    })
}

// ------------------------------------------------------------ casca intermediária (A1)

/// Script fixo da casca intermediária do núcleo (`plugins.<dominio>/c/<uid>/<resumo>`).
///
/// O portal emoldura a casca, não a vista. A casca:
/// - lê a URL da vista de `<meta name="orq-vista">` (escrita pelo servidor) e só aceita caminho
///   `/p/...`; cria o iframe com `sandbox="allow-scripts"`, `referrerpolicy="no-referrer"`, sem
///   `allow`, com o `sandbox` gravado antes do `src`;
/// - recebe **uma vez** um `MessagePort` do portal (`{ tipo: "orq:canal" }`, `event.source ===
///   window.parent`); outra entrega é ignorada;
/// - repassa ao portal só mensagem cujo `event.source` é o `contentWindow` do iframe (nunca
///   `null`), já reduzida a JSON puro de até 64 KiB (nada de `ArrayBuffer`, `Map` ou objeto
///   gigante chega ao portal), e devolve à vista o que vem pela porta. Até a porta chegar guarda
///   no máximo 16.
///
/// A navegação da vista fica presa ao pacote pelo `frame-src` da casca, com caminho
/// ([`csp_casca_plugin`]); a vista em sandbox não navega a casca. Nada aqui muda por plugin: o
/// `sha256` deste texto vai no `script-src` da casca.
pub const SCRIPT_CASCA_PLUGIN: &str = r#"(function () {
  "use strict";
  var m = document.querySelector('meta[name="orq-vista"]');
  var u = m ? m.getAttribute("content") : null;
  if (!u || u.indexOf("/p/") !== 0) { return; }
  document.documentElement.style.cssText = "height:100%;margin:0;overflow:hidden";
  document.body.style.cssText = "height:100%;margin:0;overflow:hidden";
  var f = document.createElement("iframe");
  f.setAttribute("sandbox", "allow-scripts");
  f.setAttribute("referrerpolicy", "no-referrer");
  f.setAttribute("title", "Vista do plugin");
  f.style.cssText = "border:0;display:block;width:100%;height:100%";
  var porta = null;
  var fila = [];
  window.addEventListener("message", function (e) {
    if (porta === null && e.source !== null && e.source === window.parent &&
        e.data && e.data.tipo === "orq:canal" && e.ports && e.ports.length === 1) {
      porta = e.ports[0];
      porta.onmessage = function (ev) {
        if (f.contentWindow) { f.contentWindow.postMessage(ev.data, "*"); }
      };
      for (var i = 0; i < fila.length; i++) { porta.postMessage(fila[i]); }
      fila = [];
      return;
    }
    if (e.source === null || f.contentWindow === null || e.source !== f.contentWindow) { return; }
    var t;
    try { t = JSON.stringify(e.data); } catch (x) { return; }
    if (typeof t !== "string" || t.length > 65536) { return; }
    var d = JSON.parse(t);
    if (porta !== null) { porta.postMessage(d); } else if (fila.length < 16) { fila.push(d); }
  });
  f.src = u;
  document.body.appendChild(f);
})();"#;

/// CSP da casca intermediária: nada além do script fixo (por hash) e do estilo do tema (por
/// hash, ou nenhum), sem rede, `frame-src` **com caminho**
/// (`https://plugins.<dominio>/p/<uid>/<resumo>/`: a vista só navega dentro do próprio pacote),
/// `sandbox allow-scripts` (origem opaca) e só o portal emoldura. `hash_script` é
/// `sha256-<base64>` de [`SCRIPT_CASCA_PLUGIN`]; `hash_estilo`, o do bloco de
/// [`estilo_casca_plugin`] (`None`: `style-src 'none'`).
pub fn csp_casca_plugin(
    origem_portal: &str,
    fonte_vista: &str,
    hash_script: &str,
    hash_estilo: Option<&str>,
) -> String {
    let fonte_estilo = hash_estilo.map_or_else(|| "'none'".to_owned(), |h| format!("'{h}'"));
    format!(
        "default-src 'none'; script-src '{hash_script}'; style-src {fonte_estilo}; img-src 'none'; \
         font-src 'none'; media-src 'none'; connect-src 'none'; form-action 'none'; \
         base-uri 'none'; object-src 'none'; worker-src 'none'; manifest-src 'none'; \
         frame-src {fonte_vista}; child-src {fonte_vista}; webrtc 'block'; \
         sandbox allow-scripts; frame-ancestors {origem_portal}"
    )
}

/// Luminância relativa (WCAG 2) de uma cor `#rgb`/`#rrggbb` já validada.
fn luminancia(cor: &str) -> Option<f64> {
    let h = cor.strip_prefix('#')?;
    let cheio: String = if h.len() == 3 {
        h.chars().flat_map(|c| [c, c]).collect()
    } else {
        h.to_owned()
    };
    if cheio.len() != 6 {
        return None;
    }
    let canal = |i: usize| -> Option<f64> {
        let v = f64::from(u8::from_str_radix(cheio.get(i..i + 2)?, 16).ok()?) / 255.0;
        Some(if v <= 0.039_28 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        })
    };
    Some(0.2126 * canal(0)? + 0.7152 * canal(2)? + 0.0722 * canal(4)?)
}

/// Contraste WCAG entre duas cores (`1.0..=21.0`).
pub fn contraste_cores(a: &str, b: &str) -> Option<f64> {
    let (la, lb) = (luminancia(a)?, luminancia(b)?);
    let (claro, escuro) = if la >= lb { (la, lb) } else { (lb, la) };
    Some((claro + 0.05) / (escuro + 0.05))
}

/// Contraste mínimo do par `texto`/`fundo` do tema (abaixo disso o par é descartado).
pub const CONTRASTE_MINIMO_TEMA_PLUGIN: f64 = 4.5;

/// Bloco de estilo da casca com o tema do plugin (pedido das telas: tema aplicado na
/// casca, não por `style` no portal). Só os tokens de [`TOKENS_TEMA_PLUGIN`] com cor válida viram
/// variáveis `--plugin-<token>`; o par `texto`/`fundo` com contraste abaixo de
/// [`CONTRASTE_MINIMO_TEMA_PLUGIN`] sai inteiro. Com `fundo`, a casca pinta o próprio fundo.
/// `None` quando não sobra nada. O texto só tem o molde fixo e `#` + hex: a CSP libera por hash.
pub fn estilo_casca_plugin(tema: Option<&BTreeMap<String, String>>) -> Option<String> {
    let tema = tema?;
    let par_ruim = match (tema.get("texto"), tema.get("fundo")) {
        (Some(t), Some(f)) => {
            contraste_cores(t, f).is_none_or(|c| c < CONTRASTE_MINIMO_TEMA_PLUGIN)
        }
        _ => false,
    };
    let mut vars = String::new();
    let mut fundo = None;
    for token in TOKENS_TEMA_PLUGIN {
        if par_ruim && (*token == "texto" || *token == "fundo") {
            continue;
        }
        let Some(cor) = tema.get(*token).filter(|c| cor_valida(c)) else {
            continue;
        };
        let cor = cor.to_ascii_lowercase();
        vars.push_str(&format!("--plugin-{}:{cor};", token.replace('_', "-")));
        if *token == "fundo" {
            fundo = Some(cor);
        }
    }
    if vars.is_empty() {
        return None;
    }
    let mut css = format!(":root{{{vars}}}");
    if let Some(f) = fundo {
        css.push_str(&format!("html,body{{background:{f}}}"));
    }
    Some(css)
}

/// HTML fixo da casca. `url_vista` é `/p/<uid>/<resumo>/<entrada>?b=<bilhete>`, montada só de
/// hex e de caminho que passou em [`caminho_plugin_valido`] (nenhum caractere a escapar); mesmo
/// assim o texto é recusado se trouxer algo fora de `[A-Za-z0-9/._?=-]`. `estilo` é o de
/// [`estilo_casca_plugin`]; recusado se trouxer algo fora do molde (`[a-z0-9#:;{},-]`).
pub fn html_casca_plugin(url_vista: &str, estilo: Option<&str>) -> Option<String> {
    let ok = url_vista.starts_with("/p/")
        && url_vista.bytes().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'/' | b'.' | b'_' | b'-' | b'?' | b'=')
        });
    let estilo_ok = estilo.is_none_or(|e| {
        e.bytes().all(|c| {
            c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(c, b'#' | b':' | b';' | b'{' | b'}' | b',' | b'-')
        })
    });
    (ok && estilo_ok).then(|| {
        let bloco = estilo
            .map(|e| format!("<style>{e}</style>"))
            .unwrap_or_default();
        format!(
            "<!doctype html><html lang=\"pt-BR\"><head><meta charset=\"utf-8\">\
             <meta name=\"referrer\" content=\"no-referrer\">\
             <meta name=\"orq-vista\" content=\"{url_vista}\"><title>Plugin</title>{bloco}</head>\
             <body><script>{SCRIPT_CASCA_PLUGIN}</script></body></html>"
        )
    })
}
