//! Item do cofre para uso por agente (M-a, migração 084; `docs/cofre-e-modo-codigo.md` §2.1–§2.5).
//!
//! - **Modelo do item**: `tipo` (senha · env · api · oauth), `uso` (intermediado · processo),
//!   `alvos` (origens `https://host[:porta]` e `conector:<slug>` onde o servidor aceita pôr o valor)
//!   e `area_id` (nulo = todas as áreas do dono). Quem gere: o dono da chave pessoal; nas chaves do
//!   time, restritas e de app, administrador.
//! - **Concessão**: quem pode usar além do dono, por pessoa ou por agente (funcionário), com área e
//!   prazo opcionais. Imutável; revogação uma vez só, com o motivo conferido no banco.
//! - **Regra de uso pelo agente** (decisão registrada): o agente de uma conversa da pessoa `P`
//!   (funcionário `F`, ou nenhum) usa o item `K` se a área confere e (`K` é chave pessoal de `P`, ou
//!   há concessão viva de `K` para `P`, ou para `F`). Chave do time, restrita ou de app só chega a
//!   agente por concessão: ver a chave na tela não basta para um agente usá-la.
//! - **Abertura**: só pelo servidor, conferindo `uso` e `alvo` (intermediado: a origem tem de estar
//!   em `alvos`; processo: `uso = processo`). Toda abertura, aceita ou negada, vai à auditoria do C5
//!   sem valor, com `como` (`intermediado:<host>`, `processo:<executável>`, `conector:<slug>`).

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::*;

/// Teto de alvos por item (o CHECK da 084 também barra acima disso).
pub const MAX_ALVOS_ITEM_COFRE: usize = 16;
/// Teto de campos declarados por pedido ou item de cofre (CHECK da migração 124).
pub const MAX_CAMPOS_ITEM_COFRE: usize = 16;

fn tipo_campo_padrao() -> String {
    "senha".to_owned()
}

fn bool_verdadeiro() -> bool {
    true
}

/// Definição de um campo declarado pela conversa ao pedir uma credencial (`chaves_pedidos.campos_json`).
/// Mesmo campos com `secreto = false` (ex.: e-mail, CPF, usuário) ficam cifrados em `campos_enc`
/// no Cofre e nunca voltam ao agente nem em GET — só o nome/rótulo/sufixo mascarado volta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampoDeclaradoChave {
    pub chave: String,
    pub rotulo: String,
    #[serde(default = "tipo_campo_padrao")]
    pub tipo: String,
    #[serde(default = "bool_verdadeiro")]
    pub obrigatorio: bool,
    #[serde(default = "bool_verdadeiro")]
    pub secreto: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dica: String,
}

/// Metadado de um campo guardado em `chaves_cofre.campos_meta_json` (ZERO valores em claro).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampoSalvoMeta {
    pub chave: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rotulo: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tipo: String,
    pub tipo_valor: TipoValorChave,
    pub sufixo_mascarado: String,
}

/// Entrada cifrada dentro de `chaves_cofre.campos_enc` (nunca exposta fora da abertura segura).
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct CampoArmazenadoEnc {
    pub tv: String,
    pub v: String,
}

/// Declaração estruturada enviada pela conversa em `orq.chave.pedir`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeclaracaoPedidoChave {
    pub tipo: TipoItemCofre,
    pub uso: UsoItemCofre,
    pub alvos: Vec<String>,
    pub campos: Vec<CampoDeclaradoChave>,
}

/// Opções extras ao gravar ou atender pedido de chave em 1 transação (sem exposição em `Debug`).
#[derive(Clone, Default)]
pub struct OpcoesSalvarChaveExtras {
    pub tipo: Option<TipoItemCofre>,
    pub uso: Option<UsoItemCofre>,
    pub alvos: Option<Vec<String>>,
    pub campos: std::collections::BTreeMap<String, String>,
    pub definicoes_campos: Vec<CampoDeclaradoChave>,
}

impl std::fmt::Debug for OpcoesSalvarChaveExtras {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let nomes: Vec<&str> = self.campos.keys().map(String::as_str).collect();
        f.debug_struct("OpcoesSalvarChaveExtras")
            .field("tipo", &self.tipo)
            .field("uso", &self.uso)
            .field("alvos", &self.alvos)
            .field("campos_chaves", &nomes)
            .finish()
    }
}

/// Valida o identificador de um campo declarado (`[a-z0-9_-]{1,32}`, iniciando por alfanumérico).
pub fn validar_chave_campo(chave: &str) -> Result<String, ErroC5> {
    let c = chave.trim().to_ascii_lowercase();
    let ok = !c.is_empty()
        && c.len() <= 32
        && c.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && c.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !ok {
        return Err(ErroC5::invalido(
            "chave.campo_invalido",
            "Identificador de campo deve usar apenas a-z, 0-9, _ ou - (1 a 32 caracteres).",
        ));
    }
    Ok(c)
}

/// Valida e normaliza a lista de campos declarados pela conversa (`0..=16`, chaves únicas).
pub fn validar_campos_declarados(
    campos: &[CampoDeclaradoChave],
) -> Result<Vec<CampoDeclaradoChave>, ErroC5> {
    if campos.len() > MAX_CAMPOS_ITEM_COFRE {
        return Err(ErroC5::invalido(
            "chave.campos_excesso",
            format!("No máximo {MAX_CAMPOS_ITEM_COFRE} campos declarados por item."),
        ));
    }
    let mut vistos = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(campos.len());
    for c in campos {
        let chave = validar_chave_campo(&c.chave)?;
        if !vistos.insert(chave.clone()) {
            return Err(ErroC5::invalido(
                "chave.campo_duplicado",
                format!("Campo declarado duplicado: {chave}."),
            ));
        }
        let rotulo = validar_identificador_simples(&c.rotulo, "rotulo_campo", 80)?;
        let tipo_norm = c.tipo.trim().to_ascii_lowercase();
        let tipo = match tipo_norm.as_str() {
            "" => {
                if c.secreto {
                    "senha".to_owned()
                } else {
                    "texto".to_owned()
                }
            }
            "texto" | "email" | "senha" | "totp" | "multilinha" => tipo_norm,
            _ => {
                return Err(ErroC5::invalido(
                    "chave.campo_tipo_invalido",
                    "Tipo de campo declarado: texto, email, senha, totp ou multilinha.",
                ));
            }
        };
        let dica_trim = c.dica.trim();
        let dica = if dica_trim.is_empty() {
            String::new()
        } else {
            validar_identificador_simples(dica_trim, "dica_campo", 160)?
        };
        out.push(CampoDeclaradoChave {
            chave,
            rotulo,
            tipo,
            obrigatorio: c.obrigatorio,
            secreto: c.secreto,
            dica,
        });
    }
    Ok(out)
}

/// Campos padrão sugeridos quando a conversa declara `tipo = senha` sem listar campos próprios.
pub fn campos_padrao_para_tipo(tipo: TipoItemCofre) -> Vec<CampoDeclaradoChave> {
    if tipo != TipoItemCofre::Senha {
        return Vec::new();
    }
    vec![
        CampoDeclaradoChave {
            chave: "usuario".to_owned(),
            rotulo: "E-mail, CPF ou usuário".to_owned(),
            tipo: "texto".to_owned(),
            obrigatorio: false,
            secreto: false,
            dica: "Como tu entra no site (fica só no Cofre, nunca vai pro chat)".to_owned(),
        },
        CampoDeclaradoChave {
            chave: "senha".to_owned(),
            rotulo: "Senha".to_owned(),
            tipo: "senha".to_owned(),
            obrigatorio: true,
            secreto: true,
            dica: String::new(),
        },
        CampoDeclaradoChave {
            chave: "totp".to_owned(),
            rotulo: "2FA / TOTP (opcional)".to_owned(),
            tipo: "totp".to_owned(),
            obrigatorio: false,
            secreto: true,
            dica: "Referência pass://…/totp ou segredo 2FA".to_owned(),
        },
    ]
}

/// Escolhe o valor principal (para `valor_enc` e retrocompatibilidade) a partir de `valor` direto
/// ou do mapa de `campos` enviados.
pub(super) fn escolher_valor_principal(
    valor_direto: &str,
    campos: &std::collections::BTreeMap<String, String>,
) -> String {
    if !valor_direto.trim().is_empty() {
        return valor_direto.to_owned();
    }
    for pref in ["senha", "password", "secret", "token", "api_key", "chave"] {
        if let Some(v) = campos.get(pref)
            && !v.trim().is_empty()
        {
            return v.clone();
        }
    }
    for v in campos.values() {
        if !v.trim().is_empty() {
            return v.clone();
        }
    }
    String::new()
}

/// Valida e cifra o mapa de campos (`campos_enc` via HKDF-v2) e monta `campos_meta_json` (zero valores).
pub(super) fn preparar_campos_cifrados(
    cofre_hkdf: &Cofre,
    escopo_cifra: &EscopoCofre,
    provedor_cofre: ProvedorCofre,
    campos_valores: &std::collections::BTreeMap<String, String>,
    definicoes: &[CampoDeclaradoChave],
) -> Result<(Option<String>, String, Vec<CampoSalvoMeta>), ErroC5> {
    let mut limpos: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for (k, v) in campos_valores {
        let chave = validar_chave_campo(k)?;
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        validar_valor_segredo(val)?;
        limpos.insert(chave, v.clone());
    }
    if limpos.is_empty() {
        return Ok((None, "[]".to_owned(), Vec::new()));
    }
    if limpos.len() > MAX_CAMPOS_ITEM_COFRE {
        return Err(ErroC5::invalido(
            "chave.campos_excesso",
            format!("No máximo {MAX_CAMPOS_ITEM_COFRE} campos por item."),
        ));
    }

    let mut mapa_enc: std::collections::BTreeMap<String, CampoArmazenadoEnc> =
        std::collections::BTreeMap::new();
    let mut metas: Vec<CampoSalvoMeta> = Vec::with_capacity(limpos.len());

    // Mantém a ordem das definições declaradas primeiro, e extras em ordem alfabética.
    let mut ordem: Vec<String> = Vec::with_capacity(limpos.len());
    for d in definicoes {
        if let Ok(k) = validar_chave_campo(&d.chave)
            && limpos.contains_key(&k)
            && !ordem.contains(&k)
        {
            ordem.push(k);
        }
    }
    for k in limpos.keys() {
        if !ordem.contains(k) {
            ordem.push(k.clone());
        }
    }

    for chave in ordem {
        let Some(val) = limpos.get(&chave) else {
            continue;
        };
        let def = definicoes
            .iter()
            .find(|d| d.chave.eq_ignore_ascii_case(&chave));
        let rotulo = def.map(|d| d.rotulo.clone()).unwrap_or_default();
        let tipo = def.map(|d| d.tipo.clone()).unwrap_or_default();
        let aparado = val.trim();
        let (tv, valor_guardar, sufixo) =
            if provedor_cofre == ProvedorCofre::ProtonPass && aparado.starts_with("pass://") {
                let ref_p = ReferenciaProtonPass::parsear(aparado)?;
                (
                    TipoValorChave::ReferenciaExterna,
                    ref_p.canonica(),
                    ref_p.sufixo_mascarado(),
                )
            } else {
                (
                    TipoValorChave::SecretoLocal,
                    val.clone(),
                    calcular_sufixo_mascarado(aparado),
                )
            };
        mapa_enc.insert(
            chave.clone(),
            CampoArmazenadoEnc {
                tv: tv.as_str().to_owned(),
                v: valor_guardar,
            },
        );
        metas.push(CampoSalvoMeta {
            chave,
            rotulo,
            tipo,
            tipo_valor: tv,
            sufixo_mascarado: sufixo,
        });
    }

    let json_enc = Zeroizing::new(
        serde_json::to_string(&mapa_enc)
            .map_err(|e| ErroC5::interno("chave.serializar_campos", e.to_string()))?,
    );
    let campos_enc = cofre_hkdf
        .cifrar_no_escopo(escopo_cifra, json_enc.as_str())
        .map_err(|_| {
            ErroC5::indisponivel(
                "cofre.chave_mestra_indisponivel",
                "Chave mestra HKDF indisponível para cifrar campos do cofre.",
            )
        })?;
    let meta_json = serde_json::to_string(&metas).unwrap_or_else(|_| "[]".to_owned());
    Ok((Some(campos_enc), meta_json, metas))
}

/// Extrai lista de `CampoSalvoMeta` de `campos_meta_json`.
pub(super) fn campos_meta_de(json_txt: &str) -> Vec<CampoSalvoMeta> {
    serde_json::from_str::<Vec<CampoSalvoMeta>>(json_txt).unwrap_or_default()
}

/// Metadado seguro de um item já existente no Proton Pass para sugestão ao agente (ZERO segredos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SugestaoProtonAgente {
    pub cofre_id: String,
    pub cofre_nome: String,
    pub cofre_vault: String,
    pub titulo: String,
    pub tipo: String,
    pub urls: Vec<String>,
    pub campos: Vec<String>,
    pub referencia_sugerida: String,
}

const STOPWORDS_PROTON: &[&str] = &[
    "https", "http", "www", "com", "net", "org", "gov", "edu", "br", "app", "dev", "io", "key",
    "token", "secret", "senha", "pass", "password", "api", "auth", "cred", "chave", "tipo",
    "alvo", "alvos", "url", "site", "login", "conta", "usuario", "user", "para", "com", "das",
    "dos", "que", "uma", "por", "sem",
];

fn extrair_tokens_busca_proton(texto_low: &str) -> Vec<String> {
    let mut todos: Vec<String> = Vec::new();
    for parte in texto_low.split(|c: char| !c.is_ascii_alphanumeric()) {
        if parte.len() >= 3 && !todos.iter().any(|t| t == parte) {
            todos.push(parte.to_owned());
        }
    }
    let filtrados: Vec<String> = todos
        .iter()
        .filter(|t| !STOPWORDS_PROTON.contains(&t.as_str()))
        .cloned()
        .collect();
    if !filtrados.is_empty() {
        filtrados
    } else {
        todos
    }
}

fn extrair_hosts_texto_proton(textos: &[&str]) -> Vec<String> {
    let mut hosts = Vec::new();
    for t in textos {
        for raw in t.split_whitespace() {
            let limpo = raw.trim_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | ',' | ';' | '.' | '!' | '?'
                )
            });
            let sem_esquema = if let Some(r) = limpo
                .strip_prefix("https://")
                .or_else(|| limpo.strip_prefix("http://"))
            {
                r
            } else if limpo.contains('.')
                && !limpo.contains('@')
                && limpo
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'/' | b':'))
            {
                limpo
            } else {
                continue;
            };
            let autoridade = sem_esquema
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("");
            let host = autoridade
                .rsplit_once('@')
                .map(|(_, h)| h)
                .unwrap_or(autoridade)
                .split(':')
                .next()
                .unwrap_or("")
                .trim_matches('.')
                .to_ascii_lowercase();
            if host.contains('.')
                && host.len() >= 4
                && host
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
                && !hosts.contains(&host)
            {
                hosts.push(host);
            }
        }
    }
    hosts
}

fn campo_preferido_proton(tipo: &str, campos: &[String]) -> String {
    if tipo.eq_ignore_ascii_case("login")
        && campos.iter().any(|c| c.eq_ignore_ascii_case("password"))
    {
        return "password".to_owned();
    }
    campos
        .iter()
        .find(|c| !c.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "password".to_owned())
}

fn montar_sugestao_proton(
    cofre_id: &str,
    cofre_nome: &str,
    it: ItemProtonResumo,
) -> SugestaoProtonAgente {
    let cofre_ref = if !it.cofre.trim().is_empty() {
        it.cofre.trim().to_owned()
    } else {
        it.share_id.trim().to_owned()
    };
    let item_ref = if !it.titulo.trim().is_empty() {
        it.titulo.trim().to_owned()
    } else {
        it.item_id.trim().to_owned()
    };
    let campo = campo_preferido_proton(&it.tipo, &it.campos);
    let referencia_sugerida = format!("pass://{cofre_ref}/{item_ref}/{campo}");
    SugestaoProtonAgente {
        cofre_id: cofre_id.to_owned(),
        cofre_nome: cofre_nome.to_owned(),
        cofre_vault: it.cofre,
        titulo: it.titulo,
        tipo: it.tipo,
        urls: it.urls,
        campos: it.campos,
        referencia_sugerida,
    }
}

fn pontuar_item_proton(
    it: &ItemProtonResumo,
    frase: &str,
    tokens: &[String],
    exigir_todos_curtos: bool,
) -> i32 {
    let tit = it.titulo.to_ascii_lowercase();
    let cof = it.cofre.to_ascii_lowercase();
    let urls_low: Vec<String> = it.urls.iter().map(|u| u.to_ascii_lowercase()).collect();
    let mut score: i32 = 0;

    if !frase.is_empty() {
        if tit == frase {
            score += 120;
        } else if tit.contains(frase) {
            score += 80;
        }
        if urls_low.iter().any(|u| u.contains(frase)) {
            score += 65;
        }
        if cof.contains(frase) {
            score += 20;
        }
    }

    if !tokens.is_empty() {
        let mut casados = 0usize;
        for tok in tokens {
            let em_tit = tit.contains(tok.as_str());
            let em_url = urls_low.iter().any(|u| u.contains(tok.as_str()));
            let em_cof = cof.contains(tok.as_str());
            if em_tit {
                casados += 1;
                score += 30;
            } else if em_url {
                casados += 1;
                score += 25;
            } else if em_cof {
                casados += 1;
                score += 10;
            }
        }
        if exigir_todos_curtos && score < 60 && tokens.len() <= 2 && casados < tokens.len() {
            return 0;
        }
    }

    if score > 0 && it.tipo.eq_ignore_ascii_case("login") {
        score += 5;
    }
    score
}

fn ordenar_e_cortar_sugestoes_proton(
    encontrados: &mut Vec<(i32, SugestaoProtonAgente)>,
    teto: usize,
) {
    encontrados.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.titulo.to_ascii_lowercase().cmp(&b.1.titulo.to_ascii_lowercase()))
            .then_with(|| a.1.cofre_vault.cmp(&b.1.cofre_vault))
            .then_with(|| a.1.cofre_id.cmp(&b.1.cofre_id))
    });
    let mut vistos = std::collections::BTreeSet::new();
    encontrados.retain(|(_, s)| vistos.insert((s.cofre_id.clone(), s.referencia_sugerida.clone())));
    encontrados.truncate(teto);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoItemCofre {
    Senha,
    Env,
    #[default]
    Api,
    Oauth,
}

impl TipoItemCofre {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Senha => "senha",
            Self::Env => "env",
            Self::Api => "api",
            Self::Oauth => "oauth",
        }
    }

    pub fn parsear(s: &str) -> Result<Self, ErroC5> {
        match s.trim() {
            "senha" => Ok(Self::Senha),
            "env" => Ok(Self::Env),
            "api" => Ok(Self::Api),
            "oauth" => Ok(Self::Oauth),
            _ => Err(ErroC5::invalido(
                "chave.tipo_invalido",
                "Tipo do item: senha, env, api ou oauth.",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsoItemCofre {
    /// O valor só abre no servidor e vai direto ao destino (padrão).
    #[default]
    Intermediado,
    /// O valor vai ao ambiente de um processo do agente (`orq-chave NOME -- comando`). O agente
    /// consegue ler se quiser: escolha explícita, com aviso na tela.
    Processo,
}

impl UsoItemCofre {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Intermediado => "intermediado",
            Self::Processo => "processo",
        }
    }

    pub fn parsear(s: &str) -> Result<Self, ErroC5> {
        match s.trim() {
            "intermediado" => Ok(Self::Intermediado),
            "processo" => Ok(Self::Processo),
            _ => Err(ErroC5::invalido(
                "chave.uso_invalido",
                "Uso do item: intermediado ou processo.",
            )),
        }
    }
}

/// O que o dono define sobre o item, sem o valor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeloItemCofre {
    pub tipo: TipoItemCofre,
    pub uso: UsoItemCofre,
    #[serde(default)]
    pub alvos: Vec<String>,
    #[serde(default)]
    pub area_id: Option<String>,
}

/// Normaliza um alvo: `https://host[:porta]` (sem caminho, consulta, credencial nem fragmento; host
/// em minúsculas) ou `conector:<slug>` (`[a-z0-9-]`, até 60).
pub fn normalizar_alvo_cofre(alvo: &str) -> Result<String, ErroC5> {
    let a = alvo.trim();
    let invalido = || {
        ErroC5::invalido(
            "chave.alvo_invalido",
            "Alvo do item: https://host[:porta] ou conector:<slug>.",
        )
    };
    if let Some(slug) = a.strip_prefix("conector:") {
        let ok = !slug.is_empty()
            && slug.len() <= 60
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        return if ok {
            Ok(format!("conector:{slug}"))
        } else {
            Err(invalido())
        };
    }
    let resto = a.strip_prefix("https://").ok_or_else(invalido)?;
    let resto = resto.strip_suffix('/').unwrap_or(resto);
    if resto.is_empty()
        || resto.len() > 253 + 6
        || resto.contains(['/', '?', '#', '@', ' ', '\\'])
        || contem_controle_ou_m73(resto)
    {
        return Err(invalido());
    }
    let (host, porta) = match resto.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (resto, None),
    };
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !host.starts_with('.')
        && !host.ends_with('.');
    let porta_ok = porta.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
    if !host_ok || !porta_ok {
        return Err(invalido());
    }
    let host = host.to_ascii_lowercase();
    Ok(match porta {
        Some(p) if p != "443" => format!("https://{host}:{p}"),
        _ => format!("https://{host}"),
    })
}

/// Origem (`https://host[:porta]`) de uma URL, para conferir contra os alvos do item.
pub fn origem_de_url_cofre(url: &str) -> Option<String> {
    let resto = url.trim().strip_prefix("https://")?;
    let fim = resto.find(['/', '?', '#']).unwrap_or(resto.len());
    let autoridade = resto.get(..fim)?;
    if autoridade.contains('@') {
        return None;
    }
    normalizar_alvo_cofre(&format!("https://{autoridade}")).ok()
}

/// A quem a concessão vale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", content = "id", rename_all = "snake_case")]
pub enum AQuemConcessao {
    Pessoa(String),
    Funcionario(i64),
}

impl AQuemConcessao {
    fn tipo(&self) -> &'static str {
        match self {
            Self::Pessoa(_) => "pessoa",
            Self::Funcionario(_) => "funcionario",
        }
    }

    fn id(&self) -> String {
        match self {
            Self::Pessoa(p) => p.trim().to_owned(),
            Self::Funcionario(f) => f.to_string(),
        }
    }
}

/// Concessão como a tela vê (sem valor, sem desafio).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcessaoCofre {
    pub concessao_id: String,
    pub chave_id: String,
    pub a_quem_tipo: String,
    pub a_quem_id: String,
    pub concedida_por: String,
    pub area_id: Option<String>,
    pub expira_em: Option<i64>,
    pub criada_em: i64,
    pub revogada_em: Option<i64>,
    pub motivo_revogacao: Option<String>,
}

/// Pedido de concessão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoConcessaoCofre {
    pub a_quem: AQuemConcessao,
    #[serde(default)]
    pub area_id: Option<String>,
    #[serde(default)]
    pub expira_em: Option<i64>,
}

/// Quem pede para usar o item: a pessoa dona da conversa, o agente (funcionário) e a área.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsuarioItemCofre {
    pub pessoa: String,
    pub funcionario_id: Option<i64>,
    pub area_id: String,
}

/// O que o agente pode saber do item: nunca os valores (nem usuário/CPF/e-mail).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemParaAgente {
    pub chave_id: String,
    pub nome: String,
    pub tipo: TipoItemCofre,
    pub uso: UsoItemCofre,
    pub alvos: Vec<String>,
    /// Apenas os nomes dos campos cadastrados (ex.: `["usuario", "senha", "totp"]`), zero valores.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub campos: Vec<String>,
}

/// Como o valor vai sair do servidor, conferido antes de abrir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaidaItemCofre {
    /// O servidor põe o valor numa chamada a esta URL (`orq.http`).
    Intermediado { url: String },
    /// O servidor põe o valor no cabeçalho de um conector.
    Conector { slug: String },
    /// O motor põe o valor no ambiente deste executável (só o nome, sem caminho nem argumentos).
    Processo { executavel: String },
}

impl SaidaItemCofre {
    fn como(&self) -> String {
        match self {
            Self::Intermediado { url } => format!(
                "intermediado:{}",
                origem_de_url_cofre(url).unwrap_or_else(|| "?".to_owned())
            ),
            Self::Conector { slug } => format!("conector:{slug}"),
            Self::Processo { executavel } => format!("processo:{executavel}"),
        }
    }
}

/// Valor aberto para uma saída conferida. Sem `Debug` com valor.
pub struct ValorItemCofre {
    pub item: ItemParaAgente,
    pub valor: Zeroizing<String>,
}

impl std::fmt::Debug for ValorItemCofre {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValorItemCofre")
            .field("item", &self.item)
            .field("valor", &"[REDACTED]")
            .finish()
    }
}

/// Login completo (`usuario`, `senha`, `totp`, etc.) aberto exclusivamente para preenchimento
/// intermediado no Chrome (`preencher_cofre`). Sem `Debug` com valores.
pub struct LoginCofreNavegador {
    pub item: ItemParaAgente,
    pub campos: std::collections::BTreeMap<String, Zeroizing<String>>,
}

impl std::fmt::Debug for LoginCofreNavegador {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let nomes: Vec<&str> = self.campos.keys().map(String::as_str).collect();
        f.debug_struct("LoginCofreNavegador")
            .field("item", &self.item)
            .field("campos", &nomes)
            .finish()
    }
}

type LinhaItem = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
);

fn alvos_de(json_txt: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(json_txt).unwrap_or_default()
}

fn validar_area(area: &str) -> Result<String, ErroC5> {
    validar_identificador_simples(area, "area_id", 64)
}

impl RepositorioC5 {
    /// Escopo e dono da chave, para conferir quem gere.
    async fn escopo_e_dono_chave(&self, chave_id: &str) -> Result<(String, String), ErroC5> {
        let id = validar_identificador_simples(chave_id, "chave_id", 128)?;
        sqlx::query_as::<_, (String, String)>(
            "SELECT escopo, dono_ou_app_id FROM chaves_cofre WHERE id = ?1",
        )
        .bind(&id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("escopo_e_dono_chave", e))?
        .ok_or_else(|| ErroC5::nao_encontrado("chave.nao_encontrada", "Chave não encontrada."))
    }

    async fn exigir_gestor_chave(
        &self,
        pessoa: &str,
        papel: PapelConta,
        chave_id: &str,
    ) -> Result<(), ErroC5> {
        let (escopo, dono) = self.escopo_e_dono_chave(chave_id).await?;
        let pode = if escopo == "pessoal" {
            dono == pessoa.trim()
        } else {
            papel.eh_administrador()
        };
        if pode {
            Ok(())
        } else {
            Err(ErroC5::proibido(
                "chave.sem_gestao",
                "Só o dono da chave pessoal, ou administrador nas chaves do time, mexe neste item.",
            ))
        }
    }

    /// Grava uma linha de auditoria do item; falha de gravação não aborta a operação.
    async fn auditar_item(&self, entrada: EntradaAuditoriaC5) {
        let _ = self.registrar_auditoria_c5(&entrada).await;
    }

    /// Define tipo, uso, alvos e área de um item. `senha` nunca vai a processo (o banco também
    /// recusa). Trocar o modelo não mexe no valor.
    pub async fn definir_modelo_item(
        &self,
        pessoa: &str,
        papel: PapelConta,
        chave_id: &str,
        modelo: &ModeloItemCofre,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        self.exigir_gestor_chave(pessoa, papel, chave_id).await?;
        if modelo.tipo == TipoItemCofre::Senha && modelo.uso == UsoItemCofre::Processo {
            return Err(ErroC5::invalido(
                "chave.senha_nao_vai_a_processo",
                "Senha de site é preenchida pelo servidor no navegador; não vai a processo do agente.",
            ));
        }
        if modelo.alvos.len() > MAX_ALVOS_ITEM_COFRE {
            return Err(ErroC5::invalido(
                "chave.alvos_demais",
                format!("Até {MAX_ALVOS_ITEM_COFRE} alvos por item."),
            ));
        }
        let mut alvos = Vec::with_capacity(modelo.alvos.len());
        for a in &modelo.alvos {
            let n = normalizar_alvo_cofre(a)?;
            if !alvos.contains(&n) {
                alvos.push(n);
            }
        }
        let area = modelo.area_id.as_deref().map(validar_area).transpose()?;
        let alvos_json = serde_json::to_string(&alvos)
            .map_err(|e| ErroC5::interno("chave.alvos_json", e.to_string()))?;
        sqlx::query(
            "UPDATE chaves_cofre SET tipo = ?2, uso = ?3, alvos_json = ?4, area_id = ?5 WHERE id = ?1",
        )
        .bind(chave_id.trim())
        .bind(modelo.tipo.as_str())
        .bind(modelo.uso.as_str())
        .bind(&alvos_json)
        .bind(&area)
        .execute(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("definir_modelo_item", e))?;
        self.auditar_item(EntradaAuditoriaC5 {
            categoria: "chave".to_owned(),
            pessoa: pessoa.trim().to_owned(),
            area_id: area.as_deref().unwrap_or("").to_owned(),
            acao: "modelo_definido".to_owned(),
            alvo: chave_id.trim().to_owned(),
            motivo: String::new(),
            resultado: "ok".to_owned(),
            detalhes: json!({
                "tipo": modelo.tipo.as_str(),
                "uso": modelo.uso.as_str(),
                "alvos": alvos,
            }),
            criado_em: agora_s,
        })
        .await;
        Ok(())
    }

    /// Concede o uso de um item a uma pessoa ou a um agente. Quem concede é quem gere a chave.
    pub async fn conceder_item(
        &self,
        pessoa: &str,
        papel: PapelConta,
        chave_id: &str,
        pedido: &PedidoConcessaoCofre,
        agora_s: i64,
    ) -> Result<ConcessaoCofre, ErroC5> {
        self.exigir_gestor_chave(pessoa, papel, chave_id).await?;
        let a_quem_id = match &pedido.a_quem {
            AQuemConcessao::Pessoa(p) => validar_identificador_simples(p, "pessoa", 128)?,
            AQuemConcessao::Funcionario(f) if *f > 0 => f.to_string(),
            AQuemConcessao::Funcionario(_) => {
                return Err(ErroC5::invalido(
                    "concessao.funcionario_invalido",
                    "Agente inexistente.",
                ));
            }
        };
        if let AQuemConcessao::Pessoa(_) = &pedido.a_quem {
            let ativa: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM auth_contas WHERE pessoa = ?1 AND estado = 'ativa' \
                    AND escopo_acesso = 'completo'",
            )
            .bind(&a_quem_id)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("conceder_item pessoa", e))?;
            if ativa.is_none() {
                return Err(ErroC5::invalido(
                    "concessao.pessoa_inativa",
                    "Só pessoa ativa, com acesso completo, recebe item do cofre.",
                ));
            }
        }
        if pedido.expira_em.is_some_and(|e| e <= agora_s) {
            return Err(ErroC5::invalido(
                "concessao.prazo_passado",
                "O prazo tem de ser no futuro.",
            ));
        }
        let area = pedido.area_id.as_deref().map(validar_area).transpose()?;
        let concessao_id = format!("ccf_{}", gerar_token_csprng_hex(16)?);
        sqlx::query(
            "INSERT INTO cofre_concessoes (concessao_id, chave_id, a_quem_tipo, a_quem_id, \
                 concedida_por, area_id, expira_em, criada_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(&concessao_id)
        .bind(chave_id.trim())
        .bind(pedido.a_quem.tipo())
        .bind(&a_quem_id)
        .bind(pessoa.trim())
        .bind(&area)
        .bind(pedido.expira_em)
        .bind(agora_s)
        .execute(&self.pool_nucleo)
        .await
        .map_err(|e| {
            let txt = e.to_string();
            if txt.contains("UNIQUE") {
                ErroC5::conflito(
                    "concessao.ja_existe",
                    "Já há uma concessão viva deste item para quem foi escolhido.",
                )
            } else if txt.contains("concessao.a_si_mesmo") {
                ErroC5::invalido("concessao.a_si_mesmo", "Ninguém concede a si mesmo.")
            } else {
                mapear_erro_sqlx("conceder_item", e)
            }
        })?;
        self.auditar_item(EntradaAuditoriaC5 {
            categoria: "chave".to_owned(),
            pessoa: pessoa.trim().to_owned(),
            area_id: area.as_deref().unwrap_or("").to_owned(),
            acao: "concessao_criada".to_owned(),
            alvo: chave_id.trim().to_owned(),
            motivo: String::new(),
            resultado: "ok".to_owned(),
            detalhes: json!({ "concessao_id": concessao_id, "a_quem_tipo": pedido.a_quem.tipo(),
                    "a_quem_id": pedido.a_quem.id() }),
            criado_em: agora_s,
        })
        .await;
        Ok(ConcessaoCofre {
            concessao_id,
            chave_id: chave_id.trim().to_owned(),
            a_quem_tipo: pedido.a_quem.tipo().to_owned(),
            a_quem_id,
            concedida_por: pessoa.trim().to_owned(),
            area_id: area,
            expira_em: pedido.expira_em,
            criada_em: agora_s,
            revogada_em: None,
            motivo_revogacao: None,
        })
    }

    /// Revoga uma concessão. O motivo sai de quem pede: quem concedeu (`dono`), a pessoa que
    /// recebeu (`quem_recebeu`) ou administrador. O banco confere de novo.
    pub async fn revogar_concessao_item(
        &self,
        pessoa: &str,
        papel: PapelConta,
        concessao_id: &str,
        agora_s: i64,
    ) -> Result<(), ErroC5> {
        let id = validar_identificador_simples(concessao_id, "concessao_id", 64)?;
        let linha: Option<(String, String, String, String, Option<i64>)> = sqlx::query_as(
            "SELECT chave_id, a_quem_tipo, a_quem_id, concedida_por, revogada_em \
               FROM cofre_concessoes WHERE concessao_id = ?1",
        )
        .bind(&id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("revogar_concessao_item", e))?;
        let Some((chave_id, a_quem_tipo, a_quem_id, concedida_por, revogada_em)) = linha else {
            return Err(ErroC5::nao_encontrado(
                "concessao.nao_encontrada",
                "Concessão não encontrada.",
            ));
        };
        if revogada_em.is_some() {
            return Err(ErroC5::conflito(
                "concessao.ja_revogada",
                "Esta concessão já foi revogada.",
            ));
        }
        let quem = pessoa.trim();
        let motivo = if quem == concedida_por {
            "dono"
        } else if a_quem_tipo == "pessoa" && quem == a_quem_id {
            "quem_recebeu"
        } else if papel.eh_administrador() {
            "administrador"
        } else {
            return Err(ErroC5::proibido(
                "concessao.revogacao_nao_permitida",
                "Revoga quem concedeu, quem recebeu ou administrador.",
            ));
        };
        sqlx::query(
            "UPDATE cofre_concessoes SET revogada_em = ?2, revogada_por = ?3, motivo_revogacao = ?4 \
              WHERE concessao_id = ?1 AND revogada_em IS NULL",
        )
        .bind(&id)
        .bind(agora_s)
        .bind(quem)
        .bind(motivo)
        .execute(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("revogar_concessao_item update", e))?;
        self.auditar_item(EntradaAuditoriaC5 {
            categoria: "chave".to_owned(),
            pessoa: quem.trim().to_owned(),
            area_id: String::new(),
            acao: "concessao_revogada".to_owned(),
            alvo: chave_id.clone(),
            motivo: motivo.to_owned(),
            resultado: "ok".to_owned(),
            detalhes: json!({ "concessao_id": id }),
            criado_em: agora_s,
        })
        .await;
        Ok(())
    }

    /// Concessões de um item (vivas e revogadas), para quem gere a chave.
    pub async fn listar_concessoes_item(
        &self,
        pessoa: &str,
        papel: PapelConta,
        chave_id: &str,
    ) -> Result<Vec<ConcessaoCofre>, ErroC5> {
        self.exigir_gestor_chave(pessoa, papel, chave_id).await?;
        type Linha = (
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<i64>,
            i64,
            Option<i64>,
            Option<String>,
        );
        let linhas: Vec<Linha> = sqlx::query_as(
            "SELECT concessao_id, chave_id, a_quem_tipo, a_quem_id, concedida_por, area_id, \
                    expira_em, criada_em, revogada_em, motivo_revogacao \
               FROM cofre_concessoes WHERE chave_id = ?1 \
              ORDER BY (revogada_em IS NOT NULL), criada_em DESC, concessao_id",
        )
        .bind(chave_id.trim())
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("listar_concessoes_item", e))?;
        Ok(linhas
            .into_iter()
            .map(|l| ConcessaoCofre {
                concessao_id: l.0,
                chave_id: l.1,
                a_quem_tipo: l.2,
                a_quem_id: l.3,
                concedida_por: l.4,
                area_id: l.5,
                expira_em: l.6,
                criada_em: l.7,
                revogada_em: l.8,
                motivo_revogacao: l.9,
            })
            .collect())
    }

    /// Todos os itens com `nome` que o agente pode usar nesta área, ordenados colocando primeiro
    /// os que já têm uso/alvos configurados (evita que uma cópia pessoal antiga com `alvos: []`
    /// sombreie uma cópia `time` ou concedida com alvos válidos), mantendo prioridade de escopo
    /// (`pessoal` > `restrito` > `time` > `app`) em caso de empate.
    async fn linhas_itens_para_agente(
        &self,
        usuario: &UsuarioItemCofre,
        nome: &str,
        agora_s: i64,
    ) -> Result<Vec<LinhaItem>, ErroC5> {
        let pessoa = validar_identificador_simples(&usuario.pessoa, "pessoa", 128)?;
        let area = validar_area(&usuario.area_id)?;
        let nome_ok = validar_nome_chave(nome)?;
        let func = usuario
            .funcionario_id
            .filter(|f| *f > 0)
            .map(|f| f.to_string());
        sqlx::query_as::<_, LinhaItem>(
            "SELECT k.id, k.nome, k.escopo, k.dono_ou_app_id, k.tipo_valor, k.valor_enc, \
                    k.tipo, k.uso, k.alvos_json, k.cofre_id, k.campos_enc, k.campos_meta_json \
               FROM chaves_cofre k \
              WHERE k.nome = ?1 \
                AND (k.expira_em IS NULL OR k.expira_em > ?4) \
                AND (k.area_id IS NULL OR k.area_id = ?3) \
                AND ( (k.escopo = 'pessoal' AND k.dono_ou_app_id = ?2) \
                   OR (k.escopo = 'time' \
                       AND (k.criado_por = ?2 \
                         OR EXISTS (SELECT 1 FROM auth_contas ac \
                                     WHERE ac.pessoa = ?2 AND ac.papel = 'administrador' \
                                       AND ac.estado = 'ativa'))) \
                   OR EXISTS (SELECT 1 FROM cofre_concessoes c \
                               WHERE c.chave_id = k.id AND c.revogada_em IS NULL \
                                 AND (c.expira_em IS NULL OR c.expira_em > ?4) \
                                 AND (c.area_id IS NULL OR c.area_id = ?3) \
                                 AND ((c.a_quem_tipo = 'pessoa' AND c.a_quem_id = ?2) \
                                   OR (c.a_quem_tipo = 'funcionario' AND c.a_quem_id = ?5))) ) \
              ORDER BY (k.uso = 'processo' OR (k.alvos_json IS NOT NULL AND k.alvos_json != '' AND k.alvos_json != '[]')) DESC, \
                       (k.escopo = 'pessoal' AND k.dono_ou_app_id = ?2) DESC, \
                       CASE k.escopo WHEN 'pessoal' THEN 0 WHEN 'restrito' THEN 1 \
                                     WHEN 'time' THEN 2 ELSE 3 END, \
                       k.criado_em DESC, k.id ASC \
              LIMIT 16",
        )
        .bind(&nome_ok)
        .bind(&pessoa)
        .bind(&area)
        .bind(agora_s)
        .bind(func)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("linhas_itens_para_agente", e))
    }

    /// Item prioritário que o agente pode usar, sem valor (regra no topo do módulo). `None` se não há.
    async fn linha_item_para_agente(
        &self,
        usuario: &UsuarioItemCofre,
        nome: &str,
        agora_s: i64,
    ) -> Result<Option<LinhaItem>, ErroC5> {
        Ok(self
            .linhas_itens_para_agente(usuario, nome, agora_s)
            .await?
            .into_iter()
            .next())
    }

    /// Item `time`/`restrito` global para login humano de CLI por administrador (`eh_admin = true`),
    /// sem exigir concessão manual prévia. Nunca acessa item `pessoal` de outra pessoa nem `app`.
    async fn linha_item_para_admin_login_cli(
        &self,
        nome: &str,
        agora_s: i64,
    ) -> Result<Option<LinhaItem>, ErroC5> {
        let nome_ok = validar_nome_chave(nome)?;
        sqlx::query_as::<_, LinhaItem>(
            "SELECT k.id, k.nome, k.escopo, k.dono_ou_app_id, k.tipo_valor, k.valor_enc, \
                    k.tipo, k.uso, k.alvos_json, k.cofre_id, k.campos_enc, k.campos_meta_json \
               FROM chaves_cofre k \
              WHERE k.nome = ?1 \
                AND (k.expira_em IS NULL OR k.expira_em > ?2) \
                AND k.area_id IS NULL \
                AND k.escopo IN ('time', 'restrito') \
              ORDER BY CASE k.escopo WHEN 'time' THEN 0 ELSE 1 END, k.id \
              LIMIT 1",
        )
        .bind(&nome_ok)
        .bind(agora_s)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("linha_item_para_admin_login_cli", e))
    }

    fn item_da_linha(l: &LinhaItem) -> Result<ItemParaAgente, ErroC5> {
        let campos: Vec<String> = campos_meta_de(&l.11)
            .into_iter()
            .map(|c| c.chave)
            .collect();
        Ok(ItemParaAgente {
            chave_id: l.0.clone(),
            nome: l.1.clone(),
            tipo: TipoItemCofre::parsear(&l.6)?,
            uso: UsoItemCofre::parsear(&l.7)?,
            alvos: alvos_de(&l.8),
            campos,
        })
    }

    /// Abre a credencial cifrada de um cofre externo em `Zeroizing<String>` junto dos
    /// `cofres_visiveis` configurados.
    pub(super) async fn ler_credencial_cofre_externo(
        &self,
        cofre_hkdf: &Cofre,
        cofre_id: &str,
    ) -> Result<(ProvedorCofre, Zeroizing<String>, Vec<String>), ErroC5> {
        type LinhaCofreCredencial = (String, String, Option<String>, Option<String>, String);
        let linha: Option<LinhaCofreCredencial> = sqlx::query_as(
            "SELECT provedor, escopo, dono_pessoa, credencial_enc, cofres_visiveis_json \
               FROM cofres_externos WHERE id = ?1",
        )
            .bind(cofre_id)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("ler cofre externo", e))?;
        let Some((prov_str, esc_str, dono_pessoa, cred_enc, vis_json)) = linha else {
            return Err(ErroC5::nao_encontrado(
                "cofre.nao_encontrado",
                "Cofre externo associado à chave não encontrado.",
            ));
        };
        let provedor = ProvedorCofre::parsear(&prov_str)?;
        let escopo_cofre = EscopoCofreC5::parsear(&esc_str)?;
        let Some(enc) = cred_enc.filter(|s| !s.trim().is_empty()) else {
            return Err(ErroC5::gateway_ruim(
                "chave.cofre_externo_indisponivel",
                "Cofre externo sem credencial cadastrada.",
            ));
        };
        let escopo_hkdf = escopo_hkdf_cofre(escopo_cofre, dono_pessoa.as_deref(), cofre_id);
        let Some(aberta) = cofre_hkdf.abrir_no_escopo(&escopo_hkdf, &enc) else {
            return Err(ErroC5::interno(
                "chave.decifragem_falhou",
                "Não foi possível decifrar a credencial do cofre externo.",
            ));
        };
        let visiveis: Vec<String> = serde_json::from_str(&vis_json).unwrap_or_default();
        Ok((provedor, Zeroizing::new(aberta), visiveis))
    }

    /// Invalida o cache em memória de metadados do Proton Pass para um cofre específico.
    pub async fn invalidar_cache_proton(&self, cofre_id: &str) {
        let mut cache = self.cache_itens_proton.lock().await;
        cache.remove(cofre_id);
    }

    /// Testa autenticação e listagem de cofres de um cofre externo Proton Pass via `pass-cli`.
    pub async fn testar_cofre_proton(
        &self,
        cofre_hkdf: &Cofre,
        cofre_id: &str,
    ) -> Result<ResultadoTesteProton, ErroC5> {
        let (provedor, cred, visiveis) = self
            .ler_credencial_cofre_externo(cofre_hkdf, cofre_id)
            .await?;
        if provedor != ProvedorCofre::ProtonPass {
            return Err(ErroC5::nao_implementado(
                "cofre.externo_nao_ligado",
                "Teste real de conectividade ligado apenas para Proton Pass no momento.",
            ));
        }
        self.invalidar_cache_proton(cofre_id).await;
        self.resolvedor_externo
            .testar_proton(cred.as_str(), &visiveis)
            .await
    }

    /// Lista apenas METADADOS (títulos, URLs e nomes de campos) dos itens acessíveis no Proton Pass,
    /// com cache em memória (TTL 5 min, zero segredos) e deduplicação concorrente por cofre.
    pub async fn listar_itens_cofre_proton(
        &self,
        cofre_hkdf: &Cofre,
        cofre_id: &str,
    ) -> Result<Vec<ItemProtonResumo>, ErroC5> {
        let (itens, _) = self
            .listar_itens_cofre_proton_atualizando(cofre_hkdf, cofre_id, false)
            .await?;
        Ok(itens)
    }

    /// Lista metadados do Proton Pass devolvendo `(itens, veio_do_cache)`.
    /// Quando `forcar_atualizar = true`, ignora o cache vigente e refaz a leitura no `pass-cli`.
    pub async fn listar_itens_cofre_proton_atualizando(
        &self,
        cofre_hkdf: &Cofre,
        cofre_id: &str,
        forcar_atualizar: bool,
    ) -> Result<(Vec<ItemProtonResumo>, bool), ErroC5> {
        const TTL_CACHE_PROTON: std::time::Duration = std::time::Duration::from_secs(300);

        let (provedor, cred, visiveis) = self
            .ler_credencial_cofre_externo(cofre_hkdf, cofre_id)
            .await?;
        if provedor != ProvedorCofre::ProtonPass {
            return Err(ErroC5::nao_implementado(
                "cofre.externo_nao_ligado",
                "Listagem de itens ligada apenas para cofres Proton Pass.",
            ));
        }

        // Impressão criptográfica de (credencial, cofres_visiveis): se o token ou os cofres
        // visíveis mudarem por qualquer via, o cache antigo nunca é servido.
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(b"proton-itens-v1\0");
        h.update(cred.as_str().as_bytes());
        h.update(b"\0");
        for v in &visiveis {
            h.update(v.as_bytes());
            h.update(b"\0");
        }
        let impressao_cred: [u8; 32] = h.finalize().into();

        if !forcar_atualizar {
            let cache = self.cache_itens_proton.lock().await;
            if let Some(ent) = cache.get(cofre_id)
                && ent.impressao_cred == impressao_cred
                && ent.expira_em > std::time::Instant::now()
            {
                return Ok((ent.itens.clone(), true));
            }
        }

        // Singleflight por cofre: chamadas paralelas (UI + agentes) compartilham uma única
        // execução do `pass-cli` em vez de abrir múltiplos subprocessos concorrentes.
        let trava_cofre = {
            let mut mapa = self.singleflight_proton.lock().await;
            Arc::clone(
                mapa.entry(cofre_id.to_owned())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        let _guarda = trava_cofre.lock().await;

        if !forcar_atualizar {
            let cache = self.cache_itens_proton.lock().await;
            if let Some(ent) = cache.get(cofre_id)
                && ent.impressao_cred == impressao_cred
                && ent.expira_em > std::time::Instant::now()
            {
                return Ok((ent.itens.clone(), true));
            }
        }

        let itens = self
            .resolvedor_externo
            .listar_itens_proton(cred.as_str(), &visiveis)
            .await?;

        {
            let mut cache = self.cache_itens_proton.lock().await;
            if cache.len() >= 64 && !cache.contains_key(cofre_id) {
                let agora_inst = std::time::Instant::now();
                cache.retain(|_, v| v.expira_em > agora_inst);
            }
            cache.insert(
                cofre_id.to_owned(),
                EntradaCacheItensProton {
                    impressao_cred,
                    expira_em: std::time::Instant::now() + TTL_CACHE_PROTON,
                    itens: itens.clone(),
                },
            );
        }

        Ok((itens, false))
    }

    async fn cofres_proton_ativos_para_pessoa(
        &self,
        pessoa: &str,
    ) -> Result<Vec<(String, String)>, ErroC5> {
        let eh_admin: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 FROM auth_contas \
                  WHERE lower(pessoa) = lower(?1) \
                    AND papel = 'administrador' \
                    AND estado = 'ativa' \
             )",
        )
        .bind(pessoa)
        .fetch_one(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("verificar_admin_proton_agente", e))?;

        let cofres: Vec<(String, String)> = if eh_admin {
            sqlx::query_as(
                "SELECT id, nome \
                   FROM cofres_externos \
                  WHERE provedor = 'proton_pass' \
                    AND estado = 'ativo' \
                    AND ((escopo = 'pessoal' AND lower(dono_pessoa) = lower(?1)) \
                      OR escopo IN ('restrito', 'time')) \
                  ORDER BY CASE escopo WHEN 'pessoal' THEN 0 WHEN 'restrito' THEN 1 ELSE 2 END ASC, \
                           prioridade ASC, id ASC \
                  LIMIT 8",
            )
            .bind(pessoa)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("cofres_proton_ativos admin", e))?
        } else {
            sqlx::query_as(
                "SELECT c.id, c.nome \
                   FROM cofres_externos c \
                  WHERE c.provedor = 'proton_pass' \
                    AND c.estado = 'ativo' \
                    AND ( \
                          (c.escopo = 'pessoal' AND lower(c.dono_pessoa) = lower(?1)) \
                       OR (c.escopo = 'time' AND ( \
                              NOT EXISTS (SELECT 1 FROM cofres_acessos a WHERE a.cofre_id = c.id) \
                           OR EXISTS (SELECT 1 FROM cofres_acessos a \
                                       WHERE a.cofre_id = c.id AND lower(a.pessoa) = lower(?1)) \
                          )) \
                       OR (c.escopo = 'restrito' AND EXISTS ( \
                              SELECT 1 FROM cofres_acessos a \
                               WHERE a.cofre_id = c.id AND lower(a.pessoa) = lower(?1) \
                          )) \
                    ) \
                  ORDER BY CASE c.escopo WHEN 'pessoal' THEN 0 WHEN 'restrito' THEN 1 ELSE 2 END ASC, \
                           c.prioridade ASC, c.id ASC \
                  LIMIT 8",
            )
            .bind(pessoa)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("cofres_proton_ativos membro", e))?
        };
        Ok(cofres)
    }

    /// Busca somente METADADOS (título, cofre, tipo, URLs, nomes de campos e referência `pass://`
    /// sugerida — ZERO segredos) nos cofres Proton Pass ativos visíveis para `pessoa`.
    /// Exige termo com pelo menos 3 caracteres e limita o resultado a 1..=10 itens para impedir
    /// enumeração completa do cofre pessoal.
    pub async fn buscar_itens_proton_para_agente(
        &self,
        cofre_hkdf: &Cofre,
        pessoa: &str,
        termo: &str,
        limite: usize,
    ) -> Result<Vec<SugestaoProtonAgente>, ErroC5> {
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        let consulta = termo.trim();
        let n_chars = consulta.chars().count();
        if !(3..=160).contains(&n_chars) {
            return Err(ErroC5::invalido(
                "cofre.termo_invalido",
                "Informe entre 3 e 160 caracteres para buscar metadados no Proton Pass.",
            ));
        }
        let teto = limite.clamp(1, 10);
        let cofres = self.cofres_proton_ativos_para_pessoa(&pessoa_ok).await?;
        if cofres.is_empty() {
            return Ok(Vec::new());
        }

        let frase = consulta.to_ascii_lowercase();
        let tokens = extrair_tokens_busca_proton(&frase);
        let mut encontrados: Vec<(i32, SugestaoProtonAgente)> = Vec::new();
        let mut algum_ok = false;
        let mut ultimo_erro: Option<ErroC5> = None;

        for (cofre_id, cofre_nome) in cofres {
            match self.listar_itens_cofre_proton(cofre_hkdf, &cofre_id).await {
                Ok(itens) => {
                    algum_ok = true;
                    for it in itens {
                        let score = pontuar_item_proton(&it, &frase, &tokens, true);
                        if score > 0 {
                            encontrados.push((score, montar_sugestao_proton(&cofre_id, &cofre_nome, it)));
                        }
                    }
                }
                Err(e) => {
                    ultimo_erro = Some(e);
                }
            }
        }
        if !algum_ok
            && let Some(err) = ultimo_erro
        {
            return Err(err);
        }
        ordenar_e_cortar_sugestoes_proton(&mut encontrados, teto);
        Ok(encontrados.into_iter().map(|(_, s)| s).collect())
    }

    /// Sugere, em melhor esforço (sem falhar o pedido), itens já existentes no Proton Pass que
    /// batem com os metadados de um `pedir_chave` (`nome`, `servico`, `onde`, `pra`). Zero segredos.
    pub async fn sugerir_itens_proton_para_pedido(
        &self,
        cofre_hkdf: &Cofre,
        pessoa: &str,
        nome: &str,
        servico: &str,
        onde: Option<&str>,
        pra: &str,
        limite: usize,
    ) -> Vec<SugestaoProtonAgente> {
        let Ok(pessoa_ok) = validar_identificador_simples(pessoa, "pessoa", 128) else {
            return Vec::new();
        };
        let Ok(cofres) = self.cofres_proton_ativos_para_pessoa(&pessoa_ok).await else {
            return Vec::new();
        };
        if cofres.is_empty() {
            return Vec::new();
        }
        let hosts = extrair_hosts_texto_proton(&[
            onde.unwrap_or(""),
            servico,
            pra,
        ]);
        let bruto = format!("{nome} {servico} {}", onde.unwrap_or(""));
        let mut tokens = extrair_tokens_busca_proton(&bruto.to_ascii_lowercase());
        for h in &hosts {
            if !tokens.contains(h) {
                tokens.push(h.clone());
            }
        }
        if tokens.is_empty() {
            return Vec::new();
        }
        let frase_host = hosts.first().cloned().unwrap_or_default();
        let teto = limite.clamp(1, 5);
        let mut encontrados: Vec<(i32, SugestaoProtonAgente)> = Vec::new();
        for (cofre_id, cofre_nome) in cofres {
            let Ok(itens) = self.listar_itens_cofre_proton(cofre_hkdf, &cofre_id).await else {
                continue;
            };
            for it in itens {
                let mut score = pontuar_item_proton(&it, &frase_host, &tokens, false);
                let tit_low = it.titulo.to_ascii_lowercase();
                for h in &hosts {
                    if tit_low == *h {
                        score += 120;
                    } else if tit_low.contains(h.as_str())
                        || it.urls.iter().any(|u| u.to_ascii_lowercase().contains(h.as_str()))
                    {
                        score += 70;
                    }
                }
                if score >= 25 {
                    encontrados.push((score, montar_sugestao_proton(&cofre_id, &cofre_nome, it)));
                }
            }
        }
        ordenar_e_cortar_sugestoes_proton(&mut encontrados, teto);
        encontrados.into_iter().map(|(_, s)| s).collect()
    }

    /// Abre o segredo de uma linha de `chaves_cofre`: se `secreto_local`, decifra via HKDF;
    /// se `referencia_externa` de cofre `proton_pass`, resolve sob demanda via `pass-cli` (F14).
    async fn abrir_valor_da_linha(
        &self,
        cofre_hkdf: &Cofre,
        cofre_id: &str,
        escopo: EscopoChaveC5,
        dono: &str,
        tipo_valor: TipoValorChave,
        valor_enc: &str,
    ) -> Result<Zeroizing<String>, ErroC5> {
        match tipo_valor {
            TipoValorChave::SecretoLocal => cofre_hkdf
                .abrir_no_escopo(&escopo_hkdf_chave(escopo, dono), valor_enc)
                .map(Zeroizing::new)
                .ok_or_else(|| {
                    ErroC5::interno(
                        "chave.decifragem_falhou",
                        "Não foi possível decifrar o segredo no escopo autorizado.",
                    )
                }),
            TipoValorChave::ReferenciaExterna => {
                let referencia_crua = if valor_enc.starts_with("v2:") || valor_enc.starts_with("v1:")
                {
                    let Some(aberta) =
                        cofre_hkdf.abrir_no_escopo(&escopo_hkdf_chave(escopo, dono), valor_enc)
                    else {
                        return Err(ErroC5::interno(
                            "chave.decifragem_falhou",
                            "Não foi possível decifrar a referência externa no escopo autorizado.",
                        ));
                    };
                    Zeroizing::new(aberta)
                } else {
                    Zeroizing::new(valor_enc.to_owned())
                };
                let (provedor, cred, visiveis) = self
                    .ler_credencial_cofre_externo(cofre_hkdf, cofre_id)
                    .await?;
                if provedor != ProvedorCofre::ProtonPass {
                    return Err(ErroC5::novo(
                        501,
                        "chave.referencia_externa",
                        "Item de cofre externo ainda não abre por aqui para este provedor.",
                        false,
                    ));
                }
                let ref_proton = ReferenciaProtonPass::parsear(referencia_crua.as_str())?;
                self.resolvedor_externo
                    .resolver_referencia_proton(cred.as_str(), &visiveis, &ref_proton)
                    .await
            }
        }
    }

    /// Lista metadados (nunca valores) de todos os itens liberados para este agente nesta área.
    pub async fn listar_itens_para_agente(
        &self,
        usuario: &UsuarioItemCofre,
        agora_s: i64,
    ) -> Result<Vec<ItemParaAgente>, ErroC5> {
        let pessoa = validar_identificador_simples(&usuario.pessoa, "pessoa", 128)?;
        let area = validar_area(&usuario.area_id)?;
        let func = usuario
            .funcionario_id
            .filter(|f| *f > 0)
            .map(|f| f.to_string());
        let linhas: Vec<LinhaItem> = sqlx::query_as(
            "SELECT k.id, k.nome, k.escopo, k.dono_ou_app_id, k.tipo_valor, k.valor_enc, \
                    k.tipo, k.uso, k.alvos_json, k.cofre_id, k.campos_enc, k.campos_meta_json \
               FROM chaves_cofre k \
              WHERE (k.expira_em IS NULL OR k.expira_em > ?3) \
                AND (k.area_id IS NULL OR k.area_id = ?2) \
                AND ( (k.escopo = 'pessoal' AND k.dono_ou_app_id = ?1) \
                   OR (k.escopo = 'time' \
                       AND (k.criado_por = ?1 \
                         OR EXISTS (SELECT 1 FROM auth_contas ac \
                                     WHERE ac.pessoa = ?1 AND ac.papel = 'administrador' \
                                       AND ac.estado = 'ativa'))) \
                   OR EXISTS (SELECT 1 FROM cofre_concessoes c \
                               WHERE c.chave_id = k.id AND c.revogada_em IS NULL \
                                 AND (c.expira_em IS NULL OR c.expira_em > ?3) \
                                 AND (c.area_id IS NULL OR c.area_id = ?2) \
                                 AND ((c.a_quem_tipo = 'pessoa' AND c.a_quem_id = ?1) \
                                   OR (c.a_quem_tipo = 'funcionario' AND c.a_quem_id = ?4))) ) \
              ORDER BY k.nome ASC, \
                       (k.uso = 'processo' OR (k.alvos_json IS NOT NULL AND k.alvos_json != '' AND k.alvos_json != '[]')) DESC, \
                       (k.escopo = 'pessoal' AND k.dono_ou_app_id = ?1) DESC, \
                       CASE k.escopo WHEN 'pessoal' THEN 0 WHEN 'restrito' THEN 1 \
                                     WHEN 'time' THEN 2 ELSE 3 END, \
                       k.criado_em DESC, k.id ASC \
              LIMIT 200",
        )
        .bind(&pessoa)
        .bind(&area)
        .bind(agora_s)
        .bind(func)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("listar_itens_para_agente", e))?;
        let mut itens = Vec::with_capacity(linhas.len());
        let mut vistos = std::collections::BTreeSet::new();
        for l in &linhas {
            if vistos.insert(l.1.clone()) {
                itens.push(Self::item_da_linha(l)?);
            }
        }
        Ok(itens)
    }

    async fn abrir_campo_armazenado(
        &self,
        cofre_hkdf: &Cofre,
        cofre_id: &str,
        entry: &CampoArmazenadoEnc,
    ) -> Result<Zeroizing<String>, ErroC5> {
        match TipoValorChave::parsear(&entry.tv)? {
            TipoValorChave::SecretoLocal => Ok(Zeroizing::new(entry.v.clone())),
            TipoValorChave::ReferenciaExterna => {
                let (provedor, cred, visiveis) = self
                    .ler_credencial_cofre_externo(cofre_hkdf, cofre_id)
                    .await?;
                if provedor != ProvedorCofre::ProtonPass {
                    return Err(ErroC5::novo(
                        501,
                        "chave.referencia_externa",
                        "Item de cofre externo ainda não abre por aqui para este provedor.",
                        false,
                    ));
                }
                let ref_proton = ReferenciaProtonPass::parsear(entry.v.as_str())?;
                self.resolvedor_externo
                    .resolver_referencia_proton(cred.as_str(), &visiveis, &ref_proton)
                    .await
            }
        }
    }

    /// Abre um ou mais campos (`usuario`, `senha`, `totp`, etc.) de um item `tipo = senha`
    /// exclusivamente para preenchimento intermediado no Chrome (`preencher_cofre`).
    /// - `campo_pedido = Some("todos")` ou `None` (quando o item tem `usuario` e `senha`):
    ///   abre `usuario` + `senha` juntos.
    /// - `campo_pedido = Some("usuario" | "senha" | "totp" | "<campo>")`: abre só o campo pedido.
    /// - Item legado (sem `campos_enc`): abre `valor_enc` como `"senha"`.
    /// Nenhum valor volta ao agente nem entra em auditoria ou `chrome_comandos`.
    pub async fn abrir_login_para_navegador(
        &self,
        cofre_hkdf: &Cofre,
        usuario: &UsuarioItemCofre,
        nome: &str,
        url_ou_origem: Option<&str>,
        campo_pedido: Option<&str>,
        agora_s: i64,
    ) -> Result<LoginCofreNavegador, ErroC5> {
        let origem_hint = url_ou_origem.map(str::trim).filter(|s| !s.is_empty());
        let origem_aud = origem_hint
            .and_then(origem_de_url_cofre)
            .unwrap_or_else(|| "extensao".to_owned());
        let campo_norm = campo_pedido
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty());
        let resultado = async {
            let candidatos = self
                .linhas_itens_para_agente(usuario, nome, agora_s)
                .await?;
            if candidatos.is_empty() {
                return Err(ErroC5::nao_encontrado(
                    "chave.nao_encontrada",
                    "Não há item com este nome liberado para este agente nesta área.",
                ));
            }
            let origem_esperada = if let Some(raw_url) = origem_hint {
                Some(origem_de_url_cofre(raw_url).ok_or_else(|| {
                    ErroC5::proibido(
                        "chave.url_invalida",
                        "A origem informada para preenchimento de senha deve ser https://.",
                    )
                })?)
            } else {
                None
            };
            let mut escolhido: Option<(LinhaItem, ItemParaAgente)> = None;
            let mut primeiro_erro: Option<ErroC5> = None;
            for cand in candidatos {
                let item = Self::item_da_linha(&cand)?;
                let err = if item.tipo != TipoItemCofre::Senha {
                    Some(ErroC5::proibido(
                        "chave.tipo_nao_senha",
                        "Preenchimento no navegador aceita apenas itens do cofre com tipo \"senha\". Ajuste em Conexões › Chaves › Modo de uso.",
                    ))
                } else if item.alvos.is_empty() {
                    Some(ErroC5::proibido(
                        "chave.alvo_nao_permitido",
                        "Esta senha não tem origens (https://…) liberadas nos alvos do item. Cadastre a origem do site em Conexões › Chaves › Modo de uso.",
                    ))
                } else if let Some(ref origem) = origem_esperada
                    && !item.alvos.contains(origem)
                {
                    Some(ErroC5::proibido(
                        "chave.alvo_nao_permitido",
                        format!(
                            "Esta senha não está liberada para a origem {origem}. Origens permitidas no item: {}.",
                            item.alvos.join(", ")
                        ),
                    ))
                } else {
                    None
                };
                if let Some(e) = err {
                    if primeiro_erro.is_none() {
                        primeiro_erro = Some(e);
                    }
                    continue;
                }
                escolhido = Some((cand, item));
                break;
            }
            let Some((l, item)) = escolhido else {
                return Err(primeiro_erro.unwrap_or_else(|| {
                    ErroC5::nao_encontrado(
                        "chave.nao_encontrada",
                        "Não há item com este nome liberado para este agente nesta área.",
                    )
                }));
            };
            let escopo = EscopoChaveC5::parsear(&l.2)?;
            let tipo_valor = TipoValorChave::parsear(&l.4)?;
            let escopo_cifra = escopo_hkdf_chave(escopo, &l.3);
            let mapa_armazenado: std::collections::BTreeMap<String, CampoArmazenadoEnc> =
                if let Some(ref c_enc) = l.10 {
                    let Some(aberto) = cofre_hkdf.abrir_no_escopo(&escopo_cifra, c_enc) else {
                        return Err(ErroC5::interno(
                            "chave.decifragem_falhou",
                            "Não foi possível decifrar os campos do item no escopo autorizado.",
                        ));
                    };
                    let aberto_z = Zeroizing::new(aberto);
                    serde_json::from_str(aberto_z.as_str()).unwrap_or_default()
                } else {
                    std::collections::BTreeMap::new()
                };

            let mut resolvidos: std::collections::BTreeMap<String, Zeroizing<String>> =
                std::collections::BTreeMap::new();

            let pedir_todos = matches!(campo_norm.as_deref(), Some("todos"));
            if let Some(ref nome_campo) = campo_norm
                && !pedir_todos
            {
                let chave_campo = validar_chave_campo(nome_campo)?;
                if let Some(entry) = mapa_armazenado.get(&chave_campo) {
                    let v = self.abrir_campo_armazenado(cofre_hkdf, &l.9, entry).await?;
                    resolvidos.insert(chave_campo, v);
                } else if chave_campo == "senha" {
                    let v = self
                        .abrir_valor_da_linha(cofre_hkdf, &l.9, escopo, &l.3, tipo_valor, &l.5)
                        .await?;
                    resolvidos.insert("senha".to_owned(), v);
                } else {
                    return Err(ErroC5::nao_encontrado(
                        "chave.campo_nao_encontrado",
                        format!(
                            "O item {} não possui o campo \"{chave_campo}\" cadastrado no cofre.",
                            item.nome
                        ),
                    ));
                }
            } else {
                // `None` ou `Some("todos")`: se existir `usuario`, abre junto com `senha`.
                if let Some(entry_u) = mapa_armazenado.get("usuario") {
                    let v = self.abrir_campo_armazenado(cofre_hkdf, &l.9, entry_u).await?;
                    resolvidos.insert("usuario".to_owned(), v);
                }
                if let Some(entry_s) = mapa_armazenado.get("senha") {
                    let v = self.abrir_campo_armazenado(cofre_hkdf, &l.9, entry_s).await?;
                    resolvidos.insert("senha".to_owned(), v);
                } else {
                    let v = self
                        .abrir_valor_da_linha(cofre_hkdf, &l.9, escopo, &l.3, tipo_valor, &l.5)
                        .await?;
                    resolvidos.insert("senha".to_owned(), v);
                }
            }

            Ok(LoginCofreNavegador {
                item,
                campos: resolvidos,
            })
        }
        .await;
        let (res_txt, motivo, alvo, campos_aud) = match &resultado {
            Ok(v) => (
                "resolvida",
                String::new(),
                v.item.chave_id.clone(),
                v.campos.keys().cloned().collect::<Vec<_>>(),
            ),
            Err(e) => ("negada", e.codigo.clone(), nome.trim().to_owned(), Vec::new()),
        };
        self.auditar_item(EntradaAuditoriaC5 {
            categoria: "chave".to_owned(),
            pessoa: usuario.pessoa.trim().to_owned(),
            area_id: usuario.area_id.clone(),
            acao: "usar_navegador".to_owned(),
            alvo,
            motivo,
            resultado: res_txt.to_owned(),
            detalhes: json!({
                "como": format!("navegador:{origem_aud}"),
                "campos": campos_aud,
                "funcionario_id": usuario.funcionario_id,
            }),
            criado_em: agora_s,
        })
        .await;
        resultado
    }

    /// Abre um item `tipo = senha` exclusivamente para preenchimento intermediado na extensão
    /// Chrome (`preencher_cofre`). Exige `alvos` não vazio; se `url_ou_origem` vier informada,
    /// confere a origem antes de abrir. Suporta cofre local HKDF e Proton Pass (`referencia_externa`).
    /// O valor nunca volta ao agente nem entra em auditoria ou banco de comandos.
    pub async fn abrir_senha_para_navegador(
        &self,
        cofre_hkdf: &Cofre,
        usuario: &UsuarioItemCofre,
        nome: &str,
        url_ou_origem: Option<&str>,
        agora_s: i64,
    ) -> Result<ValorItemCofre, ErroC5> {
        let mut login = self
            .abrir_login_para_navegador(cofre_hkdf, usuario, nome, url_ou_origem, Some("senha"), agora_s)
            .await?;
        let valor = login
            .campos
            .remove("senha")
            .ok_or_else(|| ErroC5::nao_encontrado("chave.campo_nao_encontrado", "Senha ausente."))?;
        Ok(ValorItemCofre {
            item: login.item,
            valor,
        })
    }

    /// O que o agente sabe do item (nome, tipo, uso, alvos), sem abrir o valor.
    pub async fn item_para_agente(
        &self,
        usuario: &UsuarioItemCofre,
        nome: &str,
        agora_s: i64,
    ) -> Result<ItemParaAgente, ErroC5> {
        let linha = self.linha_item_para_agente(usuario, nome, agora_s).await?;
        match linha {
            Some(l) => Self::item_da_linha(&l),
            None => Err(ErroC5::nao_encontrado(
                "chave.nao_encontrada",
                "Não há item com este nome liberado para este agente nesta área.",
            )),
        }
    }

    /// Abre o valor para uma saída conferida (§2.3): a origem da URL tem de estar nos alvos
    /// (intermediado), o conector tem de estar nos alvos, ou o item tem de ser `uso = processo`.
    /// `senha` nunca abre aqui (é do navegador). Aceita ou negada, a tentativa vai à auditoria.
    pub async fn abrir_item_para_saida(
        &self,
        cofre_hkdf: &Cofre,
        usuario: &UsuarioItemCofre,
        nome: &str,
        saida: &SaidaItemCofre,
        agora_s: i64,
    ) -> Result<ValorItemCofre, ErroC5> {
        let como = saida.como();
        let negar = |codigo: &str, msg: &str| ErroC5::proibido(codigo.to_owned(), msg.to_owned());
        let resultado = async {
            let candidatos = self
                .linhas_itens_para_agente(usuario, nome, agora_s)
                .await?;
            if candidatos.is_empty() {
                return Err(ErroC5::nao_encontrado(
                    "chave.nao_encontrada",
                    "Não há item com este nome liberado para este agente nesta área.",
                ));
            }
            let origem_http = match saida {
                SaidaItemCofre::Intermediado { url } => Some(origem_de_url_cofre(url).ok_or_else(|| {
                    negar(
                        "chave.url_invalida",
                        "A URL tem de ser https://, sem usuário nem senha.",
                    )
                })?),
                _ => None,
            };
            let mut escolhido: Option<(LinhaItem, ItemParaAgente)> = None;
            let mut primeiro_erro: Option<ErroC5> = None;
            for cand in candidatos {
                let item = Self::item_da_linha(&cand)?;
                let err = if item.tipo == TipoItemCofre::Senha {
                    Some(negar(
                        "chave.senha_so_no_navegador",
                        "Senha de site só é preenchida pelo servidor no navegador.",
                    ))
                } else {
                    match saida {
                        SaidaItemCofre::Intermediado { .. } => {
                            let origem = origem_http.as_deref().unwrap_or("");
                            if !item.alvos.iter().any(|a| a == origem) {
                                Some(negar(
                                    "chave.alvo_nao_permitido",
                                    "Este item não pode ser enviado a esta origem (não está nos alvos dele).",
                                ))
                            } else {
                                None
                            }
                        }
                        SaidaItemCofre::Conector { slug } => {
                            if !item.alvos.contains(&format!("conector:{slug}")) {
                                Some(negar(
                                    "chave.alvo_nao_permitido",
                                    "Este item não está liberado para este conector.",
                                ))
                            } else {
                                None
                            }
                        }
                        SaidaItemCofre::Processo { executavel } => {
                            if item.uso != UsoItemCofre::Processo {
                                Some(negar(
                                    "chave.uso_nao_processo",
                                    "Este item é só intermediado: não vai a processo do agente. O dono pode mudar para \"processo\", com o aviso de que o agente consegue ler.",
                                ))
                            } else {
                                let exe_ok = !executavel.is_empty()
                                    && executavel.len() <= 80
                                    && !executavel.contains(['/', '\\', ' '])
                                    && !contem_controle_ou_m73(executavel);
                                if !exe_ok {
                                    Some(ErroC5::invalido(
                                        "chave.executavel_invalido",
                                        "Informe só o nome do executável.",
                                    ))
                                } else {
                                    None
                                }
                            }
                        }
                    }
                };
                if let Some(e) = err {
                    if primeiro_erro.is_none() {
                        primeiro_erro = Some(e);
                    }
                    continue;
                }
                escolhido = Some((cand, item));
                break;
            }
            let Some((l, item)) = escolhido else {
                return Err(primeiro_erro.unwrap_or_else(|| {
                    ErroC5::nao_encontrado(
                        "chave.nao_encontrada",
                        "Não há item com este nome liberado para este agente nesta área.",
                    )
                }));
            };
            let escopo = EscopoChaveC5::parsear(&l.2)?;
            let tipo_valor = TipoValorChave::parsear(&l.4)?;
            let valor = self
                .abrir_valor_da_linha(cofre_hkdf, &l.9, escopo, &l.3, tipo_valor, &l.5)
                .await?;
            Ok(ValorItemCofre { item, valor })
        }
        .await;
        let (res_txt, motivo, alvo) = match &resultado {
            Ok(v) => ("resolvida", String::new(), v.item.chave_id.clone()),
            Err(e) => ("negada", e.codigo.clone(), nome.trim().to_owned()),
        };
        self.auditar_item(EntradaAuditoriaC5 {
            categoria: "chave".to_owned(),
            pessoa: usuario.pessoa.trim().to_owned(),
            area_id: usuario.area_id.clone(),
            acao: "usar_agente".to_owned(),
            alvo,
            motivo,
            resultado: res_txt.to_owned(),
            detalhes: json!({ "como": como, "funcionario_id": usuario.funcionario_id }),
            criado_em: agora_s,
        })
        .await;
        resultado
    }

    /// Abre um item para login humano de CLI em um nó (`POST /api/v1/nos/{no}/logins-cli/github`):
    /// se `uso != processo`, ainda permite quando quem pediu é o próprio dono de item pessoal
    /// (`api`/`env`) ou administrador em item `time`/`restrito` liberado; mantém recusa para
    /// terceiros sem `uso = processo`, além de recusar `senha` e `oauth`. Auditado sem valor.
    pub async fn abrir_item_para_login_cli(
        &self,
        cofre_hkdf: &Cofre,
        usuario: &UsuarioItemCofre,
        eh_admin: bool,
        nome: &str,
        executavel: &str,
        agora_s: i64,
    ) -> Result<ValorItemCofre, ErroC5> {
        let negar = |codigo: &str, msg: &str| ErroC5::proibido(codigo.to_owned(), msg.to_owned());
        let resultado = async {
            let linha = match self.linha_item_para_agente(usuario, nome, agora_s).await? {
                Some(l) => Some(l),
                None if eh_admin => self.linha_item_para_admin_login_cli(nome, agora_s).await?,
                None => None,
            };
            let Some(l) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "chave.nao_encontrada",
                    "Não há item com este nome liberado para esta pessoa.",
                ));
            };
            let item = Self::item_da_linha(&l)?;
            let escopo = EscopoChaveC5::parsear(&l.2)?;
            if item.tipo == TipoItemCofre::Senha {
                return Err(negar(
                    "chave.senha_so_no_navegador",
                    "Senha de site só é preenchida pelo servidor no navegador.",
                ));
            }
            if item.tipo == TipoItemCofre::Oauth {
                return Err(negar(
                    "chave.oauth_nao_vai_para_cli",
                    "Item OAuth não é enviado para login de CLI.",
                ));
            }
            if item.uso != UsoItemCofre::Processo {
                let pessoa_trim = usuario.pessoa.trim();
                let gestor_direto = (escopo == EscopoChaveC5::Pessoal && l.3 == pessoa_trim)
                    || (eh_admin && matches!(escopo, EscopoChaveC5::Time | EscopoChaveC5::Restrito));
                if !gestor_direto {
                    return Err(negar(
                        "chave.uso_nao_processo",
                        "Este item é só intermediado: não vai a processo do agente. O dono pode mudar para \"processo\", com o aviso de que o agente consegue ler.",
                    ));
                }
            }
            let exe_ok = !executavel.is_empty()
                && executavel.len() <= 80
                && !executavel.contains(['/', '\\', ' '])
                && !contem_controle_ou_m73(executavel);
            if !exe_ok {
                return Err(ErroC5::invalido(
                    "chave.executavel_invalido",
                    "Informe só o nome do executável.",
                ));
            }
            let tipo_valor = TipoValorChave::parsear(&l.4)?;
            let valor = self
                .abrir_valor_da_linha(cofre_hkdf, &l.9, escopo, &l.3, tipo_valor, &l.5)
                .await?;
            Ok(ValorItemCofre { item, valor })
        }
        .await;
        let (res_txt, motivo, alvo) = match &resultado {
            Ok(v) => ("resolvida", String::new(), v.item.chave_id.clone()),
            Err(e) => ("negada", e.codigo.clone(), nome.trim().to_owned()),
        };
        self.auditar_item(EntradaAuditoriaC5 {
            categoria: "chave".to_owned(),
            pessoa: usuario.pessoa.trim().to_owned(),
            area_id: usuario.area_id.clone(),
            acao: "login_cli".to_owned(),
            alvo,
            motivo,
            resultado: res_txt.to_owned(),
            detalhes: json!({ "como": format!("login_cli:{executavel}") }),
            criado_em: agora_s,
        })
        .await;
        resultado
    }

    /// Abre um item para o cabeçalho de um conector (F8, migração 085): `conector:<slug>` tem de
    /// estar nos alvos do item; `senha` nunca. Não passa pela regra de agente: o conector é da
    /// instalação e quem o usa já passou pelo nível do conector. Auditado sem valor.
    pub async fn abrir_item_para_conector(
        &self,
        cofre_hkdf: &Cofre,
        chave_id: &str,
        slug: &str,
        agora_s: i64,
    ) -> Result<Zeroizing<String>, ErroC5> {
        let id = validar_identificador_simples(chave_id, "chave_id", 128)?;
        let resultado = self
            .abrir_item_conector_sem_auditoria(cofre_hkdf, &id, slug, agora_s)
            .await;
        let (res_txt, motivo) = match &resultado {
            Ok(_) => ("resolvida", String::new()),
            Err(e) => ("negada", e.codigo.clone()),
        };
        self.auditar_item(EntradaAuditoriaC5 {
            categoria: "chave".to_owned(),
            pessoa: "_sistema".to_owned(),
            area_id: String::new(),
            acao: "usar_conector".to_owned(),
            alvo: id.clone(),
            motivo,
            resultado: res_txt.to_owned(),
            detalhes: json!({ "como": format!("conector:{slug}") }),
            criado_em: agora_s,
        })
        .await;
        resultado
    }

    /// O valor do item para a redação de saída do modo código (só mascara o que o script pode
    /// ver; o valor nunca sai do servidor): as mesmas regras de [`Self::abrir_item_para_conector`]
    /// sem auditar `usar_conector`, que é de quando o conector usa a chave de verdade.
    pub async fn abrir_item_para_redacao(
        &self,
        cofre_hkdf: &Cofre,
        chave_id: &str,
        slug: &str,
        agora_s: i64,
    ) -> Result<Zeroizing<String>, ErroC5> {
        let id = validar_identificador_simples(chave_id, "chave_id", 128)?;
        self.abrir_item_conector_sem_auditoria(cofre_hkdf, &id, slug, agora_s)
            .await
    }

    /// Abre o valor de uma chave do Cofre diretamente pelo `chave_id` para uso interno do
    /// servidor em integração administrativa (ex.: sincronização de provedores de proxy).
    /// Suporta `secreto_local` (HKDF) e `referencia_externa` (Proton Pass via `resolvedor_externo`).
    /// Rejeita chaves expiradas e impede que terceiros abram chaves de escopo `pessoal`,
    /// resolvendo sempre pelo `chave_id` exato (sem colisão por nome) e auditando sem valor.
    pub async fn abrir_chave_por_id_para_integracao(
        &self,
        cofre_hkdf: &Cofre,
        chave_id: &str,
        pessoa: &str,
        finalidade: &str,
        agora_s: i64,
    ) -> Result<Zeroizing<String>, ErroC5> {
        let id = validar_identificador_simples(chave_id, "chave_id", 128)?;
        let pessoa_ok = validar_identificador_simples(pessoa, "pessoa", 128)?;
        let resultado = async {
            let linha: Option<(String, String, String, String, String)> = sqlx::query_as(
                "SELECT escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc \
                   FROM chaves_cofre \
                  WHERE id = ?1 AND (expira_em IS NULL OR expira_em > ?2) \
                  LIMIT 1",
            )
            .bind(&id)
            .bind(agora_s)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| mapear_erro_sqlx("abrir_chave_por_id_para_integracao", e))?;
            let Some((escopo_raw, dono, cofre_id, tipo_valor_raw, valor_enc)) = linha else {
                return Err(ErroC5::nao_encontrado(
                    "chave.nao_encontrada",
                    "Chave de API vinculada não existe mais ou expirou no Cofre.",
                ));
            };
            let escopo = EscopoChaveC5::parsear(&escopo_raw)?;
            if escopo == EscopoChaveC5::Pessoal && !dono.eq_ignore_ascii_case(&pessoa_ok) {
                return Err(ErroC5::proibido(
                    "chave.acesso_negado",
                    "Chave pessoal vinculada só pode ser aberta pelo próprio titular.",
                ));
            }
            let tipo_valor = TipoValorChave::parsear(&tipo_valor_raw)?;
            self.abrir_valor_da_linha(cofre_hkdf, &cofre_id, escopo, &dono, tipo_valor, &valor_enc)
                .await
        }
        .await;
        let (res_txt, motivo) = match &resultado {
            Ok(_) => ("resolvida", String::new()),
            Err(e) => ("negada", e.codigo.clone()),
        };
        self.auditar_item(EntradaAuditoriaC5 {
            categoria: "chave".to_owned(),
            pessoa: pessoa_ok,
            area_id: String::new(),
            acao: "usar_integracao".to_owned(),
            alvo: id,
            motivo,
            resultado: res_txt.to_owned(),
            detalhes: json!({ "como": finalidade }),
            criado_em: agora_s,
        })
        .await;
        resultado
    }

    async fn abrir_item_conector_sem_auditoria(
        &self,
        cofre_hkdf: &Cofre,
        id: &str,
        slug: &str,
        agora_s: i64,
    ) -> Result<Zeroizing<String>, ErroC5> {
        let linha: Option<(String, String, String, String, String, String, String)> = sqlx::query_as(
            "SELECT escopo, dono_ou_app_id, tipo_valor, valor_enc, tipo, alvos_json, cofre_id \
               FROM chaves_cofre WHERE id = ?1 AND (expira_em IS NULL OR expira_em > ?2)",
        )
        .bind(id)
        .bind(agora_s)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("abrir_item_para_conector", e))?;
        let Some((escopo, dono, tipo_valor, valor_enc, tipo, alvos_json, cofre_id)) = linha else {
            return Err(ErroC5::nao_encontrado(
                "chave.nao_encontrada",
                "A chave ligada ao conector não existe mais ou venceu.",
            ));
        };
        if TipoItemCofre::parsear(&tipo)? == TipoItemCofre::Senha {
            return Err(ErroC5::proibido(
                "chave.senha_so_no_navegador",
                "Senha de site só é preenchida pelo servidor no navegador.",
            ));
        }
        if !alvos_de(&alvos_json).contains(&format!("conector:{slug}")) {
            return Err(ErroC5::proibido(
                "chave.alvo_nao_permitido",
                "Esta chave não está liberada para este conector (falta conector:<slug> nos alvos).",
            ));
        }
        let tipo_valor = TipoValorChave::parsear(&tipo_valor)?;
        let escopo = EscopoChaveC5::parsear(&escopo)?;
        self.abrir_valor_da_linha(cofre_hkdf, &cofre_id, escopo, &dono, tipo_valor, &valor_enc)
            .await
    }
}

/// Resultado de um lote de re-cifra para a versão ativa da chave-mestra.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoRecifra {
    /// Valores re-cifrados neste lote.
    pub recifrados: u64,
    /// Valores que não abriram (falta a versão deles na configuração).
    pub falhas: u64,
    /// Quantos ainda estão fora da versão ativa depois do lote.
    pub faltam: u64,
}

impl ResumoRecifra {
    pub fn somar(&mut self, outro: ResumoRecifra) {
        self.recifrados += outro.recifrados;
        self.falhas += outro.falhas;
        self.faltam += outro.faltam;
    }
}

/// Padrão `LIKE` dos valores já na versão ativa.
fn padrao_versao_ativa(cofre: &Cofre) -> Option<String> {
    cofre.versao_ativa().map(|v| format!("v2:{v}:%"))
}

impl RepositorioC5 {
    /// Re-cifra até `limite` valores de `chaves_cofre` (só `secreto_local`) e de
    /// `cofres_externos.credencial_enc` para a versão ativa, no escopo de cada um. A ordem é
    /// aleatória: um valor que não abre não trava o resto. A troca só vale se o valor não mudou
    /// no meio (compara o antigo). Valor nunca sai daqui.
    pub async fn recifrar_lote_c5(
        &self,
        cofre: &Cofre,
        limite: u32,
    ) -> Result<ResumoRecifra, ErroC5> {
        let Some(padrao) = padrao_versao_ativa(cofre) else {
            return Ok(ResumoRecifra::default());
        };
        let mut r = ResumoRecifra::default();
        let chaves: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT id, escopo, dono_ou_app_id, valor_enc FROM chaves_cofre \
              WHERE tipo_valor = 'secreto_local' AND valor_enc NOT LIKE ?1 \
              ORDER BY random() LIMIT ?2",
        )
        .bind(&padrao)
        .bind(i64::from(limite))
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("recifrar_lote_c5", e))?;
        for (id, escopo, dono, velho) in chaves {
            let Ok(esc) = EscopoChaveC5::parsear(&escopo) else {
                r.falhas += 1;
                continue;
            };
            match cofre.recifrar_no_escopo(&escopo_hkdf_chave(esc, &dono), &velho) {
                Ok(Some(novo)) => {
                    let feito = sqlx::query(
                        "UPDATE chaves_cofre SET valor_enc = ?1 WHERE id = ?2 AND valor_enc = ?3",
                    )
                    .bind(&novo)
                    .bind(&id)
                    .bind(&velho)
                    .execute(&self.pool_nucleo)
                    .await
                    .map_err(|e| mapear_erro_sqlx("recifrar_lote_c5", e))?;
                    r.recifrados += feito.rows_affected();
                }
                Ok(None) => {}
                Err(_) => r.falhas += 1,
            }
        }
        let restam_campos =
            limite.saturating_sub(u32::try_from(r.recifrados + r.falhas).unwrap_or(u32::MAX));
        let chaves_campos: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT id, escopo, dono_ou_app_id, campos_enc FROM chaves_cofre \
              WHERE campos_enc IS NOT NULL AND campos_enc NOT LIKE ?1 \
              ORDER BY random() LIMIT ?2",
        )
        .bind(&padrao)
        .bind(i64::from(restam_campos))
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("recifrar_lote_c5 campos", e))?;
        for (id, escopo, dono, velho) in chaves_campos {
            let Ok(esc) = EscopoChaveC5::parsear(&escopo) else {
                r.falhas += 1;
                continue;
            };
            match cofre.recifrar_no_escopo(&escopo_hkdf_chave(esc, &dono), &velho) {
                Ok(Some(novo)) => {
                    let feito = sqlx::query(
                        "UPDATE chaves_cofre SET campos_enc = ?1 WHERE id = ?2 AND campos_enc = ?3",
                    )
                    .bind(&novo)
                    .bind(&id)
                    .bind(&velho)
                    .execute(&self.pool_nucleo)
                    .await
                    .map_err(|e| mapear_erro_sqlx("recifrar_lote_c5 campos", e))?;
                    r.recifrados += feito.rows_affected();
                }
                Ok(None) => {}
                Err(_) => r.falhas += 1,
            }
        }
        let restam =
            limite.saturating_sub(u32::try_from(r.recifrados + r.falhas).unwrap_or(u32::MAX));
        let cofres: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
            "SELECT id, escopo, dono_pessoa, credencial_enc FROM cofres_externos \
              WHERE credencial_enc IS NOT NULL AND credencial_enc NOT LIKE ?1 \
              ORDER BY random() LIMIT ?2",
        )
        .bind(&padrao)
        .bind(i64::from(restam))
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("recifrar_lote_c5", e))?;
        for (id, escopo, dono, velho) in cofres {
            let Ok(esc) = EscopoCofreC5::parsear(&escopo) else {
                r.falhas += 1;
                continue;
            };
            let escopo_hkdf = escopo_hkdf_cofre(esc, dono.as_deref(), &id);
            match cofre.recifrar_no_escopo(&escopo_hkdf, &velho) {
                Ok(Some(novo)) => {
                    let feito = sqlx::query(
                        "UPDATE cofres_externos SET credencial_enc = ?1 \
                          WHERE id = ?2 AND credencial_enc = ?3",
                    )
                    .bind(&novo)
                    .bind(&id)
                    .bind(&velho)
                    .execute(&self.pool_nucleo)
                    .await
                    .map_err(|e| mapear_erro_sqlx("recifrar_lote_c5", e))?;
                    r.recifrados += feito.rows_affected();
                }
                Ok(None) => {}
                Err(_) => r.falhas += 1,
            }
        }
        let faltam: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM chaves_cofre \
                      WHERE tipo_valor = 'secreto_local' AND valor_enc NOT LIKE ?1) \
                  + (SELECT COUNT(*) FROM chaves_cofre \
                      WHERE campos_enc IS NOT NULL AND campos_enc NOT LIKE ?1) \
                  + (SELECT COUNT(*) FROM cofres_externos \
                      WHERE credencial_enc IS NOT NULL AND credencial_enc NOT LIKE ?1)",
        )
        .bind(&padrao)
        .fetch_one(&self.pool_nucleo)
        .await
        .map_err(|e| mapear_erro_sqlx("recifrar_lote_c5", e))?;
        r.faltam = u64::try_from(faltam).unwrap_or(0);
        Ok(r)
    }
}
