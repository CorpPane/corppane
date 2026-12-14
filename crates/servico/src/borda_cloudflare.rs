//! Cliente da API da Cloudflare para montar a borda (túnel, DNS, aplicação do Access).
//!
//! - **Host fixo** `https://api.cloudflare.com/client/v4`: toda URL é montada aqui a partir de
//!   identificadores conferidos; nada vindo de fora vira host ou caminho. O transporte de produção
//!   é a guarda SSRF (`ClienteHttpSsrf`) com só esse host.
//! - **Token só pela [`FonteTokenCloudflare`]**: a de produção é o cofre (frente do cofre,
//!   migração `076`); este módulo não guarda token em lugar nenhum. O token só sai no cabeçalho
//!   `Authorization` do pedido; erro, registro, `Debug` e plano nunca o levam.
//! - **Plano antes de efeito**: [`ClienteCloudflare::planejar`] só lê e devolve as mudanças que
//!   faltam; [`ClienteCloudflare::aplicar`] executa um plano e devolve, para cada passo, como
//!   desfazer. Planejar de novo depois de aplicar dá plano vazio.
//! - **Token largo é recusado** na conferência ([`ClienteCloudflare::conferir_token`]): ativo,
//!   alcançando só a conta e a zona escolhidas.
//!
//! Caminhos e corpos conferidos na referência oficial da API em 2026-12-08:
//! `POST/GET /accounts/{conta}/cfd_tunnel` (`name`, `config_src`, filtros `name` e
//! `is_deleted`), `GET/PUT /accounts/{conta}/cfd_tunnel/{id}/configurations` (`config.ingress`,
//! `service` aceita `unix://` e `http_status:404`), `GET/POST/PATCH /zones/{zona}/dns_records`
//! (`type`, `name`, `content`, `proxied`, `ttl` 1 = automático). Não conferidos nesta leitura,
//! seguidos pela forma conhecida: `GET /user/tokens/verify`, `GET /zones`, `GET /accounts` e
//! `GET/POST /accounts/{conta}/access/apps` (`type: self_hosted`, `domain`; a resposta traz `aud`).
//!
//! Sem chamada real nesta fatia: os testes usam um servidor falso no lugar do transporte.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::sync::Arc;

use nucleo_navegadores::nuvem_provedores::{ClienteHttpNuvem, FutNuvem, RequisicaoHttpNuvem};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// A única base de URL deste cliente.
pub const API_CLOUDFLARE: &str = "https://api.cloudflare.com/client/v4";
const HOST_API: &str = "api.cloudflare.com";

/// De onde vem o token (produção: o cofre). O valor volta em [`Zeroizing`].
pub trait FonteTokenCloudflare: Send + Sync {
    fn token(&self) -> FutNuvem<'_, Result<Zeroizing<String>, String>>;
}

/// Erro do cliente: nunca leva o token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroCloudflare {
    pub codigo: &'static str,
    pub mensagem: String,
}

impl ErroCloudflare {
    fn novo(codigo: &'static str, mensagem: impl Into<String>) -> Self {
        Self {
            codigo,
            mensagem: mensagem.into(),
        }
    }
}

// ------------------------------------------------------------ o que se quer

/// A borda desejada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlvoBorda {
    /// Identificador da conta (32 hexadecimais).
    pub conta: String,
    /// Identificador da zona (32 hexadecimais).
    pub zona: String,
    /// Host público do portal, dentro da zona (`portal.exemplo.com`).
    pub host: String,
    /// Nome do túnel (`[a-z0-9-]`, até 64).
    pub nome_tunel: String,
    /// Destino no servidor: `unix:/caminho/do/soquete` (o soquete do proxy) ou
    /// `http://127.0.0.1:<porta>`.
    pub origem: String,
    /// Aplicação do Access para o host (nome), se for para proteger com Access.
    pub app_access: Option<String>,
}

pub(crate) fn id_cf_valido(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn host_valido(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.contains('.')
        && h.split('.').all(|r| {
            !r.is_empty()
                && r.len() <= 63
                && !r.starts_with('-')
                && !r.ends_with('-')
                && r.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Nome do túnel: até 64 caracteres `[a-z0-9-]`.
pub(crate) fn nome_tunel_valido(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Origem do túnel: `unix:/caminho` (o soquete do proxy) ou `http://127.0.0.1:<porta>`.
pub(crate) fn origem_valida(o: &str) -> bool {
    match o.strip_prefix("unix:") {
        Some(c) => c.starts_with('/') && !c.contains("..") && c.len() < 108,
        None => o
            .strip_prefix("http://127.0.0.1:")
            .and_then(|p| p.parse::<u16>().ok())
            .is_some_and(|p| p > 0),
    }
}

impl AlvoBorda {
    pub fn conferir(&self) -> Result<(), ErroCloudflare> {
        let erro = |m: &str| Err(ErroCloudflare::novo("borda.alvo_invalido", m));
        if !id_cf_valido(&self.conta) || !id_cf_valido(&self.zona) {
            return erro("Conta e zona são identificadores de 32 hexadecimais.");
        }
        if !host_valido(&self.host) {
            return erro("Host público inválido (minúsculas, com domínio).");
        }
        if !nome_tunel_valido(&self.nome_tunel) {
            return erro("Nome do túnel: até 64 caracteres [a-z0-9-].");
        }
        if !origem_valida(&self.origem) {
            return erro("Origem deve ser unix:/caminho ou http://127.0.0.1:<porta>.");
        }
        if let Some(n) = &self.app_access
            && (n.is_empty() || n.len() > 100 || n.chars().any(char::is_control))
        {
            return erro("Nome da aplicação do Access: 1 a 100 caracteres.");
        }
        Ok(())
    }

    /// As regras de entrada desejadas do túnel: o host vai para a origem; o resto, 404.
    pub fn ingress(&self) -> Value {
        json!([
            { "hostname": self.host, "service": self.origem },
            { "service": "http_status:404" },
        ])
    }

    /// O CNAME que o host deve ter para o túnel.
    pub fn alvo_cname(tunel_id: &str) -> String {
        format!("{tunel_id}.cfargotunnel.com")
    }
}

// ------------------------------------------------------------ plano

/// Uma mudança na Cloudflare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mudanca {
    CriarTunel,
    /// `tunel_id` vazio: o túnel que a mudança anterior do mesmo plano cria.
    ConfigurarTunel {
        tunel_id: String,
    },
    CriarCname {
        tunel_id: String,
    },
    CorrigirCname {
        registro_id: String,
        tunel_id: String,
    },
    CriarAppAccess {
        nome: String,
    },
}

impl Mudanca {
    pub fn descricao(&self, alvo: &AlvoBorda) -> String {
        match self {
            Self::CriarTunel => format!("Criar o túnel \"{}\".", alvo.nome_tunel),
            Self::ConfigurarTunel { .. } => {
                format!("Mandar {} para {} pelo túnel.", alvo.host, alvo.origem)
            }
            Self::CriarCname { .. } => format!("Criar o CNAME de {} para o túnel.", alvo.host),
            Self::CorrigirCname { .. } => {
                format!("Apontar o CNAME existente de {} para o túnel.", alvo.host)
            }
            Self::CriarAppAccess { nome } => {
                format!("Criar a aplicação do Access \"{nome}\" para {}.", alvo.host)
            }
        }
    }
}

/// O que um plano fez, passo a passo, e como desfazer cada passo (método e caminho na API).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feito {
    pub descricao: String,
    pub desfazer: Option<(&'static str, String)>,
    /// Identificador criado (túnel, registro, aplicação), quando houver.
    pub criado: Option<String>,
}

/// O que a conferência do token achou.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscopoToken {
    pub contas: usize,
    pub zonas: usize,
}

// ------------------------------------------------------------ cliente

pub struct ClienteCloudflare {
    transporte: Arc<dyn ClienteHttpNuvem>,
    fonte: Arc<dyn FonteTokenCloudflare>,
}

impl std::fmt::Debug for ClienteCloudflare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClienteCloudflare")
            .field("api", &API_CLOUDFLARE)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

fn codificar(v: &str) -> String {
    v.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

impl ClienteCloudflare {
    /// Produção: guarda SSRF com só o host da API.
    pub fn novo(fonte: Arc<dyn FonteTokenCloudflare>) -> Self {
        let t = nucleo_navegadores::nuvem_provedores::ClienteHttpSsrf::com_dns_sistema(Arc::new(
            crate::nucleo::estado::ConectorTlsPinado::sistema(),
        ))
        .com_hosts_permitidos(vec![HOST_API.to_owned()]);
        Self::com_transporte(Arc::new(t), fonte)
    }

    /// Testes: servidor falso no lugar do transporte.
    pub fn com_transporte(
        transporte: Arc<dyn ClienteHttpNuvem>,
        fonte: Arc<dyn FonteTokenCloudflare>,
    ) -> Self {
        Self { transporte, fonte }
    }

    /// Um pedido à API; `caminho` começa com `/` e é montado só aqui.
    async fn pedir(
        &self,
        metodo: &str,
        caminho: &str,
        corpo: Option<Value>,
    ) -> Result<Value, ErroCloudflare> {
        let token = self.fonte.token().await.map_err(|_| {
            ErroCloudflare::novo(
                "borda.sem_token",
                "Token da Cloudflare indisponível no cofre.",
            )
        })?;
        if token.is_empty() || token.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(ErroCloudflare::novo(
                "borda.sem_token",
                "Token da Cloudflare ausente ou malformado no cofre.",
            ));
        }
        let mut cabecalhos = vec![(
            "Authorization".to_owned(),
            Zeroizing::new(format!("Bearer {}", token.as_str())),
        )];
        if corpo.is_some() {
            cabecalhos.push((
                "Content-Type".to_owned(),
                Zeroizing::new("application/json".to_owned()),
            ));
        }
        let req = RequisicaoHttpNuvem {
            metodo: metodo.to_owned(),
            url: format!("{API_CLOUDFLARE}{caminho}"),
            cabecalhos,
            corpo: corpo.map(|c| c.to_string()),
            timeout_ms: 15_000,
        };
        let r = self.transporte.enviar(req).await.map_err(|e| {
            ErroCloudflare::novo(
                "borda.api_indisponivel",
                format!(
                    "API da Cloudflare: {}",
                    e.mensagem.replace(token.as_str(), "[REDACTED]")
                ),
            )
        })?;
        let v: Value = serde_json::from_str(&r.corpo).map_err(|_| {
            ErroCloudflare::novo(
                "borda.api_resposta",
                format!("Resposta ilegível da API (HTTP {}).", r.status),
            )
        })?;
        if !(200..300).contains(&r.status) || v.get("success") != Some(&Value::Bool(true)) {
            let msg = v["errors"]
                .as_array()
                .and_then(|e| e.first())
                .and_then(|e| e["message"].as_str())
                .unwrap_or("sem detalhe")
                .chars()
                .take(300)
                .collect::<String>()
                .replace(token.as_str(), "[REDACTED]");
            let codigo = match r.status {
                401 | 403 => "borda.token_sem_permissao",
                404 => "borda.nao_encontrado",
                409 => "borda.conflito",
                429 => "borda.api_limite",
                _ => "borda.api_recusou",
            };
            return Err(ErroCloudflare::novo(
                codigo,
                format!("API da Cloudflare (HTTP {}): {msg}", r.status),
            ));
        }
        Ok(v)
    }

    /// Confere o token antes de guardar ou usar: ativo, só a conta e a zona do alvo.
    pub async fn conferir_token(&self, alvo: &AlvoBorda) -> Result<EscopoToken, ErroCloudflare> {
        alvo.conferir()?;
        let v = self.pedir("GET", "/user/tokens/verify", None).await?;
        if v["result"]["status"].as_str() != Some("active") {
            return Err(ErroCloudflare::novo(
                "borda.token_invalido",
                "O token não está ativo.",
            ));
        }
        let zonas = self.pedir("GET", "/zones?per_page=50", None).await?;
        let zonas: Vec<&str> = zonas["result"]
            .as_array()
            .map(|z| z.iter().filter_map(|z| z["id"].as_str()).collect())
            .unwrap_or_default();
        let contas = self.pedir("GET", "/accounts?per_page=50", None).await?;
        let contas: Vec<&str> = contas["result"]
            .as_array()
            .map(|c| c.iter().filter_map(|c| c["id"].as_str()).collect())
            .unwrap_or_default();
        if zonas != [alvo.zona.as_str()] || contas != [alvo.conta.as_str()] {
            return Err(ErroCloudflare::novo(
                "borda.token_largo",
                format!(
                    "O token alcança {} zona(s) e {} conta(s); crie um que alcance só a zona e a \
                     conta escolhidas.",
                    zonas.len(),
                    contas.len()
                ),
            ));
        }
        Ok(EscopoToken {
            contas: contas.len(),
            zonas: zonas.len(),
        })
    }

    async fn tunel_existente(&self, alvo: &AlvoBorda) -> Result<Option<String>, ErroCloudflare> {
        let v = self
            .pedir(
                "GET",
                &format!(
                    "/accounts/{}/cfd_tunnel?is_deleted=false&name={}",
                    alvo.conta,
                    codificar(&alvo.nome_tunel)
                ),
                None,
            )
            .await?;
        Ok(v["result"]
            .as_array()
            .and_then(|t| {
                t.iter()
                    .find(|t| t["name"].as_str() == Some(alvo.nome_tunel.as_str()))
            })
            .and_then(|t| t["id"].as_str())
            .map(str::to_owned))
    }

    /// Só lê: as mudanças que faltam para chegar ao alvo.
    pub async fn planejar(&self, alvo: &AlvoBorda) -> Result<Vec<Mudanca>, ErroCloudflare> {
        alvo.conferir()?;
        let mut plano = Vec::new();
        let tunel = self.tunel_existente(alvo).await?;
        let tunel_id = match &tunel {
            Some(id) => {
                let c = self
                    .pedir(
                        "GET",
                        &format!("/accounts/{}/cfd_tunnel/{id}/configurations", alvo.conta),
                        None,
                    )
                    .await?;
                if c["result"]["config"]["ingress"] != alvo.ingress() {
                    plano.push(Mudanca::ConfigurarTunel {
                        tunel_id: id.clone(),
                    });
                }
                id.clone()
            }
            None => {
                plano.push(Mudanca::CriarTunel);
                plano.push(Mudanca::ConfigurarTunel {
                    tunel_id: String::new(),
                });
                String::new()
            }
        };
        let registros = self
            .pedir(
                "GET",
                &format!(
                    "/zones/{}/dns_records?type=CNAME&name={}",
                    alvo.zona,
                    codificar(&alvo.host)
                ),
                None,
            )
            .await?;
        let registro = registros["result"].as_array().and_then(|r| {
            r.iter()
                .find(|r| r["name"].as_str() == Some(alvo.host.as_str()))
        });
        match registro {
            None => plano.push(Mudanca::CriarCname {
                tunel_id: tunel_id.clone(),
            }),
            Some(r) => {
                let certo = !tunel_id.is_empty()
                    && r["content"].as_str() == Some(AlvoBorda::alvo_cname(&tunel_id).as_str())
                    && r["proxied"] == Value::Bool(true);
                if !certo {
                    plano.push(Mudanca::CorrigirCname {
                        registro_id: r["id"].as_str().unwrap_or_default().to_owned(),
                        tunel_id: tunel_id.clone(),
                    });
                }
            }
        }
        if let Some(nome) = &alvo.app_access {
            let apps = self
                .pedir(
                    "GET",
                    &format!("/accounts/{}/access/apps", alvo.conta),
                    None,
                )
                .await?;
            let tem = apps["result"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|a| a["domain"].as_str() == Some(alvo.host.as_str()))
            });
            if !tem {
                plano.push(Mudanca::CriarAppAccess { nome: nome.clone() });
            }
        }
        Ok(plano)
    }

    /// Executa o plano na ordem; para no primeiro erro e devolve o que já fez (para desfazer).
    pub async fn aplicar(
        &self,
        alvo: &AlvoBorda,
        plano: &[Mudanca],
    ) -> (Vec<Feito>, Result<(), ErroCloudflare>) {
        let mut feitos = Vec::new();
        if let Err(e) = alvo.conferir() {
            return (feitos, Err(e));
        }
        let mut tunel_criado: Option<String> = None;
        for m in plano {
            let r = self.aplicar_um(alvo, m, &mut tunel_criado).await;
            match r {
                Ok(f) => feitos.push(f),
                Err(e) => return (feitos, Err(e)),
            }
        }
        (feitos, Ok(()))
    }

    async fn aplicar_um(
        &self,
        alvo: &AlvoBorda,
        m: &Mudanca,
        tunel_criado: &mut Option<String>,
    ) -> Result<Feito, ErroCloudflare> {
        let qual_tunel = |id: &str| -> Result<String, ErroCloudflare> {
            if !id.is_empty() {
                return Ok(id.to_owned());
            }
            tunel_criado.clone().ok_or_else(|| {
                ErroCloudflare::novo("borda.plano_invalido", "Plano sem o túnel antes do uso.")
            })
        };
        let descricao = m.descricao(alvo);
        match m {
            Mudanca::CriarTunel => {
                let v = self
                    .pedir(
                        "POST",
                        &format!("/accounts/{}/cfd_tunnel", alvo.conta),
                        Some(json!({ "name": alvo.nome_tunel, "config_src": "cloudflare" })),
                    )
                    .await?;
                let id = v["result"]["id"]
                    .as_str()
                    .filter(|i| {
                        i.len() <= 36 && i.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
                    })
                    .ok_or_else(|| {
                        ErroCloudflare::novo("borda.api_resposta", "Túnel criado sem id.")
                    })?
                    .to_owned();
                *tunel_criado = Some(id.clone());
                Ok(Feito {
                    descricao,
                    desfazer: Some((
                        "DELETE",
                        format!("/accounts/{}/cfd_tunnel/{id}", alvo.conta),
                    )),
                    criado: Some(id),
                })
            }
            Mudanca::ConfigurarTunel { tunel_id } => {
                let id = qual_tunel(tunel_id)?;
                self.pedir(
                    "PUT",
                    &format!("/accounts/{}/cfd_tunnel/{id}/configurations", alvo.conta),
                    Some(json!({ "config": { "ingress": alvo.ingress() } })),
                )
                .await?;
                // A configuração anterior não é guardada aqui: desfazer o túnel a leva junto.
                Ok(Feito {
                    descricao,
                    desfazer: None,
                    criado: None,
                })
            }
            Mudanca::CriarCname { tunel_id } => {
                let id = qual_tunel(tunel_id)?;
                let v = self
                    .pedir(
                        "POST",
                        &format!("/zones/{}/dns_records", alvo.zona),
                        Some(json!({
                            "type": "CNAME",
                            "name": alvo.host,
                            "content": AlvoBorda::alvo_cname(&id),
                            "proxied": true,
                            "ttl": 1,
                            "comment": "Borda do núcleo (túnel)",
                        })),
                    )
                    .await?;
                let rid = v["result"]["id"].as_str().unwrap_or_default().to_owned();
                Ok(Feito {
                    descricao,
                    desfazer: (!rid.is_empty())
                        .then(|| ("DELETE", format!("/zones/{}/dns_records/{rid}", alvo.zona))),
                    criado: Some(rid),
                })
            }
            Mudanca::CorrigirCname {
                registro_id,
                tunel_id,
            } => {
                let id = qual_tunel(tunel_id)?;
                if !id_cf_valido(registro_id) {
                    return Err(ErroCloudflare::novo(
                        "borda.plano_invalido",
                        "Registro DNS sem identificador válido.",
                    ));
                }
                self.pedir(
                    "PATCH",
                    &format!("/zones/{}/dns_records/{registro_id}", alvo.zona),
                    Some(json!({
                        "type": "CNAME",
                        "content": AlvoBorda::alvo_cname(&id),
                        "proxied": true,
                    })),
                )
                .await?;
                Ok(Feito {
                    descricao,
                    desfazer: None,
                    criado: None,
                })
            }
            Mudanca::CriarAppAccess { nome } => {
                let v = self
                    .pedir(
                        "POST",
                        &format!("/accounts/{}/access/apps", alvo.conta),
                        Some(json!({
                            "name": nome,
                            "domain": alvo.host,
                            "type": "self_hosted",
                            "session_duration": "24h",
                        })),
                    )
                    .await?;
                let app = v["result"]["id"].as_str().unwrap_or_default().to_owned();
                Ok(Feito {
                    descricao,
                    desfazer: (!app.is_empty()).then(|| {
                        (
                            "DELETE",
                            format!("/accounts/{}/access/apps/{app}", alvo.conta),
                        )
                    }),
                    criado: v["result"]["aud"].as_str().map(str::to_owned),
                })
            }
        }
    }

    /// Desfaz um passo (o par devolvido em [`Feito::desfazer`]). Só `DELETE` em caminho desta API.
    pub async fn desfazer(&self, passo: &(&'static str, String)) -> Result<(), ErroCloudflare> {
        let (metodo, caminho) = passo;
        let seguro = *metodo == "DELETE"
            && (caminho.starts_with("/accounts/") || caminho.starts_with("/zones/"))
            && !caminho.contains("..")
            && !caminho.contains('?')
            && caminho
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_'));
        if !seguro {
            return Err(ErroCloudflare::novo(
                "borda.plano_invalido",
                "Passo de desfazer fora do formato.",
            ));
        }
        self.pedir(metodo, caminho, None).await.map(|_| ())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use nucleo_navegadores::nuvem_provedores::{ErroProvedor, RespostaHttpNuvem};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    const TOKEN: &str = "tok-falso-cf-0123456789abcdefghijklmnopqrstu";
    const CONTA: &str = "0123456789abcdef0123456789abcdef";
    const ZONA: &str = "fedcba9876543210fedcba9876543210";

    struct Fonte(Option<&'static str>);
    impl FonteTokenCloudflare for Fonte {
        fn token(&self) -> FutNuvem<'_, Result<Zeroizing<String>, String>> {
            let t = self.0;
            Box::pin(async move {
                t.map(|t| Zeroizing::new(t.to_owned()))
                    .ok_or_else(|| "cofre vazio".to_owned())
            })
        }
    }

    /// Uma Cloudflare de mentira, em memória.
    #[derive(Default)]
    struct Falsa {
        estado: Mutex<Estado>,
    }

    #[derive(Default)]
    struct Estado {
        tuneis: BTreeMap<String, (String, Value)>,
        dns: BTreeMap<String, Value>,
        apps: Vec<Value>,
        zonas: Vec<&'static str>,
        contas: Vec<&'static str>,
        token_ativo: bool,
        pedidos: Vec<(String, String)>,
        escritas: usize,
        seq: u32,
    }

    fn ok(r: Value) -> RespostaHttpNuvem {
        RespostaHttpNuvem {
            status: 200,
            corpo: json!({ "success": true, "errors": [], "messages": [], "result": r })
                .to_string(),
        }
    }

    fn falha(status: u16, msg: &str) -> RespostaHttpNuvem {
        RespostaHttpNuvem {
            status,
            corpo: json!({ "success": false, "errors": [{ "code": 1000, "message": msg }] })
                .to_string(),
        }
    }

    impl Falsa {
        fn nova() -> Arc<Self> {
            let f = Arc::new(Self::default());
            {
                let mut e = f.estado.lock().unwrap_or_else(|e| e.into_inner());
                e.zonas = vec![ZONA];
                e.contas = vec![CONTA];
                e.token_ativo = true;
            }
            f
        }

        fn com<R>(&self, f: impl FnOnce(&mut Estado) -> R) -> R {
            f(&mut self.estado.lock().unwrap_or_else(|e| e.into_inner()))
        }

        fn responder(&self, req: &RequisicaoHttpNuvem) -> RespostaHttpNuvem {
            let mut e = self.estado.lock().unwrap_or_else(|e| e.into_inner());
            let auth = req
                .cabecalhos
                .iter()
                .find(|(k, _)| k == "Authorization")
                .map(|(_, v)| v.as_str().to_owned());
            if auth.as_deref() != Some(&format!("Bearer {TOKEN}")) {
                return falha(401, "sem token");
            }
            let Some(resto) = req.url.strip_prefix(API_CLOUDFLARE) else {
                return falha(400, "host errado");
            };
            let (caminho, consulta) = resto.split_once('?').unwrap_or((resto, ""));
            e.pedidos.push((req.metodo.clone(), resto.to_owned()));
            let corpo: Value = req
                .corpo
                .as_deref()
                .and_then(|c| serde_json::from_str(c).ok())
                .unwrap_or(Value::Null);
            if req.metodo != "GET" {
                e.escritas += 1;
            }
            let p: Vec<&str> = caminho.split('/').filter(|s| !s.is_empty()).collect();
            match (req.metodo.as_str(), p.as_slice()) {
                ("GET", ["user", "tokens", "verify"]) => ok(json!({
                    "id": "t1",
                    "status": if e.token_ativo { "active" } else { "disabled" },
                })),
                ("GET", ["zones"]) => ok(json!(
                    e.zonas.iter().map(|z| json!({"id": z})).collect::<Vec<_>>()
                )),
                ("GET", ["accounts"]) => ok(json!(
                    e.contas
                        .iter()
                        .map(|c| json!({"id": c}))
                        .collect::<Vec<_>>()
                )),
                ("GET", ["accounts", c, "cfd_tunnel"]) if *c == CONTA => {
                    let nome = consulta
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("name="))
                        .unwrap_or_default();
                    ok(json!(
                        e.tuneis
                            .iter()
                            .filter(|(_, (n, _))| n == nome)
                            .map(|(id, (n, _))| json!({"id": id, "name": n}))
                            .collect::<Vec<_>>()
                    ))
                }
                ("POST", ["accounts", c, "cfd_tunnel"]) if *c == CONTA => {
                    e.seq += 1;
                    let id = format!("aaaaaaaa-bbbb-cccc-dddd-{:012x}", e.seq);
                    let nome = corpo["name"].as_str().unwrap_or_default().to_owned();
                    e.tuneis.insert(id.clone(), (nome, Value::Null));
                    ok(json!({"id": id}))
                }
                ("GET", ["accounts", c, "cfd_tunnel", id, "configurations"]) if *c == CONTA => {
                    match e.tuneis.get(*id) {
                        Some((_, cfg)) => ok(json!({"config": {"ingress": cfg}})),
                        None => falha(404, "túnel"),
                    }
                }
                ("PUT", ["accounts", c, "cfd_tunnel", id, "configurations"]) if *c == CONTA => {
                    match e.tuneis.get_mut(*id) {
                        Some(t) => {
                            t.1 = corpo["config"]["ingress"].clone();
                            ok(json!({}))
                        }
                        None => falha(404, "túnel"),
                    }
                }
                ("DELETE", ["accounts", c, "cfd_tunnel", id]) if *c == CONTA => {
                    e.tuneis.remove(*id);
                    ok(json!({}))
                }
                ("GET", ["zones", z, "dns_records"]) if *z == ZONA => {
                    let nome = consulta
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("name="))
                        .unwrap_or_default()
                        .to_owned();
                    ok(json!(
                        e.dns
                            .values()
                            .filter(|r| r["name"] == nome.as_str())
                            .cloned()
                            .collect::<Vec<_>>()
                    ))
                }
                ("POST", ["zones", z, "dns_records"]) if *z == ZONA => {
                    e.seq += 1;
                    let id = format!("{:032x}", e.seq);
                    let mut r = corpo.clone();
                    r["id"] = json!(id);
                    e.dns.insert(id.clone(), r);
                    ok(json!({"id": id}))
                }
                ("PATCH", ["zones", z, "dns_records", id]) if *z == ZONA => {
                    match e.dns.get_mut(*id) {
                        Some(r) => {
                            r["content"] = corpo["content"].clone();
                            r["proxied"] = corpo["proxied"].clone();
                            ok(json!({}))
                        }
                        None => falha(404, "registro"),
                    }
                }
                ("DELETE", ["zones", z, "dns_records", id]) if *z == ZONA => {
                    e.dns.remove(*id);
                    ok(json!({}))
                }
                ("GET", ["accounts", c, "access", "apps"]) if *c == CONTA => ok(json!(e.apps)),
                ("POST", ["accounts", c, "access", "apps"]) if *c == CONTA => {
                    e.seq += 1;
                    let app = json!({"id": format!("app{}", e.seq), "aud": "aud-nova", "domain": corpo["domain"]});
                    e.apps.push(app.clone());
                    ok(app)
                }
                _ => falha(
                    404,
                    &format!("rota falsa desconhecida: {} {caminho}", req.metodo),
                ),
            }
        }
    }

    impl ClienteHttpNuvem for Falsa {
        fn enviar<'a>(
            &'a self,
            req: RequisicaoHttpNuvem,
        ) -> FutNuvem<'a, Result<RespostaHttpNuvem, ErroProvedor>> {
            let r = self.responder(&req);
            Box::pin(async move { Ok(r) })
        }
    }

    fn alvo() -> AlvoBorda {
        AlvoBorda {
            conta: CONTA.to_owned(),
            zona: ZONA.to_owned(),
            host: "portal.exemplo.com".to_owned(),
            nome_tunel: "nucleo-portal".to_owned(),
            origem: "unix:/run/orq/proxy.sock".to_owned(),
            app_access: Some("Portal".to_owned()),
        }
    }

    fn cliente(f: &Arc<Falsa>, token: Option<&'static str>) -> ClienteCloudflare {
        ClienteCloudflare::com_transporte(f.clone(), Arc::new(Fonte(token)))
    }

    #[tokio::test]
    async fn plano_aplica_e_a_segunda_vez_nao_muda_nada() {
        let f = Falsa::nova();
        let c = cliente(&f, Some(TOKEN));
        let plano = c.planejar(&alvo()).await.unwrap();
        assert_eq!(
            plano,
            vec![
                Mudanca::CriarTunel,
                Mudanca::ConfigurarTunel {
                    tunel_id: String::new()
                },
                Mudanca::CriarCname {
                    tunel_id: String::new()
                },
                Mudanca::CriarAppAccess {
                    nome: "Portal".to_owned()
                },
            ]
        );
        assert_eq!(f.com(|e| e.escritas), 0, "planejar só lê");
        let (feitos, r) = c.aplicar(&alvo(), &plano).await;
        r.unwrap();
        assert_eq!(feitos.len(), 4);
        assert_eq!(feitos[3].criado.as_deref(), Some("aud-nova"));
        let id = feitos[0].criado.clone().unwrap();
        f.com(|e| {
            let r = e.dns.values().next().unwrap();
            assert_eq!(r["content"], format!("{id}.cfargotunnel.com"));
            assert_eq!(r["proxied"], true);
            assert_eq!(e.tuneis[&id].1, alvo().ingress());
        });
        let escritas = f.com(|e| e.escritas);
        assert!(c.planejar(&alvo()).await.unwrap().is_empty(), "idempotente");
        let (feitos, r) = c.aplicar(&alvo(), &[]).await;
        r.unwrap();
        assert!(feitos.is_empty());
        assert_eq!(
            f.com(|e| e.escritas),
            escritas,
            "nada escrito na segunda vez"
        );
    }

    #[tokio::test]
    async fn cname_para_outro_lugar_vira_correcao_e_desfazer_apaga() {
        let f = Falsa::nova();
        let c = cliente(&f, Some(TOKEN));
        let mut a = alvo();
        a.app_access = None;
        let (feitos, r) = c.aplicar(&a, &c.planejar(&a).await.unwrap()).await;
        r.unwrap();
        // Alguém aponta o CNAME para outro lugar.
        f.com(|e| {
            let r = e.dns.values_mut().next().unwrap();
            r["content"] = json!("outro.exemplo.net");
        });
        let plano = c.planejar(&a).await.unwrap();
        assert!(
            matches!(plano.as_slice(), [Mudanca::CorrigirCname { .. }]),
            "{plano:?}"
        );
        c.aplicar(&a, &plano).await.1.unwrap();
        assert!(c.planejar(&a).await.unwrap().is_empty());
        // Desfazer: só os passos com DELETE, do último para o primeiro.
        for f2 in feitos.iter().rev() {
            if let Some(p) = &f2.desfazer {
                c.desfazer(p).await.unwrap();
            }
        }
        f.com(|e| {
            assert!(e.tuneis.is_empty());
            assert!(e.dns.is_empty());
        });
        assert!(
            c.desfazer(&("POST", "/accounts/x".to_owned()))
                .await
                .is_err()
        );
        assert!(
            c.desfazer(&("DELETE", "/accounts/../x".to_owned()))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn token_largo_ou_inativo_e_recusado() {
        let f = Falsa::nova();
        let c = cliente(&f, Some(TOKEN));
        assert_eq!(
            c.conferir_token(&alvo()).await.unwrap(),
            EscopoToken {
                contas: 1,
                zonas: 1
            }
        );
        f.com(|e| e.zonas.push("11111111111111111111111111111111"));
        assert_eq!(
            c.conferir_token(&alvo()).await.unwrap_err().codigo,
            "borda.token_largo"
        );
        f.com(|e| {
            e.zonas = vec![ZONA];
            e.contas.push("22222222222222222222222222222222");
        });
        assert_eq!(
            c.conferir_token(&alvo()).await.unwrap_err().codigo,
            "borda.token_largo"
        );
        f.com(|e| {
            e.contas = vec![CONTA];
            e.token_ativo = false;
        });
        assert_eq!(
            c.conferir_token(&alvo()).await.unwrap_err().codigo,
            "borda.token_invalido"
        );
    }

    #[tokio::test]
    async fn token_nunca_aparece_fora_do_cabecalho() {
        let f = Falsa::nova();
        let c = cliente(&f, Some(TOKEN));
        let plano = c.planejar(&alvo()).await.unwrap();
        let (feitos, _) = c.aplicar(&alvo(), &plano).await;
        let textos = format!("{c:?} {plano:?} {feitos:?}");
        assert!(!textos.contains(TOKEN));
        // Toda URL pedida é da API fixa e nenhuma leva o token.
        f.com(|e| {
            assert!(!e.pedidos.is_empty());
            assert!(e.pedidos.iter().all(|(_, u)| !u.contains(TOKEN)));
        });
        // Sem token no cofre: erro sem efeito.
        let sem = cliente(&f, None);
        let e = sem.planejar(&alvo()).await.unwrap_err();
        assert_eq!(e.codigo, "borda.sem_token");
        // Token errado: a API recusa e o erro não ecoa nada dele.
        let errado = cliente(&f, Some("tok-errado-000000000000000000000000"));
        let e = errado.planejar(&alvo()).await.unwrap_err();
        assert_eq!(e.codigo, "borda.token_sem_permissao");
        assert!(!e.mensagem.contains("tok-errado"));
    }

    #[test]
    fn alvo_confere() {
        assert!(alvo().conferir().is_ok());
        let mut a = alvo();
        a.conta = "x".to_owned();
        assert!(a.conferir().is_err());
        let mut a = alvo();
        a.host = "Portal.Exemplo.com".to_owned();
        assert!(a.conferir().is_err());
        let mut a = alvo();
        a.origem = "http://0.0.0.0:8080".to_owned();
        assert!(a.conferir().is_err());
        let mut a = alvo();
        a.origem = "http://127.0.0.1:8080".to_owned();
        assert!(a.conferir().is_ok());
        let mut a = alvo();
        a.origem = "unix:relativo.sock".to_owned();
        assert!(a.conferir().is_err());
        assert_eq!(codificar("a b/é"), "a%20b%2F%C3%A9");
    }
}
