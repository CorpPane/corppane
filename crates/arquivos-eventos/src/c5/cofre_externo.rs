#![forbid(unsafe_code)]
//! Resolução e inspeção real de cofres externos por referência (F14 · Proton Pass via `pass-cli`).
//!
//! Princípios de segurança:
//! - Credencial (Personal Access Token `pst_…::…`) nunca vai em `argv`, log, auditoria nem disco
//!   persistente: entra exclusivamente por variável de ambiente (`PROTON_PASS_PERSONAL_ACCESS_TOKEN`).
//! - Cada invocação cria um diretório de sessão temporário privado (`0700`), executa sem shell
//!   (`tokio::process::Command` direto com `kill_on_drop(true)` e prazo estrito), faz logout best-effort
//!   e apaga o diretório temporário no `Drop`.
//! - Listagem de cofres e itens devolve exclusivamente metadados (títulos, URLs, nomes de campos),
//!   jamais valores de senha/TOTP/segredo.
//! - Mensagens de erro passam por sanitização que redige a credencial antes de qualquer retorno.

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

use crate::c5::{ErroC5, contem_controle_ou_m73, gerar_token_csprng_hex};
use crate::texto::cortar_chars;

/// Comprimento máximo aceito de uma URI `pass://<Cofre>/<Item>/<Campo>`.
pub const MAX_REFERENCIA_PROTON_BYTES: usize = 512;
/// Comprimento máximo por segmento de uma URI `pass://`.
pub const MAX_SEGMENTO_PROTON_CHARS: usize = 128;
/// Teto de bytes do segredo resolvido (mesmo teto de `chaves_cofre`).
pub const MAX_SEGREDO_EXTERNO_BYTES: usize = 8_192;
/// Prazo máximo por subcomando `pass-cli` em resolução/teste.
/// Cofres grandes (~3.000 itens) levam ~15-20 s em `item list` e `item view` por título.
pub const PRAZO_COMANDO_PROTON_S: u64 = 45;
/// Máximo de cofres percorridos na listagem de metadados (`GET /cofres/{id}/itens`).
pub const MAX_COFRES_LISTAGEM_PROTON: usize = 20;
/// Máximo de itens devolvidos na listagem de metadados.
pub const MAX_ITENS_LISTAGEM_PROTON: usize = 5_000;
/// Motivo padrão gravado em `PROTON_PASS_AGENT_REASON` (obrigatório em sessões `[Agent]` do `pass-cli`).
const MOTIVO_AGENTE_PROTON_PADRAO: &str = "CorpPane: operacao autorizada no cofre Proton Pass";

/// Futuro boxed padrão usado pelo resolvedor externo (sem crate extra).
pub type FutCofreExterno<'a, T> = Pin<Box<dyn Future<Output = Result<T, ErroC5>> + Send + 'a>>;

/// Referência estrita `pass://<Cofre>/<Item>/<Campo>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReferenciaProtonPass {
    pub cofre: String,
    pub item: String,
    pub campo: String,
}

impl ReferenciaProtonPass {
    /// Valida e decompõe `pass://<Cofre>/<Item>/<Campo>`.
    /// Recusa espaços nas bordas, controles/`M-73`, `\0`, `..`, `\`, `?`, `#` e segmento
    /// começando por `-` (defesa contra injeção de flag em CLI).
    pub fn parsear(bruto: &str) -> Result<Self, ErroC5> {
        if bruto.is_empty() || bruto.len() > MAX_REFERENCIA_PROTON_BYTES {
            return Err(ErroC5::invalido(
                "chave.referencia_invalida",
                "Referência Proton Pass vazia ou acima de 512 bytes.",
            ));
        }
        if bruto != bruto.trim() {
            return Err(ErroC5::invalido(
                "chave.referencia_invalida",
                "Referência Proton Pass não pode ter espaços nas bordas.",
            ));
        }
        if contem_controle_ou_m73(bruto) || bruto.contains('\0') {
            return Err(ErroC5::invalido(
                "chave.referencia_invalida",
                "Referência Proton Pass contém caracteres de controle ou anômalos.",
            ));
        }
        if bruto.contains('\\')
            || bruto.contains("..")
            || bruto.contains('?')
            || bruto.contains('#')
        {
            return Err(ErroC5::invalido(
                "chave.referencia_invalida",
                "Referência Proton Pass contém sequência proibida (.., \\, ? ou #).",
            ));
        }
        let Some(resto) = bruto.strip_prefix("pass://") else {
            return Err(ErroC5::invalido(
                "chave.referencia_invalida",
                "Referência do Proton Pass deve começar com pass://<Cofre>/<Item>/<Campo>.",
            ));
        };
        let partes: Vec<&str> = resto.split('/').collect();
        if partes.len() != 3 {
            return Err(ErroC5::invalido(
                "chave.referencia_invalida",
                "Referência Proton Pass deve seguir exatamente pass://<Cofre>/<Item>/<Campo>.",
            ));
        }
        for (seg, rotulo) in [
            (partes[0], "cofre"),
            (partes[1], "item"),
            (partes[2], "campo"),
        ] {
            if seg.is_empty() || seg.chars().count() > MAX_SEGMENTO_PROTON_CHARS {
                return Err(ErroC5::invalido(
                    "chave.referencia_invalida",
                    format!("Segmento {rotulo} vazio ou longo demais na referência pass://."),
                ));
            }
            if seg != seg.trim() || seg == "." || seg == ".." || seg.starts_with('-') {
                return Err(ErroC5::invalido(
                    "chave.referencia_invalida",
                    format!(
                        "Segmento {rotulo} inválido na referência pass:// (não pode começar por '-')."
                    ),
                ));
            }
        }
        Ok(Self {
            cofre: partes[0].to_owned(),
            item: partes[1].to_owned(),
            campo: partes[2].to_owned(),
        })
    }

    pub fn canonica(&self) -> String {
        format!("pass://{}/{}/{}", self.cofre, self.item, self.campo)
    }

    /// Sufixo mascarado seguro para exibição na tela (`pass://…/<campo>`).
    pub fn sufixo_mascarado(&self) -> String {
        let campo_curto = cortar_chars(&self.campo, 16, false);
        format!("pass://…/{campo_curto}")
    }
}

/// Resumo público de um cofre remoto no Proton Pass (zero segredos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CofreProtonResumo {
    pub share_id: String,
    pub nome: String,
}

/// Resumo público de um item no Proton Pass (apenas metadados: zero valores de segredo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemProtonResumo {
    pub item_id: String,
    pub share_id: String,
    pub cofre: String,
    pub titulo: String,
    pub tipo: String,
    pub urls: Vec<String>,
    pub campos: Vec<String>,
}

/// Resultado estruturado do teste real contra o Proton Pass (`POST /cofres/{id}/testar`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoTesteProton {
    pub ok: bool,
    pub cli_encontrado: bool,
    pub cli_versao: Option<String>,
    pub cofres: Vec<CofreProtonResumo>,
    pub detalhe: String,
}

/// Porta abstrata de resolução de cofres externos (injetável em testes sem rede/CLI real).
pub trait ResolvedorCofreExterno: Send + Sync + fmt::Debug {
    fn testar_proton<'a>(
        &'a self,
        credencial: &'a str,
        cofres_visiveis: &'a [String],
    ) -> FutCofreExterno<'a, ResultadoTesteProton>;

    fn listar_itens_proton<'a>(
        &'a self,
        credencial: &'a str,
        cofres_visiveis: &'a [String],
    ) -> FutCofreExterno<'a, Vec<ItemProtonResumo>>;

    fn resolver_referencia_proton<'a>(
        &'a self,
        credencial: &'a str,
        cofres_visiveis: &'a [String],
        referencia: &'a ReferenciaProtonPass,
    ) -> FutCofreExterno<'a, Zeroizing<String>>;

    /// Cria um novo item customizado (campo oculto) diretamente no Proton Pass, recebendo o
    /// valor apenas em memória/stdin (nunca em argv ou disco) e devolvendo a referência canônica
    /// `pass://<share_id|cofre>/<item_id|titulo>/<campo>` para persistência no CorpPane.
    fn criar_item_proton<'a>(
        &'a self,
        credencial: &'a str,
        cofres_visiveis: &'a [String],
        titulo: &'a str,
        campo: &'a str,
        valor: &'a str,
        nota: &'a str,
    ) -> FutCofreExterno<'a, ReferenciaProtonPass>;
}

/// Confere se `cofre_ou_share` está autorizado pela lista `cofres_visiveis` (vazia = todos os
/// cofres a que o próprio PAT do Proton Pass já tem acesso).
pub fn cofre_visivel_permitido(cofres_visiveis: &[String], cofre_ou_share: &str) -> bool {
    if cofres_visiveis.is_empty() {
        return true;
    }
    let alvo = cofre_ou_share.trim();
    cofres_visiveis
        .iter()
        .any(|v| v.trim().eq_ignore_ascii_case(alvo))
}

/// Redige qualquer ocorrência da credencial (e partes maiores que 8 bytes) de uma mensagem de erro
/// do CLI externo, remove controles e limita a 220 caracteres.
pub fn sanitizar_erro_externo(bruto: &str, credencial: &str) -> String {
    let mut limpo = bruto.to_owned();
    let cred = credencial.trim();
    if !cred.is_empty() {
        limpo = limpo.replace(cred, "[REDACTED]");
        for parte in cred.split("::") {
            let p = parte.trim();
            if p.len() >= 8 {
                limpo = limpo.replace(p, "[REDACTED]");
            }
        }
    }
    let sem_ctrl: String = limpo
        .chars()
        .map(|c| if c.is_control() && c != ' ' { ' ' } else { c })
        .collect();
    let compacto = sem_ctrl.split_whitespace().collect::<Vec<_>>().join(" ");
    let cortado = cortar_chars(&compacto, 220, true);
    if cortado.is_empty() {
        "Falha ao comunicar com o Proton Pass CLI.".to_owned()
    } else {
        cortado
    }
}

/// Localiza o binário `pass-cli` no `PATH` ou nos caminhos padrão do sistema.
pub fn localizar_pass_cli() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("pass-cli");
            if cand.is_file() {
                return Some(cand);
            }
            #[cfg(windows)]
            {
                for ext in ["exe", "cmd", "bat"] {
                    let w = dir.join(format!("pass-cli.{ext}"));
                    if w.is_file() {
                        return Some(w);
                    }
                }
            }
        }
    }
    #[cfg(unix)]
    {
        for fixo in [
            "/usr/local/bin/pass-cli",
            "/usr/bin/pass-cli",
            "/opt/corppane/bin/pass-cli",
        ] {
            let p = PathBuf::from(fixo);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Diretório temporário privado (`0700` no Unix) apagado automaticamente ao sair de escopo.
struct DirSessaoTemporaria {
    raiz: PathBuf,
}

impl DirSessaoTemporaria {
    fn criar() -> Result<Self, ErroC5> {
        let sufixo = gerar_token_csprng_hex(12)?;
        let raiz = std::env::temp_dir().join(format!("corppane-pass-{sufixo}"));
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&raiz).map_err(|e| {
            ErroC5::interno(
                "cofre.sessao_temp_falhou",
                format!("Não foi possível criar pasta isolada do pass-cli: {e}"),
            )
        })?;
        for sub in ["session", "config", "data"] {
            let p = raiz.join(sub);
            let _ = builder.create(&p);
        }
        Ok(Self { raiz })
    }

    fn raiz(&self) -> &Path {
        &self.raiz
    }
}

impl Drop for DirSessaoTemporaria {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.raiz);
    }
}

/// Executor real do Proton Pass via binário oficial `pass-cli`.
#[derive(Debug, Clone)]
pub struct ExecutorProtonPassCli {
    binario: Option<PathBuf>,
    prazo: Duration,
}

impl ExecutorProtonPassCli {
    pub fn padrao() -> Self {
        Self {
            binario: None,
            prazo: Duration::from_secs(PRAZO_COMANDO_PROTON_S),
        }
    }

    pub fn com_binario(binario: PathBuf) -> Self {
        Self {
            binario: Some(binario),
            prazo: Duration::from_secs(PRAZO_COMANDO_PROTON_S),
        }
    }

    fn resolver_binario(&self) -> Option<PathBuf> {
        self.binario.clone().or_else(localizar_pass_cli)
    }

    async fn rodar_comando(
        &self,
        bin: &Path,
        dir: &DirSessaoTemporaria,
        args: &[&str],
        credencial: Option<&str>,
        motivo_agente: Option<&str>,
    ) -> Result<(bool, Zeroizing<String>, String), ErroC5> {
        self.rodar_comando_com_stdin(bin, dir, args, credencial, motivo_agente, None)
            .await
    }

    async fn rodar_comando_com_stdin(
        &self,
        bin: &Path,
        dir: &DirSessaoTemporaria,
        args: &[&str],
        credencial: Option<&str>,
        motivo_agente: Option<&str>,
        stdin_dados: Option<&[u8]>,
    ) -> Result<(bool, Zeroizing<String>, String), ErroC5> {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(args)
            .stdin(if stdin_dados.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .env_clear();

        // Variáveis mínimas seguras (TLS certs, locale, sistema e PATH restrito).
        for var in [
            "PATH",
            "LANG",
            "LC_ALL",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "SYSTEMROOT",
            "WINDIR",
            "TEMP",
            "TMP",
        ] {
            if let Some(v) = std::env::var_os(var) {
                cmd.env(var, v);
            }
        }
        let motivo = motivo_agente
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or(MOTIVO_AGENTE_PROTON_PADRAO);
        cmd.env("HOME", dir.raiz())
            .env("XDG_CONFIG_HOME", dir.raiz().join("config"))
            .env("XDG_DATA_HOME", dir.raiz().join("data"))
            .env("PROTON_PASS_SESSION_DIR", dir.raiz().join("session"))
            .env("PROTON_PASS_KEY_PROVIDER", "fs")
            .env("PROTON_PASS_NO_UPDATE_CHECK", "1")
            .env("PROTON_PASS_DISABLE_TELEMETRY", "1")
            .env("PROTON_PASS_AGENT_REASON", motivo);

        if let Some(pat) = credencial {
            cmd.env("PROTON_PASS_PERSONAL_ACCESS_TOKEN", pat);
        }

        let saida = if let Some(dados) = stdin_dados {
            let mut filho = cmd.spawn().map_err(|e| {
                ErroC5::gateway_ruim(
                    "chave.cofre_externo_indisponivel",
                    format!("Falha ao iniciar pass-cli: {}", e.kind()),
                )
            })?;
            if let Some(mut entrada) = filho.stdin.take() {
                let _ = entrada.write_all(dados).await;
                let _ = entrada.shutdown().await;
            }
            tokio::time::timeout(self.prazo, filho.wait_with_output())
                .await
                .map_err(|_| {
                    ErroC5::gateway_ruim(
                        "chave.cofre_externo_timeout",
                        "Tempo esgotado ao comunicar com o Proton Pass CLI.",
                    )
                })?
                .map_err(|e| {
                    ErroC5::gateway_ruim(
                        "chave.cofre_externo_indisponivel",
                        format!("Falha ao aguardar pass-cli: {}", e.kind()),
                    )
                })?
        } else {
            tokio::time::timeout(self.prazo, cmd.output())
                .await
                .map_err(|_| {
                    ErroC5::gateway_ruim(
                        "chave.cofre_externo_timeout",
                        "Tempo esgotado ao consultar o Proton Pass CLI.",
                    )
                })?
                .map_err(|e| {
                    ErroC5::gateway_ruim(
                        "chave.cofre_externo_indisponivel",
                        format!("Falha ao iniciar pass-cli: {}", e.kind()),
                    )
                })?
        };

        let ok = saida.status.success();
        let stdout = Zeroizing::new(String::from_utf8_lossy(&saida.stdout).into_owned());
        let stderr_cru = String::from_utf8_lossy(&saida.stderr);
        let stderr = sanitizar_erro_externo(&stderr_cru, credencial.unwrap_or(""));
        Ok((ok, stdout, stderr))
    }

    async fn autenticar_sessao(
        &self,
        bin: &Path,
        dir: &DirSessaoTemporaria,
        credencial: &str,
        motivo_agente: &str,
    ) -> Result<(), ErroC5> {
        let (ok, _out, err) = self
            .rodar_comando(bin, dir, &["login"], Some(credencial), Some(motivo_agente))
            .await?;
        if !ok {
            return Err(ErroC5::gateway_ruim(
                "cofre.proton_autenticacao_falhou",
                format!("Falha ao autenticar no Proton Pass: {err}"),
            ));
        }
        Ok(())
    }

    async fn encerrar_sessao_best_effort(&self, bin: &Path, dir: &DirSessaoTemporaria) {
        let _ = self
            .rodar_comando(
                bin,
                dir,
                &["logout"],
                None,
                Some("CorpPane: encerrar sessao temporaria Proton Pass"),
            )
            .await;
    }
}

/// Parseia de forma resiliente o JSON devolvido por `pass-cli vault list --output json`.
pub fn parsear_cofres_proton_json(bruto: &str) -> Result<Vec<CofreProtonResumo>, ErroC5> {
    let val: Value = serde_json::from_str(bruto.trim()).map_err(|_| {
        ErroC5::gateway_ruim(
            "cofre.proton_resposta_invalida",
            "Resposta JSON inesperada ao listar cofres do Proton Pass.",
        )
    })?;
    let lista = val
        .get("vaults")
        .and_then(Value::as_array)
        .or_else(|| val.as_array())
        .ok_or_else(|| {
            ErroC5::gateway_ruim(
                "cofre.proton_resposta_invalida",
                "Lista de cofres ausente no retorno do Proton Pass.",
            )
        })?;
    let mut saida = Vec::new();
    for v in lista {
        let share_id = v
            .get("share_id")
            .or_else(|| v.get("shareId"))
            .or_else(|| v.get("vault_id"))
            .or_else(|| v.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let nome = v
            .get("name")
            .or_else(|| v.get("title"))
            .or_else(|| v.get("content").and_then(|c| c.get("name")))
            .or_else(|| v.get("content").and_then(|c| c.get("title")))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !share_id.is_empty() || !nome.is_empty() {
            saida.push(CofreProtonResumo {
                share_id: if share_id.is_empty() {
                    nome.to_owned()
                } else {
                    share_id.to_owned()
                },
                nome: if nome.is_empty() {
                    share_id.to_owned()
                } else {
                    nome.to_owned()
                },
            });
        }
    }
    Ok(saida)
}

fn extrair_origens_urls(valor: &Value) -> Vec<String> {
    let mut urls = Vec::new();
    if let Some(arr) = valor.as_array() {
        for item in arr {
            if let Some(s) = item.as_str() {
                let limpo = s.trim();
                if !limpo.is_empty() && !urls.iter().any(|u| u == limpo) {
                    urls.push(cortar_chars(limpo, 180, false));
                }
            }
        }
    }
    urls
}

/// Parseia exclusivamente METADADOS de `pass-cli item list --output json` (jamais extrai valores
/// de senha, nota, TOTP ou campos secretos).
pub fn parsear_itens_proton_json(
    bruto: &str,
    cofre_nome: &str,
    share_id_padrao: &str,
) -> Result<Vec<ItemProtonResumo>, ErroC5> {
    let val: Value = serde_json::from_str(bruto.trim()).map_err(|_| {
        ErroC5::gateway_ruim(
            "cofre.proton_resposta_invalida",
            "Resposta JSON inesperada ao listar itens do Proton Pass.",
        )
    })?;
    let lista = val
        .get("items")
        .and_then(Value::as_array)
        .or_else(|| val.as_array())
        .ok_or_else(|| {
            ErroC5::gateway_ruim(
                "cofre.proton_resposta_invalida",
                "Lista de itens ausente no retorno do Proton Pass.",
            )
        })?;
    let mut saida = Vec::new();
    for it in lista {
        let item_id = it
            .get("id")
            .or_else(|| it.get("item_id"))
            .or_else(|| it.get("itemId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        let share_id = it
            .get("share_id")
            .or_else(|| it.get("shareId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(share_id_padrao)
            .to_owned();
        let content_obj = it.get("content");
        let titulo = it
            .get("title")
            .or_else(|| content_obj.and_then(|c| c.get("title")))
            .or_else(|| {
                content_obj
                    .and_then(|c| c.get("metadata"))
                    .and_then(|m| m.get("name"))
            })
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        if titulo.is_empty() && item_id.is_empty() {
            continue;
        }
        let inner = content_obj.and_then(|c| c.get("content"));
        let (tipo, urls, mut campos) = if let Some(login) = inner
            .and_then(|c| c.get("Login").or_else(|| c.get("login")))
            .or_else(|| it.get("login"))
        {
            let urls = login
                .get("urls")
                .map(extrair_origens_urls)
                .unwrap_or_default();
            (
                "login".to_owned(),
                urls,
                vec![
                    "password".to_owned(),
                    "username".to_owned(),
                    "totp".to_owned(),
                ],
            )
        } else if inner
            .and_then(|c| c.get("Note").or_else(|| c.get("note")))
            .is_some()
        {
            ("note".to_owned(), Vec::new(), vec!["note".to_owned()])
        } else {
            let tipo_cru = it
                .get("type")
                .or_else(|| it.get("item_type"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "item".to_owned());
            let urls = it.get("urls").map(extrair_origens_urls).unwrap_or_default();
            let campos_padrao = if tipo_cru == "login" {
                vec![
                    "password".to_owned(),
                    "username".to_owned(),
                    "totp".to_owned(),
                ]
            } else if tipo_cru == "note" {
                vec!["note".to_owned()]
            } else {
                vec!["password".to_owned()]
            };
            (tipo_cru, urls, campos_padrao)
        };

        // Extrai somente os NOMES dos campos extras (jamais valores).
        if let Some(extras) = content_obj
            .and_then(|c| c.get("extra_fields").or_else(|| c.get("extraFields")))
            .or_else(|| it.get("extra_fields"))
            .and_then(Value::as_array)
        {
            for ex in extras {
                if let Some(nome) = ex
                    .get("name")
                    .or_else(|| ex.get("fieldName"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.starts_with('-') && s.len() <= 64)
                    && !campos.iter().any(|c| c.eq_ignore_ascii_case(nome))
                {
                    campos.push(nome.to_owned());
                }
            }
        }

        saida.push(ItemProtonResumo {
            item_id,
            share_id,
            cofre: cofre_nome.to_owned(),
            titulo: if titulo.is_empty() {
                "Sem título".to_owned()
            } else {
                cortar_chars(&titulo, 128, false)
            },
            tipo,
            urls,
            campos,
        });
    }
    Ok(saida)
}

impl ResolvedorCofreExterno for ExecutorProtonPassCli {
    fn testar_proton<'a>(
        &'a self,
        credencial: &'a str,
        cofres_visiveis: &'a [String],
    ) -> FutCofreExterno<'a, ResultadoTesteProton> {
        Box::pin(async move {
            let Some(bin) = self.resolver_binario() else {
                return Ok(ResultadoTesteProton {
                    ok: false,
                    cli_encontrado: false,
                    cli_versao: None,
                    cofres: Vec::new(),
                    detalhe: "Credencial validada no HKDF, mas o CLI \"pass-cli\" não foi encontrado no PATH deste servidor.".to_owned(),
                });
            };
            let dir = DirSessaoTemporaria::criar()?;
            let motivo = "CorpPane: testar conexao e listar cofres no Proton Pass";
            let (ver_ok, ver_out, _) = self
                .rodar_comando(&bin, &dir, &["--version"], None, Some(motivo))
                .await?;
            let cli_versao = if ver_ok {
                let v = ver_out.trim();
                (!v.is_empty()).then(|| cortar_chars(v, 80, false))
            } else {
                None
            };

            if let Err(e) = self.autenticar_sessao(&bin, &dir, credencial, motivo).await {
                return Ok(ResultadoTesteProton {
                    ok: false,
                    cli_encontrado: true,
                    cli_versao,
                    cofres: Vec::new(),
                    detalhe: e.mensagem,
                });
            }

            let (ok_list, out_list, err_list) = self
                .rodar_comando(
                    &bin,
                    &dir,
                    &["vault", "list", "--output", "json"],
                    None,
                    Some(motivo),
                )
                .await?;
            self.encerrar_sessao_best_effort(&bin, &dir).await;

            if !ok_list {
                return Ok(ResultadoTesteProton {
                    ok: false,
                    cli_encontrado: true,
                    cli_versao,
                    cofres: Vec::new(),
                    detalhe: format!("Autenticado, mas falhou ao listar cofres: {err_list}"),
                });
            }

            let todos = parsear_cofres_proton_json(&out_list)?;
            let visiveis: Vec<CofreProtonResumo> = if cofres_visiveis.is_empty() {
                todos
            } else {
                todos
                    .into_iter()
                    .filter(|c| {
                        cofre_visivel_permitido(cofres_visiveis, &c.nome)
                            || cofre_visivel_permitido(cofres_visiveis, &c.share_id)
                    })
                    .collect()
            };

            if !cofres_visiveis.is_empty() && visiveis.is_empty() {
                return Ok(ResultadoTesteProton {
                    ok: false,
                    cli_encontrado: true,
                    cli_versao,
                    cofres: Vec::new(),
                    detalhe: "Autenticado no Proton Pass, mas nenhum dos cofres_visiveis configurados está acessível por este token.".to_owned(),
                });
            }

            let nomes: Vec<&str> = visiveis.iter().take(5).map(|c| c.nome.as_str()).collect();
            let sufixo = if visiveis.len() > 5 { "…" } else { "" };
            let detalhe = if visiveis.is_empty() {
                "Autenticado no Proton Pass (0 cofres visíveis para este token — libere um cofre com pass-cli pat access grant).".to_owned()
            } else {
                format!(
                    "Proton Pass conectado ({} cofre(s): {}{sufixo}).",
                    visiveis.len(),
                    nomes.join(", ")
                )
            };
            Ok(ResultadoTesteProton {
                ok: true,
                cli_encontrado: true,
                cli_versao,
                cofres: visiveis,
                detalhe,
            })
        })
    }

    fn listar_itens_proton<'a>(
        &'a self,
        credencial: &'a str,
        cofres_visiveis: &'a [String],
    ) -> FutCofreExterno<'a, Vec<ItemProtonResumo>> {
        Box::pin(async move {
            let Some(bin) = self.resolver_binario() else {
                return Err(ErroC5::gateway_ruim(
                    "chave.cofre_externo_indisponivel",
                    "CLI \"pass-cli\" não encontrado neste servidor.",
                ));
            };
            let dir = DirSessaoTemporaria::criar()?;
            let motivo = "CorpPane: listar metadados de itens do cofre Proton Pass";
            self.autenticar_sessao(&bin, &dir, credencial, motivo)
                .await?;

            let (ok_list, out_list, err_list) = self
                .rodar_comando(
                    &bin,
                    &dir,
                    &["vault", "list", "--output", "json"],
                    None,
                    Some(motivo),
                )
                .await?;
            if !ok_list {
                self.encerrar_sessao_best_effort(&bin, &dir).await;
                return Err(ErroC5::gateway_ruim(
                    "chave.cofre_externo_indisponivel",
                    format!("Falha ao listar cofres do Proton Pass: {err_list}"),
                ));
            }
            let cofres = parsear_cofres_proton_json(&out_list)?;
            let mut itens = Vec::new();
            for cofre in cofres
                .into_iter()
                .filter(|c| {
                    cofre_visivel_permitido(cofres_visiveis, &c.nome)
                        || cofre_visivel_permitido(cofres_visiveis, &c.share_id)
                })
                .take(MAX_COFRES_LISTAGEM_PROTON)
            {
                if itens.len() >= MAX_ITENS_LISTAGEM_PROTON {
                    break;
                }
                let (ok_it, out_it, _err_it) = self
                    .rodar_comando(
                        &bin,
                        &dir,
                        &[
                            "item",
                            "list",
                            "--share-id",
                            &cofre.share_id,
                            "--filter-state",
                            "active",
                            "--output",
                            "json",
                        ],
                        None,
                        Some(motivo),
                    )
                    .await?;
                if !ok_it {
                    continue;
                }
                if let Ok(mut parcial) =
                    parsear_itens_proton_json(&out_it, &cofre.nome, &cofre.share_id)
                {
                    parcial.sort_by(|a, b| {
                        a.titulo
                            .to_lowercase()
                            .cmp(&b.titulo.to_lowercase())
                            .then_with(|| a.item_id.cmp(&b.item_id))
                    });
                    let restante = MAX_ITENS_LISTAGEM_PROTON.saturating_sub(itens.len());
                    parcial.truncate(restante);
                    itens.extend(parcial);
                }
            }
            self.encerrar_sessao_best_effort(&bin, &dir).await;
            Ok(itens)
        })
    }

    fn resolver_referencia_proton<'a>(
        &'a self,
        credencial: &'a str,
        cofres_visiveis: &'a [String],
        referencia: &'a ReferenciaProtonPass,
    ) -> FutCofreExterno<'a, Zeroizing<String>> {
        Box::pin(async move {
            if !cofre_visivel_permitido(cofres_visiveis, &referencia.cofre) {
                return Err(ErroC5::proibido(
                    "chave.cofre_externo_fora_escopo",
                    "O cofre citado na referência pass:// não está na lista de cofres visíveis autorizados.",
                ));
            }
            let Some(bin) = self.resolver_binario() else {
                return Err(ErroC5::gateway_ruim(
                    "chave.cofre_externo_indisponivel",
                    "CLI \"pass-cli\" não encontrado neste servidor para resolver referência do Proton Pass.",
                ));
            };
            let dir = DirSessaoTemporaria::criar()?;
            let motivo = format!(
                "CorpPane: resolver referencia autorizada {}",
                referencia.sufixo_mascarado()
            );
            self.autenticar_sessao(&bin, &dir, credencial, &motivo)
                .await?;

            let uri = referencia.canonica();
            let resultado = if referencia.campo.eq_ignore_ascii_case("totp") {
                let uri_sem_campo = format!("pass://{}/{}", referencia.cofre, referencia.item);
                let (ok1, out1, err1) = self
                    .rodar_comando(
                        &bin,
                        &dir,
                        &["totp", "generate", &uri_sem_campo],
                        None,
                        Some(&motivo),
                    )
                    .await?;
                if ok1 && !out1.trim().is_empty() {
                    Ok(out1)
                } else {
                    let (ok2, out2, err2) = self
                        .rodar_comando(&bin, &dir, &["item", "view", &uri], None, Some(&motivo))
                        .await?;
                    if ok2 {
                        Ok(out2)
                    } else {
                        let (ok3, out3, err3) = self
                            .rodar_comando(
                                &bin,
                                &dir,
                                &[
                                    "item",
                                    "view",
                                    "--vault-name",
                                    &referencia.cofre,
                                    "--item-title",
                                    &referencia.item,
                                    "--field",
                                    &referencia.campo,
                                ],
                                None,
                                Some(&motivo),
                            )
                            .await?;
                        if ok3 {
                            Ok(out3)
                        } else {
                            Err(format!("{err1}; {err2}; {err3}"))
                        }
                    }
                }
            } else {
                // `item view pass://…` aceita tanto nomes (`Personal/VisorFinance`) quanto
                // IDs (`<share_id>/<item_id>`, ~6x mais rápido em cofres grandes) numa única
                // chamada; cai para `--vault-name`/`--item-title` apenas se a URI direta falhar.
                let (ok1, out1, err1) = self
                    .rodar_comando(&bin, &dir, &["item", "view", &uri], None, Some(&motivo))
                    .await?;
                if ok1 {
                    Ok(out1)
                } else {
                    let (ok2, out2, err2) = self
                        .rodar_comando(
                            &bin,
                            &dir,
                            &[
                                "item",
                                "view",
                                "--vault-name",
                                &referencia.cofre,
                                "--item-title",
                                &referencia.item,
                                "--field",
                                &referencia.campo,
                            ],
                            None,
                            Some(&motivo),
                        )
                        .await?;
                    if ok2 {
                        Ok(out2)
                    } else {
                        Err(if err2.is_empty() { err1 } else { err2 })
                    }
                }
            };

            self.encerrar_sessao_best_effort(&bin, &dir).await;

            let bruto = resultado.map_err(|err| {
                ErroC5::gateway_ruim(
                    "chave.cofre_externo_indisponivel",
                    format!("Falha ao resolver referência no Proton Pass: {err}"),
                )
            })?;
            let limpo = bruto.trim_end_matches(['\r', '\n']);
            if limpo.is_empty() || limpo.len() > MAX_SEGREDO_EXTERNO_BYTES {
                return Err(ErroC5::gateway_ruim(
                    "chave.cofre_externo_valor_invalido",
                    "O Proton Pass devolveu valor vazio ou acima do limite permitido.",
                ));
            }
            Ok(Zeroizing::new(limpo.to_owned()))
        })
    }

    fn criar_item_proton<'a>(
        &'a self,
        credencial: &'a str,
        cofres_visiveis: &'a [String],
        titulo: &'a str,
        campo: &'a str,
        valor: &'a str,
        nota: &'a str,
    ) -> FutCofreExterno<'a, ReferenciaProtonPass> {
        Box::pin(async move {
            if valor.is_empty() || valor.len() > MAX_SEGREDO_EXTERNO_BYTES {
                return Err(ErroC5::invalido(
                    "chave.valor_invalido",
                    "Valor vazio ou acima do limite permitido para gravação no Proton Pass.",
                ));
            }
            let Some(bin) = self.resolver_binario() else {
                return Err(ErroC5::gateway_ruim(
                    "chave.cofre_externo_indisponivel",
                    "CLI \"pass-cli\" não encontrado neste servidor para gravar no Proton Pass.",
                ));
            };

            let titulo_limpo: String = titulo
                .trim()
                .chars()
                .map(|c| {
                    if c.is_control() || c == '/' || c == '\\' {
                        ' '
                    } else {
                        c
                    }
                })
                .collect();
            let titulo_ok = {
                let t = cortar_chars(titulo_limpo.trim(), 100, false);
                if t.is_empty() || t.starts_with('-') {
                    "Chave CorpPane".to_owned()
                } else {
                    t
                }
            };
            let campo_limpo: String = campo
                .trim()
                .chars()
                .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
                .collect();
            let campo_ok = {
                let c = cortar_chars(campo_limpo.trim(), 64, false);
                if c.is_empty() || c.starts_with('-') || c == "." || c == ".." {
                    "secret".to_owned()
                } else {
                    c
                }
            };
            let nota_limpa: String = nota
                .trim()
                .chars()
                .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
                .collect();
            let nota_ok = cortar_chars(nota_limpa.trim(), 400, false);

            let dir = DirSessaoTemporaria::criar()?;
            let motivo = format!("CorpPane: criar credencial {titulo_ok} no Proton Pass");
            self.autenticar_sessao(&bin, &dir, credencial, &motivo)
                .await?;

            let (ok_list, out_list, err_list) = self
                .rodar_comando(
                    &bin,
                    &dir,
                    &["vault", "list", "--output", "json"],
                    None,
                    Some(&motivo),
                )
                .await?;
            if !ok_list {
                self.encerrar_sessao_best_effort(&bin, &dir).await;
                return Err(ErroC5::gateway_ruim(
                    "chave.cofre_externo_indisponivel",
                    format!("Falha ao listar cofres do Proton Pass: {err_list}"),
                ));
            }
            let todos = parsear_cofres_proton_json(&out_list)?;
            let visiveis: Vec<CofreProtonResumo> = todos
                .into_iter()
                .filter(|c| {
                    cofre_visivel_permitido(cofres_visiveis, &c.nome)
                        || cofre_visivel_permitido(cofres_visiveis, &c.share_id)
                })
                .collect();
            let alvo_cofre = if cofres_visiveis.is_empty() {
                visiveis
                    .iter()
                    .find(|c| c.nome.eq_ignore_ascii_case("Personal"))
                    .or_else(|| visiveis.first())
            } else {
                visiveis.first()
            };
            let Some(cofre) = alvo_cofre else {
                self.encerrar_sessao_best_effort(&bin, &dir).await;
                return Err(ErroC5::gateway_ruim(
                    "cofre.proton_sem_cofre_visivel",
                    "Nenhum cofre visível disponível no Proton Pass para gravar esta credencial.",
                ));
            };

            let payload = json!({
                "title": titulo_ok,
                "note": nota_ok,
                "sections": [
                    {
                        "section_name": "CorpPane",
                        "fields": [
                            {
                                "field_name": campo_ok,
                                "field_type": "hidden",
                                "value": valor,
                            }
                        ]
                    }
                ],
                "extra_fields": []
            });
            let payload_bytes = Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| {
                ErroC5::interno(
                    "cofre.proton_serializacao_falhou",
                    "Não foi possível preparar o item para envio ao Proton Pass.",
                )
            })?);

            let (ok_criar, out_criar, err_criar) = self
                .rodar_comando_com_stdin(
                    &bin,
                    &dir,
                    &[
                        "item",
                        "create",
                        "custom",
                        "--share-id",
                        &cofre.share_id,
                        "--from-template",
                        "-",
                    ],
                    None,
                    Some(&motivo),
                    Some(payload_bytes.as_slice()),
                )
                .await?;
            self.encerrar_sessao_best_effort(&bin, &dir).await;

            if !ok_criar {
                let err_limpo = sanitizar_erro_externo(&err_criar, valor);
                return Err(ErroC5::gateway_ruim(
                    "chave.cofre_externo_escrita_falhou",
                    format!("Falha ao gravar credencial no Proton Pass: {err_limpo}"),
                ));
            }

            let item_id = out_criar
                .lines()
                .rev()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("")
                .to_owned();
            if item_id.is_empty() || item_id.chars().any(char::is_whitespace) {
                return Err(ErroC5::gateway_ruim(
                    "cofre.proton_resposta_invalida",
                    "Proton Pass não devolveu o identificador do item criado.",
                ));
            }

            let seg_cofre = if !cofre.share_id.is_empty()
                && !cofre.share_id.starts_with('-')
                && !cofre.share_id.contains('/')
                && cofre.share_id.chars().count() <= MAX_SEGMENTO_PROTON_CHARS
            {
                cofre.share_id.as_str()
            } else {
                cofre.nome.as_str()
            };
            let seg_item = if !item_id.starts_with('-')
                && !item_id.contains('/')
                && item_id.chars().count() <= MAX_SEGMENTO_PROTON_CHARS
            {
                item_id.as_str()
            } else {
                titulo_ok.as_str()
            };

            ReferenciaProtonPass::parsear(&format!("pass://{seg_cofre}/{seg_item}/{campo_ok}"))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod testes {
    use super::*;

    #[test]
    fn parsear_referencia_proton_valida_e_rejeita_injecao() {
        let ok = ReferenciaProtonPass::parsear("pass://Agentes/Instagram @notas.dev/password")
            .expect("referência válida");
        assert_eq!(ok.cofre, "Agentes");
        assert_eq!(ok.item, "Instagram @notas.dev");
        assert_eq!(ok.campo, "password");
        assert_eq!(ok.sufixo_mascarado(), "pass://…/password");

        for ruim in [
            "",
            "op://Cofre/Item/password",
            "pass://Cofre/Item",
            "pass://Cofre/Item/Campo/Extra",
            "pass://--vault/Item/password",
            "pass://Cofre/-item/password",
            "pass://Cofre/Item/--field",
            "pass://Cofre/../password",
            "pass://Cofre/Item/password\n",
            " pass://Cofre/Item/password",
        ] {
            assert!(
                ReferenciaProtonPass::parsear(ruim).is_err(),
                "deveria recusar: {ruim:?}"
            );
        }
    }

    #[test]
    fn sanitizar_erro_redige_pat_e_partes() {
        let pat = "pst_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef::SEGREDO_SUPER_FORTE_999";
        let bruto = format!("erro login com {pat} e parte SEGREDO_SUPER_FORTE_999\nfalhou");
        let s = sanitizar_erro_externo(&bruto, pat);
        assert!(!s.contains("pst_0123456789"));
        assert!(!s.contains("SEGREDO_SUPER_FORTE_999"));
        assert!(s.contains("[REDACTED]"));
    }

    #[test]
    fn parsear_cofres_e_itens_nunca_extrai_segredo() {
        let cofres = parsear_cofres_proton_json(
            r#"{"vaults":[{"share_id":"shr_1","name":"Agentes"},{"share_id":"shr_2","content":{"name":"Pessoal"}}]}"#,
        )
        .expect("cofres");
        assert_eq!(cofres.len(), 2);
        assert_eq!(cofres[0].share_id, "shr_1");
        assert_eq!(cofres[0].nome, "Agentes");
        assert_eq!(cofres[1].nome, "Pessoal");

        let itens = parsear_itens_proton_json(
            r#"{"items":[{"id":"itm_1","share_id":"shr_1","content":{"title":"Instagram @notas.dev","content":{"Login":{"username":"notas.dev","password":"SENHA_SECRETA_NAO_PODE_SAIR","urls":["https://www.instagram.com"]}},"extra_fields":[{"name":"codigo_backup","value":"SEG_EXTRA"}]}}]}"#,
            "Agentes",
            "shr_1",
        )
        .expect("itens");
        assert_eq!(itens.len(), 1);
        let serialized = serde_json::to_string(&itens).expect("json");
        assert!(!serialized.contains("SENHA_SECRETA_NAO_PODE_SAIR"));
        assert!(!serialized.contains("SEG_EXTRA"));
        assert_eq!(itens[0].titulo, "Instagram @notas.dev");
        assert_eq!(itens[0].tipo, "login");
        assert_eq!(itens[0].urls, vec!["https://www.instagram.com"]);
        assert!(itens[0].campos.contains(&"password".to_owned()));
        assert!(itens[0].campos.contains(&"codigo_backup".to_owned()));
    }

    #[tokio::test]
    async fn executor_proton_passa_agent_reason_e_resolve_uri_direta() {
        const _: () = assert!(PRAZO_COMANDO_PROTON_S >= 45);
        const _: () = assert!(MAX_ITENS_LISTAGEM_PROTON >= 5_000);

        let dir_tmp = DirSessaoTemporaria::criar().expect("dir tmp");
        #[cfg(unix)]
        let fake_bin = {
            use std::os::unix::fs::PermissionsExt;
            let p = dir_tmp.raiz().join("pass-cli-fake.sh");
            std::fs::write(
                &p,
                r#"#!/bin/sh
if [ -z "$PROTON_PASS_AGENT_REASON" ]; then
  echo "Error: Agent sessions must set the PROTON_PASS_AGENT_REASON environment variable" >&2
  exit 1
fi
case "$1" in
  --version) echo "Proton Pass CLI 2.8.2" ;;
  login|logout) exit 0 ;;
  vault) echo '{"vaults":[{"share_id":"shr_1","name":"Personal"}]}' ;;
  item)
    if [ "$2" = "list" ]; then
      echo '{"items":[{"id":"itm_2","share_id":"shr_1","title":"VisorFinance","item_type":"custom"},{"id":"itm_1","share_id":"shr_1","title":"Alpha","item_type":"login"}]}'
    elif [ "$2" = "view" ] && [ "$3" = "pass://Personal/VisorFinance/Chave da API" ]; then
      echo "tok_visor_ok_12345"
    else
      echo "unexpected args: $*" >&2
      exit 1
    fi
    ;;
  *) exit 1 ;;
esac
"#,
            )
            .expect("escrever fake");
            let mut perms = std::fs::metadata(&p).expect("meta").permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms).expect("chmod");
            p
        };
        #[cfg(windows)]
        let fake_bin = {
            let p = dir_tmp.raiz().join("pass-cli-fake.cmd");
            std::fs::write(
                &p,
                "@echo off\r\n\
if \"%PROTON_PASS_AGENT_REASON%\"==\"\" (\r\n\
  echo Error: Agent sessions must set the PROTON_PASS_AGENT_REASON environment variable 1>&2\r\n\
  exit /b 1\r\n\
)\r\n\
if \"%~1\"==\"--version\" (\r\n\
  echo Proton Pass CLI 2.8.2\r\n\
  exit /b 0\r\n\
)\r\n\
if \"%~1\"==\"login\" exit /b 0\r\n\
if \"%~1\"==\"logout\" exit /b 0\r\n\
if \"%~1\"==\"vault\" (\r\n\
  echo {\"vaults\":[{\"share_id\":\"shr_1\",\"name\":\"Personal\"}]}\r\n\
  exit /b 0\r\n\
)\r\n\
if \"%~1\"==\"item\" if \"%~2\"==\"list\" (\r\n\
  echo {\"items\":[{\"id\":\"itm_2\",\"share_id\":\"shr_1\",\"title\":\"VisorFinance\",\"item_type\":\"custom\"},{\"id\":\"itm_1\",\"share_id\":\"shr_1\",\"title\":\"Alpha\",\"item_type\":\"login\"}]}\r\n\
  exit /b 0\r\n\
)\r\n\
if \"%~1\"==\"item\" if \"%~2\"==\"view\" if \"%~3\"==\"pass://Personal/VisorFinance/Chave da API\" (\r\n\
  echo tok_visor_ok_12345\r\n\
  exit /b 0\r\n\
)\r\n\
echo unexpected args: %* 1>&2\r\n\
exit /b 1\r\n",
            )
            .expect("escrever fake cmd");
            p
        };

        let exec = ExecutorProtonPassCli::com_binario(fake_bin);
        let pat = "pst_test_token::secret_part";
        let teste = exec.testar_proton(pat, &[]).await.expect("testar");
        assert!(teste.ok, "{}", teste.detalhe);
        assert_eq!(teste.cofres.len(), 1);

        let itens = exec.listar_itens_proton(pat, &[]).await.expect("listar");
        assert_eq!(itens.len(), 2);
        assert_eq!(itens[0].titulo, "Alpha");
        assert_eq!(itens[1].titulo, "VisorFinance");

        let ref_p =
            ReferenciaProtonPass::parsear("pass://Personal/VisorFinance/Chave da API").unwrap();
        let valor = exec
            .resolver_referencia_proton(pat, &[], &ref_p)
            .await
            .expect("resolver");
        assert_eq!(valor.as_str(), "tok_visor_ok_12345");
    }

    #[tokio::test]
    async fn executor_proton_cria_item_via_stdin_sem_expor_segredo_em_argv() {
        let dir_tmp = DirSessaoTemporaria::criar().expect("dir tmp");
        let captura = dir_tmp.raiz().join("stdin.json");
        let captura_str = captura.to_string_lossy().into_owned();
        #[cfg(unix)]
        let fake_bin = {
            use std::os::unix::fs::PermissionsExt;
            let p = dir_tmp.raiz().join("pass-cli-create.sh");
            std::fs::write(
                &p,
                format!(
                    r#"#!/bin/sh
if [ -z "$PROTON_PASS_AGENT_REASON" ]; then exit 1; fi
case "$1" in
  login|logout) exit 0 ;;
  vault) echo '{{"vaults":[{{"share_id":"shr_personal_1","name":"Personal"}}]}}' ;;
  item)
    if [ "$2" = "create" ] && [ "$3" = "custom" ] && [ "$4" = "--share-id" ] && [ "$5" = "shr_personal_1" ] && [ "$6" = "--from-template" ] && [ "$7" = "-" ]; then
      cat > "{captura_str}"
      echo "itm_criado_abc123"
    else
      echo "unexpected: $*" >&2
      exit 1
    fi
    ;;
  *) exit 1 ;;
esac
"#
                ),
            )
            .expect("escrever fake");
            let mut perms = std::fs::metadata(&p).expect("meta").permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms).expect("chmod");
            p
        };
        #[cfg(windows)]
        let fake_bin = {
            let p = dir_tmp.raiz().join("pass-cli-create.cmd");
            std::fs::write(
                &p,
                format!(
                    "@echo off\r\n\
if \"%PROTON_PASS_AGENT_REASON%\"==\"\" exit /b 1\r\n\
if \"%~1\"==\"login\" exit /b 0\r\n\
if \"%~1\"==\"logout\" exit /b 0\r\n\
if \"%~1\"==\"vault\" (\r\n\
  echo {{\"vaults\":[{{\"share_id\":\"shr_personal_1\",\"name\":\"Personal\"}}]}}\r\n\
  exit /b 0\r\n\
)\r\n\
if \"%~1\"==\"item\" if \"%~2\"==\"create\" if \"%~3\"==\"custom\" if \"%~4\"==\"--share-id\" if \"%~5\"==\"shr_personal_1\" if \"%~6\"==\"--from-template\" if \"%~7\"==\"-\" (\r\n\
  more > \"{captura_str}\"\r\n\
  echo itm_criado_abc123\r\n\
  exit /b 0\r\n\
)\r\n\
exit /b 1\r\n"
                ),
            )
            .expect("escrever fake cmd");
            p
        };

        let exec = ExecutorProtonPassCli::com_binario(fake_bin);
        let ref_criada = exec
            .criar_item_proton(
                "pst_test_token::secret_part",
                &[],
                "STRIPE_TEST_KEY",
                "secret",
                "sk_test_segredo_nao_em_argv_999",
                "Criada pelo CorpPane",
            )
            .await
            .expect("criar item");
        assert_eq!(ref_criada.cofre, "shr_personal_1");
        assert_eq!(ref_criada.item, "itm_criado_abc123");
        assert_eq!(ref_criada.campo, "secret");
        assert_eq!(
            ref_criada.canonica(),
            "pass://shr_personal_1/itm_criado_abc123/secret"
        );

        let gravado = std::fs::read_to_string(&captura).expect("ler stdin capturado");
        let parsed: Value = serde_json::from_str(&gravado).expect("json válido");
        assert_eq!(parsed["title"], "STRIPE_TEST_KEY");
        assert_eq!(parsed["sections"][0]["fields"][0]["field_name"], "secret");
        assert_eq!(parsed["sections"][0]["fields"][0]["field_type"], "hidden");
        assert_eq!(
            parsed["sections"][0]["fields"][0]["value"],
            "sk_test_segredo_nao_em_argv_999"
        );
    }
}
