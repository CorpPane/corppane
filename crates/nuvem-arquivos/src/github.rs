//! Adaptador nativo GitHub (REST API + executor controlado `orq-envio` C5-24).
//!
//! - **REST API (`api.github.com`, `uploads.github.com`, `objects.githubusercontent.com`):**
//!   - `RepoArquivos`: envia/lê/lista/apaga arquivos ≤ 100 MiB via Contents/Trees/Blobs API;
//!   - `ReleaseAssets`: envia/lê/lista/apaga artefatos ≤ 2 GiB vinculados a uma Release por tag;
//!   - Bloqueia vídeos/arquivos acima dos limites do GitHub com mensagem clara sugerindo R2/Drive.
//! - **Executor `orq-envio` (C5-24 / C5-18):**
//!   - Neutraliza hooks e configs do repositório (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`,
//!     `-c core.hooksPath=/dev/null`, `-c core.fsmonitor=false`, `-c credential.helper=`,
//!     `-c protocol.ext.allow=never`, `-c protocol.file.allow=never`);
//!   - Filtra arquivos com `mtime >= 2 min` (estabilidade) e varre caminhos/conteúdo contra segredos
//!     antes de commitar e enviar;
//!   - Autentica `git push` via `http.extraHeader` sem gravar token na URL nem em `.git/config`.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use nucleo_fundacao::Recusa;
use nucleo_fundacao::ssrf::{
    DestinoPinado, EsquemaHttp, FluxoHttp, FutConectar, ResolvedorDns, ResolvedorSistema,
    conectar_tcp_pinado, resolver_e_validar_url_com,
};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::dominio::{
    ConfigDestinoGithub, ESTABILIDADE_POLITICA_S, MAX_ARQUIVO_GITHUB_RELEASE_BYTES,
    MAX_ARQUIVO_GITHUB_REPO_BYTES, ModoDestinoGithub, TETO_FAIXA_NUVEM_BYTES,
    caminho_sensivel_para_nuvem, sanitizar_erro,
};
use crate::http_ssrf::{RequisicaoNuvem, TransporteNuvem};
use crate::r2::parsear_total_content_range;

pub const HOSTS_GITHUB: &[&str] = &[
    "api.github.com",
    "uploads.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
];

/// Credencial GitHub (Fine-Grained PAT ou token de GitHub App vindo do Cofre).
#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CredenciaisGithub {
    pub token: String,
}

impl std::fmt::Debug for CredenciaisGithub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CredenciaisGithub([REDACTED])")
    }
}

/// Metadados de um arquivo ou Release Asset no GitHub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjetoRemotoGithub {
    pub chave: String,
    pub id_remoto: Option<String>,
    pub sha_git: Option<String>,
    pub tamanho: u64,
}

/// Resultado de leitura de faixa (`Range` ou blob inteiro) vindo do GitHub.
#[derive(Debug, Clone)]
pub struct FaixaRemotaGithub {
    pub status: u16,
    pub bytes: Vec<u8>,
    pub content_range: Option<String>,
    pub tamanho_total: Option<u64>,
}

/// Estratégia de integração com o remoto antes do `git push` (`C5-24.2.6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModoIntegracaoOrqEnvio {
    #[default]
    FfOnly,
    Rebase,
}

/// Resultado de uma rodada segura `orq-envio` (C5-24).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoOrqEnvio {
    pub commit_sha: Option<String>,
    pub arquivos_enviados: Vec<String>,
    pub aguardando_estabilidade: Vec<String>,
    pub enviado_ao_remoto: bool,
}

fn enc_seg(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

fn enc_caminho(cam: &str) -> String {
    cam.trim_start_matches('/')
        .split('/')
        .map(enc_seg)
        .collect::<Vec<_>>()
        .join("/")
}

/// Adaptador GitHub REST API conectado a um [`TransporteNuvem`].
pub struct ClienteGithub<'a> {
    cfg: &'a ConfigDestinoGithub,
    cred: &'a CredenciaisGithub,
    transporte: &'a dyn TransporteNuvem,
}

impl<'a> ClienteGithub<'a> {
    pub fn novo(
        cfg: &'a ConfigDestinoGithub,
        cred: &'a CredenciaisGithub,
        transporte: &'a dyn TransporteNuvem,
    ) -> Self {
        Self {
            cfg,
            cred,
            transporte,
        }
    }

    fn req_base(&self, metodo: &str, url: String) -> RequisicaoNuvem {
        RequisicaoNuvem::nova(metodo, url)
            .com_cabecalho("authorization", format!("Bearer {}", self.cred.token))
            .com_cabecalho("accept", "application/vnd.github+json")
            .com_cabecalho("x-github-api-version", "2022-11-28")
    }

    fn map_err(&self, e: Recusa) -> Recusa {
        Recusa::indisponivel(sanitizar_erro(&e.mensagem, &[self.cred.token.as_str()]))
    }

    /// Testa acesso ao repositório (`GET /repos/{owner}/{repo}`).
    pub async fn testar_conexao(&self) -> Result<(), Recusa> {
        let url = format!(
            "https://api.github.com/repos/{}/{}",
            enc_seg(self.cfg.owner.trim()),
            enc_seg(self.cfg.repo.trim()),
        );
        let resp = self
            .transporte
            .enviar(
                self.req_base("GET", url).com_max_resposta(256 * 1024),
                HOSTS_GITHUB,
            )
            .await
            .map_err(|e| self.map_err(e))?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(Recusa::indisponivel(format!(
                "GitHub recusou acesso ao repositório (HTTP {}).",
                resp.status
            )))
        }
    }

    /// Lista arquivos no repositório (`git/trees/{ramo}?recursive=1`) ou assets da Release.
    pub async fn listar_objetos(
        &self,
        prefixo: &str,
        limite_total: usize,
    ) -> Result<Vec<ObjetoRemotoGithub>, Recusa> {
        let teto = limite_total.clamp(1, 20_000);
        let pref = prefixo.trim().trim_matches('/');
        if self.cfg.modo == ModoDestinoGithub::ReleaseAssets {
            let rel = self.obter_release_por_tag().await?;
            let mut out = Vec::new();
            if let Some(arr) = rel.get("assets").and_then(Value::as_array) {
                for a in arr {
                    let nome = a.get("name").and_then(Value::as_str).unwrap_or("");
                    let id = a.get("id").and_then(Value::as_i64).map(|i| i.to_string());
                    let tam = a.get("size").and_then(Value::as_u64).unwrap_or(0);
                    if nome.is_empty() {
                        continue;
                    }
                    if !pref.is_empty() && !nome.starts_with(pref) {
                        continue;
                    }
                    out.push(ObjetoRemotoGithub {
                        chave: nome.to_owned(),
                        id_remoto: id,
                        sha_git: None,
                        tamanho: tam,
                    });
                    if out.len() >= teto {
                        break;
                    }
                }
            }
            return Ok(out);
        }

        let url = format!(
            "https://api.github.com/repos/{}/{}/git/trees/{}?recursive=1",
            enc_seg(self.cfg.owner.trim()),
            enc_seg(self.cfg.repo.trim()),
            enc_seg(self.cfg.ramo.trim()),
        );
        let resp = self
            .transporte
            .enviar(
                self.req_base("GET", url).com_max_resposta(8 * 1024 * 1024),
                HOSTS_GITHUB,
            )
            .await
            .map_err(|e| self.map_err(e))?;
        if !(200..300).contains(&resp.status) {
            return Err(Recusa::indisponivel(format!(
                "GitHub listar árvore falhou (HTTP {}).",
                resp.status
            )));
        }
        let v: Value = serde_json::from_slice(&resp.corpo)
            .map_err(|_| Recusa::indisponivel("JSON inválido em git/trees do GitHub."))?;
        let mut out = Vec::new();
        if let Some(arr) = v.get("tree").and_then(Value::as_array) {
            for item in arr {
                if item.get("type").and_then(Value::as_str) != Some("blob") {
                    continue;
                }
                let path = item.get("path").and_then(Value::as_str).unwrap_or("");
                if path.is_empty() {
                    continue;
                }
                if !pref.is_empty() && path != pref && !path.starts_with(&format!("{pref}/")) {
                    continue;
                }
                out.push(ObjetoRemotoGithub {
                    chave: path.to_owned(),
                    id_remoto: None,
                    sha_git: item.get("sha").and_then(Value::as_str).map(str::to_owned),
                    tamanho: item.get("size").and_then(Value::as_u64).unwrap_or(0),
                });
                if out.len() >= teto {
                    break;
                }
            }
        }
        Ok(out)
    }

    async fn obter_release_por_tag(&self) -> Result<Value, Recusa> {
        let tag = self
            .cfg
            .release_tag
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| Recusa::entrada_invalida("release_tag ausente para ReleaseAssets."))?;
        let url = format!(
            "https://api.github.com/repos/{}/{}/releases/tags/{}",
            enc_seg(self.cfg.owner.trim()),
            enc_seg(self.cfg.repo.trim()),
            enc_seg(tag),
        );
        let resp = self
            .transporte
            .enviar(
                self.req_base("GET", url).com_max_resposta(1024 * 1024),
                HOSTS_GITHUB,
            )
            .await
            .map_err(|e| self.map_err(e))?;
        if !(200..300).contains(&resp.status) {
            return Err(Recusa::indisponivel(format!(
                "GitHub Release '{tag}' não encontrada ou inacessível (HTTP {}).",
                resp.status
            )));
        }
        serde_json::from_slice(&resp.corpo)
            .map_err(|_| Recusa::indisponivel("JSON inválido na Release do GitHub."))
    }

    /// Envia um arquivo aberto via `File` (streaming O(1) em RAM para `ReleaseAssets` até 2 GiB;
    /// Contents API Base64 para `RepoArquivos`/`GitSync` até 100 MiB).
    pub async fn enviar_arquivo(
        &self,
        chave: &str,
        arq: &mut tokio::fs::File,
        tamanho: u64,
        content_type: &str,
        mensagem_commit: &str,
    ) -> Result<ObjetoRemotoGithub, Recusa> {
        if self.cfg.modo == ModoDestinoGithub::ReleaseAssets {
            if tamanho > MAX_ARQUIVO_GITHUB_RELEASE_BYTES {
                return Err(Recusa::entrada_invalida(
                    "Arquivo excede o limite de 2 GiB de Release Asset; use R2 ou Google Drive.",
                ));
            }
            let rel = self.obter_release_por_tag().await?;
            let rel_id = rel
                .get("id")
                .and_then(Value::as_i64)
                .ok_or_else(|| Recusa::indisponivel("Release do GitHub sem id."))?;
            let nome_asset = chave.replace('/', "__");
            let url = format!(
                "https://uploads.github.com/repos/{}/{}/releases/{rel_id}/assets?name={}",
                enc_seg(self.cfg.owner.trim()),
                enc_seg(self.cfg.repo.trim()),
                enc_seg(&nome_asset),
            );
            let req = self
                .req_base("POST", url)
                .com_cabecalho("content-type", content_type)
                .com_max_resposta(256 * 1024);
            let resp = self
                .transporte
                .enviar_arquivo(req, arq, tamanho, HOSTS_GITHUB)
                .await
                .map_err(|e| self.map_err(e))?;
            if !(200..300).contains(&resp.status) {
                return Err(Recusa::indisponivel(format!(
                    "GitHub upload de Release Asset falhou (HTTP {}).",
                    resp.status
                )));
            }
            let v: Value = serde_json::from_slice(&resp.corpo)
                .map_err(|_| Recusa::indisponivel("JSON inválido no upload de Release Asset."))?;
            return Ok(ObjetoRemotoGithub {
                chave: nome_asset,
                id_remoto: v.get("id").and_then(Value::as_i64).map(|i| i.to_string()),
                sha_git: None,
                tamanho,
            });
        }

        if tamanho > MAX_ARQUIVO_GITHUB_REPO_BYTES {
            return Err(Recusa::entrada_invalida(
                "Arquivo excede o limite de 100 MiB em repositório GitHub; use R2 ou Google Drive.",
            ));
        }
        let mut dados = Vec::with_capacity(usize::try_from(tamanho).unwrap_or(0));
        arq.read_to_end(&mut dados)
            .await
            .map_err(|e| Recusa::erro_interno(format!("ler arquivo para GitHub: {e}")))?;
        if dados.len() as u64 != tamanho {
            return Err(Recusa::conflito(
                "Arquivo local mudou durante a leitura; envio abortado sem alterar nada.",
            ));
        }
        self.enviar_bytes(chave, &dados, content_type, mensagem_commit)
            .await
    }

    /// Envia um arquivo ao GitHub (Contents API ≤ 100 MiB ou Release Asset ≤ 2 GiB).
    pub async fn enviar_bytes(
        &self,
        chave: &str,
        dados: &[u8],
        content_type: &str,
        mensagem_commit: &str,
    ) -> Result<ObjetoRemotoGithub, Recusa> {
        let tam = dados.len() as u64;
        if self.cfg.modo == ModoDestinoGithub::ReleaseAssets {
            if tam > MAX_ARQUIVO_GITHUB_RELEASE_BYTES {
                return Err(Recusa::entrada_invalida(
                    "Arquivo excede o limite de 2 GiB de Release Asset; use R2 ou Google Drive.",
                ));
            }
            let rel = self.obter_release_por_tag().await?;
            let rel_id = rel
                .get("id")
                .and_then(Value::as_i64)
                .ok_or_else(|| Recusa::indisponivel("Release do GitHub sem id."))?;
            let nome_asset = chave.replace('/', "__");
            let url = format!(
                "https://uploads.github.com/repos/{}/{}/releases/{rel_id}/assets?name={}",
                enc_seg(self.cfg.owner.trim()),
                enc_seg(self.cfg.repo.trim()),
                enc_seg(&nome_asset),
            );
            let req = self
                .req_base("POST", url)
                .com_cabecalho("content-type", content_type)
                .com_corpo(dados.to_vec())
                .com_max_resposta(256 * 1024);
            let resp = self
                .transporte
                .enviar(req, HOSTS_GITHUB)
                .await
                .map_err(|e| self.map_err(e))?;
            if !(200..300).contains(&resp.status) {
                return Err(Recusa::indisponivel(format!(
                    "GitHub upload de Release Asset falhou (HTTP {}).",
                    resp.status
                )));
            }
            let v: Value = serde_json::from_slice(&resp.corpo)
                .map_err(|_| Recusa::indisponivel("JSON inválido no upload de Release Asset."))?;
            return Ok(ObjetoRemotoGithub {
                chave: nome_asset,
                id_remoto: v.get("id").and_then(Value::as_i64).map(|i| i.to_string()),
                sha_git: None,
                tamanho: tam,
            });
        }

        if tam > MAX_ARQUIVO_GITHUB_REPO_BYTES {
            return Err(Recusa::entrada_invalida(
                "Arquivo excede o limite de 100 MiB em repositório GitHub; use R2 ou Google Drive.",
            ));
        }

        let url = format!(
            "https://api.github.com/repos/{}/{}/contents/{}",
            enc_seg(self.cfg.owner.trim()),
            enc_seg(self.cfg.repo.trim()),
            enc_caminho(chave),
        );
        // Consulta sha atual se já existir, para atualizar sem 422.
        let sha_existente = self.obter_sha_arquivo(chave).await?;
        let mut corpo_obj = json!({
            "message": mensagem_commit,
            "content": B64_STD.encode(dados),
            "branch": self.cfg.ramo.trim(),
        });
        if let Some(sha) = sha_existente {
            corpo_obj["sha"] = json!(sha);
        }
        let corpo = serde_json::to_vec(&corpo_obj)
            .map_err(|e| Recusa::erro_interno(format!("serializar contents GitHub: {e}")))?;
        let req = self
            .req_base("PUT", url)
            .com_cabecalho("content-type", "application/json")
            .com_corpo(corpo)
            .com_max_resposta(512 * 1024);
        let resp = self
            .transporte
            .enviar(req, HOSTS_GITHUB)
            .await
            .map_err(|e| self.map_err(e))?;
        if !(200..300).contains(&resp.status) {
            return Err(Recusa::indisponivel(format!(
                "GitHub Contents PUT falhou (HTTP {}).",
                resp.status
            )));
        }
        let v: Value = serde_json::from_slice(&resp.corpo)
            .map_err(|_| Recusa::indisponivel("JSON inválido no retorno do GitHub Contents."))?;
        let sha_git = v
            .get("content")
            .and_then(|c| c.get("sha"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok(ObjetoRemotoGithub {
            chave: chave.to_owned(),
            id_remoto: None,
            sha_git,
            tamanho: tam,
        })
    }

    pub async fn obter_sha_arquivo(&self, chave: &str) -> Result<Option<String>, Recusa> {
        let url = format!(
            "https://api.github.com/repos/{}/{}/contents/{}?ref={}",
            enc_seg(self.cfg.owner.trim()),
            enc_seg(self.cfg.repo.trim()),
            enc_caminho(chave),
            enc_seg(self.cfg.ramo.trim()),
        );
        let resp = self
            .transporte
            .enviar(
                self.req_base("GET", url).com_max_resposta(256 * 1024),
                HOSTS_GITHUB,
            )
            .await
            .map_err(|e| self.map_err(e))?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(Recusa::indisponivel(format!(
                "GitHub consultar arquivo falhou (HTTP {}).",
                resp.status
            )));
        }
        let v: Value = serde_json::from_slice(&resp.corpo)
            .map_err(|_| Recusa::indisponivel("JSON inválido ao consultar arquivo no GitHub."))?;
        Ok(v.get("sha").and_then(Value::as_str).map(str::to_owned))
    }

    /// Lê uma faixa de bytes de um arquivo ou Release Asset no GitHub.
    pub async fn ler_faixa(
        &self,
        chave: &str,
        id_remoto: Option<&str>,
        inicio: u64,
        fim_inclusivo: u64,
    ) -> Result<FaixaRemotaGithub, Recusa> {
        if fim_inclusivo < inicio {
            return Err(Recusa::entrada_invalida("Faixa Range inválida."));
        }
        let fim_cap = fim_inclusivo.min(inicio.saturating_add(TETO_FAIXA_NUVEM_BYTES - 1));
        let (url, accept) = if self.cfg.modo == ModoDestinoGithub::ReleaseAssets {
            let aid = id_remoto.ok_or_else(|| {
                Recusa::entrada_invalida("id_remoto do Release Asset ausente no vínculo.")
            })?;
            (
                format!(
                    "https://api.github.com/repos/{}/{}/releases/assets/{}",
                    enc_seg(self.cfg.owner.trim()),
                    enc_seg(self.cfg.repo.trim()),
                    enc_seg(aid),
                ),
                "application/octet-stream",
            )
        } else {
            (
                format!(
                    "https://api.github.com/repos/{}/{}/contents/{}?ref={}",
                    enc_seg(self.cfg.owner.trim()),
                    enc_seg(self.cfg.repo.trim()),
                    enc_caminho(chave),
                    enc_seg(self.cfg.ramo.trim()),
                ),
                "application/vnd.github.raw+json",
            )
        };

        let max_resposta = if self.cfg.modo != ModoDestinoGithub::ReleaseAssets {
            // Tanto RepoArquivos quanto GitSync usam GET /contents/{chave} (raw), que ignora Range
            // e devolve o arquivo inteiro (teto 100 MiB).
            usize::try_from(MAX_ARQUIVO_GITHUB_REPO_BYTES + 4096)
                .unwrap_or(100 * 1024 * 1024 + 4096)
        } else {
            usize::try_from(TETO_FAIXA_NUVEM_BYTES + 4096).unwrap_or(16 * 1024 * 1024)
        };
        let req = RequisicaoNuvem::nova("GET", url)
            .com_cabecalho("authorization", format!("Bearer {}", self.cred.token))
            .com_cabecalho("accept", accept)
            .com_cabecalho("x-github-api-version", "2022-11-28")
            .com_cabecalho("range", format!("bytes={inicio}-{fim_cap}"))
            .com_redirects(true)
            .com_max_resposta(max_resposta);
        let resp = self
            .transporte
            .enviar(req, HOSTS_GITHUB)
            .await
            .map_err(|e| self.map_err(e))?;
        if resp.status == 404 {
            return Err(Recusa::nao_encontrado("Arquivo não encontrado no GitHub."));
        }
        if resp.status == 416 {
            return Ok(FaixaRemotaGithub {
                status: 416,
                bytes: Vec::new(),
                content_range: resp.cabecalho("content-range").map(str::to_owned),
                tamanho_total: parsear_total_content_range(resp.cabecalho("content-range")),
            });
        }
        if resp.status != 200 && resp.status != 206 {
            return Err(Recusa::indisponivel(format!(
                "GitHub download falhou (HTTP {}).",
                resp.status
            )));
        }
        // Se o GitHub devolver 200 completo em vez de 206 (ex.: /contents raw ignora Range),
        // recortamos a faixa solicitada [inicio..=fim_cap] mesmo quando inicio == 0.
        if resp.status == 200 {
            let total = resp.corpo.len() as u64;
            if total > 0 && inicio >= total {
                return Ok(FaixaRemotaGithub {
                    status: 416,
                    bytes: Vec::new(),
                    content_range: Some(format!("bytes */{total}")),
                    tamanho_total: Some(total),
                });
            }
            let fim_efetivo = if total == 0 {
                0
            } else {
                fim_cap.min(total - 1)
            };
            let precisa_fatiar = total > 0 && (inicio > 0 || fim_efetivo < total - 1);
            if precisa_fatiar {
                let ini_u = usize::try_from(inicio).unwrap_or(resp.corpo.len());
                let fim_u = usize::try_from(fim_efetivo).unwrap_or(resp.corpo.len() - 1);
                let fatia = resp.corpo[ini_u..=fim_u].to_vec();
                return Ok(FaixaRemotaGithub {
                    status: 206,
                    bytes: fatia,
                    content_range: Some(format!("bytes {inicio}-{fim_u}/{total}")),
                    tamanho_total: Some(total),
                });
            }
        }

        let content_range = resp.cabecalho("content-range").map(str::to_owned);
        let tamanho_total = parsear_total_content_range(content_range.as_deref())
            .or((resp.status == 200).then_some(resp.corpo.len() as u64));
        Ok(FaixaRemotaGithub {
            status: resp.status,
            bytes: resp.corpo,
            content_range,
            tamanho_total,
        })
    }

    /// Remove um arquivo ou Release Asset no GitHub (somente sob confirmação explícita).
    pub async fn apagar_remoto(&self, chave: &str, id_remoto: Option<&str>) -> Result<(), Recusa> {
        if self.cfg.modo == ModoDestinoGithub::ReleaseAssets {
            let aid = id_remoto.ok_or_else(|| {
                Recusa::entrada_invalida("id_remoto ausente para apagar Release Asset.")
            })?;
            let url = format!(
                "https://api.github.com/repos/{}/{}/releases/assets/{}",
                enc_seg(self.cfg.owner.trim()),
                enc_seg(self.cfg.repo.trim()),
                enc_seg(aid),
            );
            let resp = self
                .transporte
                .enviar(
                    self.req_base("DELETE", url).com_max_resposta(64 * 1024),
                    HOSTS_GITHUB,
                )
                .await
                .map_err(|e| self.map_err(e))?;
            if resp.status == 404 || (200..300).contains(&resp.status) {
                return Ok(());
            }
            return Err(Recusa::indisponivel(format!(
                "GitHub apagar Release Asset falhou (HTTP {}).",
                resp.status
            )));
        }

        let Some(sha) = self.obter_sha_arquivo(chave).await? else {
            return Ok(());
        };
        let url = format!(
            "https://api.github.com/repos/{}/{}/contents/{}",
            enc_seg(self.cfg.owner.trim()),
            enc_seg(self.cfg.repo.trim()),
            enc_caminho(chave),
        );
        let corpo = serde_json::to_vec(&json!({
            "message": format!("nuvem: remover {chave}"),
            "sha": sha,
            "branch": self.cfg.ramo.trim(),
        }))
        .map_err(|e| Recusa::erro_interno(format!("serializar delete GitHub: {e}")))?;
        let resp = self
            .transporte
            .enviar(
                self.req_base("DELETE", url)
                    .com_cabecalho("content-type", "application/json")
                    .com_corpo(corpo)
                    .com_max_resposta(128 * 1024),
                HOSTS_GITHUB,
            )
            .await
            .map_err(|e| self.map_err(e))?;
        if resp.status == 404 || (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(Recusa::indisponivel(format!(
                "GitHub apagar arquivo falhou (HTTP {}).",
                resp.status
            )))
        }
    }
}

// ------------------------------------------------------------ executor orq-envio (C5-24 / C5-18)

/// Executa uma rodada segura de sincronização Git (`orq-envio`, C5-24) em modo `ff_only`,
/// com hooks neutralizados (`C5-18`), filtro de estabilidade de 2 min, varredura de segredos e
/// `git push` autenticado via `GIT_CONFIG_*` (`http.extraHeader`, nunca em URL nem `argv`).
pub async fn executar_orq_envio(
    raiz_area: &Path,
    remoto_url: &str,
    ramo: &str,
    token: Option<&str>,
    agora_s: i64,
) -> Result<ResultadoOrqEnvio, Recusa> {
    executar_orq_envio_com_modo(
        raiz_area,
        remoto_url,
        ramo,
        token,
        ModoIntegracaoOrqEnvio::FfOnly,
        agora_s,
    )
    .await
}

/// Abstração de conexão TCP sobre [`DestinoPinado`] para o proxy efêmero de `orq-envio`.
pub trait ConectorTcpGit: Send + Sync {
    fn conectar<'a>(&'a self, destino: &'a DestinoPinado, timeout: Duration) -> FutConectar<'a>;
}

/// Conector padrão que abre TCP diretamente sobre os IPs públicos já validados e pinados (`R12`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ConectorTcpGitSistema;

impl ConectorTcpGit for ConectorTcpGitSistema {
    fn conectar<'a>(&'a self, destino: &'a DestinoPinado, timeout: Duration) -> FutConectar<'a> {
        Box::pin(async move {
            let stream = conectar_tcp_pinado(destino, timeout).await?;
            Ok(Box::new(stream) as Box<dyn FluxoHttp>)
        })
    }
}

/// Executa uma rodada segura de sincronização Git (`orq-envio`, C5-24) honrando
/// `modo_integracao` (`ff_only` ou `rebase`, `C5-24.2.6`):
/// 1. Recusa estados intermediários (`MERGE_HEAD`, `rebase-merge`, etc.) sem alterar o disco;
/// 2. Expande diretórios novos com `-uall`, trata renomeações `-z`, recusa symlinks e segredos,
///    respeita janela de estabilidade de 2 min e teto de 100 MiB;
/// 3. Commita arquivos estáveis elegíveis sob `C5-18` (hooks/configs neutralizados e
///    `--literal-pathspecs` / `GIT_LITERAL_PATHSPECS=1`);
/// 4. Quando `remoto_url` está definido: resolve e valida todos os IPs (SSRF R12), sobe proxy
///    HTTP `CONNECT` efêmero em `127.0.0.1` pinado ao IP público validado, executa `fetch` (com
///    `http.followRedirects=false` e auth por `GIT_CONFIG_*`, redigindo token puro e Base64 em
///    qualquer erro), integra o remoto via `merge --ff-only` ou `rebase` (com `--abort`
///    automático em conflito) e envia via `push` sem `--force`.
pub async fn executar_orq_envio_com_modo(
    raiz_area: &Path,
    remoto_url: &str,
    ramo: &str,
    token: Option<&str>,
    modo_integracao: ModoIntegracaoOrqEnvio,
    agora_s: i64,
) -> Result<ResultadoOrqEnvio, Recusa> {
    executar_orq_envio_interno(
        raiz_area,
        remoto_url,
        ramo,
        token,
        modo_integracao,
        agora_s,
        &ResolvedorSistema,
        Arc::new(ConectorTcpGitSistema),
        false,
    )
    .await
}

/// Variante de [`executar_orq_envio_com_modo`] com `ResolvedorDns` e `ConectorTcpGit` injetáveis
/// (para testes determinísticos de DNS pinning / rebinding sem rede externa).
#[allow(clippy::too_many_arguments)]
pub async fn executar_orq_envio_com_transporte(
    raiz_area: &Path,
    remoto_url: &str,
    ramo: &str,
    token: Option<&str>,
    modo_integracao: ModoIntegracaoOrqEnvio,
    agora_s: i64,
    dns: &dyn ResolvedorDns,
    conector: Arc<dyn ConectorTcpGit>,
) -> Result<ResultadoOrqEnvio, Recusa> {
    executar_orq_envio_interno(
        raiz_area,
        remoto_url,
        ramo,
        token,
        modo_integracao,
        agora_s,
        dns,
        conector,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn executar_orq_envio_interno(
    raiz_area: &Path,
    remoto_url: &str,
    ramo: &str,
    token: Option<&str>,
    modo_integracao: ModoIntegracaoOrqEnvio,
    agora_s: i64,
    dns: &dyn ResolvedorDns,
    conector: Arc<dyn ConectorTcpGit>,
    permitir_http_teste: bool,
) -> Result<ResultadoOrqEnvio, Recusa> {
    let git_dir = validar_repositorio_git_seguro(raiz_area)?;
    // 1. Detecta estados intermediários (C5-24.2.1)
    for marcador in [
        "MERGE_HEAD",
        "rebase-merge",
        "rebase-apply",
        "CHERRY_PICK_HEAD",
        "BISECT_LOG",
    ] {
        if git_dir.join(marcador).exists() {
            return Err(Recusa::conflito(format!(
                "travado: repositório em estado intermediário ({marcador}); sincronização interrompida sem alterar arquivos."
            )));
        }
    }

    // 2. Lista alterações (porcelain v1 -z -uall) para expandir diretórios novos e tratar
    // renomeações/cópias (dois registros separados por NUL) sem deixar passar segredos nem > 100 MiB.
    let status_out = rodar_git_confinado(
        raiz_area,
        &["status", "--porcelain=v1", "-z", "-uall"],
        None,
        None,
    )
    .await?;
    let mut elegiveis = Vec::new();
    let mut caminhos_para_stage = Vec::new();
    let mut caminhos_para_commit = Vec::new();
    let mut aguardando = Vec::new();
    let tokens: Vec<&str> = status_out.split('\0').collect();
    let mut idx = 0usize;
    while idx < tokens.len() {
        let entrada = tokens[idx];
        idx += 1;
        if entrada.len() < 4 {
            continue;
        }
        let xy = &entrada[..2];
        let caminho = &entrada[3..];
        let xy_bytes = xy.as_bytes();
        if xy_bytes.contains(&b'U') || xy == "AA" || xy == "DD" {
            return Err(Recusa::conflito(format!(
                "travado: conflito não resolvido em '{caminho}'; sincronização interrompida sem alterar arquivos."
            )));
        }
        let eh_rename_ou_copia = xy.contains('R') || xy.contains('C');
        let caminho_antigo = if eh_rename_ou_copia && idx < tokens.len() {
            let ant = tokens[idx];
            idx += 1;
            (!ant.is_empty()).then_some(ant)
        } else {
            None
        };
        if caminho.is_empty() {
            continue;
        }
        if caminho_sensivel_para_nuvem(caminho)
            || caminho_antigo.is_some_and(caminho_sensivel_para_nuvem)
        {
            return Err(Recusa::conflito(format!(
                "segredo_detectado: arquivo sensível pendente ({caminho}); sincronização pausada sem enviar nada."
            )));
        }
        let abs = raiz_area.join(caminho);
        if let Ok(meta) = tokio::fs::symlink_metadata(&abs).await {
            if meta.file_type().is_symlink() {
                return Err(Recusa::conflito(format!(
                    "Link simbólico pendente ({caminho}); sincronização pausada sem enviar nada."
                )));
            }
            let mtime_s = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(agora_s, |d| i64::try_from(d.as_secs()).unwrap_or(agora_s));
            if agora_s.saturating_sub(mtime_s) < ESTABILIDADE_POLITICA_S {
                aguardando.push(caminho.to_owned());
                continue;
            }
            if meta.len() > MAX_ARQUIVO_GITHUB_REPO_BYTES {
                return Err(Recusa::conflito(format!(
                    "Arquivo '{caminho}' excede 100 MiB (limite do GitHub); arquive no R2 ou Google Drive."
                )));
            }
        }
        elegiveis.push(caminho.to_owned());
        caminhos_para_commit.push(caminho.to_owned());
        if let Some(ant) = caminho_antigo {
            caminhos_para_commit.push(ant.to_owned());
        }
        // Só chama `git add -A -- <caminho>` quando há mudança pendente na árvore de trabalho
        // (`y != ' '`). Mudanças já no índice (`R `, `D `, `A `, `M `) não precisam de `git add`
        // (e `caminho_antigo` de `git mv` ou `D ` nem existe mais no disco/índice).
        if xy_bytes.get(1).copied() != Some(b' ') {
            caminhos_para_stage.push(caminho.to_owned());
        }
    }

    let mut commit_sha = None;
    if !elegiveis.is_empty() {
        if !caminhos_para_stage.is_empty() {
            let mut args_add = vec!["add".to_owned(), "-A".to_owned(), "--".to_owned()];
            args_add.extend(caminhos_para_stage.iter().cloned());
            let refs_add: Vec<&str> = args_add.iter().map(String::as_str).collect();
            rodar_git_confinado(raiz_area, &refs_add, None, None).await?;
        }

        // Só commita os caminhos elegíveis (`--only -- <caminhos>`), nunca engolindo arquivos
        // instáveis (`mtime < 2 min`) que já estivessem staged no índice Git.
        let mut args_diff = vec![
            "diff".to_owned(),
            "--cached".to_owned(),
            "--quiet".to_owned(),
            "--".to_owned(),
        ];
        args_diff.extend(caminhos_para_commit.iter().cloned());
        let refs_diff: Vec<&str> = args_diff.iter().map(String::as_str).collect();
        let tem_staged = rodar_git_confinado(raiz_area, &refs_diff, None, None)
            .await
            .is_err();
        if tem_staged {
            let msg = format!("sync(orq-envio): {} arquivo(s)", elegiveis.len());
            let mut args_commit = vec![
                "-c".to_owned(),
                "user.name=CorpPane Sync".to_owned(),
                "-c".to_owned(),
                "user.email=sync@corppane.local".to_owned(),
                "commit".to_owned(),
                "--only".to_owned(),
                "-m".to_owned(),
                msg,
                "--".to_owned(),
            ];
            args_commit.extend(caminhos_para_commit.iter().cloned());
            let refs_commit: Vec<&str> = args_commit.iter().map(String::as_str).collect();
            rodar_git_confinado(raiz_area, &refs_commit, None, None).await?;
            let sha = rodar_git_confinado(raiz_area, &["rev-parse", "HEAD"], None, None).await?;
            commit_sha = Some(sha.trim().to_owned());
        }
    }

    // 3. Fetch + integração (ff_only/rebase) + push autenticado via `GIT_CONFIG_*` (nunca em URL
    // nem em argv/cmdline; redige tanto o token puro quanto o Base64 em qualquer mensagem de erro)
    // e com DNS pinning via proxy HTTP `CONNECT` efêmero em `127.0.0.1` (#11).
    let remoto = remoto_url.trim();
    let enviado = if !remoto.is_empty() {
        let token_limpo = token.filter(|t| !t.is_empty());
        let b64_auth =
            token_limpo.map(|t| Zeroizing::new(B64_STD.encode(format!("x-access-token:{t}"))));
        let header_auth = b64_auth
            .as_ref()
            .map(|b| Zeroizing::new(format!("Authorization: Basic {}", b.as_str())));
        let hdr_ref = header_auth.as_deref().map(String::as_str);
        let sanitizar = |e: Recusa| -> Recusa {
            let mut segs: Vec<&str> = Vec::with_capacity(3);
            if let Some(t) = token_limpo {
                segs.push(t);
            }
            if let Some(ref b) = b64_auth {
                segs.push(b.as_str());
            }
            if let Some(ref h) = header_auth {
                segs.push(h.as_str());
            }
            Recusa::nova(e.status, sanitizar_erro(&e.mensagem, &segs))
        };

        let destino_pinado = resolver_e_validar_remoto_git(remoto, dns, permitir_http_teste)
            .await
            .map_err(sanitizar)?;
        let proxy = ProxyPinadoGit::iniciar(destino_pinado, conector)
            .await
            .map_err(sanitizar)?;
        let proxy_url = proxy.proxy_url();
        let proxy_git = ProxyGit {
            url: proxy_url.as_str(),
            permitir_http_teste,
        };

        let res_remoto: Result<bool, Recusa> = async {
            let ref_remoto = format!("refs/heads/{ramo}");
            let remoto_tem_ramo = match rodar_git_confinado(
                raiz_area,
                &["fetch", "--no-tags", "--", remoto, &ref_remoto],
                hdr_ref,
                Some(proxy_git),
            )
            .await
            {
                Ok(_) => true,
                Err(e) => {
                    let baixo = e.mensagem.to_ascii_lowercase();
                    if baixo.contains("couldn't find remote ref")
                        || baixo.contains("remote ref does not exist")
                    {
                        false
                    } else {
                        return Err(sanitizar(e));
                    }
                }
            };

            let tem_head =
                rodar_git_confinado(raiz_area, &["rev-parse", "--verify", "HEAD"], None, None)
                    .await
                    .is_ok();

            if remoto_tem_ramo && tem_head {
                let ja_ancestral = rodar_git_confinado(
                    raiz_area,
                    &["merge-base", "--is-ancestor", "FETCH_HEAD", "HEAD"],
                    None,
                    None,
                )
                .await
                .is_ok();
                if !ja_ancestral {
                    match modo_integracao {
                        ModoIntegracaoOrqEnvio::FfOnly => {
                            if rodar_git_confinado(
                                raiz_area,
                                &["merge", "--ff-only", "FETCH_HEAD"],
                                None,
                                None,
                            )
                            .await
                            .is_err()
                            {
                                return Err(Recusa::conflito(
                                    "travado: histórico local divergiu do remoto em modo ff_only; nenhuma alteração local foi perdida.",
                                ));
                            }
                            if let Ok(sha) = rodar_git_confinado(
                                raiz_area,
                                &["rev-parse", "HEAD"],
                                None,
                                None,
                            )
                            .await
                            {
                                commit_sha = Some(sha.trim().to_owned());
                            }
                        }
                        ModoIntegracaoOrqEnvio::Rebase => {
                            let res_reb = rodar_git_confinado(
                                raiz_area,
                                &[
                                    "-c",
                                    "user.name=CorpPane Sync",
                                    "-c",
                                    "user.email=sync@corppane.local",
                                    "rebase",
                                    "FETCH_HEAD",
                                ],
                                None,
                                None,
                            )
                            .await;
                            if let Err(e) = res_reb {
                                let em_rebase = git_dir.join("rebase-merge").exists()
                                    || git_dir.join("rebase-apply").exists();
                                if em_rebase {
                                    let _ = rodar_git_confinado(
                                        raiz_area,
                                        &["rebase", "--abort"],
                                        None,
                                        None,
                                    )
                                    .await;
                                    return Err(Recusa::conflito(
                                        "travado: conflito ao integrar remoto via rebase; rebase abortado sem perder alterações locais.",
                                    ));
                                }
                                return Err(Recusa::conflito(format!(
                                    "travado: rebase sobre o remoto não pôde iniciar ({}); nenhuma alteração local foi perdida.",
                                    sanitizar(e).mensagem
                                )));
                            }
                            if let Ok(sha) = rodar_git_confinado(
                                raiz_area,
                                &["rev-parse", "HEAD"],
                                None,
                                None,
                            )
                            .await
                            {
                                commit_sha = Some(sha.trim().to_owned());
                            }
                        }
                    }
                }
            }

            if tem_head {
                let refspec = format!("HEAD:refs/heads/{ramo}");
                rodar_git_confinado(
                    raiz_area,
                    &["push", "--", remoto, &refspec],
                    hdr_ref,
                    Some(proxy_git),
                )
                .await
                .map_err(sanitizar)?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
        .await;

        proxy.encerrar().await;
        res_remoto?
    } else {
        false
    };

    Ok(ResultadoOrqEnvio {
        commit_sha,
        arquivos_enviados: elegiveis,
        aguardando_estabilidade: aguardando,
        enviado_ao_remoto: enviado,
    })
}

fn validar_repositorio_git_seguro(raiz_area: &Path) -> Result<std::path::PathBuf, Recusa> {
    let dot_git = raiz_area.join(".git");
    let meta = match std::fs::symlink_metadata(&dot_git) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Recusa::conflito(
                "A pasta da área não é um repositório Git inicializado.",
            ));
        }
        Err(e) => {
            return Err(Recusa::proibido(format!(
                "Não foi possível inspecionar .git da área: {e}"
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Recusa::proibido(
            "Diretório .git inválido (symlink ou arquivo não permitido).",
        ));
    }
    if std::fs::symlink_metadata(dot_git.join("commondir")).is_ok() {
        return Err(Recusa::proibido(
            "Repositório com .git/commondir não é permitido.",
        ));
    }
    let info_dir = dot_git.join("objects").join("info");
    if std::fs::symlink_metadata(info_dir.join("alternates")).is_ok()
        || std::fs::symlink_metadata(info_dir.join("http-alternates")).is_ok()
    {
        return Err(Recusa::proibido(
            "Repositório com alternates em .git/objects/info não é permitido.",
        ));
    }
    let cfg_path = dot_git.join("config");
    match std::fs::symlink_metadata(&cfg_path) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                return Err(Recusa::proibido(
                    "Arquivo .git/config inválido (symlink ou não regular).",
                ));
            }
            if m.len() > 1024 * 1024 {
                return Err(Recusa::proibido(
                    "Arquivo .git/config excede o tamanho máximo permitido.",
                ));
            }
            let bytes = std::fs::read(&cfg_path)
                .map_err(|e| Recusa::proibido(format!("Falha ao ler .git/config: {e}")))?;
            let texto = String::from_utf8_lossy(&bytes);
            let insp = nucleo_arquivos_eventos::c5::versoes::inspecionar_git_config(&texto);
            if insp.recusado {
                return Err(Recusa::proibido(insp.aviso_seguranca.unwrap_or_else(
                    || "Configuração Git insegura em .git/config recusada.".to_owned(),
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Recusa::proibido(format!(
                "Não foi possível inspecionar .git/config: {e}"
            )));
        }
    }
    Ok(dot_git)
}

async fn resolver_e_validar_remoto_git(
    remoto: &str,
    dns: &dyn ResolvedorDns,
    permitir_http_teste: bool,
) -> Result<DestinoPinado, Recusa> {
    if remoto.starts_with('-') || remoto.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Recusa::entrada_invalida(
            "URL remota Git inválida ou com caracteres proibidos.",
        ));
    }
    if !permitir_http_teste
        && let Ok(parsed) = url::Url::parse(remoto)
        && parsed.scheme().eq_ignore_ascii_case("http")
    {
        return Err(Recusa::entrada_invalida(
            "Remoto Git deve usar https:// em produção (http:// em texto claro recusado).",
        ));
    }
    let destino = resolver_e_validar_url_com(remoto, dns).await?;
    if !permitir_http_teste && destino.esquema != EsquemaHttp::Https {
        return Err(Recusa::entrada_invalida(
            "Remoto Git deve usar https:// em produção (http:// em texto claro recusado).",
        ));
    }
    if matches!(destino.url.host(), Some(url::Host::Domain(_))) {
        let host = destino.host.trim_end_matches('.');
        if host.is_empty()
            || host.contains("..")
            || host.starts_with('.')
            || !host.contains('.')
            || host == "arpa"
            || host.ends_with(".arpa")
            || host.ends_with(".localdomain")
            || host.ends_with(".lan")
            || host.ends_with(".corp")
            || host.ends_with(".home")
            || host.ends_with(".intranet")
            || host.ends_with(".private")
        {
            return Err(Recusa::entrada_invalida(
                "Host privado, interno ou sem domínio público não é permitido (R12).",
            ));
        }
    }
    Ok(destino)
}

struct ProxyPinadoGit {
    addr: SocketAddr,
    tx_sair: watch::Sender<bool>,
    tarefa: Option<JoinHandle<()>>,
}

impl ProxyPinadoGit {
    async fn iniciar(
        destino: DestinoPinado,
        conector: Arc<dyn ConectorTcpGit>,
    ) -> Result<Self, Recusa> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| Recusa::erro_interno(format!("subir proxy pinado Git: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| Recusa::erro_interno(format!("ler endereço do proxy Git: {e}")))?;
        let (tx_sair, mut rx_sair) = watch::channel(false);

        let tarefa = tokio::spawn(async move {
            let mut conexoes = JoinSet::new();
            loop {
                tokio::select! {
                    _ = rx_sair.changed() => {
                        if *rx_sair.borrow() {
                            break;
                        }
                    }
                    aceito = listener.accept() => {
                        match aceito {
                            Ok((sock, _)) => {
                                let dest_cl = destino.clone();
                                let con_cl = Arc::clone(&conector);
                                conexoes.spawn(async move {
                                    tratar_conexao_proxy_git(sock, dest_cl, con_cl).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
                while conexoes.try_join_next().is_some() {}
            }
            conexoes.abort_all();
            while conexoes.join_next().await.is_some() {}
        });

        Ok(Self {
            addr,
            tx_sair,
            tarefa: Some(tarefa),
        })
    }

    fn proxy_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    async fn encerrar(mut self) {
        let _ = self.tx_sair.send(true);
        if let Some(mut handle) = self.tarefa.take()
            && tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
        }
    }
}

impl Drop for ProxyPinadoGit {
    fn drop(&mut self) {
        let _ = self.tx_sair.send(true);
        if let Some(handle) = self.tarefa.take() {
            handle.abort();
        }
    }
}

fn normalizar_host_proxy(h: &str) -> &str {
    h.trim().trim_start_matches('[').trim_end_matches(']')
}

async fn tratar_conexao_proxy_git(
    mut client: TcpStream,
    destino: DestinoPinado,
    conector: Arc<dyn ConectorTcpGit>,
) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let fim_cab = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= 64 * 1024 {
            let _ = client
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        }
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(10), client.read(&mut tmp)).await
        else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let resto = buf[fim_cab + 4..].to_vec();
    let cab_txt = String::from_utf8_lossy(&buf[..fim_cab]);
    let mut linhas = cab_txt.split("\r\n");
    let Some(linha_req) = linhas.next() else {
        return;
    };
    let mut partes = linha_req.split_whitespace();
    let (Some(metodo), Some(alvo), Some(versao)) = (partes.next(), partes.next(), partes.next())
    else {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    if metodo.eq_ignore_ascii_case("CONNECT") {
        let Some((host_raw, porta_raw)) = alvo.rsplit_once(':') else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return;
        };
        let Ok(porta) = porta_raw.parse::<u16>() else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return;
        };
        if !normalizar_host_proxy(host_raw)
            .eq_ignore_ascii_case(normalizar_host_proxy(&destino.host))
            || porta != destino.porta
        {
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }

        let Ok(mut upstream) = conector.conectar(&destino, Duration::from_secs(30)).await else {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return;
        };
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        if !resto.is_empty() && upstream.write_all(&resto).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return;
    }

    // Proxy HTTP em texto claro (usado apenas em testes locais sobre http://).
    let Ok(parsed) = url::Url::parse(alvo) else {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };
    let host_ok = parsed.host_str().is_some_and(|h| {
        normalizar_host_proxy(h).eq_ignore_ascii_case(normalizar_host_proxy(&destino.host))
    });
    if parsed.scheme() != "http"
        || !host_ok
        || parsed.port_or_known_default() != Some(destino.porta)
    {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    let caminho = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_owned(),
    };
    let mut cab_fwd = format!("{metodo} {caminho} {versao}\r\n");
    for l in linhas {
        let baixa = l.to_ascii_lowercase();
        if baixa.starts_with("proxy-connection:") || baixa.starts_with("connection:") {
            continue;
        }
        if !l.is_empty() {
            cab_fwd.push_str(l);
            cab_fwd.push_str("\r\n");
        }
    }
    cab_fwd.push_str("Connection: close\r\n\r\n");

    let Ok(mut upstream) = conector.conectar(&destino, Duration::from_secs(30)).await else {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };
    if upstream.write_all(cab_fwd.as_bytes()).await.is_err() {
        return;
    }
    if !resto.is_empty() && upstream.write_all(&resto).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

#[derive(Clone, Copy)]
struct ProxyGit<'a> {
    url: &'a str,
    permitir_http_teste: bool,
}

async fn rodar_git_confinado(
    dir: &Path,
    args: &[&str],
    extra_http_header: Option<&str>,
    http_proxy: Option<ProxyGit<'_>>,
) -> Result<String, Recusa> {
    let mut flag_git_dir = std::ffi::OsString::from("--git-dir=");
    flag_git_dir.push(dir.join(".git"));
    let mut flag_work_tree = std::ffi::OsString::from("--work-tree=");
    flag_work_tree.push(dir);

    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "/bin/false")
        .env("SSH_ASKPASS", "/bin/false")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env(
            "GIT_ALLOW_PROTOCOL",
            match http_proxy {
                Some(p) if p.permitir_http_teste => "http:https",
                Some(_) => "https",
                None => "none",
            },
        );
    if let Some(pai) = dir.parent() {
        cmd.env("GIT_CEILING_DIRECTORIES", pai);
    }
    cmd.arg(flag_git_dir).arg(flag_work_tree).args([
        "--no-replace-objects",
        "--literal-pathspecs",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.pager=cat",
        "-c",
        "core.editor=/bin/false",
        "-c",
        "core.sshCommand=/bin/false",
        "-c",
        "core.attributesFile=/dev/null",
        "-c",
        "core.alternateRefsCommand=",
        "-c",
        "credential.helper=",
        "-c",
        "http.followRedirects=false",
        "-c",
        "http.cookieFile=",
        "-c",
        "http.sslVerify=true",
        "-c",
        "gpg.program=",
        "-c",
        "commit.gpgSign=false",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "diff.external=",
    ]);
    if let Some(proxy) = http_proxy {
        cmd.arg("-c").arg(format!("http.proxy={}", proxy.url));
    } else {
        cmd.args(["-c", "http.proxy="]);
    }
    if let Some(hdr) = extra_http_header {
        cmd.env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.extraHeader")
            .env("GIT_CONFIG_VALUE_0", hdr);
    }
    cmd.args(args);
    let out = cmd
        .output()
        .await
        .map_err(|e| Recusa::indisponivel(format!("falha ao executar git: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(Recusa::indisponivel(format!(
            "git falhou ({:?}): {}",
            out.status.code(),
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
