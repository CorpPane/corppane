#![forbid(unsafe_code)]

//! Máquina de estados para fechamento seguro das credenciais do Desktop legado (`M4`:
//! `CM-37.4`, `D-19`, `R1-DSK-08`, `P14-5`, `TD-10`).
//!
//! Invariantes bloqueantes:
//! - O app Desktop novo **nunca** leva credencial de administrador nem revoga tokens legados.
//! - Exige **confirmação explícita do usuário** antes de remover qualquer arquivo.
//! - Executa sonda contra a API para **todos** os tokens legados encontrados, exigindo `401` ou `403`
//!   em 100% deles; se **qualquer** token responder `2xx` (ou não comprovar `401`/`403` por falha),
//!   aborta imediatamente sem apagar nada e avisa que falta a revogação administrativa do plano de virada.
//! - Só após confirmação + 100% `401`/`403` remove SQLite legado (`-wal`/`-shm` inclusos) e
//!   `.dados-orquestrador`, com verificação pós-remoção e alerta explícito sobre cópia em nuvem (OneDrive).

use std::fmt;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use nucleo_subir::c4::SegredoTexto;
use serde::{Deserialize, Serialize};

use crate::desktop_core::ErroDesktop;

/// Token legado encontrado nos artefatos antigos do PC (`Debug` redigido).
#[derive(Clone)]
pub struct TokenLegadoEncontrado {
    pub rotulo: String,
    pub origem: String,
    pub valor: SegredoTexto,
}

impl fmt::Debug for TokenLegadoEncontrado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenLegadoEncontrado")
            .field("rotulo", &self.rotulo)
            .field("origem", &self.origem)
            .field("valor", &"[REDACTED]")
            .finish()
    }
}

/// Artefatos legados detectados na estação (`CM-37.4`, `D-19`).
#[derive(Debug, Clone, Default)]
pub struct ArtefatosLegadoM4 {
    pub sqlite_legado: Option<PathBuf>,
    pub dados_orquestrador: Option<PathBuf>,
    pub tokens_legados: Vec<TokenLegadoEncontrado>,
}

impl ArtefatosLegadoM4 {
    pub fn possui_artefatos(&self) -> bool {
        self.sqlite_legado.is_some()
            || self.dados_orquestrador.is_some()
            || !self.tokens_legados.is_empty()
    }
}

/// Alerta obrigatório sobre sincronização em nuvem (OneDrive e similares, `CM-37.4(c)`, `D-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertaNuvemM4 {
    pub caminho_em_pasta_nuvem: bool,
    pub provedor_detectado: Option<String>,
    pub caminhos_sincronizados: Vec<String>,
    pub mensagem: String,
}

/// Detecta se algum artefato legado reside sob pasta sincronizada com nuvem (OneDrive, Dropbox, etc.)
/// e sempre emite a orientação normativa de `CM-37.4(c)`.
pub fn detectar_alerta_nuvem(artefatos: &ArtefatosLegadoM4) -> AlertaNuvemM4 {
    let mut provedor: Option<String> = None;
    let mut caminhos = Vec::new();

    for caminho in artefatos
        .sqlite_legado
        .iter()
        .chain(artefatos.dados_orquestrador.iter())
    {
        let texto = caminho.to_string_lossy();
        let lower = texto.to_ascii_lowercase();
        let det = if lower.contains("onedrive") {
            Some("OneDrive")
        } else if lower.contains("dropbox") {
            Some("Dropbox")
        } else if lower.contains("google drive") || lower.contains("googledrive") {
            Some("Google Drive")
        } else if lower.contains("icloud") {
            Some("iCloud")
        } else {
            None
        };

        if let Some(p) = det {
            if provedor.is_none() {
                provedor = Some(p.to_string());
            }
            caminhos.push(texto.into_owned());
        }
    }

    let em_nuvem = !caminhos.is_empty();
    let mensagem = if let Some(ref p) = provedor {
        format!(
            "Artefatos legados detectados em pasta sincronizada com {p}. Apagar no disco local não remove cópias nem histórico de versões na nuvem; a proteção efetiva depende da revogação administrativa prévia no plano de virada."
        )
    } else {
        "Apagar arquivos no disco local não remove eventuais cópias nem histórico de versões em pastas sincronizadas com nuvem (como OneDrive); registre no plano de virada e mantenha os tokens legados revogados no servidor."
            .to_string()
    };

    AlertaNuvemM4 {
        caminho_em_pasta_nuvem: em_nuvem,
        provedor_detectado: provedor,
        caminhos_sincronizados: caminhos,
        mensagem,
    }
}

/// Resposta da sonda HTTP contra a API para verificar se um token legado foi revogado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaSondaToken {
    pub status_http: u16,
    pub detalhe: Option<String>,
}

/// Relatório individual de cada token legado sondado (zero valor de token exposto).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioSondaToken {
    pub rotulo: String,
    pub origem: String,
    pub status_http: Option<u16>,
    pub revogado_confirmado: bool,
    pub detalhe: String,
}

/// Porta injetável de sonda contra a API para conferir `401`/`403` em tokens legados (`CM-37.4`).
pub trait SondaTokenLegado: Send + Sync {
    fn sondar_token<'a>(
        &'a self,
        rotulo: &'a str,
        token: &'a SegredoTexto,
    ) -> Pin<Box<dyn Future<Output = Result<RespostaSondaToken, ErroDesktop>> + Send + 'a>>;
}

/// Estados da máquina de fechamento legado `M4` (`CM-37.4`, `D-19`, `R1-DSK-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoFechamentoM4 {
    NadaDetectado,
    AguardandoConfirmacaoUsuario {
        qtd_tokens: usize,
        tem_sqlite_legado: bool,
        tem_dados_orquestrador: bool,
        alerta_nuvem: AlertaNuvemM4,
    },
    BloqueadoTokensAtivos {
        tokens_pendentes: Vec<RelatorioSondaToken>,
        alerta_nuvem: AlertaNuvemM4,
        aviso: String,
    },
    /// Artefatos legados existem em disco, mas nenhum token legado foi extraído para sondagem
    /// `401`/`403` (`CM-37.4`). Exige confirmação explícita da varredura antes de apagar.
    BloqueadoSemTokensIdentificados {
        tem_sqlite_legado: bool,
        tem_dados_orquestrador: bool,
        alerta_nuvem: AlertaNuvemM4,
        aviso: String,
    },
    ConcluidoLimpo {
        removidos: Vec<String>,
        sondas: Vec<RelatorioSondaToken>,
        verificacao_pos_remocao_ok: bool,
        alerta_nuvem: AlertaNuvemM4,
    },
}

/// Máquina de estados para o rito `M4` de conferência de revogação e remoção de artefatos legados.
#[derive(Debug)]
pub struct MaquinaFechamentoM4 {
    artefatos: ArtefatosLegadoM4,
    estado: EstadoFechamentoM4,
    alerta_nuvem: AlertaNuvemM4,
}

impl MaquinaFechamentoM4 {
    pub fn detectar(artefatos: ArtefatosLegadoM4) -> Self {
        let alerta_nuvem = detectar_alerta_nuvem(&artefatos);
        let estado = if !artefatos.possui_artefatos() {
            EstadoFechamentoM4::NadaDetectado
        } else {
            EstadoFechamentoM4::AguardandoConfirmacaoUsuario {
                qtd_tokens: artefatos.tokens_legados.len(),
                tem_sqlite_legado: artefatos.sqlite_legado.is_some(),
                tem_dados_orquestrador: artefatos.dados_orquestrador.is_some(),
                alerta_nuvem: alerta_nuvem.clone(),
            }
        };
        Self {
            artefatos,
            estado,
            alerta_nuvem,
        }
    }

    pub fn estado(&self) -> &EstadoFechamentoM4 {
        &self.estado
    }

    pub fn alerta_nuvem(&self) -> &AlertaNuvemM4 {
        &self.alerta_nuvem
    }

    /// Executa a sondagem e a remoção segura dos artefatos legados.
    ///
    /// - Requer `confirmado_pelo_usuario == true` (retorna `403` sem tocar no disco se `false`).
    /// - Sonda **todos** os tokens legados; se **qualquer** um retornar status `!= 401 && != 403`
    ///   (por exemplo `200`/`204` ainda ativo, ou erro de rede/5xx que impede comprovar revogação),
    ///   aborta **antes** de apagar qualquer arquivo e transita para `BloqueadoTokensAtivos`.
    /// - Se 100% dos tokens retornarem `401`/`403`, apaga o SQLite legado (mais `-wal`/`-shm`) e
    ///   `.dados-orquestrador` (sem seguir symlinks), e confirma a remoção em disco.
    pub async fn executar_com_confirmacao<S: SondaTokenLegado>(
        &mut self,
        confirmado_pelo_usuario: bool,
        sonda: &S,
    ) -> Result<&EstadoFechamentoM4, ErroDesktop> {
        if matches!(self.estado, EstadoFechamentoM4::NadaDetectado) {
            return Ok(&self.estado);
        }

        if !confirmado_pelo_usuario {
            return Err(ErroDesktop::proibido(
                "m4.confirmacao_usuario_obrigatoria",
                "A remoção de artefatos legados exige confirmação explícita do usuário.",
            )
            .com_regra("CM-37.4/D-19/R1-DSK-08"));
        }

        // Fail-closed: quando existem arquivos legados em disco mas nenhum token foi extraído
        // para comprovar 401/403, bloqueia sem apagar nada até confirmação explícita da varredura.
        if self.artefatos.tokens_legados.is_empty()
            && (self.artefatos.sqlite_legado.is_some()
                || self.artefatos.dados_orquestrador.is_some())
        {
            self.estado = EstadoFechamentoM4::BloqueadoSemTokensIdentificados {
                tem_sqlite_legado: self.artefatos.sqlite_legado.is_some(),
                tem_dados_orquestrador: self.artefatos.dados_orquestrador.is_some(),
                alerta_nuvem: self.alerta_nuvem.clone(),
                aviso: "Artefatos legados encontrados sem nenhum token identificado para sondagem 401/403. Nenhum arquivo foi apagado; confirme explicitamente a varredura manual/revogação administrativa antes de prosseguir."
                    .to_string(),
            };
            return Ok(&self.estado);
        }

        let mut todas_sondas = Vec::with_capacity(self.artefatos.tokens_legados.len());
        let mut pendentes = Vec::new();

        for tok in &self.artefatos.tokens_legados {
            match sonda.sondar_token(&tok.rotulo, &tok.valor).await {
                Ok(resp) => {
                    let revogado = matches!(resp.status_http, 401 | 403);
                    let rel = RelatorioSondaToken {
                        rotulo: tok.rotulo.clone(),
                        origem: tok.origem.clone(),
                        status_http: Some(resp.status_http),
                        revogado_confirmado: revogado,
                        detalhe: resp.detalhe.unwrap_or_else(|| {
                            if revogado {
                                format!("Revogação confirmada (HTTP {}).", resp.status_http)
                            } else {
                                format!(
                                    "Token legado ainda aceito ou não comprovadamente revogado (HTTP {}).",
                                    resp.status_http
                                )
                            }
                        }),
                    };
                    if !revogado {
                        pendentes.push(rel.clone());
                    }
                    todas_sondas.push(rel);
                }
                Err(erro) => {
                    let rel = RelatorioSondaToken {
                        rotulo: tok.rotulo.clone(),
                        origem: tok.origem.clone(),
                        status_http: None,
                        revogado_confirmado: false,
                        detalhe: format!(
                            "Falha ao sondar revogação (fail-closed): {}",
                            erro.mensagem
                        ),
                    };
                    pendentes.push(rel.clone());
                    todas_sondas.push(rel);
                }
            }
        }

        if !pendentes.is_empty() {
            self.estado = EstadoFechamentoM4::BloqueadoTokensAtivos {
                tokens_pendentes: pendentes,
                alerta_nuvem: self.alerta_nuvem.clone(),
                aviso: "Um ou mais tokens legados não devolveram 401/403. Nenhum arquivo foi apagado; conclua a revogação administrativa no plano de virada e tente novamente."
                    .to_string(),
            };
            return Ok(&self.estado);
        }

        self.remover_artefatos_e_concluir(todas_sondas)
    }

    /// Segundo passo explícito para o estado [`EstadoFechamentoM4::BloqueadoSemTokensIdentificados`]:
    /// só apaga os artefatos legados após confirmação dupla explícita (do usuário **e** da varredura
    /// de que não havia tokens legados ativos), recusando com `403`/`409` em qualquer outro caso.
    pub fn confirmar_remocao_apos_varredura_sem_tokens(
        &mut self,
        confirmado_pelo_usuario: bool,
        confirmada_varredura_sem_tokens: bool,
    ) -> Result<&EstadoFechamentoM4, ErroDesktop> {
        if !matches!(
            self.estado,
            EstadoFechamentoM4::BloqueadoSemTokensIdentificados { .. }
        ) {
            return Err(ErroDesktop::conflito(
                "m4.estado_incompativel",
                "Confirmação de varredura sem tokens só é permitida a partir do estado BloqueadoSemTokensIdentificados.",
            )
            .com_regra("CM-37.4/D-19/R1-DSK-08"));
        }

        if !confirmado_pelo_usuario || !confirmada_varredura_sem_tokens {
            return Err(ErroDesktop::proibido(
                "m4.confirmacao_varredura_obrigatoria",
                "A remoção sem sondagem exige confirmação explícita do usuário e da varredura de tokens legados.",
            )
            .com_regra("CM-37.4/D-19/R1-DSK-08"));
        }

        self.remover_artefatos_e_concluir(Vec::new())
    }

    fn remover_artefatos_e_concluir(
        &mut self,
        todas_sondas: Vec<RelatorioSondaToken>,
    ) -> Result<&EstadoFechamentoM4, ErroDesktop> {
        let mut removidos = Vec::new();
        if let Some(ref sqlite) = self.artefatos.sqlite_legado {
            remover_artefato_sem_seguir_symlink(sqlite, &mut removidos)?;
            for sufixo in ["-wal", "-shm"] {
                let aux = PathBuf::from(format!("{}{sufixo}", sqlite.to_string_lossy()));
                if fs::symlink_metadata(&aux).is_ok() {
                    remover_artefato_sem_seguir_symlink(&aux, &mut removidos)?;
                }
            }
        }

        if let Some(ref dados) = self.artefatos.dados_orquestrador {
            remover_artefato_sem_seguir_symlink(dados, &mut removidos)?;
        }

        let sqlite_limpo = self
            .artefatos
            .sqlite_legado
            .as_ref()
            .is_none_or(|p| fs::symlink_metadata(p).is_err());
        let dados_limpo = self
            .artefatos
            .dados_orquestrador
            .as_ref()
            .is_none_or(|p| fs::symlink_metadata(p).is_err());
        let verificacao_pos_remocao_ok = sqlite_limpo && dados_limpo;

        if !verificacao_pos_remocao_ok {
            return Err(ErroDesktop::erro_interno(
                "m4.verificacao_pos_remocao_falhou",
                "Artefatos legados ainda presentes em disco após tentativa de remoção.",
            )
            .com_regra("CM-37.4/D-19"));
        }

        self.estado = EstadoFechamentoM4::ConcluidoLimpo {
            removidos,
            sondas: todas_sondas,
            verificacao_pos_remocao_ok,
            alerta_nuvem: self.alerta_nuvem.clone(),
        };

        Ok(&self.estado)
    }
}

fn remover_artefato_sem_seguir_symlink(
    caminho: &Path,
    removidos: &mut Vec<String>,
) -> Result<(), ErroDesktop> {
    let meta = match fs::symlink_metadata(caminho) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(ErroDesktop::erro_interno(
                "m4.inspecao_falhou",
                format!(
                    "Falha ao inspecionar artefato legado {}: {e}",
                    caminho.display()
                ),
            )
            .com_regra("CM-37.4"));
        }
    };

    if meta.file_type().is_symlink() {
        return Err(ErroDesktop::proibido(
            "m4.symlink_proibido",
            "Artefato legado aponta para symlink; remoção recusada por segurança.",
        )
        .com_regra("CM-37.4"));
    }

    if meta.is_dir() {
        fs::remove_dir_all(caminho).map_err(|e| {
            ErroDesktop::erro_interno(
                "m4.remover_dir_falhou",
                format!("Falha ao remover pasta legada {}: {e}", caminho.display()),
            )
            .com_regra("CM-37.4")
        })?;
    } else {
        fs::remove_file(caminho).map_err(|e| {
            ErroDesktop::erro_interno(
                "m4.remover_arquivo_falhou",
                format!("Falha ao remover arquivo legado {}: {e}", caminho.display()),
            )
            .com_regra("CM-37.4")
        })?;
    }

    removidos.push(caminho.to_string_lossy().into_owned());
    Ok(())
}
