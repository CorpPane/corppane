//! Ponte MCP e telemetria HTTP do `nucleo-shell-rapido` no servidor do CorpPane.
//!
//! A raiz de cada chamada sai da sessão MCP: a área da conversa que chamou (a da mãe, para
//! subchat antigo sem área; a área da casa, quando vazia), autorizada para quem chamou como
//! qualquer outra leitura da área (área arquivada, fora da lista ou só de administrador é
//! recusada). A escrita só vale se o papel dela na área escreve. Nunca há raiz de outra área,
//! nem raiz que contenha a pasta de dados do serviço.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nucleo_fundacao::Recusa;
use nucleo_mcp::mcp::{ContextoChamadaMcp, FutMcp, PortaFerramentaMcp};
use nucleo_shell_rapido::ServicoShellRapido;
use serde_json::Value;
use sqlx::SqlitePool;

use crate::areas::ServicoAreas;
use crate::autenticacao::Ator;
use crate::config::{Papel, TipoAtor};

/// Implementação concreta de `PortaFerramentaMcp` ligando as 3 ferramentas
/// (`shell_executar`, `shell_lote`, `shell_sessao`) ao `ServicoShellRapido`.
pub struct PortaShellRapidoMcp {
    pub servico: Arc<ServicoShellRapido>,
    pub nucleo: SqlitePool,
    pub areas: Arc<ServicoAreas>,
    pub area_casa: String,
    /// Pastas que a raiz de uma sessão não pode conter nem ficar dentro.
    pub pastas_proibidas: PastasProibidasShell,
}

/// Onde a raiz de uma sessão do shell rápido não pode estar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PastasProibidasShell {
    /// A raiz não pode ser nenhuma destas nem pasta acima delas (dados do serviço, pasta do
    /// agente, estado do shell, a pasta que guarda os bancos).
    pub nao_conter: Vec<PathBuf>,
    /// A raiz também não pode ficar **dentro** destas (dados do serviço, pasta do agente,
    /// pasta dos bancos)...
    pub nao_dentro: Vec<PathBuf>,
    /// ...a menos que fique dentro de uma destas (a raiz das áreas padrão, que mora na pasta
    /// de dados).
    pub excecoes_dentro: Vec<PathBuf>,
}

/// Raiz autorizada de uma chamada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaizSessaoShell {
    pub area_id: String,
    pub caminho: PathBuf,
    pub pode_escrever: bool,
}

const MSG_SEM_ACESSO: &str = "O shell rápido não tem acesso à área desta conversa.";

impl PortaShellRapidoMcp {
    /// Área da conversa (da pessoa que chamou) e checagem de alcance; erro fecha.
    pub async fn raiz_da_sessao(
        &self,
        ctx: &ContextoChamadaMcp,
    ) -> Result<RaizSessaoShell, Recusa> {
        // Mesmo e-mail que o servidor MCP usa para a posse da conversa (`validar_posse`).
        let email = ctx.email.trim().to_ascii_lowercase();
        if email.is_empty() || ctx.conversa_id <= 0 {
            return Err(Recusa::nao_autenticado(
                "Titular ou conversa da chamada ausente.",
            ));
        }
        let area: Option<String> = sqlx::query_scalar::<_, String>(
            "SELECT COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') \
               FROM conversas c LEFT JOIN conversas mae ON mae.id = c.mae_id \
              WHERE c.id = ?1 AND c.email = ?2",
        )
        .bind(ctx.conversa_id)
        .bind(&email)
        .fetch_optional(&self.nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("shell rápido: ler área da conversa: {e}")))?;
        let Some(area) = area else {
            return Err(Recusa::nao_encontrado(
                "Conversa MCP não encontrada ou sem permissão.",
            ));
        };
        let area_id = if area.trim().is_empty() {
            self.area_casa.clone()
        } else {
            area.trim().to_owned()
        };

        let ator = Ator {
            pessoa: email.clone(),
            nome: email,
            papel: Papel::Usuario,
            tipo_ator: TipoAtor::Servico,
            escopos: Vec::new(),
        };
        let (registro, _papel) = self
            .areas
            .autorizar_ativa(&ator, &area_id, false)
            .await
            .map_err(|_| Recusa::proibido(MSG_SEM_ACESSO))?;
        let pode_escrever = self
            .areas
            .autorizar_ativa(&ator, &area_id, true)
            .await
            .is_ok();

        let caminho = std::fs::canonicalize(&registro.caminho)
            .map_err(|_| Recusa::proibido("A pasta da área desta conversa não existe."))?;
        if !raiz_aceitavel(&caminho, &self.pastas_proibidas) {
            return Err(Recusa::proibido(MSG_SEM_ACESSO));
        }
        Ok(RaizSessaoShell {
            area_id: registro.id,
            caminho,
            pode_escrever,
        })
    }
}

/// A raiz não pode ser `/`, nem conter (ser a própria ou pasta acima de) nenhuma pasta
/// proibida, nem ficar dentro da pasta de dados, da pasta do agente ou da pasta dos bancos.
/// A única exceção é a raiz das áreas padrão (`<dados>/areas`), que mora na pasta de dados e
/// não contém nada do serviço.
pub fn raiz_aceitavel(raiz: &Path, proibidas: &PastasProibidasShell) -> bool {
    if !raiz.is_absolute() || raiz.parent().is_none() {
        return false;
    }
    if proibidas.nao_conter.iter().any(|p| p.starts_with(raiz)) {
        return false;
    }
    let dentro_de_proibida = proibidas.nao_dentro.iter().any(|p| raiz.starts_with(p));
    let dentro_de_excecao = proibidas
        .excecoes_dentro
        .iter()
        .any(|e| raiz.starts_with(e) && raiz != e.as_path());
    !dentro_de_proibida || dentro_de_excecao
}

impl PortaFerramentaMcp for PortaShellRapidoMcp {
    fn chamar<'a>(
        &'a self,
        nome_canonico: &'a str,
        ctx: &'a ContextoChamadaMcp,
        args: Value,
    ) -> FutMcp<'a, Result<String, Recusa>> {
        let servico = Arc::clone(&self.servico);
        let titular = format!(
            "{}:{}",
            ctx.email.trim().to_ascii_lowercase(),
            ctx.conversa_id
        );
        Box::pin(async move {
            let raiz = self.raiz_da_sessao(ctx).await?;
            servico
                .despachar_mcp(
                    nome_canonico,
                    &titular,
                    &raiz.caminho,
                    raiz.pode_escrever,
                    args,
                )
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proibidas() -> PastasProibidasShell {
        let dados = PathBuf::from("/srv/nucleo/dados/nucleo-n2");
        PastasProibidasShell {
            nao_conter: vec![
                dados.clone(),
                dados.join("shell-rapido"),
                PathBuf::from("/srv/nucleo/agente"),
                PathBuf::from("/srv/nucleo/dados"),
            ],
            nao_dentro: vec![
                dados.clone(),
                PathBuf::from("/srv/nucleo/agente"),
                PathBuf::from("/srv/nucleo/dados/bancos"),
            ],
            excecoes_dentro: vec![dados.join("areas")],
        }
    }

    #[test]
    fn raiz_que_contem_dados_e_recusada() {
        let p = proibidas();
        assert!(!raiz_aceitavel(Path::new("/"), &p));
        assert!(!raiz_aceitavel(Path::new("/srv"), &p));
        assert!(!raiz_aceitavel(Path::new("/srv/nucleo/dados"), &p));
        assert!(!raiz_aceitavel(
            Path::new("/srv/nucleo/dados/nucleo-n2"),
            &p
        ));
        assert!(raiz_aceitavel(Path::new("/srv/areas/trabalho"), &p));
        assert!(!raiz_aceitavel(Path::new("relativa"), &p));
    }

    /// Ajuste do parecer: raiz **dentro** de pasta proibida também é recusada; só a raiz das
    /// áreas padrão, dentro dos dados, passa.
    #[test]
    fn raiz_dentro_de_pasta_proibida_e_recusada() {
        let p = proibidas();
        for dentro in [
            "/srv/nucleo/dados/nucleo-n2/shell-rapido/spill",
            "/srv/nucleo/dados/nucleo-n2/qualquer",
            "/srv/nucleo/dados/bancos",
            "/srv/nucleo/dados/bancos/x",
            "/srv/nucleo/agente/projeto",
            // A própria raiz das áreas não é área.
            "/srv/nucleo/dados/nucleo-n2/areas",
        ] {
            assert!(!raiz_aceitavel(Path::new(dentro), &p), "{dentro}");
        }
        assert!(raiz_aceitavel(
            Path::new("/srv/nucleo/dados/nucleo-n2/areas/trabalho"),
            &p
        ));
    }
}
