//! Retenção e limpeza (S-38), com padrões configuráveis:
//!
//! - eventos de estado (`sessao.*`, `turno.*`, `permissao.*`, `limite`,
//!   `conta.estado`, `troca`, `fila.mudou`, `aviso`, `lacuna`, `erro`),
//!   metadados de sessão e auditoria **não** são apagados por esta rotina:
//!   ficam pelo menos os 365 dias pedidos, e a auditoria é só acréscimo
//!   (P-40);
//! - eventos de volume (`mensagem.pedaco`, `ferramenta`, `plano`, `uso`) de
//!   sessões `fechada`, sem permissão pendente, depois de 90 dias; e, se o
//!   que está guardado passar do teto (4 GiB), os de volume da sessão
//!   fechada mais antiga, em bloco, até caber. Nunca de sessão aberta nem
//!   com permissão pendente;
//! - códigos de pareamento vencidos ou usados e credenciais de ferramentas
//!   vencidas ou revogadas: 24 horas depois;
//! - chaves de idempotência: 7 dias.
//!
//! Roda a cada `intervalo_s` e pela rota de administrador
//! `POST /v1/admin/limpeza`.

use std::collections::HashSet;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::banco::{self, CODIGOS, CREDENCIAIS, PERMISSOES, SESSOES};
use crate::canal::Codigo;
use crate::ferramentas::Credencial;
use crate::{Srv, util};

const DIA: u64 = 86_400;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Retencao {
    /// Eventos de volume de sessões fechadas (90 dias).
    pub volume_s: u64,
    /// Teto do que está guardado em `eventos.db` (4 GiB).
    pub teto_eventos_bytes: u64,
    /// Códigos de pareamento e credenciais de ferramentas (24 horas).
    pub segredos_s: u64,
    /// Chaves de idempotência (7 dias).
    pub idempotencia_s: u64,
    /// De quanto em quanto tempo a limpeza roda (1 hora).
    pub intervalo_s: u64,
}

impl Default for Retencao {
    fn default() -> Self {
        Retencao {
            volume_s: 90 * DIA,
            teto_eventos_bytes: 4 * 1024 * 1024 * 1024,
            segredos_s: DIA,
            idempotencia_s: 7 * DIA,
            intervalo_s: 3600,
        }
    }
}

/// Eventos de volume (S-38). Tudo o mais é tratado como estado e fica.
pub fn de_volume(nome: &str) -> bool {
    matches!(nome, "mensagem.pedaco" | "ferramenta" | "plano" | "uso")
}

fn s(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Uma passada da limpeza. Devolve as contagens (vai à auditoria).
pub fn limpar(srv: &Srv) -> Result<Value, String> {
    let r = &srv.cfg.retencao;
    let agora = util::agora_unix();
    // Códigos, credenciais e idempotência, numa transação do banco de estado.
    let segredos_s = s(r.segredos_s);
    let idem_corte = agora.saturating_sub(s(r.idempotencia_s));
    let (codigos, credenciais, chaves) = srv.banco.transacao(move |tx| {
        let mut codigos = 0u64;
        for (k, c) in banco::listar_tx::<Codigo>(tx, CODIGOS)? {
            if c.expira_unix.saturating_add(segredos_s) < agora {
                banco::remover(tx, CODIGOS, &k)?;
                codigos += 1;
            }
        }
        let mut credenciais = 0u64;
        for (k, c) in banco::listar_tx::<Credencial>(tx, CREDENCIAIS)? {
            let fim = match c.revogada_unix {
                Some(rv) => rv.min(c.expira_unix),
                None => c.expira_unix,
            };
            if fim.saturating_add(segredos_s) < agora {
                banco::remover(tx, CREDENCIAIS, &k)?;
                credenciais += 1;
            }
        }
        let chaves = banco::limpar_idempotencia_tx(tx, idem_corte)?;
        Ok((codigos, credenciais, chaves))
    })?;
    // C-17: sessões de navegador vencidas ou revogadas, 24 h depois.
    let sessoes_web = srv
        .banco
        .transacao(move |tx| crate::sessao_web::limpar_tx(tx, agora))?;
    // Sessões que podem perder eventos de volume: fechadas e sem permissão
    // pendente.
    let pendentes: HashSet<String> = srv
        .banco
        .listar::<Value>(PERMISSOES)?
        .into_iter()
        .filter(|(_, p)| p["pendente"] == true)
        .filter_map(|(_, p)| p["sessao"].as_str().map(str::to_owned))
        .collect();
    let fechadas: Vec<String> = srv
        .banco
        .listar::<Value>(SESSOES)?
        .into_iter()
        .filter(|(k, v)| v["estado"] == "fechada" && !pendentes.contains(k))
        .map(|(k, _)| k)
        .collect();
    let (por_idade, _) = srv.banco.descartar_eventos(
        &fechadas,
        de_volume,
        Some(agora.saturating_sub(s(r.volume_s))),
    )?;
    // Teto: da fechada mais antiga para a mais nova, em bloco.
    let mut por_teto = 0u64;
    let mut tamanho = srv.banco.bytes_de_eventos()?;
    if tamanho > r.teto_eventos_bytes {
        let mut ordem: Vec<(u64, String)> = fechadas
            .iter()
            .map(|f| Ok((srv.banco.ultimo_evento_da_sessao(f)?, f.clone())))
            .collect::<Result<_, String>>()?;
        ordem.sort();
        for (_, f) in ordem {
            if tamanho <= r.teto_eventos_bytes {
                break;
            }
            let (n, b) = srv.banco.descartar_eventos(&[f], de_volume, None)?;
            por_teto += n;
            tamanho = tamanho.saturating_sub(b);
        }
    }
    // Poda segura de dedup mantendo o último `seq` por `(no_id, epoca)`.
    let eventos_dedup = srv.banco.limpar_eventos_dedup(idem_corte)?;
    let relatorio = json!({"codigos": codigos, "credenciais": credenciais, "idempotencia": chaves, "sessoes_web": sessoes_web,
        "eventos_dedup": eventos_dedup, "eventos_por_idade": por_idade, "eventos_por_teto": por_teto, "bytes_de_eventos": tamanho});
    let mut a = relatorio.clone();
    a["tipo"] = json!("limpeza");
    srv.banco.auditar(a);
    Ok(relatorio)
}
