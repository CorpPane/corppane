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
//!
//! A poda de eventos não segura a escrita de `eventos.db` enquanto procura o que apagar: os
//! candidatos são lidos fora de transação de escrita e saem em lotes curtos, com folga entre
//! eles ([`crate::banco::Banco::descartar_eventos`]). O registro de auditoria e o dreno do
//! outbox gravam no mesmo arquivo e não podem esperar a passada inteira.

use std::collections::HashSet;

use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::banco::{self, CODIGOS};
use crate::canal::Codigo;
use crate::{Srv, util};

const DIA: u64 = 86_400;
/// Inatividade mínima (24 h) para que uma sessão em estado `dormindo` (sem permissão pendente)
/// também possa ter seus eventos de volume podados por idade ou para respeitar `teto_eventos_bytes`.
const INATIVIDADE_DORMINDO_PODA_S: i64 = 86_400;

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

/// Nomes dos eventos de volume (S-38). Tudo o mais é tratado como estado e fica.
pub const NOMES_DE_VOLUME: [&str; 4] = ["mensagem.pedaco", "ferramenta", "plano", "uso"];

/// Eventos de volume (S-38): os de [`NOMES_DE_VOLUME`].
pub fn de_volume(nome: &str) -> bool {
    NOMES_DE_VOLUME.contains(&nome)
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
        let credenciais =
            banco::limpar_credenciais_tx(tx, agora.saturating_sub(segredos_s))?;
        let chaves = banco::limpar_idempotencia_tx(tx, idem_corte)?;
        Ok((codigos, credenciais, chaves))
    })?;
    // C-17: sessões de navegador vencidas ou revogadas, 24 h depois.
    let sessoes_web = srv
        .banco
        .transacao(move |tx| crate::sessao_web::limpar_tx(tx, agora))?;
    // Sessões que podem perder eventos de volume: fechadas e sem permissão pendente,
    // além de sessões `dormindo` inativas há > 24 h (sem permissão pendente). Consulta direta
    // sem carregar `dados_json` completo de `servico_sessoes` / `servico_permissoes`.
    let pool_n = srv.banco.pool_nucleo().clone();
    let corte_dormindo = agora.saturating_sub(INATIVIDADE_DORMINDO_PODA_S);
    let (fechadas, dormindo_antigas): (Vec<String>, Vec<String>) = srv.banco.executar_async(
        move || async move {
            let pend_rows: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT sessao_id FROM servico_permissoes \
                  WHERE json_extract(dados_json, '$.pendente') = 1",
            )
            .fetch_all(&pool_n)
            .await
            .map_err(|e| format!("retencao: ler permissoes pendentes: {e}"))?;
            let pendentes: HashSet<String> = pend_rows.into_iter().collect();

            let ses_rows = sqlx::query(
                "SELECT sessao_id, estado, atualizado_em FROM servico_sessoes \
                  WHERE estado IN ('fechada', 'dormindo')",
            )
            .fetch_all(&pool_n)
            .await
            .map_err(|e| format!("retencao: ler sessoes: {e}"))?;

            let mut fechadas = Vec::new();
            let mut dormindo_antigas = Vec::new();
            for row in ses_rows {
                let sid: String = row.try_get("sessao_id").unwrap_or_default();
                if sid.is_empty() || pendentes.contains(&sid) {
                    continue;
                }
                let estado: String = row.try_get("estado").unwrap_or_default();
                let atu: i64 = row.try_get("atualizado_em").unwrap_or(0);
                if estado == "fechada" {
                    fechadas.push(sid);
                } else if estado == "dormindo" && atu > 0 && atu <= corte_dormindo {
                    dormindo_antigas.push(sid);
                }
            }
            Ok::<_, String>((fechadas, dormindo_antigas))
        },
    )?;

    let mut elegiveis_idade = fechadas.clone();
    elegiveis_idade.extend(dormindo_antigas.iter().cloned());
    let (por_idade, _) = srv.banco.descartar_eventos(
        &elegiveis_idade,
        &NOMES_DE_VOLUME,
        Some(agora.saturating_sub(s(r.volume_s))),
    )?;
    // Teto: primeiro as fechadas (da mais antiga para a mais nova); se ainda passar do teto,
    // poda também o volume das `dormindo` inativas há > 24 h (da mais antiga para a mais nova).
    let mut por_teto = 0u64;
    let mut tamanho = srv.banco.bytes_de_eventos()?;
    if tamanho > r.teto_eventos_bytes {
        for grupo in [&fechadas, &dormindo_antigas] {
            if tamanho <= r.teto_eventos_bytes {
                break;
            }
            let mut ordem: Vec<(u64, String)> = grupo
                .iter()
                .map(|f| Ok((srv.banco.ultimo_evento_da_sessao(f)?, f.clone())))
                .collect::<Result<_, String>>()?;
            ordem.sort();
            for (_, f) in ordem {
                if tamanho <= r.teto_eventos_bytes {
                    break;
                }
                let (n, b) = srv.banco.descartar_eventos(&[f], &NOMES_DE_VOLUME, None)?;
                por_teto += n;
                tamanho = tamanho.saturating_sub(b);
            }
        }
    }
    // Poda segura de dedup mantendo o último `seq` por `(no_id, epoca)`.
    let eventos_dedup = srv.banco.limpar_eventos_dedup(idem_corte)?;
    let relatorio = json!({"codigos": codigos, "credenciais": credenciais, "idempotencia": chaves, "sessoes_web": sessoes_web,
        "eventos_dedup": eventos_dedup, "eventos_por_idade": por_idade, "eventos_por_teto": por_teto, "bytes_de_eventos": tamanho});
    let mut a = relatorio.clone();
    a["tipo"] = json!("limpeza");
    srv.banco.auditar(a);
    util::devolver_memoria_sistema();
    Ok(relatorio)
}
