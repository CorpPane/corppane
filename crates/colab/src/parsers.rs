//! Parsers determinísticos da saída de `google-colab-cli==0.8.1` (`sessions`, `usage`, `whoami`),
//! classificador de erro CLI (`401`/`invalid_grant` -> `login_vencido`) e planejador puro de
//! reconciliação anti-órfão (distinguindo sessões do CorpPane vs. sessões externas manuais).

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::erro::CodigoErroColab;

/// Origem de uma sessão ativa reportada por `colab sessions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemSessaoRemota {
    /// Sessão criada/registrada por este CorpPane (`colab_execucoes`).
    Corppane,
    /// Sessão externa (ex.: notebook aberto manualmente no navegador pelo titular).
    Externa,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessaoRemotaColab {
    pub nome: String,
    pub endpoint: String,
    pub hardware: String,
    pub shape: String,
    pub variant: String,
    pub status: Option<String>,
    /// `true` quando o CLI imprimiu `[?]` (sem entrada no `StateStore` local).
    pub sem_estado_local: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InfoUsoColab {
    pub saldo_cu: Option<f64>,
    pub taxa_cu_hora: Option<f64>,
    pub sessoes_ativas: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoWhoamiColab {
    pub email: Option<String>,
    pub expira_em: Option<String>,
    pub escopos: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClasseErroCli {
    LoginVencido,
    LimiteSessoes,
    AceleradorIndisponivel,
    TimeoutOcioso,
    ExecucaoFalhou,
}

impl ClasseErroCli {
    pub const fn codigo_erro(self) -> CodigoErroColab {
        match self {
            Self::LoginVencido => CodigoErroColab::LoginVencido,
            Self::LimiteSessoes => CodigoErroColab::LimiteSessoes,
            Self::AceleradorIndisponivel => CodigoErroColab::AceleradorIndisponivel,
            Self::TimeoutOcioso => CodigoErroColab::TimeoutOcioso,
            Self::ExecucaoFalhou => CodigoErroColab::ExecucaoFalhou,
        }
    }
}

/// Parseia a saída de `colab sessions` (`colab_cli/commands/session.py:73-95`):
/// `[<name>] <endpoint> | Hardware: <X> | Shape: <Y> | Variant: <Z>[ | Status: <W>]`
pub fn parsear_sessions(stdout: &str) -> Vec<SessaoRemotaColab> {
    let mut out = Vec::new();
    for linha in stdout.lines() {
        let l = linha.trim();
        let Some(resto) = l.strip_prefix('[') else {
            continue;
        };
        let Some((nome_raw, apos_colchete)) = resto.split_once(']') else {
            continue;
        };
        let partes: Vec<&str> = apos_colchete.split('|').map(str::trim).collect();
        if partes.len() < 4 {
            continue;
        }
        let endpoint = partes[0];
        if endpoint.is_empty() || endpoint.chars().any(char::is_whitespace) {
            continue;
        }
        let mut hardware = String::new();
        let mut shape = String::new();
        let mut variant = String::new();
        let mut status = None;

        for p in &partes[1..] {
            if let Some(v) = p.strip_prefix("Hardware:") {
                hardware = v.trim().to_owned();
            } else if let Some(v) = p.strip_prefix("Shape:") {
                shape = v.trim().to_owned();
            } else if let Some(v) = p.strip_prefix("Variant:") {
                variant = v.trim().to_owned();
            } else if let Some(v) = p.strip_prefix("Status:") {
                let s = v.trim();
                if !s.is_empty() {
                    status = Some(s.to_owned());
                }
            }
        }
        if hardware.is_empty() || variant.is_empty() {
            continue;
        }
        let nome = nome_raw.trim().to_owned();
        let sem_estado_local = nome == "?";
        out.push(SessaoRemotaColab {
            nome,
            endpoint: endpoint.to_owned(),
            hardware,
            shape,
            variant,
            status,
            sem_estado_local,
        });
    }
    out
}

/// Parseia a saída de `colab usage` (`colab_cli/consumption.py:47-56`):
/// ```text
/// Current balance: 1000.00 compute units
/// Usage rate: 2.50/hr
/// Active assignments: 1
/// ```
pub fn parsear_usage(stdout: &str) -> InfoUsoColab {
    let mut saldo_cu = None;
    let mut taxa_cu_hora = None;
    let mut sessoes_ativas = None;

    for linha in stdout.lines() {
        let l = linha.trim();
        if let Some(v) = strip_prefix_ascii_ci(l, "Current balance:") {
            if let Some(num) = v.split_whitespace().next() {
                saldo_cu = num.parse::<f64>().ok();
            }
        } else if let Some(v) = strip_prefix_ascii_ci(l, "Usage rate:") {
            let num = v.trim().split('/').next().unwrap_or("").trim();
            taxa_cu_hora = num.parse::<f64>().ok();
        } else if let Some(v) = strip_prefix_ascii_ci(l, "Active assignments:")
            && let Some(num) = v.split_whitespace().next()
        {
            sessoes_ativas = num.parse::<u32>().ok();
        }
    }

    InfoUsoColab {
        saldo_cu,
        taxa_cu_hora,
        sessoes_ativas,
    }
}

/// Parseia a saída legível de `colab whoami` extraindo e-mail, expiração e escopos.
pub fn parsear_whoami(stdout: &str) -> InfoWhoamiColab {
    let mut email = None;
    let mut expira_em = None;
    let mut escopos = Vec::new();

    for linha in stdout.lines() {
        let l = linha.trim();
        if let Some(v) =
            strip_prefix_ascii_ci(l, "Email:").or_else(|| strip_prefix_ascii_ci(l, "Account:"))
        {
            let e = v.trim();
            if e.contains('@') {
                email = Some(e.to_ascii_lowercase());
            }
        } else if let Some(v) = strip_prefix_ascii_ci(l, "Expires in:")
            .or_else(|| strip_prefix_ascii_ci(l, "Expires:"))
            .or_else(|| strip_prefix_ascii_ci(l, "Expiry:"))
        {
            let ex = v.trim();
            if !ex.is_empty() {
                expira_em = Some(ex.to_owned());
            }
        } else if let Some(v) =
            strip_prefix_ascii_ci(l, "Scopes:").or_else(|| strip_prefix_ascii_ci(l, "Scope:"))
        {
            for item in v.split(|c: char| c.is_whitespace() || c == ',') {
                let s = item.trim();
                if !s.is_empty() {
                    escopos.push(s.to_owned());
                }
            }
        } else if (l.starts_with("- https://") || l.starts_with("https://www.googleapis.com/auth/"))
            && let Some(s) = l.trim_start_matches('-').split_whitespace().next()
        {
            escopos.push(s.to_owned());
        }
    }

    InfoWhoamiColab {
        email,
        expira_em,
        escopos,
    }
}

fn strip_prefix_ascii_ci<'a>(texto: &'a str, prefixo: &str) -> Option<&'a str> {
    let n = prefixo.len();
    if texto.len() >= n && texto.is_char_boundary(n) && texto[..n].eq_ignore_ascii_case(prefixo) {
        Some(&texto[n..])
    } else {
        None
    }
}

/// Classifica stderr/stdout combinado da CLI do Colab para erro estruturado.
pub fn classificar_erro_cli(texto_combinado: &str) -> ClasseErroCli {
    let low = texto_combinado.to_ascii_lowercase();
    if low.contains("invalid_grant")
        || low.contains("refresherror")
        || low.contains("token has been expired or revoked")
        || low.contains("no valid default credentials found")
        || low.contains("401 unauthorized")
        || low.contains("http 401")
    {
        return ClasseErroCli::LoginVencido;
    }
    if low.contains("toomanyassignmentserror")
        || low.contains("allocation refused (precondition failed)")
        || low.contains("too many active sessions")
    {
        return ClasseErroCli::LimiteSessoes;
    }
    if low.contains("backend rejected accelerator")
        || low.contains("may not have quota or entitlement")
        || low.contains("capacity for this runtime may be temporarily unavailable")
    {
        return ClasseErroCli::AceleradorIndisponivel;
    }
    if low.contains("timeout waiting for") && low.contains("no message from the kernel") {
        return ClasseErroCli::TimeoutOcioso;
    }
    ClasseErroCli::ExecucaoFalhou
}

/// Registro de sessão gerenciada pelo CorpPane (vindo de `colab_execucoes` + processos ativos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroSessaoGerenciada {
    pub execucao_id: String,
    pub sessao_colab: String,
    pub endpoint_remoto: String,
    pub iniciada_em_ms: i64,
    pub teto_total_s: u32,
    /// `true` apenas se o processo supervisor ainda está vivo neste nó.
    pub processo_local_vivo: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcaoReconciliacao {
    pub endpoint: String,
    pub nome: String,
    pub hardware: String,
    pub origem: OrigemSessaoRemota,
    pub execucao_id: Option<String>,
    pub motivo: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoReconciliacao {
    /// Sessões do CorpPane confirmadamente órfãs ou expiradas que DEVEM levar `colab stop -s <endpoint>`.
    pub encerrar_orfas: Vec<AcaoReconciliacao>,
    /// Sessões do CorpPane ainda vivas dentro do teto de tempo (não tocar).
    pub ativas_saudaveis: Vec<AcaoReconciliacao>,
    /// Sessões externas (ex.: abertas manualmente pelo titular no browser): preservadas automaticamente.
    pub externas_preservadas: Vec<AcaoReconciliacao>,
    /// `execucao_id`s registradas no banco cujo endpoint nem existe mais no servidor (marcar concluída/limpa).
    pub registros_ja_encerrados: Vec<String>,
}

/// Folga de 60 s após o `teto_total_s` antes de o reconciliador forçar o abate da órfã.
const FOLGA_RECONCILIACAO_MS: i64 = 60_000;

/// Cruza o retrato real de `colab sessions` com os registros gerenciados pelo CorpPane.
///
/// Regra de ouro: **nunca** encerra automaticamente sessões externas que não pertencem a
/// `colab_execucoes` (evita derrubar um notebook interativo do Leo no navegador).
pub fn planejar_reconciliacao_orfas(
    remotas: &[SessaoRemotaColab],
    registradas: &[RegistroSessaoGerenciada],
    agora_ms: i64,
) -> PlanoReconciliacao {
    let mut por_endpoint: HashMap<&str, &RegistroSessaoGerenciada> = HashMap::new();
    let mut por_nome: HashMap<&str, &RegistroSessaoGerenciada> = HashMap::new();
    for reg in registradas {
        if !reg.endpoint_remoto.is_empty() {
            por_endpoint.insert(reg.endpoint_remoto.as_str(), reg);
        }
        if !reg.sessao_colab.is_empty() {
            por_nome.insert(reg.sessao_colab.as_str(), reg);
        }
    }

    let mut plano = PlanoReconciliacao::default();
    let mut endpoints_vistos: HashSet<&str> = HashSet::new();
    // Registros casados com uma sessão remota (pelo endpoint ou, sem ele, pelo nome): já têm
    // destino no plano e não podem também sair como "já encerrados" (DeepSeek 1214 #33).
    let mut casados: HashSet<&str> = HashSet::new();

    for rem in remotas {
        endpoints_vistos.insert(rem.endpoint.as_str());
        let reg_opt = por_endpoint
            .get(rem.endpoint.as_str())
            .copied()
            .or_else(|| {
                (!rem.sem_estado_local)
                    .then(|| por_nome.get(rem.nome.as_str()).copied())
                    .flatten()
            });

        let Some(reg) = reg_opt else {
            plano.externas_preservadas.push(AcaoReconciliacao {
                endpoint: rem.endpoint.clone(),
                nome: rem.nome.clone(),
                hardware: rem.hardware.clone(),
                origem: OrigemSessaoRemota::Externa,
                execucao_id: None,
                motivo: "sessao_externa_nao_gerenciada".to_owned(),
            });
            continue;
        };

        casados.insert(reg.execucao_id.as_str());
        let limite_ms = reg
            .iniciada_em_ms
            .saturating_add(i64::from(reg.teto_total_s).saturating_mul(1_000))
            .saturating_add(FOLGA_RECONCILIACAO_MS);

        if !reg.processo_local_vivo {
            plano.encerrar_orfas.push(AcaoReconciliacao {
                endpoint: rem.endpoint.clone(),
                nome: rem.nome.clone(),
                hardware: rem.hardware.clone(),
                origem: OrigemSessaoRemota::Corppane,
                execucao_id: Some(reg.execucao_id.clone()),
                motivo: "processo_supervisor_encerrado".to_owned(),
            });
        } else if agora_ms > limite_ms {
            plano.encerrar_orfas.push(AcaoReconciliacao {
                endpoint: rem.endpoint.clone(),
                nome: rem.nome.clone(),
                hardware: rem.hardware.clone(),
                origem: OrigemSessaoRemota::Corppane,
                execucao_id: Some(reg.execucao_id.clone()),
                motivo: "teto_total_excedido".to_owned(),
            });
        } else {
            plano.ativas_saudaveis.push(AcaoReconciliacao {
                endpoint: rem.endpoint.clone(),
                nome: rem.nome.clone(),
                hardware: rem.hardware.clone(),
                origem: OrigemSessaoRemota::Corppane,
                execucao_id: Some(reg.execucao_id.clone()),
                motivo: "em_execucao_dentro_do_teto".to_owned(),
            });
        }
    }

    for reg in registradas {
        if casados.contains(reg.execucao_id.as_str()) {
            continue;
        }
        if !reg.endpoint_remoto.is_empty() {
            if !endpoints_vistos.contains(reg.endpoint_remoto.as_str()) {
                plano.registros_ja_encerrados.push(reg.execucao_id.clone());
            }
        } else if !reg.processo_local_vivo {
            let limite_ms = reg
                .iniciada_em_ms
                .saturating_add(i64::from(reg.teto_total_s).saturating_mul(1_000))
                .saturating_add(FOLGA_RECONCILIACAO_MS);
            if remotas.is_empty() || agora_ms > limite_ms {
                plano.registros_ja_encerrados.push(reg.execucao_id.clone());
            }
        }
    }

    plano
}
