//! Orquestração pura de troca atômica de versão, drenagem graciosa (`ADM-07`), sonda profunda
//! em `<= 30 s` (`3` sondas verdes consecutivas com PID estável) e rollback automático com
//! restauração de snapshot `VACUUM INTO` + `diario-a5`, quarentena e recuo transacional (`C8-12`..`C8-14`, `TC8-21`, `TC8-22`).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};

use super::antidowngrade::{
    EstadoHistoricoAtualizacao, RegistroAuditoriaExt, RegistroSondaSaude, RepositorioAtualizacaoP11,
};

pub const JANELA_SONDA_SAUDE_MS: i64 = 30_000;
pub const SONDAS_VERDES_CONSECUTIVAS_MIN: usize = 3;
pub const MAX_TENTATIVAS_SONDA: usize = 60;
pub const PRAZO_DRENAGEM_PADRAO_S: i64 = 21_600;
pub const PRAZO_DRENAGEM_MIN_H: i64 = 1;
pub const PRAZO_DRENAGEM_MAX_H: i64 = 24;
pub const JANELA_AVISO_DRENAGEM_S: i64 = 900;
pub const MAX_LEN_PASSO_ID: usize = 128;
const MAX_ERRO_SANITIZADO_BYTES: usize = 380;

/// Valida identificador estável de passo pós-atualização (`passo_id`).
pub fn validar_passo_id(passo_id: &str) -> Result<(), Recusa> {
    if passo_id.is_empty()
        || passo_id.len() > MAX_LEN_PASSO_ID
        || passo_id.trim() != passo_id
        || !super::detectar_sinais_m73(passo_id).is_empty()
        || !passo_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(Recusa::entrada_invalida(
            "atualizacao.passo_id_invalido: passo_id deve usar 1..=128 caracteres [A-Za-z0-9._:-]",
        ));
    }
    Ok(())
}

/// Contexto imutável entregue a cada passo idempotente pós-atualização.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextoPassoPosAtualizacao<'a> {
    pub versao_origem: &'a str,
    pub versao_alvo: &'a str,
}

/// Passo idempotente de endurecimento ou ajuste aplicado após a troca de versão
/// (para garantir que endurecimentos cheguem a instalações já existentes).
pub trait PassoPosAtualizacao: Send + Sync {
    /// Identificador único e estável do passo (chave de idempotência).
    fn passo_id(&self) -> &str;

    /// Indica se o passo se aplica à transição `versao_origem -> versao_alvo`.
    fn aplicavel(&self, _ctx: &ContextoPassoPosAtualizacao<'_>) -> bool {
        true
    }

    /// Executa a ação do passo pós-atualização.
    fn executar(&self, ctx: &ContextoPassoPosAtualizacao<'_>) -> Result<(), Recusa>;
}

/// Adaptador de callback (`Fn`) que implementa [`PassoPosAtualizacao`].
pub struct PassoCallbackPosAtualizacao<F> {
    passo_id: String,
    acao: F,
}

impl<F> PassoCallbackPosAtualizacao<F>
where
    F: Fn(&ContextoPassoPosAtualizacao<'_>) -> Result<(), Recusa> + Send + Sync,
{
    pub fn novo(passo_id: impl Into<String>, acao: F) -> Self {
        Self {
            passo_id: passo_id.into(),
            acao,
        }
    }
}

impl<F> PassoPosAtualizacao for PassoCallbackPosAtualizacao<F>
where
    F: Fn(&ContextoPassoPosAtualizacao<'_>) -> Result<(), Recusa> + Send + Sync,
{
    fn passo_id(&self) -> &str {
        &self.passo_id
    }

    fn executar(&self, ctx: &ContextoPassoPosAtualizacao<'_>) -> Result<(), Recusa> {
        (self.acao)(ctx)
    }
}

/// Registro idempotente dos `passo_id` já aplicados nesta instalação.
///
/// Implementado em memória ([`RegistroPassosEmMemoria`]) para testes e uso efêmero;
/// a persistência durável em SQLite (`instalacao_passos_aplicados`) implementa este
/// mesmo contrato.
pub trait RegistroPassosPosAtualizacao: Send + Sync {
    /// Informa se `passo_id` já foi aplicado com sucesso nesta instalação.
    fn ja_aplicado(&self, passo_id: &str) -> Result<bool, Recusa>;

    /// Registra `passo_id` como aplicado na transição `versao_origem -> versao_alvo`.
    fn registrar_aplicado(
        &self,
        passo_id: &str,
        versao_origem: &str,
        versao_alvo: &str,
    ) -> Result<(), Recusa>;

    /// Desfaz registros provisórios da rodada quando um passo posterior falha.
    /// Em backends SQLite, a restauração do snapshot pré-atualização já reverte a tabela.
    fn reverter_passos(&self, _passos_aplicados: &[String]) -> Result<(), Recusa> {
        Ok(())
    }
}

impl<T: RegistroPassosPosAtualizacao> RegistroPassosPosAtualizacao for Arc<T> {
    fn ja_aplicado(&self, passo_id: &str) -> Result<bool, Recusa> {
        (**self).ja_aplicado(passo_id)
    }

    fn registrar_aplicado(
        &self,
        passo_id: &str,
        versao_origem: &str,
        versao_alvo: &str,
    ) -> Result<(), Recusa> {
        (**self).registrar_aplicado(passo_id, versao_origem, versao_alvo)
    }

    fn reverter_passos(&self, passos_aplicados: &[String]) -> Result<(), Recusa> {
        (**self).reverter_passos(passos_aplicados)
    }
}

/// Registro thread-safe em memória de passos pós-atualização aplicados (para testes/falso).
#[derive(Debug, Default)]
pub struct RegistroPassosEmMemoria {
    aplicados: Mutex<BTreeSet<String>>,
}

impl RegistroPassosEmMemoria {
    pub fn novo() -> Self {
        Self::default()
    }

    pub fn com_aplicados(ids: impl IntoIterator<Item = String>) -> Self {
        Self {
            aplicados: Mutex::new(ids.into_iter().collect()),
        }
    }

    pub fn contem(&self, passo_id: &str) -> Result<bool, Recusa> {
        let guarda = self.aplicados.lock().map_err(|_| {
            Recusa::erro_interno("atualizacao.registro_passos_envenenado: trava indisponível")
        })?;
        Ok(guarda.contains(passo_id))
    }

    pub fn listar_aplicados(&self) -> Result<Vec<String>, Recusa> {
        let guarda = self.aplicados.lock().map_err(|_| {
            Recusa::erro_interno("atualizacao.registro_passos_envenenado: trava indisponível")
        })?;
        Ok(guarda.iter().cloned().collect())
    }
}

impl RegistroPassosPosAtualizacao for RegistroPassosEmMemoria {
    fn ja_aplicado(&self, passo_id: &str) -> Result<bool, Recusa> {
        self.contem(passo_id)
    }

    fn registrar_aplicado(
        &self,
        passo_id: &str,
        _versao_origem: &str,
        _versao_alvo: &str,
    ) -> Result<(), Recusa> {
        let mut guarda = self.aplicados.lock().map_err(|_| {
            Recusa::erro_interno("atualizacao.registro_passos_envenenado: trava indisponível")
        })?;
        guarda.insert(passo_id.to_owned());
        Ok(())
    }

    fn reverter_passos(&self, passos_aplicados: &[String]) -> Result<(), Recusa> {
        let mut guarda = self.aplicados.lock().map_err(|_| {
            Recusa::erro_interno("atualizacao.registro_passos_envenenado: trava indisponível")
        })?;
        for id in passos_aplicados {
            guarda.remove(id);
        }
        Ok(())
    }
}

/// Resumo auditável da execução dos passos pós-atualização.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoPassosPosAtualizacao {
    /// Identificadores efetivamente executados nesta transição.
    pub aplicados: Vec<String>,
    /// Identificadores pulados por já constarem no registro (idempotência).
    pub pulados_idempotentes: Vec<String>,
}

/// Executor puro e idempotente de passos pós-atualização injetável em [`SistemaTroca`].
pub struct ExecutorPassosPosAtualizacao<R: RegistroPassosPosAtualizacao> {
    registro: R,
    passos: Vec<Box<dyn PassoPosAtualizacao>>,
}

impl<R: RegistroPassosPosAtualizacao> ExecutorPassosPosAtualizacao<R> {
    pub fn novo(registro: R) -> Self {
        Self {
            registro,
            passos: Vec::new(),
        }
    }

    pub fn com_passo(mut self, passo: impl PassoPosAtualizacao + 'static) -> Self {
        self.passos.push(Box::new(passo));
        self
    }

    pub fn com_callback<F>(self, passo_id: impl Into<String>, acao: F) -> Self
    where
        F: Fn(&ContextoPassoPosAtualizacao<'_>) -> Result<(), Recusa> + Send + Sync + 'static,
    {
        self.com_passo(PassoCallbackPosAtualizacao::novo(passo_id, acao))
    }

    pub fn registro(&self) -> &R {
        &self.registro
    }

    /// Executa em ordem cada passo aplicável ainda não registrado. Em caso de falha,
    /// chama `reverter_passos` sobre os passos aplicados nesta rodada e devolve erro.
    pub fn executar(
        &self,
        versao_origem: &str,
        versao_alvo: &str,
    ) -> Result<ResumoPassosPosAtualizacao, Recusa> {
        let ctx = ContextoPassoPosAtualizacao {
            versao_origem,
            versao_alvo,
        };
        let mut resumo = ResumoPassosPosAtualizacao::default();

        for passo in &self.passos {
            let id = passo.passo_id();
            if let Err(err) = validar_passo_id(id) {
                let _ = self.registro.reverter_passos(&resumo.aplicados);
                return Err(err);
            }
            if !passo.aplicavel(&ctx) {
                continue;
            }
            match self.registro.ja_aplicado(id) {
                Ok(true) => {
                    resumo.pulados_idempotentes.push(id.to_owned());
                    continue;
                }
                Ok(false) => {}
                Err(err) => {
                    let _ = self.registro.reverter_passos(&resumo.aplicados);
                    return Err(err);
                }
            }
            if let Err(err) = passo.executar(&ctx) {
                let _ = self.registro.reverter_passos(&resumo.aplicados);
                return Err(Recusa::erro_interno(format!(
                    "atualizacao.passo_pos_falhou ({id}): {err}"
                )));
            }
            if let Err(err) = self
                .registro
                .registrar_aplicado(id, versao_origem, versao_alvo)
            {
                let _ = self.registro.reverter_passos(&resumo.aplicados);
                return Err(err);
            }
            resumo.aplicados.push(id.to_owned());
        }

        Ok(resumo)
    }
}

fn sanitizar_erro_para_banco(texto: &str, max_bytes: usize) -> String {
    let mut limpo = String::with_capacity(texto.len().min(max_bytes));
    for ch in texto.chars() {
        let c = if ch.is_control() { ' ' } else { ch };
        if limpo.len() + c.len_utf8() > max_bytes {
            break;
        }
        limpo.push(c);
    }
    limpo.trim().to_owned()
}

/// Resposta observada de uma sonda profunda em `GET /saude` (`C8-14.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaSondaSaude {
    pub decorrido_ms: i64,
    pub processo_ativo: bool,
    pub pid: Option<u32>,
    pub http_status: Option<i64>,
    pub ok: bool,
    pub versao: String,
    pub versao_seq: i64,
    pub sqlite_ok: bool,
    pub motor_canal_ok: bool,
    pub erro_sanitizado: String,
    pub em_s: i64,
}

/// Trait puro de operações de filesystem/processo/snapshot na troca atômica (`D1-A`).
pub trait SistemaTroca: Send + Sync {
    /// Cria snapshot pré-atualização obrigatório (`VACUUM INTO` + `integrity_check` + `diario-a5`).
    /// Se falhar, a atualização DEVE abortar antes de trocar qualquer binário (`C8-13.1`).
    fn criar_snapshot_pre_atualizacao(
        &self,
        versao_origem: &str,
        versao_alvo: &str,
    ) -> Result<String, Recusa>;

    /// Substitui atomicamente o ponteiro `atual -> releases/<versao_destino>` (`rename(2)`) e reinicia o `servico`.
    fn trocar_ponteiro_atomico_e_reiniciar(&self, versao_destino: &str) -> Result<(), Recusa>;

    /// Restaura snapshot `pre_atualizacao` (`VACUUM INTO`) e reaplica `diario-a5-seguranca.jsonl` em falha SQLite (`C8-14.4.2`).
    fn restaurar_snapshot_e_diario_a5(&self, backup_pre_id: &str) -> Result<(), Recusa>;

    /// Emite aviso crítico via pipeline `orq-aviso` (`CADERNO-6 C6-16`).
    fn emitir_aviso_critico(&self, titulo: &str, detalhe: &str);

    /// Executa passos idempotentes pós-atualização (`versao_origem -> versao_alvo`) após a
    /// validação de saúde da versão alvo e antes da promoção final.
    ///
    /// Se qualquer passo falhar, o fluxo de troca dispara rollback automático completo
    /// (restauração de snapshot pré-atualização, reversão do ponteiro atômico e quarentena).
    /// Implementação padrão é no-op para sistemas sem passos registrados.
    fn executar_passos_pos_atualizacao(
        &self,
        _versao_origem: &str,
        _versao_alvo: &str,
    ) -> Result<ResumoPassosPosAtualizacao, Recusa> {
        Ok(ResumoPassosPosAtualizacao::default())
    }
}

/// Trait puro de sonda profunda pós-troca (`GET /saude` + unidade ativa/PID).
pub trait SondaSaude: Send + Sync {
    fn sondar(&self, tentativa_num: usize, versao_esperada: &str) -> RespostaSondaSaude;
}

/// Parâmetros da execução da troca de versão com rollback automático `<= 30 s`.
#[derive(Debug, Clone)]
pub struct ParametrosTroca {
    pub atualizacao_id: String,
    pub versao_origem: String,
    pub versao_seq_origem: i64,
    pub versao_alvo: String,
    pub versao_seq_alvo: i64,
    /// Versão mais antiga que `versao_origem` ainda retida em `releases/` (se houver),
    /// usada no recuo transacional para manter o `CHECK` de `atualizacao_estado` (`C8-14.4.4`).
    pub proxima_versao_anterior_em_disco: Option<(String, i64)>,
    pub ator: String,
    pub agora_s: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MotivoFalhaTroca {
    CrashPartida,
    SaudeFalhou30s,
    MigracaoFalhou,
}

impl MotivoFalhaTroca {
    const fn codigo_quarentena(self) -> &'static str {
        match self {
            Self::CrashPartida => "crash_partida",
            Self::SaudeFalhou30s => "saude_falhou_30s",
            Self::MigracaoFalhou => "migracao_falhou",
        }
    }
}

/// Resultado estruturado do ciclo completo de troca + sonda + rollback (`C8-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesfechoTroca {
    pub promovida: bool,
    pub versao_ativa_final: String,
    pub versao_seq_ativa_final: i64,
    pub sondas_executadas: usize,
    pub sondas_verdes_consecutivas: usize,
    pub tempo_total_ms: i64,
    pub backup_pre_id: String,
    pub snapshot_restaurado: bool,
    pub versao_quarentenada: Option<String>,
    pub motivo_quarentena: Option<String>,
    pub aviso_orq_emitido: bool,
    #[serde(default)]
    pub passos_pos_aplicados: Vec<String>,
    #[serde(default)]
    pub passos_pos_pulados: Vec<String>,
}

impl DesfechoTroca {
    /// Converte um rollback automático concluído no erro HTTP `503 atualizacao.saude_falhou_revertida` (`C8-11`).
    pub fn exigir_promocao_ou_503(&self) -> Result<(), Recusa> {
        if self.promovida {
            Ok(())
        } else {
            Err(Recusa::indisponivel(format!(
                "atualizacao.saude_falhou_revertida: restaurada {} ({})",
                self.versao_ativa_final,
                self.motivo_quarentena
                    .as_deref()
                    .unwrap_or("saude_falhou_30s")
            )))
        }
    }
}

/// Executa o ciclo completo de troca atômica com snapshot obrigatório, sonda profunda `<= 30 s`
/// (`3` verdes consecutivas + PID estável + HTTP `200` + SQLite ok + canal do motor pronto)
/// e rollback automático com quarentena e preservação de `maior_versao_seq_vista` (`C8-13`, `C8-14`, `TC8-21`, `TC8-22`).
pub async fn executar_troca_com_sonda_e_rollback(
    repo: &RepositorioAtualizacaoP11,
    params: &ParametrosTroca,
    sistema: &dyn SistemaTroca,
    sonda: &dyn SondaSaude,
) -> Result<DesfechoTroca, Recusa> {
    // 1. Snapshot pré-atualização obrigatório (`C8-13.1`): falha aborta sem reiniciar nada.
    let backup_pre_id =
        match sistema.criar_snapshot_pre_atualizacao(&params.versao_origem, &params.versao_alvo) {
            Ok(id) => id,
            Err(err) => {
                let _ = repo
                    .avancar_historico_atualizacao(
                        &params.atualizacao_id,
                        EstadoHistoricoAtualizacao::Falhou,
                        0,
                        Some(0),
                        "snapshot pre_atualizacao falhou; troca abortada",
                        Some(params.agora_s),
                    )
                    .await;
                return Err(err);
            }
        };

    // 2. Troca atômica e reinício do `servico` (sincronizando `atualizacao_estado.estado_ciclo`, `#16`).
    repo.avancar_historico_atualizacao(
        &params.atualizacao_id,
        EstadoHistoricoAtualizacao::Aplicando,
        0,
        None,
        "",
        None,
    )
    .await?;
    repo.atualizar_estado_ciclo("aplicando", params.agora_s)
        .await?;

    if let Err(err) = sistema.trocar_ponteiro_atomico_e_reiniciar(&params.versao_alvo) {
        let _ = repo
            .avancar_historico_atualizacao(
                &params.atualizacao_id,
                EstadoHistoricoAtualizacao::Falhou,
                0,
                Some(0),
                "falha na troca atomica do ponteiro atual",
                Some(params.agora_s),
            )
            .await;
        let _ = repo.atualizar_estado_ciclo("estavel", params.agora_s).await;
        return Err(err);
    }

    repo.avancar_historico_atualizacao(
        &params.atualizacao_id,
        EstadoHistoricoAtualizacao::ValidandoSaude,
        0,
        None,
        "",
        None,
    )
    .await?;
    repo.atualizar_estado_ciclo("validando_saude", params.agora_s)
        .await?;

    // 3. Janela de sonda profunda <= 30 s exigindo 3 sondas verdes consecutivas com PID estável.
    let mut pid_estavel: Option<u32> = None;
    let mut consecutivas: usize = 0;
    let mut executadas: usize = 0;
    let mut ultimo_decorrido_ms: i64 = 0;
    let mut motivo_falha: Option<MotivoFalhaTroca> = None;
    let mut ultimo_erro_sanitizado = String::new();

    for tentativa in 1..=MAX_TENTATIVAS_SONDA {
        let r = sonda.sondar(tentativa, &params.versao_alvo);
        executadas = tentativa;
        ultimo_decorrido_ms = r.decorrido_ms.max(0);

        let pid_trocou = match (pid_estavel, r.pid) {
            (None, Some(p)) if r.processo_ativo => {
                pid_estavel = Some(p);
                false
            }
            (Some(ant), Some(atual)) => ant != atual,
            _ => !r.processo_ativo,
        };

        let dentro_janela = r.decorrido_ms >= 0 && r.decorrido_ms <= JANELA_SONDA_SAUDE_MS;
        let http_ok = r.http_status == Some(200)
            && r.ok
            && r.versao == params.versao_alvo
            && r.versao_seq == params.versao_seq_alvo;
        let saudavel = dentro_janela
            && r.processo_ativo
            && !pid_trocou
            && r.pid.is_some()
            && http_ok
            && r.sqlite_ok
            && r.motor_canal_ok;

        let erro_reg = if saudavel {
            String::new()
        } else if !r.erro_sanitizado.is_empty() {
            r.erro_sanitizado.clone()
        } else if !r.sqlite_ok {
            "integridade SQLite reprovada na sonda pos-troca".to_owned()
        } else if !r.processo_ativo || pid_trocou {
            "processo instavel ou reiniciou durante a janela de saude".to_owned()
        } else if !dentro_janela {
            "janela de 30 s excedida sem estabilizacao".to_owned()
        } else {
            "sonda HTTP /saude ou canal_motor nao saudavel".to_owned()
        };

        repo.registrar_sonda_saude(&RegistroSondaSaude {
            atualizacao_id: params.atualizacao_id.clone(),
            versao_alvo: params.versao_alvo.clone(),
            tentativa_num: tentativa as i64,
            decorrido_ms: ultimo_decorrido_ms,
            http_status: r.http_status,
            sqlite_ok: r.sqlite_ok,
            motor_canal_ok: r.motor_canal_ok,
            saudavel,
            erro_sanitizado: erro_reg.clone(),
            em: r.em_s,
        })
        .await?;

        if saudavel {
            consecutivas += 1;
            if consecutivas >= SONDAS_VERDES_CONSECUTIVAS_MIN {
                break;
            }
            continue;
        }

        consecutivas = 0;
        ultimo_erro_sanitizado = erro_reg;

        // Falha de integridade SQLite ou crash/restart loop disparam rollback imediato.
        if !r.sqlite_ok {
            motivo_falha = Some(MotivoFalhaTroca::MigracaoFalhou);
            break;
        }
        if !r.processo_ativo || pid_trocou {
            motivo_falha = Some(MotivoFalhaTroca::CrashPartida);
            break;
        }
        if r.decorrido_ms >= JANELA_SONDA_SAUDE_MS {
            motivo_falha = Some(MotivoFalhaTroca::SaudeFalhou30s);
            break;
        }
    }

    // 4. Gancho idempotente pós-atualização + desfecho verde (`C8-14.3`).
    // Se qualquer passo pós-atualização falhar, cai no rollback completo (restaura snapshot,
    // reverte ponteiro atômico, coloca versão alvo em quarentena e emite aviso crítico).
    if consecutivas >= SONDAS_VERDES_CONSECUTIVAS_MIN && motivo_falha.is_none() {
        match sistema.executar_passos_pos_atualizacao(&params.versao_origem, &params.versao_alvo) {
            Ok(resumo_passos) => {
                repo.promover_estado_concluido_atomico(
                    &params.atualizacao_id,
                    &params.versao_alvo,
                    params.versao_seq_alvo,
                    consecutivas as i64,
                    ultimo_decorrido_ms,
                    params.agora_s,
                )
                .await?;

                repo.registrar_auditoria_ext(&RegistroAuditoriaExt {
                    subsistema: "atualizacao".to_owned(),
                    acao: "troca_promovida".to_owned(),
                    ator: params.ator.clone(),
                    alvo: params.versao_alvo.clone(),
                    resultado: "ok".to_owned(),
                    detalhe: format!(
                        "promovida {} (seq {}) em {} ms com {} sondas verdes (passos_pos: {} aplicados, {} pulados)",
                        params.versao_alvo,
                        params.versao_seq_alvo,
                        ultimo_decorrido_ms,
                        consecutivas,
                        resumo_passos.aplicados.len(),
                        resumo_passos.pulados_idempotentes.len()
                    ),
                    em: params.agora_s,
                })
                .await?;

                return Ok(DesfechoTroca {
                    promovida: true,
                    versao_ativa_final: params.versao_alvo.clone(),
                    versao_seq_ativa_final: params.versao_seq_alvo,
                    sondas_executadas: executadas,
                    sondas_verdes_consecutivas: consecutivas,
                    tempo_total_ms: ultimo_decorrido_ms,
                    backup_pre_id,
                    snapshot_restaurado: false,
                    versao_quarentenada: None,
                    motivo_quarentena: None,
                    aviso_orq_emitido: false,
                    passos_pos_aplicados: resumo_passos.aplicados,
                    passos_pos_pulados: resumo_passos.pulados_idempotentes,
                });
            }
            Err(err) => {
                motivo_falha = Some(MotivoFalhaTroca::MigracaoFalhou);
                ultimo_erro_sanitizado = sanitizar_erro_para_banco(
                    &format!("passos pos-atualizacao falharam: {err}"),
                    MAX_ERRO_SANITIZADO_BYTES,
                );
            }
        }
    }

    // 5. Desfecho vermelho -> Rollback automático <= 30 s (`C8-14.4`, `#7`).
    let motivo = motivo_falha.unwrap_or(MotivoFalhaTroca::SaudeFalhou30s);
    let mut snapshot_restaurado = false;

    if motivo == MotivoFalhaTroca::MigracaoFalhou {
        if let Err(err) = sistema.restaurar_snapshot_e_diario_a5(&backup_pre_id) {
            tratar_falha_catastrofica_rollback(
                repo,
                params,
                sistema,
                motivo,
                ultimo_decorrido_ms,
                "falha ao restaurar snapshot pre_atualizacao e diario-a5 durante rollback",
            )
            .await;
            return Err(err);
        }
        snapshot_restaurado = true;
    }

    if let Err(err) = sistema.trocar_ponteiro_atomico_e_reiniciar(&params.versao_origem) {
        tratar_falha_catastrofica_rollback(
            repo,
            params,
            sistema,
            motivo,
            ultimo_decorrido_ms,
            "falha ao restaurar ponteiro atomico da versao anterior durante rollback",
        )
        .await;
        return Err(err);
    }

    // Valida integralmente saúde da versão restaurada (`processo_ativo`, HTTP `200`, `versao`,
    // `versao_seq == versao_seq_origem`, `sqlite_ok`, `motor_canal_ok` — `C8-14.4.3`, `#7`).
    let sonda_volta = sonda.sondar(executadas + 1, &params.versao_origem);
    if !sonda_volta.processo_ativo
        || sonda_volta.http_status != Some(200)
        || !sonda_volta.ok
        || sonda_volta.versao != params.versao_origem
        || sonda_volta.versao_seq != params.versao_seq_origem
        || !sonda_volta.sqlite_ok
        || !sonda_volta.motor_canal_ok
    {
        tratar_falha_catastrofica_rollback(
            repo,
            params,
            sistema,
            motivo,
            ultimo_decorrido_ms,
            "versao anterior nao respondeu saudavel apos reversao automatica",
        )
        .await;
        return Err(Recusa::erro_interno(
            "atualizacao.rollback_falhou_saude: versão anterior não respondeu saudável após reversão",
        ));
    }

    let prox_ant = params
        .proxima_versao_anterior_em_disco
        .as_ref()
        .map(|(v, s)| (v.as_str(), *s));
    let erro_final = if ultimo_erro_sanitizado.is_empty() {
        format!("rollback automatico: {}", motivo.codigo_quarentena())
    } else {
        ultimo_erro_sanitizado
    };

    repo.aplicar_recuo_estado_atomico(
        &params.atualizacao_id,
        &params.versao_origem,
        params.versao_seq_origem,
        prox_ant,
        Some((
            &params.versao_alvo,
            params.versao_seq_alvo,
            motivo.codigo_quarentena(),
            &erro_final,
        )),
        EstadoHistoricoAtualizacao::RevertidaAuto,
        Some(ultimo_decorrido_ms),
        &erro_final,
        params.agora_s,
    )
    .await?;

    repo.registrar_auditoria_ext(&RegistroAuditoriaExt {
        subsistema: "rollback_30s".to_owned(),
        acao: "reversao_automatica".to_owned(),
        ator: params.ator.clone(),
        alvo: params.versao_alvo.clone(),
        resultado: "revertido".to_owned(),
        detalhe: format!(
            "revertida {} -> {} motivo={} snapshot_restaurado={}",
            params.versao_alvo,
            params.versao_origem,
            motivo.codigo_quarentena(),
            snapshot_restaurado
        ),
        em: params.agora_s,
    })
    .await?;

    repo.registrar_evento_registro(
        &params.ator,
        "orq-aviso",
        "atualizacao.revertida",
        &params.versao_alvo,
        &format!(
            "versao {} colocada em quarentena ({}); restaurada {}",
            params.versao_alvo,
            motivo.codigo_quarentena(),
            params.versao_origem
        ),
        params.agora_s,
    )
    .await?;

    sistema.emitir_aviso_critico(
        "Atualização revertida automaticamente",
        &format!(
            "Versão {} falhou na validação de saúde ({}) e foi colocada em quarentena; serviço restaurado em {}.",
            params.versao_alvo,
            motivo.codigo_quarentena(),
            params.versao_origem
        ),
    );

    Ok(DesfechoTroca {
        promovida: false,
        versao_ativa_final: params.versao_origem.clone(),
        versao_seq_ativa_final: params.versao_seq_origem,
        sondas_executadas: executadas,
        sondas_verdes_consecutivas: 0,
        tempo_total_ms: ultimo_decorrido_ms,
        backup_pre_id,
        snapshot_restaurado,
        versao_quarentenada: Some(params.versao_alvo.clone()),
        motivo_quarentena: Some(motivo.codigo_quarentena().to_owned()),
        aviso_orq_emitido: true,
        passos_pos_aplicados: Vec::new(),
        passos_pos_pulados: Vec::new(),
    })
}

/// Garante fechamento de `atualizacao_historico = 'falhou'` (liberando `idx_atu_hist_unica_ativa`),
/// quarentena de `versao_alvo`, `estado_ciclo = 'erro_quarentena'`, auditoria e `orq-aviso` em
/// falha de restauração/reversão/sonda de volta (`#7`).
async fn tratar_falha_catastrofica_rollback(
    repo: &RepositorioAtualizacaoP11,
    params: &ParametrosTroca,
    sistema: &dyn SistemaTroca,
    motivo: MotivoFalhaTroca,
    tempo_ms: i64,
    erro_sanitizado: &str,
) {
    let _ = repo
        .avancar_historico_atualizacao(
            &params.atualizacao_id,
            EstadoHistoricoAtualizacao::Falhou,
            0,
            Some(tempo_ms),
            erro_sanitizado,
            Some(params.agora_s),
        )
        .await;
    let _ = repo
        .colocar_em_quarentena(
            &params.versao_alvo,
            params.versao_seq_alvo,
            motivo.codigo_quarentena(),
            erro_sanitizado,
            params.agora_s,
        )
        .await;
    let _ = repo
        .atualizar_estado_ciclo("erro_quarentena", params.agora_s)
        .await;
    let _ = repo
        .registrar_auditoria_ext(&RegistroAuditoriaExt {
            subsistema: "rollback_30s".to_owned(),
            acao: "rollback_falhou".to_owned(),
            ator: params.ator.clone(),
            alvo: params.versao_alvo.clone(),
            resultado: "erro".to_owned(),
            detalhe: erro_sanitizado.to_owned(),
            em: params.agora_s,
        })
        .await;
    let _ = repo
        .registrar_evento_registro(
            &params.ator,
            "orq-aviso",
            "atualizacao.rollback_falhou",
            &params.versao_alvo,
            erro_sanitizado,
            params.agora_s,
        )
        .await;
    sistema.emitir_aviso_critico(
        "Falha crítica no rollback automático",
        &format!(
            "Versão {} posta em quarentena ({}): {}. Intervenção administrativa necessária.",
            params.versao_alvo,
            motivo.codigo_quarentena(),
            erro_sanitizado
        ),
    );
}

/// Decisão de continuidade/drenagem graciosa para `motor`/`executor` (`C8-13.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisaoDrenagemComponente {
    /// Sem turnos, terminais ou scripts ativos: pode reiniciar imediatamente no binário novo.
    ReiniciarAgora,
    /// Há trabalho ativo e prazo ainda distante: manter no binário anterior sem interromper.
    AguardarDrenagem,
    /// Faltam `<= 15 min` para o vencimento do teto de drenagem com trabalho ainda ativo: avisar via `orq-aviso`.
    AvisarPreVencimento,
    /// Teto de drenagem vencido: executar troca agendada.
    ForcarNoVencimento,
}

/// Avalia se um componente (`motor`/`executor`) deve aguardar drenagem, avisar ou reiniciar (`C8-13.4`).
pub fn avaliar_drenagem_componente(
    turnos_ativos: i64,
    terminais_abertos: i64,
    scripts_ativos: i64,
    prazo_drenagem_em: i64,
    agora_s: i64,
) -> DecisaoDrenagemComponente {
    let trabalho_ativo = turnos_ativos.max(0) + terminais_abertos.max(0) + scripts_ativos.max(0);
    if trabalho_ativo == 0 {
        return DecisaoDrenagemComponente::ReiniciarAgora;
    }
    if agora_s >= prazo_drenagem_em {
        return DecisaoDrenagemComponente::ForcarNoVencimento;
    }
    if prazo_drenagem_em.saturating_sub(agora_s) <= JANELA_AVISO_DRENAGEM_S {
        return DecisaoDrenagemComponente::AvisarPreVencimento;
    }
    DecisaoDrenagemComponente::AguardarDrenagem
}

/// Valida o parâmetro opcional `drenar_max_h` (`1..=24` horas, padrão `6 h` = `21_600 s`).
pub fn calcular_prazo_drenagem_s(agora_s: i64, drenar_max_h: Option<i64>) -> Result<i64, Recusa> {
    let horas = drenar_max_h.unwrap_or(6);
    if !(PRAZO_DRENAGEM_MIN_H..=PRAZO_DRENAGEM_MAX_H).contains(&horas) {
        return Err(Recusa::entrada_invalida(
            "atualizacao.prazo_drenagem_invalido: drenar_max_h deve estar entre 1 e 24 horas",
        ));
    }
    Ok(agora_s.saturating_add(horas * 3600))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use nucleo_fundacao::esquema::abrir_conjunto_bancos;
    use tempfile::TempDir;

    use super::*;
    use crate::atualizacao_p11::antidowngrade::{
        ModoHistoricoAtualizacao, NovoHistoricoAtualizacao,
    };
    use crate::atualizacao_p11::manifesto::CanalAtualizacao;
    use crate::atualizacao_p11::migracoes_sql::{
        aplicar_migracao_006, aplicar_migracao_053, aplicar_prerequisitos_c4_053,
    };

    const AGORA_TESTE: i64 = 1_796_050_000;
    const KEY_TESTE: &str = "a1b2c3d4e5f60718";
    const HASH_TESTE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    async fn criar_repo_p11_teste()
    -> Result<(TempDir, RepositorioAtualizacaoP11), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let bancos = abrir_conjunto_bancos(dir.path()).await?;
        aplicar_prerequisitos_c4_053(&bancos.nucleo.pool).await?;
        aplicar_migracao_053(&bancos.nucleo.pool).await?;
        aplicar_migracao_006(&bancos.eventos.pool).await?;

        sqlx::query(
            "INSERT INTO auth_contas (
                pessoa, email, nome, papel, escopo_acesso, estado, origem_auth,
                senha_hash, criado_em, atualizado_em
             ) VALUES (
                'admin_teste', 'admin@exemplo.com.br', 'Admin Teste',
                'administrador', 'completo', 'ativa', 'local',
                '$argon2id$v=19$m=19456,t=2,p=1$saltsaltsalt$hashhashhash', ?1, ?1
             )",
        )
        .bind(AGORA_TESTE)
        .execute(&bancos.nucleo.pool)
        .await?;

        let repo = RepositorioAtualizacaoP11::novo(bancos.nucleo.pool, bancos.eventos.pool);
        Ok((dir, repo))
    }

    struct SistemaTrocaComPassos {
        versao_ativa: Mutex<String>,
        snapshot_restaurado: AtomicBool,
        avisos_emitidos: AtomicUsize,
        chamadas_gancho: AtomicUsize,
        executor: ExecutorPassosPosAtualizacao<Arc<RegistroPassosEmMemoria>>,
    }

    impl SistemaTrocaComPassos {
        fn novo(
            versao_inicial: &str,
            executor: ExecutorPassosPosAtualizacao<Arc<RegistroPassosEmMemoria>>,
        ) -> Self {
            Self {
                versao_ativa: Mutex::new(versao_inicial.to_owned()),
                snapshot_restaurado: AtomicBool::new(false),
                avisos_emitidos: AtomicUsize::new(0),
                chamadas_gancho: AtomicUsize::new(0),
                executor,
            }
        }

        fn versao_corrente(&self) -> String {
            self.versao_ativa
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default()
        }
    }

    impl SistemaTroca for SistemaTrocaComPassos {
        fn criar_snapshot_pre_atualizacao(&self, _: &str, _: &str) -> Result<String, Recusa> {
            Ok("bkp_pre_pos_passos_01".to_owned())
        }

        fn trocar_ponteiro_atomico_e_reiniciar(&self, versao_destino: &str) -> Result<(), Recusa> {
            if let Ok(mut g) = self.versao_ativa.lock() {
                *g = versao_destino.to_owned();
            }
            Ok(())
        }

        fn restaurar_snapshot_e_diario_a5(&self, _: &str) -> Result<(), Recusa> {
            self.snapshot_restaurado.store(true, Ordering::SeqCst);
            Ok(())
        }

        fn emitir_aviso_critico(&self, _: &str, _: &str) {
            self.avisos_emitidos.fetch_add(1, Ordering::SeqCst);
        }

        fn executar_passos_pos_atualizacao(
            &self,
            versao_origem: &str,
            versao_alvo: &str,
        ) -> Result<ResumoPassosPosAtualizacao, Recusa> {
            self.chamadas_gancho.fetch_add(1, Ordering::SeqCst);
            self.executor.executar(versao_origem, versao_alvo)
        }
    }

    struct SondaVerdeOuErro {
        falhar_alvo_http500: bool,
        versao_origem: String,
        versao_seq_origem: i64,
        versao_alvo: String,
        versao_seq_alvo: i64,
    }

    impl SondaSaude for SondaVerdeOuErro {
        fn sondar(&self, tentativa_num: usize, versao_esperada: &str) -> RespostaSondaSaude {
            if versao_esperada == self.versao_origem {
                return RespostaSondaSaude {
                    decorrido_ms: 1_000,
                    processo_ativo: true,
                    pid: Some(1001),
                    http_status: Some(200),
                    ok: true,
                    versao: self.versao_origem.clone(),
                    versao_seq: self.versao_seq_origem,
                    sqlite_ok: true,
                    motor_canal_ok: true,
                    erro_sanitizado: String::new(),
                    em_s: AGORA_TESTE + 40,
                };
            }
            if self.falhar_alvo_http500 {
                return RespostaSondaSaude {
                    decorrido_ms: (tentativa_num as i64) * 15_000,
                    processo_ativo: true,
                    pid: Some(2002),
                    http_status: Some(500),
                    ok: false,
                    versao: self.versao_alvo.clone(),
                    versao_seq: self.versao_seq_alvo,
                    sqlite_ok: true,
                    motor_canal_ok: false,
                    erro_sanitizado: "HTTP 500 na sonda".to_owned(),
                    em_s: AGORA_TESTE + (tentativa_num as i64) * 15,
                };
            }
            RespostaSondaSaude {
                decorrido_ms: (tentativa_num as i64) * 500,
                processo_ativo: true,
                pid: Some(2002),
                http_status: Some(200),
                ok: true,
                versao: self.versao_alvo.clone(),
                versao_seq: self.versao_seq_alvo,
                sqlite_ok: true,
                motor_canal_ok: true,
                erro_sanitizado: String::new(),
                em_s: AGORA_TESTE + tentativa_num as i64,
            }
        }
    }

    #[test]
    fn executor_passos_pos_aplica_uma_vez_reexecuta_noop_e_rejeita_id_invalido()
    -> Result<(), Box<dyn std::error::Error>> {
        let execucoes_p1 = Arc::new(AtomicUsize::new(0));
        let execucoes_p2 = Arc::new(AtomicUsize::new(0));
        let registro = Arc::new(RegistroPassosEmMemoria::novo());

        let c1 = Arc::clone(&execucoes_p1);
        let c2 = Arc::clone(&execucoes_p2);
        let exec = ExecutorPassosPosAtualizacao::novo(Arc::clone(&registro))
            .com_callback("20261209_endurecer_permissoes", move |ctx| {
                assert_eq!(ctx.versao_origem, "0.17.0");
                assert_eq!(ctx.versao_alvo, "0.17.1");
                c1.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .com_callback("20261209_endurecer_socket", move |_| {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });

        // Upgrade N-1 -> N aplica cada passo novo exatamente 1x.
        let r1 = exec.executar("0.17.0", "0.17.1")?;
        assert_eq!(
            r1.aplicados,
            ["20261209_endurecer_permissoes", "20261209_endurecer_socket"]
        );
        assert!(r1.pulados_idempotentes.is_empty());
        assert_eq!(execucoes_p1.load(Ordering::SeqCst), 1);
        assert_eq!(execucoes_p2.load(Ordering::SeqCst), 1);

        // Reexecução é estritamente idempotente (no-op).
        let r2 = exec.executar("0.17.0", "0.17.1")?;
        assert!(r2.aplicados.is_empty());
        assert_eq!(
            r2.pulados_idempotentes,
            ["20261209_endurecer_permissoes", "20261209_endurecer_socket"]
        );
        assert_eq!(execucoes_p1.load(Ordering::SeqCst), 1);
        assert_eq!(execucoes_p2.load(Ordering::SeqCst), 1);

        // passo_id inválido (espaço/controle/vazio) falha fechado.
        for invalido in [
            "",
            " passo",
            "passo com espaco",
            "passo\nid",
            "passo/../../x",
        ] {
            assert!(validar_passo_id(invalido).is_err());
        }
        let exec_invalido = ExecutorPassosPosAtualizacao::novo(RegistroPassosEmMemoria::novo())
            .com_callback("id invalido", |_| Ok(()));
        assert!(exec_invalido.executar("0.17.0", "0.17.1").is_err());

        Ok(())
    }

    #[tokio::test]
    async fn troca_p11_upgrade_idempotencia_e_rollback_em_falha_de_passo_pos()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, repo) = criar_repo_p11_teste().await?;
        repo.inicializar_estado_atualizacao(
            CanalAtualizacao::Estavel,
            "https://releases.orquestrador.exemplo.com",
            "0.17.0",
            10_170,
            AGORA_TESTE,
        )
        .await?;

        let registro = Arc::new(RegistroPassosEmMemoria::novo());
        let cont_p1 = Arc::new(AtomicUsize::new(0));
        let cont_p2 = Arc::new(AtomicUsize::new(0));

        // 1) Upgrade N-1 (0.17.0) -> N (0.17.1): aplica passo novo 1x e promove.
        repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
            id: "atu_p11_pos_000001".to_owned(),
            modo: ModoHistoricoAtualizacao::Atualizar,
            versao_origem: "0.17.0".to_owned(),
            versao_seq_origem: 10_170,
            versao_alvo: "0.17.1".to_owned(),
            versao_seq_alvo: 10_171,
            manifesto_sha256: HASH_TESTE.to_owned(),
            minisign_key_id: KEY_TESTE.to_owned(),
            artefato_sha256: HASH_TESTE.to_owned(),
            backup_pre_id: None,
            ajudante_operacao_id: None,
            solicitante_pessoa: Some("admin_teste".to_owned()),
            desafio_n3_id: None,
            desafio_n3_hash: Some(HASH_TESTE.to_owned()),
            iniciada_em: AGORA_TESTE,
        })
        .await?;

        let c1 = Arc::clone(&cont_p1);
        let sis1 = SistemaTrocaComPassos::novo(
            "0.17.0",
            ExecutorPassosPosAtualizacao::novo(Arc::clone(&registro)).com_callback(
                "0171_endurecer_permissoes",
                move |_| {
                    c1.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            ),
        );
        let sonda1 = SondaVerdeOuErro {
            falhar_alvo_http500: false,
            versao_origem: "0.17.0".to_owned(),
            versao_seq_origem: 10_170,
            versao_alvo: "0.17.1".to_owned(),
            versao_seq_alvo: 10_171,
        };
        let d1 = executar_troca_com_sonda_e_rollback(
            &repo,
            &ParametrosTroca {
                atualizacao_id: "atu_p11_pos_000001".to_owned(),
                versao_origem: "0.17.0".to_owned(),
                versao_seq_origem: 10_170,
                versao_alvo: "0.17.1".to_owned(),
                versao_seq_alvo: 10_171,
                proxima_versao_anterior_em_disco: None,
                ator: "admin_teste".to_owned(),
                agora_s: AGORA_TESTE + 5,
            },
            &sis1,
            &sonda1,
        )
        .await?;
        assert!(d1.promovida);
        assert_eq!(d1.versao_ativa_final, "0.17.1");
        assert_eq!(d1.passos_pos_aplicados, ["0171_endurecer_permissoes"]);
        assert!(d1.passos_pos_pulados.is_empty());
        assert_eq!(cont_p1.load(Ordering::SeqCst), 1);

        // 2) Upgrade 0.17.1 -> 0.17.2 trazendo passo antigo + passo novo:
        // passo antigo é idempotente (no-op, contador permanece 1) e passo novo roda 1x.
        repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
            id: "atu_p11_pos_000002".to_owned(),
            modo: ModoHistoricoAtualizacao::Atualizar,
            versao_origem: "0.17.1".to_owned(),
            versao_seq_origem: 10_171,
            versao_alvo: "0.17.2".to_owned(),
            versao_seq_alvo: 10_172,
            manifesto_sha256: HASH_TESTE.to_owned(),
            minisign_key_id: KEY_TESTE.to_owned(),
            artefato_sha256: HASH_TESTE.to_owned(),
            backup_pre_id: None,
            ajudante_operacao_id: None,
            solicitante_pessoa: Some("admin_teste".to_owned()),
            desafio_n3_id: None,
            desafio_n3_hash: Some(HASH_TESTE.to_owned()),
            iniciada_em: AGORA_TESTE + 10,
        })
        .await?;

        let c1_b = Arc::clone(&cont_p1);
        let c2_b = Arc::clone(&cont_p2);
        let sis2 = SistemaTrocaComPassos::novo(
            "0.17.1",
            ExecutorPassosPosAtualizacao::novo(Arc::clone(&registro))
                .com_callback("0171_endurecer_permissoes", move |_| {
                    c1_b.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .com_callback("0172_endurecer_umask", move |_| {
                    c2_b.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }),
        );
        let sonda2 = SondaVerdeOuErro {
            falhar_alvo_http500: false,
            versao_origem: "0.17.1".to_owned(),
            versao_seq_origem: 10_171,
            versao_alvo: "0.17.2".to_owned(),
            versao_seq_alvo: 10_172,
        };
        let d2 = executar_troca_com_sonda_e_rollback(
            &repo,
            &ParametrosTroca {
                atualizacao_id: "atu_p11_pos_000002".to_owned(),
                versao_origem: "0.17.1".to_owned(),
                versao_seq_origem: 10_171,
                versao_alvo: "0.17.2".to_owned(),
                versao_seq_alvo: 10_172,
                proxima_versao_anterior_em_disco: Some(("0.17.0".to_owned(), 10_170)),
                ator: "admin_teste".to_owned(),
                agora_s: AGORA_TESTE + 15,
            },
            &sis2,
            &sonda2,
        )
        .await?;
        assert!(d2.promovida);
        assert_eq!(d2.passos_pos_pulados, ["0171_endurecer_permissoes"]);
        assert_eq!(d2.passos_pos_aplicados, ["0172_endurecer_umask"]);
        assert_eq!(cont_p1.load(Ordering::SeqCst), 1);
        assert_eq!(cont_p2.load(Ordering::SeqCst), 1);

        // 3) Upgrade 0.17.2 -> 0.17.3 com falha em passo pós-atualização:
        // desfaz marcação do passo parcial desta rodada, restaura snapshot, reverte ponteiro
        // para 0.17.2, coloca 0.17.3 em quarentena e emite aviso crítico.
        repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
            id: "atu_p11_pos_000003".to_owned(),
            modo: ModoHistoricoAtualizacao::Atualizar,
            versao_origem: "0.17.2".to_owned(),
            versao_seq_origem: 10_172,
            versao_alvo: "0.17.3".to_owned(),
            versao_seq_alvo: 10_173,
            manifesto_sha256: HASH_TESTE.to_owned(),
            minisign_key_id: KEY_TESTE.to_owned(),
            artefato_sha256: HASH_TESTE.to_owned(),
            backup_pre_id: None,
            ajudante_operacao_id: None,
            solicitante_pessoa: Some("admin_teste".to_owned()),
            desafio_n3_id: None,
            desafio_n3_hash: Some(HASH_TESTE.to_owned()),
            iniciada_em: AGORA_TESTE + 20,
        })
        .await?;

        let cont_parcial = Arc::new(AtomicUsize::new(0));
        let cp = Arc::clone(&cont_parcial);
        let sis3 = SistemaTrocaComPassos::novo(
            "0.17.2",
            ExecutorPassosPosAtualizacao::novo(Arc::clone(&registro))
                .com_callback("0171_endurecer_permissoes", |_| Ok(()))
                .com_callback("0173_passo_parcial", move |_| {
                    cp.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .com_callback("0173_passo_falha", |_| {
                    Err(Recusa::erro_interno("permissao negada ao endurecer config"))
                }),
        );
        let sonda3 = SondaVerdeOuErro {
            falhar_alvo_http500: false,
            versao_origem: "0.17.2".to_owned(),
            versao_seq_origem: 10_172,
            versao_alvo: "0.17.3".to_owned(),
            versao_seq_alvo: 10_173,
        };
        let d3 = executar_troca_com_sonda_e_rollback(
            &repo,
            &ParametrosTroca {
                atualizacao_id: "atu_p11_pos_000003".to_owned(),
                versao_origem: "0.17.2".to_owned(),
                versao_seq_origem: 10_172,
                versao_alvo: "0.17.3".to_owned(),
                versao_seq_alvo: 10_173,
                proxima_versao_anterior_em_disco: Some(("0.17.1".to_owned(), 10_171)),
                ator: "admin_teste".to_owned(),
                agora_s: AGORA_TESTE + 25,
            },
            &sis3,
            &sonda3,
        )
        .await?;

        assert!(!d3.promovida);
        assert!(d3.exigir_promocao_ou_503().is_err());
        assert_eq!(d3.versao_ativa_final, "0.17.2");
        assert_eq!(sis3.versao_corrente(), "0.17.2");
        assert!(d3.snapshot_restaurado);
        assert!(sis3.snapshot_restaurado.load(Ordering::SeqCst));
        assert_eq!(d3.versao_quarentenada.as_deref(), Some("0.17.3"));
        assert_eq!(d3.motivo_quarentena.as_deref(), Some("migracao_falhou"));
        assert!(d3.aviso_orq_emitido);
        assert_eq!(sis3.avisos_emitidos.load(Ordering::SeqCst), 1);
        assert!(d3.passos_pos_aplicados.is_empty());
        assert_eq!(cont_parcial.load(Ordering::SeqCst), 1);
        assert!(!registro.contem("0173_passo_parcial")?);
        assert!(!registro.contem("0173_passo_falha")?);
        assert!(registro.contem("0171_endurecer_permissoes")?);
        assert!(registro.contem("0172_endurecer_umask")?);
        assert!(repo.versao_em_quarentena("0.17.3").await?);
        assert_eq!(
            repo.obter_estado_atualizacao().await?.versao_atual,
            "0.17.2"
        );

        Ok(())
    }

    #[tokio::test]
    async fn passos_pos_nao_rodam_quando_sonda_de_saude_falha()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, repo) = criar_repo_p11_teste().await?;
        repo.inicializar_estado_atualizacao(
            CanalAtualizacao::Estavel,
            "https://releases.orquestrador.exemplo.com",
            "0.17.0",
            10_170,
            AGORA_TESTE,
        )
        .await?;
        repo.iniciar_historico_atualizacao(&NovoHistoricoAtualizacao {
            id: "atu_p11_pos_000004".to_owned(),
            modo: ModoHistoricoAtualizacao::Atualizar,
            versao_origem: "0.17.0".to_owned(),
            versao_seq_origem: 10_170,
            versao_alvo: "0.17.1".to_owned(),
            versao_seq_alvo: 10_171,
            manifesto_sha256: HASH_TESTE.to_owned(),
            minisign_key_id: KEY_TESTE.to_owned(),
            artefato_sha256: HASH_TESTE.to_owned(),
            backup_pre_id: None,
            ajudante_operacao_id: None,
            solicitante_pessoa: Some("admin_teste".to_owned()),
            desafio_n3_id: None,
            desafio_n3_hash: Some(HASH_TESTE.to_owned()),
            iniciada_em: AGORA_TESTE,
        })
        .await?;

        let registro = Arc::new(RegistroPassosEmMemoria::novo());
        let execucoes = Arc::new(AtomicUsize::new(0));
        let ex = Arc::clone(&execucoes);
        let sis = SistemaTrocaComPassos::novo(
            "0.17.0",
            ExecutorPassosPosAtualizacao::novo(Arc::clone(&registro)).com_callback(
                "0171_nao_deve_rodar",
                move |_| {
                    ex.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            ),
        );
        let sonda = SondaVerdeOuErro {
            falhar_alvo_http500: true,
            versao_origem: "0.17.0".to_owned(),
            versao_seq_origem: 10_170,
            versao_alvo: "0.17.1".to_owned(),
            versao_seq_alvo: 10_171,
        };
        let d = executar_troca_com_sonda_e_rollback(
            &repo,
            &ParametrosTroca {
                atualizacao_id: "atu_p11_pos_000004".to_owned(),
                versao_origem: "0.17.0".to_owned(),
                versao_seq_origem: 10_170,
                versao_alvo: "0.17.1".to_owned(),
                versao_seq_alvo: 10_171,
                proxima_versao_anterior_em_disco: None,
                ator: "admin_teste".to_owned(),
                agora_s: AGORA_TESTE + 30,
            },
            &sis,
            &sonda,
        )
        .await?;

        assert!(!d.promovida);
        assert_eq!(d.motivo_quarentena.as_deref(), Some("saude_falhou_30s"));
        assert_eq!(sis.chamadas_gancho.load(Ordering::SeqCst), 0);
        assert_eq!(execucoes.load(Ordering::SeqCst), 0);
        assert!(!registro.contem("0171_nao_deve_rodar")?);

        Ok(())
    }
}
