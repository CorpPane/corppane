//! Suíte de equivalência TS N/N (80/80 oráculos gravados em Node 22 em `oraculos/subir.cases.jsonl`)
//! e paridade comportamental dos 3 arquivos de referência (`entregas`, `fiscal-subidas`, `revisao-risco`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use nucleo_agenda::agendados::{AvisoSinoAgenda, PessoaAgenda};
use nucleo_fundacao::esquema::{ConjuntoBancos, abrir_conjunto_bancos};
use nucleo_subir::fiscal_git::{
    CandidataGit, OpcoesInspecaoGit, RunnerGit, SaidaGit, classificar_merge_tree,
    extrair_prefixo_migracao, inspecionar_git_repo,
};
use nucleo_subir::fiscal_regua::{
    ChaveFiscal, EntradaMotivoSubindo, EstadoGateFiscal, OpcoesGateFiscal, ResumoGrupoLote,
    decidir_gate, eh_oportunidade_de_lote, motivo_subindo_parada, referencia_entrega_no_texto,
    revisao_parada,
};
use nucleo_subir::fiscal_subidas::{
    AcaoFiscalEntrada, EntradaCobrarFiscal, EntradaExecutarAcao, EntradaProporAcao,
    ErroRuntimeConversa, EstadoConversaRuntime, HostFiscalSubidas, PedidoCobrancaFiscal,
    SLUG_CHEFE, SLUG_FISCAL_SUBIDAS, ServicoFiscalSubidas, TipoAcaoFiscal, UltimoTurnoRuntime,
    chave_watchdog_subida, formatar_diagnostico_texto, ler_estados_watchdog_subidas,
    necessita_atencao, rotulo_canonico_acao,
};
use nucleo_subir::release::{
    DadosLoteNasceu, ESPERA_AUTO_MS, ESPERA_JUNTAR_MS, EntradaAprovarLote, EntradaDeclararEntrega,
    EntradaSubidaChat, EntregaLinha, FutSubir, HostRelease, MAX_ENTREGAS_ABERTAS,
    PedidoDevolucaoRelease, PessoaSubidaConfig, SLUG_RELEASE, ServicoSubida, ViaSubida,
    eh_inicio_da_subida, plano_sozinhas, sem_sozinha, via_de_entrega,
};
use nucleo_subir::risco::{
    AchadoEntrada, AchadoEstruturado, EntradaRevisarChat, GravidadeAchado, HostRevisaoRisco,
    ModoRevisao, PedidoDespachoRevisao, ReciboDiff, RetornoDespachoRevisao, ServicoRevisaoRisco,
    chave_do_diff, ler_achados, linha_do_achado, risco_da_entrega,
};
use serde_json::{Value, json};

type Res = Result<(), Box<dyn std::error::Error>>;

fn pasta_oraculos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("oraculos")
}

fn ler_casos(nome: &str) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(pasta_oraculos().join(nome))?;
    let mut casos = Vec::new();
    for linha in raw.lines() {
        let t = linha.trim();
        if !t.is_empty() {
            casos.push(serde_json::from_str(t)?);
        }
    }
    Ok(casos)
}

async fn abrir_bancos_temp()
-> Result<(tempfile::TempDir, ConjuntoBancos), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bancos = abrir_conjunto_bancos(tmp.path()).await?;
    Ok((tmp, bancos))
}

fn pessoa_tela(email: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: "Leo".to_owned(),
        via: "tela".to_owned(),
        usuario: "leo".to_owned(),
        eh_ponte: false,
    }
}

fn pessoa_chat(email: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: "Leo".to_owned(),
        via: "chat".to_owned(),
        usuario: "leo".to_owned(),
        eh_ponte: false,
    }
}

async fn inserir_pessoa(
    bancos: &ConjuntoBancos,
    email: &str,
    subida_auto: &str,
    subida_auto_em: Option<i64>,
    subida_release: bool,
    revisao_auto: &str,
    agora_ms: i64,
) -> Res {
    sqlx::query(
        "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em, subida_auto, \
         subida_auto_em, subida_release, revisao_auto) \
         VALUES (?, 'Leo', 'leo', ?, ?, ?, ?, ?, ?)",
    )
    .bind(email)
    .bind(agora_ms)
    .bind(agora_ms)
    .bind(subida_auto)
    .bind(subida_auto_em)
    .bind(if subida_release { 1 } else { 0 })
    .bind(revisao_auto)
    .execute(&bancos.nucleo.pool)
    .await?;
    Ok(())
}

async fn inserir_funcionario(
    bancos: &ConjuntoBancos,
    slug: &str,
    papel: &str,
    revisor_id: Option<i64>,
    agora_ms: i64,
) -> Result<i64, Box<dyn std::error::Error>> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, papel, revisor_id, ativo, criado_em, atualizado_em) \
         VALUES (?, ?, ?, ?, 1, ?, ?) RETURNING id",
    )
    .bind(slug)
    .bind(slug)
    .bind(papel)
    .bind(revisor_id)
    .bind(agora_ms)
    .bind(agora_ms)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    Ok(id)
}

#[allow(clippy::too_many_arguments)]
async fn inserir_conversa(
    bancos: &ConjuntoBancos,
    email: &str,
    agente: &str,
    sessao: &str,
    situacao: &str,
    funcionario_id: Option<i64>,
    sessoes_antes: &str,
    agora_ms: i64,
) -> Result<i64, Box<dyn std::error::Error>> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, situacao, estado, \
         ultima_atividade, criado_em, atualizado_em, funcionario_id, sessoes_antes) \
         VALUES (?, ?, ?, 'Conv', 'area', ?, 'ativa', ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(email)
    .bind(agente)
    .bind(sessao)
    .bind(situacao)
    .bind(agora_ms)
    .bind(agora_ms)
    .bind(agora_ms)
    .bind(funcionario_id)
    .bind(sessoes_antes)
    .fetch_one(&bancos.nucleo.pool)
    .await?;
    Ok(id)
}

#[derive(Default)]
struct HostReleaseMock {
    api_ok: bool,
    devolucoes: Mutex<Vec<PedidoDevolucaoRelease>>,
    sinos: Mutex<Vec<AvisoSinoAgenda>>,
}

impl HostRelease for HostReleaseMock {
    fn api_disponivel(&self) -> bool {
        self.api_ok
    }

    fn enviar_devolucao_release<'a>(&'a self, req: PedidoDevolucaoRelease) -> FutSubir<'a, String> {
        Box::pin(async move {
            if let Ok(mut v) = self.devolucoes.lock() {
                v.push(req);
            }
            Ok("entregue".to_owned())
        })
    }

    fn avisar_sino(&self, aviso: AvisoSinoAgenda) {
        if let Ok(mut v) = self.sinos.lock() {
            v.push(aviso);
        }
    }
}

#[derive(Default)]
struct HostFiscalMock {
    api_ok: bool,
    envios_perdidos: Mutex<HashMap<(String, i64), String>>,
    cobrancas: Mutex<Vec<PedidoCobrancaFiscal>>,
    estados: Mutex<Vec<EstadoConversaRuntime>>,
    turnos: Mutex<HashMap<String, Result<Option<UltimoTurnoRuntime>, ErroRuntimeConversa>>>,
    falhar_parar: Mutex<bool>,
    paradas: Mutex<Vec<i64>>,
    lotes_disparados: Mutex<Vec<i64>>,
    sinos: Mutex<Vec<AvisoSinoAgenda>>,
}

impl HostFiscalSubidas for HostFiscalMock {
    fn api_disponivel(&self) -> bool {
        self.api_ok
    }

    fn envio_perdido_para(&self, email: &str, entrega_id: i64) -> Option<String> {
        self.envios_perdidos
            .lock()
            .ok()
            .and_then(|m| m.get(&(email.to_owned(), entrega_id)).cloned())
    }

    fn enviar_cobranca<'a>(&'a self, req: PedidoCobrancaFiscal) -> FutSubir<'a, ()> {
        Box::pin(async move {
            if let Ok(mut v) = self.cobrancas.lock() {
                v.push(req);
            }
            Ok(())
        })
    }

    fn estado_conversas<'a>(&'a self, _email: &'a str) -> FutSubir<'a, Vec<EstadoConversaRuntime>> {
        Box::pin(async move {
            let v = self.estados.lock().map(|g| g.clone()).unwrap_or_default();
            Ok(v)
        })
    }

    fn ultimo_turno<'a>(
        &'a self,
        _email: &'a str,
        _agente: &'a str,
        sessao: &'a str,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<UltimoTurnoRuntime>, ErroRuntimeConversa>,
                > + Send
                + 'a,
        >,
    > {
        let ses = sessao.to_owned();
        Box::pin(async move {
            self.turnos
                .lock()
                .ok()
                .and_then(|m| m.get(&ses).cloned())
                .unwrap_or(Ok(None))
        })
    }

    fn parar_conversa<'a>(
        &'a self,
        _pessoa: &'a PessoaAgenda,
        conversa_id: i64,
        _agente: &'a str,
        _sessao: &'a str,
        _motivo: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), ErroRuntimeConversa>> + Send + 'a>>
    {
        Box::pin(async move {
            if self.falhar_parar.lock().is_ok_and(|f| *f) {
                return Err(ErroRuntimeConversa::Indisponivel(
                    "executor ocupado".to_owned(),
                ));
            }
            if let Ok(mut v) = self.paradas.lock() {
                v.push(conversa_id);
            }
            Ok(())
        })
    }

    fn disparar_lote<'a>(&'a self, _pessoa: &'a PessoaAgenda, lote_id: i64) -> FutSubir<'a, bool> {
        Box::pin(async move {
            if let Ok(mut v) = self.lotes_disparados.lock() {
                v.push(lote_id);
            }
            Ok(true)
        })
    }

    fn avisar_sino(&self, aviso: AvisoSinoAgenda) {
        if let Ok(mut v) = self.sinos.lock() {
            v.push(aviso);
        }
    }
}

#[derive(Default)]
struct HostRevisaoMock {
    conv_rev_id: i64,
    despachos: Mutex<Vec<PedidoDespachoRevisao>>,
    devolucoes: Mutex<Vec<(i64, String)>>,
    sinos: Mutex<Vec<AvisoSinoAgenda>>,
}

impl HostRevisaoRisco for HostRevisaoMock {
    fn despachar_revisao<'a>(
        &'a self,
        req: PedidoDespachoRevisao,
    ) -> nucleo_agenda::agendados::FutAgenda<'a, RetornoDespachoRevisao> {
        let cid = self.conv_rev_id;
        Box::pin(async move {
            if let Ok(mut v) = self.despachos.lock() {
                v.push(req);
            }
            Ok(RetornoDespachoRevisao {
                conversa_id: cid,
                modelo: "sonnet".to_owned(),
                enfileirada: false,
            })
        })
    }

    fn enviar_devolucao_ajustes<'a>(
        &'a self,
        _email: &'a str,
        conversa_id: i64,
        texto: String,
    ) -> nucleo_agenda::agendados::FutAgenda<'a, bool> {
        Box::pin(async move {
            if let Ok(mut v) = self.devolucoes.lock() {
                v.push((conversa_id, texto));
            }
            Ok(true)
        })
    }

    fn avisar_sino(&self, aviso: AvisoSinoAgenda) {
        if let Ok(mut v) = self.sinos.lock() {
            v.push(aviso);
        }
    }
}

// ── 1. Replay integral dos 80/80 oráculos TS (`oraculos/subir.cases.jsonl`) ─────────────────

#[test]
fn equivalencia_80_de_80_oraculos_ts_subir() -> Res {
    let casos = ler_casos("subir.cases.jsonl")?;
    assert_eq!(casos.len(), 80, "Esperados exatamente 80 oráculos TS");

    for (idx, c) in casos.iter().enumerate() {
        let op = c
            .get("op")
            .and_then(Value::as_str)
            .ok_or("op ausente no oráculo")?;
        match op {
            "risco_da_entrega" => {
                let ent = &c["entrada"];
                let mig = ent["migracao"].as_str().unwrap_or("");
                let arqs: Option<Vec<String>> = ent["arquivos"].as_array().map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                });
                let modo = ModoRevisao::parse(c["modo"].as_str().unwrap_or(""));
                let res = risco_da_entrega(mig, arqs.as_deref(), modo);
                let obtido = serde_json::to_value(&res)?;
                assert_eq!(obtido, c["out"], "caso #{idx} risco_da_entrega divergiu");
            }
            "ler_achados" => {
                let parecer = c["parecer"].as_str().unwrap_or("");
                let entradas: Vec<AchadoEntrada> = serde_json::from_value(c["achados"].clone())?;
                let res = ler_achados(parecer, &entradas)?;
                let obtido = serde_json::to_value(&res)?;
                assert_eq!(obtido, c["out"], "caso #{idx} ler_achados divergiu");
                let linhas: Vec<String> = res.achados.iter().map(linha_do_achado).collect();
                assert_eq!(
                    serde_json::to_value(&linhas)?,
                    c["linhas"],
                    "caso #{idx} linha_do_achado divergiu"
                );
            }
            "eh_inicio_subida" => {
                let inicio = c["inicio"].as_str().unwrap_or("");
                let lote = c["lote"].as_i64();
                let esperado = c["out"].as_bool().unwrap_or(false);
                assert_eq!(
                    eh_inicio_da_subida(inicio, lote),
                    esperado,
                    "caso #{idx} eh_inicio_subida divergiu"
                );
            }
            "motivo_subindo_parada" => {
                let ent = &c["entrada"];
                let r = motivo_subindo_parada(&EntradaMotivoSubindo {
                    idade_ms: ent["idadeMs"].as_i64().unwrap_or(0),
                    inativa_ms: ent["inativaMs"].as_i64().unwrap_or(0),
                    limite: ent["limite"].as_bool().unwrap_or(false),
                    envio_perdido: ent["envioPerdido"].as_bool().unwrap_or(false),
                    tem_conv_exec: ent["temConvExec"].as_bool().unwrap_or(false),
                    situacao: ent["situacao"].as_str().unwrap_or(""),
                    watchdog_esgotada: ent["watchdogEsgotada"].as_bool().unwrap_or(false),
                });
                assert_eq!(
                    serde_json::to_value(&r)?,
                    c["out"],
                    "caso #{idx} motivo_subindo_parada divergiu"
                );
            }
            "revisao_parada" => {
                let ent = &c["entrada"];
                let r = revisao_parada(
                    ent["estado"].as_str().unwrap_or(""),
                    ent["idadeMs"].as_i64().unwrap_or(0),
                    ent["limite"].as_bool().unwrap_or(false),
                );
                assert_eq!(
                    serde_json::to_value(&r)?,
                    c["out"],
                    "caso #{idx} revisao_parada divergiu"
                );
            }
            "referencia_entrega_texto" => {
                let txt = c["texto"].as_str().unwrap_or("");
                let r = referencia_entrega_no_texto(txt);
                assert_eq!(
                    serde_json::to_value(r)?,
                    c["out"],
                    "caso #{idx} referencia_entrega_texto divergiu"
                );
            }
            "eh_oportunidade_lote" => {
                let ent = &c["entrada"];
                let r = eh_oportunidade_de_lote(&ResumoGrupoLote {
                    qtd_prontas: usize::try_from(ent["qtdProntas"].as_u64().unwrap_or(0))?,
                    qtd_antes: usize::try_from(ent["qtdAntes"].as_u64().unwrap_or(0))?,
                    qtd_dona: usize::try_from(ent["qtdDona"].as_u64().unwrap_or(0))?,
                    qtd_release: usize::try_from(ent["qtdRelease"].as_u64().unwrap_or(0))?,
                    tem_ocupado: ent["temOcupado"].as_bool().unwrap_or(false),
                    mais_antiga_ms: ent["maisAntigaMs"].as_i64().unwrap_or(0),
                });
                assert_eq!(
                    r,
                    c["out"].as_bool().unwrap_or(false),
                    "caso #{idx} eh_oportunidade_lote divergiu"
                );
            }
            "decidir_gate" => {
                let ent = &c["entrada"];
                let atuais: Vec<ChaveFiscal> = serde_json::from_value(ent["atuais"].clone())?;
                let prev: Option<EstadoGateFiscal> = match ent.get("prev") {
                    Some(v) if !v.is_null() => Some(serde_json::from_value(v.clone())?),
                    _ => None,
                };
                let r = decidir_gate(&OpcoesGateFiscal::padrao(
                    &atuais,
                    prev.as_ref(),
                    ent["agoraMs"].as_i64().unwrap_or(0),
                    ent["forcar"].as_bool().unwrap_or(false),
                ));
                let obtido = json!({
                    "dispara": r.dispara,
                    "motivo": r.motivo,
                    "novas": r.novas,
                    "estadoNovo": r.estado_novo,
                });
                assert_eq!(obtido, c["out"], "caso #{idx} decidir_gate divergiu");
            }
            "classificar_merge_tree" => {
                let ent = &c["entrada"];
                let r = classificar_merge_tree(&SaidaGit {
                    status: ent["status"].as_i64().map(|v| v as i32),
                    stdout: ent["stdout"].as_str().unwrap_or("").to_owned(),
                    stderr: ent["stderr"].as_str().unwrap_or("").to_owned(),
                    timeout: ent["timeout"].as_bool().unwrap_or(false),
                });
                assert_eq!(
                    serde_json::to_value(&r)?,
                    c["out"],
                    "caso #{idx} classificar_merge_tree divergiu"
                );
            }
            "extrair_prefixo_migracao" => {
                let r = extrair_prefixo_migracao(c["arquivo"].as_str().unwrap_or(""));
                assert_eq!(
                    serde_json::to_value(&r)?,
                    c["out"],
                    "caso #{idx} extrair_prefixo_migracao divergiu"
                );
            }
            "rotulo_canonico_acao" => {
                let ent = &c["entrada"];
                let acao = TipoAcaoFiscal::parse(ent["acao"].as_str().unwrap_or(""))?;
                let entregas: Vec<i64> = serde_json::from_value(ent["entregas"].clone())?;
                let subindo: Vec<i64> = ent
                    .get("subindoIds")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let r = rotulo_canonico_acao(acao, &entregas, &subindo);
                assert_eq!(
                    r,
                    c["out"].as_str().unwrap_or(""),
                    "caso #{idx} rotulo_canonico_acao divergiu"
                );
            }
            outro => return Err(format!("op desconhecida no oráculo: {outro}").into()),
        }
    }
    Ok(())
}

// ── 2. Paridade comportamental de `entregas` + `release` + `R19` ────────────────────────────

#[tokio::test]
async fn entregas_declarar_novo_sha_derruba_aprovacao_e_teto_10() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    inserir_pessoa(&bancos, "leo@teste.local", "", None, true, "migracao", t0).await?;
    let conv_id = inserir_conversa(
        &bancos,
        "leo@teste.local",
        "claude",
        "ses-1",
        "trabalhando",
        None,
        "[]",
        t0,
    )
    .await?;

    let host = Arc::new(HostReleaseMock::default());
    let svc = ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        host,
    );
    let chat = pessoa_chat("leo@teste.local");
    let tela = pessoa_tela("leo@teste.local");

    let r1 = svc
        .declarar_entrega_pelo_chat(
            &chat,
            conv_id,
            &EntradaDeclararEntrega {
                produto: "painel".to_owned(),
                repo: "produtos/painel".to_owned(),
                branch: "feat/a".to_owned(),
                sha: "111111111111".to_owned(),
                muda: "melhora cache".to_owned(),
                alvo: "worker".to_owned(),
                testes: "ok".to_owned(),
                migracao: String::new(),
                sobe: "dona".to_owned(),
            },
            t0,
        )
        .await?;
    assert_eq!(r1.estado, "pronta");
    assert_eq!(r1.via, ViaSubida::Dona);

    svc.aprovar_entrega(&tela, r1.entrega, false, t0 + 1_000)
        .await?;
    let e_ap = svc.uma_entrega("leo@teste.local", r1.entrega).await?;
    assert_eq!(e_ap.estado, "aprovada");

    // Novo commit no mesmo branch derruba aprovação e volta pra fila
    let r2 = svc
        .declarar_entrega_pelo_chat(
            &chat,
            conv_id,
            &EntradaDeclararEntrega {
                produto: "painel".to_owned(),
                repo: "produtos/painel".to_owned(),
                branch: "feat/a".to_owned(),
                sha: "222222222222".to_owned(),
                muda: "ajuste fino".to_owned(),
                alvo: "worker".to_owned(),
                testes: "ok".to_owned(),
                migracao: String::new(),
                sobe: "dona".to_owned(),
            },
            t0 + 2_000,
        )
        .await?;
    assert_eq!(r2.entrega, r1.entrega);
    assert!(r2.caiu);
    assert_eq!(r2.estado, "pronta");
    assert_eq!(r2.aprovado, "11111111");

    // Teto MAX_ENTREGAS_ABERTAS (10)
    for i in 1..MAX_ENTREGAS_ABERTAS {
        svc.declarar_entrega_pelo_chat(
            &chat,
            conv_id,
            &EntradaDeclararEntrega {
                produto: "painel".to_owned(),
                repo: "produtos/painel".to_owned(),
                branch: format!("feat/b{i}"),
                sha: format!("{i:012x}"),
                muda: "item".to_owned(),
                alvo: "worker".to_owned(),
                testes: String::new(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0 + 3_000 + i64::try_from(i)?,
        )
        .await?;
    }
    let excesso = svc
        .declarar_entrega_pelo_chat(
            &chat,
            conv_id,
            &EntradaDeclararEntrega {
                produto: "painel".to_owned(),
                repo: "produtos/painel".to_owned(),
                branch: "feat/overflow".to_owned(),
                sha: "abcdef123456".to_owned(),
                muda: "demais".to_owned(),
                alvo: "worker".to_owned(),
                testes: String::new(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0 + 9_000,
        )
        .await;
    assert_eq!(excesso.err().map(|e| e.status), Some(409));
    Ok(())
}

#[tokio::test]
async fn lote_release_r19_sessoes_antes_e_devolucao_falha() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    inserir_pessoa(&bancos, "leo@teste.local", "", None, true, "", t0).await?;
    let _func_rel = inserir_funcionario(&bancos, SLUG_RELEASE, "executor", None, t0).await?;
    let conv_dona = inserir_conversa(
        &bancos,
        "leo@teste.local",
        "claude",
        "ses-dona-nova",
        "esperando",
        None,
        "[\"ses-dona-antiga\"]",
        t0,
    )
    .await?;

    let host = Arc::new(HostReleaseMock {
        api_ok: true,
        ..HostReleaseMock::default()
    });
    let svc = ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Arc::clone(&host) as Arc<dyn HostRelease>,
    );
    let chat = pessoa_chat("leo@teste.local");
    let tela = pessoa_tela("leo@teste.local");

    let e1 = svc
        .declarar_entrega_pelo_chat(
            &chat,
            conv_dona,
            &EntradaDeclararEntrega {
                produto: "bot".to_owned(),
                repo: "produtos/bot".to_owned(),
                branch: "feat/x".to_owned(),
                sha: "aaaaaaa11111".to_owned(),
                muda: "feat x".to_owned(),
                alvo: "worker".to_owned(),
                testes: "ok".to_owned(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0,
        )
        .await?;

    let e2 = svc
        .declarar_entrega_pelo_chat(
            &chat,
            conv_dona,
            &EntradaDeclararEntrega {
                produto: "bot".to_owned(),
                repo: "produtos/bot".to_owned(),
                branch: "feat/y".to_owned(),
                sha: "bbbbbbb22222".to_owned(),
                muda: "feat y".to_owned(),
                alvo: "worker".to_owned(),
                testes: "ok".to_owned(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0 + 1_000,
        )
        .await?;

    let lote_id = svc
        .aprovar_lote(
            &tela,
            &EntradaAprovarLote {
                entregas: vec![e1.entrega, e2.entrega],
                auto: false,
            },
            t0 + 2_000,
        )
        .await?;

    let ordem = svc.mandar_lote(&tela, lote_id, true, t0 + 3_000).await?;
    assert!(ordem.como_pessoa);
    assert!(eh_inicio_da_subida(&ordem.texto, Some(lote_id)));

    svc.lote_nasceu(
        &tela,
        lote_id,
        &DadosLoteNasceu {
            agente: "claude".to_owned(),
            sessao: "ses-rel-1".to_owned(),
            cwd: Some("/tmp/bot".to_owned()),
            titulo: None,
            modelo: Some("sonnet".to_owned()),
            area_trabalho: None,
        },
        t0 + 4_000,
    )
    .await?;

    // Release rotacionou de sessão (R19: ses-rel-1 vai para sessoes_antes)
    sqlx::query(
        "UPDATE conversas SET sessao = 'ses-rel-2', sessoes_antes = '[\"ses-rel-1\"]' \
         WHERE sessao = 'ses-rel-1'",
    )
    .execute(&bancos.nucleo.pool)
    .await?;
    let conv_rel_id: i64 =
        sqlx::query_scalar("SELECT id FROM conversas WHERE sessao = 'ses-rel-2'")
            .fetch_one(&bancos.nucleo.pool)
            .await?;

    // Release fecha e1 como no_ar usando a sessão nova (reconhecida via R19 sessoes_antes -> lote.sessao)
    let r_ok = svc
        .subida_pelo_chat(
            &chat,
            "ses-rel-2",
            &EntradaSubidaChat {
                entrega: e1.entrega,
                situacao: "no_ar".to_owned(),
                resultado: "v2.1 no ar".to_owned(),
                lote: Some(lote_id),
            },
            t0 + 5_000,
        )
        .await?;
    assert_eq!(r_ok.estado, "no_ar");
    assert!(r_ok.devolver.is_none());

    // Release marca e2 como falhou -> retorna pedido de devolução
    let r_fail = svc
        .subida_pelo_chat(
            &chat,
            "ses-rel-2",
            &EntradaSubidaChat {
                entrega: e2.entrega,
                situacao: "falhou".to_owned(),
                resultado: "conflito em src/main.rs".to_owned(),
                lote: Some(lote_id),
            },
            t0 + 6_000,
        )
        .await?;
    assert_eq!(r_fail.estado, "falhou");
    assert!(r_fail.devolver.is_some());

    let dev = svc
        .devolver_da_release(&chat, e2.entrega, lote_id, conv_rel_id, t0 + 7_000)
        .await?;
    assert!(dev.devolvido);
    assert_eq!(dev.conversa, Some(conv_dona));
    let sit_dona: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = ?")
        .bind(conv_dona)
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(sit_dona, "trabalhando");
    assert_eq!(host.devolucoes.lock().map(|v| v.len()).unwrap_or(0), 1);

    // Conversa dona consegue retirar e2 usando sua sessão antiga em sessoes_antes (R19!)
    let r_ret = svc
        .subida_pelo_chat(
            &chat,
            "ses-dona-antiga",
            &EntradaSubidaChat {
                entrega: e2.entrega,
                situacao: "retirada".to_owned(),
                resultado: String::new(),
                lote: None,
            },
            t0 + 8_000,
        )
        .await?;
    assert_eq!(r_ret.estado, "retirada");
    Ok(())
}

#[test]
fn plano_sozinhas_espera_juntar_e_regras_de_elegibilidade() -> Res {
    let t0 = 1_800_000_000_000_i64;
    let pes = PessoaSubidaConfig {
        email: "leo@teste.local".to_owned(),
        subida_auto: "sem_migracao".to_owned(),
        subida_auto_em: Some(t0 - 1_000_000),
        subida_release: true,
        revisao_auto: "migracao".to_owned(),
        permissao: "bypass".to_owned(),
    };
    let base = |id: i64, prod: &str, sobe: &str, mig: &str, att: i64| EntregaLinha {
        id,
        email: "leo@teste.local".to_owned(),
        conversa_id: id,
        produto: prod.to_owned(),
        repo: prod.to_owned(),
        branch: format!("feat/{id}"),
        sha: format!("{id:012x}"),
        muda: "x".to_owned(),
        alvo: "worker".to_owned(),
        testes: String::new(),
        migracao: mig.to_owned(),
        estado: "pronta".to_owned(),
        estado_de: "agente".to_owned(),
        resultado: String::new(),
        criado_em: att,
        atualizado_em: att,
        aprovada_em: None,
        mandada_em: None,
        fim_em: None,
        lote: None,
        auto_sha: String::new(),
        revisao_estado: String::new(),
        revisao_resumo: String::new(),
        revisor_id: None,
        sobe: sobe.to_owned(),
        aprovada_via: String::new(),
        risco: String::new(),
        revisao_base: String::new(),
        revisao_achados: "[]".to_owned(),
    };

    // 1 madura + 1 fresca no mesmo produto release -> segura na janela ESPERA_JUNTAR_MS
    let e1 = base(1, "bot", "release", "", t0 - ESPERA_AUTO_MS - 1_000);
    let e2 = base(2, "bot", "release", "", t0 - 30_000);
    let e_dona = base(3, "painel", "dona", "", t0 - ESPERA_AUTO_MS - 5_000);
    let e_mig = base(4, "site", "release", "001.sql", t0 - ESPERA_AUTO_MS - 5_000);
    assert_eq!(
        sem_sozinha(&pes.subida_auto, pes.subida_auto_em, &e_mig, true),
        "migracao"
    );
    assert_eq!(via_de_entrega(true, "release", "001.sql"), ViaSubida::Dona);

    let p1 = plano_sozinhas(
        &pes,
        &[e1.clone(), e2.clone(), e_dona.clone(), e_mig],
        |_| true,
        t0,
        &HashSet::new(),
    );
    assert_eq!(p1.esperam, vec![1]);
    assert!(p1.lotes.is_empty());
    assert_eq!(p1.unicas, vec![3]);

    // Após ESPERA_JUNTAR_MS, ambas maduras saem num lote único
    let p2 = plano_sozinhas(
        &pes,
        &[e1, e2],
        |_| true,
        t0 + ESPERA_JUNTAR_MS + 1_000,
        &HashSet::new(),
    );
    assert_eq!(p2.lotes.len(), 1);
    assert_eq!(p2.lotes[0].entregas, vec![1, 2]);
    Ok(())
}

// ── 3. Paridade comportamental de `risco` + `revisao-risco` + `E23` ─────────────────────────

#[tokio::test]
async fn revisao_risco_e23_duas_rodadas_vira_bloqueado_e_importar_recibo() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let fila_dir = tempfile::tempdir()?;
    let t0 = 1_800_000_000_000_i64;
    inserir_pessoa(&bancos, "leo@teste.local", "", None, true, "risco", t0).await?;
    let rev_id = inserir_funcionario(&bancos, "rev-codigo", "revisor", None, t0).await?;
    let dev_id = inserir_funcionario(&bancos, "dev-infra", "executor", Some(rev_id), t0).await?;
    let conv_id = inserir_conversa(
        &bancos,
        "leo@teste.local",
        "claude",
        "ses-dev",
        "trabalhando",
        Some(dev_id),
        "[]",
        t0,
    )
    .await?;

    let host_rel = Arc::new(HostReleaseMock::default());
    let svc_sub = ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        host_rel,
    );
    let chat = pessoa_chat("leo@teste.local");

    let decl = svc_sub
        .declarar_entrega_pelo_chat(
            &chat,
            conv_id,
            &EntradaDeclararEntrega {
                produto: "painel".to_owned(),
                repo: "produtos/painel".to_owned(),
                branch: "feat/login".to_owned(),
                sha: "abcdef1234567890".to_owned(),
                muda: "ajusta auth".to_owned(),
                alvo: "worker".to_owned(),
                testes: "ok".to_owned(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0,
        )
        .await?;
    assert_eq!(decl.revisao, "avaliando");

    let conv_rev = inserir_conversa(
        &bancos,
        "leo@teste.local",
        "claude",
        "ses-rev",
        "trabalhando",
        Some(rev_id),
        "[]",
        t0,
    )
    .await?;
    let host_rev = Arc::new(HostRevisaoMock {
        conv_rev_id: conv_rev,
        ..HostRevisaoMock::default()
    });
    let svc_rev = ServicoRevisaoRisco::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        fila_dir.path().to_path_buf(),
        Arc::clone(&host_rev) as Arc<dyn HostRevisaoRisco>,
    );

    // Importa recibo tocando login -> promove para 'revisar'
    let chave = chave_do_diff(decl.entrega, "abcdef1234567890");
    let ok = svc_rev
        .importar_recibo_diff(
            "leo@teste.local",
            &ReciboDiff {
                chave,
                entrega: decl.entrega,
                ok: true,
                sha: Some("abcdef1234567890".to_owned()),
                arquivos: Some(vec!["src/auth/login.ts".to_owned()]),
                total: Some(1),
                base: Some("000000000000".to_owned()),
                erro: None,
            },
            t0 + 1_000,
        )
        .await?;
    assert!(ok);
    let e_rev = svc_sub.uma_entrega("leo@teste.local", decl.entrega).await?;
    assert_eq!(e_rev.revisao_estado, "revisar");

    // Inicia revisão rodada 1 -> 'em_revisao'
    let (_, slug, rod1, _) = svc_rev
        .iniciar_revisao_entrega("leo@teste.local", decl.entrega, None, None, t0 + 2_000)
        .await?;
    assert_eq!(slug, "rev-codigo");
    assert_eq!(rod1, 1);

    // Sem cenário em 'ajustes' -> recusa 400
    let sem_cen = svc_rev
        .revisar_pelo_chat(
            &chat,
            conv_rev,
            &EntradaRevisarChat {
                entrega: decl.entrega,
                parecer: "ajustes".to_owned(),
                resumo: "falta validar".to_owned(),
                achados: vec![AchadoEntrada::Estruturado(AchadoEstruturado {
                    arquivo: "src/auth/login.ts".to_owned(),
                    linha: Some(42),
                    gravidade: GravidadeAchado::Alto,
                    afirmacao: "bypass possível".to_owned(),
                    cenario: String::new(),
                })],
            },
            t0 + 3_000,
        )
        .await;
    assert_eq!(sem_cen.err().map(|e| e.status), Some(400));

    // Com cenário -> rodada 1 devolve 'ajustes' ao autor
    let r1 = svc_rev
        .revisar_pelo_chat(
            &chat,
            conv_rev,
            &EntradaRevisarChat {
                entrega: decl.entrega,
                parecer: "ajustes".to_owned(),
                resumo: "corrigir token".to_owned(),
                achados: vec![AchadoEntrada::Estruturado(AchadoEstruturado {
                    arquivo: "src/auth/login.ts".to_owned(),
                    linha: Some(42),
                    gravidade: GravidadeAchado::Alto,
                    afirmacao: "bypass possível".to_owned(),
                    cenario: "enviar header vazio".to_owned(),
                })],
            },
            t0 + 4_000,
        )
        .await?;
    assert_eq!(r1.parecer, "ajustes");
    assert!(r1.devolvido);

    // Rodada 2 com 'ajustes' promove automaticamente para 'bloqueado'
    let (_, _, rod2, _) = svc_rev
        .iniciar_revisao_entrega("leo@teste.local", decl.entrega, None, None, t0 + 5_000)
        .await?;
    assert_eq!(rod2, 2);
    let r2 = svc_rev
        .revisar_pelo_chat(
            &chat,
            conv_rev,
            &EntradaRevisarChat {
                entrega: decl.entrega,
                parecer: "ajustes".to_owned(),
                resumo: "ainda vulnerável".to_owned(),
                achados: vec![AchadoEntrada::Estruturado(AchadoEstruturado {
                    arquivo: "src/auth/login.ts".to_owned(),
                    linha: Some(42),
                    gravidade: GravidadeAchado::Critico,
                    afirmacao: "segue quebrando".to_owned(),
                    cenario: "token expirado aceito".to_owned(),
                })],
            },
            t0 + 6_000,
        )
        .await?;
    assert_eq!(r2.parecer, "bloqueado");
    let e_fin = svc_sub.uma_entrega("leo@teste.local", decl.entrega).await?;
    assert_eq!(e_fin.revisao_estado, "bloqueado");
    Ok(())
}

// ── 4. Paridade comportamental de `fiscal_git` via `RunnerGit` mock ─────────────────────────

struct RunnerGitMock {
    respostas: BTreeMap<String, SaidaGit>,
}

impl RunnerGit for RunnerGitMock {
    fn rodar(&self, _repo_dir: &Path, args: &[&str], _timeout_ms: u64) -> SaidaGit {
        let key = args.join(" ");
        self.respostas.get(&key).cloned().unwrap_or(SaidaGit {
            status: Some(1),
            stdout: String::new(),
            stderr: format!("sem mock para: {key}"),
            timeout: false,
        })
    }
}

#[test]
fn fiscal_git_detecta_ja_na_main_empilhamento_colisao_migracao_e_conflito() -> Res {
    let tmp = tempfile::tempdir()?;
    let sha1 = "1111111111111111111111111111111111111111";
    let sha2 = "2222222222222222222222222222222222222222";
    let sha3 = "3333333333333333333333333333333333333333";
    let sha4 = "4444444444444444444444444444444444444444";
    let sha_main = "0000000000000000000000000000000000000000";

    let mut m = BTreeMap::new();
    let ok = |out: &str| SaidaGit {
        status: Some(0),
        stdout: out.to_owned(),
        stderr: String::new(),
        timeout: false,
    };
    let fail = |out: &str| SaidaGit {
        status: Some(1),
        stdout: out.to_owned(),
        stderr: String::new(),
        timeout: false,
    };

    m.insert(
        "rev-parse --verify --quiet refs/remotes/origin/main^{commit}".to_owned(),
        ok(sha_main),
    );
    m.insert(
        format!("rev-parse --verify --quiet {sha1}^{{commit}}"),
        ok(sha1),
    );
    m.insert(
        format!("rev-parse --verify --quiet {sha2}^{{commit}}"),
        ok(sha2),
    );
    m.insert(
        format!("rev-parse --verify --quiet {sha3}^{{commit}}"),
        ok(sha3),
    );
    m.insert(
        format!("rev-parse --verify --quiet {sha4}^{{commit}}"),
        ok(sha4),
    );

    // e1 já está na main; e2, e3 e e4 não
    m.insert(
        format!("merge-base --is-ancestor {sha1} refs/remotes/origin/main"),
        ok(""),
    );
    m.insert(
        format!("merge-base --is-ancestor {sha2} refs/remotes/origin/main"),
        fail(""),
    );
    m.insert(
        format!("merge-base --is-ancestor {sha3} refs/remotes/origin/main"),
        fail(""),
    );
    m.insert(
        format!("merge-base --is-ancestor {sha4} refs/remotes/origin/main"),
        fail(""),
    );

    m.insert(
        format!("rev-list --count refs/remotes/origin/main..{sha2}"),
        ok("1"),
    );
    m.insert(
        format!("rev-list --count refs/remotes/origin/main..{sha3}"),
        ok("2"),
    );
    m.insert(
        format!("rev-list --count refs/remotes/origin/main..{sha4}"),
        ok("1"),
    );
    m.insert(
        format!("diff --name-only refs/remotes/origin/main...{sha2}"),
        ok("src/app.ts\nmigracoes/047-a.sql"),
    );
    m.insert(
        format!("diff --name-only refs/remotes/origin/main...{sha3}"),
        ok("src/outro.ts\nmigracoes/047-b.sql"),
    );
    m.insert(
        format!("diff --name-only refs/remotes/origin/main...{sha4}"),
        ok("src/app.ts"),
    );
    // e3 empilha em e2; e4 é independente
    m.insert(
        format!("merge-base --independent {sha2} {sha3} {sha4}"),
        ok(&format!("{sha3}\n{sha4}")),
    );
    m.insert(format!("merge-base --is-ancestor {sha2} {sha3}"), ok(""));
    // merge-tree entre e2 e e4 conflita em src/app.ts; e3 e e4 juntam limpo
    m.insert(
        format!("merge-tree --write-tree --name-only {sha2} {sha4}"),
        fail(&format!("{sha_main}\nsrc/app.ts\n\nCONFLICT (content)")),
    );
    m.insert(
        format!("merge-tree --write-tree --name-only {sha3} {sha4}"),
        ok(sha_main),
    );

    let runner = RunnerGitMock { respostas: m };
    let candidatas = vec![
        CandidataGit {
            id: 1,
            branch: "feat/1".to_owned(),
            sha: sha1.to_owned(),
            estado: "pronta".to_owned(),
            via: ViaSubida::Release,
            migracao: String::new(),
        },
        CandidataGit {
            id: 2,
            branch: "feat/2".to_owned(),
            sha: sha2.to_owned(),
            estado: "pronta".to_owned(),
            via: ViaSubida::Release,
            migracao: String::new(),
        },
        CandidataGit {
            id: 3,
            branch: "feat/3".to_owned(),
            sha: sha3.to_owned(),
            estado: "pronta".to_owned(),
            via: ViaSubida::Release,
            migracao: String::new(),
        },
        CandidataGit {
            id: 4,
            branch: "feat/4".to_owned(),
            sha: sha4.to_owned(),
            estado: "pronta".to_owned(),
            via: ViaSubida::Release,
            migracao: String::new(),
        },
    ];

    let relogio = || 1_800_000_000_000_i64;
    let prova = inspecionar_git_repo(&OpcoesInspecaoGit {
        produto: "bot",
        repo: "produtos/bot",
        repo_dir: Some(tmp.path()),
        candidatas: &candidatas,
        runner: &runner,
        relogio: &relogio,
        orcamento_ms: 30_000,
        max_candidatas: 10,
    });
    assert!(prova.entregas[0].ja_na_main);
    assert_eq!(prova.entregas[2].depende_de, vec![2]);
    assert!(
        prova.conflitos.iter().any(|c| c.tipo == "migracao"),
        "deve detectar colisão de prefixo de migração 047"
    );
    assert!(
        prova
            .conflitos
            .iter()
            .any(|c| c.tipo == "merge_tree" && c.arquivos == vec!["src/app.ts"]),
        "deve detectar conflito de merge_tree em src/app.ts"
    );
    Ok(())
}

// ── 5. Paridade comportamental de `fiscal_subidas` (raio-X, cobrança, propor_acao, 1-clique) ──

#[tokio::test]
async fn fiscal_subidas_diagnostico_cobrar_cooldown_propor_acao_e_executar_1_clique() -> Res {
    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    inserir_pessoa(
        &bancos,
        "leo@teste.local",
        "sem_migracao",
        Some(t0 - 1_000_000),
        true,
        "",
        t0,
    )
    .await?;
    let func_fiscal =
        inserir_funcionario(&bancos, SLUG_FISCAL_SUBIDAS, "coordenador", None, t0).await?;
    let conv_fiscal = inserir_conversa(
        &bancos,
        "leo@teste.local",
        "claude",
        "ses-fiscal",
        "trabalhando",
        Some(func_fiscal),
        "[]",
        t0,
    )
    .await?;
    let conv_dona = inserir_conversa(
        &bancos,
        "leo@teste.local",
        "claude",
        "ses-dona",
        "parada",
        None,
        "[]",
        t0 - 15 * 60_000,
    )
    .await?;

    let host_rel = Arc::new(HostReleaseMock::default());
    let svc_sub = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        host_rel,
    ));
    let host_fisc = Arc::new(HostFiscalMock {
        api_ok: true,
        ..HostFiscalMock::default()
    });
    let svc_fisc = ServicoFiscalSubidas::novo(
        Arc::clone(&svc_sub),
        Arc::clone(&host_fisc) as Arc<dyn HostFiscalSubidas>,
    );

    let chat = pessoa_chat("leo@teste.local");
    let tela = pessoa_tela("leo@teste.local");

    // Cria entrega 1 (em subindo parada com watchdog esgotado) + entrega 2 (pronta elegível para juntar no lote)
    let e1 = svc_sub
        .declarar_entrega_pelo_chat(
            &chat,
            conv_dona,
            &EntradaDeclararEntrega {
                produto: "painel".to_owned(),
                repo: "produtos/painel".to_owned(),
                branch: "feat/1".to_owned(),
                sha: "1111111aaaaa".to_owned(),
                muda: "fix 1".to_owned(),
                alvo: "worker".to_owned(),
                testes: String::new(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0 - 20 * 60_000,
        )
        .await?;
    let e2 = svc_sub
        .declarar_entrega_pelo_chat(
            &chat,
            conv_dona,
            &EntradaDeclararEntrega {
                produto: "painel".to_owned(),
                repo: "produtos/painel".to_owned(),
                branch: "feat/2".to_owned(),
                sha: "2222222bbbbb".to_owned(),
                muda: "fix 2".to_owned(),
                alvo: "worker".to_owned(),
                testes: String::new(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0 - 10 * 60_000,
        )
        .await?;

    // Coloca e1 em subindo via lote + grava watchdog esgotado em empresa_config
    let lote_ant = svc_sub
        .aprovar_lote(
            &tela,
            &EntradaAprovarLote {
                entregas: vec![e1.entrega],
                auto: false,
            },
            t0 - 15 * 60_000,
        )
        .await?;
    svc_sub
        .mandar_lote(&tela, lote_ant, true, t0 - 15 * 60_000)
        .await?;

    let wd_json = json!({
        "email": "leo@teste.local",
        "entregaId": e1.entrega,
        "loteId": lote_ant,
        "conversaId": conv_dona,
        "mandadaEm": t0 - 15 * 60_000,
        "estado": "esgotada",
        "motivo": "silencio",
        "tentativas": 2,
        "maxTentativas": 2,
        "ultimoErro": "travou no preflight",
        "ultimaTentativaEm": t0 - 2 * 60_000,
        "atualizadoEm": t0 - 2 * 60_000,
    })
    .to_string();
    sqlx::query("INSERT INTO empresa_config (chave, valor, atualizado_em) VALUES (?, ?, ?)")
        .bind(chave_watchdog_subida(e1.entrega))
        .bind(&wd_json)
        .bind(t0)
        .execute(&bancos.nucleo.pool)
        .await?;

    // 1. Diagnóstico identifica subindo_paradas (watchdog_esgotada) + ações prontas com rótulo canônico
    let diag = svc_fisc
        .diagnosticar_subidas(Some("leo@teste.local"), None, t0)
        .await?;
    assert!(necessita_atencao(&diag));
    assert_eq!(diag.subindo_paradas.len(), 1);
    assert_eq!(diag.subindo_paradas[0].motivo, "watchdog_esgotada");
    assert_eq!(diag.subindo_paradas[0].gravidade, "critica");
    assert!(formatar_diagnostico_texto(&diag).contains("CRÍTICA/SUBINDO"));

    // 2. Cobrar conversa dona + respeitar cooldown na 2ª chamada imediata
    let cob1 = svc_fisc
        .cobrar(
            &chat,
            &EntradaCobrarFiscal {
                entrega: Some(e2.entrega),
                lote: None,
                conversa: None,
                motivo: Some("acompanhamento".to_owned()),
                mensagem: "Verifique o estado da sua entrega.".to_owned(),
            },
            t0,
        )
        .await?;
    assert!(cob1.ok);
    assert!(!cob1.cooldown);

    let cob2 = svc_fisc
        .cobrar(
            &chat,
            &EntradaCobrarFiscal {
                entrega: Some(e2.entrega),
                lote: None,
                conversa: None,
                motivo: Some("acompanhamento".to_owned()),
                mensagem: "Verifique o estado da sua entrega.".to_owned(),
            },
            t0 + 60_000,
        )
        .await?;
    assert!(!cob2.ok);
    assert!(cob2.cooldown);

    // 3. propor_acao gera rótulo canônico no servidor + deduplica na 2ª chamada
    let prop1 = svc_fisc
        .propor_acao(
            &chat,
            conv_fiscal,
            &EntradaProporAcao {
                pergunta: "Subida #1 esgotou watchdog; voltar e subir em lote com #2?".to_owned(),
                titulo: Some("Destravar painel".to_owned()),
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::VoltarESubirLote,
                    entregas: vec![e1.entrega, e2.entrega],
                    parar_conversa: Some(true),
                }],
            },
            t0,
        )
        .await?;
    assert!(!prop1.duplicada);
    assert_eq!(
        prop1.opcoes[0],
        format!("Voltar #{} e subir lote (2)", e1.entrega)
    );

    let prop2 = svc_fisc
        .propor_acao(
            &chat,
            conv_fiscal,
            &EntradaProporAcao {
                pergunta: "Mesma ação".to_owned(),
                titulo: None,
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::VoltarESubirLote,
                    entregas: vec![e2.entrega, e1.entrega],
                    parar_conversa: Some(true),
                }],
            },
            t0 + 1_000,
        )
        .await?;
    assert!(prop2.duplicada);
    assert_eq!(prop2.duvida_id, prop1.duvida_id);

    // 4. Fail-closed 503: se lote antigo tem conversa executora rodando e parar_conversa falha, NADA muda!
    let conv_rel_ant = inserir_conversa(
        &bancos,
        "leo@teste.local",
        "claude",
        "ses-rel-travada",
        "trabalhando",
        None,
        "[]",
        t0,
    )
    .await?;
    sqlx::query("UPDATE conversas SET rodando = 1 WHERE id = ?")
        .bind(conv_rel_ant)
        .execute(&bancos.nucleo.pool)
        .await?;
    sqlx::query("UPDATE lotes SET sessao = 'ses-rel-travada' WHERE id = ?")
        .bind(lote_ant)
        .execute(&bancos.nucleo.pool)
        .await?;
    if let Ok(mut f) = host_fisc.falhar_parar.lock() {
        *f = true;
    }

    let err_503 = svc_fisc
        .executar_acao_fiscal(
            &tela,
            &EntradaExecutarAcao {
                acao: TipoAcaoFiscal::VoltarESubirLote,
                entregas: vec![e1.entrega, e2.entrega],
                parar_conversa: Some(true),
                duvida_id: Some(prop1.duvida_id),
            },
            t0 + 2_000,
        )
        .await;
    assert_eq!(err_503.err().map(|e| e.status), Some(503));
    // Confirma que e1 continua intacta em 'subindo' e a dúvida continua 'aberta'
    assert_eq!(
        svc_sub
            .uma_entrega("leo@teste.local", e1.entrega)
            .await?
            .estado,
        "subindo"
    );
    let est_duv: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?")
        .bind(prop1.duvida_id)
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(est_duv, "aberta");

    // 5. Parada bem-sucedida executa voltar_e_subir_lote, dispara novo lote, limpa watchdog e fecha dúvida
    if let Ok(mut f) = host_fisc.falhar_parar.lock() {
        *f = false;
    }
    let exec = svc_fisc
        .executar_acao_fiscal(
            &tela,
            &EntradaExecutarAcao {
                acao: TipoAcaoFiscal::VoltarESubirLote,
                entregas: vec![e1.entrega, e2.entrega],
                parar_conversa: Some(true),
                duvida_id: Some(prop1.duvida_id),
            },
            t0 + 3_000,
        )
        .await?;
    assert!(exec.ok);
    assert!(exec.lote.is_some());
    assert!(exec.disparado);
    assert!(exec.duvida_fechada);
    assert_eq!(exec.conversas_paradas, vec![conv_rel_ant]);
    assert!(
        ler_estados_watchdog_subidas(&bancos.nucleo.pool, Some("leo@teste.local"))
            .await?
            .is_empty()
    );

    let est_duv2: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?")
        .bind(prop1.duvida_id)
        .fetch_one(&bancos.nucleo.pool)
        .await?;
    assert_eq!(est_duv2, "entregue");

    // Resumo usa cache TTL
    let r1 = svc_fisc.resumo(&tela, t0 + 4_000).await?;
    let r2 = svc_fisc.resumo(&tela, t0 + 5_000).await?;
    assert_eq!(r1.gerado_em, r2.gerado_em);
    Ok(())
}

#[tokio::test]
async fn fiscal_voltar_aprovada_voltar_e_subir_lote_e_aprovar_dona_e_tentou() -> Res {
    assert_eq!(TipoAcaoFiscal::parse("aprovar")?, TipoAcaoFiscal::Aprovar);
    assert_eq!(TipoAcaoFiscal::Aprovar.as_str(), "aprovar");
    assert_eq!(
        rotulo_canonico_acao(TipoAcaoFiscal::Aprovar, &[2047], &[]),
        "Aprovar #2047 para subir"
    );
    assert_eq!(
        rotulo_canonico_acao(TipoAcaoFiscal::Aprovar, &[2047, 2083], &[]),
        "Aprovar #2047, #2083 para subir"
    );

    let (_tmp, bancos) = abrir_bancos_temp().await?;
    let t0 = 1_800_000_000_000_i64;
    inserir_pessoa(
        &bancos,
        "leo@teste.local",
        "sem_migracao",
        Some(t0 - 1_000_000),
        true,
        "",
        t0,
    )
    .await?;
    let func_chefe = inserir_funcionario(&bancos, SLUG_CHEFE, "coordenador", None, t0).await?;
    let conv_chefe = inserir_conversa(
        &bancos,
        "leo@teste.local",
        "claude",
        "ses-chefe-1",
        "trabalhando",
        Some(func_chefe),
        "[]",
        t0,
    )
    .await?;
    let conv_dona = inserir_conversa(
        &bancos,
        "leo@teste.local",
        "claude",
        "ses-dona-2047",
        "esperando",
        None,
        "[]",
        t0 - 10 * 60_000,
    )
    .await?;
    let conv_sem_sessao = inserir_conversa(
        &bancos,
        "leo@teste.local",
        "claude",
        "",
        "concluida",
        None,
        "[]",
        t0 - 10 * 60_000,
    )
    .await?;

    let host_rel = Arc::new(HostReleaseMock::default());
    let svc_sub = Arc::new(ServicoSubida::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        host_rel,
    ));
    let host_fisc = Arc::new(HostFiscalMock {
        api_ok: false, // prova que voltar `aprovada` não exige parada de conversa
        ..HostFiscalMock::default()
    });
    let svc_fisc = ServicoFiscalSubidas::novo(
        Arc::clone(&svc_sub),
        Arc::clone(&host_fisc) as Arc<dyn HostFiscalSubidas>,
    );

    let chat = pessoa_chat("leo@teste.local");
    let tela = pessoa_tela("leo@teste.local");

    // 1. Entrega e1 em lote preso em `aprovada` (sessao=NULL, mandado_em=NULL) + e2 pronta do mesmo produto.
    let e1 = svc_sub
        .declarar_entrega_pelo_chat(
            &chat,
            conv_dona,
            &EntradaDeclararEntrega {
                produto: "nerdofertas-mcp".to_owned(),
                repo: "produtos/nerdofertas-mcp".to_owned(),
                branch: "fix/a".to_owned(),
                sha: "1111111aaaaa".to_owned(),
                muda: "fix a".to_owned(),
                alvo: "worker".to_owned(),
                testes: String::new(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0 - 30 * 60_000,
        )
        .await?;
    let e2 = svc_sub
        .declarar_entrega_pelo_chat(
            &chat,
            conv_dona,
            &EntradaDeclararEntrega {
                produto: "nerdofertas-mcp".to_owned(),
                repo: "produtos/nerdofertas-mcp".to_owned(),
                branch: "fix/b".to_owned(),
                sha: "2222222bbbbb".to_owned(),
                muda: "fix b".to_owned(),
                alvo: "worker".to_owned(),
                testes: String::new(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0 - 20 * 60_000,
        )
        .await?;
    let lote_preso = svc_sub
        .aprovar_lote(
            &tela,
            &EntradaAprovarLote {
                entregas: vec![e1.entrega],
                auto: false,
            },
            t0 - 25 * 60_000,
        )
        .await?;
    assert_eq!(
        svc_sub
            .uma_entrega("leo@teste.local", e1.entrega)
            .await?
            .lote,
        Some(lote_preso)
    );

    // 1a. @chefe propõe Voltar sobre entrega em `aprovada` e titular executa 1-clique.
    let prop_voltar = svc_fisc
        .propor_acao(
            &chat,
            conv_chefe,
            &EntradaProporAcao {
                pergunta: "Destravar lote preso em aprovada?".to_owned(),
                titulo: Some("Voltar lote preso".to_owned()),
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::Voltar,
                    entregas: vec![e1.entrega],
                    parar_conversa: None,
                }],
            },
            t0,
        )
        .await?;
    assert_eq!(
        prop_voltar.opcoes[0],
        format!("Voltar #{} pra fila", e1.entrega)
    );
    let exec_voltar = svc_fisc
        .executar_acao_fiscal(
            &tela,
            &EntradaExecutarAcao {
                acao: TipoAcaoFiscal::Voltar,
                entregas: vec![e1.entrega],
                parar_conversa: None,
                duvida_id: Some(prop_voltar.duvida_id),
            },
            t0 + 1_000,
        )
        .await?;
    assert!(exec_voltar.ok);
    assert!(exec_voltar.duvida_fechada);
    let e1_depois = svc_sub.uma_entrega("leo@teste.local", e1.entrega).await?;
    assert_eq!(e1_depois.estado, "pronta");
    assert_eq!(e1_depois.estado_de, "pessoa");
    assert_eq!(e1_depois.lote, None);
    assert_eq!(e1_depois.aprovada_em, None);

    // 1b. Recoloca e1 em `aprovada` e testa VoltarESubirLote([e1, e2]) com e1 em `aprovada`.
    let lote_preso2 = svc_sub
        .aprovar_lote(
            &tela,
            &EntradaAprovarLote {
                entregas: vec![e1.entrega],
                auto: false,
            },
            t0 + 2_000,
        )
        .await?;
    let prop_lote = svc_fisc
        .propor_acao(
            &chat,
            conv_chefe,
            &EntradaProporAcao {
                pergunta: "Voltar aprovada e subir em lote com #2?".to_owned(),
                titulo: None,
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::VoltarESubirLote,
                    entregas: vec![e1.entrega, e2.entrega],
                    parar_conversa: None,
                }],
            },
            t0 + 3_000,
        )
        .await?;
    assert_eq!(
        prop_lote.opcoes[0],
        format!("Voltar #{} e subir lote (2)", e1.entrega)
    );
    assert_eq!(prop_lote.acoes[0].parar_conversa, None);

    let exec_lote = svc_fisc
        .executar_acao_fiscal(
            &tela,
            &EntradaExecutarAcao {
                acao: TipoAcaoFiscal::VoltarESubirLote,
                entregas: vec![e1.entrega, e2.entrega],
                parar_conversa: None,
                duvida_id: Some(prop_lote.duvida_id),
            },
            t0 + 4_000,
        )
        .await?;
    assert!(exec_lote.ok);
    assert!(exec_lote.disparado);
    assert!(exec_lote.duvida_fechada);
    let novo_lote = exec_lote.lote.expect("novo lote criado");
    assert_ne!(novo_lote, lote_preso2);
    for eid in [e1.entrega, e2.entrega] {
        let row = svc_sub.uma_entrega("leo@teste.local", eid).await?;
        assert_eq!(row.estado, "aprovada");
        assert_eq!(row.lote, Some(novo_lote));
        assert_eq!(row.aprovada_via, "tela");
    }

    // 2. TipoAcaoFiscal::Aprovar: entrega `sobe="dona"` + `falhou` + `auto_sha == sha` (`tentou`)
    //    junto com entrega `sobe="release"` de outro produto num único clique.
    let e_dona = svc_sub
        .declarar_entrega_pelo_chat(
            &chat,
            conv_dona,
            &EntradaDeclararEntrega {
                produto: "nota-do-afiliado".to_owned(),
                repo: "produtos/nota-do-afiliado".to_owned(),
                branch: "fix/nota-dona".to_owned(),
                sha: "3333333ccccc".to_owned(),
                muda: "fix nota".to_owned(),
                alvo: "worker".to_owned(),
                testes: String::new(),
                migracao: String::new(),
                sobe: "dona".to_owned(),
            },
            t0 + 5_000,
        )
        .await?;
    // Simula falha anterior que gravou auto_sha == sha (motivo `tentou`).
    sqlx::query(
        "UPDATE entregas SET estado = 'falhou', auto_sha = sha, resultado = 'falha temporária' WHERE id = ?",
    )
    .bind(e_dona.entrega)
    .execute(&bancos.nucleo.pool)
    .await?;

    let e_rel = svc_sub
        .declarar_entrega_pelo_chat(
            &chat,
            conv_sem_sessao,
            &EntradaDeclararEntrega {
                produto: "conta-do-afiliado".to_owned(),
                repo: "produtos/conta-do-afiliado".to_owned(),
                branch: "feat/conta".to_owned(),
                sha: "4444444ddddd".to_owned(),
                muda: "feat conta".to_owned(),
                alvo: "worker".to_owned(),
                testes: String::new(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0 + 5_100,
        )
        .await?;
    let e_dona_orfa = svc_sub
        .declarar_entrega_pelo_chat(
            &chat,
            conv_sem_sessao,
            &EntradaDeclararEntrega {
                produto: "painel-orfao".to_owned(),
                repo: "produtos/painel".to_owned(),
                branch: "fix/orfao".to_owned(),
                sha: "5555555eeeee".to_owned(),
                muda: "fix orfao".to_owned(),
                alvo: "worker".to_owned(),
                testes: String::new(),
                migracao: String::new(),
                sobe: "dona".to_owned(),
            },
            t0 + 5_200,
        )
        .await?;

    // 2a. `dona` sem sessão ativa na conversa recusa com 409 no propor_acao.
    assert_eq!(
        svc_fisc
            .propor_acao(
                &chat,
                conv_chefe,
                &EntradaProporAcao {
                    pergunta: "Aprovar dona órfã?".to_owned(),
                    titulo: None,
                    contexto: None,
                    acoes: vec![AcaoFiscalEntrada {
                        acao: TipoAcaoFiscal::Aprovar,
                        entregas: vec![e_dona_orfa.entrega],
                        parar_conversa: None,
                    }],
                },
                t0 + 6_000,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(409)
    );

    // 2b. Duas entregas do mesmo produto em `aprovar` recusam com 400.
    let e_rel2 = svc_sub
        .declarar_entrega_pelo_chat(
            &chat,
            conv_dona,
            &EntradaDeclararEntrega {
                produto: "conta-do-afiliado".to_owned(),
                repo: "produtos/conta-do-afiliado".to_owned(),
                branch: "feat/conta-2".to_owned(),
                sha: "6666666fffff".to_owned(),
                muda: "feat conta 2".to_owned(),
                alvo: "worker".to_owned(),
                testes: String::new(),
                migracao: String::new(),
                sobe: "release".to_owned(),
            },
            t0 + 5_300,
        )
        .await?;
    assert_eq!(
        svc_fisc
            .propor_acao(
                &chat,
                conv_chefe,
                &EntradaProporAcao {
                    pergunta: "Aprovar duas do mesmo produto?".to_owned(),
                    titulo: None,
                    contexto: None,
                    acoes: vec![AcaoFiscalEntrada {
                        acao: TipoAcaoFiscal::Aprovar,
                        entregas: vec![e_rel.entrega, e_rel2.entrega],
                        parar_conversa: None,
                    }],
                },
                t0 + 6_100,
            )
            .await
            .err()
            .map(|e| e.status),
        Some(400)
    );

    // 2c. @chefe propõe Aprovar [e_dona (falhou+tentou+dona), e_rel (release sem sessão dona)] e titular executa.
    let prop_aprov = svc_fisc
        .propor_acao(
            &chat,
            conv_chefe,
            &EntradaProporAcao {
                pergunta: "Aprovar nota-do-afiliado (dona) e conta-do-afiliado (release)?"
                    .to_owned(),
                titulo: Some("Aprovar pendências".to_owned()),
                contexto: None,
                acoes: vec![AcaoFiscalEntrada {
                    acao: TipoAcaoFiscal::Aprovar,
                    entregas: vec![e_dona.entrega, e_rel.entrega],
                    parar_conversa: None,
                }],
            },
            t0 + 7_000,
        )
        .await?;
    assert_eq!(
        prop_aprov.opcoes[0],
        format!("Aprovar #{}, #{} para subir", e_dona.entrega, e_rel.entrega)
    );

    let exec_aprov = svc_fisc
        .executar_acao_fiscal(
            &tela,
            &EntradaExecutarAcao {
                acao: TipoAcaoFiscal::Aprovar,
                entregas: vec![e_dona.entrega, e_rel.entrega],
                parar_conversa: None,
                duvida_id: Some(prop_aprov.duvida_id),
            },
            t0 + 8_000,
        )
        .await?;
    assert!(exec_aprov.ok);
    assert!(exec_aprov.duvida_fechada);
    assert!(exec_aprov.disparado);
    let lote_rel = exec_aprov.lote.expect("lote criado para entrega release");

    let dona_row = svc_sub
        .uma_entrega("leo@teste.local", e_dona.entrega)
        .await?;
    assert_eq!(dona_row.estado, "aprovada");
    assert_eq!(dona_row.estado_de, "pessoa");
    assert_eq!(dona_row.aprovada_via, "tela");
    assert_eq!(dona_row.lote, None);
    assert_eq!(dona_row.resultado, "");

    let rel_row = svc_sub
        .uma_entrega("leo@teste.local", e_rel.entrega)
        .await?;
    assert_eq!(rel_row.estado, "aprovada");
    assert_eq!(rel_row.estado_de, "pessoa");
    assert_eq!(rel_row.aprovada_via, "tela");
    assert_eq!(rel_row.lote, Some(lote_rel));
    Ok(())
}
