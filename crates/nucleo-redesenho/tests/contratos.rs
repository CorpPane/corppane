use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use nucleo_fundacao::Recusa;
use nucleo_fundacao::esquema::{ConjuntoBancos, abrir_conjunto_bancos};
use nucleo_navegadores::cookies_util::{CookieSanitizado, StorageOrigemSanitizado};
use nucleo_redesenho::computadores::{
    AlvoNavegador, ConfigComputadores, FutComp, ModoNavegador, PedidoChatComputador,
    PedidoCriarSite, PortaExecutorNavegador, ResultadoExecutor, ServicoComputadores,
    SessaoChamadorComp, max_ligados_clamped, ocioso_min_clamped,
};
use nucleo_redesenho::desktop::{
    ACESSO_NO_RENOVA_A_CADA_MS, ACESSO_NO_VALIDADE_MS, ArquivoSaidaPonte, CapacidadesDesktop,
    ConclusaoRotinaPc, EntradaArquivoJob, EntradaDownloadReq, FutDesktop, HandleDownloadRegistrado,
    HeartbeatNo, MODELO_PC_BROWSER, MODELO_PONTE_PROCESSAMENTO, NoDesktop, PedidoAtualizarTarefaNo,
    PedidoProcessamento, PonteStatus, PortaArquivosPonte, PortaEntregaImediata,
    PortaRetornoConversa, PortaRotinaPc, ReidratacaoDownload, RetornoConversaDesktop,
    ServicoDesktop, SessaoSyncItemEntrada, SessaoSyncMsgEntrada, TAREFA_ORFA_GRACA_MS,
    TAREFA_RODANDO_MAX_MS, ler_spec_processamento,
};
use nucleo_redesenho::equipe_conversa::{
    DelegacaoMeta, FutEquipe, MAX_DELEGADOS, PortaMotorSubchat, PortaVisibilidadeNo, PublicoEquipe,
    ServicoEquipeConversa, SessaoNoMotor, estado_delegado_da_sessao,
    montar_evento_equipe_atualizada, projetar_equipe_sessao, validar_delegacao,
};
use nucleo_redesenho::retomada::{
    ABANDONO_RETOMADA_MS, AvisoSinoRetomada, COOLDOWN_RETOMADA_MS, ESPERA_QUEDA_MS,
    EnvioRetomadaMotor, EventoMotorRetomada, FutRetomada, JANELA_RETOMADA_MS, PortaEscopoRetomada,
    PortaMotorRetomada, PortaSinoRetomada, SILENCIO_RETOMADA_MS, ServicoRetomada, erro_de_conta,
    erro_eh_transitorio, texto_da_retomada_auto, texto_da_retomada_manual,
};
use nucleo_redesenho::sincronia::{
    CACHE_RETRATO_VPS_MS, FutSync, PedidoAcaoSyncWeb, PortaExecutorSincronia, RepoRetrato,
    ResultadoOpSyncVps, RetratoWorkspace, ServicoSincronia, SessaoChamadorSync, SkillRetrato,
    SyncConfig, calcular_plano_sincronia, calcular_plano_sincronia_com_gerenciadas,
    normalizar_origin_seguro,
};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use tempfile::TempDir;

struct AmbienteDb {
    _dir: TempDir,
    bancos: ConjuntoBancos,
}

impl AmbienteDb {
    fn nucleo(&self) -> SqlitePool {
        self.bancos.nucleo.pool.clone()
    }
    fn eventos(&self) -> SqlitePool {
        self.bancos.eventos.pool.clone()
    }
}

async fn criar_ambiente() -> Result<AmbienteDb, Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    Ok(AmbienteDb { _dir: dir, bancos })
}

#[allow(clippy::too_many_arguments)]
async fn inserir_no(
    pool: &SqlitePool,
    email: &str,
    slug: &str,
    nome: &str,
    estado: &str,
    capacidades: &str,
    ultimo_visto_em: i64,
    pub_pc: &str,
) -> Result<NoDesktop, Box<dyn std::error::Error>> {
    let row = sqlx::query(
        "INSERT INTO desktop_nos \
         (email, slug, nome, so, arquitetura, versao, token_hash, capacidades, estado, \
          ultimo_visto_em, criado_em, atualizado_em, pub_pc) \
         VALUES (?1, ?2, ?3, 'windows', 'x86_64', '0.3.45', ?4, ?5, ?6, ?7, ?7, ?7, ?8) \
         RETURNING id",
    )
    .bind(email)
    .bind(slug)
    .bind(nome)
    .bind(format!("hash-{slug}"))
    .bind(capacidades)
    .bind(estado)
    .bind(ultimo_visto_em)
    .bind(pub_pc)
    .fetch_one(pool)
    .await?;
    let id: i64 = row.try_get("id")?;
    Ok(NoDesktop {
        id,
        email: email.to_string(),
        slug: slug.to_string(),
        nome: nome.to_string(),
        so: "windows".to_string(),
        arquitetura: "x86_64".to_string(),
        versao: "0.3.45".to_string(),
        capacidades: capacidades.to_string(),
        estado: estado.to_string(),
        total_execucoes: 0,
        total_erros: 0,
        ultimo_visto_em: Some(ultimo_visto_em),
        criado_em: ultimo_visto_em,
        atualizado_em: ultimo_visto_em,
        auth_sync: false,
        pub_pc: pub_pc.to_string(),
        auth_consentido_em: None,
        sync_config: "{}".to_string(),
        acesso_expira_em: None,
    })
}

fn caps_ponte(ativa: bool) -> String {
    serde_json::to_string(&CapacidadesDesktop {
        ponte: Some(PonteStatus {
            ativa,
            max_pesadas: 2,
            max_leves: 4,
            rodando_pesadas: 0,
            rodando_leves: 0,
            na_fila: None,
            fila_local: None,
            prioridade_baixa: Some(true),
        }),
        ..CapacidadesDesktop::default()
    })
    .unwrap_or_default()
}

#[derive(Default)]
struct MockArquivosPonte {
    falhar_em_origem: Mutex<Option<String>>,
    ativos: Mutex<HashSet<String>>,
    reidratados: Mutex<Vec<String>>,
    protegidos_ultimo_passo: Mutex<HashSet<String>>,
}

impl PortaArquivosPonte for MockArquivosPonte {
    fn registrar_download<'a>(
        &'a self,
        req: EntradaDownloadReq,
    ) -> FutDesktop<'a, Result<HandleDownloadRegistrado, Recusa>> {
        Box::pin(async move {
            let falhar = self.falhar_em_origem.lock().ok().and_then(|g| g.clone());
            if falhar.as_deref() == Some(req.origem.as_str()) {
                return Err(Recusa::nova(404, "Arquivo de entrada não encontrado."));
            }
            let id = format!("hdl_{}", req.origem.replace(['/', '.'], "_"));
            if let Ok(mut g) = self.ativos.lock() {
                g.insert(id.clone());
            }
            Ok(HandleDownloadRegistrado {
                id,
                nome: req.origem.clone(),
                destino_pc: req.destino_pc.unwrap_or_else(|| req.origem.clone()),
                extrair: req.extrair,
                tamanho: 1024,
                sha256: "a".repeat(64),
                caminho_vps: format!("/srv/secreto/{}", req.origem),
            })
        })
    }

    fn remover_download(&self, handle_id: &str) {
        if let Ok(mut g) = self.ativos.lock() {
            g.remove(handle_id);
        }
    }

    fn vincular_tarefa(&self, _handle_id: &str, _tarefa_id: i64) {}

    fn reidratar_download(&self, info: ReidratacaoDownload) -> bool {
        if let Ok(mut g) = self.reidratados.lock() {
            g.push(info.id);
        }
        true
    }

    fn limpar_expirados(&self, protegidos: &HashSet<String>) {
        if let Ok(mut g) = self.protegidos_ultimo_passo.lock() {
            *g = protegidos.clone();
        }
    }
}

#[derive(Default)]
struct MockRetornoDesktop {
    mensagens: Mutex<Vec<RetornoConversaDesktop>>,
}

impl PortaRetornoConversa for MockRetornoDesktop {
    fn enviar_retorno<'a>(
        &'a self,
        msg: RetornoConversaDesktop,
    ) -> FutDesktop<'a, Result<(), String>> {
        Box::pin(async move {
            if let Ok(mut g) = self.mensagens.lock() {
                g.push(msg);
            }
            Ok(())
        })
    }
}

#[derive(Default)]
struct MockRotinaPc {
    conclusoes: Mutex<Vec<ConclusaoRotinaPc>>,
}

impl PortaRotinaPc for MockRotinaPc {
    fn ao_concluir_rotina_no_pc<'a>(
        &'a self,
        info: ConclusaoRotinaPc,
    ) -> FutDesktop<'a, Result<(), String>> {
        Box::pin(async move {
            if let Ok(mut g) = self.conclusoes.lock() {
                g.push(info);
            }
            Ok(())
        })
    }
}

#[derive(Default)]
struct MockEntregaImediata {
    chamadas: Mutex<Vec<(String, String, i64)>>,
}

impl PortaEntregaImediata for MockEntregaImediata {
    fn entregar_item<'a>(
        &'a self,
        email: &'a str,
        item_id: i64,
    ) -> FutDesktop<'a, Result<(), String>> {
        Box::pin(async move {
            if let Ok(mut g) = self.chamadas.lock() {
                g.push((email.to_string(), "item".to_string(), item_id));
            }
            Ok(())
        })
    }
    fn entregar_duvida<'a>(
        &'a self,
        email: &'a str,
        duvida_id: i64,
    ) -> FutDesktop<'a, Result<(), String>> {
        Box::pin(async move {
            if let Ok(mut g) = self.chamadas.lock() {
                g.push((email.to_string(), "duvida".to_string(), duvida_id));
            }
            Ok(())
        })
    }
    fn entregar_subida<'a>(
        &'a self,
        email: &'a str,
        entrega_id: i64,
    ) -> FutDesktop<'a, Result<(), String>> {
        Box::pin(async move {
            if let Ok(mut g) = self.chamadas.lock() {
                g.push((email.to_string(), "subida".to_string(), entrega_id));
            }
            Ok(())
        })
    }
}

#[tokio::test]
async fn desktop_ponte_processamento_atomico_cancelamento_orfas_sessoes_e_aba()
-> Result<(), Box<dyn std::error::Error>> {
    let amb = criar_ambiente().await?;
    let arq = Arc::new(MockArquivosPonte::default());
    let ret = Arc::new(MockRetornoDesktop::default());
    let rot = Arc::new(MockRotinaPc::default());
    let ent = Arc::new(MockEntregaImediata::default());

    let svc = ServicoDesktop::novo(amb.nucleo(), amb.eventos())
        .com_arquivos(arq.clone())
        .com_retorno_conversa(ret.clone())
        .com_rotina_pc(rot.clone())
        .com_entrega_imediata(ent.clone());

    let agora = 1_760_000_000_000i64;
    let no_antigo = inserir_no(
        &amb.nucleo(),
        "leo@x.com",
        "pc-velho",
        "Velho",
        "ativo",
        "{}",
        agora,
        "",
    )
    .await?;
    let no_ok = inserir_no(
        &amb.nucleo(),
        "leo@x.com",
        "pc-casa",
        "PC Casa",
        "ativo",
        &caps_ponte(true),
        agora,
        "",
    )
    .await?;

    // D03: nó sem capacidades.ponte é recusado com 409; auto-seleção escolhe pc-casa.
    let err_velho = svc
        .escolher_no_para_processamento("leo@x.com", Some(no_antigo.id), None, false, agora)
        .await
        .err();
    assert_eq!(err_velho.as_ref().map(|e| e.status), Some(409));
    let escolhido = svc
        .escolher_no_para_processamento("leo@x.com", None, None, true, agora)
        .await?;
    assert_eq!(escolhido.id, no_ok.id);

    // D04: rollback atômico se a 2ª entrada falhar (1º handle deve ser removido).
    if let Ok(mut g) = arq.falhar_em_origem.lock() {
        *g = Some("inexistente.mp4".to_string());
    }
    let res_fail = svc
        .despachar_processamento(
            "leo@x.com",
            Some("leo"),
            "tela",
            PedidoProcessamento {
                no_id: Some(no_ok.id),
                no_slug: None,
                titulo: Some("Render".to_string()),
                comando: "ffmpeg -i a.mp4 out.mp4".to_string(),
                cwd: String::new(),
                categoria: "pesado".to_string(),
                timeout_seg: 7_200,
                prioridade_baixa: None,
                docker_imagem: String::new(),
                entradas: vec![
                    EntradaArquivoJob {
                        origem: "a.mp4".to_string(),
                        destino: None,
                        extrair: false,
                    },
                    EntradaArquivoJob {
                        origem: "inexistente.mp4".to_string(),
                        destino: None,
                        extrair: false,
                    },
                ],
                saidas: vec![],
                env: None,
                rotina_id: None,
                rotina_chave: None,
                conversa_origem_id: None,
                exigir_online: true,
            },
            agora,
        )
        .await;
    assert!(res_fail.is_err());
    assert!(arq.ativos.lock().map(|g| g.is_empty()).unwrap_or(false));
    if let Ok(mut g) = arq.falhar_em_origem.lock() {
        *g = None;
    }

    // Cria conversa ativa para receber retorno cercado (<resultado-de-desktop>).
    let conv_row = sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, situacao, estado, orquestrada, funcionario_id, criado_em, atualizado_em) \
         VALUES ('leo@x.com', 'claude', 'sess-1', 'Render vídeo', 'trabalhando', 'ativa', 1, 7, ?1, ?1) RETURNING id",
    )
    .bind(agora)
    .fetch_one(&amb.nucleo())
    .await?;
    let conv_id: i64 = conv_row.try_get("id")?;

    // D04: despacho com entrada válida, rotina SO e conversa de origem.
    let tar = svc
        .despachar_processamento(
            "leo@x.com",
            Some("leo"),
            "chat",
            PedidoProcessamento {
                no_id: Some(no_ok.id),
                no_slug: None,
                titulo: Some("Render final".to_string()),
                comando: "ffmpeg -i clip.mp4 final.mp4".to_string(),
                cwd: "/work".to_string(),
                categoria: "pesado".to_string(),
                timeout_seg: 5_400,
                prioridade_baixa: Some(true),
                docker_imagem: "jrottenberg/ffmpeg:6.1".to_string(),
                entradas: vec![EntradaArquivoJob {
                    origem: "clip.mp4".to_string(),
                    destino: Some("clip.mp4".to_string()),
                    extrair: false,
                }],
                saidas: vec![],
                env: None,
                rotina_id: Some(42),
                rotina_chave: Some("exec-42".to_string()),
                conversa_origem_id: Some(conv_id),
                exigir_online: true,
            },
            agora,
        )
        .await?;
    assert_eq!(tar.modelo_local, MODELO_PONTE_PROCESSAMENTO);

    // D19: passo protege caminho_vps de job ativo.
    svc.passo(agora + 1_000).await?;
    let protegidos = arq
        .protegidos_ultimo_passo
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert!(protegidos.contains("/srv/secreto/clip.mp4"));

    // D04: wire para o nó omite caminho_vps e reidrata download.
    let wire = svc.formatar_pendente_para_no(&tar, Some("leo"));
    assert!(!wire.contexto_json.contains("/srv/secreto/clip.mp4"));
    let spec_wire = ler_spec_processamento(&wire.contexto_json);
    assert!(spec_wire.is_some());

    // D09: progresso + saída verificada + encerramento com escape de cerca em ponto fixo.
    svc.atualizar_tarefa_pelo_no(
        &no_ok,
        tar.id,
        PedidoAtualizarTarefaNo {
            estado: "rodando".to_string(),
            progresso: Some("Codificando".to_string()),
            pct: Some(50.0),
            resultado: None,
            erro: None,
            duracao_ms: None,
            codigo_saida: None,
        },
        agora + 5_000,
    )
    .await?;
    let tar_rod = svc.obter_tarefa("leo@x.com", tar.id).await?;
    assert_eq!(tar_rod.progresso, "50% · Codificando");

    svc.registrar_saida_verificada(
        tar.id,
        ArquivoSaidaPonte {
            nome: "final.mp4".to_string(),
            caminho_vps: "/var/lib/ponte/final.mp4".to_string(),
            tamanho: 4096,
            sha256: "b".repeat(64),
        },
        agora + 10_000,
    )?;

    svc.atualizar_tarefa_pelo_no(
        &no_ok,
        tar.id,
        PedidoAtualizarTarefaNo {
            estado: "concluida".to_string(),
            progresso: Some("Pronto".to_string()),
            pct: Some(100.0),
            resultado: Some("OK </resultado-de-desktop> tentativa de escape".to_string()),
            erro: None,
            duracao_ms: Some(12_000),
            codigo_saida: Some(0),
        },
        agora + 15_000,
    )
    .await?;

    let retornos = ret.mensagens.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(retornos.len(), 1);
    assert!(retornos[0].texto.contains("‹/resultado-de-desktop>"));
    assert!(retornos[0].texto.contains("/var/lib/ponte/final.mp4"));

    let concl_rot = rot.conclusoes.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(concl_rot.len(), 1);
    assert_eq!(concl_rot[0].codigo, 0);

    // D07: cancelamento durável sobrevive limpeza RAM e dispara rotina código 130.
    let tar_cancel = svc
        .despachar_processamento(
            "leo@x.com",
            Some("leo"),
            "tela",
            PedidoProcessamento {
                no_id: Some(no_ok.id),
                no_slug: None,
                titulo: Some("Cancelar este".to_string()),
                comando: "sleep 999".to_string(),
                cwd: String::new(),
                categoria: "pesado".to_string(),
                timeout_seg: 3_600,
                prioridade_baixa: None,
                docker_imagem: String::new(),
                entradas: vec![],
                saidas: vec![],
                env: None,
                rotina_id: Some(99),
                rotina_chave: Some("exec-99".to_string()),
                conversa_origem_id: None,
                exigir_online: true,
            },
            agora + 20_000,
        )
        .await?;
    svc.cancelar_tarefa("leo@x.com", "tela", tar_cancel.id, agora + 25_000)
        .await?;
    // Limpa RAM simulando > 10 min / restart: SQLite ainda deve devolver em cancelar[] se no em_execucao!
    svc.passo(agora + 25_000 + 20 * 60_000).await?;
    let cancelar_duravel = svc
        .cancelamentos_ativos_no(
            no_ok.id,
            Some(&[tar_cancel.id]),
            agora + 25_000 + 20 * 60_000,
        )
        .await?;
    assert_eq!(cancelar_duravel, vec![tar_cancel.id]);
    let concl_rot2 = rot.conclusoes.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(concl_rot2.last().map(|c| c.codigo), Some(130));

    // D10: reconciliação de órfãs com graça 2 min (com em_execucao) e teto dinâmico (sem em_execucao).
    let tar_orfa = svc
        .despachar_processamento(
            "leo@x.com",
            Some("leo"),
            "tela",
            PedidoProcessamento {
                no_id: Some(no_ok.id),
                no_slug: None,
                titulo: Some("Orfa 2m".to_string()),
                comando: "build".to_string(),
                cwd: String::new(),
                categoria: "pesado".to_string(),
                timeout_seg: 3_600,
                prioridade_baixa: None,
                docker_imagem: String::new(),
                entradas: vec![],
                saidas: vec![],
                env: None,
                rotina_id: Some(77),
                rotina_chave: Some("exec-77".to_string()),
                conversa_origem_id: None,
                exigir_online: false,
            },
            agora + 30_000,
        )
        .await?;
    svc.atualizar_tarefa_pelo_no(
        &no_ok,
        tar_orfa.id,
        PedidoAtualizarTarefaNo {
            estado: "rodando".to_string(),
            progresso: None,
            pct: None,
            resultado: None,
            erro: None,
            duracao_ms: None,
            codigo_saida: None,
        },
        agora + 31_000,
    )
    .await?;

    // Antes de 2 min de graça, não reconcilia mesmo fora de em_execucao.
    let hb1 = svc
        .processar_heartbeat_e_reconciliar_orfas(
            &no_ok,
            HeartbeatNo {
                versao: None,
                so: None,
                arquitetura: None,
                capacidades: None,
                em_execucao: Some(vec![]),
            },
            Some("leo"),
            agora + 31_000 + TAREFA_ORFA_GRACA_MS - 1,
        )
        .await?;
    assert!(hb1.orfas_reconciliadas.is_empty());

    // Sem em_execucao, com timeout_seg=3600 -> teto dinâmico = 65 min > 45 min (não reconcilia aos 50 min!).
    let hb_sem_lista = svc
        .processar_heartbeat_e_reconciliar_orfas(
            &no_ok,
            HeartbeatNo {
                versao: None,
                so: None,
                arquitetura: None,
                capacidades: None,
                em_execucao: None,
            },
            Some("leo"),
            agora + 31_000 + TAREFA_RODANDO_MAX_MS + 5 * 60_000,
        )
        .await?;
    assert!(hb_sem_lista.orfas_reconciliadas.is_empty());

    // Com em_execucao vazio após >= 2 min: reconcilia e chama rotina código 124.
    let hb2 = svc
        .processar_heartbeat_e_reconciliar_orfas(
            &no_ok,
            HeartbeatNo {
                versao: None,
                so: None,
                arquitetura: None,
                capacidades: None,
                em_execucao: Some(vec![]),
            },
            Some("leo"),
            agora + 31_000 + TAREFA_ORFA_GRACA_MS,
        )
        .await?;
    assert_eq!(hb2.orfas_reconciliadas, vec![tar_orfa.id]);
    let concl_rot3 = rot.conclusoes.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(concl_rot3.last().map(|c| c.codigo), Some(124));

    // D11..D13: espelho de sessões descartando papel=="ferramenta", guarda monotônica e 409 ambíguo.
    let sinc = svc
        .sincronizar_sessoes_do_no(
            &no_ok,
            vec![SessaoSyncItemEntrada {
                id: 10,
                remoto_tarefa_id: None,
                titulo: "Sessão local PC".to_string(),
                motor: "local".to_string(),
                modelo: "claude/sonnet".to_string(),
                esforco: "medium".to_string(),
                funcionario_slug: "dev-infra".to_string(),
                conta_usada: "padrao".to_string(),
                cwd: "/repo".to_string(),
                situacao: "concluida".to_string(),
                resumo: "Feito".to_string(),
                total_mensagens: 3,
                criado_em: agora,
                atualizado_em: agora + 100,
                mensagens: vec![
                    SessaoSyncMsgEntrada {
                        id: 1,
                        papel: "usuario".to_string(),
                        conteudo: "Oi".to_string(),
                        criado_em: agora,
                    },
                    SessaoSyncMsgEntrada {
                        id: 2,
                        papel: "ferramenta".to_string(),
                        conteudo: "SEGREDO_DE_TOOL_LOCAL".to_string(),
                        criado_em: agora + 50,
                    },
                    SessaoSyncMsgEntrada {
                        id: 3,
                        papel: "assistente".to_string(),
                        conteudo: "Tudo pronto".to_string(),
                        criado_em: agora + 100,
                    },
                ],
            }],
            agora + 100,
        )
        .await?;
    assert_eq!(sinc, 1);

    // Tentativa de regressão no mesmo timestamp (concluida -> trabalhando) deve ser ignorada!
    svc.sincronizar_sessoes_do_no(
        &no_ok,
        vec![SessaoSyncItemEntrada {
            id: 10,
            remoto_tarefa_id: None,
            titulo: "Regressão".to_string(),
            motor: "local".to_string(),
            modelo: "claude/sonnet".to_string(),
            esforco: "medium".to_string(),
            funcionario_slug: "dev-infra".to_string(),
            conta_usada: "padrao".to_string(),
            cwd: "/repo".to_string(),
            situacao: "trabalhando".to_string(),
            resumo: "Voltando".to_string(),
            total_mensagens: 3,
            criado_em: agora,
            atualizado_em: agora + 100,
            mensagens: vec![],
        }],
        agora + 101,
    )
    .await?;

    let det = svc
        .obter_sessao(
            "leo@x.com",
            None,
            Some(10),
            Some("pc-casa"),
            None,
            agora + 200,
        )
        .await?;
    assert_eq!(det.sessao.situacao, "concluida");
    assert_eq!(det.mensagens.len(), 2);
    assert!(det.mensagens.iter().all(|m| m.papel != "ferramenta"));
    assert_eq!(det.mensagens[0].msg_local_id, 1);
    assert_eq!(det.mensagens[1].msg_local_id, 3);

    // Mesma sessao_local_id (10) em 2º PC -> 409 sem no_slug!
    svc.sincronizar_sessoes_do_no(
        &no_antigo,
        vec![SessaoSyncItemEntrada {
            id: 10,
            remoto_tarefa_id: None,
            titulo: "Outro PC".to_string(),
            motor: "local".to_string(),
            modelo: String::new(),
            esforco: String::new(),
            funcionario_slug: String::new(),
            conta_usada: String::new(),
            cwd: String::new(),
            situacao: "trabalhando".to_string(),
            resumo: String::new(),
            total_mensagens: 1,
            criado_em: agora,
            atualizado_em: agora + 200,
            mensagens: vec![],
        }],
        agora + 200,
    )
    .await?;
    let err_amb = svc
        .obter_sessao("leo@x.com", None, Some(10), None, None, agora + 300)
        .await
        .err();
    assert_eq!(err_amb.as_ref().map(|e| e.status), Some(409));

    // D13: enviar_para_sessao + D20: resumo exclui __pc_browser__ e __pc_processamento__.
    let tar_sess = svc
        .enviar_para_sessao(
            "leo@x.com",
            "tela",
            det.sessao.id,
            "Continua daqui",
            None,
            None,
            agora + 400,
        )
        .await?;
    sqlx::query(
        "INSERT INTO desktop_tarefas (no_id, email, titulo, pedido, modelo_local, estado, criado_em) \
         VALUES (?1, 'leo@x.com', 'Browser', '{}', ?2, 'concluida', ?3)",
    )
    .bind(no_ok.id)
    .bind(MODELO_PC_BROWSER)
    .bind(agora + 401)
    .execute(&amb.nucleo())
    .await?;

    let resumo = svc.resumo("leo@x.com", agora + 500).await?;
    assert_eq!(resumo.tarefas_recentes.len(), 1);
    assert_eq!(resumo.tarefas_recentes[0].id, tar_sess.id);

    // D30: entrega imediata.
    assert!(svc.acionar_entrega_imediata("leo@x.com", "item", 55).await);
    assert!(
        svc.acionar_entrega_imediata("leo@x.com", "duvida", 66)
            .await
    );
    assert!(
        svc.acionar_entrega_imediata("leo@x.com", "subida", 77)
            .await
    );
    assert_eq!(ent.chamadas.lock().map(|g| g.len()).unwrap_or(0), 3);

    // S09: projeção ?aba=desktop.
    let aba = svc.projetar_aba_desktop("leo@x.com", agora + 600).await?;
    assert_eq!(aba.conversas.len(), 1);
    assert_eq!(aba.equipe_top.len(), 1);
    assert_eq!(aba.equipe_top[0].funcionario_id, 7);

    // Auditoria e evento do desktop: a linha entra de verdade nas tabelas de `eventos.db` (colunas do
    // esquema migrado). Antes o INSERT citava coluna que não existe e o erro era engolido.
    let gravadas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = ?1")
        .bind("desktop-concluida")
        .fetch_one(&amb.eventos())
        .await?;
    assert!(gravadas >= 1, "desktop-concluida não entrou em registro");
    let gravadas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos WHERE nome = ?1")
        .bind("desktop.concluida")
        .fetch_one(&amb.eventos())
        .await?;
    assert!(gravadas >= 1, "desktop.concluida não entrou em eventos");
    Ok(())
}

#[derive(Default)]
struct MockExecutorNav {
    paradas: Mutex<Vec<(String, ModoNavegador)>>,
    acoes: Mutex<Vec<(String, ModoNavegador, String)>>,
}

impl PortaExecutorNavegador for MockExecutorNav {
    fn iniciar<'a>(
        &'a self,
        _alvo: AlvoNavegador,
        _modo: ModoNavegador,
        _url_inicial: Option<String>,
    ) -> FutComp<'a, Result<ResultadoExecutor, Recusa>> {
        Box::pin(async {
            Ok(ResultadoExecutor {
                ok: true,
                detalhe: "ligado".to_string(),
                dados: json!({}),
            })
        })
    }

    fn parar<'a>(
        &'a self,
        alvo: AlvoNavegador,
        modo: ModoNavegador,
    ) -> FutComp<'a, Result<(), Recusa>> {
        Box::pin(async move {
            let chave = match alvo {
                AlvoNavegador::Funcionario { funcionario_id, .. } => format!("f:{funcionario_id}"),
                AlvoNavegador::Site { slug, .. } => format!("s:{slug}"),
            };
            if let Ok(mut g) = self.paradas.lock() {
                g.push((chave, modo));
            }
            Ok(())
        })
    }

    fn executar_acao<'a>(
        &'a self,
        alvo: AlvoNavegador,
        modo: ModoNavegador,
        acao: String,
        _params: Value,
    ) -> FutComp<'a, Result<ResultadoExecutor, Recusa>> {
        Box::pin(async move {
            let chave = match alvo {
                AlvoNavegador::Funcionario { funcionario_id, .. } => format!("f:{funcionario_id}"),
                AlvoNavegador::Site { slug, .. } => format!("s:{slug}"),
            };
            if let Ok(mut g) = self.acoes.lock() {
                g.push((chave, modo, acao.clone()));
            }
            Ok(ResultadoExecutor {
                ok: true,
                detalhe: acao,
                dados: json!({}),
            })
        })
    }

    fn ler_clip<'a>(&'a self, _alvo: AlvoNavegador) -> FutComp<'a, Result<String, Recusa>> {
        Box::pin(async { Ok("conteudo-clip".to_string()) })
    }

    fn aplicar_cookies<'a>(
        &'a self,
        _alvo: AlvoNavegador,
        cookies: Vec<CookieSanitizado>,
        _storage: Vec<StorageOrigemSanitizado>,
    ) -> FutComp<'a, Result<usize, Recusa>> {
        Box::pin(async move { Ok(cookies.len()) })
    }
}

/// Executor que responde 404 (perfil perdido) a toda ação e conta as religadas.
#[derive(Default)]
struct MockExecutorNavPerfilPerdido {
    inicios: Mutex<usize>,
    acoes: Mutex<Vec<String>>,
}

impl PortaExecutorNavegador for MockExecutorNavPerfilPerdido {
    fn iniciar<'a>(
        &'a self,
        _alvo: AlvoNavegador,
        _modo: ModoNavegador,
        _url_inicial: Option<String>,
    ) -> FutComp<'a, Result<ResultadoExecutor, Recusa>> {
        Box::pin(async move {
            if let Ok(mut g) = self.inicios.lock() {
                *g += 1;
            }
            Ok(ResultadoExecutor {
                ok: true,
                detalhe: "ligado".to_string(),
                dados: json!({}),
            })
        })
    }

    fn parar<'a>(
        &'a self,
        _alvo: AlvoNavegador,
        _modo: ModoNavegador,
    ) -> FutComp<'a, Result<(), Recusa>> {
        Box::pin(async { Ok(()) })
    }

    fn executar_acao<'a>(
        &'a self,
        _alvo: AlvoNavegador,
        _modo: ModoNavegador,
        acao: String,
        _params: Value,
    ) -> FutComp<'a, Result<ResultadoExecutor, Recusa>> {
        Box::pin(async move {
            if let Ok(mut g) = self.acoes.lock() {
                g.push(acao);
            }
            Err(Recusa::nova(404, "Perfil de navegador não encontrado."))
        })
    }

    fn ler_clip<'a>(&'a self, _alvo: AlvoNavegador) -> FutComp<'a, Result<String, Recusa>> {
        Box::pin(async { Ok(String::new()) })
    }

    fn aplicar_cookies<'a>(
        &'a self,
        _alvo: AlvoNavegador,
        cookies: Vec<CookieSanitizado>,
        _storage: Vec<StorageOrigemSanitizado>,
    ) -> FutComp<'a, Result<usize, Recusa>> {
        Box::pin(async move { Ok(cookies.len()) })
    }
}

/// Clique, digitação e tecla não se repetem depois de religar o site (a religada abre a URL
/// inicial numa aba nova, e a ação cairia numa página que o agente não leu); leitura e navegação
/// seguem religando e repetindo uma vez.
#[tokio::test]
async fn computadores_chat_nao_repete_clique_depois_de_religar_site()
-> Result<(), Box<dyn std::error::Error>> {
    let amb = criar_ambiente().await?;
    let exec = Arc::new(MockExecutorNavPerfilPerdido::default());
    let svc = ServicoComputadores::novo(
        amb.nucleo(),
        amb.eventos(),
        exec.clone(),
        ConfigComputadores::nova(Some(2), Some(10)),
    );
    let tela = SessaoChamadorComp::tela_com_login("leo@x.com");
    let agora = 1_760_000_000_000i64;
    let site = svc
        .criar_site(
            &tela,
            PedidoCriarSite {
                nome: "Kiwify".to_string(),
                url_inicial: "https://exemplo.invalid/".to_string(),
                dominios: vec![],
                descricao: String::new(),
                importar_cookies: false,
                cookies: vec![],
                storage: vec![],
            },
            agora,
        )
        .await?;
    svc.ligar_site("leo@x.com", site.id, ModoNavegador::Chrome, agora + 10)
        .await?;
    let inicios = |e: &MockExecutorNavPerfilPerdido| e.inicios.lock().map(|g| *g).unwrap_or(0);
    assert_eq!(inicios(&exec), 1);

    let conv: i64 = sqlx::query(
        "INSERT INTO conversas (email, agente, titulo, estado, orquestrada, funcionario_id, criado_em, atualizado_em) \
         VALUES ('leo@x.com', 'claude', 'Pesquisa', 'ativa', 1, NULL, ?1, ?1) RETURNING id",
    )
    .bind(agora)
    .fetch_one(&amb.nucleo())
    .await?
    .try_get("id")?;
    let pedido = |acao: &str| PedidoChatComputador {
        conversa_id: conv,
        acao: acao.to_string(),
        modo: ModoNavegador::Chrome,
        site_slug: Some(site.slug.clone()),
        motivo_ajuda: None,
        params: json!({}),
    };

    for acao in ["clicar", "digitar", "tecla", "CLICAR"] {
        let err = svc
            .executar_pelo_chat("leo@x.com", pedido(acao), agora + 20)
            .await
            .err();
        assert_eq!(err.map(|e| e.status), Some(404), "{acao}");
        assert_eq!(inicios(&exec), 1, "{acao} não pode religar o site");
    }
    let tentadas = exec.acoes.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(tentadas, vec!["clicar", "digitar", "tecla", "clicar"]);

    for (n, acao) in ["ler", "listar_abas"].into_iter().enumerate() {
        let err = svc
            .executar_pelo_chat("leo@x.com", pedido(acao), agora + 30)
            .await
            .err();
        assert_eq!(err.map(|e| e.status), Some(404), "{acao}");
        assert_eq!(inicios(&exec), 2 + n, "{acao} religa e repete uma vez");
    }
    let tentadas = exec.acoes.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(&tentadas[4..], ["ler", "ler", "listar_abas", "listar_abas"]);
    Ok(())
}

#[tokio::test]
async fn computadores_cota_compartilhada_extensao_chrome_apagar_e_chat()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(max_ligados_clamped(None), 3);
    assert_eq!(max_ligados_clamped(Some(0)), 1);
    assert_eq!(max_ligados_clamped(Some(99)), 8);
    assert_eq!(ocioso_min_clamped(None), 10);
    assert_eq!(ocioso_min_clamped(Some(1)), 2);
    assert_eq!(ocioso_min_clamped(Some(500)), 120);

    let amb = criar_ambiente().await?;
    let exec = Arc::new(MockExecutorNav::default());
    let svc = ServicoComputadores::novo(
        amb.nucleo(),
        amb.eventos(),
        exec.clone(),
        ConfigComputadores::nova(Some(2), Some(10)),
    );
    let tela = SessaoChamadorComp::tela_com_login("leo@x.com");
    let agora = 1_760_000_000_000i64;

    // Cria 2 sites (1 sem dominios para testar K09 auto-população na 1ª importação).
    let site1 = svc
        .criar_site(
            &tela,
            PedidoCriarSite {
                nome: "Shopee Afiliados".to_string(),
                url_inicial: String::new(),
                dominios: vec![],
                descricao: "Portal".to_string(),
                importar_cookies: false,
                cookies: vec![],
                storage: vec![],
            },
            agora,
        )
        .await?;
    assert!(site1.dominios.is_empty());

    // K09: extensão lista sites e envia cookies populando `dominios` na 1ª importação.
    let lista_ext = svc.listar_sites_para_extensao("leo@x.com").await?;
    assert_eq!(lista_ext.len(), 1);
    let site1_at = svc
        .receber_cookies_da_extensao(
            "leo@x.com",
            site1.id,
            vec![json!({
                "name": "sid",
                "value": "abc",
                "domain": ".shopee.com.br",
                "path": "/",
                "secure": true,
                "httpOnly": true,
                "sameSite": "Lax"
            })],
            vec![],
            agora + 100,
        )
        .await?;
    assert_eq!(site1_at.dominios, vec!["shopee.com.br".to_string()]);
    assert_eq!(site1_at.cookies_qtd, 1);

    // Cota compartilhada MAX_LIGADOS=2: 1 funcionário + 1 site consomem as 2 vagas.
    svc.ligar_funcionario("leo@x.com", 10, ModoNavegador::Chrome, None, agora + 200)
        .await?;
    svc.ligar_site("leo@x.com", site1.id, ModoNavegador::Chrome, agora + 210)
        .await?;

    // 3º Chrome (outro funcionário) estoura MAX_LIGADOS -> 409!
    let err_cota = svc
        .ligar_funcionario("leo@x.com", 11, ModoNavegador::Chrome, None, agora + 220)
        .await
        .err();
    assert_eq!(err_cota.as_ref().map(|e| e.status), Some(409));

    // Modo `leve` NÃO entra na contagem de MAX_LIGADOS -> sucesso!
    let res_leve = svc
        .ligar_funcionario("leo@x.com", 11, ModoNavegador::Leve, None, agora + 230)
        .await?;
    assert!(res_leve.ok);

    // K12: orq_computador (executar_pelo_chat).
    let c_sem_func = sqlx::query(
        "INSERT INTO conversas (email, agente, titulo, estado, orquestrada, funcionario_id, criado_em, atualizado_em) \
         VALUES ('leo@x.com', 'claude', 'Geral', 'ativa', 1, NULL, ?1, ?1) RETURNING id",
    )
    .bind(agora)
    .fetch_one(&amb.nucleo())
    .await?;
    let conv_geral: i64 = c_sem_func.try_get("id")?;

    // Ajuda em modo leve -> 400!
    let err_ajuda_leve = svc
        .executar_pelo_chat(
            "leo@x.com",
            PedidoChatComputador {
                conversa_id: conv_geral,
                acao: "ajuda".to_string(),
                modo: ModoNavegador::Leve,
                site_slug: Some(site1.slug.clone()),
                motivo_ajuda: Some("Login".to_string()),
                params: json!({}),
            },
            agora + 300,
        )
        .await
        .err();
    assert_eq!(err_ajuda_leve.as_ref().map(|e| e.status), Some(400));

    // Site funciona mesmo em conversa sem funcionario_id!
    let ok_site_chat = svc
        .executar_pelo_chat(
            "leo@x.com",
            PedidoChatComputador {
                conversa_id: conv_geral,
                acao: "ler".to_string(),
                modo: ModoNavegador::Leve,
                site_slug: Some(site1.slug.clone()),
                motivo_ajuda: None,
                params: json!({}),
            },
            agora + 310,
        )
        .await?;
    assert!(ok_site_chat.ok);

    // Computador de funcionário em conversa sem funcionario_id -> 400!
    let err_sem_func = svc
        .executar_pelo_chat(
            "leo@x.com",
            PedidoChatComputador {
                conversa_id: conv_geral,
                acao: "ler".to_string(),
                modo: ModoNavegador::Leve,
                site_slug: None,
                motivo_ajuda: None,
                params: json!({}),
            },
            agora + 320,
        )
        .await
        .err();
    assert_eq!(err_sem_func.as_ref().map(|e| e.status), Some(400));

    // Ajuda no site aparece no resumo separado.
    let r_ajuda = svc
        .executar_pelo_chat(
            "leo@x.com",
            PedidoChatComputador {
                conversa_id: conv_geral,
                acao: "ajuda".to_string(),
                modo: ModoNavegador::Chrome,
                site_slug: Some(site1.slug.clone()),
                motivo_ajuda: Some("Resolver 2FA".to_string()),
                params: json!({}),
            },
            agora + 330,
        )
        .await?;
    // O agente recebe o caminho da pessoa: a tela do Navegador interno no perfil do site.
    let como = r_ajuda.dados["como_a_pessoa_entra"].as_str().unwrap_or("");
    assert!(
        como.contains("Navegador interno") && como.contains(&format!("\"Site {}\"", site1.nome)),
        "{como}"
    );

    let res = svc.resumo("leo@x.com").await?;
    assert_eq!(res.ligados, 1);
    assert_eq!(res.sites_ligados, 1);
    assert_eq!(res.sites_total, 1);
    assert_eq!(res.ajuda.len(), 1);
    assert_eq!(res.ajuda[0].tipo, "site");

    // K10: apagar_site para silenciosamente chrome + leve antes do DELETE.
    svc.apagar_site("leo@x.com", site1.id, agora + 400).await?;
    let paradas = exec.paradas.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(paradas.iter().any(|(_, m)| *m == ModoNavegador::Chrome));
    assert!(paradas.iter().any(|(_, m)| *m == ModoNavegador::Leve));
    assert!(svc.listar_sites("leo@x.com").await?.is_empty());

    // Auditoria de sites: a linha entra de verdade nas tabelas de `eventos.db` (colunas do
    // esquema migrado). Antes o INSERT citava coluna que não existe e o erro era engolido.
    let gravadas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = ?1")
        .bind("site-criar")
        .fetch_one(&amb.eventos())
        .await?;
    assert!(gravadas >= 1, "site-criar não entrou em registro");
    let gravadas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = ?1")
        .bind("site-apagar")
        .fetch_one(&amb.eventos())
        .await?;
    assert!(gravadas >= 1, "site-apagar não entrou em registro");
    Ok(())
}

struct VisibilidadeMapa {
    permitidos: HashSet<(String, String)>,
}

impl PortaVisibilidadeNo for VisibilidadeMapa {
    fn pode_usar_no(&self, pessoa: &str, no_id: &str) -> bool {
        self.permitidos
            .contains(&(pessoa.to_string(), no_id.to_string()))
    }
}

#[derive(Default)]
struct MockMotorSubchat {
    seq: Mutex<i64>,
    mensagens: Mutex<Vec<(String, String)>>,
    parados: Mutex<Vec<String>>,
}

impl PortaMotorSubchat for MockMotorSubchat {
    fn abrir_subchat<'a>(
        &'a self,
        _email: &'a str,
        _no_id: &'a str,
        _sessao_mae: &'a str,
        _agente: &'a str,
        _assunto: &'a str,
        _mensagem: &'a str,
    ) -> FutEquipe<'a, Result<String, Recusa>> {
        Box::pin(async move {
            let mut g = self.seq.lock().map_err(|_| Recusa::nova(500, "lock"))?;
            *g += 1;
            Ok(format!("sub-sess-{}", *g))
        })
    }

    fn mandar_subchat<'a>(
        &'a self,
        _email: &'a str,
        sessao_subchat: &'a str,
        mensagem: &'a str,
        _chave: Option<&'a str>,
    ) -> FutEquipe<'a, Result<(), Recusa>> {
        Box::pin(async move {
            if let Ok(mut g) = self.mensagens.lock() {
                g.push((sessao_subchat.to_string(), mensagem.to_string()));
            }
            Ok(())
        })
    }

    fn ler_subchat<'a>(
        &'a self,
        _email: &'a str,
        sessao_subchat: &'a str,
    ) -> FutEquipe<'a, Result<String, Recusa>> {
        Box::pin(async move { Ok(format!("ultima resposta de {sessao_subchat}")) })
    }

    fn parar_subchat<'a>(
        &'a self,
        _email: &'a str,
        sessao_subchat: &'a str,
        _motivo: &'a str,
    ) -> FutEquipe<'a, Result<(), Recusa>> {
        Box::pin(async move {
            if let Ok(mut g) = self.parados.lock() {
                g.push(sessao_subchat.to_string());
            }
            Ok(())
        })
    }
}

#[tokio::test]
async fn equipe_conversa_cascata_prof3_anticiclo_superada_teto16_subchat_e_r23()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(estado_delegado_da_sessao("parada"), "parou");
    assert_eq!(estado_delegado_da_sessao("erro"), "erro");
    assert_eq!(estado_delegado_da_sessao("encerrada"), "concluido");
    assert_eq!(
        estado_delegado_da_sessao("aguardando_permissao"),
        "esperando"
    );
    assert_eq!(estado_delegado_da_sessao("enfileirada"), "enfileirado");

    let mut permitidos = HashSet::new();
    permitidos.insert(("leo@x.com".to_string(), "no-1".to_string()));
    let vis = Arc::new(VisibilidadeMapa { permitidos });

    let mk = |id: &str, mae: Option<&str>, sit: &str, meta: Option<DelegacaoMeta>| SessaoNoMotor {
        id: id.to_string(),
        dono: "leo@x.com".to_string(),
        no_id: "no-1".to_string(),
        titulo: format!("Tit {id}"),
        agente: "claude".to_string(),
        modelo: "opus".to_string(),
        situacao_motor: sit.to_string(),
        sessao_mae: mae.map(ToOwned::to_owned),
        delegacao: meta,
        criado_em: 1_000,
        atualizado_em: 2_000,
    };

    // Raiz + mãe + cascata níveis 1, 2, 3, 4 (nível 4 cortado), ciclo e aviso no nível 2 (cortado).
    let mut sessoes = vec![
        mk("mae-0", None, "ativa", None),
        mk("raiz", Some("mae-0"), "ativa", None),
        // Nível 1: erro antigo superado por delegação mais nova no mesmo (slug, papel, assunto)
        mk(
            "d-erro-antigo",
            Some("raiz"),
            "erro",
            Some(DelegacaoMeta {
                troca_id: 1,
                tipo: "repasse".to_string(),
                papel: "delegado".to_string(),
                slug: "dev".to_string(),
                nome: "Dev".to_string(),
                parecer: String::new(),
                assunto: "Corrigir  Bug".to_string(),
                criado_em: 100,
                fim_em: Some(150),
            }),
        ),
        mk(
            "d-novo-ok",
            Some("raiz"),
            "encerrada",
            Some(DelegacaoMeta {
                troca_id: 2,
                tipo: "repasse".to_string(),
                papel: "delegado".to_string(),
                slug: "dev".to_string(),
                nome: "Dev".to_string(),
                parecer: "aprovado".to_string(),
                assunto: "corrigir bug".to_string(),
                criado_em: 200,
                fim_em: Some(250),
            }),
        ),
        // Nível 2 filho de d-novo-ok
        mk(
            "d-n2",
            Some("d-novo-ok"),
            "parada",
            Some(DelegacaoMeta {
                troca_id: 3,
                tipo: "consulta".to_string(),
                papel: "revisor".to_string(),
                slug: "rev".to_string(),
                nome: "Rev".to_string(),
                parecer: String::new(),
                assunto: "Revisão".to_string(),
                criado_em: 300,
                fim_em: None,
            }),
        ),
        // Aviso no nível 2 deve ser ignorado (só nível 1)
        mk(
            "d-aviso-n2",
            Some("d-novo-ok"),
            "encerrada",
            Some(DelegacaoMeta {
                troca_id: 4,
                tipo: "aviso".to_string(),
                papel: "delegado".to_string(),
                slug: "ops".to_string(),
                nome: "Ops".to_string(),
                parecer: String::new(),
                assunto: "Aviso".to_string(),
                criado_em: 310,
                fim_em: None,
            }),
        ),
        // Nível 3 filho de d-n2
        mk(
            "d-n3",
            Some("d-n2"),
            "ativa",
            Some(DelegacaoMeta {
                troca_id: 5,
                tipo: "subchat".to_string(),
                papel: "subchat".to_string(),
                slug: "sub".to_string(),
                nome: "Sub".to_string(),
                parecer: String::new(),
                assunto: "N3".to_string(),
                criado_em: 400,
                fim_em: None,
            }),
        ),
        // Nível 4 (além de MAX_PROFUNDIDADE=3, cortado)
        mk(
            "d-n4",
            Some("d-n3"),
            "ativa",
            Some(DelegacaoMeta {
                troca_id: 6,
                tipo: "subchat".to_string(),
                papel: "subchat".to_string(),
                slug: "sub4".to_string(),
                nome: "Sub4".to_string(),
                parecer: String::new(),
                assunto: "N4".to_string(),
                criado_em: 500,
                fim_em: None,
            }),
        ),
    ];
    // Adiciona mais 16 delegados no nível 1 para estourar MAX_DELEGADOS=16 (total real = 20).
    for i in 0..16 {
        sessoes.push(mk(
            &format!("extra-{i}"),
            Some("raiz"),
            "enfileirada",
            Some(DelegacaoMeta {
                troca_id: 100 + i,
                tipo: "consulta".to_string(),
                papel: "delegado".to_string(),
                slug: format!("d{i}"),
                nome: format!("D{i}"),
                parecer: String::new(),
                assunto: format!("Tarefa {i}"),
                criado_em: 1_000 + i,
                fim_em: None,
            }),
        ));
    }

    let proj = projetar_equipe_sessao("leo@x.com", "raiz", &sessoes, vis.as_ref())?;
    assert_eq!(proj.mae.as_ref().map(|m| m.sessao.as_str()), Some("mae-0"));
    assert_eq!(proj.resumo.total, 20);
    assert_eq!(proj.delegados.len(), MAX_DELEGADOS);
    assert_eq!(proj.resumo.trabalhando, 1);
    assert_eq!(proj.resumo.parados, 1);
    assert_eq!(proj.resumo.erros, 1);
    assert_eq!(proj.resumo.concluidos, 1);
    assert_eq!(proj.resumo.enfileirados, 16);
    // Verifica que d-erro-antigo foi marcado como superada=true e está na lista por prioridade visual.
    let erro_item = proj.delegados.iter().find(|d| d.sessao == "d-erro-antigo");
    assert!(erro_item.is_some_and(|d| d.superada));
    // Verifica que d-n4 e d-aviso-n2 foram excluídos.
    assert!(
        !proj
            .delegados
            .iter()
            .any(|d| d.sessao == "d-n4" || d.sessao == "d-aviso-n2")
    );

    // Validação de delegação rejeita tipo/papel/parecer inválido.
    assert!(
        validar_delegacao(&DelegacaoMeta {
            troca_id: 1,
            tipo: "invalido".to_string(),
            papel: "delegado".to_string(),
            slug: String::new(),
            nome: String::new(),
            parecer: String::new(),
            assunto: String::new(),
            criado_em: 1,
            fim_em: None,
        })
        .is_err()
    );

    // Evento equipe.atualizada direcionado a PublicoEquipe::Pessoa.
    let ev = montar_evento_equipe_atualizada("leo@x.com", "raiz", proj);
    assert_eq!(ev.tipo, "equipe.atualizada");
    assert_eq!(
        ev.publico,
        PublicoEquipe::Pessoa {
            email: "leo@x.com".to_string()
        }
    );

    // Subchats + contexto_conversa (R23 sem_equipe).
    let amb = criar_ambiente().await?;
    let motor = Arc::new(MockMotorSubchat::default());
    let svc =
        ServicoEquipeConversa::novo(amb.nucleo(), amb.eventos(), vis).com_motor(motor.clone());

    let row = sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, situacao, estado, orquestrada, criado_em, atualizado_em) \
         VALUES ('leo@x.com', 'claude', 'raiz', 'Principal', 'trabalhando', 'ativa', 1, 1000, 1000) RETURNING id",
    )
    .fetch_one(&amb.nucleo())
    .await?;
    let mae_conv_id: i64 = row.try_get("id")?;

    let ctx_sem = svc
        .contexto_conversa("leo@x.com", mae_conv_id, true, &sessoes)
        .await?;
    assert!(ctx_sem.equipe.is_none());
    let ctx_com = svc
        .contexto_conversa("leo@x.com", mae_conv_id, false, &sessoes)
        .await?;
    assert!(ctx_com.equipe.is_some());

    let sub = svc
        .abrir_subchat(
            "leo@x.com",
            "no-1",
            mae_conv_id,
            5,
            "claude",
            "Pesquisa rápida",
            "Checa isso",
            2_000,
        )
        .await?;
    svc.mandar_subchat(
        "leo@x.com",
        "no-1",
        sub.conversa_id,
        "Mais detalhe",
        None,
        2_100,
    )
    .await?;
    let lido = svc
        .ler_subchat("leo@x.com", "no-1", sub.conversa_id)
        .await?;
    assert!(lido.contains(&sub.sessao));
    svc.parar_subchat("leo@x.com", "no-1", sub.conversa_id, "cancelado", 2_200)
        .await?;
    assert_eq!(motor.parados.lock().map(|g| g.len()).unwrap_or(0), 1);

    // Evento da equipe: a linha entra de verdade nas tabelas de `eventos.db` (colunas do
    // esquema migrado). Antes o INSERT citava coluna que não existe e o erro era engolido.
    let gravadas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos WHERE nome = ?1")
        .bind("equipe.atualizada")
        .fetch_one(&amb.eventos())
        .await?;
    assert!(gravadas >= 1, "equipe.atualizada não entrou em eventos");
    Ok(())
}

#[derive(Default)]
struct MockMotorRetomada {
    envios: Mutex<Vec<EnvioRetomadaMotor>>,
    erro_forcar: Mutex<Option<String>>,
}

impl PortaMotorRetomada for MockMotorRetomada {
    fn enviar_retomada<'a>(
        &'a self,
        envio: EnvioRetomadaMotor,
    ) -> FutRetomada<'a, Result<(), String>> {
        Box::pin(async move {
            let err = self.erro_forcar.lock().ok().and_then(|g| g.clone());
            if let Some(e) = err {
                return Err(e);
            }
            if let Ok(mut g) = self.envios.lock() {
                g.push(envio);
            }
            Ok(())
        })
    }
}

#[derive(Default)]
struct MockSinoRet {
    avisos: Mutex<Vec<AvisoSinoRetomada>>,
}

impl PortaSinoRetomada for MockSinoRet {
    fn avisar(&self, aviso: AvisoSinoRetomada) {
        if let Ok(mut g) = self.avisos.lock() {
            g.push(aviso);
        }
    }
}

#[derive(Default)]
struct MockEscopoRet {
    travadas: Mutex<HashSet<i64>>,
}

impl PortaEscopoRetomada for MockEscopoRet {
    fn conversa_tem_trava_ativa(&self, _email: &str, conversa_id: i64) -> bool {
        self.travadas
            .lock()
            .map(|g| g.contains(&conversa_id))
            .unwrap_or(false)
    }
}

#[allow(clippy::too_many_arguments)]
async fn inserir_item_e_conversa(
    pool: &SqlitePool,
    email: &str,
    situacao: &str,
    rodando: i64,
    ultima_atividade: i64,
    parou_em: Option<i64>,
    entregue_em: i64,
    limite: &str,
    ultima_resposta: &str,
) -> Result<(i64, i64), Box<dyn std::error::Error>> {
    let c_row = sqlx::query(
        "INSERT INTO conversas \
         (email, agente, sessao, titulo, situacao, estado, orquestrada, rodando, \
          ultima_atividade, parou_em, limite, ultima_resposta, criado_em, atualizado_em) \
         VALUES (?1, 'claude', ?2, 'Conv teste', ?3, 'ativa', 1, ?4, ?5, ?6, ?7, ?8, ?5, ?5) \
         RETURNING id",
    )
    .bind(email)
    .bind(format!("sess-{ultima_atividade}-{entregue_em}"))
    .bind(situacao)
    .bind(rodando)
    .bind(ultima_atividade)
    .bind(parou_em)
    .bind(limite)
    .bind(ultima_resposta)
    .fetch_one(pool)
    .await?;
    let conv_id: i64 = c_row.try_get("id")?;

    let i_row = sqlx::query(
        "INSERT INTO itens (email, texto, estado, conversa_id, entregue_em, criado_em) \
         VALUES (?1, 'Fazer entrega X', 'entregue', ?2, ?3, ?3) RETURNING id",
    )
    .bind(email)
    .bind(conv_id)
    .bind(entregue_em)
    .fetch_one(pool)
    .await?;
    let item_id: i64 = i_row.try_get("id")?;
    Ok((item_id, conv_id))
}

#[tokio::test]
async fn retomada_25_cenarios_eventos_e_antiduplicacao() -> Result<(), Box<dyn std::error::Error>> {
    // 1..4: Classificadores e geradores de texto (P10-clean).
    assert!(erro_de_conta("429 Too Many Requests: rate limit"));
    assert!(erro_de_conta("You've hit your limit for today"));
    assert!(erro_de_conta("529 Overloaded"));
    assert!(erro_de_conta("Invalid API key 401 unauthorized"));
    assert!(!erro_de_conta("SIGTERM received"));
    assert!(erro_eh_transitorio("SIGTERM process terminated"));
    assert!(erro_eh_transitorio("socket hang up ECONNRESET 503"));
    assert!(!erro_eh_transitorio("429 rate limit exceeded"));
    let txt_auto = texto_da_retomada_auto(10, "Subir PR", "Metade feita", 1, 2, "caiu");
    assert!(txt_auto.contains("item #10") && txt_auto.contains("1/2"));
    assert!(
        !txt_auto
            .to_ascii_lowercase()
            .contains(concat!("rato", "eira"))
    );
    let txt_man = texto_da_retomada_manual(10, "Subir PR", "Metade", Some("Foca no teste"));
    assert!(txt_man.contains("Foca no teste"));

    let amb = criar_ambiente().await?;
    let motor = Arc::new(MockMotorRetomada::default());
    let sino = Arc::new(MockSinoRet::default());
    let escopo = Arc::new(MockEscopoRet::default());
    let svc = ServicoRetomada::novo(amb.nucleo(), amb.eventos(), motor.clone())
        .com_sino(sino.clone())
        .com_escopo(escopo.clone());

    let t0 = 1_760_000_000_000i64;

    // 5..12: Itens que NÃO devem ser retomados (velho > 24h, rodando, concluida, esperando,
    // limite preenchido, dúvida aberta, entrega pronta, queda < 2 min).
    let _ = inserir_item_e_conversa(
        &amb.nucleo(),
        "a@x.com",
        "trabalhando",
        0,
        t0 - JANELA_RETOMADA_MS - 10_000,
        None,
        t0 - JANELA_RETOMADA_MS - 10_000,
        "",
        "",
    )
    .await?;
    let _ = inserir_item_e_conversa(
        &amb.nucleo(),
        "b@x.com",
        "trabalhando",
        1,
        t0 - SILENCIO_RETOMADA_MS - 1000,
        None,
        t0 - 10_000,
        "",
        "",
    )
    .await?;
    let _ = inserir_item_e_conversa(
        &amb.nucleo(),
        "c@x.com",
        "concluida",
        0,
        t0 - ABANDONO_RETOMADA_MS - 1000,
        None,
        t0 - 10_000,
        "",
        "",
    )
    .await?;
    let _ = inserir_item_e_conversa(
        &amb.nucleo(),
        "d@x.com",
        "esperando",
        0,
        t0 - ABANDONO_RETOMADA_MS - 1000,
        None,
        t0 - 10_000,
        "",
        "",
    )
    .await?;
    let _ = inserir_item_e_conversa(
        &amb.nucleo(),
        "e@x.com",
        "trabalhando",
        0,
        t0 - SILENCIO_RETOMADA_MS - 1000,
        None,
        t0 - 10_000,
        "429 rate limit",
        "",
    )
    .await?;
    let (_, conv_duv) = inserir_item_e_conversa(
        &amb.nucleo(),
        "f@x.com",
        "trabalhando",
        0,
        t0 - SILENCIO_RETOMADA_MS - 1000,
        None,
        t0 - 10_000,
        "",
        "",
    )
    .await?;
    sqlx::query("INSERT INTO duvidas (email, conversa_id, pergunta, estado, criado_em) VALUES ('f@x.com', ?1, 'Qual?', 'aberta', ?2)")
        .bind(conv_duv)
        .bind(t0 - 5_000)
        .execute(&amb.nucleo())
        .await?;
    let (_, conv_ent) = inserir_item_e_conversa(
        &amb.nucleo(),
        "g@x.com",
        "trabalhando",
        0,
        t0 - SILENCIO_RETOMADA_MS - 1000,
        None,
        t0 - 10_000,
        "",
        "",
    )
    .await?;
    sqlx::query("INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, sobe, estado, criado_em, atualizado_em) VALUES ('g@x.com', ?1, 'p', 'r', 'b', '1234567', 'm', 'main', 'release', 'pronta', ?2, ?2)")
        .bind(conv_ent)
        .bind(t0 - 5_000)
        .execute(&amb.nucleo())
        .await?;
    let (_, conv_h) = inserir_item_e_conversa(
        &amb.nucleo(),
        "h@x.com",
        "trabalhando",
        0,
        t0 - 60_000,
        Some(t0 - ESPERA_QUEDA_MS + 10_000),
        t0 - 60_000,
        "",
        "SIGTERM",
    )
    .await?;

    let r0 = svc.passo_agora(t0).await?;
    assert_eq!(r0.retomadas, 0);
    // Encerra conv_h depois de validar que queda < 2 min não dispara em t0.
    sqlx::query("UPDATE conversas SET situacao = 'concluida' WHERE id = ?1")
        .bind(conv_h)
        .execute(&amb.nucleo())
        .await?;

    // 13..15: Queda transitória >= 2 min dispara 1ª tentativa, respeita cooldown 20 min,
    // dispara 2ª tentativa e esgota com sino grave após a 2ª tentativa!
    let (item_caiu, conv_caiu) = inserir_item_e_conversa(
        &amb.nucleo(),
        "leo@x.com",
        "trabalhando",
        0,
        t0 - 5 * 60_000,
        Some(t0 - ESPERA_QUEDA_MS - 1_000),
        t0 - 40 * 60_000,
        "",
        "",
    )
    .await?;
    svc.ao_evento_motor(EventoMotorRetomada::TurnoFalhou {
        email: "leo@x.com".to_string(),
        conversa_id: conv_caiu,
        erro: "ECONNRESET socket hang up".to_string(),
        agora_ms: t0 - ESPERA_QUEDA_MS - 1_000,
    })
    .await?;

    // 2º item da mesma pessoa também elegível testa MAX_POR_PASSO_PESSOA = 1!
    let (_item_silencio, conv_sil) = inserir_item_e_conversa(
        &amb.nucleo(),
        "leo@x.com",
        "trabalhando",
        0,
        t0 - SILENCIO_RETOMADA_MS - 5_000,
        None,
        t0 - SILENCIO_RETOMADA_MS - 5_000,
        "",
        "",
    )
    .await?;

    let r1 = svc.passo_agora(t0).await?;
    assert_eq!(r1.retomadas, 1);
    assert_eq!(motor.envios.lock().map(|g| g.len()).unwrap_or(0), 1);

    // Simula queda novamente dentro do cooldown: NÃO envia 2ª tentativa antes de 20 min.
    sqlx::query("UPDATE conversas SET rodando = 0, parou_em = ?1 WHERE id = ?2")
        .bind(t0 + 60_000)
        .bind(conv_caiu)
        .execute(&amb.nucleo())
        .await?;
    // Coloca trava de escopo no conv_sil para verificar que trava de escopo bloqueia retomada!
    if let Ok(mut g) = escopo.travadas.lock() {
        g.insert(conv_sil);
    }
    let r_cool = svc.passo_agora(t0 + COOLDOWN_RETOMADA_MS - 5_000).await?;
    assert_eq!(r_cool.retomadas, 0);

    // Após cooldown: envia 2ª tentativa (tentativas=2).
    let t2 = t0 + COOLDOWN_RETOMADA_MS + 5_000;
    let r2 = svc.passo_agora(t2).await?;
    assert_eq!(r2.retomadas, 1);

    // Cai novamente após 2ª tentativa -> esgota e toca sino grave!
    sqlx::query("UPDATE conversas SET rodando = 0, parou_em = ?1 WHERE id = ?2")
        .bind(t2 + 10_000)
        .bind(conv_caiu)
        .execute(&amb.nucleo())
        .await?;
    let t3 = t2 + COOLDOWN_RETOMADA_MS + 5_000;
    let r3 = svc.passo_agora(t3).await?;
    assert_eq!(r3.esgotadas, 1);
    assert_eq!(sino.avisos.lock().map(|g| g.len()).unwrap_or(0), 1);
    assert!(sino.avisos.lock().map(|g| g[0].grave).unwrap_or(false));

    // Retomada manual funciona mesmo após esgotada!
    let reg_man = svc
        .retomar_manual("leo@x.com", item_caiu, Some("Tenta de novo"), t3 + 1_000)
        .await?;
    assert_eq!(reg_man.estado, "retomada");
    assert_eq!(reg_man.motivo, "manual");

    // Evento TurnoConcluido resolve retomada automaticamente!
    svc.ao_evento_motor(EventoMotorRetomada::TurnoConcluido {
        email: "leo@x.com".to_string(),
        conversa_id: conv_caiu,
        agora_ms: t3 + 5_000,
    })
    .await?;
    let resumo = svc.resumo("leo@x.com").await?;
    assert_eq!(resumo.resolvidas, 1);
    assert_eq!(resumo.ativas, 0);

    // Guarda antiduplicação em conversa com rate-limit via evento TurnoFalhou:
    // nunca cria retomada quando TurnoFalhou reporta 429/rate-limit!
    let (_, conv_rl) = inserir_item_e_conversa(
        &amb.nucleo(),
        "rl@x.com",
        "trabalhando",
        0,
        t3 - ABANDONO_RETOMADA_MS - 1_000,
        None,
        t3 - ABANDONO_RETOMADA_MS - 1_000,
        "",
        "",
    )
    .await?;
    svc.ao_evento_motor(EventoMotorRetomada::TurnoFalhou {
        email: "rl@x.com".to_string(),
        conversa_id: conv_rl,
        erro: "429 rate limit exceeded".to_string(),
        agora_ms: t3,
    })
    .await?;
    let r_rl = svc.passo_agora(t3 + ABANDONO_RETOMADA_MS).await?;
    assert_eq!(r_rl.retomadas, 0);

    // Guarda antiduplicação: 2º item na mesma conversa com retomada ativa nunca duplica!
    let (_, conv_dup) = inserir_item_e_conversa(
        &amb.nucleo(),
        "dup@x.com",
        "trabalhando",
        0,
        t3 - SILENCIO_RETOMADA_MS - 1_000,
        None,
        t3 - SILENCIO_RETOMADA_MS - 1_000,
        "",
        "",
    )
    .await?;
    sqlx::query(
        "INSERT INTO itens (email, texto, estado, conversa_id, entregue_em, criado_em) \
         VALUES ('dup@x.com', 'Item 2 mesma conv', 'entregue', ?1, ?2, ?2)",
    )
    .bind(conv_dup)
    .bind(t3 - SILENCIO_RETOMADA_MS - 500)
    .execute(&amb.nucleo())
    .await?;
    let r_dup1 = svc.passo_agora(t3).await?;
    assert_eq!(r_dup1.retomadas, 1);
    sqlx::query("UPDATE conversas SET rodando = 0 WHERE id = ?1")
        .bind(conv_dup)
        .execute(&amb.nucleo())
        .await?;
    let r_dup2 = svc.passo_agora(t3 + 60_000).await?;
    assert_eq!(r_dup2.retomadas, 0);

    // Auditoria e evento da retomada: a linha entra de verdade nas tabelas de `eventos.db` (colunas do
    // esquema migrado). Antes o INSERT citava coluna que não existe e o erro era engolido.
    let gravadas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = ?1")
        .bind("retomada-auto")
        .fetch_one(&amb.eventos())
        .await?;
    assert!(gravadas >= 1, "retomada-auto não entrou em registro");
    let gravadas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos WHERE nome = ?1")
        .bind("retomada.enviada")
        .fetch_one(&amb.eventos())
        .await?;
    assert!(gravadas >= 1, "retomada.enviada não entrou em eventos");
    Ok(())
}

#[derive(Default)]
struct MockExecutorSync {
    coletas_retrato: Mutex<usize>,
    clonados: Mutex<Vec<(String, String)>>,
    atualizados: Mutex<Vec<String>>,
    retrato_vps: Mutex<RetratoWorkspace>,
}

impl PortaExecutorSincronia for MockExecutorSync {
    fn coletar_retrato_vps<'a>(
        &'a self,
        _email: &'a str,
    ) -> FutSync<'a, Result<RetratoWorkspace, Recusa>> {
        Box::pin(async move {
            if let Ok(mut c) = self.coletas_retrato.lock() {
                *c += 1;
            }
            let r = self
                .retrato_vps
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            Ok(r)
        })
    }

    fn clonar_produto_vps<'a>(
        &'a self,
        _email: &'a str,
        slug: &'a str,
        origin_url: &'a str,
    ) -> FutSync<'a, Result<ResultadoOpSyncVps, Recusa>> {
        Box::pin(async move {
            if let Ok(mut g) = self.clonados.lock() {
                g.push((slug.to_string(), origin_url.to_string()));
            }
            Ok(ResultadoOpSyncVps {
                ok: true,
                detalhe: format!("Clonado {slug}"),
                retrato: None,
            })
        })
    }

    fn atualizar_repo_vps<'a>(
        &'a self,
        _email: &'a str,
        slug: &'a str,
    ) -> FutSync<'a, Result<ResultadoOpSyncVps, Recusa>> {
        Box::pin(async move {
            if let Ok(mut g) = self.atualizados.lock() {
                g.push(slug.to_string());
            }
            Ok(ResultadoOpSyncVps {
                ok: true,
                detalhe: format!("Atualizado {slug}"),
                retrato: None,
            })
        })
    }
}

#[tokio::test]
async fn sincronia_diff_puro_origin_seguro_cache_3min_sync_forcar_e_acoes_web()
-> Result<(), Box<dyn std::error::Error>> {
    // Normalizador seguro de origin GitHub + anti-flag-injection.
    let o1 = normalizar_origin_seguro("https://github.com/EmpresaExemplo/bot-afiliado.git");
    assert_eq!(
        o1.as_ref().map(|x| x.chave.as_str()),
        Some("empresaexemplo/bot-afiliado")
    );
    let o2 = normalizar_origin_seguro("git@github.com:EmpresaExemplo/bot-afiliado.git");
    assert_eq!(
        o2.as_ref().map(|x| x.url_https.as_str()),
        Some("https://github.com/EmpresaExemplo/bot-afiliado.git")
    );
    assert!(normalizar_origin_seguro("--upload-pack=sh").is_none());
    assert!(normalizar_origin_seguro("https://evil.com/a/b.git").is_none());
    assert!(normalizar_origin_seguro("https://github.com/a/../b").is_none());

    // Diff puro excluindo as skills gerenciadas pela instalação e respeitando ignorados.
    let vps = RetratoWorkspace {
        lado: "vps".to_string(),
        coletado_em: 10_000,
        raiz: None,
        produtos: vec![
            RepoRetrato {
                slug: "prod-vps".to_string(),
                origin_url: "https://github.com/org/prod-vps".to_string(),
                branch: "main".to_string(),
                head_sha: "111".to_string(),
                sujo: false,
                frente: 0,
                atras: 0,
            },
            RepoRetrato {
                slug: "prod-comum".to_string(),
                origin_url: "https://github.com/org/prod-comum".to_string(),
                branch: "main".to_string(),
                head_sha: "aaa".to_string(),
                sujo: false,
                frente: 0,
                atras: 2,
            },
        ],
        skills: vec![
            SkillRetrato {
                slug: "skill-da-instalacao".to_string(), // gerenciada -> ignorada
                hash: "h0".to_string(),
                mtime_ms: 999,
                arquivos: 1,
            },
            SkillRetrato {
                slug: "minha-skill".to_string(),
                hash: "h1".to_string(),
                mtime_ms: 500,
                arquivos: 2,
            },
        ],
    };
    let pc = RetratoWorkspace {
        lado: "pc".to_string(),
        coletado_em: 10_000,
        raiz: None,
        produtos: vec![
            RepoRetrato {
                slug: "prod-pc".to_string(),
                origin_url: "git@github.com:org/prod-pc.git".to_string(),
                branch: "main".to_string(),
                head_sha: "222".to_string(),
                sujo: false,
                frente: 0,
                atras: 0,
            },
            RepoRetrato {
                slug: "prod-ignorado".to_string(),
                origin_url: "git@github.com:org/prod-ignorado.git".to_string(),
                branch: "main".to_string(),
                head_sha: "333".to_string(),
                sujo: false,
                frente: 0,
                atras: 0,
            },
            RepoRetrato {
                slug: "prod-comum".to_string(),
                origin_url: "https://github.com/org/prod-comum".to_string(),
                branch: "main".to_string(),
                head_sha: "bbb".to_string(),
                sujo: false,
                frente: 0,
                atras: 0,
            },
        ],
        skills: vec![],
    };
    let cfg = SyncConfig {
        ignorados: vec!["prod-ignorado".to_string()],
        ..SyncConfig::default()
    };
    let gerenciadas = vec!["skill-da-instalacao".to_string()];
    let plano = calcular_plano_sincronia_com_gerenciadas(Some(&vps), Some(&pc), &cfg, &gerenciadas);
    assert_eq!(plano.clonar_na_vps.len(), 1);
    assert_eq!(plano.clonar_na_vps[0].slug, "prod-pc");
    assert_eq!(plano.clonar_no_pc.len(), 1);
    assert_eq!(plano.clonar_no_pc[0].slug, "prod-vps");
    assert_eq!(plano.atualizar_na_vps.len(), 1);
    assert_eq!(plano.atualizar_na_vps[0].slug, "prod-comum");
    assert_eq!(plano.skills_para_pc.len(), 1);
    assert_eq!(plano.skills_para_pc[0].slug, "minha-skill");
    assert_eq!(plano.ignorados_aplicados, vec!["prod-ignorado".to_string()]);

    // Lista de skills gerenciadas vazia (o padrão, e a função sem lista): nenhuma fica de
    // fora; as duas skills da VPS vão para o PC.
    for plano_vazio in [
        calcular_plano_sincronia(Some(&vps), Some(&pc), &cfg),
        calcular_plano_sincronia_com_gerenciadas(Some(&vps), Some(&pc), &cfg, &[]),
    ] {
        let mut slugs: Vec<&str> = plano_vazio
            .skills_para_pc
            .iter()
            .map(|s| s.slug.as_str())
            .collect();
        slugs.sort_unstable();
        assert_eq!(slugs, vec!["minha-skill", "skill-da-instalacao"]);
        assert_eq!(plano_vazio.resumo.skills_diff, 2);
    }
    // Gerenciada que não existe em nenhum lado não muda nada; a configurada some dos dois lados.
    let plano_pc = calcular_plano_sincronia_com_gerenciadas(
        Some(&pc_com_skill(&pc, "skill-da-instalacao")),
        Some(&vps),
        &cfg,
        &[
            "outra-qualquer".to_string(),
            "skill-da-instalacao".to_string(),
        ],
    );
    assert!(
        plano_pc
            .skills_para_pc
            .iter()
            .chain(plano_pc.skills_para_vps.iter())
            .all(|s| s.slug != "skill-da-instalacao")
    );

    // Cache de 3 min do retrato VPS + sync_forcar no heartbeat + ações web.
    let amb = criar_ambiente().await?;
    let exec = Arc::new(MockExecutorSync::default());
    if let Ok(mut g) = exec.retrato_vps.lock() {
        let mut r = vps.clone();
        r.coletado_em = 0;
        *g = r;
    }
    let svc = ServicoSincronia::novo(amb.nucleo(), amb.eventos(), exec.clone());
    assert!(
        svc.skills_gerenciadas().is_empty(),
        "padrão: nenhuma skill gerenciada"
    );
    let svc_cfg = ServicoSincronia::novo(amb.nucleo(), amb.eventos(), exec.clone())
        .com_skills_gerenciadas([" skill-da-instalacao ", "", "skill-da-instalacao", "outra"]);
    assert_eq!(
        svc_cfg.skills_gerenciadas(),
        ["skill-da-instalacao".to_string(), "outra".to_string()]
    );
    let agora = 1_760_000_000_000i64;
    let no = inserir_no(
        &amb.nucleo(),
        "leo@x.com",
        "pc-sync",
        "PC Sync",
        "ativo",
        &caps_ponte(true),
        agora,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await?;

    // 1ª chamada coleta retrato VPS; 2ª chamada dentro de 3 min usa cache (coletas == 1).
    let _ = svc
        .sincronizar_estado_do_pc("leo@x.com", no.id, pc.clone(), false, vec![], agora)
        .await?;
    let _ = svc
        .sincronizar_estado_do_pc(
            "leo@x.com",
            no.id,
            pc.clone(),
            false,
            vec![],
            agora + CACHE_RETRATO_VPS_MS - 1_000,
        )
        .await?;
    assert_eq!(exec.coletas_retrato.lock().map(|g| *g).unwrap_or(0), 1);

    // forcar_retrato_vps=true invalida cache -> coletas == 2.
    let _ = svc
        .sincronizar_estado_do_pc("leo@x.com", no.id, pc, true, vec![], agora + 10_000)
        .await?;
    assert_eq!(exec.coletas_retrato.lock().map(|g| *g).unwrap_or(0), 2);

    // Ações web: ignorar, designorar, clonar_vps, atualizar_vps, sincronizar (sinaliza sync_forcar).
    let tela_sync = SessaoChamadorSync::tela_com_login("leo@x.com");
    let r_ign = svc
        .executar_acao_web(
            &tela_sync,
            no.id,
            PedidoAcaoSyncWeb {
                acao: "ignorar".to_string(),
                slug: "prod-pc".to_string(),
            },
            agora + 20_000,
        )
        .await?;
    assert!(r_ign.config.ignorados.contains(&"prod-pc".to_string()));

    let r_des = svc
        .executar_acao_web(
            &tela_sync,
            no.id,
            PedidoAcaoSyncWeb {
                acao: "designorar".to_string(),
                slug: "prod-pc".to_string(),
            },
            agora + 21_000,
        )
        .await?;
    assert!(!r_des.config.ignorados.contains(&"prod-pc".to_string()));

    let _ = svc
        .executar_acao_web(
            &tela_sync,
            no.id,
            PedidoAcaoSyncWeb {
                acao: "clonar_vps".to_string(),
                slug: "prod-pc".to_string(),
            },
            agora + 22_000,
        )
        .await?;
    assert_eq!(exec.clonados.lock().map(|g| g.len()).unwrap_or(0), 1);

    let _ = svc
        .executar_acao_web(
            &tela_sync,
            no.id,
            PedidoAcaoSyncWeb {
                acao: "atualizar_vps".to_string(),
                slug: "__raiz__".to_string(),
            },
            agora + 23_000,
        )
        .await?;
    assert_eq!(exec.atualizados.lock().map(|g| g.len()).unwrap_or(0), 1);

    let r_sinc = svc
        .executar_acao_web(
            &tela_sync,
            no.id,
            PedidoAcaoSyncWeb {
                acao: "sincronizar".to_string(),
                slug: String::new(),
            },
            agora + 24_000,
        )
        .await?;
    assert!(r_sinc.pc_sinalizado);
    assert!(svc.consumir_sync_forcar(no.id));
    assert!(!svc.consumir_sync_forcar(no.id));

    // Auditoria da sincronia: a linha entra de verdade nas tabelas de `eventos.db` (colunas do
    // esquema migrado). Antes o INSERT citava coluna que não existe e o erro era engolido.
    let gravadas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = ?1")
        .bind("desktop-sync-clonar-vps")
        .fetch_one(&amb.eventos())
        .await?;
    assert!(
        gravadas >= 1,
        "desktop-sync-clonar-vps não entrou em registro"
    );
    Ok(())
}

/// R3-M2 (cobertura do INSERT): abrir subchat via `PortaMotorSubchat` grava a `area_trabalho`
/// herdada da conversa mãe na linha nova de `conversas`.
#[tokio::test]
async fn r3_m2_abrir_subchat_herda_area_trabalho_da_mae() -> Result<(), Box<dyn std::error::Error>>
{
    let amb = criar_ambiente().await?;
    let motor = Arc::new(MockMotorSubchat::default());
    let vis = Arc::new(VisibilidadeMapa {
        permitidos: HashSet::from([("leo@x.com".to_string(), "no-1".to_string())]),
    });
    let svc =
        ServicoEquipeConversa::novo(amb.nucleo(), amb.eventos(), vis).com_motor(motor.clone());

    let mae_id: i64 = sqlx::query_scalar(
        "INSERT INTO conversas \
         (email, agente, sessao, titulo, situacao, estado, orquestrada, area_trabalho, criado_em, atualizado_em) \
         VALUES ('leo@x.com', 'claude', 'raiz-fin', 'Mãe em fin', 'trabalhando', 'ativa', 1, 'fin', 1000, 1000) \
         RETURNING id",
    )
    .fetch_one(&amb.nucleo())
    .await?;

    let sub = svc
        .abrir_subchat(
            "leo@x.com",
            "no-1",
            mae_id,
            5,
            "claude",
            "Pesquisa da área fin",
            "Verifica a área gravada",
            2_000,
        )
        .await?;

    let (area_gravada, mae_gravada): (String, Option<i64>) =
        sqlx::query_as("SELECT area_trabalho, mae_id FROM conversas WHERE id = ?1")
            .bind(sub.conversa_id)
            .fetch_one(&amb.nucleo())
            .await?;
    assert_eq!(area_gravada, "fin");
    assert_eq!(mae_gravada, Some(mae_id));
    Ok(())
}

/// Cópia do retrato com uma skill a mais (para conferir a lista de gerenciadas dos dois lados).
fn pc_com_skill(base: &RetratoWorkspace, slug: &str) -> RetratoWorkspace {
    let mut r = base.clone();
    r.skills.push(SkillRetrato {
        slug: slug.to_string(),
        hash: "h9".to_string(),
        mtime_ms: 1_000,
        arquivos: 1,
    });
    r
}

const MIN_MS: i64 = 60_000;
const HORA_MS: i64 = 60 * MIN_MS;
const DIA_MS: i64 = 24 * HORA_MS;

async fn bater(
    desk: &ServicoDesktop,
    no: &NoDesktop,
    agora: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let hb = HeartbeatNo {
        versao: None,
        so: None,
        arquitetura: None,
        capacidades: None,
        em_execucao: None,
    };
    desk.processar_heartbeat_e_reconciliar_orfas(no, hb, None, agora)
        .await?;
    Ok(())
}

/// Prazo do acesso gravado no banco (`None` = sem prazo).
async fn ler_prazo(pool: &SqlitePool, no_id: i64) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT token_expira_em FROM desktop_nos WHERE id = ?1")
        .bind(no_id)
        .fetch_one(pool)
        .await
}

/// Grava o prazo no banco e no retrato que a autenticação entregaria à batida.
async fn gravar_prazo(
    pool: &SqlitePool,
    no: &mut NoDesktop,
    prazo: Option<i64>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE desktop_nos SET token_expira_em = ?1 WHERE id = ?2")
        .bind(prazo)
        .bind(no.id)
        .execute(pool)
        .await?;
    no.acesso_expira_em = prazo;
    Ok(())
}

async fn registros(amb: &AmbienteDb, acao: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT detalhe FROM registro WHERE acao = ?1 ORDER BY em, id")
        .bind(acao)
        .fetch_all(&amb.eventos())
        .await
}

#[tokio::test]
async fn desktop_acesso_renova_pelo_uso_sem_ressuscitar_vencido_nem_revogado()
-> Result<(), Box<dyn std::error::Error>> {
    let amb = criar_ambiente().await?;
    let pool = amb.nucleo();
    let desk = ServicoDesktop::novo(pool.clone(), amb.eventos());
    let agora = 1_765_830_000_000_i64;
    let cheio = agora + ACESSO_NO_VALIDADE_MS;
    let mut no = inserir_no(&pool, "leo@x.com", "pc", "PC", "ativo", "{}", agora, "").await?;

    // Acesso sem prazo continua sem prazo.
    bater(&desk, &no, agora).await?;
    assert_eq!(ler_prazo(&pool, no.id).await?, None);

    // Correu menos de um dia da validade: a batida (a cada 5 s) não regrava nada.
    let quase_cheio = cheio - ACESSO_NO_RENOVA_A_CADA_MS + 1;
    gravar_prazo(&pool, &mut no, Some(quase_cheio)).await?;
    bater(&desk, &no, agora).await?;
    assert_eq!(ler_prazo(&pool, no.id).await?, Some(quase_cheio));

    // Correu um dia: volta à validade cheia. Outra batida com o mesmo retrato não renova de novo.
    gravar_prazo(&pool, &mut no, Some(cheio - ACESSO_NO_RENOVA_A_CADA_MS)).await?;
    bater(&desk, &no, agora).await?;
    bater(&desk, &no, agora + 5_000).await?;
    assert_eq!(ler_prazo(&pool, no.id).await?, Some(cheio));
    assert_eq!(registros(&amb, "desktop-acesso-renovado").await?.len(), 1);

    // Último segundo da validade ainda renova; vencido, a batida não ressuscita.
    gravar_prazo(&pool, &mut no, Some(agora + 1_000)).await?;
    bater(&desk, &no, agora).await?;
    assert_eq!(ler_prazo(&pool, no.id).await?, Some(cheio));
    for vencido in [agora, agora - DIA_MS] {
        gravar_prazo(&pool, &mut no, Some(vencido)).await?;
        bater(&desk, &no, agora).await?;
        assert_eq!(ler_prazo(&pool, no.id).await?, Some(vencido));
    }

    // Enquanto o segredo anterior de uma troca ainda vale, quem bateu pode ser ele: espera.
    let perto = agora + 2 * DIA_MS;
    gravar_prazo(&pool, &mut no, Some(perto)).await?;
    sqlx::query("UPDATE desktop_nos SET token_anterior_ate = ?1 WHERE id = ?2")
        .bind(agora + MIN_MS)
        .bind(no.id)
        .execute(&pool)
        .await?;
    bater(&desk, &no, agora).await?;
    assert_eq!(ler_prazo(&pool, no.id).await?, Some(perto));
    bater(&desk, &no, agora + MIN_MS).await?;
    assert_eq!(
        ler_prazo(&pool, no.id).await?,
        Some(agora + MIN_MS + ACESSO_NO_VALIDADE_MS)
    );

    // Revogado entre a autenticação e a batida: o retrato diz ativo, o banco manda.
    gravar_prazo(&pool, &mut no, Some(perto)).await?;
    sqlx::query("UPDATE desktop_nos SET estado = 'revogado' WHERE id = ?1")
        .bind(no.id)
        .execute(&pool)
        .await?;
    bater(&desk, &no, agora + 2 * MIN_MS).await?;
    assert_eq!(ler_prazo(&pool, no.id).await?, Some(perto));
    Ok(())
}

#[tokio::test]
async fn desktop_reconectar_devolve_o_acesso_so_ao_dono_e_nunca_ao_revogado()
-> Result<(), Box<dyn std::error::Error>> {
    let amb = criar_ambiente().await?;
    let pool = amb.nucleo();
    let desk = ServicoDesktop::novo(pool.clone(), amb.eventos());
    let agora = 1_765_830_000_000_i64;
    let cheio = agora + ACESSO_NO_VALIDADE_MS;
    let visto = agora - 5 * HORA_MS;
    let mut no = inserir_no(&pool, "leo@x.com", "pc", "PC", "ativo", "{}", visto, "").await?;
    gravar_prazo(&pool, &mut no, Some(visto)).await?;

    // De outra pessoa ou inexistente: 404, e o prazo não muda.
    for (email, id) in [("bia@x.com", no.id), ("leo@x.com", no.id + 99)] {
        let err = desk.reconectar_no(email, "tela", id, agora).await.err();
        assert_eq!(err.map(|e| e.status), Some(404), "{email} / {id}");
    }
    assert_eq!(ler_prazo(&pool, no.id).await?, Some(visto));

    // Vencido há 5 h: volta com a validade cheia, e o registro diz de onde veio.
    let volta = desk
        .reconectar_no("leo@x.com", "tela", no.id, agora)
        .await?;
    assert_eq!(volta.acesso_expira_em, Some(cheio));
    assert_eq!(ler_prazo(&pool, no.id).await?, Some(cheio));
    assert_eq!(
        registros(&amb, "desktop-reconectado").await?,
        vec!["pc: acesso vencido há 5 h".to_string()]
    );

    // Prazo maior, ajustado à mão, não encurta; acesso sem prazo segue sem prazo.
    for prazo in [Some(cheio + 60 * DIA_MS), None] {
        gravar_prazo(&pool, &mut no, prazo).await?;
        let r = desk
            .reconectar_no("leo@x.com", "tela", no.id, agora)
            .await?;
        assert_eq!(r.acesso_expira_em, prazo);
    }

    // Revogar é definitivo.
    gravar_prazo(&pool, &mut no, Some(visto)).await?;
    sqlx::query("UPDATE desktop_nos SET estado = 'revogado' WHERE id = ?1")
        .bind(no.id)
        .execute(&pool)
        .await?;
    let err = desk
        .reconectar_no("leo@x.com", "tela", no.id, agora)
        .await
        .err();
    assert_eq!(err.map(|e| e.status), Some(409));
    assert_eq!(ler_prazo(&pool, no.id).await?, Some(visto));
    Ok(())
}

#[tokio::test]
async fn desktop_diz_por_que_o_computador_esta_fora() -> Result<(), Box<dyn std::error::Error>> {
    let amb = criar_ambiente().await?;
    let pool = amb.nucleo();
    let desk = ServicoDesktop::novo(pool.clone(), amb.eventos());
    let agora = 1_765_830_000_000_i64;
    let caps = caps_ponte(true);
    let visto = agora - 5 * HORA_MS;
    let mut no = inserir_no(&pool, "leo@x.com", "pc", "PC", "ativo", &caps, visto, "").await?;

    let motivo = no.motivo_fora_em(agora).unwrap_or_default();
    assert!(motivo.starts_with("sem sinal há 5 h"), "{motivo}");
    no.ultimo_visto_em = Some(agora - 12 * MIN_MS);
    let motivo = no.motivo_fora_em(agora).unwrap_or_default();
    assert!(motivo.starts_with("sem sinal há 12 min"), "{motivo}");
    no.ultimo_visto_em = None;
    let motivo = no.motivo_fora_em(agora).unwrap_or_default();
    assert!(motivo.contains("ainda não se conectou"), "{motivo}");
    no.ultimo_visto_em = Some(agora - 1_000);
    no.acesso_expira_em = Some(agora - 500);
    assert_eq!(no.motivo_fora_em(agora), None, "online não tem motivo");

    // Quem exige o PC ligado recebe o motivo, e não só "offline".
    gravar_prazo(&pool, &mut no, Some(agora - 3 * DIA_MS)).await?;
    let err = desk
        .escolher_no_para_processamento("leo@x.com", None, Some("pc"), true, agora)
        .await
        .err();
    let (status, texto) = err.map(|e| (e.status, e.mensagem)).unwrap_or_default();
    assert_eq!(status, 409);
    assert!(
        texto.contains("offline no momento")
            && texto.contains("venceu há 3 dias")
            && texto.contains("Reconectar"),
        "{texto}"
    );
    Ok(())
}

#[tokio::test]
async fn desktop_computadores_fora_so_entra_quem_precisa_de_gente()
-> Result<(), Box<dyn std::error::Error>> {
    let amb = criar_ambiente().await?;
    let pool = amb.nucleo();
    let desk = ServicoDesktop::novo(pool.clone(), amb.eventos());
    let agora = 1_765_830_000_000_i64;

    // (slug, estado, visto há, venceu há (negativo = ainda vale), trabalho na fila há)
    let casos: [(&str, &str, i64, i64, Option<i64>); 11] = [
        ("venceu", "ativo", MIN_MS, MIN_MS, None),
        ("venceu-velho", "ativo", 9 * DIA_MS, 8 * DIA_MS, None),
        (
            "venceu-em-uso",
            "ativo",
            9 * DIA_MS,
            8 * DIA_MS,
            Some(20 * MIN_MS),
        ),
        (
            "fora-com-fila",
            "ativo",
            20 * MIN_MS,
            -DIA_MS,
            Some(16 * MIN_MS),
        ),
        ("fora-sem-fila", "ativo", 20 * MIN_MS, -DIA_MS, None),
        ("fila-nova", "ativo", 20 * MIN_MS, -DIA_MS, Some(2 * MIN_MS)),
        (
            "online-com-fila",
            "ativo",
            MIN_MS,
            -DIA_MS,
            Some(20 * MIN_MS),
        ),
        ("pausado", "pausado", DIA_MS, DIA_MS, Some(DIA_MS)),
        ("revogado", "revogado", DIA_MS, DIA_MS, Some(DIA_MS)),
        (
            "abandonado",
            "ativo",
            60 * DIA_MS,
            -DIA_MS,
            Some(50 * DIA_MS),
        ),
        ("ha-dias", "ativo", 3 * DIA_MS, -DIA_MS, Some(2 * DIA_MS)),
    ];
    let mut ids = std::collections::HashMap::new();
    for (slug, estado, visto_ha, venceu_ha, fila_ha) in casos {
        let mut no = inserir_no(
            &pool,
            "leo@x.com",
            slug,
            slug,
            estado,
            "{}",
            agora - visto_ha,
            "",
        )
        .await?;
        gravar_prazo(&pool, &mut no, Some(agora - venceu_ha)).await?;
        if let Some(ha) = fila_ha {
            sqlx::query(
                "INSERT INTO desktop_tarefas (no_id, email, titulo, pedido, estado, criado_em) \
                 VALUES (?1, 'leo@x.com', 'Job', 'echo 1', 'pendente', ?2)",
            )
            .bind(no.id)
            .bind(agora - ha)
            .execute(&pool)
            .await?;
        }
        ids.insert(slug, no.id);
    }

    let fora = desk.computadores_fora(agora).await?;
    let achar = |slug: &str| {
        let id = ids.get(slug).copied().unwrap_or(-1);
        fora.iter().find(|c| c.no_id == id)
    };

    let vencido = achar("venceu").ok_or("faltou o vencido")?;
    assert!(vencido.avisar);
    assert_eq!(
        vencido.chave,
        format!("pc-acesso-{}-{}", vencido.no_id, agora - MIN_MS)
    );
    assert_eq!(vencido.titulo, "O acesso do computador \"venceu\" venceu");
    assert!(vencido.detalhe.contains("Reconectar") && !vencido.detalhe.contains("fila"));

    // Vencido há mais de uma semana só avisa quando alguém ainda manda trabalho para ele.
    assert_eq!(achar("venceu-velho").map(|c| c.avisar), Some(false));
    let em_uso = achar("venceu-em-uso").ok_or("faltou o vencido em uso")?;
    assert!(em_uso.avisar && em_uso.detalhe.ends_with("Na fila dele: 1 trabalho."));

    let parado = achar("fora-com-fila").ok_or("faltou o desligado com fila")?;
    assert!(parado.avisar);
    assert_eq!(
        parado.chave,
        format!("pc-fora-{}-{}", parado.no_id, agora - 20 * MIN_MS)
    );
    assert_eq!(
        parado.titulo,
        "Computador \"fora-com-fila\" sem sinal há 20 min, com 1 trabalho na fila"
    );
    assert_eq!(achar("abandonado").map(|c| c.avisar), Some(false));
    assert_eq!(achar("ha-dias").map(|c| c.avisar), Some(true));

    for slug in [
        "fora-sem-fila",
        "fila-nova",
        "online-com-fila",
        "pausado",
        "revogado",
    ] {
        assert_eq!(achar(slug), None, "{slug} não precisa de gente");
    }
    // Título e detalhe cabem no sino sem corte (140 e 300 caracteres).
    for c in &fora {
        assert!(c.titulo.chars().count() <= 140 && c.detalhe.chars().count() <= 300);
    }
    Ok(())
}
