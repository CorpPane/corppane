//! Suíte abrangente do complemento do Caderno 6 v1.5 (`N4b`):
//! - `C6-06`: 5 fontes unificadas, chave canônica, metadados, `app_timer` (teto 10 + troca),
//!   `agendado` (horizontes/tetos), frontmatter `.md` round-trip + abusos (`..`, `M-73`, `> 64 KiB`,
//!   campos desconhecidos/perigosos, YAML perigoso) e sincronia anti-loop (`AUT-10`);
//! - `C6-05`: ciclo de vida da conta (suspensão, rebaixamento `completo -> so_apps`, substituto em
//!   área com trava N3, reativação sem tempestade, arquivamento e perda de acesso à área);
//! - `C6-12` e `C6-14`: CLIs `orq-cron` e `orq-aviso` via UDS `SO_PEERCRED`, `deny_unknown_fields`,
//!   limites de tamanho, bloqueio anti-forja e `ControladorTaxaLru` (LRU `O(1)`, poda de chaves
//!   vazias e relógio fail-closed);
//! - `AUT-14`, `AUT-15`, `AUT-16`: Visão do Time isolada, Bastidores da Máquina somente admin sem
//!   env/segredos/args + cache fail-closed, e Mapa Externo `_contexto/automacoes.md` (`<= 256 KiB`, `M-73`);
//! - `C6-04` + `C6-30`: matriz consolidada de autorização (`401` antes de `403`, `so_apps` + allowlist,
//!   aparelho `leitura`/`operacao`/`admin`, Nível 3, `servico` e `404` sem oráculo);
//! - `C6-23` (`PC-10` + `A7`): espera por nó (`12..=72 h`, nó alheio `403` sem oráculo, dedup,
//!   recuo de relógio fail-closed, reconexão `A7`, expiração, cancelamento, `seguir_sem_no` e LRU);
//! - `C6-25`: importador idempotente `2x`, `--ensaiar`, `dono_motor = antigo`, `pendente_n3`,
//!   colisões e zero segredos em claro;
//! - `C6-27` e `C6-28`: máquina de virada em 4 lotes `N6` (zero disparo duplicado, rollback atômico,
//!   estabilização `7 d`) e validador `P14` (wrappers + telemetria fail-closed);
//! - `C6-32`: `100% snake_case` em serde e `Debug` `[REDACTED]`.

use std::collections::{BTreeMap, BTreeSet};

use nucleo_agenda::c6::avisos::{DecisaoTaxaAviso, GravidadeAviso, OrigemTaxaAviso, PoliticaAviso};
use nucleo_agenda::c6::esperas_e_virada::{
    EntradaImportacaoAgendado, EntradaImportacaoChaveRef, EntradaImportacaoRotinaMd,
    EntradaImportacaoScript, EntradaInventarioWrapper, EntradaTelemetriaWrapper, EstadoEsperaNo,
    EstadoImportadorAgenda, EstadoLoteVirada, EstadoWrapperTransitorio, ItemViradaN6,
    JANELA_ESTABILIZACAO_N6_S, LoteImportacaoAgenda, LoteViradaN6,
    MAX_ESPERAS_NO_ATIVAS_POR_PESSOA, MaquinaViradaN6, MotivoCancelamentoEsperaNo, NoPareadoInfo,
    ObservacaoLoteN6, PRAZO_ESPERA_NO_MAX_HORAS, PRAZO_ESPERA_NO_MIN_HORAS, RepositorioEsperasNo,
    ResultadoRegistroEsperaNo, SegredoRedigido, SnapshotPreLote, SolicitacaoEsperaNo,
    TipoWrapperTransitorio, TitularEsperaNo, avaliar_expiracao_espera_no,
    retomar_espera_no_por_reconexao, seguir_sem_no_espera, validar_conclusao_p14,
    validar_prazo_espera_no_horas,
};
use nucleo_agenda::c6::execucao::{EstadoAprovacaoScript, ModoExecScript};
use nucleo_agenda::c6::fontes_e_bastidores::{
    AcaoItemCicloVida, AutoridadeAgenda, CACHE_BASTIDORES_TTL_S, CLI_EXIT_ARGUMENTO_INVALIDO,
    CLI_EXIT_LIMITE_TAXA, CLI_EXIT_PERMISSAO_RECUSADA, CacheBastidores, CategoriaOrqAviso,
    ChaveCanonicaAgenda, ContextoAutorizacaoC6, ControladorTaxaLru, CredencialPeerUds,
    DecisaoSincroniaMd, DestinoEsperasCicloVida, DonoMotor, DonoSubstitutoArea,
    ESCOPO_SERVICO_AGENDADOR_INTERNO, EntradaBastidorBruta, EntradaMetadadosAgenda,
    EnvelopeOrqAviso, EnvelopeOrqCron, EscopoAcesso, EscopoAparelho, EscopoItemAgenda,
    EstadoAutomacaoExterna, EstadoConta, FiltroVisaoTime, FonteAgenda, IdentidadePeerUds,
    ItemAgendaBrutoVisao, ItemAgendaGovernanca, MAX_ARQUIVO_MD_BYTES, MAX_ENVELOPE_ORQ_AVISO_BYTES,
    MAX_ENVELOPE_ORQ_CRON_BYTES, MAX_MAPA_EXTERNO_BYTES, MotivoSuspensaoItem, OperacaoAgendaC6,
    OrigemBastidor, PapelArea, PapelGlobal, QuandoAgenda, TipoAtorAgenda, VerboOrqCron,
    avaliar_autorizacao_c6, avaliar_sincronia_rotina_md, gerar_rotina_md, parsear_mapa_externo_md,
    parsear_rotina_md, planejar_arquivamento_area, planejar_perda_acesso_area,
    planejar_reativacao_conta, planejar_rebaixamento_so_apps, planejar_sincronia_app_timers,
    planejar_suspensao_conta, projetar_bastidores_maquina, projetar_visao_time,
    validar_chamada_orq_aviso, validar_chamada_orq_cron, validar_elegibilidade_disparo,
    validar_fuso_iana, validar_metadados_item_agenda, validar_pre_rebaixamento_so_apps,
    validar_tetos_agendados,
};
use nucleo_agenda::c6::redacao::{
    RedatorSegredos, SINAL_M73_CONTROLE, SINAL_M73_DIRECAO, SINAL_M73_LARGURA_ZERO,
};
use serde_json::Value;

type Res = Result<(), Box<dyn std::error::Error>>;

fn ctx_admin(pessoa: &str) -> ContextoAutorizacaoC6 {
    ContextoAutorizacaoC6 {
        parametro_proibido_query: false,
        superficie_nativa_com_cookie: false,
        autenticado: true,
        origem_valida: true,
        dois_passos_pendente: false,
        tipo_ator: TipoAtorAgenda::Pessoa,
        papel: PapelGlobal::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
        estado_conta: EstadoConta::Ativa,
        escopo_aparelho: EscopoAparelho::Admin,
        nivel3_confirmado: true,
        pessoa: pessoa.to_owned(),
        areas_papeis: BTreeMap::new(),
        areas_arquivadas: BTreeSet::new(),
        escopos_servico: BTreeSet::new(),
    }
}

fn ctx_membro(pessoa: &str, area: &str, papel_area: PapelArea) -> ContextoAutorizacaoC6 {
    let mut areas_papeis = BTreeMap::new();
    areas_papeis.insert(area.to_owned(), papel_area);
    ContextoAutorizacaoC6 {
        parametro_proibido_query: false,
        superficie_nativa_com_cookie: false,
        autenticado: true,
        origem_valida: true,
        dois_passos_pendente: false,
        tipo_ator: TipoAtorAgenda::Pessoa,
        papel: PapelGlobal::Usuario,
        escopo_acesso: EscopoAcesso::Completo,
        estado_conta: EstadoConta::Ativa,
        escopo_aparelho: EscopoAparelho::Operacao,
        nivel3_confirmado: false,
        pessoa: pessoa.to_owned(),
        areas_papeis,
        areas_arquivadas: BTreeSet::new(),
        escopos_servico: BTreeSet::new(),
    }
}

fn ctx_so_apps(pessoa: &str) -> ContextoAutorizacaoC6 {
    let mut c = ctx_membro(pessoa, "area-a", PapelArea::Operador);
    c.escopo_acesso = EscopoAcesso::SoApps;
    c
}

fn rotina_md_valida() -> String {
    [
        "---",
        "id: rot-diaria-01",
        "nome: \"Resumo diário: vendas #1\"",
        "quando: \"*/15 * * * *\"",
        "fuso: America/Sao_Paulo",
        "agente: analista-operacional",
        "modelo: modelo-padrao-v2",
        "esforco: medio",
        "pasta_rel: areas/comercial/rotinas",
        "escopo: area",
        "area_id: comercial",
        "avisar: quando-precisar",
        "ligada: true",
        "---",
        "Revise os pedidos pendentes de hoje.",
        "",
        "```text",
        "Exemplo preservado no corpo com acentuação: ação, coração, €100.",
        "```",
        "",
    ]
    .join("\n")
}

fn verificar_todas_chaves_snake_case(valor: &Value) -> Result<(), String> {
    match valor {
        Value::Object(mapa) => {
            for (chave, sub) in mapa {
                if chave.is_empty()
                    || !chave
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err(format!("Chave JSON fora de snake_case: '{chave}'"));
                }
                verificar_todas_chaves_snake_case(sub)?;
            }
        }
        Value::Array(itens) => {
            for item in itens {
                verificar_todas_chaves_snake_case(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

// =============================================================================
// 1. C6-06 — 5 fontes unificadas, chave canônica, metadados e frontmatter .md
// =============================================================================

#[test]
fn c6_06_cinco_fontes_chave_canonica_e_metadados() -> Res {
    assert_eq!(FonteAgenda::todas().len(), 5);

    let c1 = ChaveCanonicaAgenda::construir(FonteAgenda::RotinaAgente, "ana", "resumo-diario")?;
    let c2 = ChaveCanonicaAgenda::construir(FonteAgenda::RotinaAgente, "ana", "resumo-diario")?;
    let c3 = ChaveCanonicaAgenda::construir(FonteAgenda::Script, "ana", "resumo-diario")?;
    assert_eq!(c1.chave, "rotina_agente:ana:resumo-diario");
    assert_eq!(c1.hash_sha256, c2.hash_sha256);
    assert_ne!(c1.hash_sha256, c3.hash_sha256);
    assert_eq!(c1.hash_sha256.len(), 64);

    // Recusa slug com maiúscula, barra ou travessia.
    assert!(ChaveCanonicaAgenda::construir(FonteAgenda::Script, "ana", "Resumo").is_err());
    assert!(ChaveCanonicaAgenda::construir(FonteAgenda::Script, "ana", "a/b").is_err());
    assert!(ChaveCanonicaAgenda::construir(FonteAgenda::Script, "ana", "..").is_err());

    // Fusos IANA válidos e inválidos.
    assert_eq!(validar_fuso_iana("UTC")?, "UTC");
    assert_eq!(validar_fuso_iana("America/Sao_Paulo")?, "America/Sao_Paulo");
    assert_eq!(
        validar_fuso_iana("America/Argentina/Buenos_Aires")?,
        "America/Argentina/Buenos_Aires"
    );
    assert!(validar_fuso_iana("Mars/Olympus").is_err());
    assert!(validar_fuso_iana("../UTC").is_err());
    assert!(validar_fuso_iana("America/Sao_Paulo\u{202E}").is_err());

    // Validação das 5 fontes: gatilho_webhook exige autoridade = app; app_timer exige teto <= 60.
    let mut ent_webhook = EntradaMetadadosAgenda {
        fonte: FonteAgenda::GatilhoWebhook,
        pessoa: "ana".to_owned(),
        slug: "hook-pagamentos".to_owned(),
        nome: "Webhook Pagamentos".to_owned(),
        quando: QuandoAgenda::Evento {
            nome_evento: "externo.pagamento".to_owned(),
        },
        fuso: "UTC".to_owned(),
        pasta_rel: None,
        avisar: PoliticaAviso::QuandoPrecisar,
        ligada: true,
        escopo: EscopoItemAgenda::Pessoal,
        area_id: None,
        app_slug: None,
        autoridade: AutoridadeAgenda::Rotina,
        teto_min: Some(10),
        de_agente: false,
    };
    assert!(validar_metadados_item_agenda(&ent_webhook, Some(1_000)).is_err());
    ent_webhook.autoridade = AutoridadeAgenda::App;
    let ok_webhook = validar_metadados_item_agenda(&ent_webhook, Some(1_000))?;
    assert_eq!(ok_webhook.autoridade, AutoridadeAgenda::App);

    let mut ent_app = EntradaMetadadosAgenda {
        fonte: FonteAgenda::AppTimer,
        pessoa: "ana".to_owned(),
        slug: "coleta-minuto".to_owned(),
        nome: "Coleta de app".to_owned(),
        quando: QuandoAgenda::IntervaloMin { minutos: 5 },
        fuso: "America/Sao_Paulo".to_owned(),
        pasta_rel: Some("apps/monitor".to_owned()),
        avisar: PoliticaAviso::SoErro,
        ligada: true,
        escopo: EscopoItemAgenda::Area,
        area_id: Some("operacao".to_owned()),
        app_slug: Some("monitor".to_owned()),
        autoridade: AutoridadeAgenda::App,
        teto_min: Some(61),
        de_agente: false,
    };
    assert!(validar_metadados_item_agenda(&ent_app, None).is_err());
    ent_app.teto_min = Some(60);
    assert!(validar_metadados_item_agenda(&ent_app, None).is_ok());

    // Troca em app no limite de 10 timers (`TC6-15`): desativa primeiro o removido; 11o recusa.
    let atuais_10: Vec<String> = (1..=10).map(|i| format!("timer-{i:02}")).collect();
    let mut desejados_11 = atuais_10.clone();
    desejados_11.push("timer-11".to_owned());
    assert!(planejar_sincronia_app_timers("monitor", &atuais_10, &desejados_11).is_err());

    let mut troca_10 = atuais_10.clone();
    if let Some(primeiro) = troca_10.first_mut() {
        *primeiro = "timer-novo".to_owned();
    }
    let plano_troca = planejar_sincronia_app_timers("monitor", &atuais_10, &troca_10)?;
    assert_eq!(plano_troca.desativar_primeiro, ["timer-01".to_owned()]);
    assert_eq!(plano_troca.total_ativos_final, 10);

    // Agendado: horizonte de agente (5 min..90 d) e tetos (60/pessoa, 5/conversa).
    let ag_agente_cedo = EntradaMetadadosAgenda {
        fonte: FonteAgenda::Agendado,
        pessoa: "ana".to_owned(),
        slug: "lembrete-1".to_owned(),
        nome: "Lembrete".to_owned(),
        quando: QuandoAgenda::Pontual {
            quando_epoch_s: 1_100,
        },
        fuso: "UTC".to_owned(),
        pasta_rel: None,
        avisar: PoliticaAviso::QuandoPrecisar,
        ligada: true,
        escopo: EscopoItemAgenda::Pessoal,
        area_id: None,
        app_slug: None,
        autoridade: AutoridadeAgenda::Rotina,
        teto_min: None,
        de_agente: true,
    };
    assert!(validar_metadados_item_agenda(&ag_agente_cedo, Some(1_000)).is_err());
    assert!(validar_tetos_agendados(59, 4).is_ok());
    assert!(validar_tetos_agendados(60, 0).is_err());
    assert!(validar_tetos_agendados(10, 5).is_err());

    Ok(())
}

#[test]
fn c6_06_frontmatter_md_roundtrip_sincronia_e_abusos() -> Res {
    let original = rotina_md_valida();
    let parsed = parsear_rotina_md(original.as_bytes())?;
    assert_eq!(parsed.id.as_deref(), Some("rot-diaria-01"));
    assert_eq!(parsed.nome, "Resumo diário: vendas #1");
    assert_eq!(
        parsed.quando,
        QuandoAgenda::Cron {
            expressao: "*/15 * * * *".to_owned()
        }
    );
    assert_eq!(parsed.avisar, PoliticaAviso::QuandoPrecisar);
    assert_eq!(parsed.escopo, EscopoItemAgenda::Area);
    assert_eq!(parsed.area_id.as_deref(), Some("comercial"));
    assert!(parsed.ligada);
    assert!(parsed.sinais_texto_corpo.is_empty());

    // Round-trip determinístico preservando exatamente o corpo e estabilizando o SHA-256.
    let gerado_1 = gerar_rotina_md(&parsed)?;
    let reparsed = parsear_rotina_md(gerado_1.as_bytes())?;
    let gerado_2 = gerar_rotina_md(&reparsed)?;
    assert_eq!(gerado_1, gerado_2);
    assert_eq!(reparsed.corpo, parsed.corpo);
    assert_eq!(reparsed.nome, parsed.nome);
    assert_eq!(reparsed.quando, parsed.quando);

    // Sincronia anti-loop (`TC6-19`): mesmo SHA-256 -> SemAlteracao; sintaxe ruim -> PreservarAnteriorEAvisar.
    let dec_igual = avaliar_sincronia_rotina_md(
        "resumo-diario",
        &reparsed.sha256_conteudo,
        gerado_1.as_bytes(),
    );
    assert!(matches!(dec_igual, DecisaoSincroniaMd::SemAlteracao { .. }));

    let quebrado =
        "---\nnome: Quebrada\nquando: 99 99 * * *\nagente: bot\npasta_rel: ok\n---\nCorpo";
    let dec_erro = avaliar_sincronia_rotina_md(
        "resumo-diario",
        &reparsed.sha256_conteudo,
        quebrado.as_bytes(),
    );
    assert!(matches!(
        dec_erro,
        DecisaoSincroniaMd::PreservarAnteriorEAvisar { .. }
    ));

    // Abuso 1: campos desconhecidos perigosos.
    for campo_perigoso in [
        "comando: rm -rf /",
        "comando_shell: whoami",
        "gate_cmd: /bin/sh",
        "autoridade: pessoa",
        "env: SECRET=1",
        "sudo: true",
    ] {
        let md = format!(
            "---\nnome: Teste\nquando: \"0 9 * * *\"\nagente: a1\npasta_rel: work\n{campo_perigoso}\n---\nPedido\n"
        );
        let err = parsear_rotina_md(md.as_bytes())
            .err()
            .ok_or("deveria recusar campo desconhecido")?;
        assert_eq!(err.codigo, "rotina_md.campo_desconhecido");
    }

    // Abuso 2: travessia `..`, caminho absoluto e contrabarra.
    for pasta_ruim in ["../segredo", "a/../../b", "/etc/passwd", "a\\b", "a/*/b"] {
        let md = format!(
            "---\nnome: Teste\nquando: \"0 9 * * *\"\nagente: a1\npasta_rel: \"{pasta_ruim}\"\n---\nPedido\n"
        );
        assert!(parsear_rotina_md(md.as_bytes()).is_err());
    }

    // Abuso 3: M-73 (direção Bidi e largura zero) e controle em nome/pasta.
    let md_bidi = "---\nnome: Relatorio\u{202E}txt\nquando: \"0 9 * * *\"\nagente: a1\npasta_rel: work\n---\nPedido\n";
    let err_bidi = parsear_rotina_md(md_bidi.as_bytes())
        .err()
        .ok_or("deveria recusar Bidi no nome")?;
    assert_eq!(err_bidi.codigo, format!("texto.m73_{SINAL_M73_DIRECAO}"));

    let md_zw = "---\nnome: Ok\nquando: \"0 9 * * *\"\nagente: a1\npasta_rel: work\u{200B}dir\n---\nPedido\n";
    let err_zw = parsear_rotina_md(md_zw.as_bytes())
        .err()
        .ok_or("deveria recusar zero-width no caminho")?;
    assert_eq!(err_zw.codigo, format!("texto.m73_{SINAL_M73_LARGURA_ZERO}"));

    // Abuso 4: YAML perigoso (tags, anchors, aliases) e duplicidade de aliases `pasta` + `pasta_rel`.
    let md_alias =
        "---\nnome: *ancora\nquando: \"0 9 * * *\"\nagente: a1\npasta_rel: work\n---\nPedido\n";
    assert!(parsear_rotina_md(md_alias.as_bytes()).is_err());

    let md_tag =
        "---\nnome: !!str teste\nquando: \"0 9 * * *\"\nagente: a1\npasta_rel: work\n---\nPedido\n";
    assert!(parsear_rotina_md(md_tag.as_bytes()).is_err());

    let md_dup =
        "---\nnome: Dup\nquando: \"0 9 * * *\"\nagente: a1\npasta: a\npasta_rel: b\n---\nPedido\n";
    assert!(parsear_rotina_md(md_dup.as_bytes()).is_err());

    // Cron sem aspas começando com `*` deve ser aceito normalmente.
    let md_cron_sem_aspas = "---\nnome: Frequente\nquando: */5 * * * *\nagente: a1\npasta_rel: work\n---\nChecar fila.\n";
    assert!(parsear_rotina_md(md_cron_sem_aspas.as_bytes()).is_ok());

    // Abuso 5: arquivo > 64 KiB (anti-OOM).
    let grande = vec![b'a'; MAX_ARQUIVO_MD_BYTES + 1];
    let err_oom = parsear_rotina_md(&grande)
        .err()
        .ok_or("deveria recusar > 64 KiB")?;
    assert_eq!(err_oom.status_http, 413);
    assert_eq!(err_oom.codigo, "rotina_md.muito_grande");

    Ok(())
}

// =============================================================================
// 2. C6-05 — Ciclo de vida da conta, rebaixamento `so_apps` e áreas
// =============================================================================

#[test]
fn c6_05_ciclo_vida_suspensao_rebaixamento_so_apps_e_areas() -> Res {
    let itens = [
        ItemAgendaGovernanca {
            item_id: "item-pessoal-1".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: None,
            escopo: EscopoItemAgenda::Pessoal,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::Nenhum,
            possui_script_aprovado: false,
            lease_ativo: true,
            execucao_ativa_id: Some("exec-1".to_owned()),
            esperas_limite_ativas: vec!["el-1".to_owned()],
            esperas_no_ativas: vec!["en-1".to_owned()],
        },
        ItemAgendaGovernanca {
            item_id: "item-area-pura".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: Some("eng".to_owned()),
            escopo: EscopoItemAgenda::Area,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::Nenhum,
            possui_script_aprovado: false,
            lease_ativo: false,
            execucao_ativa_id: None,
            esperas_limite_ativas: Vec::new(),
            esperas_no_ativas: Vec::new(),
        },
        ItemAgendaGovernanca {
            item_id: "item-area-script".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: Some("eng".to_owned()),
            escopo: EscopoItemAgenda::Area,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::Nenhum,
            possui_script_aprovado: true,
            lease_ativo: true,
            execucao_ativa_id: Some("exec-script".to_owned()),
            esperas_limite_ativas: Vec::new(),
            esperas_no_ativas: Vec::new(),
        },
        ItemAgendaGovernanca {
            item_id: "item-area-sem-sub".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: Some("fin".to_owned()),
            escopo: EscopoItemAgenda::Area,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::Nenhum,
            possui_script_aprovado: false,
            lease_ativo: false,
            execucao_ativa_id: None,
            esperas_limite_ativas: Vec::new(),
            esperas_no_ativas: Vec::new(),
        },
    ];

    let mut subs = BTreeMap::new();
    subs.insert(
        "eng".to_owned(),
        DonoSubstitutoArea {
            pessoa: "bruno".to_owned(),
            estado_conta: EstadoConta::Ativa,
            escopo_acesso: EscopoAcesso::Completo,
            papel_global: PapelGlobal::Usuario,
            papel_na_area: Some(PapelArea::Operador),
            area_arquivada: false,
        },
    );
    // Substituto inválido (so_apps) em `fin` não pode assumir.
    subs.insert(
        "fin".to_owned(),
        DonoSubstitutoArea {
            pessoa: "carla".to_owned(),
            estado_conta: EstadoConta::Ativa,
            escopo_acesso: EscopoAcesso::SoApps,
            papel_global: PapelGlobal::Usuario,
            papel_na_area: Some(PapelArea::Operador),
            area_arquivada: false,
        },
    );

    // 1) Suspensão de conta: pessoal pausada, `eng` transferida (script exige revogação N3), `fin` pausada.
    let plano_susp = planejar_suspensao_conta("ana", &itens, &subs);
    assert_eq!(
        plano_susp.destino_esperas,
        Some(DestinoEsperasCicloVida::SuspensaConta)
    );
    assert_eq!(plano_susp.execucoes_a_cancelar.len(), 2);
    assert_eq!(plano_susp.leases_a_revogar.len(), 2);
    assert_eq!(plano_susp.esperas_limite_afetadas, ["el-1".to_owned()]);
    assert_eq!(plano_susp.esperas_no_afetadas, ["en-1".to_owned()]);
    assert!(plano_susp.acoes_itens.iter().any(|a| matches!(
        a,
        AcaoItemCicloVida::TransferirAreaParaSubstituto {
            item_id,
            novo_dono,
            revogar_selo_script_n3: false,
            bloqueia_disparo_ate_reaprovacao: false,
            ..
        } if item_id == "item-area-pura" && novo_dono == "bruno"
    )));
    assert!(plano_susp.acoes_itens.iter().any(|a| matches!(
        a,
        AcaoItemCicloVida::TransferirAreaParaSubstituto {
            item_id,
            novo_dono,
            revogar_selo_script_n3: true,
            bloqueia_disparo_ate_reaprovacao: true,
            ..
        } if item_id == "item-area-script" && novo_dono == "bruno"
    )));
    assert!(plano_susp.acoes_itens.iter().any(|a| matches!(
        a,
        AcaoItemCicloVida::SuspenderPreservandoLigada {
            item_id,
            suspensa_por: MotivoSuspensaoItem::ContaSuspensa,
            ligada_preservada: true,
        } if item_id == "item-area-sem-sub"
    )));

    // 2) Gatilho pré-rebaixamento `so_apps` bloqueia enquanto houver item/lease/espera ativa.
    let err_reb = validar_pre_rebaixamento_so_apps("ana", &itens)
        .err()
        .ok_or("deveria bloquear rebaixamento com agenda ativa")?;
    assert_eq!(err_reb.codigo, "conta.so_apps_agenda_ativa");

    let plano_reb = planejar_rebaixamento_so_apps("ana", &itens, &BTreeMap::new());
    assert_eq!(
        plano_reb.destino_esperas,
        Some(DestinoEsperasCicloVida::CanceladaManual)
    );
    assert!(
        plano_reb
            .acoes_itens
            .iter()
            .all(|a| matches!(a, AcaoItemCicloVida::DesativarPorSoApps { .. }))
    );

    // Após limpar itens/leases/esperas, pré-rebaixamento passa.
    let itens_limpos = [ItemAgendaGovernanca {
        item_id: "item-pessoal-1".to_owned(),
        pessoa: "ana".to_owned(),
        area_id: None,
        escopo: EscopoItemAgenda::Pessoal,
        dono_motor: DonoMotor::Novo,
        ligada: false,
        suspensa_por: MotivoSuspensaoItem::ContaSoApps,
        possui_script_aprovado: false,
        lease_ativo: false,
        execucao_ativa_id: None,
        esperas_limite_ativas: Vec::new(),
        esperas_no_ativas: Vec::new(),
    }];
    assert!(validar_pre_rebaixamento_so_apps("ana", &itens_limpos).is_ok());

    // 3) Reativação restaura exclusivamente `ContaSuspensa` com recálculo a partir de `agora_s`.
    let itens_reat = [
        ItemAgendaGovernanca {
            item_id: "i-susp".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: Some("eng".to_owned()),
            escopo: EscopoItemAgenda::Area,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::ContaSuspensa,
            possui_script_aprovado: false,
            lease_ativo: false,
            execucao_ativa_id: None,
            esperas_limite_ativas: Vec::new(),
            esperas_no_ativas: Vec::new(),
        },
        ItemAgendaGovernanca {
            item_id: "i-so-apps".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: None,
            escopo: EscopoItemAgenda::Pessoal,
            dono_motor: DonoMotor::Novo,
            ligada: false,
            suspensa_por: MotivoSuspensaoItem::ContaSoApps,
            possui_script_aprovado: false,
            lease_ativo: false,
            execucao_ativa_id: None,
            esperas_limite_ativas: Vec::new(),
            esperas_no_ativas: Vec::new(),
        },
    ];
    let mut papeis_ana = BTreeMap::new();
    papeis_ana.insert("eng".to_owned(), PapelArea::Operador);
    let plano_reat = planejar_reativacao_conta(
        "ana",
        PapelGlobal::Usuario,
        &itens_reat,
        &BTreeSet::new(),
        &papeis_ana,
        9_999,
    );
    assert_eq!(plano_reat.acoes_itens.len(), 1);
    assert_eq!(
        plano_reat.acoes_itens.first(),
        Some(&AcaoItemCicloVida::RestaurarComRecalculo {
            item_id: "i-susp".to_owned(),
            recalcular_proxima_a_partir_de_s: 9_999,
        })
    );

    // 4) Arquivamento de área, remoção de membro e elegibilidade estrita.
    let plano_arq = planejar_arquivamento_area("eng", &itens);
    assert_eq!(plano_arq.acoes_itens.len(), 2);
    let plano_rem = planejar_perda_acesso_area(
        "eng",
        "ana",
        PapelGlobal::Usuario,
        Some(PapelArea::SomenteLeitura),
        &itens,
    );
    assert_eq!(plano_rem.acoes_itens.len(), 2);

    let primeiro = itens.first().ok_or("item ausente")?;
    let err_so_apps = validar_elegibilidade_disparo(
        primeiro,
        EstadoConta::Ativa,
        EscopoAcesso::SoApps,
        PapelGlobal::Usuario,
        false,
        None,
    )
    .err()
    .ok_or("deveria barrar so_apps")?;
    assert_eq!(err_so_apps.status_http, 403);
    assert_eq!(err_so_apps.codigo, "acesso.somente_apps");

    Ok(())
}

// =============================================================================
// 3. C6-12 & C6-14 — CLIs `orq-cron` / `orq-aviso` via UDS `SO_PEERCRED` + Taxa LRU
// =============================================================================

#[test]
fn c6_12_e_c6_14_uds_peercred_envelopes_estritos_e_redacao() -> Res {
    let peer_ana = CredencialPeerUds {
        uid_peer: 1001,
        gid_peer: 1001,
        pid_peer: 4242,
    };
    let id_ana = IdentidadePeerUds::Conta {
        pessoa: "ana".to_owned(),
        uid_so: 1001,
        estado: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::Completo,
        papel: PapelGlobal::Usuario,
    };
    let id_so_apps = IdentidadePeerUds::Conta {
        pessoa: "carla".to_owned(),
        uid_so: 1003,
        estado: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::SoApps,
        papel: PapelGlobal::Usuario,
    };

    // orq-cron válido.
    let env_cron = EnvelopeOrqCron {
        versao: 1,
        verbo: VerboOrqCron::Executar {
            slug: "backup-diario".to_owned(),
            pessoa_alvo: None,
            chave_idempotencia: "idem-001".to_owned(),
        },
    };
    let bytes_cron = serde_json::to_vec(&env_cron)?;
    let ok_cron = validar_chamada_orq_cron(&bytes_cron, &peer_ana, &id_ana)?;
    assert_eq!(ok_cron.pessoa_efetiva, "ana");

    // SO_PEERCRED divergente -> exit 3 + auditoria.
    let peer_impostor = CredencialPeerUds {
        uid_peer: 1002,
        gid_peer: 1002,
        pid_peer: 5555,
    };
    let err_uid = validar_chamada_orq_cron(&bytes_cron, &peer_impostor, &id_ana)
        .err()
        .ok_or("deveria recusar uid divergente")?;
    assert_eq!(err_uid.codigo_saida_cli, Some(CLI_EXIT_PERMISSAO_RECUSADA));
    assert!(err_uid.registrar_auditoria);

    // so_apps bloqueado em orq-cron e orq-aviso.
    let peer_carla = CredencialPeerUds {
        uid_peer: 1003,
        gid_peer: 1003,
        pid_peer: 7000,
    };
    let err_carla = validar_chamada_orq_cron(&bytes_cron, &peer_carla, &id_so_apps)
        .err()
        .ok_or("so_apps deve ser bloqueado")?;
    assert_eq!(err_carla.codigo, "acesso.somente_apps");
    assert_eq!(err_carla.status_http, 403);

    // Usuário tentando executar slug de outra pessoa -> exit 3 (`TC6-07`).
    let env_alheio = EnvelopeOrqCron {
        versao: 1,
        verbo: VerboOrqCron::Executar {
            slug: "rotina-bruno".to_owned(),
            pessoa_alvo: Some("bruno".to_owned()),
            chave_idempotencia: "idem-002".to_owned(),
        },
    };
    let err_alheio =
        validar_chamada_orq_cron(&serde_json::to_vec(&env_alheio)?, &peer_ana, &id_ana)
            .err()
            .ok_or("usuario nao pode mirar outra pessoa")?;
    assert_eq!(
        err_alheio.codigo_saida_cli,
        Some(CLI_EXIT_PERMISSAO_RECUSADA)
    );

    // Campo desconhecido (`deny_unknown_fields`) -> exit 2.
    let json_extra = br#"{"versao":1,"verbo":{"acao":"listar"},"campo_estranho":true}"#;
    let err_extra = validar_chamada_orq_cron(json_extra, &peer_ana, &id_ana)
        .err()
        .ok_or("deny_unknown_fields deve recusar")?;
    assert_eq!(
        err_extra.codigo_saida_cli,
        Some(CLI_EXIT_ARGUMENTO_INVALIDO)
    );

    // Envelope > 64 KiB em orq-cron -> 413.
    let grande_cron = vec![b' '; MAX_ENVELOPE_ORQ_CRON_BYTES + 1];
    let err_grande = validar_chamada_orq_cron(&grande_cron, &peer_ana, &id_ana)
        .err()
        .ok_or("deveria barrar > 64 KiB")?;
    assert_eq!(err_grande.status_http, 413);

    // orq-aviso: usuário comum não pode enviar para outro destinatário nem forjar categoria `seguranca`.
    let mut redator = RedatorSegredos::novo();
    redator.registrar("TOKEN_DEMO", "segredo_super_confidencial_987654");

    let env_forja_dest = EnvelopeOrqAviso {
        versao: 1,
        titulo: "Alerta".to_owned(),
        detalhe: "teste".to_owned(),
        destinatario: Some("bruno".to_owned()),
        categoria: Some(CategoriaOrqAviso::Script),
        gravidade: Some(GravidadeAviso::Info),
        chave_dedupe: None,
        rota: None,
        area_id: None,
        silencioso: false,
    };
    let err_dest = validar_chamada_orq_aviso(
        &serde_json::to_vec(&env_forja_dest)?,
        &peer_ana,
        &id_ana,
        &redator,
    )
    .err()
    .ok_or("nao pode enviar para outro destinatario")?;
    assert_eq!(err_dest.codigo, "orq_aviso.destinatario_proibido");
    assert_eq!(err_dest.codigo_saida_cli, Some(CLI_EXIT_PERMISSAO_RECUSADA));

    let env_forja_cat = EnvelopeOrqAviso {
        versao: 1,
        titulo: "Alerta".to_owned(),
        detalhe: "teste".to_owned(),
        destinatario: None,
        categoria: Some(CategoriaOrqAviso::Seguranca),
        gravidade: Some(GravidadeAviso::Critico),
        chave_dedupe: None,
        rota: None,
        area_id: None,
        silencioso: false,
    };
    let err_cat = validar_chamada_orq_aviso(
        &serde_json::to_vec(&env_forja_cat)?,
        &peer_ana,
        &id_ana,
        &redator,
    )
    .err()
    .ok_or("nao pode forjar categoria seguranca")?;
    assert_eq!(err_cat.codigo, "orq_aviso.origem_forjada");

    // orq-aviso válido: redige segredo em claro e rejeita rota externa Open-Redirect.
    let env_ok = EnvelopeOrqAviso {
        versao: 1,
        titulo: "Falha com segredo_super_confidencial_987654".to_owned(),
        detalhe: "Detalhe sk-proj-1234567890abcdef1234567890".to_owned(),
        destinatario: Some("ana".to_owned()),
        categoria: Some(CategoriaOrqAviso::Script),
        gravidade: Some(GravidadeAviso::Atencao),
        chave_dedupe: Some("script:backup".to_owned()),
        rota: Some("/conversas/conv-1".to_owned()),
        area_id: Some("operacao".to_owned()),
        silencioso: false,
    };
    let res_aviso =
        validar_chamada_orq_aviso(&serde_json::to_vec(&env_ok)?, &peer_ana, &id_ana, &redator)?;
    assert!(
        !res_aviso
            .texto
            .titulo
            .contains("segredo_super_confidencial")
    );
    assert!(!res_aviso.texto.detalhe.contains("sk-proj-"));
    assert!(res_aviso.texto.segredos_redigidos_qtd >= 2);
    assert_eq!(res_aviso.rota_destino.as_deref(), Some("/conversas/conv-1"));

    // Envelope > 8 KiB em orq-aviso -> 413.
    let grande_aviso = vec![b' '; MAX_ENVELOPE_ORQ_AVISO_BYTES + 1];
    assert_eq!(
        validar_chamada_orq_aviso(&grande_aviso, &peer_ana, &id_ana, &redator)
            .err()
            .ok_or("deveria barrar > 8 KiB")?
            .status_http,
        413
    );

    Ok(())
}

#[test]
fn controlador_taxa_lru_fail_closed_relogio_e_poda() -> Res {
    let mut ctl = ControladorTaxaLru::novo(3);

    // Rajada de 3 para RotinaOuScript em t = 10_000.
    for _ in 0..3 {
        assert!(matches!(
            ctl.tentar_registrar("rot:a", OrigemTaxaAviso::RotinaOuScript, 10_000),
            DecisaoTaxaAviso::Permitido { .. }
        ));
    }
    // 4a tentativa bloqueada.
    let d4 = ctl.tentar_registrar("rot:a", OrigemTaxaAviso::RotinaOuScript, 10_000);
    assert!(matches!(
        d4,
        DecisaoTaxaAviso::Limitado {
            retry_after_s: 360,
            emitir_aviso_supressao: true,
            status_http: 429,
            codigo_saida_cli: CLI_EXIT_LIMITE_TAXA,
        }
    ));

    // Recuo de relógio (volta para t = 1_000): fail-closed, continua bloqueado e Retry-After <= 360!
    let d_recuo = ctl.tentar_registrar("rot:a", OrigemTaxaAviso::RotinaOuScript, 1_000);
    match d_recuo {
        DecisaoTaxaAviso::Limitado {
            retry_after_s,
            emitir_aviso_supressao,
            ..
        } => {
            assert!((1..=360).contains(&retry_after_s));
            assert!(!emitir_aviso_supressao);
        }
        DecisaoTaxaAviso::Permitido { .. } => {
            return Err("Recuo de relógio jamais pode abrir janela de rate-limit".into());
        }
    }

    // Teto LRU O(1): capacidade 3. Inserir `rot:b`, `rot:c`, tocar `rot:a`, inserir `rot:d` -> evicta `rot:b`.
    let _ = ctl.tentar_registrar("rot:b", OrigemTaxaAviso::CliOrqAviso, 10_001);
    let _ = ctl.tentar_registrar("rot:c", OrigemTaxaAviso::CliOrqAviso, 10_002);
    assert_eq!(ctl.chaves_ativas(), 3);
    // Promove `rot:a` para cabeça.
    let _ = ctl.tentar_registrar("rot:a", OrigemTaxaAviso::RotinaOuScript, 10_003);
    // Insere `rot:d` -> teto mantido em 3.
    let _ = ctl.tentar_registrar("rot:d", OrigemTaxaAviso::CliOrqAviso, 10_004);
    assert_eq!(ctl.chaves_ativas(), 3);

    // Poda de chaves vazias após expirar janela de 1 h + 15 min de supressão.
    let podadas = ctl.podar_cauda_vazias(20_000, 10);
    assert_eq!(podadas, 3);
    assert_eq!(ctl.chaves_ativas(), 0);

    // Estresse de teto com 500 chaves distintas: nunca ultrapassa capacidade 3.
    for i in 0..500 {
        let chave = format!("cli:u{i}");
        let _ = ctl.tentar_registrar(&chave, OrigemTaxaAviso::CliOrqAviso, 30_000 + i);
        assert!(ctl.chaves_ativas() <= 3);
    }

    Ok(())
}

// =============================================================================
// 4. AUT-14, AUT-15 e AUT-16 — Visão do Time, Bastidores e Mapa Externo
// =============================================================================

#[test]
fn aut_14_15_16_isolamento_bastidores_e_mapa_externo() -> Res {
    let mut redator = RedatorSegredos::novo();
    redator.registrar("DB_PASS", "senha_banco_ultra_secreta_123");

    let itens_visao = [
        ItemAgendaBrutoVisao {
            item_id: "i-ana-pessoal".to_owned(),
            fonte: FonteAgenda::RotinaAgente,
            pessoa: "ana".to_owned(),
            area_id: None,
            escopo: EscopoItemAgenda::Pessoal,
            slug: "minha-rotina".to_owned(),
            nome: "Minha rotina".to_owned(),
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::Nenhum,
            dono_motor: DonoMotor::Novo,
            proxima_em_s: Some(50_000),
            politica_aviso: PoliticaAviso::QuandoPrecisar,
            estado_aprovacao_script: None,
            arquivo_md_rel: Some("pessoal/ana.md".to_owned()),
            pasta_rel: Some("pessoal".to_owned()),
        },
        ItemAgendaBrutoVisao {
            item_id: "i-bruno-pessoal".to_owned(),
            fonte: FonteAgenda::RotinaAgente,
            pessoa: "bruno".to_owned(),
            area_id: None,
            escopo: EscopoItemAgenda::Pessoal,
            slug: "privada-bruno".to_owned(),
            nome: "Privada Bruno".to_owned(),
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::Nenhum,
            dono_motor: DonoMotor::Novo,
            proxima_em_s: Some(50_100),
            politica_aviso: PoliticaAviso::Sempre,
            estado_aprovacao_script: None,
            arquivo_md_rel: Some("privado/bruno-secreto.md".to_owned()),
            pasta_rel: Some("privado".to_owned()),
        },
        ItemAgendaBrutoVisao {
            item_id: "i-bruno-area-eng".to_owned(),
            fonte: FonteAgenda::Script,
            pessoa: "bruno".to_owned(),
            area_id: Some("eng".to_owned()),
            escopo: EscopoItemAgenda::Area,
            slug: "deploy-check".to_owned(),
            nome: "Check Eng".to_owned(),
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::Nenhum,
            dono_motor: DonoMotor::Novo,
            proxima_em_s: Some(50_200),
            politica_aviso: PoliticaAviso::SoErro,
            estado_aprovacao_script: Some(EstadoAprovacaoScript::Aprovado),
            arquivo_md_rel: Some("eng/privado-bruno.md".to_owned()),
            pasta_rel: Some("eng".to_owned()),
        },
        ItemAgendaBrutoVisao {
            item_id: "i-fin-alheia".to_owned(),
            fonte: FonteAgenda::Script,
            pessoa: "bruno".to_owned(),
            area_id: Some("fin".to_owned()),
            escopo: EscopoItemAgenda::Area,
            slug: "folha".to_owned(),
            nome: "Folha".to_owned(),
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::Nenhum,
            dono_motor: DonoMotor::Novo,
            proxima_em_s: Some(50_300),
            politica_aviso: PoliticaAviso::SoErro,
            estado_aprovacao_script: Some(EstadoAprovacaoScript::Aprovado),
            arquivo_md_rel: None,
            pasta_rel: None,
        },
    ];

    // AUT-14: Ana (membro de `eng`) vê sua pessoal + item de `eng`, nunca pessoal de Bruno nem `fin`,
    // e não recebe `arquivo_md_rel` do item de Bruno em `eng`.
    let ana = ctx_membro("ana", "eng", PapelArea::Operador);
    let visao_ana = projetar_visao_time(&ana, &FiltroVisaoTime::default(), &itens_visao, &redator)?;
    let ids_ana: Vec<&str> = visao_ana.iter().map(|i| i.item_id.as_str()).collect();
    assert_eq!(ids_ana, ["i-ana-pessoal", "i-bruno-area-eng"]);
    let item_bruno_eng = visao_ana
        .iter()
        .find(|i| i.item_id == "i-bruno-area-eng")
        .ok_or("item de eng ausente")?;
    assert!(item_bruno_eng.arquivo_md_rel.is_none());

    // Filtrar área alheia `fin` -> 403.
    let filtro_fin = FiltroVisaoTime {
        area_id: Some("fin".to_owned()),
        ..Default::default()
    };
    assert_eq!(
        projetar_visao_time(&ana, &filtro_fin, &itens_visao, &redator)
            .err()
            .ok_or("deveria recusar area alheia")?
            .status_http,
        403
    );

    // so_apps -> 403 acesso.somente_apps.
    assert_eq!(
        projetar_visao_time(
            &ctx_so_apps("carla"),
            &FiltroVisaoTime::default(),
            &itens_visao,
            &redator
        )
        .err()
        .ok_or("so_apps deve falhar")?
        .codigo,
        "acesso.somente_apps"
    );

    // AUT-15: Bastidores somente administrador pessoa, sem env/args/segredos e Debug [REDACTED].
    let mut env_bruto = BTreeMap::new();
    env_bruto.insert(
        "API_SECRET".to_owned(),
        "senha_banco_ultra_secreta_123".to_owned(),
    );
    let entrada_bastidor = EntradaBastidorBruta {
        unidade: "nucleo-coleta.timer".to_owned(),
        origem: OrigemBastidor::Systemd,
        proxima_em_s: Some(60_000),
        ultima_em_s: Some(59_000),
        estado: "ativo".to_owned(),
        descricao: "Coleta API_TOKEN=abc123456789 --password senha_banco_ultra_secreta_123 ok"
            .to_owned(),
        env_bruto_descartado: env_bruto,
        args_brutos_descartados: vec!["--secret=supersegredo".to_owned()],
    };
    let dbg_bast = format!("{entrada_bastidor:?}");
    assert!(dbg_bast.contains("[REDACTED]"));
    assert!(!dbg_bast.contains("senha_banco_ultra_secreta_123"));
    assert!(!dbg_bast.contains("supersegredo"));

    // Membro e so_apps recebem 403 em bastidores.
    assert_eq!(
        projetar_bastidores_maquina(&ana, std::slice::from_ref(&entrada_bastidor), &redator)
            .err()
            .ok_or("membro nao pode ver bastidores")?
            .status_http,
        403
    );
    assert_eq!(
        projetar_bastidores_maquina(
            &ctx_so_apps("carla"),
            std::slice::from_ref(&entrada_bastidor),
            &redator
        )
        .err()
        .ok_or("so_apps nao pode ver bastidores")?
        .codigo,
        "acesso.somente_apps"
    );

    let admin = ctx_admin("leo");
    let bast = projetar_bastidores_maquina(&admin, &[entrada_bastidor], &redator)?;
    let primeiro_bast = bast.first().ok_or("bastidor vazio")?;
    assert!(!primeiro_bast.descricao.contains("abc123456789"));
    assert!(
        !primeiro_bast
            .descricao
            .contains("senha_banco_ultra_secreta_123")
    );

    // CacheBastidores TTL 30 s + fail-closed sob recuo de relógio.
    let cache = CacheBastidores::novo(1_000, bast);
    assert!(cache.obter_se_valido(1_000).is_some());
    assert!(
        cache
            .obter_se_valido(1_000 + CACHE_BASTIDORES_TTL_S - 1)
            .is_some()
    );
    assert!(
        cache
            .obter_se_valido(1_000 + CACHE_BASTIDORES_TTL_S)
            .is_none()
    );
    assert!(cache.obter_se_valido(999).is_none());

    // AUT-16: Mapa externo `_contexto/automacoes.md` (tabela + lista + M-73 + teto 256 KiB).
    let mapa_md = "# Automações Externas\n\n\
         | Automação | O que faz | Onde roda | Quando | Dono | Estado | Onde deixa resultado | Como saber se quebrou |\n\
         |---|---|---|---|---|---|---|---|\n\
         | Sync Stripe | Concilia assinaturas | Worker CF | A cada 15 min | leo | ativa | D1 eventos | Alerta saúde |\n\
         | Job Suspeito\u{202E} | Usa senha_banco_ultra_secreta_123 | Servidor ext | Diário 03:00 | ana | pausada | Log | Sino |\n\n\
         - Backup DNS | Cloudflare | Semanal | leo | ativa\n";
    let parsed_mapa = parsear_mapa_externo_md(mapa_md.as_bytes(), &redator)?;
    assert_eq!(parsed_mapa.entradas.len(), 3);
    let e0 = parsed_mapa.entradas.first().ok_or("entrada 0 ausente")?;
    assert_eq!(e0.nome, "Sync Stripe");
    assert_eq!(e0.onde_roda, "Worker CF");
    assert_eq!(e0.dono, "leo");
    assert_eq!(e0.estado, EstadoAutomacaoExterna::Ativa);
    assert!(e0.ativa);

    let e1 = parsed_mapa.entradas.get(1).ok_or("entrada 1 ausente")?;
    assert_eq!(e1.estado, EstadoAutomacaoExterna::Pausada);
    assert!(!e1.ativa);
    assert!(!e1.o_que_faz.contains("senha_banco_ultra_secreta_123"));
    assert!(e1.sinais_texto.iter().any(|s| s == SINAL_M73_DIRECAO));
    assert!(
        parsed_mapa
            .sinais_texto_global
            .iter()
            .any(|s| s == SINAL_M73_DIRECAO)
    );

    // Teto 256 KiB em AUT-16.
    let mapa_gigante = vec![b'x'; MAX_MAPA_EXTERNO_BYTES + 1];
    assert_eq!(
        parsear_mapa_externo_md(&mapa_gigante, &redator)
            .err()
            .ok_or("deveria barrar > 256 KiB")?
            .status_http,
        413
    );

    Ok(())
}

// =============================================================================
// 5. C6-04 + C6-30 — Matriz consolidada de autorização (`TC6-13`)
// =============================================================================

#[test]
fn c6_04_e_c6_30_matriz_autorizacao_completa() -> Res {
    // 1) Sem credencial + Origin estranho -> 401 ANTES de 403 (`B1`).
    let mut sem_auth = ctx_admin("leo");
    sem_auth.autenticado = false;
    sem_auth.origem_valida = false;
    let err_401 = avaliar_autorizacao_c6(&sem_auth, &OperacaoAgendaC6::TrocarDonoMotorLote)
        .err()
        .ok_or("deveria retornar 401")?;
    assert_eq!(err_401.status_http, 401);

    // 2) `so_apps` recebe `403 acesso.somente_apps` em todas as rotas bloqueadas e passa só na allowlist `C3-18.1`.
    let carla = ctx_so_apps("carla");
    let bloqueadas_so_apps = [
        OperacaoAgendaC6::ListarRotinas {
            todas_instalacao: false,
            area_id: None,
        },
        OperacaoAgendaC6::GerirRotinaPura {
            dono: "carla".to_owned(),
            area_id: None,
            eh_mutacao: false,
        },
        OperacaoAgendaC6::ConsultarBastidores,
        OperacaoAgendaC6::LerMapaExterno {
            area_id: "area-a".to_owned(),
        },
        OperacaoAgendaC6::EmitirAviso {
            destinatario: "carla".to_owned(),
        },
        OperacaoAgendaC6::MarcarAvisosLidosPainel {
            destinatario: "carla".to_owned(),
        },
        OperacaoAgendaC6::ConsultarLimitesAgentes {
            escopo_instalacao: false,
        },
        OperacaoAgendaC6::GerirEsperaNo {
            dono: "carla".to_owned(),
            no_autorizado_a7: true,
            eh_mutacao: true,
        },
        OperacaoAgendaC6::TrocarDonoMotorLote,
    ];
    for op in &bloqueadas_so_apps {
        let err = avaliar_autorizacao_c6(&carla, op)
            .err()
            .ok_or("so_apps deveria ser recusado")?;
        assert_eq!(err.status_http, 403);
        assert_eq!(err.codigo, "acesso.somente_apps");
    }

    // Allowlist `so_apps`: ler próprios avisos de app/conta e marcar lido via `/api/v1/leituras`.
    assert!(
        avaliar_autorizacao_c6(
            &carla,
            &OperacaoAgendaC6::LerAvisosSino {
                destinatario: "carla".to_owned(),
                eh_aviso_de_app_ou_conta: true,
            },
        )
        .is_ok()
    );
    assert!(
        avaliar_autorizacao_c6(
            &carla,
            &OperacaoAgendaC6::MarcarAvisoLidoLeituras {
                destinatario: "carla".to_owned(),
                eh_aviso_de_app_ou_conta: true,
            },
        )
        .is_ok()
    );
    // Aviso de rotina (não app/conta) -> 403; aviso alheio -> 404 sem oráculo.
    assert_eq!(
        avaliar_autorizacao_c6(
            &carla,
            &OperacaoAgendaC6::LerAvisosSino {
                destinatario: "carla".to_owned(),
                eh_aviso_de_app_ou_conta: false,
            },
        )
        .err()
        .ok_or("aviso de rotina bloqueado para so_apps")?
        .status_http,
        403
    );
    assert_eq!(
        avaliar_autorizacao_c6(
            &carla,
            &OperacaoAgendaC6::LerAvisosSino {
                destinatario: "ana".to_owned(),
                eh_aviso_de_app_ou_conta: true,
            },
        )
        .err()
        .ok_or("aviso alheio deve retornar 404")?
        .status_http,
        404
    );

    // 3) Aparelho `leitura` bloqueia `marcar-lidos` painel mas permite `/api/v1/leituras`.
    let mut ap_leitura = ctx_membro("ana", "eng", PapelArea::Operador);
    ap_leitura.escopo_aparelho = EscopoAparelho::Leitura;
    assert_eq!(
        avaliar_autorizacao_c6(
            &ap_leitura,
            &OperacaoAgendaC6::MarcarAvisosLidosPainel {
                destinatario: "ana".to_owned(),
            },
        )
        .err()
        .ok_or("aparelho leitura bloqueado em marcar-lidos")?
        .status_http,
        403
    );
    assert!(
        avaliar_autorizacao_c6(
            &ap_leitura,
            &OperacaoAgendaC6::MarcarAvisoLidoLeituras {
                destinatario: "ana".to_owned(),
                eh_aviso_de_app_ou_conta: true,
            },
        )
        .is_ok()
    );

    // 4) Nível 3 administrativo exige cumulativamente admin + pessoa + aparelho admin + desafio N3.
    let mut admin_op = ctx_admin("leo");
    admin_op.escopo_aparelho = EscopoAparelho::Operacao;
    assert!(
        avaliar_autorizacao_c6(
            &admin_op,
            &OperacaoAgendaC6::GerirOuAprovarScriptOuGateCmd {
                mover_vinculo: false,
            },
        )
        .is_err()
    );
    let mut admin_sem_n3 = ctx_admin("leo");
    admin_sem_n3.nivel3_confirmado = false;
    assert!(avaliar_autorizacao_c6(&admin_sem_n3, &OperacaoAgendaC6::TrocarDonoMotorLote).is_err());

    let dec_n3 = avaliar_autorizacao_c6(&ctx_admin("leo"), &OperacaoAgendaC6::TrocarDonoMotorLote)?;
    assert!(dec_n3.permitido && dec_n3.nivel3_verificado);

    // 5) Membro somente_leitura: bloqueado em propor script e em criar espera por nó.
    let somente_leitura = ctx_membro("davi", "eng", PapelArea::SomenteLeitura);
    assert!(
        avaliar_autorizacao_c6(
            &somente_leitura,
            &OperacaoAgendaC6::ProporScriptOuGateCmd {
                area_id: Some("eng".to_owned()),
            },
        )
        .is_err()
    );
    assert!(
        avaliar_autorizacao_c6(
            &somente_leitura,
            &OperacaoAgendaC6::GerirEsperaNo {
                dono: "davi".to_owned(),
                no_autorizado_a7: true,
                eh_mutacao: true,
            },
        )
        .is_err()
    );

    // 6) Serviço sem escopo falha em limites e Nível 3; com escopo `agentes:limites:ler` passa em limites.
    let mut svc = ctx_admin("servico-interno");
    svc.tipo_ator = TipoAtorAgenda::Servico;
    assert!(
        avaliar_autorizacao_c6(
            &svc,
            &OperacaoAgendaC6::GerirOuAprovarScriptOuGateCmd {
                mover_vinculo: false,
            },
        )
        .is_err()
    );
    assert!(
        avaliar_autorizacao_c6(
            &svc,
            &OperacaoAgendaC6::ConsultarLimitesAgentes {
                escopo_instalacao: false,
            },
        )
        .is_err()
    );
    svc.escopos_servico.insert("agentes:limites:ler".to_owned());
    assert!(
        avaliar_autorizacao_c6(
            &svc,
            &OperacaoAgendaC6::ConsultarLimitesAgentes {
                escopo_instalacao: false,
            },
        )
        .is_ok()
    );

    Ok(())
}

// =============================================================================
// 6. C6-23 (`PC-10` + `A7`) — Espera por Computador / Nó Pareado
// =============================================================================

#[test]
fn c6_23_espera_no_pc10_a7_dedup_relogio_fail_closed_e_transicoes() -> Res {
    let mut redator = RedatorSegredos::novo();
    redator.registrar("CHAVE_PC", "token_secreto_no_pc_99999");

    // Prazo estritamente em 12..=72 h (padrão 12).
    assert_eq!(
        validar_prazo_espera_no_horas(None)?,
        PRAZO_ESPERA_NO_MIN_HORAS
    );
    assert_eq!(
        validar_prazo_espera_no_horas(Some(PRAZO_ESPERA_NO_MAX_HORAS))?,
        72
    );
    assert_eq!(
        validar_prazo_espera_no_horas(Some(11))
            .err()
            .ok_or("11h invalido")?
            .status_http,
        400
    );
    assert_eq!(
        validar_prazo_espera_no_horas(Some(73))
            .err()
            .ok_or("73h invalido")?
            .status_http,
        400
    );

    let ana = TitularEsperaNo {
        pessoa: "ana".to_owned(),
        papel: PapelGlobal::Usuario,
        estado_conta: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::Completo,
        usuario_so: Some("ana_so".to_owned()),
    };
    let bruno = TitularEsperaNo {
        pessoa: "bruno".to_owned(),
        papel: PapelGlobal::Usuario,
        estado_conta: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::Completo,
        usuario_so: Some("bruno_so".to_owned()),
    };
    let carla_so_apps = TitularEsperaNo {
        pessoa: "carla".to_owned(),
        papel: PapelGlobal::Usuario,
        estado_conta: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::SoApps,
        usuario_so: Some("carla_so".to_owned()),
    };

    let no_ana_off = NoPareadoInfo {
        no_id: "pc-ana-01".to_owned(),
        dono_pessoa: "ana".to_owned(),
        usuario_so_fixado: "ana_so".to_owned(),
        autorizados_mesmo_usuario_so: BTreeSet::new(),
        conectado: false,
        revogado: false,
    };
    let mut no_ana_on = no_ana_off.clone();
    no_ana_on.conectado = true;

    let mut repo = RepositorioEsperasNo::novo(2);

    // 1) Isolamento A7: Bruno tentando registrar em nó da Ana (mesmo conectado!) e em nó inexistente
    // recebe exatamente o mesmo `403 no.isolamento_usuario_so` sem vazar metadados.
    let sol_ana = SolicitacaoEsperaNo {
        conversa_id: Some("conv-10".to_owned()),
        item_id: None,
        no_id: "pc-ana-01".to_owned(),
        motivo: "Aguardando token_secreto_no_pc_99999 e arquivo\u{0007}".to_owned(),
        prazo_horas: Some(24),
    };
    let err_alheio = repo
        .registrar(&bruno, Some(&no_ana_on), &sol_ana, 10_000, &redator)
        .err()
        .ok_or("nó alheio deve dar 403")?;
    let err_inexistente = repo
        .registrar(&bruno, None, &sol_ana, 10_000, &redator)
        .err()
        .ok_or("nó inexistente deve dar 403")?;
    assert_eq!(err_alheio.status_http, 403);
    assert_eq!(err_alheio.codigo, "no.isolamento_usuario_so");
    assert_eq!(err_alheio.codigo, err_inexistente.codigo);
    assert_eq!(err_alheio.mensagem, err_inexistente.mensagem);
    assert!(!err_alheio.mensagem.contains("ana"));

    // so_apps -> 403 acesso.somente_apps.
    assert_eq!(
        repo.registrar(
            &carla_so_apps,
            Some(&no_ana_off),
            &sol_ana,
            10_000,
            &redator
        )
        .err()
        .ok_or("so_apps deve dar 403")?
        .codigo,
        "acesso.somente_apps"
    );

    // 2) Nó já conectado da própria Ana retorna JaConectado sem abrir espera.
    assert!(matches!(
        repo.registrar(&ana, Some(&no_ana_on), &sol_ana, 10_000, &redator)?,
        ResultadoRegistroEsperaNo::JaConectado { .. }
    ));
    assert_eq!(repo.abertas_qtd(), 0);

    // 3) Criação + deduplicação idempotente por (conversa_id, no_id) + motivo redigido + M-73.
    let esp_criada = match repo.registrar(&ana, Some(&no_ana_off), &sol_ana, 10_000, &redator)? {
        ResultadoRegistroEsperaNo::Criada { espera, evento } => {
            assert_eq!(evento.tipo_evento, "espera.no_criada");
            assert_eq!(espera.estado, EstadoEsperaNo::Aberta);
            assert_eq!(espera.estado.estado_sql(), "aguardando");
            assert!(!espera.motivo.contains("token_secreto_no_pc_99999"));
            assert!(espera.sinais_texto.iter().any(|s| s == SINAL_M73_CONTROLE));
            espera
        }
        _ => return Err("deveria criar espera".into()),
    };
    let esp_dedup = match repo.registrar(&ana, Some(&no_ana_off), &sol_ana, 10_050, &redator)? {
        ResultadoRegistroEsperaNo::Deduplicada { espera } => espera,
        _ => return Err("segunda chamada deveria deduplicar".into()),
    };
    assert_eq!(esp_dedup.espera_id, esp_criada.espera_id);
    assert_eq!(repo.abertas_qtd(), 1);

    // Bruno não pode consultar nem cancelar espera da Ana (`403` sem oráculo).
    assert_eq!(
        repo.consultar_por_id(&bruno, &esp_criada.espera_id)
            .err()
            .ok_or("consulta alheia proibida")?
            .codigo,
        "no.isolamento_usuario_so"
    );
    assert_eq!(
        repo.cancelar(
            &esp_criada.espera_id,
            Some(&bruno),
            MotivoCancelamentoEsperaNo::AcaoTitular,
            10_100
        )
        .err()
        .ok_or("cancelamento alheio proibido")?
        .codigo,
        "no.isolamento_usuario_so"
    );

    // 4) Reconexão com usuario_so divergente (`TC6-11`) e sob recuo de relógio falham fechado!
    assert_eq!(
        retomar_espera_no_por_reconexao(&esp_criada, &ana, Some(&no_ana_on), "outro_so", 10_200)
            .err()
            .ok_or("usuario_so divergente deve bloquear")?
            .codigo,
        "no.isolamento_usuario_so"
    );
    assert_eq!(
        retomar_espera_no_por_reconexao(&esp_criada, &ana, Some(&no_ana_on), "ana_so", 9_000)
            .err()
            .ok_or("recuo de relogio abaixo de criado_em deve bloquear")?
            .codigo,
        "espera_no.relogio_recuado"
    );

    // Reconexão válida (`aberta -> retomada`), fencing sobe 0 -> 1, 2a reconexão falha `409`.
    let ret = repo.retomar(
        &esp_criada.espera_id,
        &ana,
        Some(&no_ana_on),
        "ana_so",
        11_000,
    )?;
    assert_eq!(ret.espera.estado, EstadoEsperaNo::Retomada);
    assert_eq!(ret.espera.fencing_token, 1);
    assert_eq!(ret.evento.tipo_evento, "espera.no_acordada");
    assert!(ret.aviso.is_some());
    assert!(
        repo.retomar(
            &esp_criada.espera_id,
            &ana,
            Some(&no_ana_on),
            "ana_so",
            11_001
        )
        .is_err()
    );
    // Poda de chaves vazias em `abertas_por_pessoa`.
    assert_eq!(repo.pessoas_indexadas_qtd(), 0);

    // 5) Expiração fail-closed sob recuo de relógio: avança observação até perto do fim, recuo não prorroga.
    let sol_exp = SolicitacaoEsperaNo {
        conversa_id: Some("conv-exp".to_owned()),
        item_id: None,
        no_id: "pc-ana-01".to_owned(),
        motivo: "Rodar build local".to_owned(),
        prazo_horas: Some(12),
    };
    let esp_exp = match repo.registrar(&ana, Some(&no_ana_off), &sol_exp, 20_000, &redator)? {
        ResultadoRegistroEsperaNo::Criada { espera, .. } => espera,
        _ => return Err("deveria criar espera para expiração".into()),
    };
    // Tick em 63_199 (1 s antes de 20_000 + 43_200 = 63_200): ainda aberta, mas marca relógio observado.
    assert!(repo.expirar_vencidas(63_199).is_empty());
    // Recuo crítico abaixo de criado_em (19_999) -> expira fail-closed imediatamente.
    assert!(avaliar_expiracao_espera_no(&esp_exp, 19_999).is_some());
    // Ao atingir 63_200 -> expira normalmente e emite aviso neutro.
    let expiradas = repo.expirar_vencidas(63_200);
    assert_eq!(expiradas.len(), 1);
    let tr_exp = expiradas.first().ok_or("transição de expiração ausente")?;
    assert_eq!(tr_exp.espera.estado, EstadoEsperaNo::Expirada);
    assert!(tr_exp.aviso.is_some());

    // 6) Cancelamento por revogação do nó + `seguir_sem_no` + teto LRU do histórico (= 2).
    let sol_can = SolicitacaoEsperaNo {
        conversa_id: Some("conv-can".to_owned()),
        item_id: None,
        no_id: "pc-ana-01".to_owned(),
        motivo: "Exportar arquivo".to_owned(),
        prazo_horas: None,
    };
    let esp_can = match repo.registrar(&ana, Some(&no_ana_off), &sol_can, 70_000, &redator)? {
        ResultadoRegistroEsperaNo::Criada { espera, .. } => espera,
        _ => return Err("deveria criar espera".into()),
    };
    let seguiu = seguir_sem_no_espera(&esp_can, &ana, 70_500)?;
    assert_eq!(seguiu.espera.estado, EstadoEsperaNo::SeguiuSemNo);

    let can = repo.cancelar(
        &esp_can.espera_id,
        None,
        MotivoCancelamentoEsperaNo::DespareamentoOuRevogacaoNo,
        70_600,
    )?;
    assert_eq!(can.espera.estado, EstadoEsperaNo::Cancelada);
    assert!(can.aviso.is_some());
    // Histórico teve 3 encerramentos, teto LRU = 2.
    assert_eq!(repo.historico_qtd(), 2);

    // 7) Teto de 20 esperas abertas por pessoa (`429`).
    for idx in 0..MAX_ESPERAS_NO_ATIVAS_POR_PESSOA {
        let sol = SolicitacaoEsperaNo {
            conversa_id: Some(format!("conv-teto-{idx}")),
            item_id: None,
            no_id: "pc-ana-01".to_owned(),
            motivo: "Aguardar nó".to_owned(),
            prazo_horas: Some(12),
        };
        let _ = repo.registrar(&ana, Some(&no_ana_off), &sol, 80_000, &redator)?;
    }
    let sol_21 = SolicitacaoEsperaNo {
        conversa_id: Some("conv-teto-21".to_owned()),
        item_id: None,
        no_id: "pc-ana-01".to_owned(),
        motivo: "Excedente".to_owned(),
        prazo_horas: Some(12),
    };
    assert_eq!(
        repo.registrar(&ana, Some(&no_ana_off), &sol_21, 80_000, &redator)
            .err()
            .ok_or("21a espera deve dar 429")?
            .status_http,
        429
    );

    Ok(())
}

// =============================================================================
// 7. C6-25 — Importador Idempotente (`2x`, `--ensaiar`, colisões, zero segredos)
// =============================================================================

#[test]
fn c6_25_importador_idempotente_2x_colisoes_e_zero_segredos() -> Res {
    let mut redator = RedatorSegredos::novo();
    redator.registrar("KEY_TESTE", "segredo_import_absolutamente_proibido");

    let mut contas_so_apps = BTreeSet::new();
    contas_so_apps.insert("carla".to_owned());

    let mut env_ok = BTreeMap::new();
    env_ok.insert("AMBIENTE".to_owned(), "producao".to_owned());

    let lote = LoteImportacaoAgenda {
        rotinas_so: Vec::new(),
        rotinas_md: vec![EntradaImportacaoRotinaMd {
            origem_chave: "rotinas/resumo.md".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: Some("comercial".to_owned()),
            slug: "resumo-diario".to_owned(),
            arquivo_md_rel: "rotinas/resumo.md".to_owned(),
            conteudo_md: rotina_md_valida(),
            lote_virada: Some(0),
        }],
        scripts_crontab: vec![EntradaImportacaoScript {
            origem_chave: "cron:coleta-v1".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: Some("comercial".to_owned()),
            slug: "coleta-metricas".to_owned(),
            nome: "Coleta de métricas".to_owned(),
            cron_expr: "*/10 * * * *".to_owned(),
            fuso: "UTC".to_owned(),
            ligada: true,
            modo_exec: ModoExecScript::Argv,
            executavel: "/usr/bin/python3".to_owned(),
            args: vec!["coleta.py".to_owned()],
            comando_shell: String::new(),
            cwd_rel: "scripts".to_owned(),
            env_nao_secreto: env_ok,
            chaves_refs: vec!["API_METRICAS".to_owned()],
            teto_min: Some(15),
            lote_virada: Some(1),
        }],
        agendados: vec![EntradaImportacaoAgendado {
            origem_chave: "ag:99".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: None,
            conversa_id: Some("conv-42".to_owned()),
            agendado_id: None,
            slug: "lembrete-fechamento".to_owned(),
            nome: "Lembrete de fechamento".to_owned(),
            quando: QuandoAgenda::IntervaloMin { minutos: 120 },
            fuso: "America/Sao_Paulo".to_owned(),
            de_agente: true,
            ligada: true,
            lote_virada: Some(2),
        }],
        chaves_refs: vec![EntradaImportacaoChaveRef {
            origem_chave: "cofre:api-metricas".to_owned(),
            nome_chave: "API_METRICAS".to_owned(),
            cofre_destino: "local_hkdf".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: Some("comercial".to_owned()),
        }],
    };

    let mut estado = EstadoImportadorAgenda::novo();

    // 1) `--ensaiar` não altera nenhum registro no estado.
    let rel_ensaio = estado.importar_lote(&lote, true, &contas_so_apps, &redator)?;
    assert!(rel_ensaio.ensaio);
    assert_eq!(rel_ensaio.importados, 4);
    assert_eq!(rel_ensaio.scripts_pendentes_n3, 1);
    assert_eq!(rel_ensaio.chaves_refs_delegadas, 1);
    assert!(rel_ensaio.colisoes.is_empty());
    assert!(rel_ensaio.erros.is_empty());
    assert_eq!(estado.total_registros(), 0);

    // 2) Execução real 1x: todos nascem em `dono_motor = Antigo`, scripts em `PendenteN3`, `de_agente` preservado.
    let rel_1 = estado.importar_lote(&lote, false, &contas_so_apps, &redator)?;
    assert_eq!(rel_1.importados, 4);
    assert_eq!(rel_1.inalterados, 0);
    assert_eq!(estado.total_registros(), 4);
    for reg in estado.registros().values() {
        assert_eq!(reg.dono_motor, DonoMotor::Antigo);
        if reg.fonte == Some(FonteAgenda::Script) {
            assert_eq!(
                reg.estado_aprovacao_script,
                Some(EstadoAprovacaoScript::PendenteN3)
            );
        }
    }

    // 3) Reexecução 2x idêntica: 0 duplicatas, 4 inalterados, estado exatamente igual.
    let snapshot_1 = estado.clone();
    let rel_2 = estado.importar_lote(&lote, false, &contas_so_apps, &redator)?;
    assert_eq!(rel_2.importados, 0);
    assert_eq!(rel_2.atualizados, 0);
    assert_eq!(rel_2.inalterados, 4);
    assert!(rel_2.colisoes.is_empty());
    assert_eq!(estado, snapshot_1);

    // 4) Tentativa de passar campo de segredo em claro no JSON de `chaves_refs` falha por `deny_unknown_fields`.
    let json_com_segredo = br#"{
        "chaves_refs": [{
            "origem_chave": "cofre:x",
            "nome_chave": "STRIPE_KEY",
            "cofre_destino": "local_hkdf",
            "pessoa": "ana",
            "valor": "sk_live_secreto_123456789"
        }]
    }"#;
    assert_eq!(
        estado
            .importar_json(json_com_segredo, false, &contas_so_apps, &redator)
            .err()
            .ok_or("campo 'valor' secreto deve ser recusado")?
            .codigo,
        "importador.json_invalido"
    );

    // 5) Colisão + entrada com segredo em claro em `env_nao_secreto` + conta `so_apps`.
    let mut env_vazado = BTreeMap::new();
    env_vazado.insert(
        "CFG_EXTRA".to_owned(),
        "segredo_import_absolutamente_proibido".to_owned(),
    );
    let lote_abuso = LoteImportacaoAgenda {
        rotinas_so: Vec::new(),
        rotinas_md: vec![EntradaImportacaoRotinaMd {
            origem_chave: "rotinas/outro-arquivo-mesmo-slug.md".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: Some("comercial".to_owned()),
            slug: "resumo-diario".to_owned(),
            arquivo_md_rel: "rotinas/outro.md".to_owned(),
            conteudo_md: rotina_md_valida(),
            lote_virada: Some(0),
        }],
        scripts_crontab: vec![EntradaImportacaoScript {
            origem_chave: "cron:vazamento-segredo_import_absolutamente_proibido".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: None,
            slug: "script-vazado".to_owned(),
            nome: "Script vazado".to_owned(),
            cron_expr: "0 * * * *".to_owned(),
            fuso: "UTC".to_owned(),
            ligada: true,
            modo_exec: ModoExecScript::Argv,
            executavel: "/usr/bin/echo".to_owned(),
            args: vec!["ok".to_owned()],
            comando_shell: String::new(),
            cwd_rel: String::new(),
            env_nao_secreto: env_vazado,
            chaves_refs: Vec::new(),
            teto_min: Some(10),
            lote_virada: Some(1),
        }],
        agendados: vec![EntradaImportacaoAgendado {
            origem_chave: "ag:carla".to_owned(),
            pessoa: "carla".to_owned(),
            area_id: None,
            conversa_id: None,
            agendado_id: None,
            slug: "ag-carla".to_owned(),
            nome: "Conta so_apps".to_owned(),
            quando: QuandoAgenda::Cron {
                expressao: "0 9 * * *".to_owned(),
            },
            fuso: "UTC".to_owned(),
            de_agente: false,
            ligada: true,
            lote_virada: Some(0),
        }],
        chaves_refs: Vec::new(),
    };

    let rel_abuso = estado.importar_lote(&lote_abuso, false, &contas_so_apps, &redator)?;
    assert_eq!(rel_abuso.colisoes.len(), 1);
    assert_eq!(rel_abuso.erros.len(), 2);
    let rel_json = serde_json::to_string(&rel_abuso)?;
    assert!(!rel_json.contains("segredo_import_absolutamente_proibido"));

    Ok(())
}

// =============================================================================
// 8. C6-27 & C6-28 — Virada em 4 lotes N6 (zero disparo duplo + rollback) e P14
// =============================================================================

#[test]
fn c6_27_virada_4_lotes_zero_duplicacao_e_rollback_atomico() -> Res {
    let itens = vec![
        ItemViradaN6::inicial_legado("i-l1-a", LoteViradaN6::Lote1Observacao, false),
        ItemViradaN6::inicial_legado("i-l1-b", LoteViradaN6::Lote1Observacao, false),
        ItemViradaN6::inicial_legado("i-l2-a", LoteViradaN6::Lote2NaoCriticas, false),
        ItemViradaN6::inicial_legado("i-l3-a", LoteViradaN6::Lote3Negocio, false),
        ItemViradaN6::inicial_legado("i-l4-a", LoteViradaN6::Lote4CriticasCorte, false),
    ];
    let mut maq = MaquinaViradaN6::nova(itens)?;
    assert!(maq.invariante_zero_duplicacao_valida());

    let snap_ok = |id: &str, t: i64| SnapshotPreLote {
        snapshot_id: id.to_owned(),
        integrity_check_ok: true,
        criado_em_s: t,
    };

    // Não pode pular para Lote 2 antes de concluir Lote 1.
    assert_eq!(
        maq.preparar_lote(LoteViradaN6::Lote2NaoCriticas, snap_ok("s-err", 1_000))
            .err()
            .ok_or("nao pode pular lote")?
            .codigo,
        "virada.ordem_lote_invalida"
    );

    // Não pode iniciar com snapshot com integrity_check falho.
    assert_eq!(
        maq.preparar_lote(
            LoteViradaN6::Lote1Observacao,
            SnapshotPreLote {
                snapshot_id: "s-ruim".to_owned(),
                integrity_check_ok: false,
                criado_em_s: 1_000,
            }
        )
        .err()
        .ok_or("snapshot invalido")?
        .codigo,
        "virada.snapshot_obrigatorio"
    );

    // Atomicidade (`TC6-02`): com `i-l1-b` rodando no legado, `preparar_lote` falha `409 agenda.item_em_execucao`
    // e não altera parcialmente `i-l1-a`.
    maq.atualizar_execucao_item("i-l1-b", false, true)?;
    assert_eq!(
        maq.preparar_lote(LoteViradaN6::Lote1Observacao, snap_ok("s-l1", 1_000))
            .err()
            .ok_or("item em execucao deve bloquear lote")?
            .codigo,
        "agenda.item_em_execucao"
    );
    assert_eq!(
        maq.item("i-l1-a").ok_or("item ausente")?.dono_motor,
        DonoMotor::Antigo
    );
    maq.atualizar_execucao_item("i-l1-b", false, false)?;

    // Lote 1: preparar -> tentar ativar sem desligar legado DEVE falhar -> desligar -> ativar -> rollback -> reavançar!
    maq.preparar_lote(LoteViradaN6::Lote1Observacao, snap_ok("s-l1", 1_000))?;
    assert!(maq.invariante_zero_duplicacao_valida());
    assert_eq!(
        maq.ativar_lote_no_novo_motor(LoteViradaN6::Lote1Observacao, 1_010)
            .err()
            .ok_or("deve exigir desligamento legado")?
            .codigo,
        "virada.legado_ainda_ativo"
    );

    maq.confirmar_desligamento_legado_lote(LoteViradaN6::Lote1Observacao)?;
    maq.ativar_lote_no_novo_motor(LoteViradaN6::Lote1Observacao, 1_020)?;
    assert!(maq.invariante_zero_duplicacao_valida());
    assert_eq!(
        maq.item("i-l1-a").ok_or("ausente")?.dono_motor,
        DonoMotor::Novo
    );

    // Rollback bloqueia se houver lease ativo no novo motor; depois de encerrar lease, reverte atomicamente.
    maq.atualizar_execucao_item("i-l1-a", true, false)?;
    assert_eq!(
        maq.rollback_lote(LoteViradaN6::Lote1Observacao)
            .err()
            .ok_or("rollback com lease ativo bloqueado")?
            .codigo,
        "agenda.item_em_execucao"
    );
    maq.atualizar_execucao_item("i-l1-a", false, false)?;
    maq.rollback_lote(LoteViradaN6::Lote1Observacao)?;
    assert_eq!(
        maq.estado_lote(LoteViradaN6::Lote1Observacao),
        EstadoLoteVirada::Revertido
    );
    assert!(maq.invariante_zero_duplicacao_valida());
    assert_eq!(
        maq.item("i-l1-a").ok_or("ausente")?.dono_motor,
        DonoMotor::Antigo
    );

    // Avança todos os 4 lotes até encerramento.
    for (idx, lote) in LoteViradaN6::todos().into_iter().enumerate() {
        let base = 10_000 + (idx as i64) * 100_000;
        maq.preparar_lote(lote, snap_ok(&format!("snap-{idx}"), base))?;
        assert!(maq.invariante_zero_duplicacao_valida());
        maq.confirmar_desligamento_legado_lote(lote)?;
        assert!(maq.invariante_zero_duplicacao_valida());
        maq.ativar_lote_no_novo_motor(lote, base + 10)?;
        assert!(maq.invariante_zero_duplicacao_valida());

        if lote == LoteViradaN6::Lote4CriticasCorte {
            // Antes dos 7 dias e em recuo de relógio -> bloqueado!
            assert_eq!(
                maq.concluir_lote(
                    lote,
                    ObservacaoLoteN6 {
                        disparos_duplicados: 0,
                        disparos_perdidos: 0,
                        agora_s: base + 5,
                    }
                )
                .err()
                .ok_or("recuo de relogio bloqueia conclusao")?
                .codigo,
                "virada.relogio_recuado"
            );
            assert_eq!(
                maq.concluir_lote(
                    lote,
                    ObservacaoLoteN6 {
                        disparos_duplicados: 0,
                        disparos_perdidos: 0,
                        agora_s: base + 10 + JANELA_ESTABILIZACAO_N6_S - 1,
                    }
                )
                .err()
                .ok_or("menos de 7 dias bloqueia Lote 4")?
                .codigo,
                "virada.estabilizacao_incompleta"
            );
            maq.concluir_lote(
                lote,
                ObservacaoLoteN6 {
                    disparos_duplicados: 0,
                    disparos_perdidos: 0,
                    agora_s: base + 10 + JANELA_ESTABILIZACAO_N6_S,
                },
            )?;
        } else {
            maq.concluir_lote(
                lote,
                ObservacaoLoteN6 {
                    disparos_duplicados: 0,
                    disparos_perdidos: 0,
                    agora_s: base + 600,
                },
            )?;
        }
        assert!(maq.invariante_zero_duplicacao_valida());
    }
    assert_eq!(
        maq.estado_lote(LoteViradaN6::Lote4CriticasCorte),
        EstadoLoteVirada::Concluido
    );

    Ok(())
}

#[test]
fn c6_28_validador_p14_wrappers_e_telemetria_fail_closed() -> Res {
    let inv_sujo = [
        EntradaInventarioWrapper {
            identificador: "wrapper-cron-legado".to_owned(),
            tipo: TipoWrapperTransitorio::Cron,
            fora_do_repositorio: true,
            estado: EstadoWrapperTransitorio::Ativo,
            ultimo_uso_em_s: Some(9_000),
        },
        EntradaInventarioWrapper {
            identificador: "wrapper-aviso-esquecido".to_owned(),
            tipo: TipoWrapperTransitorio::Aviso,
            fora_do_repositorio: false,
            estado: EstadoWrapperTransitorio::DesativadoMasPresente,
            ultimo_uso_em_s: None,
        },
    ];
    let telemetria_futura = [EntradaTelemetriaWrapper {
        wrapper_tipo: TipoWrapperTransitorio::DrenoAvisoArquivo,
        chamador_resumo: "script-antigo".to_owned(),
        pessoa: "ana".to_owned(),
        // Timestamp no futuro (recuo de relógio): DEVE bloquear em modo fail-closed.
        em_s: 99_999,
    }];

    let rel_bloq = validar_conclusao_p14(
        &inv_sujo,
        &telemetria_futura,
        JANELA_ESTABILIZACAO_N6_S,
        10_000,
        &["scripts/antigo.sh".to_owned()],
    );
    assert!(!rel_bloq.pronto_para_fechar_p14);
    assert_eq!(rel_bloq.wrappers_ativos.len(), 1);
    assert_eq!(rel_bloq.wrappers_nao_removidos.len(), 2);
    assert_eq!(rel_bloq.wrappers_dentro_do_repositorio.len(), 1);
    // 1 uso recente em `inventario.ultimo_uso_em_s` (9_000) + 1 evento futuro em `telemetria` (99_999).
    assert_eq!(rel_bloq.invocacoes_na_janela, 2);
    assert_eq!(rel_bloq.scripts_pendentes_migracao.len(), 1);

    // Após remover 100% dos wrappers, migrar scripts e esvaziar a janela de 7 dias -> pronto!
    let inv_limpo = [EntradaInventarioWrapper {
        identificador: "wrapper-cron-legado".to_owned(),
        tipo: TipoWrapperTransitorio::Cron,
        fora_do_repositorio: true,
        estado: EstadoWrapperTransitorio::Removido,
        ultimo_uso_em_s: Some(1_000),
    }];
    let telemetria_antiga = [EntradaTelemetriaWrapper {
        wrapper_tipo: TipoWrapperTransitorio::Cron,
        chamador_resumo: "historico".to_owned(),
        pessoa: "ana".to_owned(),
        em_s: 1_000,
    }];
    let rel_ok = validar_conclusao_p14(
        &inv_limpo,
        &telemetria_antiga,
        JANELA_ESTABILIZACAO_N6_S,
        1_000 + JANELA_ESTABILIZACAO_N6_S,
        &[],
    );
    assert!(rel_ok.pronto_para_fechar_p14);
    assert!(rel_ok.bloqueios.is_empty());

    Ok(())
}

// =============================================================================
// 9. C6-32 — 100% snake_case em serde e Debug [REDACTED]
// =============================================================================

#[test]
fn c6_32_snake_case_estrito_e_debug_redigido() -> Res {
    let seg = SegredoRedigido::novo("segredo_muito_sensivel_xyz");
    let dbg = format!("{seg:?}");
    assert_eq!(dbg, "SegredoRedigido([REDACTED])");
    assert!(!dbg.contains("segredo_muito_sensivel_xyz"));

    let rotina = parsear_rotina_md(rotina_md_valida().as_bytes())?;
    let rel_p14 = validar_conclusao_p14(&[], &[], 3_600, 10_000, &[]);
    let env_cron = EnvelopeOrqCron {
        versao: 1,
        verbo: VerboOrqCron::Listar {
            pessoa_alvo: Some("ana".to_owned()),
            area_id: Some("eng".to_owned()),
        },
    };
    let env_aviso = EnvelopeOrqAviso {
        versao: 1,
        titulo: "Aviso".to_owned(),
        detalhe: "Ok".to_owned(),
        destinatario: Some("ana".to_owned()),
        categoria: Some(CategoriaOrqAviso::Rotina),
        gravidade: Some(GravidadeAviso::Info),
        chave_dedupe: None,
        rota: None,
        area_id: None,
        silencioso: false,
    };
    let sol_espera = SolicitacaoEsperaNo {
        conversa_id: Some("c1".to_owned()),
        item_id: None,
        no_id: "n1".to_owned(),
        motivo: "Teste".to_owned(),
        prazo_horas: Some(12),
    };
    let item_virada = ItemViradaN6::inicial_legado("i1", LoteViradaN6::Lote1Observacao, false);

    let valores = [
        serde_json::to_value(&rotina)?,
        serde_json::to_value(&rel_p14)?,
        serde_json::to_value(&env_cron)?,
        serde_json::to_value(&env_aviso)?,
        serde_json::to_value(&sol_espera)?,
        serde_json::to_value(&item_virada)?,
        serde_json::to_value(OperacaoAgendaC6::GerirOuAprovarScriptOuGateCmd {
            mover_vinculo: true,
        })?,
    ];
    for val in &valores {
        verificar_todas_chaves_snake_case(val).map_err(std::io::Error::other)?;
    }

    Ok(())
}

// =============================================================================
// 10. Regressão R2 (auditoria — achados #1..#12)
// =============================================================================

#[test]
fn r2_achado_1_autorizacao_servico_limites_e_nivel3_area_arquivada() -> Res {
    // #1a: Servico sem escopo `agenda:agendador_interno` não dispara script; com escopo,
    // continua bloqueado em área arquivada.
    let mut svc = ctx_admin("servico-agendador");
    svc.tipo_ator = TipoAtorAgenda::Servico;
    svc.areas_arquivadas.insert("area-arq".to_owned());

    let op_ativa = OperacaoAgendaC6::DispararScriptAprovado {
        dono: "ana".to_owned(),
        area_id: Some("area-ativa".to_owned()),
    };
    let op_arq = OperacaoAgendaC6::DispararScriptAprovado {
        dono: "ana".to_owned(),
        area_id: Some("area-arq".to_owned()),
    };
    assert_eq!(
        avaliar_autorizacao_c6(&svc, &op_ativa)
            .err()
            .ok_or("servico sem escopo deve falhar")?
            .codigo,
        "script.escopo_servico_ausente"
    );
    svc.escopos_servico
        .insert(ESCOPO_SERVICO_AGENDADOR_INTERNO.to_owned());
    assert_eq!(
        avaliar_autorizacao_c6(&svc, &op_arq)
            .err()
            .ok_or("servico nao pode disparar em area arquivada")?
            .codigo,
        "area.arquivada"
    );
    assert!(avaliar_autorizacao_c6(&svc, &op_ativa).is_ok());

    // #1b: Servico com `agentes:limites:ler` nunca recebe `escopo_instalacao: true`.
    svc.escopos_servico.insert("agentes:limites:ler".to_owned());
    assert_eq!(
        avaliar_autorizacao_c6(
            &svc,
            &OperacaoAgendaC6::ConsultarLimitesAgentes {
                escopo_instalacao: true,
            },
        )
        .err()
        .ok_or("servico nao pode consultar escopo instalacao")?
        .codigo,
        "limites.admin_obrigatorio"
    );
    assert!(
        avaliar_autorizacao_c6(
            &svc,
            &OperacaoAgendaC6::ConsultarLimitesAgentes {
                escopo_instalacao: false,
            },
        )
        .is_ok()
    );

    // #1c: Admin Nível 3 não faz early return antes de checar `areas_arquivadas` em GerirGatilhosWebhooks.
    let mut admin = ctx_admin("leo");
    admin.areas_arquivadas.insert("area-arq".to_owned());
    assert_eq!(
        avaliar_autorizacao_c6(
            &admin,
            &OperacaoAgendaC6::GerirGatilhosWebhooks {
                dono: "leo".to_owned(),
                area_id: Some("area-arq".to_owned()),
                eh_webhook_saida_ou_rotacao: true,
            },
        )
        .err()
        .ok_or("N3 nao pode operar webhook em area arquivada")?
        .codigo,
        "area.arquivada"
    );
    let ok_n3 = avaliar_autorizacao_c6(
        &admin,
        &OperacaoAgendaC6::GerirGatilhosWebhooks {
            dono: "leo".to_owned(),
            area_id: Some("area-ativa".to_owned()),
            eh_webhook_saida_ou_rotacao: true,
        },
    )?;
    assert!(ok_n3.permitido && ok_n3.nivel3_verificado);

    Ok(())
}

#[test]
fn r2_achado_2_suspensao_drena_area_e_preserva_motivos_previos() -> Res {
    let itens = [
        // #2a: rotina de área SEM script aprovado, mas com execução/lease/esperas da conta suspensa.
        ItemAgendaGovernanca {
            item_id: "area-sem-script-ativa".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: Some("eng".to_owned()),
            escopo: EscopoItemAgenda::Area,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::Nenhum,
            possui_script_aprovado: false,
            lease_ativo: true,
            execucao_ativa_id: Some("exec-area-pura".to_owned()),
            esperas_limite_ativas: vec!["el-area".to_owned()],
            esperas_no_ativas: vec!["en-area".to_owned()],
        },
        // #2b: itens previamente bloqueados por ErroAprovacao, Manual e ContaSoApps.
        ItemAgendaGovernanca {
            item_id: "bloqueado-erro-aprov".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: Some("fin".to_owned()),
            escopo: EscopoItemAgenda::Area,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::ErroAprovacao,
            possui_script_aprovado: false,
            lease_ativo: false,
            execucao_ativa_id: None,
            esperas_limite_ativas: Vec::new(),
            esperas_no_ativas: Vec::new(),
        },
        ItemAgendaGovernanca {
            item_id: "pausado-manual".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: None,
            escopo: EscopoItemAgenda::Pessoal,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            suspensa_por: MotivoSuspensaoItem::Manual,
            possui_script_aprovado: false,
            lease_ativo: false,
            execucao_ativa_id: None,
            esperas_limite_ativas: Vec::new(),
            esperas_no_ativas: Vec::new(),
        },
        ItemAgendaGovernanca {
            item_id: "rebaixado-so-apps".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: None,
            escopo: EscopoItemAgenda::Pessoal,
            dono_motor: DonoMotor::Novo,
            ligada: false,
            suspensa_por: MotivoSuspensaoItem::ContaSoApps,
            possui_script_aprovado: false,
            lease_ativo: false,
            execucao_ativa_id: None,
            esperas_limite_ativas: Vec::new(),
            esperas_no_ativas: Vec::new(),
        },
    ];

    let mut subs = BTreeMap::new();
    subs.insert(
        "eng".to_owned(),
        DonoSubstitutoArea {
            pessoa: "bruno".to_owned(),
            estado_conta: EstadoConta::Ativa,
            escopo_acesso: EscopoAcesso::Completo,
            papel_global: PapelGlobal::Usuario,
            papel_na_area: Some(PapelArea::Operador),
            area_arquivada: false,
        },
    );

    let plano = planejar_suspensao_conta("ana", &itens, &subs);
    // Execução, lease e esperas da rotina de área transferida foram drenados antes do `continue`.
    assert_eq!(plano.execucoes_a_cancelar, ["exec-area-pura".to_owned()]);
    assert_eq!(plano.leases_a_revogar, ["area-sem-script-ativa".to_owned()]);
    assert_eq!(plano.esperas_limite_afetadas, ["el-area".to_owned()]);
    assert_eq!(plano.esperas_no_afetadas, ["en-area".to_owned()]);
    // Nenhum dos 3 itens já suspensos teve `suspensa_por` sobrescrito para `ContaSuspensa`.
    assert_eq!(plano.acoes_itens.len(), 1);
    assert!(matches!(
        plano.acoes_itens.first(),
        Some(AcaoItemCicloVida::TransferirAreaParaSubstituto { item_id, .. })
            if item_id == "area-sem-script-ativa"
    ));

    // Arquivamento de área e perda de acesso também não sobrescrevem `ErroAprovacao`.
    let plano_arq = planejar_arquivamento_area("fin", &itens);
    assert!(plano_arq.acoes_itens.is_empty());
    let plano_perda = planejar_perda_acesso_area(
        "fin",
        "ana",
        PapelGlobal::Usuario,
        Some(PapelArea::SomenteLeitura),
        &itens,
    );
    assert!(plano_perda.acoes_itens.is_empty());

    // Reativação não restaura nenhum dos 3 itens previamente bloqueados.
    let plano_reat = planejar_reativacao_conta(
        "ana",
        PapelGlobal::Administrador,
        &itens,
        &BTreeSet::new(),
        &BTreeMap::new(),
        50_000,
    );
    assert!(plano_reat.acoes_itens.is_empty());

    Ok(())
}

#[test]
fn r2_achados_3_e_4_espera_no_retomar_a7_so_apps_e_lru_real() -> Res {
    let redator = RedatorSegredos::novo();
    let ana = TitularEsperaNo {
        pessoa: "ana".to_owned(),
        papel: PapelGlobal::Usuario,
        estado_conta: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::Completo,
        usuario_so: Some("ana_so".to_owned()),
    };
    let bruno = TitularEsperaNo {
        pessoa: "bruno".to_owned(),
        papel: PapelGlobal::Usuario,
        estado_conta: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::Completo,
        usuario_so: Some("bruno_so".to_owned()),
    };
    let carla_so_apps = TitularEsperaNo {
        pessoa: "carla".to_owned(),
        papel: PapelGlobal::Usuario,
        estado_conta: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::SoApps,
        usuario_so: Some("carla_so".to_owned()),
    };
    let no_ana = NoPareadoInfo {
        no_id: "pc-ana".to_owned(),
        dono_pessoa: "ana".to_owned(),
        usuario_so_fixado: "ana_so".to_owned(),
        autorizados_mesmo_usuario_so: BTreeSet::new(),
        conectado: false,
        revogado: false,
    };
    let no_bruno = NoPareadoInfo {
        no_id: "pc-bruno".to_owned(),
        dono_pessoa: "bruno".to_owned(),
        usuario_so_fixado: "bruno_so".to_owned(),
        autorizados_mesmo_usuario_so: BTreeSet::new(),
        conectado: true,
        revogado: false,
    };

    let mut repo = RepositorioEsperasNo::novo(2);

    // Cria e encerra esp1 e esp2.
    let criar_e_encerrar = |repo: &mut RepositorioEsperasNo,
                            conv: &str,
                            t: i64|
     -> Result<String, Box<dyn std::error::Error>> {
        let sol = SolicitacaoEsperaNo {
            conversa_id: Some(conv.to_owned()),
            item_id: None,
            no_id: "pc-ana".to_owned(),
            motivo: "Aguardar nó".to_owned(),
            prazo_horas: Some(12),
        };
        let id = match repo.registrar(&ana, Some(&no_ana), &sol, t, &redator)? {
            ResultadoRegistroEsperaNo::Criada { espera, .. } => espera.espera_id,
            _ => return Err("deveria criar".into()),
        };
        let _ = repo.retomar(&id, &ana, Some(&no_ana), "ana_so", t + 10)?;
        Ok(id)
    };

    let esp1 = criar_e_encerrar(&mut repo, "conv-1", 10_000)?;
    let esp2 = criar_e_encerrar(&mut repo, "conv-2", 10_100)?;

    // #3: `so_apps` em `retomar` para ID inexistente e encerrado recebe sempre `403 acesso.somente_apps`.
    assert_eq!(
        repo.retomar(
            "inexistente",
            &carla_so_apps,
            Some(&no_ana),
            "carla_so",
            10_200
        )
        .err()
        .ok_or("so_apps deve falhar 403")?
        .codigo,
        "acesso.somente_apps"
    );
    assert_eq!(
        repo.retomar(&esp1, &carla_so_apps, Some(&no_ana), "carla_so", 10_200)
            .err()
            .ok_or("so_apps deve falhar 403")?
            .codigo,
        "acesso.somente_apps"
    );
    // Bruno tentando retomar ID inexistente ou encerrado de Ana (mesmo usando seu próprio nó válido)
    // recebe uniformemente `403 no.isolamento_usuario_so` (zero oráculo 409 vs 403).
    assert_eq!(
        repo.retomar(&esp1, &bruno, Some(&no_bruno), "bruno_so", 10_200)
            .err()
            .ok_or("terceiro em espera encerrada deve dar 403")?
            .codigo,
        "no.isolamento_usuario_so"
    );
    assert_eq!(
        repo.retomar(
            "espno_nao_existe",
            &bruno,
            Some(&no_bruno),
            "bruno_so",
            10_200
        )
        .err()
        .ok_or("inexistente deve dar 403")?
        .codigo,
        "no.isolamento_usuario_so"
    );
    // Já a própria Ana tentando retomar sua própria espera encerrada recebe `409 espera_no.ja_encerrada`.
    assert_eq!(
        repo.retomar(&esp1, &ana, Some(&no_ana), "ana_so", 10_200)
            .err()
            .ok_or("propria espera ja encerrada deve dar 409")?
            .codigo,
        "espera_no.ja_encerrada"
    );

    // #4: Histórico LRU real (cap = 2): consultar `esp1` 5x promove `esp1` para MRU; ao encerrar
    // `esp3`, `esp2` (LRU) é evictada e `esp1` + `esp3` são preservadas!
    for _ in 0..5 {
        assert_eq!(repo.consultar_por_id(&ana, &esp1)?.espera_id, esp1);
    }
    let esp3 = criar_e_encerrar(&mut repo, "conv-3", 10_300)?;
    assert_eq!(repo.historico_qtd(), 2);
    assert!(repo.consultar_por_id(&ana, &esp1).is_ok());
    assert!(repo.consultar_por_id(&ana, &esp3).is_ok());
    assert_eq!(
        repo.consultar_por_id(&ana, &esp2)
            .err()
            .ok_or("esp2 deveria ter sido evictada como LRU")?
            .codigo,
        "no.isolamento_usuario_so"
    );

    Ok(())
}

#[test]
fn r2_achado_5_importador_bloqueia_e_redige_segredos_em_todas_entradas() -> Res {
    let segredo_sk = "sk-proj-1234567890abcdef1234567890";
    let mut redator = RedatorSegredos::novo();
    redator.registrar("ROTINA_TOK", "token_customizado_import_999");

    let mut estado = EstadoImportadorAgenda::novo();
    let lote_vazado = LoteImportacaoAgenda {
        rotinas_so: Vec::new(),
        rotinas_md: vec![
            EntradaImportacaoRotinaMd {
                origem_chave: format!("rotinas/{segredo_sk}.md"),
                pessoa: "ana".to_owned(),
                area_id: None,
                slug: "rot-chave-vaz".to_owned(),
                arquivo_md_rel: "rotinas/a.md".to_owned(),
                conteudo_md: rotina_md_valida(),
                lote_virada: Some(0),
            },
            EntradaImportacaoRotinaMd {
                origem_chave: "rotinas/corpo-segredo.md".to_owned(),
                pessoa: "ana".to_owned(),
                area_id: None,
                slug: "rot-corpo-vaz".to_owned(),
                arquivo_md_rel: "rotinas/b.md".to_owned(),
                conteudo_md: format!(
                    "---\nnome: Teste\nquando: \"0 9 * * *\"\nagente: a1\npasta_rel: work\n---\nUse {segredo_sk} aqui.\n"
                ),
                lote_virada: Some(0),
            },
        ],
        scripts_crontab: Vec::new(),
        agendados: vec![EntradaImportacaoAgendado {
            origem_chave: format!("ag:{segredo_sk}"),
            pessoa: "ana".to_owned(),
            area_id: None,
            conversa_id: None,
            agendado_id: None,
            slug: "ag-vaz".to_owned(),
            nome: format!("Lembrete {segredo_sk}"),
            quando: QuandoAgenda::IntervaloMin { minutos: 120 },
            fuso: "UTC".to_owned(),
            de_agente: false,
            ligada: true,
            lote_virada: Some(0),
        }],
        chaves_refs: Vec::new(),
    };

    let rel = estado.importar_lote(&lote_vazado, false, &BTreeSet::new(), &redator)?;
    assert_eq!(rel.importados, 0);
    assert_eq!(rel.erros.len(), 3);
    assert_eq!(estado.total_registros(), 0);
    let rel_json = serde_json::to_string(&rel)?;
    let estado_dbg = format!("{estado:?}");
    assert!(!rel_json.contains(segredo_sk));
    assert!(!estado_dbg.contains(segredo_sk));

    // Defesa em profundidade em `ColisaoImportacao`: mesmo se uma entrada antiga passar a casar
    // com um novo segredo registrado no `redator`, a colisão sai 100% redigida.
    let segredo_posterior = "marcador_posterior_secreto_777";
    let lote_limpo_antes = LoteImportacaoAgenda {
        rotinas_md: vec![EntradaImportacaoRotinaMd {
            origem_chave: format!("rotinas/{segredo_posterior}.md"),
            pessoa: "ana".to_owned(),
            area_id: None,
            slug: "slug-colisao".to_owned(),
            arquivo_md_rel: "rotinas/col.md".to_owned(),
            conteudo_md: rotina_md_valida(),
            lote_virada: Some(0),
        }],
        ..Default::default()
    };
    let _ = estado.importar_lote(&lote_limpo_antes, false, &BTreeSet::new(), &redator)?;
    redator.registrar("POSTERIOR", segredo_posterior);
    let lote_colide = LoteImportacaoAgenda {
        rotinas_md: vec![EntradaImportacaoRotinaMd {
            origem_chave: "rotinas/outra-origem.md".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: None,
            slug: "slug-colisao".to_owned(),
            arquivo_md_rel: "rotinas/col2.md".to_owned(),
            conteudo_md: rotina_md_valida(),
            lote_virada: Some(0),
        }],
        ..Default::default()
    };
    let rel_col = estado.importar_lote(&lote_colide, false, &BTreeSet::new(), &redator)?;
    assert_eq!(rel_col.colisoes.len(), 1);
    let col_json = serde_json::to_string(&rel_col)?;
    assert!(!col_json.contains(segredo_posterior));

    Ok(())
}

#[test]
fn r2_achado_6_virada_n6_invariante_execucao_e_bloqueio_lease() -> Res {
    // `ItemViradaN6::invariante_valida()` rejeita combinações inválidas de execução/dono.
    let mut invalido_lease_legado =
        ItemViradaN6::inicial_legado("i-1", LoteViradaN6::Lote1Observacao, false);
    invalido_lease_legado.lease_ativo_no_novo = true;
    assert!(!invalido_lease_legado.invariante_valida());
    assert!(MaquinaViradaN6::nova(vec![invalido_lease_legado]).is_err());

    let mut invalido_exec_sem_legado =
        ItemViradaN6::inicial_legado("i-2", LoteViradaN6::Lote1Observacao, false);
    invalido_exec_sem_legado.legado_ativo = false;
    invalido_exec_sem_legado.execucao_ativa_no_legado = true;
    assert!(!invalido_exec_sem_legado.invariante_valida());

    // `atualizar_execucao_item` impede lease no novo enquanto dono ainda é Antigo ou Pausado.
    let mut maq = MaquinaViradaN6::nova(vec![ItemViradaN6::inicial_legado(
        "i-ok",
        LoteViradaN6::Lote1Observacao,
        false,
    )])?;
    assert_eq!(
        maq.atualizar_execucao_item("i-ok", true, false)
            .err()
            .ok_or("nao pode ter lease no novo enquanto legado ativo")?
            .codigo,
        "virada.invariante_duplicacao_violada"
    );
    assert!(maq.invariante_zero_duplicacao_valida());

    // Após desligar legado, impede ativar `execucao_ativa_no_legado = true` e `lease_ativo_no_novo = true` (ainda Pausado).
    let snap = SnapshotPreLote {
        snapshot_id: "s1".to_owned(),
        integrity_check_ok: true,
        criado_em_s: 1_000,
    };
    maq.preparar_lote(LoteViradaN6::Lote1Observacao, snap)?;
    maq.confirmar_desligamento_legado_lote(LoteViradaN6::Lote1Observacao)?;
    assert!(maq.atualizar_execucao_item("i-ok", false, true).is_err());
    assert!(maq.atualizar_execucao_item("i-ok", true, false).is_err());

    // Só após ativar no novo motor pode adquirir lease no novo (e nunca legado).
    maq.ativar_lote_no_novo_motor(LoteViradaN6::Lote1Observacao, 1_010)?;
    assert!(maq.atualizar_execucao_item("i-ok", true, false).is_ok());
    assert!(maq.atualizar_execucao_item("i-ok", false, true).is_err());
    assert!(maq.invariante_zero_duplicacao_valida());

    Ok(())
}

#[test]
fn r2_achados_7_8_9_frontmatter_oom_yaml_e_metadados() -> Res {
    // #7: `avaliar_sincronia_rotina_md` barra > 64 KiB antes de UTF-8/replace/SHA-256.
    let gigante = vec![b'z'; MAX_ARQUIVO_MD_BYTES + 1];
    let dec = avaliar_sincronia_rotina_md("rot-gigante", "0".repeat(64).as_str(), &gigante);
    assert!(matches!(
        dec,
        DecisaoSincroniaMd::PreservarAnteriorEAvisar { motivo_codigo, .. }
            if motivo_codigo == "rotina_md.muito_grande"
    ));

    // #8: Round-trip com `|` e `>` no início do valor e recusa de aspas internas não escapadas.
    let mut rot_pipe = parsear_rotina_md(rotina_md_valida().as_bytes())?;
    rot_pipe.nome = "|".to_owned();
    let md_pipe = gerar_rotina_md(&rot_pipe)?;
    let reparsed_pipe = parsear_rotina_md(md_pipe.as_bytes())?;
    assert_eq!(reparsed_pipe.nome, "|");

    rot_pipe.nome = ">-".to_owned();
    let md_gt = gerar_rotina_md(&rot_pipe)?;
    let reparsed_gt = parsear_rotina_md(md_gt.as_bytes())?;
    assert_eq!(reparsed_gt.nome, ">-");

    let md_aspas_soltas = "---\nnome: \"foo\" \"bar\"\nquando: \"0 9 * * *\"\nagente: a1\npasta_rel: work\n---\nPedido\n";
    assert_eq!(
        parsear_rotina_md(md_aspas_soltas.as_bytes())
            .err()
            .ok_or("aspa dupla interna nao escapada deve falhar")?
            .codigo,
        "rotina_md.aspas_invalidas"
    );
    let md_aspas_simples_soltas =
        "---\nnome: 'foo' 'bar'\nquando: \"0 9 * * *\"\nagente: a1\npasta_rel: work\n---\nPedido\n";
    assert_eq!(
        parsear_rotina_md(md_aspas_simples_soltas.as_bytes())
            .err()
            .ok_or("aspa simples interna nao escapada deve falhar")?
            .codigo,
        "rotina_md.aspas_invalidas"
    );

    // #9: `validar_metadados_item_agenda` impõe `autoridade = app` para `AppTimer` e valida `Cron` inválido.
    let app_autoridade_errada = EntradaMetadadosAgenda {
        fonte: FonteAgenda::AppTimer,
        pessoa: "ana".to_owned(),
        slug: "timer-a".to_owned(),
        nome: "Timer A".to_owned(),
        quando: QuandoAgenda::IntervaloMin { minutos: 5 },
        fuso: "UTC".to_owned(),
        pasta_rel: None,
        avisar: PoliticaAviso::SoErro,
        ligada: true,
        escopo: EscopoItemAgenda::Pessoal,
        area_id: None,
        app_slug: Some("monitor".to_owned()),
        autoridade: AutoridadeAgenda::Rotina,
        teto_min: Some(10),
        de_agente: false,
    };
    assert_eq!(
        validar_metadados_item_agenda(&app_autoridade_errada, None)
            .err()
            .ok_or("AppTimer com autoridade=rotina deve falhar 403")?
            .status_http,
        403
    );

    let mut app_cron_invalido = app_autoridade_errada;
    app_cron_invalido.autoridade = AutoridadeAgenda::App;
    app_cron_invalido.quando = QuandoAgenda::Cron {
        expressao: "99 99 * * *".to_owned(),
    };
    assert_eq!(
        validar_metadados_item_agenda(&app_cron_invalido, None)
            .err()
            .ok_or("AppTimer com cron invalido deve falhar")?
            .codigo,
        "agenda.cron_invalido"
    );

    Ok(())
}

#[test]
fn r2_achados_10_11_12_espera_ids_agendado_p14_e_bloco_baixo() -> Res {
    let redator = RedatorSegredos::novo();

    // #10: `RepositorioEsperasNo::registrar` valida ambos `conversa_id` e `item_id` quando ambos são `Some`.
    let ana = TitularEsperaNo {
        pessoa: "ana".to_owned(),
        papel: PapelGlobal::Usuario,
        estado_conta: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::Completo,
        usuario_so: Some("ana_so".to_owned()),
    };
    let no_ana = NoPareadoInfo {
        no_id: "pc-ana".to_owned(),
        dono_pessoa: "ana".to_owned(),
        usuario_so_fixado: "ana_so".to_owned(),
        autorizados_mesmo_usuario_so: BTreeSet::new(),
        conectado: false,
        revogado: false,
    };
    let mut repo = RepositorioEsperasNo::novo(4);
    let sol_item_malicioso = SolicitacaoEsperaNo {
        conversa_id: Some("conv-valida".to_owned()),
        item_id: Some("../../etc/passwd\0\u{202E}".to_owned()),
        no_id: "pc-ana".to_owned(),
        motivo: "Aguardando nó".to_owned(),
        prazo_horas: Some(12),
    };
    assert_eq!(
        repo.registrar(&ana, Some(&no_ana), &sol_item_malicioso, 10_000, &redator)
            .err()
            .ok_or("item_id malicioso deve ser recusado mesmo com conversa_id valido")?
            .status_http,
        400
    );

    // #11a: `normalizar_agendado_importacao` impõe `60..=43200` e inclui `conversa_id` no hash.
    let mut imp = EstadoImportadorAgenda::novo();
    let lote_curto = LoteImportacaoAgenda {
        agendados: vec![EntradaImportacaoAgendado {
            origem_chave: "ag:curto".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: None,
            conversa_id: Some("conv-1".to_owned()),
            agendado_id: None,
            slug: "ag-curto".to_owned(),
            nome: "Muito frequente".to_owned(),
            quando: QuandoAgenda::IntervaloMin { minutos: 5 },
            fuso: "UTC".to_owned(),
            de_agente: false,
            ligada: true,
            lote_virada: Some(0),
        }],
        ..Default::default()
    };
    let rel_curto = imp.importar_lote(&lote_curto, false, &BTreeSet::new(), &redator)?;
    assert_eq!(rel_curto.importados, 0);
    assert_eq!(rel_curto.erros.len(), 1);
    assert_eq!(
        rel_curto.erros.first().ok_or("erro ausente")?.codigo,
        "importador.agendado_intervalo_invalido"
    );

    let lote_ag_1 = LoteImportacaoAgenda {
        agendados: vec![EntradaImportacaoAgendado {
            origem_chave: "ag:conv".to_owned(),
            pessoa: "ana".to_owned(),
            area_id: None,
            conversa_id: Some("conv-1".to_owned()),
            agendado_id: None,
            slug: "ag-conv".to_owned(),
            nome: "Lembrete".to_owned(),
            quando: QuandoAgenda::IntervaloMin { minutos: 60 },
            fuso: "UTC".to_owned(),
            de_agente: false,
            ligada: true,
            lote_virada: Some(0),
        }],
        ..Default::default()
    };
    let mut lote_ag_2 = lote_ag_1.clone();
    if let Some(a) = lote_ag_2.agendados.first_mut() {
        a.conversa_id = Some("conv-2".to_owned());
    }
    assert_eq!(
        imp.importar_lote(&lote_ag_1, false, &BTreeSet::new(), &redator)?
            .importados,
        1
    );
    assert_eq!(
        imp.importar_lote(&lote_ag_2, false, &BTreeSet::new(), &redator)?
            .atualizados,
        1
    );

    // #11b: `validar_conclusao_p14` bloqueia via `ultimo_uso_em_s` recente ou futuro mesmo com `telemetria` vazia.
    let inv_recente = [EntradaInventarioWrapper {
        identificador: "wrap-1".to_owned(),
        tipo: TipoWrapperTransitorio::Cron,
        fora_do_repositorio: true,
        estado: EstadoWrapperTransitorio::Removido,
        ultimo_uso_em_s: Some(9_900),
    }];
    let rel_p14_rec = validar_conclusao_p14(&inv_recente, &[], 3_600, 10_000, &[]);
    assert!(!rel_p14_rec.pronto_para_fechar_p14);
    assert_eq!(rel_p14_rec.invocacoes_na_janela, 1);

    let inv_futuro = [EntradaInventarioWrapper {
        identificador: "wrap-fut".to_owned(),
        tipo: TipoWrapperTransitorio::Aviso,
        fora_do_repositorio: true,
        estado: EstadoWrapperTransitorio::Removido,
        ultimo_uso_em_s: Some(99_999),
    }];
    let rel_p14_fut = validar_conclusao_p14(&inv_futuro, &[], 3_600, 10_000, &[]);
    assert!(!rel_p14_fut.pronto_para_fechar_p14);
    assert_eq!(rel_p14_fut.invocacoes_na_janela, 1);

    // #12a: `estado_conta != Ativa` devolve `401` ANTES de `origem_valida` (`403`).
    let mut susp_orig_ruim = ctx_admin("leo");
    susp_orig_ruim.estado_conta = EstadoConta::Suspensa;
    susp_orig_ruim.origem_valida = false;
    let err_inativa =
        avaliar_autorizacao_c6(&susp_orig_ruim, &OperacaoAgendaC6::TrocarDonoMotorLote)
            .err()
            .ok_or("conta suspensa deve dar 401")?;
    assert_eq!(err_inativa.status_http, 401);
    assert_eq!(err_inativa.codigo, "conta.inativa");

    // #12b: `membro (somente_leitura)` em `GerirEsperaLimite` (mutação própria) recebe `403`.
    let somente_leitura = ctx_membro("davi", "eng", PapelArea::SomenteLeitura);
    assert_eq!(
        avaliar_autorizacao_c6(
            &somente_leitura,
            &OperacaoAgendaC6::GerirEsperaLimite {
                dono: "davi".to_owned(),
                eh_mutacao: true,
            },
        )
        .err()
        .ok_or("somente_leitura nao pode mutar espera limite")?
        .codigo,
        "espera_limite.somente_leitura"
    );

    // #12c: `validar_chamada_orq_aviso` rejeita `SoApps` e conta suspensa antes de `serde_json::from_slice`.
    let peer_carla = CredencialPeerUds {
        uid_peer: 1003,
        gid_peer: 1003,
        pid_peer: 7777,
    };
    let id_so_apps = IdentidadePeerUds::Conta {
        pessoa: "carla".to_owned(),
        uid_so: 1003,
        estado: EstadoConta::Ativa,
        escopo_acesso: EscopoAcesso::SoApps,
        papel: PapelGlobal::Usuario,
    };
    let err_orq_so_apps =
        validar_chamada_orq_aviso(b"{json_quebrado", &peer_carla, &id_so_apps, &redator)
            .err()
            .ok_or("so_apps deve falhar antes do parse JSON")?;
    assert_eq!(err_orq_so_apps.status_http, 403);
    assert_eq!(err_orq_so_apps.codigo, "acesso.somente_apps");

    let id_suspensa = IdentidadePeerUds::Conta {
        pessoa: "carla".to_owned(),
        uid_so: 1003,
        estado: EstadoConta::Suspensa,
        escopo_acesso: EscopoAcesso::Completo,
        papel: PapelGlobal::Usuario,
    };
    let err_orq_susp =
        validar_chamada_orq_aviso(b"{json_quebrado", &peer_carla, &id_suspensa, &redator)
            .err()
            .ok_or("conta suspensa deve falhar antes do parse JSON")?;
    assert_eq!(err_orq_susp.status_http, 403);
    assert_eq!(err_orq_susp.codigo, "uds.conta_inativa");

    // #12d: Serialização serde de `EstadoEsperaNo` coincide 1:1 com `estado_sql()`.
    let todos_estados = [
        EstadoEsperaNo::Aberta,
        EstadoEsperaNo::Retomada,
        EstadoEsperaNo::Expirada,
        EstadoEsperaNo::Cancelada,
        EstadoEsperaNo::SeguiuSemNo,
        EstadoEsperaNo::SuspensaConta,
    ];
    for est in todos_estados {
        let json = serde_json::to_string(&est)?;
        assert_eq!(json, format!("\"{}\"", est.estado_sql()));
        let volta: EstadoEsperaNo = serde_json::from_str(&json)?;
        assert_eq!(volta, est);
    }

    Ok(())
}
