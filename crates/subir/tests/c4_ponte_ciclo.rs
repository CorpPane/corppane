//! Suíte abrangente do complemento do Caderno 4 (`N4c` · v1.4):
//! `C4-14..C4-26`, `C4-32..C4-33`, `C4-35`, `C4-37`.

use std::collections::BTreeMap;
use std::net::IpAddr;

use nucleo_agenda::c6::avisos::GravidadeAviso;
use nucleo_agenda::c6::execucao::{EstadoAprovacaoScript, MotivoBloqueioSeloC6, verificar_selo_c6};
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::rotina_aprovacao::ChaveAprovacao;
use nucleo_equipe::c3::ajudante::{AcaoAjudante, ModoAppUnidade};
use nucleo_fundacao::cofre::Cofre;
use nucleo_subir::c4::ciclo_vida_e_ponte::{
    AVISO_APP_LIMITE_HORA, CARTAO_ALTURA_MAX_PX, CARTAO_ALTURA_MIN_PX, CartaoAppEntrada,
    ConfigAppManual, ContextoAutorizacaoC4, ControladorAvisosAppLru, CorpoContextoTelaPonte,
    CorpoRascunhoPonte, DESPUBLICACAO_CONFIRMACAO_TTL_S, DecisaoAutorizacaoC4, DecisaoJanelaLru,
    DecisaoPosSaude, DecisaoPostMessage, DirecaoPostMessage, ERRO_ACESSO_NIVEL3_OBRIGATORIO,
    ERRO_ACESSO_PROIBIDO, ERRO_ACESSO_TELA_SEGURA_OBRIGATORIA, ERRO_AJUDANTE_PACOTE_NAO_PERMITIDO,
    ERRO_APP_ATALHO_INVALIDO, ERRO_APP_AVISO_ASSINATURA_INVALIDA, ERRO_APP_AVISO_DESTINO_INVALIDO,
    ERRO_APP_AVISO_PAYLOAD_INVALIDO, ERRO_APP_AVISO_REPETIDO, ERRO_APP_CARTAO_CONFLITO,
    ERRO_APP_CARTAO_EXPIRADO, ERRO_APP_CARTAO_INVALIDO, ERRO_APP_CHAVE_NAO_DECLARADA,
    ERRO_APP_CHAVES_OBRIGATORIAS_FALTANTES, ERRO_APP_CONFIRMACAO_EXPIRADA,
    ERRO_APP_CONFIRMACAO_INVALIDA, ERRO_APP_CONFIRMACAO_REUTILIZADA, ERRO_APP_ESTATICO_PROIBIDO,
    ERRO_APP_ESTATICO_TAMANHO, ERRO_APP_FIXADOS_NAO_AUTORIZADO, ERRO_APP_LIMITE_ATALHOS,
    ERRO_APP_LIMITE_AVISOS, ERRO_APP_LIMITE_RASCUNHOS, ERRO_APP_LIMITE_TELA,
    ERRO_APP_MANUAL_IMUTAVEL, ERRO_APP_PONTE_INDISPONIVEL, ERRO_APP_POSTMESSAGE_INVALIDO,
    ERRO_APP_PUBLICACAO_EM_CURSO, ERRO_APP_RASCUNHO_NAO_ENCONTRADO, ERRO_APP_STAGING_PROIBIDO,
    ERRO_APP_WS_HANDSHAKE_INVALIDO, ERRO_APP_WS_LIMITE_CONEXOES, ERRO_APP_WS_QUADRO_GRANDE,
    EntradaArquivoStaging, EntradaAtalhoApp, EstadoCartaoConfirmacao, EstadoPublicacaoApp,
    EtapaExclusaoApp, JANELA_HORA_S, JANELA_MINUTO_S, LIMITE_RASCUNHOS_HORA, LIMITE_TELA_MINUTO,
    LimitadorJanelaLru, MAX_ARQUIVO_ESTATICO_BYTES, MAX_CAUDA_LOG_PUBLICACAO_BYTES,
    MaquinaPublicacaoApp, MembroAtivoApp, MensagemPostMessage, OperacaoC4, PapelAreaC4,
    RETENCAO_DADOS_DESPUBLICADO_S, RegistroAgendaC6Timer, RegistroCartoesConfirmacao,
    RequisicaoConfirmarExclusao, RequisicaoHandshakeWebSocket, RequisicaoPonteNucleo,
    ResultadoSondaSaude, RotaPonteValidada, SegredoZeroizado, SuperficieIframe, TipoAtalhoApp,
    TipoAtorC4, WS_CODIGO_FECHAMENTO_REVOGADO, WS_MAX_QUADRO_BYTES, assinar_aviso_app,
    avaliar_autorizacao_c4, calcular_prefixados_iniciais, cifrar_chave_app, confirmar_exclusao_app,
    consumir_rascunho_ponte, contexto_tela_ativo, criar_rascunho_ponte, escopo_cofre_app,
    listar_metadados_chaves_app, mascarar_sufixo_chave, planejar_sincronizacao_timers_app,
    preparar_exclusao_app, preparar_parar_app, projetar_tarefas_app_somente_leitura,
    recusar_mutacao_app_manual_api, reescrever_location_app_manual, registrar_contexto_tela,
    validar_app_manual, validar_arquivo_pasta_estatica, validar_atalho_app, validar_cartao_app,
    validar_fixados_pessoa, validar_handshake_websocket, validar_nome_chave_app,
    validar_post_message, validar_requisicao_ponte, validar_tamanho_quadro_websocket,
    validar_url_abertura_rascunho,
};
use nucleo_subir::c4::dominios_e_proxy::{
    ConfiguracaoDominiosHospedagem, SANDBOX_IFRAME_CARTAO, TipoHostIsolado,
    validar_dominios_hospedagem,
};
use nucleo_subir::c4::manifesto_e_acesso::{
    AcessoPadraoApp, AreaIdentidade, ChaveDeclaradaApp, ContaAcessoApp, DadosIdentidadeApp,
    EscopoAcesso, EscopoAparelho, EstadoConta, ManifestoApp, PapelAreaIdentidade, PapelBaseApp,
    PapelConta, PoliticaAppAcesso, TarefaPeriodicaApp, TemaNucleo, parsear_e_validar_manifesto_app,
    verificar_identidade_assinada,
};
use nucleo_subir::c4::mcp_e_range::{
    CSP_PREVIA_ISOLADA, ContextoEsperadoProvaHumana, ControladorStreamsRange, DecisaoParseRange,
    DefinicaoFerramentaMcp, ERRO_APP_LIMITE_MCP_CONVERSA, ERRO_APP_MCP_CONVERSA_NAO_LIBERADA,
    ERRO_APP_MCP_CURSOR_INVALIDO, ERRO_APP_MCP_FERRAMENTA_NAO_DECLARADA, ERRO_APP_MCP_MESMO_TURNO,
    ERRO_APP_MCP_PROVA_HUMANA_EXPIRADA, ERRO_APP_MCP_PROVA_HUMANA_INVALIDA,
    ERRO_APP_MCP_PROVA_HUMANA_REPLAY, ERRO_MIGRACAO_INTEGRIDADE_FALHOU,
    ERRO_MIGRACAO_PLANO_INVALIDO, ERRO_PREVIA_BILHETE_INVALIDO, ERRO_PREVIA_COLISAO_ROTULO,
    ERRO_PREVIA_ESTADO_GRANDE, ERRO_PREVIA_INDISPONIVEL, ERRO_PREVIA_NAO_ENCONTRADA,
    ERRO_RANGE_LIMITE_STREAMS, ERRO_RANGE_NAO_SATISFAZIVEL, ERRO_RANGE_RLIMIT_INSUFICIENTE,
    EntradaBancoAppMigracao, EntradaMensagemHumana, EntradaPublicadoMigracao,
    GerenciadorVinculosMcp, MODO_DB_COMPARTILHADO_AREA_OCTAL, MODO_DB_PRIVADO_OCTAL,
    MODO_STAGING_MIGRACAO_OCTAL, MetadadosArquivoFstat, MetodoExtracaoSqlite,
    OrigemEntradaMensagem, PREVIA_BILHETE_TTL_MAX_S, PREVIA_BILHETE_TTL_MIN_S,
    PREVIA_BILHETE_TTL_PADRAO_S, PREVIA_ESTADO_MAX_BYTES, PREVIA_OCIOSIDADE_MAX_S,
    PREVIA_ROTULO_TOTAL_LEN, PREVIA_TTL_MAX_S, PayloadMcpContexto, PlanoMigracaoC4,
    RANGE_MAX_STREAMS_GLOBAIS, RANGE_MAX_STREAMS_SESSAO_OU_IP, RelatorioValidacaoBancoMigrado,
    RequisicaoRangeMidia, SolicitacaoVinculoMcp, TipoAtorMensagem, UltimaMensagemHumana,
    VerificadorProvaHumanaLru, avaliar_elegibilidade_ultima_mensagem_humana,
    avaliar_requisicao_range, avaliar_rota_previa_isolada, caminho_previa_confinado_valido,
    consumir_bilhete_previa_isolada, derivar_rotulo_previa_isolada, eh_etag_forte_valida,
    emitir_bilhete_previa_isolada, emitir_cabecalho_mcp_contexto, emitir_prova_humana,
    gerar_etag_forte, parsear_cursor_global, parsear_range_bytes, revogar_sessao_previa_isolada,
    validar_plano_migracao_c4, validar_regra_turno_diferente,
    validar_relatorio_pos_migracao_sqlite, validar_rlimit_nofile_streams,
    validar_rotulo_previa_sem_colisao, validar_sessao_previa_isolada,
    verificar_cabecalho_mcp_contexto, verificar_idempotencia_migracao,
};
use nucleo_subir::c4::publicados::{
    ConfigHashPublicado, EstadoAprovacaoPublicado, ModoPublicado, VisibilidadePublicado,
    calcular_config_hash_sha256, exposicao_externa_autorizada,
};
use nucleo_subir::c4::{
    ERRO_ACESSO_SOMENTE_APPS, ERRO_APP_LIMITE_TAREFAS, ERRO_APP_MANIFESTO_INVALIDO,
    ERRO_APP_WEBSOCKET_DESABILITADO, ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
    ERRO_HOSPEDAGEM_COLISAO_SLUG_OU_PORTA, ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA,
    ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA, ErroC4, sha256_hex,
};
use sha2::{Digest, Sha256};

type Res = Result<(), Box<dyn std::error::Error>>;

const SEGREDO_APP_A: &[u8] = b"segredo-hmac-app-painel-vendas-32b!!";
const SEGREDO_APP_B: &[u8] = b"segredo-hmac-outro-app-32-bytes-ok!!";
const DESAFIO_N3_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const AGORA: i64 = 1_764_500_000;

fn esperar_erro<T: std::fmt::Debug>(
    res: Result<T, ErroC4>,
) -> Result<ErroC4, Box<dyn std::error::Error>> {
    match res {
        Ok(v) => Err(format!("esperava Err(ErroC4), recebeu Ok({v:?})").into()),
        Err(e) => Ok(e),
    }
}

fn manifesto_valido() -> Result<ManifestoApp, Box<dyn std::error::Error>> {
    let val = serde_json::json!({
        "versao_manifesto": 1,
        "nome": "painel-vendas",
        "titulo": "Painel de Vendas",
        "descricao": "Gestão operacional",
        "visibilidade_areas": "area_origem",
        "suporta_areas": true,
        "acesso_padrao": "area",
        "papeis": ["administrador", "operador", "leitura"],
        "transporte": { "tipo": "tcp_loopback", "porta": 18080 },
        "comandos": { "preparar": ["npm", "ci"], "iniciar": ["node", "server.mjs"] },
        "saude": { "caminho": "/saude", "timeout_inicial_s": 30, "intervalo_s": 15 },
        "websocket": true,
        "palco_permitido": true,
        "cartoes_prefixos": ["/cartoes/"],
        "cookies_proprios": ["aba_local"],
        "pacotes_sistema": ["sqlite3"],
        "chaves": [
            { "nome": "STRIPE_KEY", "obrigatoria": true, "descricao": "Chave de cobrança" },
            { "nome": "WEBHOOK_OPT", "obrigatoria": false, "descricao": "Opcional" }
        ],
        "recursos": { "memoria_max_mb": 512, "cpu_quota_pct": 80, "tarefas_max": 128 },
        "tarefas_periodicas": [
            {
                "id": "sync_diario",
                "titulo": "Sincronização diária",
                "cron": "0 3 * * *",
                "comando": ["node", "sync.mjs"],
                "timeout_min": 15,
                "recuperar_perdida": true
            }
        ],
        "mcp": {
            "habilitado": true,
            "caminho": "/mcp",
            "instrucoes_rel": "agente/INSTRUCOES.md"
        }
    });
    let bytes = serde_json::to_vec(&val)?;
    Ok(parsear_e_validar_manifesto_app(&bytes)?)
}

fn dominios_base() -> Result<
    nucleo_subir::c4::dominios_e_proxy::DominiosHospedagemValidados,
    Box<dyn std::error::Error>,
> {
    Ok(validar_dominios_hospedagem(
        &ConfiguracaoDominiosHospedagem {
            dominio_portal: "portal.exemplo.invalid".to_owned(),
            dominio_apps: "apps.exemplo-apps.invalid".to_owned(),
            dominio_publicados: Some("pub.exemplo-pub.invalid".to_owned()),
        },
        &[],
    )?)
}

fn verificar_chaves_snake_case(
    valor: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    match valor {
        serde_json::Value::Object(mapa) => {
            for (k, v) in mapa {
                if k.chars().any(char::is_uppercase) {
                    return Err(format!("Chave JSON fora de snake_case: \"{k}\"").into());
                }
                verificar_chaves_snake_case(v)?;
            }
        }
        serde_json::Value::Array(itens) => {
            for item in itens {
                verificar_chaves_snake_case(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

// ── 1. C4-14: WebSocket autenticado de app ──────────────────────────────────────────────────

#[test]
fn c4_14_websocket_handshake_valido_injeta_hmac_e_limpa_cabecalhos() -> Res {
    let req = RequisicaoHandshakeWebSocket {
        app_slug: "painel-vendas".to_owned(),
        websocket_habilitado: true,
        origem_esperada_app: "https://painel-vendas.apps.exemplo-apps.invalid".to_owned(),
        origin: Some("https://painel-vendas.apps.exemplo-apps.invalid".to_owned()),
        cabecalho_upgrade: Some("websocket".to_owned()),
        cabecalho_connection: Some("keep-alive, Upgrade".to_owned()),
        sec_websocket_key: Some("dGhlIHNhbXBsZSBub25jZQ==".to_owned()),
        sec_websocket_version: Some("13".to_owned()),
        query: Some("canal=pedidos".to_owned()),
        sessao_app_valida: true,
        inscrito_derrubar_antes_bd: true,
        conta: ContaAcessoApp {
            estado: EstadoConta::Ativa,
            papel: PapelConta::Usuario,
            escopo_acesso: EscopoAcesso::Completo,
        },
        politica: PoliticaAppAcesso {
            papeis: vec!["administrador".into(), "operador".into(), "leitura".into()],
            acesso_padrao: AcessoPadraoApp::Area,
            pessoa_tem_acesso_ativo_area: true,
        },
        acesso_base: Some(PapelBaseApp::Operador),
        papel_custom: None,
        dados_identidade: DadosIdentidadeApp {
            app: "painel-vendas".to_owned(),
            pessoa: "ana@exemplo.invalid".to_owned(),
            nome: "Ana".to_owned(),
            papel: PapelConta::Usuario,
            papel_app: "leitura".to_owned(),
            usuario_so: Some("ana".to_owned()),
            areas: Some(vec![AreaIdentidade {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                papel_area: PapelAreaIdentidade::Operador,
            }]),
            sessao_ref: "0123456789abcdef".to_owned(),
        },
        tema: TemaNucleo::Escuro,
        ip_cliente: "203.0.113.10".to_owned(),
        cabecalhos_cliente: vec![
            (
                "Cookie".to_owned(),
                "__Host-motor_web=segredo; __Host-app_painel-vendas=sid; aba_local=1; invasor=x"
                    .to_owned(),
            ),
            ("Authorization".to_owned(), "Bearer tok_secreto".to_owned()),
            ("DPoP".to_owned(), "jwt_dpop".to_owned()),
            ("X-Nucleo-Identidade".to_owned(), "forjado.sig".to_owned()),
            ("x-nucleo-mcp-contexto".to_owned(), "forjado".to_owned()),
            ("Accept-Language".to_owned(), "pt-BR".to_owned()),
        ],
        cookies_proprios: vec!["aba_local".to_owned()],
        conexoes_ativas_pessoa_app: 0,
        conexoes_ativas_app: 2,
        limite_conexoes_pessoa_app: None,
        limite_conexoes_app: None,
    };

    let aprovado = validar_handshake_websocket(
        &req,
        SEGREDO_APP_A,
        AGORA,
        "web:sessao_hash_1",
        Some("trabalho"),
    )?;

    assert_eq!(aprovado.papel_app_efetivo, "operador");
    assert_eq!(
        aprovado.limites.codigo_fechamento_revogacao,
        WS_CODIGO_FECHAMENTO_REVOGADO
    );
    assert_eq!(aprovado.limites.max_quadro_bytes, WS_MAX_QUADRO_BYTES);
    assert!(
        aprovado
            .canais_derrubar
            .iter()
            .any(|c| c == "app:painel-vendas")
    );
    assert!(
        aprovado
            .canais_derrubar
            .iter()
            .any(|c| c == "area:trabalho:pessoa:ana@exemplo.invalid")
    );

    // Debug nunca expõe assinatura em claro.
    let dbg = format!("{aprovado:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(aprovado.identidade_assinada.expor()));

    // Nenhum cabeçalho proibido vazou; x-nucleo-identidade é válido com papel_app = operador.
    let mut id_header: Option<&str> = None;
    for (k, v) in &aprovado.cabecalhos_upstream {
        let lower = k.to_ascii_lowercase();
        assert_ne!(lower, "authorization");
        assert_ne!(lower, "dpop");
        assert_ne!(lower, "x-nucleo-mcp-contexto");
        if lower == "cookie" {
            assert_eq!(v, "aba_local=1");
        }
        if lower == "x-nucleo-identidade" {
            id_header = Some(v.as_str());
        }
    }
    let id_val = id_header.ok_or("x-nucleo-identidade ausente")?;
    let verif = verificar_identidade_assinada(id_val, "painel-vendas", SEGREDO_APP_A, AGORA)?;
    assert_eq!(verif.papel_app, "operador");
    assert_eq!(verif.pessoa, "ana@exemplo.invalid");

    // Limite de quadro WebSocket (`<= 1 MiB`).
    validar_tamanho_quadro_websocket(WS_MAX_QUADRO_BYTES)?;
    let err_q = esperar_erro(validar_tamanho_quadro_websocket(WS_MAX_QUADRO_BYTES + 1))?;
    assert_eq!(err_q.status, 413);
    assert_eq!(err_q.codigo, ERRO_APP_WS_QUADRO_GRANDE);

    Ok(())
}

#[test]
fn c4_14_websocket_bloqueios_origin_so_apps_query_e_limites() -> Res {
    let mut base = RequisicaoHandshakeWebSocket {
        app_slug: "painel-vendas".to_owned(),
        websocket_habilitado: true,
        origem_esperada_app: "https://painel-vendas.apps.exemplo-apps.invalid".to_owned(),
        origin: Some("https://painel-vendas.apps.exemplo-apps.invalid".to_owned()),
        cabecalho_upgrade: Some("websocket".to_owned()),
        cabecalho_connection: Some("Upgrade".to_owned()),
        sec_websocket_key: Some("dGhlIHNhbXBsZSBub25jZQ==".to_owned()),
        sec_websocket_version: Some("13".to_owned()),
        query: None,
        sessao_app_valida: true,
        inscrito_derrubar_antes_bd: true,
        conta: ContaAcessoApp {
            estado: EstadoConta::Ativa,
            papel: PapelConta::Usuario,
            escopo_acesso: EscopoAcesso::SoApps,
        },
        politica: PoliticaAppAcesso {
            papeis: vec!["administrador".into(), "leitura".into()],
            acesso_padrao: AcessoPadraoApp::TodosCompletos,
            pessoa_tem_acesso_ativo_area: true,
        },
        acesso_base: None,
        papel_custom: None,
        dados_identidade: DadosIdentidadeApp {
            app: "painel-vendas".to_owned(),
            pessoa: "ext@exemplo.invalid".to_owned(),
            nome: "Ext".to_owned(),
            papel: PapelConta::Usuario,
            papel_app: "leitura".to_owned(),
            usuario_so: None,
            areas: Some(vec![]),
            sessao_ref: "fedcba9876543210".to_owned(),
        },
        tema: TemaNucleo::Claro,
        ip_cliente: "198.51.100.5".to_owned(),
        cabecalhos_cliente: vec![],
        cookies_proprios: vec![],
        conexoes_ativas_pessoa_app: 0,
        conexoes_ativas_app: 0,
        limite_conexoes_pessoa_app: Some(2),
        limite_conexoes_app: Some(10),
    };

    // so_apps sem concessão explícita -> 403 acesso.somente_apps
    let err_so = esperar_erro(validar_handshake_websocket(
        &base,
        SEGREDO_APP_A,
        AGORA,
        "web:h1",
        None,
    ))?;
    assert_eq!(err_so.status, 403);
    assert_eq!(err_so.codigo, ERRO_ACESSO_SOMENTE_APPS);

    // Concedendo acesso explícito ao so_apps -> aprova.
    base.acesso_base = Some(PapelBaseApp::Leitura);
    assert!(validar_handshake_websocket(&base, SEGREDO_APP_A, AGORA, "web:h1", None).is_ok());

    // Origin de app irmão -> 403.
    let mut irmao = base.clone();
    irmao.origin = Some("https://outro.apps.exemplo-apps.invalid".to_owned());
    let err_orig = esperar_erro(validar_handshake_websocket(
        &irmao,
        SEGREDO_APP_A,
        AGORA,
        "web:h1",
        None,
    ))?;
    assert_eq!(err_orig.status, 403);
    assert_eq!(err_orig.codigo, ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA);

    // WebSocket desabilitado -> 403 app.websocket_desabilitado.
    let mut desab = base.clone();
    desab.websocket_habilitado = false;
    let err_ws = esperar_erro(validar_handshake_websocket(
        &desab,
        SEGREDO_APP_A,
        AGORA,
        "web:h1",
        None,
    ))?;
    assert_eq!(err_ws.status, 403);
    assert_eq!(err_ws.codigo, ERRO_APP_WEBSOCKET_DESABILITADO);

    // Query com token -> 401.
    let mut q_tok = base.clone();
    q_tok.query = Some("token=segredo".to_owned());
    let err_q = esperar_erro(validar_handshake_websocket(
        &q_tok,
        SEGREDO_APP_A,
        AGORA,
        "web:h1",
        None,
    ))?;
    assert_eq!(err_q.status, 401);

    // Sem inscrição prévia no barramento derrubar -> erro.
    let mut sem_ins = base.clone();
    sem_ins.inscrito_derrubar_antes_bd = false;
    assert!(validar_handshake_websocket(&sem_ins, SEGREDO_APP_A, AGORA, "web:h1", None).is_err());

    // Limite de conexões simultâneas -> 429.
    let mut lotado = base;
    lotado.conexoes_ativas_pessoa_app = 2;
    let err_lim = esperar_erro(validar_handshake_websocket(
        &lotado,
        SEGREDO_APP_A,
        AGORA,
        "web:h1",
        None,
    ))?;
    assert_eq!(err_lim.status, 429);
    assert_eq!(err_lim.codigo, ERRO_APP_WS_LIMITE_CONEXOES);

    Ok(())
}

// ── 2. C4-15: Publicação atômica, saúde e rollback automático ───────────────────────────────

#[test]
fn c4_15_publicacao_atomica_staging_saude_e_rollback_automatico() -> Res {
    let manifesto = manifesto_valido()?;
    let allowlist = vec!["sqlite3".to_owned(), "ca-certificates".to_owned()];
    let chaves_ok = vec!["STRIPE_KEY".to_owned()];

    // Concorrência bloqueada -> 409.
    let err_conc = esperar_erro(MaquinaPublicacaoApp::iniciar(
        "painel-vendas",
        &manifesto,
        2,
        Some(1),
        true,
        &chaves_ok,
        &allowlist,
        "op-pub-2",
        Some("op-pkg-2"),
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    ))?;
    assert_eq!(err_conc.status, 409);
    assert_eq!(err_conc.codigo, ERRO_APP_PUBLICACAO_EM_CURSO);

    // Chave obrigatória faltante -> 422 listando apenas nomes.
    let err_ch = esperar_erro(MaquinaPublicacaoApp::iniciar(
        "painel-vendas",
        &manifesto,
        2,
        Some(1),
        false,
        &[],
        &allowlist,
        "op-pub-2",
        Some("op-pkg-2"),
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    ))?;
    assert_eq!(err_ch.status, 422);
    assert_eq!(err_ch.codigo, ERRO_APP_CHAVES_OBRIGATORIAS_FALTANTES);
    assert!(err_ch.mensagem.contains("STRIPE_KEY"));

    // Pacote fora da allowlist -> 403 ajudante.pacote_nao_permitido.
    let err_pkg = esperar_erro(MaquinaPublicacaoApp::iniciar(
        "painel-vendas",
        &manifesto,
        2,
        Some(1),
        false,
        &chaves_ok,
        &["ca-certificates".to_owned()],
        "op-pub-2",
        Some("op-pkg-2"),
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    ))?;
    assert_eq!(err_pkg.status, 403);
    assert_eq!(err_pkg.codigo, ERRO_AJUDANTE_PACOTE_NAO_PERMITIDO);

    // Fluxo feliz v4 mantendo últimas 3 versões (`[4, 3, 2]`, removendo `[1]`).
    let mut maq = MaquinaPublicacaoApp::iniciar(
        "painel-vendas",
        &manifesto,
        4,
        Some(3),
        false,
        &chaves_ok,
        &allowlist,
        "op-pub-4",
        Some("op-pkg-4"),
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    )?;
    assert_eq!(maq.estado, EstadoPublicacaoApp::Preparando);
    assert_eq!(maq.estado.estado_sql(), "publicando");
    assert!(matches!(
        maq.pedido_publicar.acao,
        AcaoAjudante::AppUnidadeGerir {
            modo: ModoAppUnidade::Publicar,
            ..
        }
    ));

    // Staging exclui `.git` e `.env`/`.secrets` e recusa symlink escapando.
    let filtrados = maq.validar_plano_staging(&[
        EntradaArquivoStaging {
            caminho_rel: "server.mjs".to_owned(),
            eh_symlink: false,
            symlink_escapa_pasta: false,
        },
        EntradaArquivoStaging {
            caminho_rel: ".git/config".to_owned(),
            eh_symlink: false,
            symlink_escapa_pasta: false,
        },
        EntradaArquivoStaging {
            caminho_rel: ".env".to_owned(),
            eh_symlink: false,
            symlink_escapa_pasta: false,
        },
    ])?;
    assert_eq!(filtrados, vec!["server.mjs".to_owned()]);

    let err_sym = esperar_erro(maq.validar_plano_staging(&[EntradaArquivoStaging {
        caminho_rel: "fuga".to_owned(),
        eh_symlink: true,
        symlink_escapa_pasta: true,
    }]))?;
    assert_eq!(err_sym.status, 403);
    assert_eq!(err_sym.codigo, ERRO_APP_STAGING_PROIBIDO);

    maq.iniciar_verificacao_saude()?;
    assert_eq!(maq.estado, EstadoPublicacaoApp::VerificandoSaude);

    let redator = RedatorSegredos::novo().com_segredo("STRIPE_KEY", "sk_live_segredo_super_12345");
    let dec_ok = maq.registrar_sonda_saude(
        &ResultadoSondaSaude {
            http_status: Some(200),
            latencia_ms: 420,
            timeout_atingido: false,
            processo_caiu: false,
            cauda_log_bruta: String::new(),
        },
        &redator,
        "op-rb-4",
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    )?;
    assert_eq!(dec_ok, DecisaoPosSaude::ProntoAlternar);
    assert_eq!(maq.estado, EstadoPublicacaoApp::Alternando);

    let ok_res = maq.concluir_publicacao(&[1, 2, 3])?;
    assert_eq!(maq.estado, EstadoPublicacaoApp::Publicado);
    assert_eq!(maq.estado.estado_sql(), "ok");
    assert_eq!(ok_res.versoes_mantidas, vec![4, 3, 2]);
    assert_eq!(ok_res.versoes_remover, vec![1]);

    // Rollback automático em timeout de `/saude` com log contendo segredo + UTF-8 multibyte > 16 KiB.
    let mut maq_rb = MaquinaPublicacaoApp::iniciar(
        "painel-vendas",
        &manifesto,
        5,
        Some(4),
        false,
        &chaves_ok,
        &allowlist,
        "op-pub-5",
        Some("op-pkg-5"),
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    )?;
    maq_rb.iniciar_verificacao_saude()?;
    let log_grande = format!(
        "erro com sk_live_segredo_super_12345 e {}",
        "áéíóú🚀".repeat(4_000)
    );
    let dec_rb = maq_rb.registrar_sonda_saude(
        &ResultadoSondaSaude {
            http_status: None,
            latencia_ms: 35_000,
            timeout_atingido: true,
            processo_caiu: false,
            cauda_log_bruta: log_grande,
        },
        &redator,
        "op-rb-5",
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    )?;
    assert_eq!(maq_rb.estado, EstadoPublicacaoApp::Revertido);
    assert_eq!(maq_rb.estado.estado_sql(), "rollback");
    assert!(maq_rb.cauda_log_sanitizada.len() <= MAX_CAUDA_LOG_PUBLICACAO_BYTES);
    assert!(
        !maq_rb
            .cauda_log_sanitizada
            .contains("sk_live_segredo_super_12345")
    );
    match dec_rb {
        DecisaoPosSaude::Revertido {
            versao_restaurada,
            pedido_ajudante_rollback,
        } => {
            assert_eq!(versao_restaurada, 4);
            assert!(matches!(
                pedido_ajudante_rollback.acao,
                AcaoAjudante::AppUnidadeGerir {
                    modo: ModoAppUnidade::Reiniciar,
                    ..
                }
            ));
        }
        outro => return Err(format!("esperava Revertido, recebeu {outro:?}").into()),
    }

    // 1ª publicação falhando (sem versão anterior) -> estado `Erro`.
    let mut maq_v1 = MaquinaPublicacaoApp::iniciar(
        "painel-vendas",
        &manifesto,
        1,
        None,
        false,
        &chaves_ok,
        &allowlist,
        "op-pub-1",
        Some("op-pkg-1"),
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    )?;
    maq_v1.iniciar_verificacao_saude()?;
    let dec_err = maq_v1.registrar_sonda_saude(
        &ResultadoSondaSaude {
            http_status: Some(500),
            latencia_ms: 100,
            timeout_atingido: false,
            processo_caiu: false,
            cauda_log_bruta: "falha inicial".to_owned(),
        },
        &redator,
        "op-rb-1",
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    )?;
    assert_eq!(dec_err, DecisaoPosSaude::ErroPrimeiroDeploy);
    assert_eq!(maq_v1.estado, EstadoPublicacaoApp::Erro);
    assert_eq!(maq_v1.estado.estado_sql(), "erro");

    Ok(())
}

// ── 3. C4-16: Despublicação segura (`parar`) e exclusão em 2 passos ─────────────────────────

#[test]
fn c4_16_parar_e_exclusao_dois_passos_com_trava_n3_expiracao_e_anti_replay() -> Res {
    // Parar preserva código, dados e chaves.
    let plano_parar = preparar_parar_app(
        "painel-vendas",
        &["sync_diario".to_owned()],
        "op-parar-1",
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
        true,
    )?;
    assert!(plano_parar.preserva_codigo_area);
    assert!(plano_parar.preserva_pasta_dados);
    assert!(plano_parar.preserva_chaves_cofre);
    assert!(matches!(
        plano_parar.pedido_ajudante.acao,
        AcaoAjudante::AppUnidadeGerir {
            modo: ModoAppUnidade::Parar,
            ..
        }
    ));

    // Passo 1 destrutivo (`apagar_dados = true`).
    let mut emit = preparar_exclusao_app(
        "painel-vendas",
        "admin@exemplo.invalid",
        true,
        2,
        true,
        AGORA,
    )?;
    let dbg = format!("{emit:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(emit.codigo_claro.expor()));
    assert_eq!(
        emit.registro.codigo_hash_sha256,
        sha256_hex(emit.codigo_claro.expor().as_bytes())
    );

    // Sem `confirmar_apagar_dados: true` em exclusão destrutiva -> 422.
    let err_destr = esperar_erro(confirmar_exclusao_app(
        &mut emit.registro,
        "painel-vendas",
        "admin@exemplo.invalid",
        &RequisicaoConfirmarExclusao {
            confirmacao_codigo: emit.codigo_claro.expor().to_owned(),
            confirmar_slug: "painel-vendas".to_owned(),
            apagar_dados: true,
            confirmar_apagar_dados: false,
            nivel3_validado: true,
            desafio_n3_hash: DESAFIO_N3_HASH.to_owned(),
        },
        "op-del-1",
        AGORA + 10,
    ))?;
    assert_eq!(err_destr.status, 422);

    // Código errado -> 400.
    let err_cod = esperar_erro(confirmar_exclusao_app(
        &mut emit.registro,
        "painel-vendas",
        "admin@exemplo.invalid",
        &RequisicaoConfirmarExclusao {
            confirmacao_codigo: "00000000000000000000000000000000".to_owned(),
            confirmar_slug: "painel-vendas".to_owned(),
            apagar_dados: true,
            confirmar_apagar_dados: true,
            nivel3_validado: true,
            desafio_n3_hash: DESAFIO_N3_HASH.to_owned(),
        },
        "op-del-1",
        AGORA + 10,
    ))?;
    assert_eq!(err_cod.status, 400);
    assert_eq!(err_cod.codigo, ERRO_APP_CONFIRMACAO_INVALIDA);

    // Sem Nível 3 -> 403.
    let err_n3 = esperar_erro(confirmar_exclusao_app(
        &mut emit.registro,
        "painel-vendas",
        "admin@exemplo.invalid",
        &RequisicaoConfirmarExclusao {
            confirmacao_codigo: emit.codigo_claro.expor().to_owned(),
            confirmar_slug: "painel-vendas".to_owned(),
            apagar_dados: true,
            confirmar_apagar_dados: true,
            nivel3_validado: false,
            desafio_n3_hash: DESAFIO_N3_HASH.to_owned(),
        },
        "op-del-1",
        AGORA + 10,
    ))?;
    assert_eq!(err_n3.status, 403);
    assert_eq!(err_n3.codigo, ERRO_ACESSO_NIVEL3_OBRIGATORIO);

    // Recuo de relógio (`agora < criado_em`) -> 410 fail-closed!
    let err_recuo = esperar_erro(confirmar_exclusao_app(
        &mut emit.registro,
        "painel-vendas",
        "admin@exemplo.invalid",
        &RequisicaoConfirmarExclusao {
            confirmacao_codigo: emit.codigo_claro.expor().to_owned(),
            confirmar_slug: "painel-vendas".to_owned(),
            apagar_dados: true,
            confirmar_apagar_dados: true,
            nivel3_validado: true,
            desafio_n3_hash: DESAFIO_N3_HASH.to_owned(),
        },
        "op-del-1",
        AGORA - 1,
    ))?;
    assert_eq!(err_recuo.status, 410);
    assert_eq!(err_recuo.codigo, ERRO_APP_CONFIRMACAO_EXPIRADA);

    // Expirado (`> 900 s`) -> 410.
    let err_exp = esperar_erro(confirmar_exclusao_app(
        &mut emit.registro,
        "painel-vendas",
        "admin@exemplo.invalid",
        &RequisicaoConfirmarExclusao {
            confirmacao_codigo: emit.codigo_claro.expor().to_owned(),
            confirmar_slug: "painel-vendas".to_owned(),
            apagar_dados: true,
            confirmar_apagar_dados: true,
            nivel3_validado: true,
            desafio_n3_hash: DESAFIO_N3_HASH.to_owned(),
        },
        "op-del-1",
        AGORA + DESPUBLICACAO_CONFIRMACAO_TTL_S,
    ))?;
    assert_eq!(err_exp.status, 410);

    // Confirmação válida -> desativa rotas + serviço + timers antes de remover dados; código preservado.
    let req_ok = RequisicaoConfirmarExclusao {
        confirmacao_codigo: emit.codigo_claro.expor().to_owned(),
        confirmar_slug: "painel-vendas".to_owned(),
        apagar_dados: true,
        confirmar_apagar_dados: true,
        nivel3_validado: true,
        desafio_n3_hash: DESAFIO_N3_HASH.to_owned(),
    };
    let plano_del = confirmar_exclusao_app(
        &mut emit.registro,
        "painel-vendas",
        "admin@exemplo.invalid",
        &req_ok,
        "op-del-1",
        AGORA + 30,
    )?;
    assert_eq!(
        plano_del.ordem_etapas,
        vec![
            EtapaExclusaoApp::DesativarRotasEDerrubarSessoes,
            EtapaExclusaoApp::DesativarServicoAjudante,
            EtapaExclusaoApp::RemoverTimersCaderno6,
            EtapaExclusaoApp::ArquivarOuRemoverDadosEChaves,
        ]
    );
    assert!(plano_del.remover_dados_e_chaves);
    assert!(plano_del.dados_retidos_ate.is_none());
    assert!(plano_del.codigo_area_preservado);
    assert!(matches!(
        plano_del.pedido_ajudante.acao,
        AcaoAjudante::AppUnidadeGerir {
            modo: ModoAppUnidade::Remover,
            ..
        }
    ));

    // Reuso/replay -> 409.
    let err_rep = esperar_erro(confirmar_exclusao_app(
        &mut emit.registro,
        "painel-vendas",
        "admin@exemplo.invalid",
        &req_ok,
        "op-del-2",
        AGORA + 31,
    ))?;
    assert_eq!(err_rep.status, 409);
    assert_eq!(err_rep.codigo, ERRO_APP_CONFIRMACAO_REUTILIZADA);

    // Não-destrutivo (`apagar_dados = false`) arquiva dados por 30 dias.
    let mut emit_arq = preparar_exclusao_app(
        "painel-vendas",
        "admin@exemplo.invalid",
        false,
        1,
        true,
        AGORA,
    )?;
    let plano_arq = confirmar_exclusao_app(
        &mut emit_arq.registro,
        "painel-vendas",
        "admin@exemplo.invalid",
        &RequisicaoConfirmarExclusao {
            confirmacao_codigo: emit_arq.codigo_claro.expor().to_owned(),
            confirmar_slug: "painel-vendas".to_owned(),
            apagar_dados: false,
            confirmar_apagar_dados: false,
            nivel3_validado: true,
            desafio_n3_hash: DESAFIO_N3_HASH.to_owned(),
        },
        "op-del-arq",
        AGORA + 10,
    )?;
    assert_eq!(
        plano_arq.dados_retidos_ate,
        Some(AGORA + 10 + RETENCAO_DADOS_DESPUBLICADO_S)
    );
    assert!(!plano_arq.remover_dados_e_chaves);
    assert!(plano_arq.codigo_area_preservado);

    Ok(())
}

// ── 4. C4-17: Chaves HKDF-R13, C4-18: Timers C6, C4-19: Auxiliares ──────────────────────────

#[test]
fn c4_17_chaves_hkdf_r13_isolamento_e_zeragem() -> Res {
    validar_nome_chave_app("A")?;
    validar_nome_chave_app("STRIPE_KEY_2026")?;
    assert!(validar_nome_chave_app("NUCLEO_APP_SLUG").is_err());
    assert!(validar_nome_chave_app("minuscula").is_err());
    assert!(validar_nome_chave_app("").is_err());

    let cofre = Cofre::novo("chave-mestra-de-teste-com-mais-de-32-caracteres-12345");
    let decls = vec![ChaveDeclaradaApp {
        nome: "STRIPE_KEY".to_owned(),
        obrigatoria: true,
        descricao: "Chave API".to_owned(),
    }];

    // Sem tela segura -> 403.
    let mut val_neg = SegredoZeroizado::novo("sk_live_valor_secreto_9988".to_owned());
    let err_ts = esperar_erro(cifrar_chave_app(
        &cofre,
        "painel-vendas",
        "STRIPE_KEY",
        &mut val_neg,
        &decls,
        true,
        false,
        true,
    ))?;
    assert_eq!(err_ts.status, 403);
    assert_eq!(err_ts.codigo, ERRO_ACESSO_TELA_SEGURA_OBRIGATORIA);
    // Buffer foi zerado mesmo no caminho de erro.
    assert!(val_neg.is_empty());

    // Chave não declarada -> 400.
    let mut val_nd = SegredoZeroizado::novo("segredo_extra".to_owned());
    let err_nd = esperar_erro(cifrar_chave_app(
        &cofre,
        "painel-vendas",
        "NAO_DECLARADA",
        &mut val_nd,
        &decls,
        true,
        true,
        true,
    ))?;
    assert_eq!(err_nd.status, 400);
    assert_eq!(err_nd.codigo, ERRO_APP_CHAVE_NAO_DECLARADA);

    // Cifragem válida sob escopo `app:painel-vendas` (não abre em `app:outro`).
    let mut val_ok = SegredoZeroizado::novo("sk_live_valor_secreto_9988".to_owned());
    let cifrada = cifrar_chave_app(
        &cofre,
        "painel-vendas",
        "STRIPE_KEY",
        &mut val_ok,
        &decls,
        true,
        true,
        true,
    )?;
    assert!(val_ok.is_empty());
    assert_eq!(cifrada.escopo_hkdf, "app:painel-vendas");
    assert!(cifrada.valor_cifrado_v2.starts_with("v2:"));
    assert_eq!(cifrada.sufixo_mascarado, "****9988");
    assert!(cifrada.disparar_republicacao_se_no_ar);
    let dbg = format!("{cifrada:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(&cifrada.valor_cifrado_v2));

    let escopo_a = escopo_cofre_app("painel-vendas")?;
    let escopo_b = escopo_cofre_app("outro-app")?;
    assert_eq!(
        cofre.abrir_no_escopo(&escopo_a, &cifrada.valor_cifrado_v2),
        Some("sk_live_valor_secreto_9988".to_owned())
    );
    assert_eq!(
        cofre.abrir_no_escopo(&escopo_b, &cifrada.valor_cifrado_v2),
        None
    );

    // Mascaramento UTF-8 seguro para valores curtos e multibyte.
    assert_eq!(mascarar_sufixo_chave("curto"), "****");
    assert_eq!(
        mascarar_sufixo_chave("ação-segura-🚀🌟🔥💎"),
        "****🚀🌟🔥💎"
    );

    // Projeção pública GET nunca expõe valor claro.
    let mut conf = BTreeMap::new();
    conf.insert(
        "STRIPE_KEY".to_owned(),
        (cifrada.sufixo_mascarado.clone(), AGORA),
    );
    let lista = listar_metadados_chaves_app(&decls, &conf);
    let json_get = serde_json::to_string(&lista)?;
    assert!(!json_get.contains("sk_live_valor_secreto_9988"));
    assert!(json_get.contains("****9988"));

    Ok(())
}

#[test]
fn c4_18_timers_periodicos_limite_10_intervalo_e_delegacao_c6() -> Res {
    let mut tarefas = Vec::new();
    for i in 0..10 {
        tarefas.push(TarefaPeriodicaApp {
            id: format!("job_{i}"),
            titulo: format!("Tarefa {i}"),
            cron: None,
            intervalo_min: Some(15),
            comando: vec!["node".to_owned(), "job.mjs".to_owned()],
            timeout_min: 60,
            recuperar_perdida: i == 0,
        });
    }

    let chave_aprov = ChaveAprovacao::de_bytes([0x5au8; 32]);
    let plano = planejar_sincronizacao_timers_app(
        "painel-vendas",
        "admin@exemplo.invalid",
        Some("trabalho"),
        &["app:painel-vendas:STRIPE_KEY".to_owned()],
        &tarefas,
        &["job_0".to_owned(), "antigo_obsoleto".to_owned()],
        DESAFIO_N3_HASH,
        &chave_aprov,
    )?;
    assert!(!plano.gera_systemd_timer);
    assert_eq!(plano.criar_ou_atualizar.len(), 10);
    assert_eq!(plano.remover_ids, vec!["antigo_obsoleto".to_owned()]);
    assert_eq!(plano.criar_ou_atualizar[0].tipo_agenda, "app_timer");
    assert_eq!(
        plano.criar_ou_atualizar[0].politica_misfire,
        "executar_uma_vez"
    );
    assert_eq!(plano.criar_ou_atualizar[1].politica_misfire, "pular");

    // Verificação direta com `nucleo_agenda::c6::execucao::verificar_selo_c6` (Achado #2).
    for timer in &plano.criar_ou_atualizar {
        let hash_verif = verificar_selo_c6(
            &chave_aprov,
            &timer.entrada_script_c6,
            Some(&timer.aprov_selo_hmac),
            Some(&timer.desafio_n3_hash),
            EstadoAprovacaoScript::Aprovado,
        )?;
        assert_eq!(hash_verif, timer.hash_exec_sha256);
    }

    // Adulterar args ou pessoa quebra o selo em `verificar_selo_c6` com `exit 126`.
    let mut entrada_adulterada = plano.criar_ou_atualizar[0].entrada_script_c6.clone();
    entrada_adulterada.args.push("--extra".to_owned());
    let err_selo = verificar_selo_c6(
        &chave_aprov,
        &entrada_adulterada,
        Some(&plano.criar_ou_atualizar[0].aprov_selo_hmac),
        Some(&plano.criar_ou_atualizar[0].desafio_n3_hash),
        EstadoAprovacaoScript::Aprovado,
    );
    assert!(err_selo.is_err());
    if let Err(e) = err_selo {
        assert_eq!(e.motivo, MotivoBloqueioSeloC6::SeloDivergente);
        assert_eq!(e.codigo_saida, 126);
    }

    // 11ª tarefa -> 422 app.limite_tarefas.
    tarefas.push(TarefaPeriodicaApp {
        id: "job_10".to_owned(),
        titulo: "Excesso".to_owned(),
        cron: None,
        intervalo_min: Some(5),
        comando: vec!["node".to_owned(), "job.mjs".to_owned()],
        timeout_min: 10,
        recuperar_perdida: false,
    });
    let err_11 = esperar_erro(planejar_sincronizacao_timers_app(
        "painel-vendas",
        "admin@exemplo.invalid",
        Some("trabalho"),
        &[],
        &tarefas,
        &[],
        DESAFIO_N3_HASH,
        &chave_aprov,
    ))?;
    assert_eq!(err_11.status, 422);
    assert_eq!(err_11.codigo, ERRO_APP_LIMITE_TAREFAS);

    // timeout_min = 61 -> 422 app.limite_tarefas.
    let err_to = esperar_erro(planejar_sincronizacao_timers_app(
        "painel-vendas",
        "admin@exemplo.invalid",
        Some("trabalho"),
        &[],
        &[TarefaPeriodicaApp {
            id: "job_lento".to_owned(),
            titulo: "Lento".to_owned(),
            cron: Some("0 * * * *".to_owned()),
            intervalo_min: None,
            comando: vec!["node".to_owned(), "job.mjs".to_owned()],
            timeout_min: 61,
            recuperar_perdida: false,
        }],
        &[],
        DESAFIO_N3_HASH,
        &chave_aprov,
    ))?;
    assert_eq!(err_to.status, 422);
    assert_eq!(err_to.codigo, ERRO_APP_LIMITE_TAREFAS);

    // Projeção somente leitura filtra apenas `app_timer` do slug pedido.
    let proj = projetar_tarefas_app_somente_leitura(
        "painel-vendas",
        &[
            RegistroAgendaC6Timer {
                id: "job_0".to_owned(),
                app_slug: "painel-vendas".to_owned(),
                tipo_agenda: "app_timer".to_owned(),
                titulo: "Tarefa 0".to_owned(),
                ligada: true,
                teto_min: 30,
                ultima_execucao_em: Some(AGORA - 60),
                ultimo_estado: Some("ok".to_owned()),
            },
            RegistroAgendaC6Timer {
                id: "outro".to_owned(),
                app_slug: "outro-app".to_owned(),
                tipo_agenda: "app_timer".to_owned(),
                titulo: "Outro".to_owned(),
                ligada: true,
                teto_min: 30,
                ultima_execucao_em: None,
                ultimo_estado: None,
            },
        ],
    );
    assert_eq!(proj.len(), 1);
    assert_eq!(proj[0].id, "job_0");

    Ok(())
}

#[test]
fn c4_19_atalhos_r12_app_manual_pasta_estatica_e_fixados() -> Res {
    let doms = dominios_base()?;
    let ip_pub: IpAddr = "93.184.216.34".parse()?;
    let ip_v4_mapped: IpAddr = "::ffff:127.0.0.1".parse()?;

    // Atalho externo HTTPS válido + update no 100º item passa; 101º novo falha (`422`).
    let valido = validar_atalho_app(
        &EntradaAtalhoApp {
            nome: "Docs".to_owned(),
            descricao: "Documentação".to_owned(),
            tipo: TipoAtalhoApp::UrlExterna,
            destino: "https://docs.externo.example/guia".to_owned(),
        },
        100,
        true,
        &doms,
        Some(&[ip_pub]),
    )?;
    assert!(valido.destino_normalizado.starts_with("https://"));

    let err_101 = esperar_erro(validar_atalho_app(
        &EntradaAtalhoApp {
            nome: "Novo".to_owned(),
            descricao: String::new(),
            tipo: TipoAtalhoApp::UrlExterna,
            destino: "https://docs.externo.example/2".to_owned(),
        },
        100,
        false,
        &doms,
        Some(&[ip_pub]),
    ))?;
    assert_eq!(err_101.status, 422);
    assert_eq!(err_101.codigo, ERRO_APP_LIMITE_ATALHOS);

    // Recusas R12: http://, javascript:, data:, userinfo, IP literal, ::ffff:127.0.0.1, domínio interno.
    for ruim in [
        "http://docs.externo.example/",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "https://user:pass@docs.externo.example/",
        "https://127.0.0.1/",
        "https://docs.externo.example:8443/",
        "https://portal.exemplo.invalid/admin",
    ] {
        let e = esperar_erro(validar_atalho_app(
            &EntradaAtalhoApp {
                nome: "Ruim".to_owned(),
                descricao: String::new(),
                tipo: TipoAtalhoApp::UrlExterna,
                destino: ruim.to_owned(),
            },
            0,
            false,
            &doms,
            Some(&[ip_pub]),
        ))?;
        assert_eq!(e.status, 400);
        assert_eq!(e.codigo, ERRO_APP_ATALHO_INVALIDO);
    }

    let err_ssrf_ip = esperar_erro(validar_atalho_app(
        &EntradaAtalhoApp {
            nome: "Rebind".to_owned(),
            descricao: String::new(),
            tipo: TipoAtalhoApp::UrlExterna,
            destino: "https://docs.externo.example/".to_owned(),
        },
        0,
        false,
        &doms,
        Some(&[ip_v4_mapped]),
    ))?;
    assert_eq!(err_ssrf_ip.status, 400);

    // Cadastro manual APP-55: imutável via API, checa colisão de porta, sem HMAC não injeta identidade.
    assert_eq!(recusar_mutacao_app_manual_api().status, 403);
    assert_eq!(
        recusar_mutacao_app_manual_api().codigo,
        ERRO_APP_MANUAL_IMUTAVEL
    );
    let man = validar_app_manual(
        &ConfigAppManual {
            slug: "grafana-local".to_owned(),
            titulo: "Métricas".to_owned(),
            descricao: "Painel".to_owned(),
            upstream_url: "http://127.0.0.1:19090".to_owned(),
            strip_prefix: true,
            acesso_padrao: AcessoPadraoApp::SomenteAdmins,
            possui_segredo_hmac: false,
            websocket_habilitado: false,
        },
        &["painel-vendas".to_owned()],
        &[18080],
    )?;
    assert_eq!(man.porta_loopback, Some(19090));
    assert!(!man.injeta_identidade_hmac);

    let err_porta = esperar_erro(validar_app_manual(
        &ConfigAppManual {
            slug: "colisao-p".to_owned(),
            titulo: "Colisão".to_owned(),
            descricao: String::new(),
            upstream_url: "http://127.0.0.1:18080".to_owned(),
            strip_prefix: false,
            acesso_padrao: AcessoPadraoApp::SomenteAdmins,
            possui_segredo_hmac: false,
            websocket_habilitado: false,
        },
        &[],
        &[18080],
    ))?;
    assert_eq!(err_porta.status, 409);
    assert_eq!(err_porta.codigo, ERRO_HOSPEDAGEM_COLISAO_SLUG_OU_PORTA);

    let loc = reescrever_location_app_manual(
        "/login",
        "https://grafana-local.apps.exemplo-apps.invalid",
        Some("/painel"),
    )?;
    assert_eq!(
        loc,
        "https://grafana-local.apps.exemplo-apps.invalid/painel/login"
    );
    assert!(
        reescrever_location_app_manual(
            "https://evil.example/phish",
            "https://grafana-local.apps.exemplo-apps.invalid",
            None
        )
        .is_err()
    );

    // Pasta estática APP-56: aceita HTML <= 10 MiB, bloqueia trancados C5-07 e > 10 MiB.
    let est = validar_arquivo_pasta_estatica("manual/index.html", 4_096, false)?;
    assert_eq!(
        est.cabecalhos
            .get("X-Content-Type-Options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        est.cabecalhos.get("X-Frame-Options").map(String::as_str),
        Some("DENY")
    );
    for proibido in [".env", ".secrets/cred.json", ".git/config", "../fora.html"] {
        let e = esperar_erro(validar_arquivo_pasta_estatica(proibido, 100, false))?;
        assert_eq!(e.status, 404);
        assert_eq!(e.codigo, ERRO_APP_ESTATICO_PROIBIDO);
    }
    let e_sym = esperar_erro(validar_arquivo_pasta_estatica(
        "manual/index.html",
        100,
        true,
    ))?;
    assert_eq!(e_sym.status, 404);
    let e_tam = esperar_erro(validar_arquivo_pasta_estatica(
        "manual/guia.pdf",
        MAX_ARQUIVO_ESTATICO_BYTES + 1,
        false,
    ))?;
    assert_eq!(e_tam.status, 413);
    assert_eq!(e_tam.codigo, ERRO_APP_ESTATICO_TAMANHO);

    // Fixados APP-02: aceita hospedados + manuais autorizados, pré-fixa até 7.
    let fix = validar_fixados_pessoa(
        EscopoAcesso::SoApps,
        Some(EscopoAparelho::Operacao),
        &[
            "painel-vendas".to_owned(),
            "grafana-local".to_owned(),
            "painel-vendas".to_owned(),
        ],
        &["painel-vendas".to_owned(), "grafana-local".to_owned()],
        &["painel-vendas".to_owned(), "grafana-local".to_owned()],
    )?;
    assert_eq!(
        fix,
        vec!["painel-vendas".to_owned(), "grafana-local".to_owned()]
    );
    let err_fix = esperar_erro(validar_fixados_pessoa(
        EscopoAcesso::SoApps,
        Some(EscopoAparelho::Operacao),
        &["nao-autorizado".to_owned()],
        &["painel-vendas".to_owned()],
        &["painel-vendas".to_owned(), "nao-autorizado".to_owned()],
    ))?;
    assert_eq!(err_fix.status, 403);
    assert_eq!(err_fix.codigo, ERRO_ACESSO_SOMENTE_APPS);

    let nove: Vec<String> = (1..=9).map(|i| format!("app-{i}")).collect();
    let pre = calcular_prefixados_iniciais(&["app-9".to_owned()], &nove);
    assert_eq!(pre.len(), 7);

    Ok(())
}

// ── 5. C4-21: Ponte `/_nucleo/*` e C4-22: `postMessage` lista fechada ───────────────────────

#[test]
fn c4_21_ponte_nucleo_rascunhos_tela_e_recuo_relogio() -> Res {
    let origem_app = "https://painel-vendas.apps.exemplo-apps.invalid";
    let origem_portal = "https://portal.exemplo.invalid";

    // Publicado ou prévia isolada -> sempre 404 na ponte.
    for tipo_host in [
        TipoHostIsolado::Publicado {
            visibilidade_senha: false,
        },
        TipoHostIsolado::PreviaIsolada,
    ] {
        let e = esperar_erro(validar_requisicao_ponte(&RequisicaoPonteNucleo {
            tipo_host,
            metodo: "POST".to_owned(),
            caminho: "/_nucleo/ponte/rascunho".to_owned(),
            origem_propria_host: "https://site.pub.exemplo-pub.invalid".to_owned(),
            origin: Some("https://site.pub.exemplo-pub.invalid".to_owned()),
            sec_fetch_site: Some("same-origin".to_owned()),
            sessao_app_valida: true,
        }))?;
        assert_eq!(e.status, 404);
        assert_eq!(e.codigo, ERRO_APP_PONTE_INDISPONIVEL);
    }

    // OPTIONS e caminhos anômalos (`.`, `..`, `%`, `;`, `//`) -> 403 fail-closed.
    for (met, cam) in [
        ("OPTIONS", "/_nucleo/ponte/rascunho"),
        ("POST", "/_nucleo/ponte/../rascunho"),
        ("POST", "/_nucleo/ponte/%2e%2e/rascunho"),
        ("POST", "/_nucleo/ponte/rascunho;jsessionid=1"),
        ("POST", "/_nucleo//ponte/rascunho"),
        ("POST", "/_nucleo/ponte/./tela"),
    ] {
        let e = esperar_erro(validar_requisicao_ponte(&RequisicaoPonteNucleo {
            tipo_host: TipoHostIsolado::App,
            metodo: met.to_owned(),
            caminho: cam.to_owned(),
            origem_propria_host: origem_app.to_owned(),
            origin: Some(origem_app.to_owned()),
            sec_fetch_site: Some("same-origin".to_owned()),
            sessao_app_valida: true,
        }))?;
        assert_eq!(e.status, 403);
        assert_eq!(e.codigo, ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA);
    }

    // Cross-site / same-site -> 403; sem sessão -> 401; válido -> Ok.
    let e_sfs = esperar_erro(validar_requisicao_ponte(&RequisicaoPonteNucleo {
        tipo_host: TipoHostIsolado::App,
        metodo: "POST".to_owned(),
        caminho: "/_nucleo/ponte/rascunho".to_owned(),
        origem_propria_host: origem_app.to_owned(),
        origin: Some("https://irmao.apps.exemplo-apps.invalid".to_owned()),
        sec_fetch_site: Some("same-site".to_owned()),
        sessao_app_valida: true,
    }))?;
    assert_eq!(e_sfs.status, 403);

    let ok_rota = validar_requisicao_ponte(&RequisicaoPonteNucleo {
        tipo_host: TipoHostIsolado::App,
        metodo: "POST".to_owned(),
        caminho: "/_nucleo/ponte/rascunho".to_owned(),
        origem_propria_host: origem_app.to_owned(),
        origin: Some(origem_app.to_owned()),
        sec_fetch_site: Some("same-origin".to_owned()),
        sessao_app_valida: true,
    })?;
    assert_eq!(ok_rota, RotaPonteValidada::PonteRascunho);

    // Rascunho ignora `enviar: true`, preserva fragmento `#rascunho=<id>`, limita 30/h (fail-closed sob recuo).
    let mut lim_rasc = LimitadorJanelaLru::novo(64, LIMITE_RASCUNHOS_HORA, JANELA_HORA_S);
    let mut ultimo_emit = None;
    for i in 0..LIMITE_RASCUNHOS_HORA {
        let corpo: CorpoRascunhoPonte = serde_json::from_str(&format!(
            r#"{{"texto":"Pedido #{i}","enviar":true,"auto_enviar":true}}"#
        ))?;
        let emit = criar_rascunho_ponte(
            "painel-vendas",
            "ana@exemplo.invalid",
            origem_portal,
            &corpo,
            &mut lim_rasc,
            AGORA + i as i64,
        )
        .map_err(|(e, _)| e)?;
        let id_ext = validar_url_abertura_rascunho(&emit.url, origem_portal)?;
        assert_eq!(id_ext, emit.id);
        ultimo_emit = Some(emit);
    }

    // 31º rascunho na hora -> 429; inclusive sob recuo de relógio (fail-closed + Retry-After <= 3600)!
    for instante in [AGORA + 40, AGORA - 500] {
        let res_31 = criar_rascunho_ponte(
            "painel-vendas",
            "ana@exemplo.invalid",
            origem_portal,
            &CorpoRascunhoPonte {
                texto: "excesso".to_owned(),
                enviar: None,
                auto_enviar: None,
            },
            &mut lim_rasc,
            instante,
        );
        match res_31 {
            Err((err, Some(ra))) => {
                assert_eq!(err.status, 429);
                assert_eq!(err.codigo, ERRO_APP_LIMITE_RASCUNHOS);
                assert!((1..=JANELA_HORA_S).contains(&ra));
            }
            outro => return Err(format!("esperava 429 com Retry-After, recebeu {outro:?}").into()),
        }
    }

    // URL com anomalia M-73 (RLO U+202E) é barrada.
    assert!(
        validar_url_abertura_rascunho(
            &format!(
                "{origem_portal}/conversas/nova#rascunho=\u{202E}0123456789abcdef0123456789abcdef"
            ),
            origem_portal
        )
        .is_err()
    );

    // Consumo CAS de rascunho: outra pessoa, outro iframe app, recuo de relógio e replay -> mesmo 404!
    let mut emit = ultimo_emit.ok_or("sem rascunho")?;
    let e_outra = esperar_erro(consumir_rascunho_ponte(
        &mut emit.registro,
        "bob@exemplo.invalid",
        Some("painel-vendas"),
        AGORA + 50,
    ))?;
    assert_eq!(e_outra.status, 404);
    assert_eq!(e_outra.codigo, ERRO_APP_RASCUNHO_NAO_ENCONTRADO);

    let e_app_div = esperar_erro(consumir_rascunho_ponte(
        &mut emit.registro,
        "ana@exemplo.invalid",
        Some("outro-app"),
        AGORA + 50,
    ))?;
    assert_eq!(e_app_div.status, 404);
    assert_eq!(e_app_div.codigo, ERRO_APP_RASCUNHO_NAO_ENCONTRADO);

    let criado_em_rasc = emit.registro.criado_em;
    let e_recuo = esperar_erro(consumir_rascunho_ponte(
        &mut emit.registro,
        "ana@exemplo.invalid",
        Some("painel-vendas"),
        criado_em_rasc - 1,
    ))?;
    assert_eq!(e_recuo.status, 404);

    let cons = consumir_rascunho_ponte(
        &mut emit.registro,
        "ana@exemplo.invalid",
        Some("painel-vendas"),
        AGORA + 50,
    )?;
    assert_eq!(cons.origem_entrada, "compartilhar");
    assert!(cons.requer_clique_humano);
    assert!(!cons.conta_como_prova_cm28);

    // 2º consumo (replay) -> mesmo 404 sem oráculo.
    let e_rep = esperar_erro(consumir_rascunho_ponte(
        &mut emit.registro,
        "ana@exemplo.invalid",
        Some("painel-vendas"),
        AGORA + 51,
    ))?;
    assert_eq!(e_rep.status, 404);
    assert_eq!(e_rep.codigo, ERRO_APP_RASCUNHO_NAO_ENCONTRADO);

    // Contexto de tela opt-in: trunca UTF-8 multibyte (120/140), detecta M-73, 60/min.
    let mut lim_tela = LimitadorJanelaLru::novo(64, LIMITE_TELA_MINUTO, JANELA_MINUTO_S);
    let ctx_tela = registrar_contexto_tela(
        "painel-vendas",
        "ana@exemplo.invalid",
        &CorpoContextoTelaPonte {
            titulo: Some(format!("\u{202E}{}", "ç".repeat(150))),
            detalhe: Some("🚀".repeat(160)),
        },
        &mut lim_tela,
        AGORA,
    )
    .map_err(|(e, _)| e)?;
    assert_eq!(
        ctx_tela.titulo.as_deref().map(|s| s.chars().count()),
        Some(120)
    );
    assert_eq!(
        ctx_tela.detalhe.as_deref().map(|s| s.chars().count()),
        Some(140)
    );
    assert!(ctx_tela.sinais_m73.iter().any(|s| s == "direcao"));
    assert!(ctx_tela.dado_externo_nao_privilegiado);
    assert!(!ctx_tela.conta_como_prova_cm28);
    assert!(contexto_tela_ativo(&ctx_tela, AGORA + 60));
    assert!(!contexto_tela_ativo(&ctx_tela, AGORA - 1)); // recuo fail-closed!

    for i in 1..LIMITE_TELA_MINUTO {
        registrar_contexto_tela(
            "painel-vendas",
            "ana@exemplo.invalid",
            &CorpoContextoTelaPonte {
                titulo: Some(format!("T{i}")),
                detalhe: None,
            },
            &mut lim_tela,
            AGORA,
        )
        .map_err(|(e, _)| e)?;
    }
    let e_61 = registrar_contexto_tela(
        "painel-vendas",
        "ana@exemplo.invalid",
        &CorpoContextoTelaPonte {
            titulo: Some("Excesso".to_owned()),
            detalhe: None,
        },
        &mut lim_tela,
        AGORA,
    );
    match e_61 {
        Err((err, Some(ra))) => {
            assert_eq!(err.status, 429);
            assert_eq!(err.codigo, ERRO_APP_LIMITE_TELA);
            assert!((1..=JANELA_MINUTO_S).contains(&ra));
        }
        outro => return Err(format!("esperava 429 tela, recebeu {outro:?}").into()),
    }

    Ok(())
}

#[test]
fn c4_22_postmessage_lista_fechada_altura_palco_vs_cartao_e_origem() -> Res {
    let orig_app = "https://painel-vendas.apps.exemplo-apps.invalid";
    let orig_portal = "https://portal.exemplo.invalid";

    // `nucleo:altura` clampado no cartão (80..=1200) e ignorado no palco Web!
    let alt_cartao = validar_post_message(
        br#"{"tipo":"nucleo:altura","px":5000}"#,
        DirecaoPostMessage::IframeParaPortal,
        SuperficieIframe::CartaoApp,
        orig_app,
        orig_app,
        true,
        Some(orig_app),
    )?;
    assert_eq!(
        alt_cartao,
        DecisaoPostMessage::Aceita(MensagemPostMessage::NucleoAltura {
            v: 1,
            px: u32::from(CARTAO_ALTURA_MAX_PX),
        })
    );

    let alt_min = validar_post_message(
        br#"{"tipo":"nucleo:altura","px":10}"#,
        DirecaoPostMessage::IframeParaPortal,
        SuperficieIframe::CartaoApp,
        orig_app,
        orig_app,
        true,
        Some(orig_app),
    )?;
    assert_eq!(
        alt_min,
        DecisaoPostMessage::Aceita(MensagemPostMessage::NucleoAltura {
            v: 1,
            px: u32::from(CARTAO_ALTURA_MIN_PX),
        })
    );

    let alt_palco = validar_post_message(
        br#"{"tipo":"nucleo:altura","px":400}"#,
        DirecaoPostMessage::IframeParaPortal,
        SuperficieIframe::PalcoWeb,
        orig_app,
        orig_app,
        true,
        Some(orig_app),
    )?;
    assert_eq!(alt_palco, DecisaoPostMessage::IgnorarSilenciosamente);

    // Mensagem fora da lista fechada -> ignorada silenciosamente.
    let desc = validar_post_message(
        br#"{"tipo":"nucleo:executar_comando","cmd":"rm -rf /"}"#,
        DirecaoPostMessage::IframeParaPortal,
        SuperficieIframe::CartaoApp,
        orig_app,
        orig_app,
        true,
        Some(orig_app),
    )?;
    assert_eq!(desc, DecisaoPostMessage::IgnorarSilenciosamente);

    // `targetOrigin: "*"` ou `event.source == false` ou `Origin` errado -> 403.
    let e_star = esperar_erro(validar_post_message(
        br#"{"tipo":"nucleo:pronto"}"#,
        DirecaoPostMessage::PaginaMinimaParaPortal,
        SuperficieIframe::CartaoApp,
        orig_app,
        orig_app,
        true,
        Some("*"),
    ))?;
    assert_eq!(e_star.status, 403);
    assert_eq!(e_star.codigo, ERRO_APP_POSTMESSAGE_INVALIDO);

    let e_src = esperar_erro(validar_post_message(
        br#"{"tipo":"nucleo:sem_sessao"}"#,
        DirecaoPostMessage::PaginaMinimaParaPortal,
        SuperficieIframe::PalcoWeb,
        orig_app,
        orig_app,
        false,
        Some(orig_app),
    ))?;
    assert_eq!(e_src.status, 403);

    // Campo desconhecido (`deny_unknown_fields`) em tipo conhecido -> 400.
    let e_extra = esperar_erro(validar_post_message(
        br#"{"tipo":"nucleo:pronto","extra":123}"#,
        DirecaoPostMessage::PaginaMinimaParaPortal,
        SuperficieIframe::PalcoWeb,
        orig_app,
        orig_app,
        true,
        Some(orig_app),
    ))?;
    assert_eq!(e_extra.status, 400);

    // `nucleo:bilhete` redigido em Debug.
    let bil = validar_post_message(
        br#"{"tipo":"nucleo:bilhete","bilhete":"tok_secreto_123456"}"#,
        DirecaoPostMessage::PortalParaIframe,
        SuperficieIframe::CartaoApp,
        orig_portal,
        orig_portal,
        true,
        Some(orig_portal),
    )?;
    let dbg = format!("{bil:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("tok_secreto_123456"));

    Ok(())
}

// ── 6. C4-25: Cartões 2 passos e C4-26: Avisos assinados 60/h (LRU O(1)) ────────────────────

#[test]
fn c4_25_cartoes_embutidos_e_ciclo_2_passos_anti_replay() -> Res {
    // Validação de `cartao_app` retornado por MCP.
    let c_ok = validar_cartao_app(
        "painel-vendas",
        "apps.exemplo-apps.invalid",
        &["/cartoes/".to_owned()],
        &CartaoAppEntrada {
            caminho_rel: "/cartoes/confirmar-pedido".to_owned(),
            titulo: "Confirmar pedido #1042".to_owned(),
            altura_inicial_px: Some(9_999),
        },
    )?;
    assert_eq!(c_ok.altura_inicial_px, CARTAO_ALTURA_MAX_PX);
    assert_eq!(c_ok.sandbox, SANDBOX_IFRAME_CARTAO);
    assert!(!c_ok.sandbox.contains("allow-popups"));
    assert!(!c_ok.sandbox.contains("allow-top-navigation"));
    assert_eq!(
        c_ok.url_embutir,
        "https://painel-vendas.apps.exemplo-apps.invalid/_nucleo/embutir"
    );

    // Caminho fora de `cartoes_prefixos` -> 403.
    let e_for = esperar_erro(validar_cartao_app(
        "painel-vendas",
        "apps.exemplo-apps.invalid",
        &["/cartoes/".to_owned()],
        &CartaoAppEntrada {
            caminho_rel: "/admin/apagar".to_owned(),
            titulo: "Invasão".to_owned(),
            altura_inicial_px: None,
        },
    ))?;
    assert_eq!(e_for.status, 403);
    assert_eq!(e_for.codigo, ERRO_APP_CARTAO_INVALIDO);

    // Ciclo de vida: pendente -> confirmado, idempotência, titular, recuo de relógio e anti-replay.
    let mut reg = RegistroCartoesConfirmacao::novo(16);
    let c1 = reg.criar_cartao(
        "crt_01",
        "painel-vendas",
        "ana@exemplo.invalid",
        "conv_1",
        "Confirmar envio #1042",
        Some(120),
        AGORA,
    )?;
    assert_eq!(c1.estado, EstadoCartaoConfirmacao::Pendente);

    // Idempotência com mesmos parâmetros.
    let c1_idem = reg.criar_cartao(
        "crt_01",
        "painel-vendas",
        "ana@exemplo.invalid",
        "conv_1",
        "Confirmar envio #1042",
        Some(120),
        AGORA + 5,
    )?;
    assert_eq!(c1_idem.criado_em, c1.criado_em);

    // Conflito com parâmetros diferentes -> 409.
    let e_conf = esperar_erro(reg.criar_cartao(
        "crt_01",
        "painel-vendas",
        "bob@exemplo.invalid",
        "conv_1",
        "Outro",
        Some(120),
        AGORA + 5,
    ))?;
    assert_eq!(e_conf.status, 409);
    assert_eq!(e_conf.codigo, ERRO_APP_CARTAO_CONFLITO);

    // Outro titular -> 403.
    let e_tit = esperar_erro(reg.decidir_cartao(
        "crt_01",
        "bob@exemplo.invalid",
        "painel-vendas",
        true,
        AGORA + 10,
    ))?;
    assert_eq!(e_tit.status, 403);

    // Confirmação válida.
    let conf = reg.decidir_cartao(
        "crt_01",
        "ana@exemplo.invalid",
        "painel-vendas",
        true,
        AGORA + 10,
    )?;
    assert_eq!(conf.estado, EstadoCartaoConfirmacao::Confirmado);

    // Replay após confirmado -> 409.
    let e_rep = esperar_erro(reg.decidir_cartao(
        "crt_01",
        "ana@exemplo.invalid",
        "painel-vendas",
        true,
        AGORA + 11,
    ))?;
    assert_eq!(e_rep.status, 409);
    assert_eq!(e_rep.codigo, ERRO_APP_CARTAO_CONFLITO);

    // Recuo de relógio em cartão pendente -> 410 expirado (fail-closed).
    reg.criar_cartao(
        "crt_02",
        "painel-vendas",
        "ana@exemplo.invalid",
        "conv_1",
        "Recusar",
        Some(60),
        AGORA,
    )?;
    let e_rec = esperar_erro(reg.decidir_cartao(
        "crt_02",
        "ana@exemplo.invalid",
        "painel-vendas",
        false,
        AGORA - 5,
    ))?;
    assert_eq!(e_rec.status, 410);
    assert_eq!(e_rec.codigo, ERRO_APP_CARTAO_EXPIRADO);

    Ok(())
}

#[test]
fn c4_26_avisos_assinados_hmac_replay_60h_fail_closed_lru_e_push_neutro() -> Res {
    let membros = vec![
        MembroAtivoApp {
            pessoa: "ana@exemplo.invalid".to_owned(),
            papel_app: "operador".to_owned(),
            conta_ativa: true,
        },
        MembroAtivoApp {
            pessoa: "inativa@exemplo.invalid".to_owned(),
            papel_app: "operador".to_owned(),
            conta_ativa: false,
        },
    ];
    let redator = RedatorSegredos::novo().com_segredo("API_TOKEN", "tok_segredo_999888777");
    let mut ctrl = ControladorAvisosAppLru::novo(2, 256);

    let corpo = r#"{"destino":{"pessoas":["ana@exemplo.invalid","inativa@exemplo.invalid","externo@exemplo.invalid"]},"titulo":"Pedido pronto tok_segredo_999888777","detalhe":"Abrir agora","grave":true,"caminho_app":"/pedidos/1","assunto_id":"ped:1"}"#;
    let sig = assinar_aviso_app(SEGREDO_APP_A, AGORA, "nonce_unico_00000001", corpo)?;

    // 1. Envio válido -> delega a C6-16, filtra inativo/externo, redige segredo e Push neutro M-16!
    let deleg = ctrl
        .processar_aviso(
            "painel-vendas",
            &sig,
            corpo,
            SEGREDO_APP_A,
            true,
            &membros,
            &redator,
            AGORA,
        )
        .map_err(|(e, _)| e)?;
    assert_eq!(deleg.origem_tipo, "app");
    assert_eq!(deleg.origem_id, "painel-vendas");
    assert_eq!(deleg.evento_consumo_tipo, "aviso.criado");
    assert_eq!(deleg.gravidade, GravidadeAviso::Critico);
    assert_eq!(deleg.rota_destino, "/apps/painel-vendas/abrir");
    assert_eq!(
        deleg.destinatarios_autorizados,
        vec!["ana@exemplo.invalid".to_owned()]
    );
    assert!(!deleg.titulo_sanitizado.contains("tok_segredo_999888777"));

    // Push neutro M-16 contém apenas {ref, cat: "aviso", n}, zero titulo/detalhe!
    let push_json = serde_json::to_value(&deleg.push_neutro)?;
    assert_eq!(push_json.get("cat").and_then(|v| v.as_str()), Some("aviso"));
    assert!(push_json.get("titulo").is_none());
    assert!(push_json.get("detalhe").is_none());

    // 2. Replay do mesmo nonce -> 409 app.aviso_repetido.
    match ctrl.processar_aviso(
        "painel-vendas",
        &sig,
        corpo,
        SEGREDO_APP_A,
        true,
        &membros,
        &redator,
        AGORA + 1,
    ) {
        Err((e, _)) => {
            assert_eq!(e.status, 409);
            assert_eq!(e.codigo, ERRO_APP_AVISO_REPETIDO);
        }
        Ok(_) => return Err("esperava 409 replay de nonce".into()),
    }

    // 3. Segredo de outro app ou fora da janela de 5 min -> 401.
    let sig_b = assinar_aviso_app(SEGREDO_APP_B, AGORA, "nonce_outro_00000002", corpo)?;
    match ctrl.processar_aviso(
        "painel-vendas",
        &sig_b,
        corpo,
        SEGREDO_APP_A,
        true,
        &membros,
        &redator,
        AGORA,
    ) {
        Err((e, _)) => {
            assert_eq!(e.status, 401);
            assert_eq!(e.codigo, ERRO_APP_AVISO_ASSINATURA_INVALIDA);
        }
        Ok(_) => return Err("esperava 401 segredo divergente".into()),
    }

    let sig_velho = assinar_aviso_app(SEGREDO_APP_A, AGORA - 301, "nonce_velho_00000003", corpo)?;
    assert!(
        ctrl.processar_aviso(
            "painel-vendas",
            &sig_velho,
            corpo,
            SEGREDO_APP_A,
            true,
            &membros,
            &redator,
            AGORA,
        )
        .is_err()
    );

    // 4. Lista com 51 destinatários -> 400; campo extra em destino (`deny_unknown_fields`) -> 400.
    let lista_51: Vec<String> = (0..51).map(|i| format!("u{i}@exemplo.invalid")).collect();
    let corpo_51 = serde_json::to_string(&serde_json::json!({
        "destino": { "pessoas": lista_51 },
        "titulo": "Lote"
    }))?;
    let sig_51 = assinar_aviso_app(SEGREDO_APP_A, AGORA, "nonce_lote51_0000004", &corpo_51)?;
    match ctrl.processar_aviso(
        "painel-vendas",
        &sig_51,
        &corpo_51,
        SEGREDO_APP_A,
        true,
        &membros,
        &redator,
        AGORA,
    ) {
        Err((e, _)) => {
            assert_eq!(e.status, 400);
            assert_eq!(e.codigo, ERRO_APP_AVISO_DESTINO_INVALIDO);
        }
        Ok(_) => return Err("esperava 400 > 50 destinatarios".into()),
    }

    let corpo_extra = r#"{"destino":{"pessoa":"ana@exemplo.invalid","extra":1},"titulo":"X"}"#;
    let sig_ext = assinar_aviso_app(SEGREDO_APP_A, AGORA, "nonce_extra_00000005", corpo_extra)?;
    match ctrl.processar_aviso(
        "painel-vendas",
        &sig_ext,
        corpo_extra,
        SEGREDO_APP_A,
        true,
        &membros,
        &redator,
        AGORA,
    ) {
        Err((e, _)) => {
            assert_eq!(e.status, 400);
            assert_eq!(e.codigo, ERRO_APP_AVISO_PAYLOAD_INVALIDO);
        }
        Ok(_) => return Err("esperava 400 deny_unknown_fields em destino".into()),
    }

    // 5. Completa os 60 avisos na hora; 61º devolve 429 + Retry-After (inclusive sob recuo de relógio!).
    for i in 1..AVISO_APP_LIMITE_HORA {
        let nonce = format!("nonce_seq_{i:010}");
        let s = assinar_aviso_app(SEGREDO_APP_A, AGORA + 10, &nonce, corpo)?;
        ctrl.processar_aviso(
            "painel-vendas",
            &s,
            corpo,
            SEGREDO_APP_A,
            true,
            &membros,
            &redator,
            AGORA + 10,
        )
        .map_err(|(e, _)| e)?;
    }

    for (instante, nonce) in [
        (AGORA + 11, "nonce_61_normal_0001"),
        (AGORA - 100, "nonce_61_recuo_00002"),
    ] {
        let s = assinar_aviso_app(SEGREDO_APP_A, instante, nonce, corpo)?;
        match ctrl.processar_aviso(
            "painel-vendas",
            &s,
            corpo,
            SEGREDO_APP_A,
            true,
            &membros,
            &redator,
            instante,
        ) {
            Err((e, Some(ra))) => {
                assert_eq!(e.status, 429);
                assert_eq!(e.codigo, ERRO_APP_LIMITE_AVISOS);
                assert!((1..=JANELA_HORA_S).contains(&ra));
            }
            outro => return Err(format!("esperava 429 61o aviso, recebeu {outro:?}").into()),
        }
    }

    // 6. Teto LRU (`capacidade_apps = 2`) e poda de chaves vazias após janela expirar.
    for slug in ["app-dois", "app-tres"] {
        let nonce = format!("nonce_lru_{slug}_00001");
        let s = assinar_aviso_app(SEGREDO_APP_A, AGORA + 12, &nonce, corpo)?;
        ctrl.processar_aviso(
            slug,
            &s,
            corpo,
            SEGREDO_APP_A,
            true,
            &membros,
            &redator,
            AGORA + 12,
        )
        .map_err(|(e, _)| e)?;
    }
    assert_eq!(ctrl.apps_ativos_taxa(), 2);
    assert!(ctrl.podar_app_se_vazio("app-dois", AGORA + JANELA_HORA_S + 100));
    assert_eq!(ctrl.apps_ativos_taxa(), 1);

    // Poda em LimitadorJanelaLru direto.
    let mut lim = LimitadorJanelaLru::novo(2, 2, 60);
    assert_eq!(
        lim.tentar_registrar("a", 100),
        DecisaoJanelaLru::Permitido { restantes: 1 }
    );
    assert_eq!(
        lim.tentar_registrar("b", 100),
        DecisaoJanelaLru::Permitido { restantes: 1 }
    );
    assert_eq!(
        lim.tentar_registrar("c", 100),
        DecisaoJanelaLru::Permitido { restantes: 1 }
    );
    assert_eq!(lim.chaves_ativas(), 2);
    assert!(lim.podar_chave_se_vazia(&"b", 200));
    assert_eq!(lim.chaves_ativas(), 1);

    Ok(())
}

// ── 7. C4-23 & C4-24: MCP de app e Prova Criptográfica da Última Mensagem Humana ────────────

#[test]
fn c4_23_mcp_vinculos_limite_5_permissoes_e_revogacao() -> Res {
    let mut ger = GerenciadorVinculosMcp::novo();
    let conta = ContaAcessoApp {
        estado: EstadoConta::Ativa,
        papel: PapelConta::Usuario,
        escopo_acesso: EscopoAcesso::Completo,
    };
    let politica = PoliticaAppAcesso {
        papeis: vec!["administrador".into(), "operador".into(), "leitura".into()],
        acesso_padrao: AcessoPadraoApp::Area,
        pessoa_tem_acesso_ativo_area: true,
    };
    let ferrs = vec![
        DefinicaoFerramentaMcp {
            nome: "consultar_pedido".to_owned(),
            descricao: "Consulta".to_owned(),
            exige_prova_humana: false,
            papeis_permitidos: vec!["administrador".into(), "operador".into(), "leitura".into()],
        },
        DefinicaoFerramentaMcp {
            nome: "confirmar_envio".to_owned(),
            descricao: "Confirma envio".to_owned(),
            exige_prova_humana: true,
            papeis_permitidos: vec!["administrador".into(), "operador".into()],
        },
    ];

    // Sem `liberar_conversas_app` -> 403.
    let e_lib = esperar_erro(ger.vincular_ou_renovar(
        &SolicitacaoVinculoMcp {
            conversa_id: "conv_1".to_owned(),
            app_slug: "app-0".to_owned(),
            pessoa: "ana@exemplo.invalid".to_owned(),
            mcp_habilitado: true,
            liberar_conversas_app: false,
            conta: conta.clone(),
            politica_app: politica.clone(),
            acesso_base: Some(PapelBaseApp::Operador),
            papel_custom: None,
            ferramentas_declaradas: ferrs.clone(),
            instrucoes_rel: None,
        },
        AGORA,
    ))?;
    assert_eq!(e_lib.status, 403);
    assert_eq!(e_lib.codigo, ERRO_APP_MCP_CONVERSA_NAO_LIBERADA);

    // Vincula 5 apps; renovação no 5º passa; 6º ativo falha (`422`).
    let mut token_app_0 = String::new();
    for i in 0..5 {
        let em = ger.vincular_ou_renovar(
            &SolicitacaoVinculoMcp {
                conversa_id: "conv_1".to_owned(),
                app_slug: format!("app-{i}"),
                pessoa: "ana@exemplo.invalid".to_owned(),
                mcp_habilitado: true,
                liberar_conversas_app: true,
                conta: conta.clone(),
                politica_app: politica.clone(),
                acesso_base: Some(if i == 0 {
                    PapelBaseApp::Leitura
                } else {
                    PapelBaseApp::Operador
                }),
                papel_custom: None,
                ferramentas_declaradas: ferrs.clone(),
                instrucoes_rel: Some("agente/GUIA.md".to_owned()),
            },
            AGORA,
        )?;
        if i == 0 {
            assert!(em.injetar_instrucoes_neste_turno);
            let dbg = format!("{em:?}");
            assert!(dbg.contains("[REDACTED]"));
            assert!(!dbg.contains(em.token_sessao_claro.expor()));
            token_app_0 = em.token_sessao_claro.expor().to_owned();
        }
    }
    assert_eq!(ger.ativos_na_conversa("conv_1", AGORA), 5);

    // Renovação de app já vinculado na 5ª vaga passa (e não reinjeta instruções).
    let ren = ger.vincular_ou_renovar(
        &SolicitacaoVinculoMcp {
            conversa_id: "conv_1".to_owned(),
            app_slug: "app-4".to_owned(),
            pessoa: "ana@exemplo.invalid".to_owned(),
            mcp_habilitado: true,
            liberar_conversas_app: true,
            conta: conta.clone(),
            politica_app: politica.clone(),
            acesso_base: Some(PapelBaseApp::Operador),
            papel_custom: None,
            ferramentas_declaradas: ferrs.clone(),
            instrucoes_rel: Some("agente/GUIA.md".to_owned()),
        },
        AGORA + 100,
    )?;
    assert!(!ren.injetar_instrucoes_neste_turno);

    // 6º app ativo -> 422 app.limite_mcp_conversa.
    let e_6 = esperar_erro(ger.vincular_ou_renovar(
        &SolicitacaoVinculoMcp {
            conversa_id: "conv_1".to_owned(),
            app_slug: "app-5".to_owned(),
            pessoa: "ana@exemplo.invalid".to_owned(),
            mcp_habilitado: true,
            liberar_conversas_app: true,
            conta: conta.clone(),
            politica_app: politica.clone(),
            acesso_base: Some(PapelBaseApp::Operador),
            papel_custom: None,
            ferramentas_declaradas: ferrs.clone(),
            instrucoes_rel: None,
        },
        AGORA + 100,
    ))?;
    assert_eq!(e_6.status, 422);
    assert_eq!(e_6.codigo, ERRO_APP_LIMITE_MCP_CONVERSA);

    // Filtragem por papel (`leitura` em `app-0` vê só `consultar_pedido`, recusa `confirmar_envio` e não-declarada).
    let list = ger.listar_ferramentas_autorizadas(
        "conv_1",
        "app-0",
        "ana@exemplo.invalid",
        &token_app_0,
        AGORA + 10,
    )?;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].nome, "consultar_pedido");

    let e_nao_decl = esperar_erro(ger.validar_chamada_ferramenta(
        "conv_1",
        "app-0",
        "ana@exemplo.invalid",
        &token_app_0,
        "executar_shell",
        AGORA + 10,
    ))?;
    assert_eq!(e_nao_decl.status, 403);
    assert_eq!(e_nao_decl.codigo, ERRO_APP_MCP_FERRAMENTA_NAO_DECLARADA);

    let e_papel = esperar_erro(ger.validar_chamada_ferramenta(
        "conv_1",
        "app-0",
        "ana@exemplo.invalid",
        &token_app_0,
        "confirmar_envio",
        AGORA + 10,
    ))?;
    assert_eq!(e_papel.status, 403);

    // Revogação imediata da conversa poda índice.
    assert_eq!(ger.revogar_conversa("conv_1", AGORA + 20), 5);
    assert_eq!(ger.conversas_indexadas(), 0);
    assert!(
        ger.validar_chamada_ferramenta(
            "conv_1",
            "app-0",
            "ana@exemplo.invalid",
            &token_app_0,
            "consultar_pedido",
            AGORA + 21,
        )
        .is_err()
    );

    Ok(())
}

#[test]
fn c4_24_prova_criptografica_humana_forja_replay_troca_nao_humana_recuo_e_cursor() -> Res {
    assert_eq!(
        serde_json::to_string(&OrigemEntradaMensagem::PublicadoAjuste)?,
        "\"publicado_ajuste\""
    );
    // 1. Invariante CM-28.4: origens não elegíveis e ator não-pessoa devolvem `None`.
    for (ator, origem) in [
        (TipoAtorMensagem::Agente, OrigemEntradaMensagem::App),
        (TipoAtorMensagem::Servico, OrigemEntradaMensagem::App),
        (TipoAtorMensagem::Pessoa, OrigemEntradaMensagem::Rotina),
        (TipoAtorMensagem::Pessoa, OrigemEntradaMensagem::Webhook),
        (TipoAtorMensagem::Pessoa, OrigemEntradaMensagem::FilaOffline),
        (TipoAtorMensagem::Pessoa, OrigemEntradaMensagem::Notificacao),
        (TipoAtorMensagem::Pessoa, OrigemEntradaMensagem::Ditado),
        (
            TipoAtorMensagem::Pessoa,
            OrigemEntradaMensagem::Compartilhar,
        ),
        (
            TipoAtorMensagem::Pessoa,
            OrigemEntradaMensagem::PublicadoAjuste,
        ),
        (
            TipoAtorMensagem::Servico,
            OrigemEntradaMensagem::PublicadoAjuste,
        ),
    ] {
        let ent = EntradaMensagemHumana {
            tipo_ator: ator,
            origem_entrada: origem,
            aparelho_online_desbloqueado: true,
            visto_ate_evento_id_validado: true,
            entrega_sincrona: true,
            evento_seq_global: "g1:1000".to_owned(),
            mensagem_humana_id: "msg_1".to_owned(),
            criado_em: AGORA,
            texto: "Pode confirmar".to_owned(),
        };
        assert!(avaliar_elegibilidade_ultima_mensagem_humana(&ent).is_none());
        let err = esperar_erro(emitir_prova_humana(
            &ent,
            "conv_1",
            "ana@exemplo.invalid",
            "painel-vendas",
            "confirmar_envio",
            SEGREDO_APP_A,
            AGORA,
            None,
        ))?;
        assert_eq!(err.status, 403);
        assert_eq!(err.codigo, ERRO_APP_MCP_PROVA_HUMANA_INVALIDA);
    }

    // 2. Mensagem humana elegível + comparação estritamente numérica `g1:1000 > g1:999`.
    let entrada_ok = EntradaMensagemHumana {
        tipo_ator: TipoAtorMensagem::Pessoa,
        origem_entrada: OrigemEntradaMensagem::App,
        aparelho_online_desbloqueado: true,
        visto_ate_evento_id_validado: true,
        entrega_sincrona: true,
        evento_seq_global: "g1:1000".to_owned(),
        mensagem_humana_id: "msg_1000".to_owned(),
        criado_em: AGORA,
        texto: "Pode confirmar o envio do pedido 1042.".to_owned(),
    };
    let ultima =
        avaliar_elegibilidade_ultima_mensagem_humana(&entrada_ok).ok_or("deveria ser elegivel")?;
    assert_eq!(parsear_cursor_global("g1:1000")?.seq, 1000);
    assert_eq!(parsear_cursor_global("g1:999")?.seq, 999);

    // Mesmo turno T -> recusado!
    let e_mt = esperar_erro(validar_regra_turno_diferente(
        "trn_1",
        AGORA - 10,
        "g1:999",
        "trn_1",
        Some(&ultima),
    ))?;
    assert_eq!(e_mt.status, 403);
    assert_eq!(e_mt.codigo, ERRO_APP_MCP_MESMO_TURNO);

    // Turno diferente T' com virada de dígito `g1:999 -> g1:1000` -> aceito!
    validar_regra_turno_diferente("trn_1", AGORA - 10, "g1:999", "trn_2", Some(&ultima))?;

    // Cabeçalho `x-nucleo-mcp-contexto` assinado + verificado (e fail-closed sob recuo).
    let ctx_hdr = emitir_cabecalho_mcp_contexto(
        &PayloadMcpContexto {
            v: 1,
            app: "painel-vendas".to_owned(),
            pessoa: "ana@exemplo.invalid".to_owned(),
            papel: PapelConta::Usuario,
            papel_app: "operador".to_owned(),
            sessao_id: "conv_1".to_owned(),
            turno_id: "trn_2".to_owned(),
            origem_turno: "pessoa".to_owned(),
            ultima_mensagem_humana: Some(ultima.clone()),
            iat: AGORA,
            expira_em: AGORA + 60,
            nonce: "abc123def456".to_owned(),
        },
        SEGREDO_APP_A,
    )?;
    let ver_ctx = verificar_cabecalho_mcp_contexto(
        ctx_hdr.expor(),
        "painel-vendas",
        SEGREDO_APP_A,
        AGORA + 5,
    )?;
    assert!(ver_ctx.ultima_mensagem_humana.is_some());
    assert!(
        verificar_cabecalho_mcp_contexto(
            ctx_hdr.expor(),
            "painel-vendas",
            SEGREDO_APP_A,
            AGORA - 1
        )
        .is_err()
    );

    // 3. Prova criptográfica de uso único `APP-32`/`APP-33`.
    let prova = emitir_prova_humana(
        &entrada_ok,
        "conv_1",
        "ana@exemplo.invalid",
        "painel-vendas",
        "confirmar_envio",
        SEGREDO_APP_A,
        AGORA,
        Some(45),
    )?;
    let dbg = format!("{prova:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(prova.token.expor()));

    let mut verif = VerificadorProvaHumanaLru::novo(64);
    let esperado = ContextoEsperadoProvaHumana {
        conversa_id: "conv_1".to_owned(),
        pessoa: "ana@exemplo.invalid".to_owned(),
        app_slug: "painel-vendas".to_owned(),
        ferramenta: "confirmar_envio".to_owned(),
        mensagem_humana_id_esperada: Some("msg_1000".to_owned()),
        hash_texto_esperado: Some(sha256_hex(entrada_ok.texto.as_bytes())),
    };

    // Forja (segredo de outro app ou assinatura adulterada) -> 401.
    let e_forja = esperar_erro(verif.verificar_e_consumir(
        prova.token.expor(),
        &esperado,
        SEGREDO_APP_B,
        AGORA + 5,
    ))?;
    assert_eq!(e_forja.status, 401);
    assert_eq!(e_forja.codigo, ERRO_APP_MCP_PROVA_HUMANA_INVALIDA);

    let mut adulterada = prova.token.expor().to_owned();
    adulterada.push('A');
    assert_eq!(
        esperar_erro(
            verif.verificar_e_consumir(&adulterada, &esperado, SEGREDO_APP_A, AGORA + 5,)
        )?
        .status,
        401
    );

    // Troca de ferramenta ou conversa -> 403.
    let mut outra_ferr = esperado.clone();
    outra_ferr.ferramenta = "apagar_tudo".to_owned();
    assert_eq!(
        esperar_erro(verif.verificar_e_consumir(
            prova.token.expor(),
            &outra_ferr,
            SEGREDO_APP_A,
            AGORA + 5,
        ))?
        .status,
        403
    );

    let mut outra_conv = esperado.clone();
    outra_conv.conversa_id = "conv_999".to_owned();
    assert_eq!(
        esperar_erro(verif.verificar_e_consumir(
            prova.token.expor(),
            &outra_conv,
            SEGREDO_APP_A,
            AGORA + 5,
        ))?
        .status,
        403
    );

    // Recuo de relógio (`agora < emitido_em`) e expirada (`agora > expira_em`) -> 401 fail-closed!
    let e_recuo = esperar_erro(verif.verificar_e_consumir(
        prova.token.expor(),
        &esperado,
        SEGREDO_APP_A,
        AGORA - 1,
    ))?;
    assert_eq!(e_recuo.status, 401);
    assert_eq!(e_recuo.codigo, ERRO_APP_MCP_PROVA_HUMANA_EXPIRADA);

    let e_exp = esperar_erro(verif.verificar_e_consumir(
        prova.token.expor(),
        &esperado,
        SEGREDO_APP_A,
        AGORA + 46,
    ))?;
    assert_eq!(e_exp.status, 401);
    assert_eq!(e_exp.codigo, ERRO_APP_MCP_PROVA_HUMANA_EXPIRADA);

    // 1º consumo válido -> Ok.
    let ok =
        verif.verificar_e_consumir(prova.token.expor(), &esperado, SEGREDO_APP_A, AGORA + 10)?;
    assert_eq!(ok.mensagem_humana_id, "msg_1000");

    // 2º consumo (replay) -> 409 app.mcp_prova_humana_replay!
    let e_rep = esperar_erro(verif.verificar_e_consumir(
        prova.token.expor(),
        &esperado,
        SEGREDO_APP_A,
        AGORA + 11,
    ))?;
    assert_eq!(e_rep.status, 409);
    assert_eq!(e_rep.codigo, ERRO_APP_MCP_PROVA_HUMANA_REPLAY);

    Ok(())
}

// ── 8. C4-32: HTTP `Range 206` com ETag forte sem `W/` ──────────────────────────────────────

#[test]
fn c4_32_range_206_bordas_if_range_weak_vs_forte_416_e_navegacao() -> Res {
    let meta = MetadadosArquivoFstat {
        dev: 2049,
        ino: 88123,
        tamanho: 100,
        mtime_ns: 1_764_500_000_000_000_000,
        ctime_ns: 1_764_500_000_000_000_000,
    };
    let etag = gerar_etag_forte(&meta);
    assert!(!etag.starts_with("W/"));
    assert!(eh_etag_forte_valida(&etag));
    assert!(!eh_etag_forte_valida(&format!("W/{etag}")));
    assert!(!eh_etag_forte_valida(&format!("w/{etag}")));

    // Bordas válidas: `0-0`, `0-1` (AVPlayer), `50-`, `-10`, `-500`, `90-999`.
    let extrair_iv = |dec: DecisaoParseRange| -> Result<_, Box<dyn std::error::Error>> {
        match dec {
            DecisaoParseRange::Intervalo(iv) => Ok(iv),
            DecisaoParseRange::SintaxeInvalidaIgnorar => {
                Err("esperava DecisaoParseRange::Intervalo".into())
            }
        }
    };
    let r_zero = extrair_iv(parsear_range_bytes("bytes=0-0", 1)?)?;
    assert_eq!(r_zero.comprimento(), 1);
    assert_eq!(r_zero.formatar_content_range(1), "bytes 0-0/1");
    let r_ios = extrair_iv(parsear_range_bytes("bytes=0-1", 100)?)?;
    assert_eq!(r_ios.comprimento(), 2);
    assert_eq!(r_ios.formatar_content_range(100), "bytes 0-1/100");
    assert_eq!(
        extrair_iv(parsear_range_bytes("bytes=50-", 100)?)?.comprimento(),
        50
    );
    let r_suf = extrair_iv(parsear_range_bytes("bytes=-10", 100)?)?;
    assert_eq!((r_suf.inicio, r_suf.fim), (90, 99));
    let r_suf_grande = extrair_iv(parsear_range_bytes("bytes=-500", 100)?)?;
    assert_eq!((r_suf_grande.inicio, r_suf_grande.fim), (0, 99));
    let r_clamp = extrair_iv(parsear_range_bytes("bytes=90-999", 100)?)?;
    assert_eq!((r_clamp.inicio, r_clamp.fim), (90, 99));

    // Recusas 416 (insatisfazível): tamanho 0, multi-range, sobrepostos, start>=total, -0.
    assert_eq!(
        esperar_erro(parsear_range_bytes("bytes=0-0", 0))?.status,
        416
    );
    for insat in [
        "bytes=0-1, 4-5",
        "bytes=0-10, 5-15",
        "bytes=100-105",
        "bytes=100-",
        "bytes=-0",
    ] {
        let err = esperar_erro(parsear_range_bytes(insat, 100))?;
        assert_eq!(err.status, 416, "falhou para {insat}");
        assert_eq!(err.codigo, ERRO_RANGE_NAO_SATISFAZIVEL);
        assert!(err.mensagem.contains("bytes */100"));
    }

    // Sintaxe inválida -> `SintaxeInvalidaIgnorar` (RFC 9110 §14.2 / C4-32.1 -> `200 OK`, nunca `416`).
    for sintaxe_ruim in [
        "bytes=abc",
        "bytes=1-2-3",
        "bytes=-",
        "items=0-5",
        "malformed",
        "bytes=10-5",
        "bytes=0 - 1",
        "bytes= 0-1",
        "bytes=0- 1",
        "bytes = 0-1",
    ] {
        assert_eq!(
            parsear_range_bytes(sintaxe_ruim, 100)?,
            DecisaoParseRange::SintaxeInvalidaIgnorar,
            "esperava SintaxeInvalidaIgnorar para {sintaxe_ruim}"
        );
    }

    // `If-Range` forte igual -> 206 (sem Content-Encoding); weak `W/` -> 200 completo!
    let cfg_pub = ConfigHashPublicado {
        slug: "video-demo".to_owned(),
        modo: ModoPublicado::Foto,
        visibilidade: VisibilidadePublicado::Publico,
        versao_senha: 1,
        dominio_proprio: None,
        origem_rel: "demo.mp4".to_owned(),
        arquivos_permitidos: vec!["demo.mp4".to_owned()],
        porta_local: None,
        permitir_embed_midia: true,
        permitir_indexacao: false,
    };
    let hash_cfg = calcular_config_hash_sha256(&cfg_pub);
    let exp_pub = exposicao_externa_autorizada(&EstadoAprovacaoPublicado {
        config: cfg_pub,
        aprovacao_hash_sha256: Some(hash_cfg),
    });

    let r206 = avaliar_requisicao_range(&RequisicaoRangeMidia {
        metodo: "GET".to_owned(),
        nome_arquivo: "demo.mp4".to_owned(),
        tipo_mime: "video/mp4".to_owned(),
        meta_fstat: meta,
        range: Some("bytes=0-1".to_owned()),
        if_range: Some(etag.clone()),
        if_none_match: None,
        sec_fetch_site: Some("cross-site".to_owned()),
        sec_fetch_mode: Some("navigate".to_owned()),
        exposicao_publicado: Some(exp_pub.clone()),
        forcar_download_attachment: false,
    })?;
    assert_eq!(r206.status, 206);
    assert!(r206.proibir_content_encoding);
    assert!(r206.remover_todos_cookies);
    assert_eq!(
        r206.cabecalhos.get("Content-Range").map(String::as_str),
        Some("bytes 0-1/100")
    );
    assert_eq!(
        r206.cabecalhos.get("Content-Length").map(String::as_str),
        Some("2")
    );
    assert_eq!(
        r206.cabecalhos.get("Accept-Ranges").map(String::as_str),
        Some("bytes")
    );
    assert_eq!(
        r206.cabecalhos
            .get("Cross-Origin-Resource-Policy")
            .map(String::as_str),
        Some("cross-origin")
    );

    // Weak ETag `W/"..."` em If-Range -> 200 completo (não serve 206!).
    let r_weak = avaliar_requisicao_range(&RequisicaoRangeMidia {
        metodo: "GET".to_owned(),
        nome_arquivo: "demo.mp4".to_owned(),
        tipo_mime: "video/mp4".to_owned(),
        meta_fstat: meta,
        range: Some("bytes=0-1".to_owned()),
        if_range: Some(format!("W/{etag}")),
        if_none_match: None,
        sec_fetch_site: None,
        sec_fetch_mode: None,
        exposicao_publicado: None,
        forcar_download_attachment: true,
    })?;
    assert_eq!(r_weak.status, 200);
    assert_eq!(
        r_weak.cabecalhos.get("Content-Length").map(String::as_str),
        Some("100")
    );
    assert_eq!(
        r_weak
            .cabecalhos
            .get("Cross-Origin-Resource-Policy")
            .map(String::as_str),
        Some("same-origin")
    );
    assert_eq!(
        r_weak
            .cabecalhos
            .get("Content-Disposition")
            .map(String::as_str),
        Some("attachment; filename=\"demo.mp4\"")
    );

    // `If-None-Match` -> 304.
    let r304 = avaliar_requisicao_range(&RequisicaoRangeMidia {
        metodo: "GET".to_owned(),
        nome_arquivo: "demo.mp4".to_owned(),
        tipo_mime: "video/mp4".to_owned(),
        meta_fstat: meta,
        range: None,
        if_range: None,
        if_none_match: Some(etag),
        sec_fetch_site: None,
        sec_fetch_mode: None,
        exposicao_publicado: None,
        forcar_download_attachment: false,
    })?;
    assert_eq!(r304.status, 304);

    // Multi-range -> 416 com `Content-Range: bytes */100`.
    let r416 = avaliar_requisicao_range(&RequisicaoRangeMidia {
        metodo: "GET".to_owned(),
        nome_arquivo: "demo.mp4".to_owned(),
        tipo_mime: "video/mp4".to_owned(),
        meta_fstat: meta,
        range: Some("bytes=0-1, 4-5".to_owned()),
        if_range: None,
        if_none_match: None,
        sec_fetch_site: None,
        sec_fetch_mode: None,
        exposicao_publicado: None,
        forcar_download_attachment: false,
    })?;
    assert_eq!(r416.status, 416);
    assert_eq!(
        r416.cabecalhos.get("Content-Range").map(String::as_str),
        Some("bytes */100")
    );

    // Concorrência: 8 por chave, 64 globais, poda de chaves vazias e RLIMIT_NOFILE >= 256.
    let mut streams = ControladorStreamsRange::novo();
    for _ in 0..RANGE_MAX_STREAMS_SESSAO_OU_IP {
        streams.adquirir("ip-1")?;
    }
    let e_8 = esperar_erro(streams.adquirir("ip-1"))?;
    assert_eq!(e_8.status, 429);
    assert_eq!(e_8.codigo, ERRO_RANGE_LIMITE_STREAMS);
    for _ in 0..RANGE_MAX_STREAMS_SESSAO_OU_IP {
        streams.liberar("ip-1");
    }
    assert_eq!(streams.chaves_ativas(), 0);
    assert_eq!(streams.total_global(), 0);

    validar_rlimit_nofile_streams(RANGE_MAX_STREAMS_GLOBAIS * 4)?;
    assert_eq!(
        esperar_erro(validar_rlimit_nofile_streams(
            RANGE_MAX_STREAMS_GLOBAIS * 4 - 1
        ))?
        .codigo,
        ERRO_RANGE_RLIMIT_INSUFICIENTE
    );

    Ok(())
}

// ── 9. C4-33: Prévia HTML Isolada no Domínio 2 ──────────────────────────────────────────────

#[test]
fn c4_33_previa_html_isolada_bilhete_csp_e_bloqueio_c5_07() -> Res {
    let r1 = derivar_rotulo_previa_isolada(
        SEGREDO_APP_A,
        "ana@exemplo.invalid",
        "trabalho",
        "relatorios",
    )?;
    let r2 = derivar_rotulo_previa_isolada(
        SEGREDO_APP_A,
        "bob@exemplo.invalid",
        "trabalho",
        "relatorios",
    )?;
    assert_eq!(r1.len(), PREVIA_ROTULO_TOTAL_LEN);
    assert!(r1.starts_with("pv"));
    assert_ne!(r1, r2);

    // Colisão de rótulo -> 409.
    let e_col = esperar_erro(validar_rotulo_previa_sem_colisao(
        &r1,
        std::slice::from_ref(&r1),
        &[],
    ))?;
    assert_eq!(e_col.status, 409);
    assert_eq!(e_col.codigo, ERRO_PREVIA_COLISAO_ROTULO);

    let hash_html = sha256_hex(b"<h1>Relatorio</h1>");

    // TTL fora da faixa `30..=60 s` (incluindo 12 h) é recusado no bilhete One-Time POST Exchange!
    for ttl_ruim in [
        PREVIA_BILHETE_TTL_MIN_S - 1,
        PREVIA_BILHETE_TTL_MAX_S + 1,
        PREVIA_TTL_MAX_S,
    ] {
        let e_ttl = esperar_erro(emitir_bilhete_previa_isolada(
            SEGREDO_APP_A,
            "pub.exemplo-pub.invalid",
            "trabalho",
            "relatorios/index.html",
            &hash_html,
            "ana@exemplo.invalid",
            &[],
            &[],
            AGORA,
            Some(ttl_ruim),
        ))?;
        assert_eq!(e_ttl.status, 400);
        assert_eq!(e_ttl.codigo, ERRO_PREVIA_BILHETE_INVALIDO);
    }

    // Emissão com padrão `PREVIA_BILHETE_TTL_PADRAO_S = 45 s`, armazenado só em SHA-256.
    let mut emit = emitir_bilhete_previa_isolada(
        SEGREDO_APP_A,
        "pub.exemplo-pub.invalid",
        "trabalho",
        "relatorios/index.html",
        &hash_html,
        "ana@exemplo.invalid",
        &[],
        &[],
        AGORA,
        None,
    )?;
    assert_eq!(emit.host_previa, format!("{r1}.pub.exemplo-pub.invalid"));
    assert_eq!(
        emit.registro.expira_em - emit.registro.emitido_em,
        PREVIA_BILHETE_TTL_PADRAO_S
    );
    assert_eq!(
        emit.registro.bilhete_hash_sha256,
        sha256_hex(emit.bilhete_claro.expor().as_bytes())
    );
    let dbg = format!("{emit:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(emit.bilhete_claro.expor()));

    // Consumo CAS em uso único (`POST /_nucleo/entrar`): recuo e hash divergente falham sem consumir;
    // troca válida emite `__Host-previa_<rotulo>` (`<= 12 h`, ociosidade `<= 10 min`) e bloqueia reuso!
    let host_prev = emit.host_previa.clone();
    let bilhete_str = emit.bilhete_claro.expor().to_owned();

    let e_recuo_bilh = esperar_erro(consumir_bilhete_previa_isolada(
        &mut emit.registro,
        &bilhete_str,
        &host_prev,
        "trabalho",
        "relatorios/index.html",
        &hash_html,
        "ana@exemplo.invalid",
        AGORA - 1,
        None,
    ))?;
    assert_eq!(e_recuo_bilh.status, 401);

    let e_hash_bilh = esperar_erro(consumir_bilhete_previa_isolada(
        &mut emit.registro,
        &bilhete_str,
        &host_prev,
        "trabalho",
        "relatorios/index.html",
        &sha256_hex(b"alterado"),
        "ana@exemplo.invalid",
        AGORA + 10,
        None,
    ))?;
    assert_eq!(e_hash_bilh.status, 403);

    let mut sessao_emit = consumir_bilhete_previa_isolada(
        &mut emit.registro,
        &bilhete_str,
        &host_prev,
        "trabalho",
        "relatorios/index.html",
        &hash_html,
        "ana@exemplo.invalid",
        AGORA + 10,
        Some(PREVIA_TTL_MAX_S),
    )?;
    assert!(
        sessao_emit
            .set_cookie_previa
            .starts_with(&format!("__Host-previa_{r1}="))
    );
    assert!(!sessao_emit.set_cookie_previa.contains("Domain="));
    let dbg_sess = format!("{sessao_emit:?}");
    assert!(dbg_sess.contains("[REDACTED]"));
    assert!(!dbg_sess.contains(sessao_emit.sessao_id_claro.expor()));

    // Reuso do mesmo bilhete -> 401!
    let e_reuso = esperar_erro(consumir_bilhete_previa_isolada(
        &mut emit.registro,
        &bilhete_str,
        &host_prev,
        "trabalho",
        "relatorios/index.html",
        &hash_html,
        "ana@exemplo.invalid",
        AGORA + 15,
        None,
    ))?;
    assert_eq!(e_reuso.status, 401);
    assert_eq!(e_reuso.codigo, ERRO_PREVIA_BILHETE_INVALIDO);

    // Validação da sessão `__Host-previa_*`: ok (atualiza ultimo_uso_em), hash divergente (403),
    // ocioso > 10 min (401), recuo (401), revogação imediata (401).
    let sid_str = sessao_emit.sessao_id_claro.expor().to_owned();
    validar_sessao_previa_isolada(
        &mut sessao_emit.sessao,
        &sid_str,
        &host_prev,
        "trabalho",
        "relatorios/index.html",
        &hash_html,
        "ana@exemplo.invalid",
        AGORA + 120,
    )?;

    let e_hash = esperar_erro(validar_sessao_previa_isolada(
        &mut sessao_emit.sessao,
        &sid_str,
        &host_prev,
        "trabalho",
        "relatorios/index.html",
        &sha256_hex(b"alterado"),
        "ana@exemplo.invalid",
        AGORA + 150,
    ))?;
    assert_eq!(e_hash.status, 403);
    assert_eq!(e_hash.codigo, ERRO_PREVIA_BILHETE_INVALIDO);

    let e_ocioso = esperar_erro(validar_sessao_previa_isolada(
        &mut sessao_emit.sessao,
        &sid_str,
        &host_prev,
        "trabalho",
        "relatorios/index.html",
        &hash_html,
        "ana@exemplo.invalid",
        AGORA + 120 + PREVIA_OCIOSIDADE_MAX_S + 1,
    ))?;
    assert_eq!(e_ocioso.status, 401);

    let e_recuo = esperar_erro(validar_sessao_previa_isolada(
        &mut sessao_emit.sessao,
        &sid_str,
        &host_prev,
        "trabalho",
        "relatorios/index.html",
        &hash_html,
        "ana@exemplo.invalid",
        AGORA + 119,
    ))?;
    assert_eq!(e_recuo.status, 401);

    revogar_sessao_previa_isolada(&mut sessao_emit.sessao, AGORA + 200);
    let e_rev = esperar_erro(validar_sessao_previa_isolada(
        &mut sessao_emit.sessao,
        &sid_str,
        &host_prev,
        "trabalho",
        "relatorios/index.html",
        &hash_html,
        "ana@exemplo.invalid",
        AGORA + 201,
    ))?;
    assert_eq!(e_rev.status, 401);

    // Roteamento no host da prévia: `/_nucleo/ponte/*` e `/_nucleo/embutir` -> 404;
    // travessias e trancados C5-07 -> 404 sem oráculo; documento válido -> CSP_PREVIA_ISOLADA!
    let orig_prev = format!("https://{r1}.pub.exemplo-pub.invalid");
    for cam in [
        "/_nucleo/ponte/rascunho",
        "/_nucleo/embutir",
        "/../outra/x.html",
        "/%2e%2e/x.html",
        "/%252e%252e/x.html",
        "/.git/config",
        "/.env",
        "/.secrets/chave.pem",
    ] {
        let err = esperar_erro(avaliar_rota_previa_isolada(
            "GET",
            cam,
            true,
            true,
            &orig_prev,
            Some(&orig_prev),
            Some("same-origin"),
            0,
        ))?;
        assert_eq!(err.status, 404, "esperava 404 em {cam}");
        assert_eq!(err.codigo, ERRO_PREVIA_NAO_ENCONTRADA);
    }

    // `/_nucleo/previa/estado` desligado -> 404; ligado > 1 MiB -> 413; válido -> Ok.
    let e_desl = esperar_erro(avaliar_rota_previa_isolada(
        "GET",
        "/_nucleo/previa/estado",
        false,
        true,
        &orig_prev,
        Some(&orig_prev),
        Some("same-origin"),
        0,
    ))?;
    assert_eq!(e_desl.status, 404);
    assert_eq!(e_desl.codigo, ERRO_PREVIA_INDISPONIVEL);

    let e_1mb = esperar_erro(avaliar_rota_previa_isolada(
        "PUT",
        "/_nucleo/previa/estado",
        true,
        true,
        &orig_prev,
        Some(&orig_prev),
        Some("same-origin"),
        PREVIA_ESTADO_MAX_BYTES + 1,
    ))?;
    assert_eq!(e_1mb.status, 413);
    assert_eq!(e_1mb.codigo, ERRO_PREVIA_ESTADO_GRANDE);

    let doc = avaliar_rota_previa_isolada(
        "GET",
        "/index.html",
        false,
        true,
        &orig_prev,
        Some(&orig_prev),
        Some("same-origin"),
        0,
    )?;
    assert_eq!(
        doc.cabecalhos
            .get("Content-Security-Policy")
            .map(String::as_str),
        Some(CSP_PREVIA_ISOLADA)
    );
    assert_eq!(
        doc.cabecalhos.get("X-Frame-Options").map(String::as_str),
        Some("DENY")
    );

    Ok(())
}

// ── 10. C4-35: Plano determinístico de migração (`VACUUM INTO`, idempotência 2x) ────────────

#[test]
fn c4_35_plano_migracao_vacuum_into_integridade_e_idempotencia_2x() -> Res {
    let hash_cfg = sha256_hex(b"pub-config-demo");
    let hash_orig = sha256_hex(b"<html>demo</html>");

    // Proíbe cópia crua de `.db` aberto e `immutable=1`.
    for metodo_proibido in [
        MetodoExtracaoSqlite::CopiaCruaDbAberto,
        MetodoExtracaoSqlite::ImmutableSemWal,
    ] {
        let e = esperar_erro(validar_plano_migracao_c4(&PlanoMigracaoC4 {
            bancos_apps: vec![EntradaBancoAppMigracao {
                app_slug: "painel-vendas".to_owned(),
                caminho_origem_rel: "dados/app.db".to_owned(),
                caminho_destino_rel: "destino/app.db".to_owned(),
                dir_origem_somente_leitura: false,
                possui_wal: true,
                app_parado_ou_lock_coordenado: true,
                dados_compartilhados_area: true,
                metodo_solicitado: metodo_proibido,
            }],
            publicados: vec![],
        }))?;
        assert_eq!(e.status, 400);
        assert_eq!(e.codigo, ERRO_MIGRACAO_PLANO_INVALIDO);
    }

    // Diretório `0555` somente leitura exige staging controlado (`0700` + `O_NOFOLLOW`), não direto.
    let e_ro = esperar_erro(validar_plano_migracao_c4(&PlanoMigracaoC4 {
        bancos_apps: vec![EntradaBancoAppMigracao {
            app_slug: "painel-vendas".to_owned(),
            caminho_origem_rel: "dados/app.db".to_owned(),
            caminho_destino_rel: "destino/app.db".to_owned(),
            dir_origem_somente_leitura: true,
            possui_wal: true,
            app_parado_ou_lock_coordenado: true,
            dados_compartilhados_area: true,
            metodo_solicitado: MetodoExtracaoSqlite::VacuumIntoDireto,
        }],
        publicados: vec![],
    }))?;
    assert_eq!(e_ro.status, 400);

    // Reconstrução de publicado `foto` apenas via `git clone` -> recusada.
    let e_git = esperar_erro(validar_plano_migracao_c4(&PlanoMigracaoC4 {
        bancos_apps: vec![],
        publicados: vec![EntradaPublicadoMigracao {
            slug: "catalogo-foto".to_owned(),
            modo: ModoPublicado::Foto,
            visibilidade: VisibilidadePublicado::Publico,
            config_hash_sha256: hash_cfg.clone(),
            aprovacao_hash_sha256: Some(hash_cfg.clone()),
            origem_sha256: hash_orig.clone(),
            preserva_arvore_disco: true,
            reconstruir_so_via_git_clone: true,
        }],
    }))?;
    assert_eq!(e_git.status, 400);

    // Plano completo com 2 bancos (gravável + 0555) + 2 publicados em ordens permutadas -> idempotente 2x!
    let b1 = EntradaBancoAppMigracao {
        app_slug: "app-beta".to_owned(),
        caminho_origem_rel: "beta/app.db".to_owned(),
        caminho_destino_rel: "dst/beta.db".to_owned(),
        dir_origem_somente_leitura: true,
        possui_wal: true,
        app_parado_ou_lock_coordenado: true,
        dados_compartilhados_area: false,
        metodo_solicitado: MetodoExtracaoSqlite::StagingControladoEVacuumInto,
    };
    let b2 = EntradaBancoAppMigracao {
        app_slug: "app-alfa".to_owned(),
        caminho_origem_rel: "alfa/app.db".to_owned(),
        caminho_destino_rel: "dst/alfa.db".to_owned(),
        dir_origem_somente_leitura: false,
        possui_wal: true,
        app_parado_ou_lock_coordenado: false,
        dados_compartilhados_area: true,
        metodo_solicitado: MetodoExtracaoSqlite::VacuumIntoDireto,
    };
    let p1 = EntradaPublicadoMigracao {
        slug: "site-z".to_owned(),
        modo: ModoPublicado::Foto,
        visibilidade: VisibilidadePublicado::Publico,
        config_hash_sha256: hash_cfg.clone(),
        aprovacao_hash_sha256: Some(hash_cfg.clone()),
        origem_sha256: hash_orig.clone(),
        preserva_arvore_disco: true,
        reconstruir_so_via_git_clone: false,
    };
    let p2 = EntradaPublicadoMigracao {
        slug: "site-a".to_owned(),
        modo: ModoPublicado::Aovivo,
        visibilidade: VisibilidadePublicado::Time,
        config_hash_sha256: hash_cfg,
        aprovacao_hash_sha256: None,
        origem_sha256: hash_orig,
        preserva_arvore_disco: true,
        reconstruir_so_via_git_clone: false,
    };

    let exec_1 = validar_plano_migracao_c4(&PlanoMigracaoC4 {
        bancos_apps: vec![b1.clone(), b2.clone()],
        publicados: vec![p1.clone(), p2.clone()],
    })?;
    let exec_2 = validar_plano_migracao_c4(&PlanoMigracaoC4 {
        bancos_apps: vec![b2, b1],
        publicados: vec![p2, p1],
    })?;
    verificar_idempotencia_migracao(&exec_1, &exec_2)?;
    assert_eq!(exec_1.bancos_apps[0].app_slug, "app-alfa");
    assert_eq!(
        exec_1.bancos_apps[0].modo_arquivo_destino_octal,
        MODO_DB_COMPARTILHADO_AREA_OCTAL
    );
    assert_eq!(exec_1.bancos_apps[1].app_slug, "app-beta");
    assert_eq!(
        exec_1.bancos_apps[1].staging_modo_octal,
        Some(MODO_STAGING_MIGRACAO_OCTAL)
    );
    assert!(exec_1.bancos_apps[1].staging_no_follow);
    assert_eq!(
        exec_1.bancos_apps[1].modo_arquivo_destino_octal,
        MODO_DB_PRIVADO_OCTAL
    );

    // Verificação pós-migração: ok vs `integrity_check` / `foreign_key_check` / contagens divergentes.
    let mut tabs = BTreeMap::new();
    tabs.insert("pedidos".to_owned(), 42);
    let rel_ok = RelatorioValidacaoBancoMigrado {
        app_slug: "app-alfa".to_owned(),
        integrity_check: "ok".to_owned(),
        foreign_key_erros: 0,
        user_version_origem: 7,
        user_version_destino: 7,
        contagem_tabelas_origem: tabs.clone(),
        contagem_tabelas_destino: tabs,
        modo_arquivo_octal: MODO_DB_COMPARTILHADO_AREA_OCTAL,
    };
    validar_relatorio_pos_migracao_sqlite(&rel_ok, true)?;

    let mut rel_fk = rel_ok.clone();
    rel_fk.foreign_key_erros = 1;
    assert_eq!(
        esperar_erro(validar_relatorio_pos_migracao_sqlite(&rel_fk, true))?.codigo,
        ERRO_MIGRACAO_INTEGRIDADE_FALHOU
    );

    let mut rel_corrupt = rel_ok;
    rel_corrupt.integrity_check = "rowid 3 missing from index".to_owned();
    assert_eq!(
        esperar_erro(validar_relatorio_pos_migracao_sqlite(&rel_corrupt, true))?.status,
        422
    );

    Ok(())
}

// ── 11. C4-37: Matriz consolidada de papéis e 100% snake_case ───────────────────────────────

#[test]
fn c4_37_matriz_consolidada_papeis_aparelhos_nivel3_e_snake_case() -> Res {
    let admin_n3 = ContextoAutorizacaoC4 {
        tipo_ator: TipoAtorC4::Pessoa,
        conta: Some(ContaAcessoApp {
            estado: EstadoConta::Ativa,
            papel: PapelConta::Administrador,
            escopo_acesso: EscopoAcesso::Completo,
        }),
        escopo_aparelho: Some(EscopoAparelho::Admin),
        nivel3_validado: true,
        tela_segura: true,
        papel_area: PapelAreaC4::Administrador,
        acesso_app_autorizado: true,
        slugs_apps_autorizados: vec!["painel-vendas".to_owned()],
        hmac_app_valido: false,
    };
    let membro_op = ContextoAutorizacaoC4 {
        tipo_ator: TipoAtorC4::Pessoa,
        conta: Some(ContaAcessoApp {
            estado: EstadoConta::Ativa,
            papel: PapelConta::Usuario,
            escopo_acesso: EscopoAcesso::Completo,
        }),
        escopo_aparelho: Some(EscopoAparelho::Operacao),
        nivel3_validado: false,
        tela_segura: false,
        papel_area: PapelAreaC4::Operador,
        acesso_app_autorizado: true,
        slugs_apps_autorizados: vec!["painel-vendas".to_owned()],
        hmac_app_valido: false,
    };
    let membro_ro = ContextoAutorizacaoC4 {
        papel_area: PapelAreaC4::SomenteLeitura,
        ..membro_op.clone()
    };
    let so_apps = ContextoAutorizacaoC4 {
        tipo_ator: TipoAtorC4::Pessoa,
        conta: Some(ContaAcessoApp {
            estado: EstadoConta::Ativa,
            papel: PapelConta::Usuario,
            escopo_acesso: EscopoAcesso::SoApps,
        }),
        escopo_aparelho: Some(EscopoAparelho::Operacao),
        nivel3_validado: false,
        tela_segura: false,
        papel_area: PapelAreaC4::Nenhum,
        acesso_app_autorizado: true,
        slugs_apps_autorizados: vec!["app-a".to_owned()],
        hmac_app_valido: false,
    };
    let servico = ContextoAutorizacaoC4 {
        tipo_ator: TipoAtorC4::Servico,
        conta: None,
        escopo_aparelho: None,
        nivel3_validado: false,
        tela_segura: false,
        papel_area: PapelAreaC4::Nenhum,
        acesso_app_autorizado: false,
        slugs_apps_autorizados: vec![],
        hmac_app_valido: true,
    };
    let anonimo = ContextoAutorizacaoC4 {
        tipo_ator: TipoAtorC4::VisitanteAnonimo,
        hmac_app_valido: false,
        ..servico.clone()
    };

    // Admin N3 + tela segura pode publicar, gravar chave e liberar PUB-15.
    assert_eq!(
        avaliar_autorizacao_c4(&OperacaoC4::PublicarApp, &admin_n3)?,
        DecisaoAutorizacaoC4::Permitido
    );
    assert_eq!(
        avaliar_autorizacao_c4(&OperacaoC4::GravarOuRemoverChaveApp, &admin_n3)?,
        DecisaoAutorizacaoC4::Permitido
    );
    assert_eq!(
        avaliar_autorizacao_c4(&OperacaoC4::ExporPublicadoExterno, &admin_n3)?,
        DecisaoAutorizacaoC4::Permitido
    );

    // Admin sem N3 ou com aparelho `operacao` não pode publicar nem gravar chave.
    let mut admin_sem_n3 = admin_n3.clone();
    admin_sem_n3.nivel3_validado = false;
    assert_eq!(
        esperar_erro(avaliar_autorizacao_c4(
            &OperacaoC4::PublicarApp,
            &admin_sem_n3
        ))?
        .codigo,
        ERRO_ACESSO_NIVEL3_OBRIGATORIO
    );
    let mut admin_ap_op = admin_n3;
    admin_ap_op.escopo_aparelho = Some(EscopoAparelho::Operacao);
    assert_eq!(
        esperar_erro(avaliar_autorizacao_c4(
            &OperacaoC4::PublicarApp,
            &admin_ap_op
        ))?
        .status,
        403
    );

    // Membro operador: bloqueado em publicar (403); expor publicado sai pendente PUB-15!
    assert_eq!(
        esperar_erro(avaliar_autorizacao_c4(&OperacaoC4::PublicarApp, &membro_op))?.status,
        403
    );
    assert_eq!(
        avaliar_autorizacao_c4(&OperacaoC4::ExporPublicadoExterno, &membro_op)?,
        DecisaoAutorizacaoC4::PermitidoPendenteLiberacaoPub15
    );
    assert_eq!(
        avaliar_autorizacao_c4(&OperacaoC4::AbrirPreviaIsolada, &membro_op)?,
        DecisaoAutorizacaoC4::Permitido
    );

    // Membro somente leitura: bloqueado em mutação de publicado (403), liberado para abrir `time`.
    assert_eq!(
        esperar_erro(avaliar_autorizacao_c4(
            &OperacaoC4::GerirPublicadoTime { mutacao: true },
            &membro_ro
        ))?
        .status,
        403
    );
    assert_eq!(
        avaliar_autorizacao_c4(&OperacaoC4::AbrirPublicadoTime, &membro_ro)?,
        DecisaoAutorizacaoC4::Permitido
    );

    // `so_apps`: permitido apenas em `app-a` e fixados dele; 403 em `app-b`, publicados, prévias, telas, rascunhos.
    assert_eq!(
        avaliar_autorizacao_c4(
            &OperacaoC4::EmitirBilheteApp {
                slug: "app-a".to_owned()
            },
            &so_apps
        )?,
        DecisaoAutorizacaoC4::Permitido
    );
    for op_bloqueada in [
        OperacaoC4::EmitirBilheteApp {
            slug: "app-b".to_owned(),
        },
        OperacaoC4::VerApp {
            slug: "app-b".to_owned(),
        },
        OperacaoC4::ListarPublicados,
        OperacaoC4::AbrirPreviaIsolada,
        OperacaoC4::AbrirRascunhoConversa,
        OperacaoC4::LerTelasApps,
        OperacaoC4::UsarMcpApp,
        OperacaoC4::AbrirPublicadoSenha { via_portal: true },
    ] {
        let e = esperar_erro(avaliar_autorizacao_c4(&op_bloqueada, &so_apps))?;
        assert_eq!(e.status, 403);
        assert_eq!(e.codigo, ERRO_ACESSO_SOMENTE_APPS);
    }
    assert_eq!(
        avaliar_autorizacao_c4(
            &OperacaoC4::AbrirPublicadoSenha { via_portal: false },
            &so_apps
        )?,
        DecisaoAutorizacaoC4::PermitidoViaSenhaExterna
    );

    // `servico`: só pode aviso assinado com HMAC válido e rotas públicas; 403 em rotas humanas.
    assert_eq!(
        avaliar_autorizacao_c4(&OperacaoC4::EnviarAvisoAssinadoApp, &servico)?,
        DecisaoAutorizacaoC4::Permitido
    );
    assert_eq!(
        esperar_erro(avaliar_autorizacao_c4(&OperacaoC4::ListarApps, &servico))?.status,
        403
    );

    // Visitante anônimo: 401 em tudo autenticado, liberado em rota pública e publicado público.
    assert_eq!(
        esperar_erro(avaliar_autorizacao_c4(&OperacaoC4::ListarApps, &anonimo))?.status,
        401
    );
    assert_eq!(
        avaliar_autorizacao_c4(&OperacaoC4::AcessarRotaPublicaOuWebhookApp, &anonimo)?,
        DecisaoAutorizacaoC4::PermitidoSemIdentidade
    );
    assert_eq!(
        avaliar_autorizacao_c4(&OperacaoC4::AbrirPublicadoPublico, &anonimo)?,
        DecisaoAutorizacaoC4::PermitidoSemIdentidade
    );

    // Validação `100% snake_case` nos envelopes JSON serializados.
    let amostra = serde_json::json!({
        "operacao": OperacaoC4::ExporPublicadoExterno,
        "decisao": DecisaoAutorizacaoC4::PermitidoPendenteLiberacaoPub15,
        "estado_pub": EstadoPublicacaoApp::VerificandoSaude,
        "estado_cartao": EstadoCartaoConfirmacao::Confirmado,
        "metodo_migracao": MetodoExtracaoSqlite::StagingControladoEVacuumInto,
    });
    verificar_chaves_snake_case(&amostra)?;

    Ok(())
}

// ── 12. Regressões R2 da Auditoria (#1..#8, M1..M4, B1..B3) ───────────────────────────

fn hmac_sha256_teste(chave: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if chave.len() > 64 {
        let d = Sha256::digest(chave);
        k[..32].copy_from_slice(&d);
    } else {
        k[..chave.len()].copy_from_slice(chave);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut h1 = Sha256::new();
    h1.update(ipad);
    h1.update(msg);
    let inner = h1.finalize();
    let mut h2 = Sha256::new();
    h2.update(opad);
    h2.update(inner);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h2.finalize());
    out
}

fn base64url_teste(dados: &[u8]) -> String {
    const TAB: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(dados.len().div_ceil(3) * 4);
    for bloco in dados.chunks(3) {
        let b0 = u32::from(bloco[0]);
        let b1 = if bloco.len() > 1 {
            u32::from(bloco[1])
        } else {
            0
        };
        let b2 = if bloco.len() > 2 {
            u32::from(bloco[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TAB[((n >> 18) & 0x3f) as usize] as char);
        out.push(TAB[((n >> 12) & 0x3f) as usize] as char);
        if bloco.len() > 1 {
            out.push(TAB[((n >> 6) & 0x3f) as usize] as char);
        }
        if bloco.len() > 2 {
            out.push(TAB[(n & 0x3f) as usize] as char);
        }
    }
    out
}

#[test]
fn r2_achado_1_c4_37_bypass_so_apps_aparelho_leitura_e_fixados() -> Res {
    let so_apps_leitura = ContextoAutorizacaoC4 {
        tipo_ator: TipoAtorC4::Pessoa,
        conta: Some(ContaAcessoApp {
            estado: EstadoConta::Ativa,
            papel: PapelConta::Usuario,
            escopo_acesso: EscopoAcesso::SoApps,
        }),
        escopo_aparelho: Some(EscopoAparelho::Leitura),
        papel_area: PapelAreaC4::Nenhum,
        acesso_app_autorizado: true,
        slugs_apps_autorizados: vec!["app-a".to_owned()],
        nivel3_validado: false,
        tela_segura: false,
        hmac_app_valido: false,
    };

    // 1a. Slug malformado/reservado/travessia em VerApp e EmitirBilheteApp -> 400 ANTES de so_apps!
    for slug_ruim in ["", "fixados", "../fixados", "portal", "pv123456"] {
        let e_ver = esperar_erro(avaliar_autorizacao_c4(
            &OperacaoC4::VerApp {
                slug: slug_ruim.to_owned(),
            },
            &so_apps_leitura,
        ))?;
        assert_eq!(e_ver.status, 400, "VerApp deveria recusar slug {slug_ruim}");
        assert_eq!(e_ver.codigo, ERRO_HOSPEDAGEM_CAMINHO_INVALIDO);

        let e_bilh = esperar_erro(avaliar_autorizacao_c4(
            &OperacaoC4::EmitirBilheteApp {
                slug: slug_ruim.to_owned(),
            },
            &so_apps_leitura,
        ))?;
        assert_eq!(
            e_bilh.status, 400,
            "EmitirBilheteApp deveria recusar slug {slug_ruim}"
        );
        assert_eq!(e_bilh.codigo, ERRO_HOSPEDAGEM_CAMINHO_INVALIDO);
    }

    // 1b. `so_apps` checado ANTES de aparelho em EmitirBilheteApp (slug não autorizado -> 403 acesso.somente_apps).
    let e_so_apps_primeiro = esperar_erro(avaliar_autorizacao_c4(
        &OperacaoC4::EmitirBilheteApp {
            slug: "app-b".to_owned(),
        },
        &so_apps_leitura,
    ))?;
    assert_eq!(e_so_apps_primeiro.status, 403);
    assert_eq!(e_so_apps_primeiro.codigo, ERRO_ACESSO_SOMENTE_APPS);

    // 1c. `so_apps` com slug autorizado mas aparelho `Leitura` ainda bloqueia EmitirBilheteApp (403).
    let e_so_apps_leitura = esperar_erro(avaliar_autorizacao_c4(
        &OperacaoC4::EmitirBilheteApp {
            slug: "app-a".to_owned(),
        },
        &so_apps_leitura,
    ))?;
    assert_eq!(e_so_apps_leitura.status, 403);
    assert_eq!(e_so_apps_leitura.codigo, ERRO_ACESSO_PROIBIDO);

    // 1d. `VerApp` (GET leitura) para `so_apps` em slug autorizado continua permitido mesmo em aparelho `Leitura`.
    assert_eq!(
        avaliar_autorizacao_c4(
            &OperacaoC4::VerApp {
                slug: "app-a".to_owned(),
            },
            &so_apps_leitura,
        )?,
        DecisaoAutorizacaoC4::Permitido
    );

    // 1e. Aparelho `Leitura` bloqueado em PonteAppRascunhoOuTela, AbrirRascunhoConversa e UsarMcpApp.
    let completo_leitura = ContextoAutorizacaoC4 {
        tipo_ator: TipoAtorC4::Pessoa,
        conta: Some(ContaAcessoApp {
            estado: EstadoConta::Ativa,
            papel: PapelConta::Usuario,
            escopo_acesso: EscopoAcesso::Completo,
        }),
        escopo_aparelho: Some(EscopoAparelho::Leitura),
        papel_area: PapelAreaC4::Operador,
        acesso_app_autorizado: true,
        slugs_apps_autorizados: vec!["app-a".to_owned()],
        nivel3_validado: false,
        tela_segura: false,
        hmac_app_valido: false,
    };
    for op in [
        OperacaoC4::PonteAppRascunhoOuTela,
        OperacaoC4::AbrirRascunhoConversa,
        OperacaoC4::UsarMcpApp,
    ] {
        let e = esperar_erro(avaliar_autorizacao_c4(&op, &completo_leitura))?;
        assert_eq!(e.status, 403, "aparelho leitura deveria bloquear {op:?}");
        assert_eq!(e.codigo, ERRO_ACESSO_PROIBIDO);
    }

    // 1f. `AtualizarFixados` para não-admin exige cada slug em `slugs_apps_autorizados`.
    let usuario_operacao = ContextoAutorizacaoC4 {
        escopo_aparelho: Some(EscopoAparelho::Operacao),
        ..completo_leitura
    };
    assert_eq!(
        avaliar_autorizacao_c4(
            &OperacaoC4::AtualizarFixados {
                slugs: vec!["app-a".to_owned()],
            },
            &usuario_operacao,
        )?,
        DecisaoAutorizacaoC4::Permitido
    );
    let e_fix_nao_aut = esperar_erro(avaliar_autorizacao_c4(
        &OperacaoC4::AtualizarFixados {
            slugs: vec!["app-a".to_owned(), "app-secreto".to_owned()],
        },
        &usuario_operacao,
    ))?;
    assert_eq!(e_fix_nao_aut.status, 403);
    assert_eq!(e_fix_nao_aut.codigo, ERRO_APP_FIXADOS_NAO_AUTORIZADO);

    Ok(())
}

#[test]
fn r2_achado_2_e_7_e_m1_c4_15_c4_18_c4_19() -> Res {
    // Achado #2: executável relativo/shell em `app_timer` é bloqueado pela validação C6.
    let chave_aprov = ChaveAprovacao::de_bytes([0x33u8; 32]);
    let err_exe = esperar_erro(planejar_sincronizacao_timers_app(
        "painel-vendas",
        "admin@exemplo.invalid",
        Some("trabalho"),
        &[],
        &[TarefaPeriodicaApp {
            id: "job_rel".to_owned(),
            titulo: "Relativo".to_owned(),
            cron: None,
            intervalo_min: Some(10),
            comando: vec!["./evil.sh".to_owned()],
            timeout_min: 5,
            recuperar_perdida: false,
        }],
        &[],
        DESAFIO_N3_HASH,
        &chave_aprov,
    ))?;
    assert_eq!(err_exe.status, 400);
    assert_eq!(err_exe.codigo, ERRO_APP_MANIFESTO_INVALIDO);

    // Achado #7: cauda de log > 16 KiB preserva os ÚLTIMOS bytes sem quebrar UTF-8 multibyte.
    let manifesto = manifesto_valido()?;
    let chaves_ok = vec!["STRIPE_KEY".to_owned()];
    let allowlist = vec!["sqlite3".to_owned()];
    let mut maq = MaquinaPublicacaoApp::iniciar(
        "painel-vendas",
        &manifesto,
        6,
        Some(5),
        false,
        &chaves_ok,
        &allowlist,
        "op-pub-6",
        Some("op-pkg-6"),
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    )?;

    // Achado M1 (parte 1): `validar_plano_staging` recusa `%2e%2e/...` e `%252e%252e/...`.
    for trav_pct in ["%2e%2e/segredo.txt", "sub/%252e%252e/env", "a%2fb"] {
        let e_st = esperar_erro(maq.validar_plano_staging(&[EntradaArquivoStaging {
            caminho_rel: trav_pct.to_owned(),
            eh_symlink: false,
            symlink_escapa_pasta: false,
        }]))?;
        assert_eq!(e_st.status, 400);
        assert_eq!(e_st.codigo, ERRO_APP_STAGING_PROIBIDO);
    }

    // Achado M1 (parte 2): `validar_atalho_app(PaginaEstatica)` recusa `%2e%2e/...`.
    let dominios = validar_dominios_hospedagem(
        &ConfiguracaoDominiosHospedagem {
            dominio_portal: "portal.exemplo-portal.invalid".to_owned(),
            dominio_apps: "apps.exemplo-apps.invalid".to_owned(),
            dominio_publicados: Some("pub.exemplo-pub.invalid".to_owned()),
        },
        &[],
    )?;
    for trav_pct in ["%2e%2e/segredo.html", "docs/%252e%252e/index.html"] {
        let e_at = esperar_erro(validar_atalho_app(
            &EntradaAtalhoApp {
                nome: "Manual".to_owned(),
                descricao: "Guia".to_owned(),
                tipo: TipoAtalhoApp::PaginaEstatica,
                destino: trav_pct.to_owned(),
            },
            0,
            false,
            &dominios,
            None,
        ))?;
        assert_eq!(e_at.status, 400);
        assert_eq!(e_at.codigo, ERRO_APP_ATALHO_INVALIDO);
    }

    // Continua teste do Achado #7: log com prefixo antigo + "é" multibyte na fronteira + marcador final.
    maq.iniciar_verificacao_saude()?;
    let mut log_gigante = String::from("PREFIXO_INICIAL_ANTIGO_DESCARTAR\n");
    // Preenche com caracteres UTF-8 multibyte (2 bytes cada) para cair no meio de char na fronteira 16 KiB.
    for _ in 0..9_500 {
        log_gigante.push('é');
    }
    log_gigante.push_str("\nCAUDA_FINAL_ERRO_CRITICO_999");

    let redator = RedatorSegredos::novo();
    let _ = maq.registrar_sonda_saude(
        &ResultadoSondaSaude {
            http_status: Some(500),
            latencia_ms: 50,
            timeout_atingido: false,
            processo_caiu: false,
            cauda_log_bruta: log_gigante,
        },
        &redator,
        "op-rb-6",
        "admin@exemplo.invalid",
        DESAFIO_N3_HASH,
    )?;
    assert!(maq.cauda_log_sanitizada.len() <= MAX_CAUDA_LOG_PUBLICACAO_BYTES);
    assert!(
        maq.cauda_log_sanitizada
            .ends_with("CAUDA_FINAL_ERRO_CRITICO_999")
    );
    assert!(
        !maq.cauda_log_sanitizada
            .contains("PREFIXO_INICIAL_ANTIGO_DESCARTAR")
    );

    Ok(())
}

#[test]
fn r2_achado_5_c4_21_m73_completo_em_rascunho_tela_cartao_e_url() -> Res {
    let extras = [
        ('\u{2028}', "controle"),
        ('\u{2029}', "controle"),
        ('\u{00AD}', "largura_zero"),
        ('\u{180E}', "largura_zero"),
        ('\u{034F}', "largura_zero"),
        ('\u{115F}', "largura_zero"),
        ('\u{1160}', "largura_zero"),
        ('\u{3164}', "largura_zero"),
        ('\u{FFA0}', "largura_zero"),
    ];
    let mut lim_rasc = LimitadorJanelaLru::novo(64, LIMITE_RASCUNHOS_HORA, JANELA_HORA_S);
    let mut lim_tela = LimitadorJanelaLru::novo(64, LIMITE_TELA_MINUTO, JANELA_MINUTO_S);

    for (idx, (ch, sinal_esperado)) in extras.iter().enumerate() {
        let texto = format!("Pedido{ch}123");
        let rasc = criar_rascunho_ponte(
            "painel-vendas",
            "ana@exemplo.invalid",
            "https://portal.exemplo-portal.invalid",
            &CorpoRascunhoPonte {
                texto: texto.clone(),
                enviar: None,
                auto_enviar: None,
            },
            &mut lim_rasc,
            AGORA + i64::try_from(idx).unwrap_or(0),
        )
        .map_err(|(e, _)| e)?;
        assert!(
            rasc.registro.sinais_m73.iter().any(|s| s == sinal_esperado),
            "rascunho não detectou {sinal_esperado} para U+{:04X}",
            *ch as u32
        );

        let tela = registrar_contexto_tela(
            "painel-vendas",
            "ana@exemplo.invalid",
            &CorpoContextoTelaPonte {
                titulo: Some(texto.clone()),
                detalhe: Some(format!("Det{ch}ok")),
            },
            &mut lim_tela,
            AGORA + i64::try_from(idx).unwrap_or(0),
        )
        .map_err(|(e, _)| e)?;
        assert!(
            tela.sinais_m73.iter().any(|s| s == sinal_esperado),
            "tela não detectou {sinal_esperado} para U+{:04X}",
            *ch as u32
        );
        assert!(
            tela.titulo.as_deref().is_some_and(|t| !t.contains(*ch)),
            "tela não removeu U+{:04X}",
            *ch as u32
        );

        let cartao = validar_cartao_app(
            "painel-vendas",
            "apps.exemplo-apps.invalid",
            &["/cartoes/".to_owned()],
            &CartaoAppEntrada {
                caminho_rel: "/cartoes/resumo".to_owned(),
                titulo: texto.clone(),
                altura_inicial_px: Some(240),
            },
        )?;
        assert!(
            cartao.sinais_m73.iter().any(|s| s == sinal_esperado),
            "cartao não detectou {sinal_esperado} para U+{:04X}",
            *ch as u32
        );
        assert!(!cartao.titulo.contains(*ch));

        // URL de abertura com qualquer caractere extra M-73 é bloqueada via `tem_controle_ou_m73`.
        let url_ruim = format!(
            "https://portal.exemplo-portal.invalid/conversas/nova#rascunho=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa{ch}"
        );
        assert!(
            validar_url_abertura_rascunho(&url_ruim, "https://portal.exemplo-portal.invalid")
                .is_err(),
            "URL não recusou U+{:04X}",
            *ch as u32
        );
    }
    Ok(())
}

#[test]
fn r2_achado_6_e_m4_mcp_cursor_recuo_oraculo_so_apps_e_cm28() -> Res {
    // Achado #6a: zeros à esquerda recusados em `parsear_cursor_global`.
    for ruim in ["g1:001", "g01:1", "g1:00", "g0:1", "g00:0"] {
        let e = esperar_erro(parsear_cursor_global(ruim))?;
        assert_eq!(e.status, 400);
        assert_eq!(e.codigo, ERRO_APP_MCP_CURSOR_INVALIDO);
    }
    assert_eq!(parsear_cursor_global("g1:0")?.seq, 0);
    assert_eq!(parsear_cursor_global("g1:1000")?.seq, 1000);

    let mut ger = GerenciadorVinculosMcp::novo();
    let politica = PoliticaAppAcesso {
        papeis: vec!["operador".into()],
        acesso_padrao: AcessoPadraoApp::Area,
        pessoa_tem_acesso_ativo_area: true,
    };
    let ferrs = vec![DefinicaoFerramentaMcp {
        nome: "consultar".to_owned(),
        descricao: "Consulta".to_owned(),
        exige_prova_humana: false,
        papeis_permitidos: vec![],
    }];

    // Achado #6b: `SoApps` retorna `403 acesso.somente_apps` ANTES de `mcp_habilitado`/`liberar_conversas_app` (zero oráculo).
    for (mcp_hab, lib_conv) in [(false, false), (true, false), (true, true)] {
        let e_so = esperar_erro(ger.vincular_ou_renovar(
            &SolicitacaoVinculoMcp {
                conversa_id: "conv_so".to_owned(),
                app_slug: "app-x".to_owned(),
                pessoa: "externo@exemplo.invalid".to_owned(),
                mcp_habilitado: mcp_hab,
                liberar_conversas_app: lib_conv,
                conta: ContaAcessoApp {
                    estado: EstadoConta::Ativa,
                    papel: PapelConta::Usuario,
                    escopo_acesso: EscopoAcesso::SoApps,
                },
                politica_app: politica.clone(),
                acesso_base: Some(PapelBaseApp::Operador),
                papel_custom: None,
                ferramentas_declaradas: ferrs.clone(),
                instrucoes_rel: None,
            },
            AGORA,
        ))?;
        assert_eq!(e_so.status, 403);
        assert_eq!(e_so.codigo, ERRO_ACESSO_SOMENTE_APPS);
    }

    // Achado #6c: recuo de relógio NÃO libera a 6ª vaga no teto de 5 apps por conversa!
    let conta_ok = ContaAcessoApp {
        estado: EstadoConta::Ativa,
        papel: PapelConta::Usuario,
        escopo_acesso: EscopoAcesso::Completo,
    };
    for i in 0..5 {
        let _ = ger.vincular_ou_renovar(
            &SolicitacaoVinculoMcp {
                conversa_id: "conv_recuo".to_owned(),
                app_slug: format!("app-{i}"),
                pessoa: "ana@exemplo.invalid".to_owned(),
                mcp_habilitado: true,
                liberar_conversas_app: true,
                conta: conta_ok.clone(),
                politica_app: politica.clone(),
                acesso_base: Some(PapelBaseApp::Operador),
                papel_custom: None,
                ferramentas_declaradas: ferrs.clone(),
                instrucoes_rel: None,
            },
            AGORA,
        )?;
    }
    assert_eq!(ger.ativos_na_conversa("conv_recuo", AGORA - 500), 5);
    let e_6_recuo = esperar_erro(ger.vincular_ou_renovar(
        &SolicitacaoVinculoMcp {
            conversa_id: "conv_recuo".to_owned(),
            app_slug: "app-5".to_owned(),
            pessoa: "ana@exemplo.invalid".to_owned(),
            mcp_habilitado: true,
            liberar_conversas_app: true,
            conta: conta_ok,
            politica_app: politica,
            acesso_base: Some(PapelBaseApp::Operador),
            papel_custom: None,
            ferramentas_declaradas: ferrs,
            instrucoes_rel: None,
        },
        AGORA - 500,
    ))?;
    assert_eq!(e_6_recuo.status, 422);
    assert_eq!(e_6_recuo.codigo, ERRO_APP_LIMITE_MCP_CONVERSA);

    // Achado M4: `emitir_cabecalho_mcp_contexto` e `verificar_cabecalho_mcp_contexto` validam CM-28.4
    // quando `ultima_mensagem_humana` for `Some(...)` (rejeita `Ditado`, cursor `g1:001` e hash falso).
    let casos_invalidos = [
        UltimaMensagemHumana {
            evento_seq_global: "g1:42".to_owned(),
            mensagem_humana_id: "msg_1".to_owned(),
            origem_entrada: OrigemEntradaMensagem::Ditado,
            criado_em: AGORA,
            texto_sha256: sha256_hex(b"confirmo"),
            texto: "confirmo".to_owned(),
        },
        UltimaMensagemHumana {
            evento_seq_global: "g1:001".to_owned(),
            mensagem_humana_id: "msg_2".to_owned(),
            origem_entrada: OrigemEntradaMensagem::App,
            criado_em: AGORA,
            texto_sha256: sha256_hex(b"confirmo"),
            texto: "confirmo".to_owned(),
        },
        UltimaMensagemHumana {
            evento_seq_global: "g1:42".to_owned(),
            mensagem_humana_id: "msg_3".to_owned(),
            origem_entrada: OrigemEntradaMensagem::App,
            criado_em: AGORA,
            texto_sha256: "0".repeat(64),
            texto: "confirmo".to_owned(),
        },
    ];
    for msg_invalida in casos_invalidos {
        let payload = PayloadMcpContexto {
            v: 1,
            app: "painel-vendas".to_owned(),
            pessoa: "ana@exemplo.invalid".to_owned(),
            papel: PapelConta::Usuario,
            papel_app: "operador".to_owned(),
            sessao_id: "sess_1".to_owned(),
            turno_id: "turno_2".to_owned(),
            origem_turno: "app".to_owned(),
            ultima_mensagem_humana: Some(msg_invalida.clone()),
            iat: AGORA,
            expira_em: AGORA + 60,
            nonce: "nonce_cm28".to_owned(),
        };
        assert!(emitir_cabecalho_mcp_contexto(&payload, SEGREDO_APP_A).is_err());

        // Mesmo assinando manualmente com HMAC válido, `verificar_cabecalho_mcp_contexto` deve rejeitar!
        let json_bytes = serde_json::to_vec(&payload)?;
        let p_b64 = base64url_teste(&json_bytes);
        let mac = hmac_sha256_teste(SEGREDO_APP_A, p_b64.as_bytes());
        let cab_forjado = format!("{p_b64}.{}", base64url_teste(&mac));
        let e_verif = esperar_erro(verificar_cabecalho_mcp_contexto(
            &cab_forjado,
            "painel-vendas",
            SEGREDO_APP_A,
            AGORA + 5,
        ))?;
        assert_eq!(e_verif.status, 401);

        // `validar_regra_turno_diferente` também recusa.
        assert!(
            validar_regra_turno_diferente(
                "turno_1",
                AGORA - 10,
                "g1:10",
                "turno_2",
                Some(&msg_invalida),
            )
            .is_err()
        );
    }

    Ok(())
}

#[test]
fn r2_achados_3_8_m2_m3_b1_b2_b3() -> Res {
    // Achado #3: `avaliar_requisicao_range` devolve `200 OK` (nunca `416`) para sintaxe inválida e espaços internos.
    let meta = MetadadosArquivoFstat {
        dev: 1,
        ino: 2,
        tamanho: 100,
        mtime_ns: 3,
        ctime_ns: 4,
    };
    for sintaxe_invalida in [
        "bytes=abc",
        "bytes=1-2-3",
        "bytes=-",
        "items=0-5",
        "malformed",
        "bytes=10-5",
        "bytes=0 - 1",
    ] {
        let resp = avaliar_requisicao_range(&RequisicaoRangeMidia {
            metodo: "GET".to_owned(),
            nome_arquivo: "demo.mp4".to_owned(),
            tipo_mime: "video/mp4".to_owned(),
            meta_fstat: meta,
            range: Some(sintaxe_invalida.to_owned()),
            if_range: None,
            if_none_match: None,
            sec_fetch_site: None,
            sec_fetch_mode: None,
            exposicao_publicado: None,
            forcar_download_attachment: false,
        })?;
        assert_eq!(
            resp.status, 200,
            "esperava 200 OK para Range inválido '{sintaxe_invalida}'"
        );
        assert_eq!(
            resp.cabecalhos.get("Content-Length").map(String::as_str),
            Some("100")
        );
    }

    // Achado #8: `validar_fixados_pessoa` elimina oráculo de existência para `so_apps`.
    let e_existe = esperar_erro(validar_fixados_pessoa(
        EscopoAcesso::SoApps,
        Some(EscopoAparelho::Operacao),
        &["app-existente-privado".to_owned()],
        &["app-autorizado".to_owned()],
        &[
            "app-autorizado".to_owned(),
            "app-existente-privado".to_owned(),
        ],
    ))?;
    let e_nao_existe = esperar_erro(validar_fixados_pessoa(
        EscopoAcesso::SoApps,
        Some(EscopoAparelho::Operacao),
        &["app-fantasma-inexistente".to_owned()],
        &["app-autorizado".to_owned()],
        &[
            "app-autorizado".to_owned(),
            "app-existente-privado".to_owned(),
        ],
    ))?;
    assert_eq!(e_existe.status, 403);
    assert_eq!(e_nao_existe.status, 403);
    assert_eq!(e_existe.codigo, ERRO_ACESSO_SOMENTE_APPS);
    assert_eq!(e_nao_existe.codigo, ERRO_ACESSO_SOMENTE_APPS);

    // Achado M2: `OPTIONS` -> 403 no topo da prévia, `origin` validado em PUT mesmo com same-origin,
    // e `%` residual bloqueado (`/%25252e%25252e/...`).
    let orig_prev = "https://pvabcdefghijklmnopqrstuvwxyz.pub.exemplo-pub.invalid";
    for rota in [
        "/index.html",
        "/_nucleo/previa/estado",
        "/_nucleo/ponte/tela",
    ] {
        let e_opt = esperar_erro(avaliar_rota_previa_isolada(
            "OPTIONS",
            rota,
            false,
            false,
            orig_prev,
            Some("https://externo.invalid"),
            Some("cross-site"),
            0,
        ))?;
        assert_eq!(e_opt.status, 403, "OPTIONS deveria devolver 403 em {rota}");
        assert_eq!(e_opt.codigo, ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA);
    }
    let e_put_orig = esperar_erro(avaliar_rota_previa_isolada(
        "PUT",
        "/_nucleo/previa/estado",
        true,
        true,
        orig_prev,
        Some("https://atacante.invalid"),
        Some("same-origin"),
        128,
    ))?;
    assert_eq!(e_put_orig.status, 403);
    assert_eq!(e_put_orig.codigo, ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA);

    assert!(!caminho_previa_confinado_valido(
        "/%25252e%25252e/segredo.txt"
    ));
    let e_pct = esperar_erro(avaliar_rota_previa_isolada(
        "GET",
        "/%25252e%25252e/segredo.txt",
        true,
        true,
        orig_prev,
        Some(orig_prev),
        Some("same-origin"),
        0,
    ))?;
    assert_eq!(e_pct.status, 404);
    assert_eq!(e_pct.codigo, ERRO_PREVIA_NAO_ENCONTRADA);

    // Achado M3: `cifrar_chave_app` zera `SegredoZeroizado` mesmo quando `escopo_cofre_app(slug)` falha!
    let cofre = Cofre::novo("chave-mestra-teste-r2-32-bytes!!");
    let decls = vec![ChaveDeclaradaApp {
        nome: "STRIPE_KEY".to_owned(),
        obrigatoria: true,
        descricao: "Chave".to_owned(),
    }];
    let mut segredo = SegredoZeroizado::novo("sk_live_segredo_que_deve_zerar".to_owned());
    let e_slug_err = esperar_erro(cifrar_chave_app(
        &cofre,
        "../slug-invalido",
        "STRIPE_KEY",
        &mut segredo,
        &decls,
        true,
        true,
        true,
    ))?;
    assert_eq!(e_slug_err.status, 400);
    assert!(segredo.is_empty());
    assert!(segredo.expor().is_empty());

    // Achado B1: `Sec-WebSocket-Key` exige base64 canônica de 16 bytes (rejeita `========================` e 4 bits baixos != 0).
    let base_ws = RequisicaoHandshakeWebSocket {
        app_slug: "painel-vendas".to_owned(),
        websocket_habilitado: true,
        origem_esperada_app: "https://painel-vendas.apps.exemplo-apps.invalid".to_owned(),
        origin: Some("https://painel-vendas.apps.exemplo-apps.invalid".to_owned()),
        cabecalho_upgrade: Some("websocket".to_owned()),
        cabecalho_connection: Some("Upgrade".to_owned()),
        sec_websocket_version: Some("13".to_owned()),
        sec_websocket_key: None,
        sessao_app_valida: true,
        inscrito_derrubar_antes_bd: true,
        query: None,
        cabecalhos_cliente: vec![],
        cookies_proprios: vec![],
        conta: ContaAcessoApp {
            estado: EstadoConta::Ativa,
            papel: PapelConta::Usuario,
            escopo_acesso: EscopoAcesso::Completo,
        },
        politica: PoliticaAppAcesso {
            papeis: vec!["operador".into()],
            acesso_padrao: AcessoPadraoApp::Area,
            pessoa_tem_acesso_ativo_area: true,
        },
        acesso_base: Some(PapelBaseApp::Operador),
        papel_custom: None,
        dados_identidade: DadosIdentidadeApp {
            app: "painel-vendas".to_owned(),
            pessoa: "ana@exemplo.invalid".to_owned(),
            nome: "Ana".to_owned(),
            papel: PapelConta::Usuario,
            papel_app: "operador".to_owned(),
            usuario_so: Some("ana".to_owned()),
            areas: None,
            sessao_ref: "0123456789abcdef".to_owned(),
        },
        tema: TemaNucleo::Claro,
        ip_cliente: "198.51.100.1".to_owned(),
        conexoes_ativas_pessoa_app: 0,
        conexoes_ativas_app: 0,
        limite_conexoes_pessoa_app: None,
        limite_conexoes_app: None,
    };
    for key_ruim in [
        "========================",
        "dGhlIHNhbXBsZSBub25jZR==",
        "dGhlIHNhbXBsZSBub25jZQ=A",
        "dGhlIHNhbXBsZSBub25jZ==",
        "dGhlIHNhbXBsZSBub25jZQ=",
    ] {
        let mut req = base_ws.clone();
        req.sec_websocket_key = Some(key_ruim.to_owned());
        let e_ws = esperar_erro(validar_handshake_websocket(
            &req,
            SEGREDO_APP_A,
            AGORA,
            "sessao:1",
            None,
        ))?;
        assert_eq!(
            e_ws.status, 400,
            "Sec-WebSocket-Key inválida '{key_ruim}' deveria falhar"
        );
        assert_eq!(e_ws.codigo, ERRO_APP_WS_HANDSHAKE_INVALIDO);
    }
    let mut req_ok = base_ws;
    req_ok.sec_websocket_key = Some("AAAAAAAAAAAAAAAAAAAAAA==".to_owned());
    let _ = validar_handshake_websocket(&req_ok, SEGREDO_APP_A, AGORA, "sessao:1", None)?;

    // Achado B2: `validar_plano_migracao_c4` recusa `caminho_destino_rel` duplicado e exige lock/staging mesmo com `possui_wal = false`.
    let e_dup_dest = esperar_erro(validar_plano_migracao_c4(&PlanoMigracaoC4 {
        bancos_apps: vec![
            EntradaBancoAppMigracao {
                app_slug: "app-um".to_owned(),
                caminho_origem_rel: "a/dados.db".to_owned(),
                caminho_destino_rel: "mesmo/destino.db".to_owned(),
                dir_origem_somente_leitura: false,
                possui_wal: false,
                app_parado_ou_lock_coordenado: true,
                dados_compartilhados_area: false,
                metodo_solicitado: MetodoExtracaoSqlite::VacuumIntoDireto,
            },
            EntradaBancoAppMigracao {
                app_slug: "app-dois".to_owned(),
                caminho_origem_rel: "b/dados.db".to_owned(),
                caminho_destino_rel: "mesmo/destino.db".to_owned(),
                dir_origem_somente_leitura: false,
                possui_wal: false,
                app_parado_ou_lock_coordenado: true,
                dados_compartilhados_area: false,
                metodo_solicitado: MetodoExtracaoSqlite::VacuumIntoDireto,
            },
        ],
        publicados: vec![],
    }))?;
    assert_eq!(e_dup_dest.status, 409);
    assert_eq!(e_dup_dest.codigo, ERRO_MIGRACAO_PLANO_INVALIDO);

    let e_sem_lock_sem_wal = esperar_erro(validar_plano_migracao_c4(&PlanoMigracaoC4 {
        bancos_apps: vec![EntradaBancoAppMigracao {
            app_slug: "app-um".to_owned(),
            caminho_origem_rel: "a/dados.db".to_owned(),
            caminho_destino_rel: "destino/a.db".to_owned(),
            dir_origem_somente_leitura: true,
            possui_wal: false,
            app_parado_ou_lock_coordenado: false,
            dados_compartilhados_area: false,
            metodo_solicitado: MetodoExtracaoSqlite::StagingControladoEVacuumInto,
        }],
        publicados: vec![],
    }))?;
    assert_eq!(e_sem_lock_sem_wal.status, 400);
    assert_eq!(e_sem_lock_sem_wal.codigo, ERRO_MIGRACAO_PLANO_INVALIDO);

    // Achado B3: `confirmar_exclusao_app` exige `desafio_n3_hash` distinto do código do passo 1.
    let mut prep_b3 = preparar_exclusao_app(
        "painel-vendas",
        "admin@exemplo.invalid",
        true,
        0,
        true,
        AGORA,
    )?;
    let cod_p1 = prep_b3.codigo_claro.expor().to_owned();
    let hash_p1 = prep_b3.registro.codigo_hash_sha256.clone();
    let e_b3 = esperar_erro(confirmar_exclusao_app(
        &mut prep_b3.registro,
        "painel-vendas",
        "admin@exemplo.invalid",
        &RequisicaoConfirmarExclusao {
            confirmacao_codigo: cod_p1,
            confirmar_slug: "painel-vendas".to_owned(),
            apagar_dados: true,
            confirmar_apagar_dados: true,
            nivel3_validado: true,
            desafio_n3_hash: hash_p1,
        },
        "op-del-b3",
        AGORA + 10,
    ))?;
    assert_eq!(e_b3.status, 403);
    assert_eq!(e_b3.codigo, ERRO_ACESSO_NIVEL3_OBRIGATORIO);
    assert!(prep_b3.registro.consumido_em.is_none());

    Ok(())
}
