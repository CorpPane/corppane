use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_desktop_core::base::Cofre;
use nucleo_desktop_core::base::{
    SegredoTexto, codificar_base64url_sem_padding, decodificar_base64url_sem_padding, sha256_hex,
};
use nucleo_desktop_core::{
    ATALHO_GLOBAL_CAIXA, ATALHO_GLOBAL_POR_TI, AcaoAtalho, AcaoFecharSemRisco, AcaoMenuBandeja,
    AlgoritmoChave, ArtefatosLegadoM4, AssinadorChaveAparelho, CACHE_CONTROL_NO_STORE,
    CORP_SAME_ORIGIN, CSP_CONTEUDO, CSP_PREVIA, ClasseMidia, ClienteHttpDesktop,
    ClienteUploadDesktop, CodigoCurtoPareamento, CofreCredenciaisDesktop, CorPontoBandeja,
    CredenciaisSessao, DecisaoFechamento, DecisaoJanelaNovaFilha, DecisaoNavegacao, DestinoUpload,
    ENV_WEBVIEW2_ARGS, ErroDesktop, EscopoAparelho, EstadoAutosaveDesktop, EstadoBandeja,
    EstadoConexaoBase, EstadoFechamentoM4, EstadoItemFila, FilaOfflineDesktop, FocoAtivoJanela,
    FutDesktopCore, GeometriaJanela, GerenciadorSessaoDesktop, ItemFilaDescriptografado,
    ItemLoteNivel3, LancadorUsoUnico, LimpadorCacheDesktop, MAX_BYTES_ARQUIVO_DND,
    MAX_CHUNK_UPLOAD_BYTES, MAX_IDADE_FILA_OFFLINE_S, METADE_ORDEM_P256, METODO_NIVEL3_APARELHO,
    MapaAtalhosDesktop, MaquinaFechamentoM4, ModoSincronizacaoRetomada, MotivoBloqueioUrl,
    NivelOperacaoOffline, ORDEM_P256, OpcaoDialogoFechamento, OrigemEntrada, OrigemViolacaoPartida,
    ParametrosSasPareamento, PedidoConfirmacaoNivel3Js, PedidoEnfileirarOffline,
    PedidoPareamentoCodigoCurto, PermissaoPartida, PoliticaFalhaLote, PoliticaUrlDesktop,
    REFERRER_POLICY_NO_REFERRER, RastreadorEntregaA4, RebaixamentoOrigem, RegistroDndOpaco,
    RelogioDesktop, RequisicaoApiDesktop, RequisicaoHttpDesktop, RequisicaoMidiaLocal,
    RespostaHttpDesktop, RespostaMidiaBruta, RespostaSondaToken, ResultadoEnvioItem,
    ResumoAbaAutosave, ResumoDesafioNivel3Servidor, RetanguloMonitor, RiscoFechamento,
    SessaoUploadCriada, SondaTokenLegado, TipoItemFilaOffline, TokenLegadoEncontrado,
    TopologiaDesktop, TransportadorFilaOffline, VerificadorAssinaturaServidor,
    VerificadorEd25519Servidor, X_CONTENT_TYPE_OPTIONS_NOSNIFF, X_DNS_PREFETCH_CONTROL_OFF,
    assinar_para_servidor, assinatura_aparelho_para_servidor, avaliar_fechamento, calcular_ath,
    calcular_compromisso_pareamento, calcular_hash_codigo_curto, calcular_hash_item_lote_canonico,
    calcular_hash_lote_ordenado, carregar_autosave, confirmar_nivel3, construir_prova_dpop,
    derivar_sas_4_digitos, deve_suprimir_atalhos_janela, executar_lote_nivel3_pos_confirmacao,
    executar_pareamento_commit_reveal, extrair_rascunho_url_portal, inspecionar_payload_dpop,
    interceptar_janela_nova_filha, montar_mensagem_commit_servidor,
    montar_mensagem_nivel3_aparelho, montar_mensagem_prova_posse, motivo_servidor_nivel3,
    normalizar_resposta_midia, parsear_cursor_publico, parsear_e_validar_atalho,
    planejar_retomada_pos_suspensao, prazo_efetivo_nivel3, preparar_metadados_a4,
    preparar_metadados_a4_obrigatorio, preparar_requisicao_midia, rebaixar_origem, s_baixo_p256,
    salvar_autosave_atomico, sanitizar_nome_arquivo_m73, satisfaz_prova_2_passos,
    tentar_alterar_origem, validar_abrir_externo, validar_caminho_abrir_explorer,
    validar_etag_forte, validar_geometria_contra_monitores, validar_navegacao_filha_app,
    validar_navegacao_filha_app_com_lancador, validar_navegacao_filha_externa,
    validar_navegacao_principal, validar_rota_api_desktop, validar_url_estrita_w2,
    verificar_guarda_partida, verificar_guarda_partida_os,
};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use tempfile::TempDir;

type Res = Result<(), Box<dyn std::error::Error>>;

fn permissao_partida_limpa() -> Result<PermissaoPartida, Box<dyn std::error::Error>> {
    verificar_guarda_partida(&["orquestrador-desktop"], &[("LANG", "pt_BR.UTF-8")])
        .map_err(|v| Box::new(v.para_erro()) as Box<dyn std::error::Error>)
}

fn politica_padrao() -> Result<PoliticaUrlDesktop, Box<dyn std::error::Error>> {
    Ok(PoliticaUrlDesktop::nova(
        "portal.exemplo",
        None,
        "apps-isolados.exemplo",
    )?)
}

// =========================================================================
// 1. seguranca_url.rs — W-2 (13 vetores M-13), lançador uso único e #rascunho
// =========================================================================

#[test]
fn seguranca_url_bloqueia_todos_os_13_vetores_maliciosos_e_hosts_locais() -> Res {
    let pol = politica_padrao()?;

    // Os 13 vetores obrigatórios M-13 / Sec-W2 contra o host do portal / app
    let vetor_prefixo_evil = "https://portal.exemplo.evil.exemplo/caixa";
    let vetores_sempre_invalidos = [
        "https://portal.exemplo@evil.exemplo/caixa",
        "https://portal%2eexemplo/caixa",
        "https://portal.exemplo/%2e%2e/segredo",
        "HTTPS://portal.exemplo/caixa",
        "https://PoRtAl.ExEmPlO/caixa",
        "https://portal.exemplo:444/caixa",
        "https://portal.exemplo:/caixa",
        "http://portal.exemplo/caixa",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "blob:https://portal.exemplo/1234",
        "file:///etc/passwd",
        "intent://abrir/#Intent;scheme=https;end",
        "orquestrador://parear?codigo=1234",
        "https://portal.c\u{03BF}m/caixa", // ômicron grego (homógrafo IDN)
        "https://xn--portal-0ca.exemplo/caixa",
    ];

    // Todos os 13 vetores (incl. <host>.evil) bloqueados no portal, na principal e na filha de app
    for vetor in std::iter::once(vetor_prefixo_evil).chain(vetores_sempre_invalidos) {
        assert!(
            validar_url_estrita_w2(vetor, Some(&pol.host_portal), None).is_err(),
            "vetor M-13 deveria ser bloqueado no portal: {vetor}"
        );
        assert!(
            matches!(
                validar_navegacao_principal(vetor, &pol),
                DecisaoNavegacao::Bloquear(_)
            ),
            "vetor M-13 deveria ser bloqueado na principal: {vetor}"
        );
        assert!(
            matches!(
                validar_navegacao_filha_app(vetor, &pol, "caixa"),
                DecisaoNavegacao::Bloquear(_)
            ),
            "vetor M-13 deveria ser bloqueado na filha app: {vetor}"
        );
    }

    // Todos os vetores estruturalmente inválidos também bloqueados na filha externa e abrirExterno
    for vetor in vetores_sempre_invalidos {
        assert!(
            matches!(
                validar_navegacao_filha_externa(vetor, &pol),
                DecisaoNavegacao::Bloquear(_)
            ),
            "vetor M-13 deveria ser bloqueado na filha externa: {vetor}"
        );
        assert!(
            validar_abrir_externo(vetor).is_err(),
            "vetor M-13 deveria ser bloqueado em abrirExterno: {vetor}"
        );
    }

    // Bloqueio explícito de hosts/esquemas Tauri, localhost e 127.0.0.1
    let locais_bloqueados = [
        "https://tauri.localhost/",
        "http://tauri.localhost/",
        "https://ipc.localhost/",
        "http://ipc.localhost/",
        "tauri://localhost/index.html",
        "ipc://localhost/cmd",
        "asset://localhost/arquivo",
        "https://sub.localhost/teste",
        "https://127.0.0.1/api",
        "https://[::1]/api",
    ];

    for url in locais_bloqueados {
        assert!(
            validar_abrir_externo(url).is_err(),
            "host/esquema interno deveria ser bloqueado em abrirExterno: {url}"
        );
        assert!(
            matches!(
                validar_navegacao_filha_app(url, &pol, "caixa"),
                DecisaoNavegacao::Bloquear(_)
            ),
            "host/esquema interno deveria ser bloqueado na filha app: {url}"
        );
        assert!(
            matches!(
                validar_navegacao_filha_externa(url, &pol),
                DecisaoNavegacao::Bloquear(_)
            ),
            "host/esquema interno deveria ser bloqueado na filha externa: {url}"
        );
    }

    // Casos válidos
    assert!(matches!(
        validar_navegacao_principal("https://portal.exemplo/conversas/123", &pol),
        DecisaoNavegacao::Permitir(_)
    ));
    assert!(matches!(
        validar_navegacao_filha_app("https://caixa.apps-isolados.exemplo/painel", &pol, "caixa"),
        DecisaoNavegacao::Permitir(_)
    ));
    // Filha de app NÃO pode navegar para outro app nem para a origem do portal
    assert_eq!(
        validar_navegacao_filha_app("https://portal.exemplo/apps/outro/abrir", &pol, "caixa"),
        DecisaoNavegacao::Bloquear(MotivoBloqueioUrl::OrigemPortalBloqueadaNaFilha)
    );
    assert_eq!(
        validar_navegacao_filha_app("https://outro.apps-isolados.exemplo/", &pol, "caixa"),
        DecisaoNavegacao::Bloquear(MotivoBloqueioUrl::HostNaoAutorizado)
    );
    assert!(validar_abrir_externo("https://docs.rs/tokio/latest").is_ok());

    Ok(())
}

#[test]
fn lancador_uso_unico_desarma_no_primeiro_consumo_e_exige_strict_origin() -> Res {
    let pol = politica_padrao()?;
    let bilhete_str = "b_0123456789abcdefghijklmnopqrstuvwxyzABCDEF";
    let lancador = LancadorUsoUnico::armar(
        pol.clone(),
        "caixa",
        SegredoTexto::novo(bilhete_str.to_string()),
        1_700_000_060,
    )?;

    assert!(lancador.esta_armado());
    // Debug nunca vaza bilhete
    let dbg_lanc = format!("{lancador:?}");
    assert!(!dbg_lanc.contains(bilhete_str));

    // Recusa outro slug ou URL com query/fragmento sem consumir
    let err_outro =
        lancador.consumir_para_url("https://portal.exemplo/apps/outro/abrir", 1_700_000_010);
    assert!(err_outro.is_err());
    assert!(lancador.esta_armado());

    let err_query =
        lancador.consumir_para_url("https://portal.exemplo/apps/caixa/abrir?x=1", 1_700_000_010);
    assert!(err_query.is_err());
    assert!(lancador.esta_armado());

    // 1º consumo válido -> gera HTML POST Exchange + Referrer-Policy: strict-origin e desarma
    let resp =
        lancador.consumir_para_url("https://portal.exemplo/apps/caixa/abrir", 1_700_000_010)?;
    assert!(!lancador.esta_armado());
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.cabecalhos.get("Referrer-Policy").map(String::as_str),
        Some("strict-origin")
    );
    assert_eq!(
        resp.cabecalhos.get("Cache-Control").map(String::as_str),
        Some("no-store")
    );
    let csp = resp
        .cabecalhos
        .get("Content-Security-Policy")
        .map(String::as_str)
        .unwrap_or("");
    assert!(csp.contains("form-action https://caixa.apps-isolados.exemplo"));
    assert!(csp.contains("script-src 'sha256-"));
    assert!(resp.html.contains("method=\"POST\""));
    assert!(
        resp.html
            .contains("action=\"https://caixa.apps-isolados.exemplo/_nucleo/entrar\"")
    );
    assert!(resp.html.contains(bilhete_str));
    assert!(!format!("{resp:?}").contains(bilhete_str));

    // 2º consumo sempre recusado com 403 lancador.ja_consumido
    let err_segundo =
        lancador.consumir_para_url("https://portal.exemplo/apps/caixa/abrir", 1_700_000_011);
    let Err(e2) = err_segundo else {
        return Err("2º consumo do lançador deveria falhar".into());
    };
    assert_eq!(e2.status, 403);
    assert_eq!(e2.codigo, "lancador.ja_consumido");

    // Lançador expirado falha com 401 e desarma
    let exp = LancadorUsoUnico::armar(
        pol,
        "caixa",
        SegredoTexto::novo(bilhete_str.to_string()),
        1_700_000_050,
    )?;
    let Err(e_exp) =
        exp.consumir_para_url("https://portal.exemplo/apps/caixa/abrir", 1_700_000_051)
    else {
        return Err("lançador expirado deveria falhar".into());
    };
    assert_eq!(e_exp.status, 401);
    assert!(!exp.esta_armado());

    Ok(())
}

#[test]
fn interceptacao_estrita_rascunho_valida_w2_e_id_128_bits() -> Res {
    let pol = politica_padrao()?;
    let id_ok = "AbCdEfGhIjKlMnOpQrStUv1234"; // 26 chars (>= 22 / >= 128 bits)
    let url_ok = format!("https://portal.exemplo/conversas/nova#rascunho={id_ok}");

    let extraido = extrair_rascunho_url_portal(&url_ok, &pol)?;
    assert_eq!(extraido.id, id_ok);

    assert_eq!(
        interceptar_janela_nova_filha(&url_ok, &pol),
        DecisaoJanelaNovaFilha::AbrirRascunhoNoPrincipal(extraido)
    );

    // Casos inválidos (id curto < 22, query, caminho errado, fragmento composto, maiúscula host)
    let invalidas = [
        "https://portal.exemplo/conversas/nova#rascunho=curto123",
        "https://portal.exemplo/conversas/nova?auto=1#rascunho=AbCdEfGhIjKlMnOpQrStUv1234",
        "https://portal.exemplo/conversas/outra#rascunho=AbCdEfGhIjKlMnOpQrStUv1234",
        "https://portal.exemplo/conversas/nova#rascunho=AbCdEfGhIjKlMnOpQrStUv1234&extra=1",
        "https://PORTAL.EXEMPLO/conversas/nova#rascunho=AbCdEfGhIjKlMnOpQrStUv1234",
        "https://portal.exemplo:444/conversas/nova#rascunho=AbCdEfGhIjKlMnOpQrStUv1234",
    ];
    for u in invalidas {
        assert!(
            extrair_rascunho_url_portal(u, &pol).is_err(),
            "rascunho inválido deveria falhar: {u}"
        );
    }

    // Outra rota do portal na filha é bloqueada; link externo válido vai pro navegador externo
    assert_eq!(
        interceptar_janela_nova_filha("https://portal.exemplo/config/conta", &pol),
        DecisaoJanelaNovaFilha::Bloquear(MotivoBloqueioUrl::OrigemPortalBloqueadaNaFilha)
    );
    assert!(matches!(
        interceptar_janela_nova_filha("https://example.org/docs", &pol),
        DecisaoJanelaNovaFilha::AbrirNoNavegadorExterno(_)
    ));
    assert!(matches!(
        interceptar_janela_nova_filha("https://tauri.localhost/x", &pol),
        DecisaoJanelaNovaFilha::Bloquear(_)
    ));

    Ok(())
}

// =========================================================================
// 2. midia_proxy.rs — allowlist GET/HEAD, CSP_CONTEUDO/CSP_PREVIA, Range, ETag
// =========================================================================

#[test]
fn midia_proxy_allowlist_cabecalhos_range_case_insensitive_e_etag_forte() -> Res {
    let mut headers = BTreeMap::new();
    headers.insert("rAnGe".to_string(), "bytes=0-1".to_string());
    headers.insert("IF-RANGE".to_string(), "\"100-200-300\"".to_string());

    let req = RequisicaoMidiaLocal {
        metodo: "GET".to_string(),
        rota: "/api/v1/areas/vendas/arquivos/conteudo?caminho=videos/clipe.mp4".to_string(),
        cabecalhos: headers,
    };
    let validada = preparar_requisicao_midia(&req)?;
    assert_eq!(validada.range.as_deref(), Some("bytes=0-1"));
    assert_eq!(validada.if_range.as_deref(), Some("\"100-200-300\""));
    assert!(matches!(validada.classe, ClasseMidia::Conteudo { .. }));

    // HEAD em /api/v1/midias/{id >= 22} e PDF página + prévia
    let midia_req = RequisicaoMidiaLocal {
        metodo: "HEAD".to_string(),
        rota: "/api/v1/midias/AbCdEfGhIjKlMnOpQrStUvWx".to_string(),
        cabecalhos: BTreeMap::new(),
    };
    assert!(preparar_requisicao_midia(&midia_req).is_ok());

    let pdf_req = RequisicaoMidiaLocal {
        metodo: "GET".to_string(),
        rota: "/api/v1/areas/financeiro/arquivos/pdf/pagina/4?caminho=fatura.pdf&escala=1.5"
            .to_string(),
        cabecalhos: BTreeMap::new(),
    };
    assert!(preparar_requisicao_midia(&pdf_req).is_ok());

    let previa_req = RequisicaoMidiaLocal {
        metodo: "GET".to_string(),
        rota: "/api/v1/areas/marketing/arquivos/previa?caminho=relatorio.html".to_string(),
        cabecalhos: BTreeMap::new(),
    };
    let previa_val = preparar_requisicao_midia(&previa_req)?;

    // Métodos proibidos
    for m in ["POST", "PUT", "PATCH", "DELETE"] {
        let r = RequisicaoMidiaLocal {
            metodo: m.to_string(),
            rota: "/api/v1/midias/AbCdEfGhIjKlMnOpQrStUvWx".to_string(),
            cabecalhos: BTreeMap::new(),
        };
        assert!(
            preparar_requisicao_midia(&r).is_err(),
            "método {m} deveria ser recusado"
        );
    }

    // Rotas proibidas, traversal, %2e/%2f/@ no path e parâmetros CM-18
    let rotas_proibidas = [
        "/api/v1/areas/vendas/arquivos/texto?caminho=a.txt",
        "/api/v1/areas/vendas/arquivos/arvore",
        "/api/v1/areas/vendas/arquivos/buscar?q=abc",
        "/api/v1/areas/vendas/arquivos/pdf/original?caminho=a.pdf",
        "/api/v1/areas/vendas/arquivos/conteudo?caminho=../segredo.txt",
        "/api/v1/areas/vendas/arquivos/conteudo?caminho=%2e%2e/segredo.txt",
        "/api/v1/areas/vendas@evil/arquivos/conteudo?caminho=a.txt",
        "/api/v1/areas/vendas%2Foutro/arquivos/conteudo?caminho=a.txt",
        "/api/v1/areas/vendas/arquivos/conteudo?caminho=a.mp4&token=segredo",
        "/api/v1/areas/vendas/arquivos/conteudo?caminho=a.mp4&ACCESS_TOKEN=segredo",
        "/api/v1/areas/vendas/arquivos/conteudo?caminho=a.mp4&bilhete=abc",
        "/api/v1/midias/curto12345",
        "https://evil.exemplo/api/v1/midias/AbCdEfGhIjKlMnOpQrStUvWx",
    ];
    for rota in rotas_proibidas {
        let r = RequisicaoMidiaLocal {
            metodo: "GET".to_string(),
            rota: rota.to_string(),
            cabecalhos: BTreeMap::new(),
        };
        assert!(
            preparar_requisicao_midia(&r).is_err(),
            "rota proibida deveria falhar: {rota}"
        );
    }

    // Multi-range e ETag fraco W/ recusados
    let mut h_multi = BTreeMap::new();
    h_multi.insert("Range".to_string(), "bytes=0-1, 4-5".to_string());
    assert!(
        preparar_requisicao_midia(&RequisicaoMidiaLocal {
            metodo: "GET".to_string(),
            rota: "/api/v1/midias/AbCdEfGhIjKlMnOpQrStUvWx".to_string(),
            cabecalhos: h_multi,
        })
        .is_err()
    );

    assert!(validar_etag_forte("\"12-34-56\"").is_ok());
    assert!(validar_etag_forte("W/\"12-34-56\"").is_err());
    assert!(validar_etag_forte("w/\"12-34-56\"").is_err());

    // Normalização de resposta 206 com ETag forte + cabeçalhos canônicos
    let mut h_srv = BTreeMap::new();
    h_srv.insert("etag".to_string(), "\"1-2-3-4-5\"".to_string());
    h_srv.insert("Content-Range".to_string(), "bytes 0-1/100".to_string());
    h_srv.insert("Accept-Ranges".to_string(), "bytes".to_string());
    h_srv.insert("Set-Cookie".to_string(), "x=vazado".to_string());
    let resp_ok = normalizar_resposta_midia(
        &validada.classe,
        RespostaMidiaBruta {
            status: 206,
            cabecalhos: h_srv,
            corpo: vec![0xAA, 0xBB],
        },
    )?;
    assert_eq!(resp_ok.status, 206);
    assert_eq!(
        resp_ok
            .cabecalhos
            .get("Content-Security-Policy")
            .map(String::as_str),
        Some(CSP_CONTEUDO)
    );
    assert_eq!(
        resp_ok
            .cabecalhos
            .get("Referrer-Policy")
            .map(String::as_str),
        Some(REFERRER_POLICY_NO_REFERRER)
    );
    assert_eq!(
        resp_ok
            .cabecalhos
            .get("Cross-Origin-Resource-Policy")
            .map(String::as_str),
        Some(CORP_SAME_ORIGIN)
    );
    assert_eq!(
        resp_ok
            .cabecalhos
            .get("X-DNS-Prefetch-Control")
            .map(String::as_str),
        Some(X_DNS_PREFETCH_CONTROL_OFF)
    );
    assert_eq!(
        resp_ok
            .cabecalhos
            .get("X-Content-Type-Options")
            .map(String::as_str),
        Some(X_CONTENT_TYPE_OPTIONS_NOSNIFF)
    );
    assert_eq!(
        resp_ok.cabecalhos.get("Cache-Control").map(String::as_str),
        Some(CACHE_CONTROL_NO_STORE)
    );
    assert!(!resp_ok.cabecalhos.contains_key("Set-Cookie"));

    // Prévia usa exatamente CSP_PREVIA
    let resp_previa = normalizar_resposta_midia(
        &previa_val.classe,
        RespostaMidiaBruta {
            status: 200,
            cabecalhos: BTreeMap::new(),
            corpo: b"<p>ok</p>".to_vec(),
        },
    )?;
    assert_eq!(
        resp_previa
            .cabecalhos
            .get("Content-Security-Policy")
            .map(String::as_str),
        Some(CSP_PREVIA)
    );

    // 206 com ETag fraco ou Content-Encoding falha
    let mut h_fraco = BTreeMap::new();
    h_fraco.insert("ETag".to_string(), "W/\"fraco\"".to_string());
    assert!(
        normalizar_resposta_midia(
            &validada.classe,
            RespostaMidiaBruta {
                status: 206,
                cabecalhos: h_fraco,
                corpo: vec![1, 2],
            }
        )
        .is_err()
    );

    let mut h_gzip = BTreeMap::new();
    h_gzip.insert("ETag".to_string(), "\"forte\"".to_string());
    h_gzip.insert("Content-Encoding".to_string(), "gzip".to_string());
    assert!(
        normalizar_resposta_midia(
            &validada.classe,
            RespostaMidiaBruta {
                status: 206,
                cabecalhos: h_gzip,
                corpo: vec![1, 2],
            }
        )
        .is_err()
    );

    // 404 sem oráculo em /api/v1/midias/{id}
    let mut h_404 = BTreeMap::new();
    h_404.insert("ETag".to_string(), "\"nao-pode-vazar\"".to_string());
    let resp_404 = normalizar_resposta_midia(
        &ClasseMidia::MidiaOpaca {
            id: "AbCdEfGhIjKlMnOpQrStUvWx".to_string(),
        },
        RespostaMidiaBruta {
            status: 404,
            cabecalhos: h_404,
            corpo: b"detalhe".to_vec(),
        },
    )?;
    assert_eq!(resp_404.status, 404);
    assert!(!resp_404.cabecalhos.contains_key("ETag"));
    assert!(resp_404.corpo.is_empty());

    // 401 aparelho_revogado aborta com código específico
    let Err(e_rev) = normalizar_resposta_midia(
        &validada.classe,
        RespostaMidiaBruta {
            status: 401,
            cabecalhos: BTreeMap::new(),
            corpo: br#"{"codigo":"aparelho_revogado"}"#.to_vec(),
        },
    ) else {
        return Err("401 aparelho_revogado deveria abortar".into());
    };
    assert_eq!(e_rev.codigo, "aparelho_revogado");

    Ok(())
}

// =========================================================================
// 3. guarda_a4.rs — cursor g1:<n>, visto_ate exclusivo da UI, origem só rebaixa
// =========================================================================

#[test]
fn guarda_a4_nao_fabrica_nem_infla_cursor_e_so_rebaixa_origem() -> Res {
    assert_eq!(parsear_cursor_publico("g1:0")?.seq_global, 0);
    assert_eq!(parsear_cursor_publico("g1:42")?.seq_global, 42);

    for invalido in ["42", "ev_42", "g2:42", "g1:", "g1:01", "g1:-1", "g1: 5", ""] {
        let Err(e) = parsear_cursor_publico(invalido) else {
            return Err(format!("cursor inválido deveria falhar: {invalido}").into());
        };
        assert_eq!(e.status, 409);
    }

    let mut rast = RastreadorEntregaA4::novo();
    rast.registrar_entregue_sse("g1:500")?;

    // UI manda cursor menor -> Rust preserva exatamente g1:120, nunca infla para g1:500
    let m1 = preparar_metadados_a4(
        Some("g1:120"),
        OrigemEntrada::App,
        true,
        RebaixamentoOrigem::Nenhum,
        &rast,
    )?;
    assert_eq!(m1.visto_ate_evento_id.as_deref(), Some("g1:120"));
    assert_eq!(m1.origem_entrada, OrigemEntrada::App);
    assert!(m1.auxiliado_por_ditado);

    // UI omite cursor -> Rust NÃO fabrica g1:500 pelo SSE
    let m2 = preparar_metadados_a4(
        None,
        OrigemEntrada::App,
        false,
        RebaixamentoOrigem::Nenhum,
        &rast,
    )?;
    assert_eq!(m2.visto_ate_evento_id, None);
    assert!(
        preparar_metadados_a4_obrigatorio(
            None,
            OrigemEntrada::App,
            false,
            RebaixamentoOrigem::Nenhum,
            &rast,
        )
        .is_err()
    );

    // Cursor acima do último entregue (g1:501 > g1:500) -> 409
    let Err(e_acima) = preparar_metadados_a4(
        Some("g1:501"),
        OrigemEntrada::App,
        false,
        RebaixamentoOrigem::Nenhum,
        &rast,
    ) else {
        return Err("cursor acima do entregue deveria falhar".into());
    };
    assert_eq!(e_acima.status, 409);

    // Rebaixamento funciona; promoção para App é recusada
    assert_eq!(
        rebaixar_origem(OrigemEntrada::App, RebaixamentoOrigem::FilaOffline),
        OrigemEntrada::FilaOffline
    );
    assert_eq!(
        rebaixar_origem(OrigemEntrada::App, RebaixamentoOrigem::Notificacao),
        OrigemEntrada::Notificacao
    );
    assert_eq!(
        rebaixar_origem(OrigemEntrada::Compartilhar, RebaixamentoOrigem::FilaOffline),
        OrigemEntrada::Compartilhar
    );
    for origem_nao_app in [
        OrigemEntrada::FilaOffline,
        OrigemEntrada::Notificacao,
        OrigemEntrada::Ditado,
        OrigemEntrada::Compartilhar,
    ] {
        let Err(e) = tentar_alterar_origem(origem_nao_app, OrigemEntrada::App) else {
            return Err("promoção para App deveria ser recusada".into());
        };
        assert_eq!(e.status, 403);
    }

    // Prova 2 passos cumulativa
    assert!(satisfaz_prova_2_passos(
        "g1:150",
        120,
        500,
        OrigemEntrada::App,
        true,
        true,
        "pessoa"
    )?);
    assert!(!satisfaz_prova_2_passos(
        "g1:150",
        120,
        500,
        OrigemEntrada::FilaOffline,
        true,
        true,
        "pessoa"
    )?);
    assert!(!satisfaz_prova_2_passos(
        "g1:150",
        120,
        500,
        OrigemEntrada::Notificacao,
        true,
        true,
        "pessoa"
    )?);
    assert!(!satisfaz_prova_2_passos(
        "g1:150",
        120,
        500,
        OrigemEntrada::App,
        true,
        true,
        "agente"
    )?);

    Ok(())
}

// =========================================================================
// 4. fila_offline.rs — SQLite cifrado, F-1..F-8, trava FIFO F-6, 409 fila.vencida
// =========================================================================

struct MockTransportadorFila {
    respostas: Mutex<BTreeMap<i64, Vec<ResultadoEnvioItem>>>,
    enviados: Mutex<Vec<(i64, String, String, OrigemEntrada)>>,
}

impl MockTransportadorFila {
    fn novo() -> Self {
        Self {
            respostas: Mutex::new(BTreeMap::new()),
            enviados: Mutex::new(Vec::new()),
        }
    }

    fn programar(&self, item_id: i64, seq: Vec<ResultadoEnvioItem>) {
        if let Ok(mut g) = self.respostas.lock() {
            g.insert(item_id, seq);
        }
    }

    fn log_enviados(&self) -> Vec<(i64, String, String, OrigemEntrada)> {
        self.enviados.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl TransportadorFilaOffline for MockTransportadorFila {
    fn enviar_item<'a>(
        &'a self,
        item: &'a ItemFilaDescriptografado,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ResultadoEnvioItem> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(mut g) = self.enviados.lock() {
                g.push((
                    item.id,
                    item.conversa_id.clone(),
                    item.idempotency_key.clone(),
                    item.origem_entrada,
                ));
            }
            if let Ok(mut g) = self.respostas.lock()
                && let Some(fila) = g.get_mut(&item.id)
                && !fila.is_empty()
            {
                return fila.remove(0);
            }
            ResultadoEnvioItem::Entregue
        })
    }
}

#[tokio::test]
async fn fila_offline_recusa_nivel3_cifra_em_repouso_trava_f6_e_vence_24h() -> Res {
    let pool = SqlitePool::connect("sqlite::memory:").await?;
    let cofre = Cofre::novo("chave-mestra-desktop-teste-0123456789abcdef");
    let perm = permissao_partida_limpa()?;
    let fila = FilaOfflineDesktop::abrir(pool.clone(), cofre, &perm, 2).await?;

    // F-1: recusa estrita de Nível 3, aprovar permissão e envio externo
    for (tipo, nivel) in [
        (
            TipoItemFilaOffline::AcaoNivel3,
            NivelOperacaoOffline::Nivel3,
        ),
        (
            TipoItemFilaOffline::MensagemConversa,
            NivelOperacaoOffline::Nivel3,
        ),
        (
            TipoItemFilaOffline::AprovarPermissao,
            NivelOperacaoOffline::Nivel2,
        ),
        (
            TipoItemFilaOffline::EnvioExterno,
            NivelOperacaoOffline::Nivel3,
        ),
    ] {
        let res = fila
            .enfileirar(PedidoEnfileirarOffline {
                conversa_id: "conv_1".to_string(),
                tipo,
                nivel,
                corpo_json: r#"{"texto":"subir prod"}"#.to_string(),
                visto_ate_evento_id: "g1:10".to_string(),
                visto_em_servidor_s: 1_000,
                criado_no_cliente_s: 1_000,
            })
            .await;
        let Err(e) = res else {
            return Err("operação proibida não deveria entrar na fila offline".into());
        };
        assert_eq!(e.status, 403);
    }

    // Enfileira M1 e M2 na conv_a, e B1 na conv_b
    let segredo_msg = "nao faca deploy hoje";
    let m1 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_a".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: format!(r#"{{"texto":"{segredo_msg}"}}"#),
            visto_ate_evento_id: "g1:50".to_string(),
            visto_em_servidor_s: 10_000,
            criado_no_cliente_s: 10_000,
        })
        .await?;
    let m2 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_a".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"texto":"pode seguir"}"#.to_string(),
            visto_ate_evento_id: "g1:50".to_string(),
            visto_em_servidor_s: 10_005,
            criado_no_cliente_s: 10_005,
        })
        .await?;
    let b1 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_b".to_string(),
            tipo: TipoItemFilaOffline::Rascunho,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"texto":"outra conversa independente"}"#.to_string(),
            visto_ate_evento_id: "g1:51".to_string(),
            visto_em_servidor_s: 10_010,
            criado_no_cliente_s: 10_010,
        })
        .await?;

    // Prova cifra em repouso: texto em claro NÃO existe no SQLite
    let row_cru = sqlx::query("SELECT corpo_cifrado FROM desktop_fila_offline WHERE id = ?1")
        .bind(m1.id)
        .fetch_one(&pool)
        .await?;
    let cifrado_sql: String = row_cru.try_get("corpo_cifrado")?;
    assert!(cifrado_sql.starts_with("v2:"));
    assert!(!cifrado_sql.contains(segredo_msg));

    // F-6: M1 falha definitivamente -> trava conv_a, M2 NÃO sai, mas B1 de conv_b SAI!
    let transp = MockTransportadorFila::novo();
    transp.programar(
        m1.id,
        vec![ResultadoEnvioItem::FalhaDefinitiva {
            status: 422,
            motivo: "conteudo invalido".to_string(),
        }],
    );

    let rel1 = fila.drenar(10_100, &transp).await?;
    assert_eq!(rel1.enviados, vec![b1.id]);
    assert_eq!(rel1.travados_f6, vec![("conv_a".to_string(), m1.id)]);
    assert_eq!(rel1.pulados_por_trava_f6, vec![m2.id]);
    assert!(fila.conversa_esta_travada("conv_a").await?);
    assert!(!fila.conversa_esta_travada("conv_b").await?);

    // Verifica F-7: B1 saiu com OrigemEntrada::FilaOffline
    let enviados = transp.log_enviados();
    assert!(
        enviados
            .iter()
            .all(|(_, _, _, o)| *o == OrigemEntrada::FilaOffline)
    );
    assert!(!enviados.iter().any(|(id, _, _, _)| *id == m2.id));

    // Ação explícita do usuário: descartar M1 destrava conv_a e permite M2 sair
    fila.descartar_item_travado(m1.id).await?;
    assert!(!fila.conversa_esta_travada("conv_a").await?);
    let rel2 = fila.drenar(10_200, &transp).await?;
    assert_eq!(rel2.enviados, vec![m2.id]);

    // F-3 + F-8: item vencido > 24 h no relógio do servidor (mesmo com relógio do cliente no futuro)
    let v1 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_c".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"texto":"velha"}"#.to_string(),
            visto_ate_evento_id: "g1:60".to_string(),
            visto_em_servidor_s: 1_000,
            criado_no_cliente_s: 999_999_999, // relógio local adulterado -> ignorado!
        })
        .await?;
    let rel_venc = fila
        .drenar(1_000 + MAX_IDADE_FILA_OFFLINE_S + 1, &transp)
        .await?;
    assert_eq!(rel_venc.vencidos_24h, vec![v1.id]);
    let item_v1 = fila
        .obter_item(v1.id)
        .await?
        .ok_or("item v1 deveria existir")?;
    assert_eq!(item_v1.estado, EstadoItemFila::Vencido);

    // Reenviar item vencido gera nova Idempotency-Key e libera trava F-6
    let nova_chave = fila.reenviar_item_travado(v1.id, "g1:80", 90_000).await?;
    assert_ne!(nova_chave, v1.idempotency_key);
    let rel_pos_reenvio = fila.drenar(90_010, &transp).await?;
    assert_eq!(rel_pos_reenvio.enviados, vec![v1.id]);

    // 401 aparelho_revogado limpa fila inteira
    let r1 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_d".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"texto":"revog"}"#.to_string(),
            visto_ate_evento_id: "g1:90".to_string(),
            visto_em_servidor_s: 90_020,
            criado_no_cliente_s: 90_020,
        })
        .await?;
    transp.programar(r1.id, vec![ResultadoEnvioItem::AparelhoRevogado401]);
    let rel_rev = fila.drenar(90_030, &transp).await?;
    assert!(rel_rev.revogado_e_limpo);
    assert!(fila.listar_pendentes().await?.is_empty());

    Ok(())
}

// =========================================================================
// 5. bandeja_estado.rs — bandeja, D-16 3 opções, hibernação, autosave, resume
// =========================================================================

#[test]
fn bandeja_protecao_fechar_autosave_atomico_geometria_e_retomada() -> Res {
    let mut b = EstadoBandeja::novo(TopologiaDesktop::No);
    assert_eq!(b.rotulo_topologia(), "Nó · VPS conectada");
    assert!(b.seletor_onde_habilitado());
    assert_eq!(b.cor_ponto(), CorPontoBandeja::Neutro);

    b.turnos_locais_ativos = 2;
    assert_eq!(b.cor_ponto(), CorPontoBandeja::Verde);
    b.por_ti_pendentes = 3;
    assert_eq!(b.cor_ponto(), CorPontoBandeja::Amarelo);
    assert_eq!(b.badge_por_ti(), Some(3));
    b.conexao_base = EstadoConexaoBase::Offline;
    assert_eq!(b.cor_ponto(), CorPontoBandeja::Vermelho);
    assert_eq!(b.rotulo_topologia(), "Nó · Offline");

    let menu = b.itens_menu();
    assert_eq!(menu.len(), 7);
    assert!(
        menu.iter()
            .any(|i| i.acao == AcaoMenuBandeja::AbrirNoNavegadorReserva)
    );
    assert!(
        menu.iter()
            .any(|i| i.acao == AcaoMenuBandeja::StatusTopologiaSomenteLeitura && !i.clicavel)
    );

    // Hibernação destrói WebView2 + filhas sem derrubar core nem turnos locais
    b.webviews_filhas_ativas = 2;
    b.hibernar_webview();
    assert!(b.webview_hibernada);
    assert_eq!(b.webviews_filhas_ativas, 0);
    assert!(b.core_ativo);
    assert_eq!(b.turnos_locais_ativos, 2);

    // Proteção ativa ao fechar: sem risco -> imediato; com risco -> 3 opções com padrão Minimizar
    assert_eq!(
        avaliar_fechamento(&RiscoFechamento::default(), true),
        DecisaoFechamento::ExecutarImediato(AcaoFecharSemRisco::HibernarNaBandeja)
    );
    let decisao_risco = avaliar_fechamento(
        &RiscoFechamento {
            turnos_locais_ativos: 1,
            abas_sujas: 2,
            ..RiscoFechamento::default()
        },
        true,
    );
    match decisao_risco {
        DecisaoFechamento::ExigirConfirmacao {
            opcoes,
            padrao,
            motivos,
        } => {
            assert_eq!(
                opcoes,
                [
                    OpcaoDialogoFechamento::MinimizarNaBandeja,
                    OpcaoDialogoFechamento::ContinuarAberto,
                    OpcaoDialogoFechamento::SalvarTudoEEncerrar,
                ]
            );
            assert_eq!(padrao, OpcaoDialogoFechamento::MinimizarNaBandeja);
            assert!(motivos.contains(&"turnos_locais_ativos".to_string()));
            assert!(motivos.contains(&"abas_sujas".to_string()));
        }
        DecisaoFechamento::ExecutarImediato(_) => {
            return Err("com risco ativo deveria exigir confirmação".into());
        }
    }

    // Geometria salva num monitor secundário desconectado -> recolocada dentro do primário
    let monitores = vec![RetanguloMonitor {
        id: "mon-1".to_string(),
        x: 0,
        y: 0,
        largura: 1920,
        altura: 1080,
        escala_dpi: 1.25,
        primario: true,
    }];
    let fora_tela = GeometriaJanela {
        x: 3000,
        y: 100,
        largura: 1400,
        altura: 900,
        maximizada: false,
        monitor_id: Some("mon-desconectado".to_string()),
        escala_dpi: 1.0,
    };
    let ajustada = validar_geometria_contra_monitores(&fora_tela, &monitores);
    assert!(ajustada.x >= 0 && ajustada.x + (ajustada.largura as i32) <= 1920);
    assert!(ajustada.y >= 0 && ajustada.y + (ajustada.altura as i32) <= 1080);
    assert_eq!(ajustada.monitor_id.as_deref(), Some("mon-1"));

    // Autosave atômico (.tmp + fsync + rename)
    let tmp = TempDir::new()?;
    let arq = tmp.path().join("estado-janela.json");
    let estado_salvar = EstadoAutosaveDesktop {
        versao: 1,
        geometria: ajustada.clone(),
        abas: vec![ResumoAbaAutosave {
            id: "aba-1".to_string(),
            tipo: "conversa".to_string(),
            rota: "/conversas/42".to_string(),
            titulo: "Deploy".to_string(),
            suja: false,
        }],
        aba_ativa_id: Some("aba-1".to_string()),
        chat_larg: Some(420),
        tema: "escuro".to_string(),
        ultimo_cursor_publico: Some("g1:321".to_string()),
        salvo_em_s: 1_700_000_000,
    };
    salvar_autosave_atomico(&arq, &estado_salvar)?;
    let recarregado = carregar_autosave(&arq)?.ok_or("autosave deveria recarregar")?;
    assert_eq!(recarregado, estado_salvar);

    // Retomada pós-suspensão
    let plano_no = planejar_retomada_pos_suspensao(TopologiaDesktop::No, Some("g1:321"), true);
    assert!(plano_no.reconectar_canal_no);
    assert_eq!(
        plano_no.modo_sincronizacao,
        ModoSincronizacaoRetomada::Delta {
            desde_seq: "g1:321".to_string()
        }
    );
    assert_eq!(plano_no.last_event_id_sse.as_deref(), Some("g1:321"));
    assert!(plano_no.emitir_evento_app_retomou);

    let plano_legado =
        planejar_retomada_pos_suspensao(TopologiaDesktop::Cliente, Some("321"), false);
    assert_eq!(
        plano_legado.modo_sincronizacao,
        ModoSincronizacaoRetomada::Ressincronizar
    );
    assert!(!plano_legado.emitir_evento_app_retomou);

    let plano_sozinho = planejar_retomada_pos_suspensao(TopologiaDesktop::Sozinho, None, true);
    assert_eq!(
        plano_sozinho.modo_sincronizacao,
        ModoSincronizacaoRetomada::OfflineLocalSozinho
    );

    Ok(())
}

// =========================================================================
// 6. dnd_opaco.rs — CF_HDROP opaco, 10x100MiB, chunks<=8MiB, M-73, Explorer
// =========================================================================

struct MockClienteUpload {
    fatias_recebidas: Mutex<Vec<(u64, usize)>>,
    sha_final: Mutex<Option<String>>,
}

impl MockClienteUpload {
    fn novo() -> Self {
        Self {
            fatias_recebidas: Mutex::new(Vec::new()),
            sha_final: Mutex::new(None),
        }
    }
}

impl ClienteUploadDesktop for MockClienteUpload {
    fn iniciar_upload<'a>(
        &'a self,
        _arquivo_local_id: &'a str,
        _nome_exibicao: &'a str,
        _tamanho_bytes: u64,
        _destino: &'a DestinoUpload,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<SessaoUploadCriada, ErroDesktop>> + Send + 'a>,
    > {
        Box::pin(async move {
            Ok(SessaoUploadCriada {
                upload_id: "upl_0123456789abcdefghijkl".to_string(),
                offset: 0,
                tamanho_fatia_max: MAX_CHUNK_UPLOAD_BYTES,
            })
        })
    }

    fn enviar_fatia<'a>(
        &'a self,
        _upload_id: &'a str,
        offset: u64,
        dados: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64, ErroDesktop>> + Send + 'a>>
    {
        Box::pin(async move {
            let len = dados.len();
            if let Ok(mut g) = self.fatias_recebidas.lock() {
                g.push((offset, len));
            }
            Ok(offset + (len as u64))
        })
    }

    fn concluir_upload<'a>(
        &'a self,
        _upload_id: &'a str,
        sha256_hex_str: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ErroDesktop>> + Send + 'a>>
    {
        Box::pin(async move {
            if let Ok(mut g) = self.sha_final.lock() {
                *g = Some(sha256_hex_str.to_string());
            }
            Ok(())
        })
    }
}

#[tokio::test]
async fn dnd_opaco_nao_expoe_path_sanitiza_m73_respeita_limites_e_explorer() -> Res {
    let dir = TempDir::new()?;
    let permitido = dir.path().join("permitida");
    let irmao_evil = dir.path().join("permitida-evil");
    fs::create_dir_all(&permitido)?;
    fs::create_dir_all(&irmao_evil)?;

    let nome_bidi = "relatorio_\u{202E}fdp.exe";
    let san = sanitizar_nome_arquivo_m73(nome_bidi);
    assert!(!san.sinais_m73.is_empty());
    assert!(!san.nome_seguro.contains('\u{202E}'));

    let arq1 = permitido.join("anexo-real.bin");
    let conteudo: Vec<u8> = (0u8..=255).cycle().take(50_000).collect();
    fs::write(&arq1, &conteudo)?;

    let mut reg = RegistroDndOpaco::novo();
    let lote_js = reg.registrar_lote_hdrop(std::slice::from_ref(&arq1))?;
    assert_eq!(lote_js.len(), 1);
    let item_js = &lote_js[0];
    assert!(item_js.arquivo_local_id.len() >= 22);

    // R1-DSK-07: JSON serializado pro JS não contém caminho local
    let json_js = serde_json::to_string(&lote_js)?;
    assert!(!json_js.contains(&permitido.to_string_lossy().into_owned()));

    // Limite > 10 arquivos recusado
    let mut onze = Vec::new();
    for _ in 0..11 {
        onze.push(arq1.clone());
    }
    assert!(reg.registrar_lote_hdrop(&onze).is_err());

    // Recusa chunk > 8 MiB e ID inexistente
    assert!(
        reg.ler_chunk_por_id(&item_js.arquivo_local_id, 0, MAX_CHUNK_UPLOAD_BYTES + 1)
            .is_err()
    );
    assert!(
        reg.ler_chunk_por_id("id_inexistente_1234567890123", 0, 1024)
            .is_err()
    );

    // Upload streaming em chunks de 16 KiB + verificação SHA-256
    let mock_up = MockClienteUpload::novo();
    let res_up = reg
        .enviar_arquivo_em_chunks(
            &item_js.arquivo_local_id,
            DestinoUpload::Anexo,
            16_384,
            &mock_up,
        )
        .await?;
    assert_eq!(res_up.chunks_enviados, 4);
    assert_eq!(res_up.sha256_total, sha256_hex(&conteudo));
    let fatias = mock_up
        .fatias_recebidas
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert_eq!(fatias.len(), 4);
    assert_eq!(
        mock_up.sha_final.lock().ok().and_then(|g| g.clone()),
        Some(res_up.sha256_total)
    );
    assert_eq!(
        std::hint::black_box(MAX_BYTES_ARQUIVO_DND),
        100 * 1024 * 1024
    );

    // abrirNoExplorer: permite dentro da raiz, bloqueia irmão prefixo e pasta vazia
    let ok_exp = validar_caminho_abrir_explorer(&arq1, std::slice::from_ref(&permitido))?;
    assert!(ok_exp.selecionar_arquivo);

    let arq_evil = irmao_evil.join("fora.txt");
    fs::write(&arq_evil, b"fora")?;
    assert!(validar_caminho_abrir_explorer(&arq_evil, std::slice::from_ref(&permitido)).is_err());
    assert!(validar_caminho_abrir_explorer(&arq1, &[]).is_err());

    #[cfg(unix)]
    {
        let link = permitido.join("link-malicioso");
        std::os::unix::fs::symlink(&arq_evil, &link)?;
        assert!(validar_caminho_abrir_explorer(&link, std::slice::from_ref(&permitido)).is_err());
        assert!(reg.registrar_lote_hdrop(&[link]).is_err());
    }

    Ok(())
}

// =========================================================================
// 7. fechamento_m4.rs — confirmação + sonda 401/403 + alerta nuvem OneDrive
// =========================================================================

struct MockSondaM4 {
    status_por_rotulo: BTreeMap<String, Result<u16, String>>,
}

impl SondaTokenLegado for MockSondaM4 {
    fn sondar_token<'a>(
        &'a self,
        rotulo: &'a str,
        _token: &'a SegredoTexto,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<RespostaSondaToken, ErroDesktop>> + Send + 'a>,
    > {
        let res = self.status_por_rotulo.get(rotulo).cloned();
        Box::pin(async move {
            match res {
                Some(Ok(code)) => Ok(RespostaSondaToken {
                    status_http: code,
                    detalhe: None,
                }),
                Some(Err(msg)) => Err(ErroDesktop::indisponivel("sonda.erro", msg)),
                None => Ok(RespostaSondaToken {
                    status_http: 401,
                    detalhe: None,
                }),
            }
        })
    }
}

#[tokio::test]
async fn fechamento_m4_exige_confirmacao_e_aborta_se_qualquer_token_ainda_valer() -> Res {
    let tmp = TempDir::new()?;
    let onedrive = tmp.path().join("OneDrive").join("DesktopLegado");
    fs::create_dir_all(&onedrive)?;
    let sqlite_leg = onedrive.join("legado.db");
    let dados_leg = onedrive.join(".dados-orquestrador");
    fs::write(&sqlite_leg, b"sqlite-em-claro")?;
    fs::create_dir_all(&dados_leg)?;
    fs::write(dados_leg.join("token.txt"), b"tok")?;

    let artefatos = ArtefatosLegadoM4 {
        sqlite_legado: Some(sqlite_leg.clone()),
        dados_orquestrador: Some(dados_leg.clone()),
        tokens_legados: vec![
            TokenLegadoEncontrado {
                rotulo: "token_desktop".to_string(),
                origem: "sqlite".to_string(),
                valor: SegredoTexto::novo("tok_legado_1".to_string()),
            },
            TokenLegadoEncontrado {
                rotulo: "service_token_proxy".to_string(),
                origem: ".dados-orquestrador".to_string(),
                valor: SegredoTexto::novo("tok_legado_2".to_string()),
            },
        ],
    };

    let mut maq = MaquinaFechamentoM4::detectar(artefatos);
    assert!(maq.alerta_nuvem().caminho_em_pasta_nuvem);
    assert_eq!(
        maq.alerta_nuvem().provedor_detectado.as_deref(),
        Some("OneDrive")
    );
    assert!(matches!(
        maq.estado(),
        EstadoFechamentoM4::AguardandoConfirmacaoUsuario { .. }
    ));

    // Sem confirmação do usuário -> 403 e nada apagado
    let sonda_revogada = MockSondaM4 {
        status_por_rotulo: BTreeMap::from([
            ("token_desktop".to_string(), Ok(401)),
            ("service_token_proxy".to_string(), Ok(403)),
        ]),
    };
    let Err(e_sem_conf) = maq.executar_com_confirmacao(false, &sonda_revogada).await else {
        return Err("sem confirmação deveria falhar com 403".into());
    };
    assert_eq!(e_sem_conf.status, 403);
    assert!(sqlite_leg.exists() && dados_leg.exists());

    // Um token ainda responde 200 -> aborta, bloqueia e NÃO apaga nada!
    let sonda_um_ativo = MockSondaM4 {
        status_por_rotulo: BTreeMap::from([
            ("token_desktop".to_string(), Ok(401)),
            ("service_token_proxy".to_string(), Ok(200)),
        ]),
    };
    let est_bloq = maq.executar_com_confirmacao(true, &sonda_um_ativo).await?;
    assert!(matches!(
        est_bloq,
        EstadoFechamentoM4::BloqueadoTokensAtivos { .. }
    ));
    assert!(sqlite_leg.exists() && dados_leg.exists());

    // Sonda falha por erro de rede -> fail-closed, NÃO apaga nada!
    let sonda_erro = MockSondaM4 {
        status_por_rotulo: BTreeMap::from([
            ("token_desktop".to_string(), Ok(401)),
            (
                "service_token_proxy".to_string(),
                Err("timeout".to_string()),
            ),
        ]),
    };
    let est_err = maq.executar_com_confirmacao(true, &sonda_erro).await?;
    assert!(matches!(
        est_err,
        EstadoFechamentoM4::BloqueadoTokensAtivos { .. }
    ));
    assert!(sqlite_leg.exists() && dados_leg.exists());

    // Todos 401/403 + confirmação -> apaga tudo e confirma pós-remoção
    let est_ok = maq.executar_com_confirmacao(true, &sonda_revogada).await?;
    match est_ok {
        EstadoFechamentoM4::ConcluidoLimpo {
            verificacao_pos_remocao_ok,
            alerta_nuvem,
            ..
        } => {
            assert!(*verificacao_pos_remocao_ok);
            assert!(alerta_nuvem.caminho_em_pasta_nuvem);
        }
        outro => return Err(format!("esperado ConcluidoLimpo, veio {outro:?}").into()),
    }
    assert!(!sqlite_leg.exists() && !dados_leg.exists());

    Ok(())
}

// =========================================================================
// 8. guarda_partida.rs — bloqueio --remote-debugging-* (CLI e env)
// =========================================================================

#[test]
fn guarda_partida_bloqueia_remote_debugging_em_cli_e_env_case_insensitive() -> Res {
    let ok = verificar_guarda_partida(
        &["orquestrador-desktop", "--bandeja"],
        &[("LANG", "pt_BR.UTF-8"), (ENV_WEBVIEW2_ARGS, "--lang=pt-BR")],
    );
    let Ok(perm) = ok else {
        return Err("ambiente limpo deveria passar guarda de partida".into());
    };
    assert!(perm.pode_carregar_cofre());
    assert!(perm.pode_abrir_janela());

    for arg in [
        "--remote-debugging-port=9222",
        "--REMOTE-DEBUGGING-PORT=0",
        "--remote-debugging-pipe",
        "/remote-debugging-port=9229",
    ] {
        let Err(viol) = verificar_guarda_partida(&["app", arg], &[("LANG", "pt_BR")]) else {
            return Err(format!("CLI com {arg} deveria bloquear").into());
        };
        assert!(!viol.pode_carregar_cofre);
        assert!(!viol.pode_abrir_janela);
        assert_eq!(viol.origem, OrigemViolacaoPartida::ArgumentoCli);
    }

    for (k, v) in [
        (
            ENV_WEBVIEW2_ARGS,
            "--lang=pt-BR --remote-debugging-port=9222",
        ),
        (
            "webview2_additional_browser_arguments",
            "\"--REMOTE-DEBUGGING-PIPE\"",
        ),
    ] {
        let Err(viol) = verificar_guarda_partida(&["app"], &[(k, v)]) else {
            return Err(format!("env {k}={v} deveria bloquear").into());
        };
        assert!(!viol.pode_carregar_cofre);
        assert!(!viol.pode_abrir_janela);
        assert!(matches!(
            viol.origem,
            OrigemViolacaoPartida::VariavelAmbiente { .. }
        ));
    }

    Ok(())
}

// =========================================================================
// 9. atalhos.rs — defaults, bloqueio Ctrl+Alt+*, Alt+Numpad, teclas mortas
// =========================================================================

#[test]
fn atalhos_preservam_abnt2_altgr_e_suprimem_em_terminal_e_assumir() -> Res {
    let mapa = MapaAtalhosDesktop::padrao()?;
    let caixa = parsear_e_validar_atalho(ATALHO_GLOBAL_CAIXA)?;
    let por_ti = parsear_e_validar_atalho(ATALHO_GLOBAL_POR_TI)?;
    assert_eq!(
        mapa.resolver_global(&caixa),
        Some(AcaoAtalho::GlobalFocarCaixa)
    );
    assert_eq!(
        mapa.resolver_global(&por_ti),
        Some(AcaoAtalho::GlobalAbrirPorTi)
    );

    // Rejeita Ctrl+Alt+* (AltGr), Alt+Numpad e teclas mortas
    let proibidos = [
        "Ctrl+Alt+Q",
        "Ctrl+Alt+W",
        "Ctrl+Alt+Shift+D",
        "AltGr+E",
        "Alt+Numpad1",
        "Alt+Numpad0",
        "Ctrl+´",
        "Ctrl+`",
        "Ctrl+^",
        "Ctrl+~",
        "Ctrl+¨",
        "dead_acute",
    ];
    for p in proibidos {
        assert!(
            parsear_e_validar_atalho(p).is_err(),
            "atalho proibido ABNT2 deveria ser rejeitado: {p}"
        );
    }

    // Supressão em Terminal e NavegadorAssumir
    let paleta = parsear_e_validar_atalho("Ctrl+K")?;
    assert_eq!(
        mapa.resolver_janela(&paleta, FocoAtivoJanela::Caixa),
        Some(AcaoAtalho::PaletaGlobal)
    );
    assert_eq!(
        mapa.resolver_janela(&paleta, FocoAtivoJanela::NavegadorNormal),
        Some(AcaoAtalho::PaletaGlobal)
    );
    assert!(deve_suprimir_atalhos_janela(FocoAtivoJanela::Terminal));
    assert!(deve_suprimir_atalhos_janela(
        FocoAtivoJanela::NavegadorAssumir
    ));
    assert_eq!(
        mapa.resolver_janela(&paleta, FocoAtivoJanela::Terminal),
        None
    );
    assert_eq!(
        mapa.resolver_janela(&paleta, FocoAtivoJanela::NavegadorAssumir),
        None
    );

    Ok(())
}

// =========================================================================
// 10. pareamento_nivel3.rs + sessao_cliente.rs
// =========================================================================

struct MockRelogio {
    agora: AtomicI64,
}

impl MockRelogio {
    fn novo(t: i64) -> Self {
        Self {
            agora: AtomicI64::new(t),
        }
    }

    fn avancar(&self, delta: i64) {
        self.agora.fetch_add(delta, Ordering::AcqRel);
    }
}

impl RelogioDesktop for MockRelogio {
    fn agora_unix_s(&self) -> i64 {
        self.agora.load(Ordering::Acquire)
    }
}

struct MockCofreMemoria {
    cred: Mutex<Option<CredenciaisSessao>>,
    limpezas: AtomicUsize,
}

impl MockCofreMemoria {
    fn novo(inicial: Option<CredenciaisSessao>) -> Self {
        Self {
            cred: Mutex::new(inicial),
            limpezas: AtomicUsize::new(0),
        }
    }

    fn total_limpezas(&self) -> usize {
        self.limpezas.load(Ordering::Acquire)
    }
}

impl CofreCredenciaisDesktop for MockCofreMemoria {
    fn carregar(&self) -> Result<Option<CredenciaisSessao>, ErroDesktop> {
        Ok(self.cred.lock().ok().and_then(|g| g.clone()))
    }

    fn salvar(&self, cred: &CredenciaisSessao) -> Result<(), ErroDesktop> {
        if let Ok(mut g) = self.cred.lock() {
            *g = Some(cred.clone());
        }
        Ok(())
    }

    fn limpar_tudo(&self) -> Result<(), ErroDesktop> {
        self.limpezas.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut g) = self.cred.lock() {
            *g = None;
        }
        Ok(())
    }
}

struct MockLimpadorCache {
    limpezas: AtomicUsize,
}

impl MockLimpadorCache {
    fn novo() -> Self {
        Self {
            limpezas: AtomicUsize::new(0),
        }
    }

    fn total(&self) -> usize {
        self.limpezas.load(Ordering::Acquire)
    }
}

impl LimpadorCacheDesktop for MockLimpadorCache {
    fn limpar_cache_offline<'a>(&'a self) -> FutDesktopCore<'a, Result<(), ErroDesktop>> {
        Box::pin(async move {
            self.limpezas.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }
}

struct MockAssinador {
    pub_bytes: Vec<u8>,
    prompts_nivel3: Mutex<Vec<String>>,
    mensagens_nivel3: Mutex<Vec<Vec<u8>>>,
}

impl MockAssinador {
    fn novo() -> Self {
        Self {
            pub_bytes: b"chave-publica-tpm-teste-32bytes!".to_vec(),
            prompts_nivel3: Mutex::new(Vec::new()),
            mensagens_nivel3: Mutex::new(Vec::new()),
        }
    }

    fn mensagens(&self) -> Vec<Vec<u8>> {
        self.mensagens_nivel3
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn prompts(&self) -> Vec<String> {
        self.prompts_nivel3
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl AssinadorChaveAparelho for MockAssinador {
    fn algoritmo(&self) -> AlgoritmoChave {
        AlgoritmoChave::Ed25519
    }

    fn chave_publica_bytes(&self) -> Vec<u8> {
        self.pub_bytes.clone()
    }

    fn assinar(&self, mensagem: &[u8]) -> Result<Vec<u8>, ErroDesktop> {
        Ok(sha256_hex(mensagem).into_bytes())
    }

    fn assinar_nivel3_com_presenca(
        &self,
        resumo_servidor_exibido: &str,
        mensagem_canonica: &[u8],
    ) -> Result<Vec<u8>, ErroDesktop> {
        if let Ok(mut g) = self.prompts_nivel3.lock() {
            g.push(resumo_servidor_exibido.to_string());
        }
        if let Ok(mut g) = self.mensagens_nivel3.lock() {
            g.push(mensagem_canonica.to_vec());
        }
        // R2-2: o mock assina só a mensagem canônica (o prompt não entra na assinatura).
        Ok(sha256_hex(mensagem_canonica).into_bytes())
    }

    fn tem_atestacao_aparelho(&self) -> bool {
        true
    }
}

type HandlerMock =
    Box<dyn Fn(&RequisicaoHttpDesktop) -> Result<RespostaHttpDesktop, ErroDesktop> + Send + Sync>;

struct MockHttp {
    handler: HandlerMock,
    log: Mutex<Vec<RequisicaoHttpDesktop>>,
}

impl MockHttp {
    fn com_handler<F>(f: F) -> Self
    where
        F: Fn(&RequisicaoHttpDesktop) -> Result<RespostaHttpDesktop, ErroDesktop>
            + Send
            + Sync
            + 'static,
    {
        Self {
            handler: Box::new(f),
            log: Mutex::new(Vec::new()),
        }
    }

    fn chamadas(&self) -> Vec<RequisicaoHttpDesktop> {
        self.log.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ClienteHttpDesktop for MockHttp {
    fn enviar<'a>(
        &'a self,
        req: RequisicaoHttpDesktop,
    ) -> FutDesktopCore<'a, Result<RespostaHttpDesktop, ErroDesktop>> {
        Box::pin(async move {
            if let Ok(mut g) = self.log.lock() {
                g.push(req.clone());
            }
            (self.handler)(&req)
        })
    }
}

fn credencial_teste(escopo: EscopoAparelho) -> CredenciaisSessao {
    CredenciaisSessao {
        aparelho_id: "dev_abc123".to_string(),
        host_base: "portal.exemplo".to_string(),
        escopo,
        access_token: SegredoTexto::novo("at_inicial_segredo_001".to_string()),
        access_expira_em_s: 1_700_000_600,
        refresh_token: SegredoTexto::novo("rt_inicial_segredo_001".to_string()),
        refresh_expira_em_s: 1_702_592_000,
        avisos_ler_token: None,
    }
}

struct MockVerificadorServidor;

impl MockVerificadorServidor {
    fn assinar(chave_servidor: &[u8], mensagem: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(chave_servidor.len() + mensagem.len() + 1);
        buf.extend_from_slice(chave_servidor);
        buf.push(0);
        buf.extend_from_slice(mensagem);
        sha256_hex(&buf).into_bytes()
    }
}

impl VerificadorAssinaturaServidor for MockVerificadorServidor {
    fn verificar_assinatura_servidor(
        &self,
        chave_servidor: &[u8],
        mensagem: &[u8],
        assinatura: &[u8],
    ) -> Result<bool, ErroDesktop> {
        Ok(Self::assinar(chave_servidor, mensagem) == assinatura)
    }
}

/// Nonce do servidor dos testes de pareamento (64 hex minúsculos, como `gerar_id_hex_256bits`).
const NONCE_SRV_TESTE: &str = "eeadae01659dd91b15a857cdd360dfd545937d8ce74b6f67181a128a0ca43be4";

/// Chaves de um objeto JSON em ordem (independe do `preserve_order` do serde_json).
fn chaves_ordenadas(v: &serde_json::Value) -> Vec<String> {
    let mut k: Vec<String> = v
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    k.sort_unstable();
    k
}

/// Servidor falso no contrato de `m1_aparelhos.rs` (`CorpoResgatar`, `deny_unknown_fields`):
/// `commit` devolve `RespostaCommitPareamento` assinada por `chave_assina` sobre
/// `montar_mensagem_commit_servidor` com o compromisso recebido; `revelar` confere as chaves do
/// corpo, a abertura do compromisso e devolve `{desafio_id, expira_em}`. Guarda os corpos.
fn servidor_pareamento_falso(
    chave_anunciada: Vec<u8>,
    chave_assina: Vec<u8>,
    corpos: Arc<Mutex<Vec<serde_json::Value>>>,
) -> MockHttp {
    servidor_pareamento_falso_com_status_revelar(chave_anunciada, chave_assina, corpos, 200)
}

/// N1: o mesmo servidor falso, com o status HTTP devolvido no `revelar`.
fn servidor_pareamento_falso_com_status_revelar(
    chave_anunciada: Vec<u8>,
    chave_assina: Vec<u8>,
    corpos: Arc<Mutex<Vec<serde_json::Value>>>,
    status_revelar: u16,
) -> MockHttp {
    MockHttp::com_handler(move |req| {
        let corpo: serde_json::Value =
            serde_json::from_slice(req.corpo.as_deref().unwrap_or(&[])).unwrap_or_default();
        if let Ok(mut g) = corpos.lock() {
            g.push(corpo.clone());
        }
        let resposta = match corpo.get("fase").and_then(|v| v.as_str()) {
            Some("commit") => {
                let chaves = chaves_ordenadas(&corpo);
                if chaves != ["codigo_curto", "compromisso", "fase"] {
                    return Ok(RespostaHttpDesktop {
                        status: 400,
                        cabecalhos: BTreeMap::new(),
                        corpo: b"{}".to_vec(),
                    });
                }
                let compromisso = corpo["compromisso"].as_str().unwrap_or("");
                let msg = montar_mensagem_commit_servidor(
                    "par_desafio_1234567890",
                    compromisso,
                    NONCE_SRV_TESTE,
                    1_700_000_120,
                );
                let sig = MockVerificadorServidor::assinar(&chave_assina, &msg);
                json!({
                    "desafio_id": "par_desafio_1234567890",
                    "nonce_servidor_hex": NONCE_SRV_TESTE,
                    "chave_servidor_id": "srv0123456789abc",
                    "chave_servidor_pub_b64url": codificar_base64url_sem_padding(&chave_anunciada),
                    "assinatura_servidor_b64url": codificar_base64url_sem_padding(&sig),
                    "expira_em": 1_700_000_120,
                })
            }
            Some("revelar") => {
                let chaves = chaves_ordenadas(&corpo);
                let esperadas = [
                    "algoritmo",
                    "chave_publica",
                    "desafio_id",
                    "fase",
                    "nome",
                    "nonce_cliente",
                    "plataforma",
                    "prova_posse",
                ];
                if chaves != esperadas {
                    return Ok(RespostaHttpDesktop {
                        status: 400,
                        cabecalhos: BTreeMap::new(),
                        corpo: b"{}".to_vec(),
                    });
                }
                if status_revelar != 200 {
                    return Ok(RespostaHttpDesktop {
                        status: status_revelar,
                        cabecalhos: BTreeMap::new(),
                        corpo: br#"{"erro":{"codigo":"pareamento.prova_posse_invalida"}}"#.to_vec(),
                    });
                }
                json!({"desafio_id": "par_desafio_1234567890", "expira_em": 1_700_000_120})
            }
            _ => {
                return Ok(RespostaHttpDesktop {
                    status: 400,
                    cabecalhos: BTreeMap::new(),
                    corpo: b"{}".to_vec(),
                });
            }
        };
        Ok(RespostaHttpDesktop {
            status: 200,
            cabecalhos: BTreeMap::new(),
            corpo: serde_json::to_vec(&resposta).unwrap_or_default(),
        })
    })
}

fn pedido_pareamento_teste(chave_servidor: Vec<u8>) -> PedidoPareamentoCodigoCurto {
    PedidoPareamentoCodigoCurto {
        host_base: "portal.exemplo".to_string(),
        codigo_curto: "AB23-CD45EF".to_string(),
        chave_servidor,
        nome_aparelho: "PC Trabalho".to_string(),
        plataforma: "desktop_win".to_string(),
        escopo_solicitado: EscopoAparelho::Operacao,
    }
}

#[tokio::test]
async fn pareamento_commit_reveal_10_simbolos_e_sas_local_deterministico() -> Res {
    // Validação do código curto Crockford Base32 10 símbolos (4 índice + 6 segredo)
    let cod = CodigoCurtoPareamento::parsear("ab23-cd45ef")?;
    assert_eq!(cod.indice_publico, "AB23");
    assert_eq!(cod.segredo.expor(), "CD45EF");
    assert!(CodigoCurtoPareamento::parsear("ABCD12345").is_err()); // 9 símbolos
    assert!(CodigoCurtoPareamento::parsear("ABCI123456").is_err()); // I proibido

    // R1-1: fluxo inteiro no contrato do servidor (Ed25519).
    let chave_servidor = b"chave-ed25519-servidor-32-bytes!".to_vec();
    let corpos = Arc::new(Mutex::new(Vec::new()));
    let assinador = MockAssinador::novo();
    let verificador = MockVerificadorServidor;
    let http_ok = servidor_pareamento_falso(
        chave_servidor.clone(),
        chave_servidor.clone(),
        Arc::clone(&corpos),
    );
    let res = executar_pareamento_commit_reveal(
        &http_ok,
        &assinador,
        &verificador,
        pedido_pareamento_teste(chave_servidor.clone()),
    )
    .await?;
    assert!(
        res.aceito,
        "o servidor falso devolve 400 a corpo fora do contrato"
    );
    assert_eq!(res.indice_publico, "AB23");
    assert_eq!(res.desafio_id.as_deref(), Some("par_desafio_1234567890"));
    assert_eq!(http_ok.chamadas().len(), 2);

    let enviados = corpos.lock().map(|g| g.clone()).unwrap_or_default();
    let (commit, reveal) = (&enviados[0], &enviados[1]);
    assert_eq!(commit["fase"], "commit");
    assert_eq!(commit["codigo_curto"], "AB23CD45EF");
    assert_eq!(commit["compromisso"], res.compromisso_hex.as_str());
    assert_eq!(reveal["fase"], "revelar");
    assert_eq!(reveal["algoritmo"], "ed25519");
    assert_eq!(reveal["plataforma"], "desktop_win");
    assert_eq!(reveal["nome"], "PC Trabalho");
    // Abertura do compromisso: chave em Base64URL e nonce em hex batem com o commit.
    let chave_b64 = reveal["chave_publica"].as_str().unwrap_or("");
    let nonce_hex = reveal["nonce_cliente"].as_str().unwrap_or("");
    let chave = decodificar_base64url_sem_padding(chave_b64).ok_or("chave_publica")?;
    let nonce: [u8; 32] = hex_para_bytes(nonce_hex)?
        .try_into()
        .map_err(|_| "nonce_cliente de 32 bytes")?;
    assert_eq!(chave, b"chave-publica-tpm-teste-32bytes!".to_vec());
    assert_eq!(
        calcular_compromisso_pareamento(&chave, &nonce),
        res.compromisso_hex
    );
    // Prova de posse sobre a mensagem canônica do servidor (o mock assina sha256_hex(msg)).
    let msg_posse = montar_mensagem_prova_posse(
        "par_desafio_1234567890",
        &res.compromisso_hex,
        NONCE_SRV_TESTE,
        nonce_hex,
        AlgoritmoChave::Ed25519,
        "desktop_win",
        "PC Trabalho",
    );
    assert_eq!(
        reveal["prova_posse"],
        codificar_base64url_sem_padding(sha256_hex(&msg_posse).as_bytes())
    );
    // SAS v2 do mesmo transcript que o servidor usa.
    let sas = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: "par_desafio_1234567890",
        compromisso_hash: &res.compromisso_hex,
        chave_publica_aparelho_b64url: chave_b64,
        chave_publica_servidor_b64url: &codificar_base64url_sem_padding(&chave_servidor),
        credencial_hash: &calcular_hash_codigo_curto("par_desafio_1234567890", "AB23CD45EF"),
        nonce_cliente_hex: nonce_hex,
        nonce_servidor_hex: NONCE_SRV_TESTE,
    });
    assert_eq!(res.sas_local.as_deref(), Some(sas.as_str()));

    // Servidor recusa no commit (409): sem transcript autenticado não há SAS.
    let http_recusa = MockHttp::com_handler(|_| {
        Ok(RespostaHttpDesktop {
            status: 409,
            cabecalhos: BTreeMap::new(),
            corpo: br#"{"codigo":"pareamento.queimado"}"#.to_vec(),
        })
    });
    let res_rec = executar_pareamento_commit_reveal(
        &http_recusa,
        &assinador,
        &verificador,
        pedido_pareamento_teste(chave_servidor),
    )
    .await?;
    assert!(!res_rec.aceito);
    assert_eq!(res_rec.sas_local, None);
    assert_eq!(res_rec.estado_servidor, "recusado_no_commit");

    Ok(())
}

#[tokio::test]
async fn nivel3_le_resumo_do_servidor_rejeita_texto_js_e_executa_lote_a5_sem_reenvio() -> Res {
    // R1-DSK-10 / M-22: tentativa do JS de injetar texto/resumo é recusada no parse
    let json_malicioso = r#"{"desafio_id":"des_0123456789abcdef","resumo":"Texto Falso do JS"}"#;
    assert!(serde_json::from_str::<PedidoConfirmacaoNivel3Js>(json_malicioso).is_err());

    // Prepara lote A5 de 3 itens (item 1 ok, item 2 ok, item 3 falha 500) com hash canônico por item
    let itens = vec![
        ItemLoteNivel3 {
            item_id: "item-1".to_string(),
            resumo_item: "Enviar mensagem cliente A".to_string(),
            hash_sha256: calcular_hash_item_lote_canonico(
                "/api/v1/envios/item-1",
                &json!({"dest":"A"}),
            ),
            rota_execucao: "/api/v1/envios/item-1".to_string(),
            idempotency_key: "idem-lote-1".to_string(),
            corpo_json: json!({"dest":"A"}),
        },
        ItemLoteNivel3 {
            item_id: "item-2".to_string(),
            resumo_item: "Enviar mensagem cliente B".to_string(),
            hash_sha256: calcular_hash_item_lote_canonico(
                "/api/v1/envios/item-2",
                &json!({"dest":"B"}),
            ),
            rota_execucao: "/api/v1/envios/item-2".to_string(),
            idempotency_key: "idem-lote-2".to_string(),
            corpo_json: json!({"dest":"B"}),
        },
        ItemLoteNivel3 {
            item_id: "item-3".to_string(),
            resumo_item: "Enviar mensagem cliente C".to_string(),
            hash_sha256: calcular_hash_item_lote_canonico(
                "/api/v1/envios/item-3",
                &json!({"dest":"C"}),
            ),
            rota_execucao: "/api/v1/envios/item-3".to_string(),
            idempotency_key: "idem-lote-3".to_string(),
            corpo_json: json!({"dest":"C"}),
        },
    ];
    let hash_lote = calcular_hash_lote_ordenado(&itens);
    let resumo_servidor = ResumoDesafioNivel3Servidor {
        desafio_id: "des_0123456789abcdef".to_string(),
        acao_codigo: Some("envio_externo_lote".to_string()),
        resumo_canonico: "RESUMO CANONICO DO SERVIDOR: 3 envios WhatsApp".to_string(),
        acao_hash_sha256: hash_lote,
        criado_em_s: Some(1_700_000_000),
        expira_em_s: 1_700_000_120,
        metodos_aceitos: Some(vec!["passkey".to_string(), "aparelho".to_string()]),
        itens_lote: itens,
    };
    let resumo_bytes = serde_json::to_vec(&resumo_servidor)?;

    let execucoes_por_rota: Arc<Mutex<BTreeMap<String, usize>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let exec_clone = Arc::clone(&execucoes_por_rota);

    let http = Arc::new(MockHttp::com_handler(move |req| {
        if req.metodo == "GET" && req.rota == "/api/v1/auth/nivel3/desafios/des_0123456789abcdef" {
            return Ok(RespostaHttpDesktop {
                status: 200,
                cabecalhos: BTreeMap::new(),
                corpo: resumo_bytes.clone(),
            });
        }
        if req.metodo == "POST"
            && req.rota == "/api/v1/auth/nivel3/desafios/des_0123456789abcdef/confirmar"
        {
            return Ok(RespostaHttpDesktop {
                status: 200,
                cabecalhos: BTreeMap::new(),
                corpo: br#"{"confirmado":true}"#.to_vec(),
            });
        }
        if let Ok(mut g) = exec_clone.lock() {
            *g.entry(req.rota.clone()).or_insert(0) += 1;
        }
        assert_eq!(
            req.cabecalhos
                .get("X-Nivel3-Desafio-Id")
                .map(String::as_str),
            Some("des_0123456789abcdef")
        );
        if req.rota == "/api/v1/envios/item-3" {
            return Ok(RespostaHttpDesktop {
                status: 500,
                cabecalhos: BTreeMap::new(),
                corpo: br#"{"erro":"falha_provedor"}"#.to_vec(),
            });
        }
        Ok(RespostaHttpDesktop {
            status: 200,
            cabecalhos: BTreeMap::new(),
            corpo: br#"{"ok":true}"#.to_vec(),
        })
    }));

    // Aparelho com escopo Operacao é recusado com 403 em Nível 3
    let perm = permissao_partida_limpa()?;
    let assinador = Arc::new(MockAssinador::novo());
    let relogio = Arc::new(MockRelogio::novo(1_700_000_010));
    let limpador = Arc::new(MockLimpadorCache::novo());
    let sessao_op = GerenciadorSessaoDesktop::novo(
        &perm,
        http.clone(),
        Arc::new(MockCofreMemoria::novo(Some(credencial_teste(
            EscopoAparelho::Operacao,
        )))),
        assinador.clone(),
        relogio.clone(),
        limpador.clone(),
    )?;
    let Err(e_op) = confirmar_nivel3(
        &sessao_op,
        PedidoConfirmacaoNivel3Js {
            desafio_id: "des_0123456789abcdef".to_string(),
        },
    )
    .await
    else {
        return Err("aparelho operacao deveria receber 403 em Nível 3".into());
    };
    assert_eq!(e_op.status, 403);

    // Aparelho Admin busca resumo do servidor, exibe prompt do servidor e executa lote A5
    let sessao_admin = GerenciadorSessaoDesktop::novo(
        &perm,
        http.clone(),
        Arc::new(MockCofreMemoria::novo(Some(credencial_teste(
            EscopoAparelho::Admin,
        )))),
        assinador.clone(),
        relogio,
        limpador,
    )?;

    let conf = confirmar_nivel3(
        &sessao_admin,
        PedidoConfirmacaoNivel3Js {
            desafio_id: "des_0123456789abcdef".to_string(),
        },
    )
    .await?;
    assert!(conf.confirmado());
    assert_eq!(conf.desafio_id(), "des_0123456789abcdef");
    let prompts = assinador.prompts();
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].contains("RESUMO CANONICO DO SERVIDOR"));
    // R2-2: assina montar_mensagem_nivel3_aparelho(desafio_id, acao_hash_sha256), não o
    // prompt; o POST leva só {metodo:"aparelho", assinatura_aparelho} (CorpoConfirmar).
    let msg_esperada =
        montar_mensagem_nivel3_aparelho("des_0123456789abcdef", &resumo_servidor.acao_hash_sha256);
    assert_eq!(assinador.mensagens(), vec![msg_esperada.clone()]);
    let post = http
        .chamadas()
        .into_iter()
        .find(|r| r.metodo == "POST" && r.rota.ends_with("/confirmar"))
        .ok_or("POST /confirmar não enviado")?;
    let corpo_post: serde_json::Value =
        serde_json::from_slice(post.corpo.as_deref().unwrap_or(&[]))?;
    assert_eq!(
        corpo_post,
        json!({
            "metodo": "aparelho",
            "assinatura_aparelho": codificar_base64url_sem_padding(sha256_hex(&msg_esperada).as_bytes()),
        })
    );

    let rel_lote = executar_lote_nivel3_pos_confirmacao(
        &sessao_admin,
        &conf,
        PoliticaFalhaLote::PararNoPrimeiroErroSemDesfazerAnteriores,
    )
    .await?;
    assert_eq!(rel_lote.total_ok, 2);
    assert_eq!(rel_lote.total_falhas, 1);
    assert!(rel_lote.resultados[0].ok);
    assert!(rel_lote.resultados[1].ok);
    assert!(!rel_lote.resultados[2].ok);

    // A5: itens 1 e 2 executados exatamente 1x cada, nunca reenviados nem desfeitos
    let contagens = execucoes_por_rota
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert_eq!(contagens.get("/api/v1/envios/item-1"), Some(&1));
    assert_eq!(contagens.get("/api/v1/envios/item-2"), Some(&1));
    assert_eq!(contagens.get("/api/v1/envios/item-3"), Some(&1));

    Ok(())
}

#[tokio::test]
async fn sessao_dpop_ath_rotacao_coalescida_graca_30s_e_limpeza_so_em_aparelho_revogado() -> Res {
    // Allowlist de rotas api.chamar
    assert!(validar_rota_api_desktop("/api/v1/conversas").is_ok());
    assert!(validar_rota_api_desktop("/api/orq/estado").is_ok());
    assert!(validar_rota_api_desktop("/api/v1/../segredo").is_err());
    assert!(validar_rota_api_desktop("/api/v1/x?token=abc").is_err());
    assert!(validar_rota_api_desktop("https://evil.exemplo/api/v1/x").is_err());

    // Debug de CredenciaisSessao nunca expõe tokens
    let cred0 = credencial_teste(EscopoAparelho::Admin);
    let dbg_cred = format!("{cred0:?}");
    assert!(!dbg_cred.contains("at_inicial_segredo_001"));
    assert!(!dbg_cred.contains("rt_inicial_segredo_001"));

    // Cenário 1: 5 chamadas concorrentes recebem 401 -> 1 única renovação coalescida + retry em 503 na 1ª tentativa de renovar (graça 30 s)
    let chamadas_renovar = Arc::new(AtomicUsize::new(0));
    let ren_clone = Arc::clone(&chamadas_renovar);
    let relogio = Arc::new(MockRelogio::novo(1_700_000_000));
    let rel_clone = Arc::clone(&relogio);

    let http = Arc::new(MockHttp::com_handler(move |req| {
        if req.rota == "/api/v1/aparelhos/renovar" {
            let n = ren_clone.fetch_add(1, Ordering::AcqRel) + 1;
            // Verifica DPoP com ath do refresh_token
            let dpop = req
                .cabecalhos
                .get("DPoP")
                .ok_or_else(|| ErroDesktop::nao_autenticado("dpop.ausente", "DPoP ausente"))?;
            let payload = inspecionar_payload_dpop(dpop)?;
            assert_eq!(payload.htm, "POST");
            assert_eq!(
                payload.ath.as_deref(),
                Some(calcular_ath("rt_inicial_segredo_001").as_str())
            );
            if n == 1 {
                // Simula resposta HTTP perdida dentro da janela de graça de 30 s
                rel_clone.avancar(5);
                return Err(ErroDesktop::indisponivel("rede.queda", "conexao perdida"));
            }
            return Ok(RespostaHttpDesktop {
                status: 200,
                cabecalhos: BTreeMap::new(),
                corpo: serde_json::to_vec(&json!({
                    "access_token": "at_renovado_002",
                    "expira_em": 1_700_000_900,
                    "refresh_token": "rt_renovado_002",
                    "refresh_expira_em": 1_702_600_000
                }))
                .unwrap_or_default(),
            });
        }

        let auth = req
            .cabecalhos
            .get("Authorization")
            .map(String::as_str)
            .unwrap_or("");
        let dpop = req
            .cabecalhos
            .get("DPoP")
            .ok_or_else(|| ErroDesktop::nao_autenticado("dpop.ausente", "DPoP ausente"))?;
        let payload = inspecionar_payload_dpop(dpop)?;

        if auth == "Bearer at_inicial_segredo_001" {
            assert_eq!(
                payload.ath.as_deref(),
                Some(calcular_ath("at_inicial_segredo_001").as_str())
            );
            return Ok(RespostaHttpDesktop {
                status: 401,
                cabecalhos: BTreeMap::new(),
                corpo: br#"{"codigo":"token_expirado"}"#.to_vec(),
            });
        }

        assert_eq!(auth, "Bearer at_renovado_002");
        assert_eq!(
            payload.ath.as_deref(),
            Some(calcular_ath("at_renovado_002").as_str())
        );
        Ok(RespostaHttpDesktop {
            status: 200,
            cabecalhos: BTreeMap::new(),
            corpo: br#"{"ok":true}"#.to_vec(),
        })
    }));

    let perm = permissao_partida_limpa()?;
    let cofre = Arc::new(MockCofreMemoria::novo(Some(cred0)));
    let limpador = Arc::new(MockLimpadorCache::novo());
    let sessao = Arc::new(GerenciadorSessaoDesktop::novo(
        &perm,
        http.clone(),
        cofre.clone(),
        Arc::new(MockAssinador::novo()),
        relogio,
        limpador.clone(),
    )?);

    // Dispara 5 requisições concorrentes
    let mut handles = Vec::new();
    for i in 0..5 {
        let s = Arc::clone(&sessao);
        handles.push(tokio::spawn(async move {
            s.chamar_api(RequisicaoApiDesktop::get(format!("/api/v1/item/{i}")))
                .await
        }));
    }
    for h in handles {
        let resp = h.await??;
        assert_eq!(resp.status, 200);
    }

    // Foram 2 chamadas a /renovar no total (1 perda de rede + 1 retry na graça 30 s) para 5 tasks!
    // (Ou seja, apenas 1 ciclo de renovação coalescido para todas as 5 tasks.)
    assert_eq!(chamadas_renovar.load(Ordering::Acquire), 2);
    assert_eq!(cofre.total_limpezas(), 0);
    assert_eq!(limpador.total(), 0);

    // Cenário 2: 503 ou 403 NÃO limpam cofre nem cache; 401 aparelho_revogado LIMPA tudo!
    let cofre2 = Arc::new(MockCofreMemoria::novo(Some(credencial_teste(
        EscopoAparelho::Operacao,
    ))));
    let limpador2 = Arc::new(MockLimpadorCache::novo());
    let http_err = Arc::new(MockHttp::com_handler(|req| {
        if req.rota == "/api/v1/temporario" {
            return Ok(RespostaHttpDesktop {
                status: 503,
                cabecalhos: BTreeMap::new(),
                corpo: br#"{"codigo":"indisponivel"}"#.to_vec(),
            });
        }
        Ok(RespostaHttpDesktop {
            status: 401,
            cabecalhos: BTreeMap::new(),
            corpo: br#"{"codigo":"aparelho_revogado"}"#.to_vec(),
        })
    }));

    let sessao2 = GerenciadorSessaoDesktop::novo(
        &perm,
        http_err,
        cofre2.clone(),
        Arc::new(MockAssinador::novo()),
        Arc::new(MockRelogio::novo(1_700_000_000)),
        limpador2.clone(),
    )?;

    let r503 = sessao2
        .chamar_api(RequisicaoApiDesktop::get("/api/v1/temporario"))
        .await?;
    assert_eq!(r503.status, 503);
    assert_eq!(cofre2.total_limpezas(), 0);
    assert_eq!(limpador2.total(), 0);
    assert!(sessao2.estado_sessao_js().await.autenticado);

    let Err(e_rev) = sessao2
        .chamar_api(RequisicaoApiDesktop::get("/api/v1/revogado"))
        .await
    else {
        return Err("401 aparelho_revogado deveria retornar Err".into());
    };
    assert_eq!(e_rev.codigo, "aparelho_revogado");
    assert_eq!(cofre2.total_limpezas(), 1);
    assert_eq!(limpador2.total(), 1);
    assert!(!sessao2.estado_sessao_js().await.autenticado);

    Ok(())
}

// =========================================================================
// 11. Testes negativos Rodada R2 (Auditoria cross-model — achados #1..#18)
// =========================================================================

#[test]
fn r2_achado1_midia_e_api_permitem_barra_codificada_e_arroba_na_query_e_bloqueiam_no_path() -> Res {
    // TD-9: query com caminho=midia%2Flogo.png e nomes com '@' são aceitos
    let permitidas_midia = [
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Flogo.png",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Fsub%2Ffoto%402x.png",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Ffoto@2x.png",
        "/api/v1/areas/trabalho/arquivos/previa?caminho=relatorios%2F2026%2Fresumo@v1.html",
        "/api/v1/areas/trabalho/arquivos/pdf/pagina/2?caminho=docs%2Ffatura%40final.pdf&escala=1.5",
    ];
    for rota in permitidas_midia {
        let req = RequisicaoMidiaLocal {
            metodo: "GET".to_string(),
            rota: rota.to_string(),
            cabecalhos: BTreeMap::new(),
        };
        assert!(
            preparar_requisicao_midia(&req).is_ok(),
            "rota de mídia válida deveria ser aceita: {rota}"
        );
        assert!(
            validar_rota_api_desktop(rota).is_ok(),
            "rota de API válida deveria ser aceita: {rota}"
        );
    }

    // Negativos: %2f/@ no path antes do '?', traversal na query codificada e duplo encoding
    let bloqueadas_ambos = [
        "/api/v1/areas/trabalho%2Foutro/arquivos/conteudo?caminho=logo.png",
        "/api/v1/areas/trabalho@evil/arquivos/conteudo?caminho=logo.png",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2F..%2Fsegredo.txt",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=%2Fetc%2Fpasswd",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=%2e%2e%2Fsegredo.txt",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2F%252e%252e%2Fsegredo.txt",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2F%252fsegredo.txt",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Flogo.png%00.jpg",
    ];
    for rota in bloqueadas_ambos {
        let req = RequisicaoMidiaLocal {
            metodo: "GET".to_string(),
            rota: rota.to_string(),
            cabecalhos: BTreeMap::new(),
        };
        assert!(
            preparar_requisicao_midia(&req).is_err(),
            "rota maliciosa de mídia deveria ser bloqueada: {rota}"
        );
        assert!(
            validar_rota_api_desktop(rota).is_err(),
            "rota maliciosa de API deveria ser bloqueada: {rota}"
        );
    }

    assert!(validar_rota_api_desktop("/api/v1/conversas%2F123").is_err());
    assert!(validar_rota_api_desktop("/api/v1/conversas@evil/mensagens").is_err());

    Ok(())
}

#[tokio::test]
async fn r2_achado2_trava_f6_recusa_descartar_ou_reenviar_item_nao_bloqueador_ou_enviado() -> Res {
    let pool = SqlitePool::connect("sqlite::memory:").await?;
    let cofre = Cofre::novo("chave-mestra-r2-achado2-0123456789abcdef");
    let perm = permissao_partida_limpa()?;
    let fila = FilaOfflineDesktop::abrir(pool, cofre, &perm, 1).await?;

    let m1 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_f6".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"n":1}"#.to_string(),
            visto_ate_evento_id: "g1:10".to_string(),
            visto_em_servidor_s: 1_000,
            criado_no_cliente_s: 1_000,
        })
        .await?;
    let m2 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_f6".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"n":2}"#.to_string(),
            visto_ate_evento_id: "g1:10".to_string(),
            visto_em_servidor_s: 1_001,
            criado_no_cliente_s: 1_001,
        })
        .await?;
    let m3 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_f6".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"n":3}"#.to_string(),
            visto_ate_evento_id: "g1:10".to_string(),
            visto_em_servidor_s: 1_002,
            criado_no_cliente_s: 1_002,
        })
        .await?;
    let enviado_b = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_ok".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"ok":true}"#.to_string(),
            visto_ate_evento_id: "g1:11".to_string(),
            visto_em_servidor_s: 1_003,
            criado_no_cliente_s: 1_003,
        })
        .await?;

    let transp = MockTransportadorFila::novo();
    transp.programar(
        m1.id,
        vec![ResultadoEnvioItem::FalhaDefinitiva {
            status: 422,
            motivo: "falha definitiva N".to_string(),
        }],
    );

    let rel = fila.drenar(1_010, &transp).await?;
    assert_eq!(rel.enviados, vec![enviado_b.id]);
    assert_eq!(rel.travados_f6, vec![("conv_f6".to_string(), m1.id)]);
    assert_eq!(rel.pulados_por_trava_f6, vec![m2.id, m3.id]);

    // Negativo 1: descartar(N+1) deve falhar com 409 e manter trava F-6 e estado de N+1 intactos
    let Err(e_desc_n1) = fila.descartar_item_travado(m2.id).await else {
        return Err("descartar(N+1) deveria falhar com 409".into());
    };
    assert_eq!(e_desc_n1.status, 409);
    assert!(fila.conversa_esta_travada("conv_f6").await?);
    assert_eq!(
        fila.obter_estado_item(m2.id).await?,
        Some(EstadoItemFila::Pendente)
    );

    // Negativo 2: reenviar(N+1) deve falhar com 409 e manter trava F-6 intacta
    let Err(e_reenv_n1) = fila.reenviar_item_travado(m2.id, "g1:20", 1_020).await else {
        return Err("reenviar(N+1) deveria falhar com 409".into());
    };
    assert_eq!(e_reenv_n1.status, 409);
    assert!(fila.conversa_esta_travada("conv_f6").await?);

    // Negativo 3: reenviar(enviado) e descartar(enviado) devem falhar com 409 sem regredir estado
    let Err(e_reenv_env) = fila
        .reenviar_item_travado(enviado_b.id, "g1:20", 1_020)
        .await
    else {
        return Err("reenviar(enviado) deveria falhar com 409".into());
    };
    assert_eq!(e_reenv_env.status, 409);
    let Err(e_desc_env) = fila.descartar_item_travado(enviado_b.id).await else {
        return Err("descartar(enviado) deveria falhar com 409".into());
    };
    assert_eq!(e_desc_env.status, 409);
    assert_eq!(
        fila.obter_estado_item(enviado_b.id).await?,
        Some(EstadoItemFila::Enviado)
    );

    // Drenagem extra comprova que N+1 e N+2 continuam retidos pela trava F-6 de N
    let rel_retido = fila.drenar(1_030, &transp).await?;
    assert!(rel_retido.enviados.is_empty());
    assert_eq!(rel_retido.pulados_por_trava_f6, vec![m2.id, m3.id]);

    // Somente descartar o bloqueador real (N = m1) libera a conversa para N+1 e N+2
    fila.descartar_item_travado(m1.id).await?;
    assert!(!fila.conversa_esta_travada("conv_f6").await?);
    let rel_ok = fila.drenar(1_040, &transp).await?;
    assert_eq!(rel_ok.enviados, vec![m2.id, m3.id]);

    Ok(())
}

/// Resposta de commit montada à mão (para os casos de ataque).
fn resposta_commit(campos: serde_json::Value) -> MockHttp {
    MockHttp::com_handler(move |_| {
        Ok(RespostaHttpDesktop {
            status: 200,
            cabecalhos: BTreeMap::new(),
            corpo: serde_json::to_vec(&campos).unwrap_or_default(),
        })
    })
}

#[tokio::test]
async fn r2_achado3_pareamento_rejeita_commit_sem_assinatura_ou_mitm_antes_do_reveal() -> Res {
    let assinador = MockAssinador::novo();
    let verificador = MockVerificadorServidor;
    let chave_servidor_real = b"chave-ed25519-servidor-real-32b!".to_vec();
    let chave_real_b64 = codificar_base64url_sem_padding(&chave_servidor_real);

    // Caso 1: MITM responde fase commit SEM assinatura -> aborta antes do reveal
    let http_sem_sig = resposta_commit(json!({
        "desafio_id": "par_mitm_1",
        "nonce_servidor_hex": NONCE_SRV_TESTE,
        "chave_servidor_pub_b64url": chave_real_b64,
        "expira_em": 1_700_000_120,
    }));
    let Err(e_sem) = executar_pareamento_commit_reveal(
        &http_sem_sig,
        &assinador,
        &verificador,
        pedido_pareamento_teste(chave_servidor_real.clone()),
    )
    .await
    else {
        return Err("commit sem assinatura deveria ser abortado".into());
    };
    assert_eq!(e_sem.status, 401);
    assert_eq!(e_sem.codigo, "pareamento.commit_resposta_invalida");
    assert_eq!(
        http_sem_sig.chamadas().len(),
        1,
        "fase revelar NUNCA deve ser chamada sem assinatura válida do servidor"
    );

    // Caso 2: MITM anuncia a própria chave -> o pino da chave fora de banda recusa
    let chave_atacante = b"chave-atacante-mitm-32-bytes-aa!".to_vec();
    let corpos = Arc::new(Mutex::new(Vec::new()));
    let http_outra_chave = servidor_pareamento_falso(
        chave_atacante.clone(),
        chave_atacante.clone(),
        Arc::clone(&corpos),
    );
    let Err(e_pino) = executar_pareamento_commit_reveal(
        &http_outra_chave,
        &assinador,
        &verificador,
        pedido_pareamento_teste(chave_servidor_real.clone()),
    )
    .await
    else {
        return Err("chave anunciada diferente da fora de banda deveria ser bloqueada".into());
    };
    assert_eq!(e_pino.status, 401);
    assert_eq!(e_pino.codigo, "pareamento.chave_servidor_divergente");
    assert_eq!(http_outra_chave.chamadas().len(), 1);

    // Caso 3: MITM repete a chave real mas assina com a dele -> assinatura recusada
    let http_mitm = servidor_pareamento_falso(
        chave_servidor_real.clone(),
        chave_atacante,
        Arc::new(Mutex::new(Vec::new())),
    );
    let Err(e_mitm) = executar_pareamento_commit_reveal(
        &http_mitm,
        &assinador,
        &verificador,
        pedido_pareamento_teste(chave_servidor_real.clone()),
    )
    .await
    else {
        return Err("commit com assinatura de outra chave deveria ser bloqueado".into());
    };
    assert_eq!(e_mitm.status, 401);
    assert_eq!(e_mitm.codigo, "pareamento.assinatura_servidor_recusada");
    assert_eq!(http_mitm.chamadas().len(), 1);

    // Caso 4: replay de assinatura real sobre OUTRO compromisso -> recusada antes do reveal
    let msg_outro = montar_mensagem_commit_servidor(
        "par_replay",
        "compromisso-outro",
        NONCE_SRV_TESTE,
        1_700_000_120,
    );
    let sig_outro = MockVerificadorServidor::assinar(&chave_servidor_real, &msg_outro);
    let http_replay = resposta_commit(json!({
        "desafio_id": "par_replay",
        "nonce_servidor_hex": NONCE_SRV_TESTE,
        "chave_servidor_pub_b64url": chave_real_b64,
        "assinatura_servidor_b64url": codificar_base64url_sem_padding(&sig_outro),
        "expira_em": 1_700_000_120,
    }));
    let Err(e_rep) = executar_pareamento_commit_reveal(
        &http_replay,
        &assinador,
        &verificador,
        pedido_pareamento_teste(chave_servidor_real.clone()),
    )
    .await
    else {
        return Err("assinatura de outro compromisso deveria falhar".into());
    };
    assert_eq!(e_rep.status, 401);
    assert_eq!(e_rep.codigo, "pareamento.assinatura_servidor_recusada");
    assert_eq!(http_replay.chamadas().len(), 1);

    // Caso 5: assinatura truncada/inválida ou nonce do servidor malformado -> 401 antes do reveal
    for (sig, nonce) in [
        ("AAAA", NONCE_SRV_TESTE),
        ("!!!invalido!!!", NONCE_SRV_TESTE),
        ("", NONCE_SRV_TESTE),
        ("AAAA", "nonce-curto"),
        (
            "AAAA",
            "EEADAE01659DD91B15A857CDD360DFD545937D8CE74B6F67181A128A0CA43BE4",
        ),
    ] {
        let http_trunc = resposta_commit(json!({
            "desafio_id": "par_trunc",
            "nonce_servidor_hex": nonce,
            "chave_servidor_pub_b64url": chave_real_b64,
            "assinatura_servidor_b64url": sig,
            "expira_em": 1_700_000_120,
        }));
        let Err(e_trunc) = executar_pareamento_commit_reveal(
            &http_trunc,
            &assinador,
            &verificador,
            pedido_pareamento_teste(chave_servidor_real.clone()),
        )
        .await
        else {
            return Err(format!("assinatura '{sig}' / nonce '{nonce}' deveria falhar").into());
        };
        assert_eq!(e_trunc.status, 401);
        assert_eq!(http_trunc.chamadas().len(), 1);
    }

    Ok(())
}

#[test]
fn r2_achado4_e_17_lancador_na_navegacao_filha_e_host_rotulo_unico() -> Res {
    let pol = politica_padrao()?;
    let lancador = LancadorUsoUnico::armar(
        pol.clone(),
        "caixa",
        SegredoTexto::novo("b_0123456789abcdefghijklmnopqrstuvwxyzABCDEF".to_string()),
        1_700_000_060,
    )?;

    // Achado #4: enquanto armado, libera apenas a URL exata do lançador para o mesmo slug
    assert!(matches!(
        validar_navegacao_filha_app_com_lancador(
            "https://portal.exemplo/apps/caixa/abrir",
            &pol,
            "caixa",
            &lancador
        ),
        DecisaoNavegacao::Permitir(_)
    ));

    // Mesmo armado, bloqueia query, fragmento, outro slug e outras rotas do portal
    for bloqueada in [
        "https://portal.exemplo/apps/caixa/abrir?extra=1",
        "https://portal.exemplo/apps/caixa/abrir#frag",
        "https://portal.exemplo/apps/outro/abrir",
        "https://portal.exemplo/conversas",
    ] {
        assert_eq!(
            validar_navegacao_filha_app_com_lancador(bloqueada, &pol, "caixa", &lancador),
            DecisaoNavegacao::Bloquear(MotivoBloqueioUrl::OrigemPortalBloqueadaNaFilha),
            "URL do portal fora da exata do lançador deveria ser bloqueada: {bloqueada}"
        );
    }
    assert_eq!(
        validar_navegacao_filha_app_com_lancador(
            "https://portal.exemplo/apps/caixa/abrir",
            &pol,
            "outro",
            &lancador
        ),
        DecisaoNavegacao::Bloquear(MotivoBloqueioUrl::OrigemPortalBloqueadaNaFilha)
    );

    // Após consumo (desarmado), a URL do lançador volta a ser bloqueada na filha
    let _ = lancador.consumir_para_url("https://portal.exemplo/apps/caixa/abrir", 1_700_000_010)?;
    assert!(!lancador.esta_armado());
    assert_eq!(
        validar_navegacao_filha_app_com_lancador(
            "https://portal.exemplo/apps/caixa/abrir",
            &pol,
            "caixa",
            &lancador
        ),
        DecisaoNavegacao::Bloquear(MotivoBloqueioUrl::OrigemPortalBloqueadaNaFilha)
    );

    // Micro-ajuste R3: PoliticaUrlDesktop com porta_portal = Some(443) normaliza origem sem :443
    let pol_443 = PoliticaUrlDesktop::nova("portal.exemplo", Some(443), "apps-isolados.exemplo")?;
    assert_eq!(pol_443.origem_portal(), "https://portal.exemplo");
    let lanc_443 = LancadorUsoUnico::armar(
        pol_443.clone(),
        "caixa",
        SegredoTexto::novo("b_0123456789abcdefghijklmnopqrstuvwxyzABCDEF".to_string()),
        1_700_000_060,
    )?;
    assert!(matches!(
        validar_navegacao_filha_app_com_lancador(
            "https://portal.exemplo/apps/caixa/abrir",
            &pol_443,
            "caixa",
            &lanc_443
        ),
        DecisaoNavegacao::Permitir(_)
    ));
    assert!(matches!(
        validar_navegacao_filha_app_com_lancador(
            "https://portal.exemplo:443/apps/caixa/abrir",
            &pol_443,
            "caixa",
            &lanc_443
        ),
        DecisaoNavegacao::Permitir(_)
    ));

    // Achado #17: hosts de rótulo único (ex.: https://intranet/) recusados em todos os pontos
    for single in [
        "https://intranet/",
        "https://intranet/painel",
        "https://corp/",
    ] {
        assert!(
            validar_abrir_externo(single).is_err(),
            "host de rótulo único deveria ser bloqueado em abrirExterno: {single}"
        );
        assert!(
            matches!(
                validar_navegacao_filha_externa(single, &pol),
                DecisaoNavegacao::Bloquear(_)
            ),
            "host de rótulo único deveria ser bloqueado na filha externa: {single}"
        );
        assert!(validar_url_estrita_w2(single, None, None).is_err());
    }
    assert!(PoliticaUrlDesktop::nova("intranet", None, "apps.exemplo").is_err());

    Ok(())
}

#[test]
fn r2_achado5_guarda_partida_os_sem_panic_com_bytes_nao_utf8() -> Res {
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let arg_invalido_limpo = OsString::from_vec(vec![b'-', b'-', b'f', 0xff, 0xfe]);
        let env_val_limpo = OsString::from_vec(vec![b'a', b'b', 0x80, b'c']);
        let perm = verificar_guarda_partida_os(
            &[OsString::from("app"), arg_invalido_limpo],
            &[(OsString::from("VAR_QUALQUER"), env_val_limpo)],
        );
        assert!(perm.is_ok());

        let mut arg_debug_bytes = b"--REMOTE-DEBUGGING-PORT=9222".to_vec();
        arg_debug_bytes.push(0xff);
        let arg_debug = OsString::from_vec(arg_debug_bytes);
        let viol = verificar_guarda_partida_os(
            &[OsString::from("app"), arg_debug],
            &[(OsString::from("LANG"), OsString::from("pt_BR"))],
        );
        let Err(v) = viol else {
            return Err(
                "flag remote-debugging misturada com byte não-UTF8 deveria bloquear".into(),
            );
        };
        assert!(!v.pode_carregar_cofre);
        assert!(!v.pode_abrir_janela);
    }

    Ok(())
}

#[tokio::test]
async fn r2_achado6_fechamento_m4_bloqueia_sem_tokens_ate_confirmacao_da_varredura() -> Res {
    let tmp = TempDir::new()?;
    let sqlite_leg = tmp.path().join("legado.db");
    let dados_leg = tmp.path().join(".dados-orquestrador");
    fs::write(&sqlite_leg, b"sqlite-sem-token-extraido")?;
    fs::create_dir_all(&dados_leg)?;

    let artefatos = ArtefatosLegadoM4 {
        sqlite_legado: Some(sqlite_leg.clone()),
        dados_orquestrador: Some(dados_leg.clone()),
        tokens_legados: Vec::new(),
    };
    let mut maq = MaquinaFechamentoM4::detectar(artefatos);
    let sonda_vazia = MockSondaM4 {
        status_por_rotulo: BTreeMap::new(),
    };

    // Chamar confirmar_remocao_apos_varredura antes de entrar em BloqueadoSemTokensIdentificados -> 409
    let Err(e_estado) = maq.confirmar_remocao_apos_varredura_sem_tokens(true, true) else {
        return Err("confirmar varredura fora do estado bloqueado deveria retornar 409".into());
    };
    assert_eq!(e_estado.status, 409);

    // Executar com confirmação mas 0 tokens identificados -> bloqueia sem apagar nada!
    let est = maq.executar_com_confirmacao(true, &sonda_vazia).await?;
    assert!(matches!(
        est,
        EstadoFechamentoM4::BloqueadoSemTokensIdentificados {
            tem_sqlite_legado: true,
            tem_dados_orquestrador: true,
            ..
        }
    ));
    assert!(sqlite_leg.exists() && dados_leg.exists());

    // Falta confirmação da varredura ou do usuário -> 403 e arquivos preservados
    let Err(e1) = maq.confirmar_remocao_apos_varredura_sem_tokens(true, false) else {
        return Err("sem confirmação da varredura deveria retornar 403".into());
    };
    assert_eq!(e1.status, 403);
    let Err(e2) = maq.confirmar_remocao_apos_varredura_sem_tokens(false, true) else {
        return Err("sem confirmação do usuário deveria retornar 403".into());
    };
    assert_eq!(e2.status, 403);
    assert!(sqlite_leg.exists() && dados_leg.exists());

    // Com confirmação dupla explícita -> remove com segurança e conclui limpo
    let est_final = maq.confirmar_remocao_apos_varredura_sem_tokens(true, true)?;
    assert!(matches!(
        est_final,
        EstadoFechamentoM4::ConcluidoLimpo { .. }
    ));
    assert!(!sqlite_leg.exists() && !dados_leg.exists());

    Ok(())
}

struct MockTransportadorLentoConcorrente {
    chamadas_por_item: Mutex<BTreeMap<i64, usize>>,
}

impl MockTransportadorLentoConcorrente {
    fn novo() -> Self {
        Self {
            chamadas_por_item: Mutex::new(BTreeMap::new()),
        }
    }

    fn total_para(&self, item_id: i64) -> usize {
        self.chamadas_por_item
            .lock()
            .ok()
            .and_then(|g| g.get(&item_id).copied())
            .unwrap_or(0)
    }
}

impl TransportadorFilaOffline for MockTransportadorLentoConcorrente {
    fn enviar_item<'a>(
        &'a self,
        item: &'a ItemFilaDescriptografado,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ResultadoEnvioItem> + Send + 'a>> {
        Box::pin(async move {
            let n = {
                if let Ok(mut g) = self.chamadas_por_item.lock() {
                    let c = g.entry(item.id).or_insert(0);
                    *c += 1;
                    *c
                } else {
                    1
                }
            };
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            if n > 1 {
                // Simula o servidor devolvendo 409 em envio duplicado concorrente
                return ResultadoEnvioItem::ConflitoIdempotencia409 {
                    motivo: "envio duplicado em andamento".to_string(),
                };
            }
            ResultadoEnvioItem::Entregue
        })
    }
}

#[tokio::test]
async fn r2_achado7_fila_offline_drenagem_concorrente_sem_envio_duplicado_nem_regressao() -> Res {
    let pool = SqlitePool::connect("sqlite::memory:").await?;
    let cofre = Cofre::novo("chave-mestra-r2-achado7-0123456789abcdef");
    let perm = permissao_partida_limpa()?;
    let fila = Arc::new(FilaOfflineDesktop::abrir(pool, cofre, &perm, 2).await?);

    let item = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_conc".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"texto":"unico"}"#.to_string(),
            visto_ate_evento_id: "g1:30".to_string(),
            visto_em_servidor_s: 5_000,
            criado_no_cliente_s: 5_000,
        })
        .await?;

    let transp = Arc::new(MockTransportadorLentoConcorrente::novo());
    let f1 = Arc::clone(&fila);
    let f2 = Arc::clone(&fila);
    let t1 = Arc::clone(&transp);
    let t2 = Arc::clone(&transp);

    let (r1, r2) = tokio::join!(
        async move { f1.drenar(5_010, t1.as_ref()).await },
        async move { f2.drenar(5_010, t2.as_ref()).await }
    );
    let rel1 = r1?;
    let rel2 = r2?;

    assert_eq!(transp.total_para(item.id), 1);
    assert_eq!(rel1.enviados.len() + rel2.enviados.len(), 1);
    assert!(rel1.travados_f6.is_empty() && rel2.travados_f6.is_empty());
    assert!(!fila.conversa_esta_travada("conv_conc").await?);
    assert_eq!(
        fila.obter_estado_item(item.id).await?,
        Some(EstadoItemFila::Enviado)
    );

    Ok(())
}

#[tokio::test]
async fn r2_achado8_ponte_api_rejeita_cabecalhos_forjados_e_metodos_proibidos() -> Res {
    let perm = permissao_partida_limpa()?;
    let http = Arc::new(MockHttp::com_handler(|_| {
        Ok(RespostaHttpDesktop {
            status: 200,
            cabecalhos: BTreeMap::new(),
            corpo: br#"{"ok":true}"#.to_vec(),
        })
    }));
    let sessao = GerenciadorSessaoDesktop::novo(
        &perm,
        http.clone(),
        Arc::new(MockCofreMemoria::novo(Some(credencial_teste(
            EscopoAparelho::Admin,
        )))),
        Arc::new(MockAssinador::novo()),
        Arc::new(MockRelogio::novo(1_700_000_000)),
        Arc::new(MockLimpadorCache::novo()),
    )?;

    // Cabeçalhos proibidos vindos do JS devem falhar com 403 sem disparar HTTP
    for (nome, valor) in [
        ("Sec-Fetch-Site", "none"),
        ("Origin", "https://evil.exemplo"),
        ("Host", "outro.exemplo"),
        ("X-Nucleo-Interno", "1"),
        ("X-Nivel3-Desafio-Id", "des_forjado_0123456789"),
        ("Transfer-Encoding", "chunked"),
        ("Authorization", "Bearer forjado"),
        ("DPoP", "jwt-forjado"),
        ("Cookie", "sessao=forjada"),
    ] {
        let mut req = RequisicaoApiDesktop::get("/api/v1/conversas");
        req.cabecalhos_extras
            .insert(nome.to_string(), valor.to_string());
        let Err(e) = sessao.chamar_api(req).await else {
            return Err(format!("cabeçalho proibido '{nome}' deveria ser bloqueado").into());
        };
        assert_eq!(e.status, 403);
        assert_eq!(e.codigo, "api.cabecalho_nao_permitido");
    }

    // Métodos fora da lista fechada (TRACE, CONNECT, OPTIONS, arbitrário) falham com 405
    for metodo in ["TRACE", "CONNECT", "OPTIONS", "PROPFIND"] {
        let req = RequisicaoApiDesktop {
            metodo: metodo.to_string(),
            rota: "/api/v1/conversas".to_string(),
            cabecalhos_extras: BTreeMap::new(),
            corpo: None,
        };
        let Err(e) = sessao.chamar_api(req).await else {
            return Err(format!("método proibido '{metodo}' deveria falhar com 405").into());
        };
        assert_eq!(e.status, 405);
    }
    assert!(http.chamadas().is_empty());

    // Cabeçalhos da lista fechada (Content-Type, Accept, If-None-Match, Idempotency-Key, Range) passam
    let mut req_ok = RequisicaoApiDesktop::get("/api/v1/conversas");
    req_ok
        .cabecalhos_extras
        .insert("Accept".to_string(), "application/json".to_string());
    req_ok
        .cabecalhos_extras
        .insert("If-None-Match".to_string(), "\"v1\"".to_string());
    req_ok
        .cabecalhos_extras
        .insert("Idempotency-Key".to_string(), "idem-ok-1".to_string());
    req_ok
        .cabecalhos_extras
        .insert("Range".to_string(), "bytes=0-10".to_string());
    let resp = sessao.chamar_api(req_ok).await?;
    assert_eq!(resp.status, 200);
    assert_eq!(http.chamadas().len(), 1);

    Ok(())
}

#[tokio::test]
async fn r2_achado9_nivel3_hash_item_canonico_bloqueia_adulteracao_de_rota_ou_corpo() -> Res {
    // Ordem de chaves JSON não altera hash canônico
    assert_eq!(
        calcular_hash_item_lote_canonico("/api/v1/envios/1", &json!({"b": 2, "a": 1})),
        calcular_hash_item_lote_canonico("/api/v1/envios/1", &json!({"a": 1, "b": 2}))
    );

    // Item com hash calculado sobre corpo original, mas corpo adulterado no resumo recebido
    let hash_original =
        calcular_hash_item_lote_canonico("/api/v1/envios/item-1", &json!({"dest":"A"}));
    let itens_adulterados = vec![ItemLoteNivel3 {
        item_id: "item-1".to_string(),
        resumo_item: "Enviar mensagem cliente A".to_string(),
        hash_sha256: hash_original,
        rota_execucao: "/api/v1/envios/item-1".to_string(),
        idempotency_key: "idem-adul-1".to_string(),
        corpo_json: json!({"dest":"ATACANTE"}),
    }];
    let hash_lote = calcular_hash_lote_ordenado(&itens_adulterados);
    let resumo_adulterado = ResumoDesafioNivel3Servidor {
        desafio_id: "des_adulterado_012345".to_string(),
        acao_codigo: Some("envio_externo_lote".to_string()),
        resumo_canonico: "Lote adulterado".to_string(),
        acao_hash_sha256: hash_lote,
        criado_em_s: Some(1_700_000_000),
        expira_em_s: 1_700_000_120,
        metodos_aceitos: Some(vec!["passkey".to_string(), "aparelho".to_string()]),
        itens_lote: itens_adulterados,
    };
    let bytes = serde_json::to_vec(&resumo_adulterado)?;

    let http = Arc::new(MockHttp::com_handler(move |_| {
        Ok(RespostaHttpDesktop {
            status: 200,
            cabecalhos: BTreeMap::new(),
            corpo: bytes.clone(),
        })
    }));
    let assinador = Arc::new(MockAssinador::novo());
    let perm = permissao_partida_limpa()?;
    let sessao = GerenciadorSessaoDesktop::novo(
        &perm,
        http,
        Arc::new(MockCofreMemoria::novo(Some(credencial_teste(
            EscopoAparelho::Admin,
        )))),
        assinador.clone(),
        Arc::new(MockRelogio::novo(1_700_000_010)),
        Arc::new(MockLimpadorCache::novo()),
    )?;

    let Err(e) = confirmar_nivel3(
        &sessao,
        PedidoConfirmacaoNivel3Js {
            desafio_id: "des_adulterado_012345".to_string(),
        },
    )
    .await
    else {
        return Err("adulteração do corpo de item do lote deveria ser bloqueada".into());
    };
    assert_eq!(e.status, 403);
    assert_eq!(e.codigo, "nivel3.lote_hash_item_divergente");
    assert!(
        assinador.prompts().is_empty(),
        "prompt Windows Hello nunca deve abrir quando o hash do item diverge"
    );

    Ok(())
}

struct MockClienteUploadComOffset {
    offset_inicial: u64,
    fatias_recebidas: Mutex<Vec<(u64, usize)>>,
    sha_final: Mutex<Option<String>>,
}

impl MockClienteUploadComOffset {
    fn novo(offset_inicial: u64) -> Self {
        Self {
            offset_inicial,
            fatias_recebidas: Mutex::new(Vec::new()),
            sha_final: Mutex::new(None),
        }
    }
}

impl ClienteUploadDesktop for MockClienteUploadComOffset {
    fn iniciar_upload<'a>(
        &'a self,
        _arquivo_local_id: &'a str,
        _nome_exibicao: &'a str,
        _tamanho_bytes: u64,
        _destino: &'a DestinoUpload,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<SessaoUploadCriada, ErroDesktop>> + Send + 'a>,
    > {
        let offset = self.offset_inicial;
        Box::pin(async move {
            Ok(SessaoUploadCriada {
                upload_id: "upl_retomada_0123456789abc".to_string(),
                offset,
                tamanho_fatia_max: MAX_CHUNK_UPLOAD_BYTES,
            })
        })
    }

    fn enviar_fatia<'a>(
        &'a self,
        _upload_id: &'a str,
        offset: u64,
        dados: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64, ErroDesktop>> + Send + 'a>>
    {
        Box::pin(async move {
            let len = dados.len();
            if let Ok(mut g) = self.fatias_recebidas.lock() {
                g.push((offset, len));
            }
            Ok(offset + (len as u64))
        })
    }

    fn concluir_upload<'a>(
        &'a self,
        _upload_id: &'a str,
        sha256_hex_str: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ErroDesktop>> + Send + 'a>>
    {
        Box::pin(async move {
            if let Ok(mut g) = self.sha_final.lock() {
                *g = Some(sha256_hex_str.to_string());
            }
            Ok(())
        })
    }
}

#[tokio::test]
async fn r2_achado10_e_11_dnd_retomada_calcula_sha256_total_e_previne_troca_toctou() -> Res {
    let dir = TempDir::new()?;
    let arq = dir.path().join("retomavel.bin");
    let conteudo: Vec<u8> = (0u8..=255).cycle().take(50_000).collect();
    fs::write(&arq, &conteudo)?;

    let mut reg = RegistroDndOpaco::novo();
    let lote = reg.registrar_lote_hdrop(std::slice::from_ref(&arq))?;
    let id = &lote[0].arquivo_local_id;

    // Achado #10a: retomada com sessao.offset = 16_384 envia apenas [16_384..50_000) mas entrega SHA-256 TOTAL
    let mock_ret = MockClienteUploadComOffset::novo(16_384);
    let res = reg
        .enviar_arquivo_em_chunks(id, DestinoUpload::Drive, 16_384, &mock_ret)
        .await?;
    assert_eq!(res.chunks_enviados, 3);
    assert_eq!(res.sha256_total, sha256_hex(&conteudo));
    assert_eq!(
        mock_ret.sha_final.lock().ok().and_then(|g| g.clone()),
        Some(sha256_hex(&conteudo))
    );
    let fatias = mock_ret
        .fatias_recebidas
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert_eq!(fatias.first().map(|(off, _)| *off), Some(16_384));

    // Achado #10b: offset devolvido pelo servidor maior que o arquivo -> 409 sem concluir
    let mock_maior = MockClienteUploadComOffset::novo(60_000);
    let Err(e_off) = reg
        .enviar_arquivo_em_chunks(id, DestinoUpload::Drive, 16_384, &mock_maior)
        .await
    else {
        return Err("offset > tamanho_bytes deveria falhar com 409".into());
    };
    assert_eq!(e_off.status, 409);
    assert_eq!(e_off.codigo, "dnd.offset_servidor_maior_que_arquivo");
    assert!(
        mock_maior
            .sha_final
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .is_none()
    );

    // Achado #11a: trocar o caminho por outro arquivo após registro NÃO altera o descritor aberto!
    // No Windows, `share_mode(1)` (`FILE_SHARE_READ`) impede remoção/sobrescrita enquanto o arquivo
    // está registrado; no Unix, o descritor aberto mantém o conteúdo original mesmo após `unlink`/symlink.
    let substituto = dir.path().join("substituto.bin");
    fs::write(&substituto, b"CONTEUDO_ATACANTE_DIFFERENTE")?;
    #[cfg(unix)]
    {
        fs::remove_file(&arq)?;
        std::os::unix::fs::symlink(&substituto, &arq)?;
    }
    #[cfg(windows)]
    {
        assert!(
            fs::remove_file(&arq).is_err(),
            "FILE_SHARE_READ no Windows deve bloquear remoção enquanto registrado"
        );
    }
    let chunk_orig = reg.ler_chunk_por_id(id, 0, 64)?;
    assert_eq!(chunk_orig.dados, &conteudo[..64]);

    // Achado #11b: truncar in-place um arquivo cujo descritor está aberto -> detectado com 409 (Unix)
    // ou bloqueado pelo `FILE_SHARE_READ` na abertura da escrita (Windows).
    let arq_mut = dir.path().join("mutavel.bin");
    fs::write(&arq_mut, b"0123456789abcdef")?;
    let lote_mut = reg.registrar_lote_hdrop(std::slice::from_ref(&arq_mut))?;
    #[cfg(unix)]
    {
        fs::write(&arq_mut, b"curto")?;
        let Err(e_mod) = reg.ler_chunk_por_id(&lote_mut[0].arquivo_local_id, 0, 16) else {
            return Err("arquivo com tamanho alterado deveria falhar com 409".into());
        };
        assert_eq!(e_mod.status, 409);
        assert_eq!(e_mod.codigo, "dnd.arquivo_modificado");
    }
    #[cfg(windows)]
    {
        assert!(
            fs::write(&arq_mut, b"curto").is_err(),
            "FILE_SHARE_READ no Windows deve bloquear sobrescrita enquanto registrado"
        );
        let chunk_intacto = reg.ler_chunk_por_id(&lote_mut[0].arquivo_local_id, 0, 16)?;
        assert_eq!(chunk_intacto.dados, b"0123456789abcdef");
    }

    Ok(())
}

#[tokio::test]
async fn r2_achado12_e_13_fila_hmac_debug_redigido_e_linha_corrompida_isolada() -> Res {
    let pool = SqlitePool::connect("sqlite::memory:").await?;
    let cofre = Cofre::novo("chave-mestra-r2-achado12-13-0123456789abc");
    let perm = permissao_partida_limpa()?;
    let fila = FilaOfflineDesktop::abrir(pool.clone(), cofre, &perm, 2).await?;

    // Achado #12: Debug redigido em PedidoEnfileirarOffline e ItemFilaDescriptografado + HMAC (não SHA-256 sem sal)
    let corpo_curto = r#"{"texto":"ok"}"#;
    let pedido_dbg = PedidoEnfileirarOffline {
        conversa_id: "conv_corr".to_string(),
        tipo: TipoItemFilaOffline::MensagemConversa,
        nivel: NivelOperacaoOffline::Nivel2,
        corpo_json: corpo_curto.to_string(),
        visto_ate_evento_id: "g1:10".to_string(),
        visto_em_servidor_s: 2_000,
        criado_no_cliente_s: 2_000,
    };
    let txt_dbg_ped = format!("{pedido_dbg:?}");
    assert!(!txt_dbg_ped.contains("\"ok\""));
    assert!(txt_dbg_ped.contains("[REDACTED]"));

    let a1 = fila.enfileirar(pedido_dbg).await?;
    let txt_dbg_item = format!("{a1:?}");
    assert!(!txt_dbg_item.contains("\"ok\""));
    assert!(txt_dbg_item.contains("[REDACTED]"));

    let a2 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_corr".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: corpo_curto.to_string(),
            visto_ate_evento_id: "g1:10".to_string(),
            visto_em_servidor_s: 2_001,
            criado_no_cliente_s: 2_001,
        })
        .await?;

    // HMAC != SHA-256 sem sal, e duas mensagens idênticas ("ok") geram tags distintas
    assert_ne!(a1.corpo_sha256, sha256_hex(corpo_curto.as_bytes()));
    assert_ne!(a1.corpo_sha256, a2.corpo_sha256);

    let b1 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_saudavel".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"texto":"saudavel"}"#.to_string(),
            visto_ate_evento_id: "g1:12".to_string(),
            visto_em_servidor_s: 2_002,
            criado_no_cliente_s: 2_002,
        })
        .await?;

    // Achado #13: corrompe apenas a linha a1 no SQLite; listar_pendentes NÃO quebra o resto!
    sqlx::query("UPDATE desktop_fila_offline SET corpo_cifrado = 'v2:corrompido' WHERE id = ?1")
        .bind(a1.id)
        .execute(&pool)
        .await?;

    let pendentes = fila.listar_pendentes().await?;
    let ids_pendentes: Vec<i64> = pendentes.iter().map(|i| i.id).collect();
    assert_eq!(ids_pendentes, vec![a2.id, b1.id]);
    assert_eq!(
        fila.obter_estado_item(a1.id).await?,
        Some(EstadoItemFila::Corrompido)
    );
    assert!(fila.conversa_esta_travada("conv_corr").await?);
    assert!(!fila.conversa_esta_travada("conv_saudavel").await?);

    // Drenagem envia conv_saudavel normalmente e retém a2 na conv_corr pela trava de a1
    let transp = MockTransportadorFila::novo();
    let rel = fila.drenar(2_010, &transp).await?;
    assert_eq!(rel.enviados, vec![b1.id]);
    assert_eq!(rel.pulados_por_trava_f6, vec![a2.id]);

    // Item corrompido não pode ser reenviado (409), mas pode ser descartado para destravar conv_corr
    let Err(e_re) = fila.reenviar_item_travado(a1.id, "g1:20", 2_020).await else {
        return Err("item corrompido não deveria poder ser reenviado".into());
    };
    assert_eq!(e_re.status, 409);

    fila.descartar_item_travado(a1.id).await?;
    assert!(!fila.conversa_esta_travada("conv_corr").await?);
    let rel2 = fila.drenar(2_020, &transp).await?;
    assert_eq!(rel2.enviados, vec![a2.id]);

    Ok(())
}

#[test]
fn r2_achado15_autosave_criado_com_permissao_0600() -> Res {
    let tmp = TempDir::new()?;
    let arq = tmp.path().join("estado-perm.json");
    let estado = EstadoAutosaveDesktop {
        versao: 1,
        geometria: GeometriaJanela {
            x: 100,
            y: 100,
            largura: 1280,
            altura: 720,
            maximizada: false,
            monitor_id: Some("mon-1".to_string()),
            escala_dpi: 1.0,
        },
        abas: Vec::new(),
        aba_ativa_id: None,
        chat_larg: Some(400),
        tema: "escuro".to_string(),
        ultimo_cursor_publico: Some("g1:1".to_string()),
        salvo_em_s: 1_700_000_000,
    };
    salvar_autosave_atomico(&arq, &estado)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let modo = fs::metadata(&arq)?.permissions().mode() & 0o777;
        assert_eq!(modo, 0o600);
    }

    Ok(())
}

struct MockCofreFalhaLimpeza {
    cred: CredenciaisSessao,
    tentativas_limpeza: AtomicUsize,
}

impl CofreCredenciaisDesktop for MockCofreFalhaLimpeza {
    fn carregar(&self) -> Result<Option<CredenciaisSessao>, ErroDesktop> {
        Ok(Some(self.cred.clone()))
    }

    fn salvar(&self, _cred: &CredenciaisSessao) -> Result<(), ErroDesktop> {
        Ok(())
    }

    fn limpar_tudo(&self) -> Result<(), ErroDesktop> {
        self.tentativas_limpeza.fetch_add(1, Ordering::AcqRel);
        Err(ErroDesktop::erro_interno(
            "cofre.falha_io",
            "erro simulado ao limpar cofre",
        ))
    }
}

#[tokio::test]
async fn r2_achado18_revogacao_limpa_cache_mesmo_se_cofre_falhar() -> Res {
    let perm = permissao_partida_limpa()?;
    let cofre = Arc::new(MockCofreFalhaLimpeza {
        cred: credencial_teste(EscopoAparelho::Operacao),
        tentativas_limpeza: AtomicUsize::new(0),
    });
    let limpador = Arc::new(MockLimpadorCache::novo());
    let http = Arc::new(MockHttp::com_handler(|_| {
        Ok(RespostaHttpDesktop {
            status: 401,
            cabecalhos: BTreeMap::new(),
            corpo: br#"{"codigo":"aparelho_revogado"}"#.to_vec(),
        })
    }));

    let sessao = GerenciadorSessaoDesktop::novo(
        &perm,
        http,
        cofre.clone(),
        Arc::new(MockAssinador::novo()),
        Arc::new(MockRelogio::novo(1_700_000_000)),
        limpador.clone(),
    )?;

    let Err(e) = sessao
        .chamar_api(RequisicaoApiDesktop::get("/api/v1/conversas"))
        .await
    else {
        return Err("falha na limpeza do cofre deveria ser propagada".into());
    };
    assert_eq!(e.codigo, "cofre.falha_io");
    assert_eq!(cofre.tentativas_limpeza.load(Ordering::Acquire), 1);
    assert_eq!(
        limpador.total(),
        1,
        "cache offline DEVE ser limpo mesmo quando cofre.limpar_tudo() falha"
    );
    assert!(!sessao.estado_sessao_js().await.autenticado);

    Ok(())
}

// =========================================================================
// 12. Testes negativos Rodada R3 (Rechecagem R2 — R2-A e R2-B)
// =========================================================================

#[tokio::test]
async fn r3_achado_r2a_trava_f6_preserva_menor_bloqueador_promove_corrompido_e_permite_anterior_saudavel()
-> Res {
    let pool = SqlitePool::connect("sqlite::memory:").await?;
    let cofre = Cofre::novo("chave-mestra-r3-r2a-0123456789abcdef0123");
    let perm = permissao_partida_limpa()?;
    let fila = FilaOfflineDesktop::abrir(pool.clone(), cofre, &perm, 1).await?;

    // Parte 1: m1 (falha_definitiva) + m2 (corrompido) + m3 (pendente) na mesma conversa
    let m1 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_r2a".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"seq":1}"#.to_string(),
            visto_ate_evento_id: "g1:10".to_string(),
            visto_em_servidor_s: 1_000,
            criado_no_cliente_s: 1_000,
        })
        .await?;
    let m2 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_r2a".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"seq":2}"#.to_string(),
            visto_ate_evento_id: "g1:10".to_string(),
            visto_em_servidor_s: 1_001,
            criado_no_cliente_s: 1_001,
        })
        .await?;
    let m3 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_r2a".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"seq":3}"#.to_string(),
            visto_ate_evento_id: "g1:10".to_string(),
            visto_em_servidor_s: 1_002,
            criado_no_cliente_s: 1_002,
        })
        .await?;

    let transp = MockTransportadorFila::novo();
    transp.programar(
        m1.id,
        vec![ResultadoEnvioItem::FalhaDefinitiva {
            status: 422,
            motivo: "m1 falha definitiva".to_string(),
        }],
    );

    let rel_trav = fila.drenar(1_010, &transp).await?;
    assert_eq!(rel_trav.travados_f6, vec![("conv_r2a".to_string(), m1.id)]);
    assert_eq!(rel_trav.pulados_por_trava_f6, vec![m2.id, m3.id]);
    assert_eq!(
        fila.item_bloqueador_conversa("conv_r2a").await?,
        Some(m1.id)
    );

    // Adultera m2 no SQLite e chama listar_pendentes(): NÃO pode sobrescrever item_id_bloqueador = m1!
    sqlx::query("UPDATE desktop_fila_offline SET corpo_cifrado = 'v2:corrompido' WHERE id = ?1")
        .bind(m2.id)
        .execute(&pool)
        .await?;
    let pendentes = fila.listar_pendentes().await?;
    assert_eq!(
        pendentes.iter().map(|i| i.id).collect::<Vec<_>>(),
        vec![m3.id]
    );
    assert_eq!(
        fila.obter_estado_item(m2.id).await?,
        Some(EstadoItemFila::Corrompido)
    );
    assert_eq!(
        fila.item_bloqueador_conversa("conv_r2a").await?,
        Some(m1.id),
        "m2 corrompido posterior jamais pode sobrescrever bloqueador anterior m1"
    );

    // descartar_item_travado(m2) deve retornar 409 enquanto m1 for o bloqueador
    let Err(e_m2) = fila.descartar_item_travado(m2.id).await else {
        return Err("descartar m2 enquanto m1 é bloqueador deveria falhar com 409".into());
    };
    assert_eq!(e_m2.status, 409);
    assert_eq!(
        fila.item_bloqueador_conversa("conv_r2a").await?,
        Some(m1.id)
    );

    // descartar_item_travado(m1) deve PROMOVER a trava para m2 (sem liberar m3!)
    fila.descartar_item_travado(m1.id).await?;
    assert_eq!(
        fila.item_bloqueador_conversa("conv_r2a").await?,
        Some(m2.id),
        "descartar m1 deve promover a trava F-6 para m2 corrompido"
    );
    let rel_retido = fila.drenar(1_020, &transp).await?;
    assert!(rel_retido.enviados.is_empty());
    assert_eq!(rel_retido.pulados_por_trava_f6, vec![m3.id]);

    // Somente após descartar m2 a trava é liberada e m3 drena
    fila.descartar_item_travado(m2.id).await?;
    assert_eq!(fila.item_bloqueador_conversa("conv_r2a").await?, None);
    let rel_final = fila.drenar(1_030, &transp).await?;
    assert_eq!(rel_final.enviados, vec![m3.id]);

    // Parte 2: s1 (saudável) + s2 (corrompido) + s3 (pendente) -> s1 drena normalmente, s2 trava a partir dele
    let s1 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_r2a_ant".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"seq":10}"#.to_string(),
            visto_ate_evento_id: "g1:20".to_string(),
            visto_em_servidor_s: 2_000,
            criado_no_cliente_s: 2_000,
        })
        .await?;
    let s2 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_r2a_ant".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"seq":11}"#.to_string(),
            visto_ate_evento_id: "g1:20".to_string(),
            visto_em_servidor_s: 2_001,
            criado_no_cliente_s: 2_001,
        })
        .await?;
    let s3 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_r2a_ant".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"seq":12}"#.to_string(),
            visto_ate_evento_id: "g1:20".to_string(),
            visto_em_servidor_s: 2_002,
            criado_no_cliente_s: 2_002,
        })
        .await?;

    sqlx::query("UPDATE desktop_fila_offline SET corpo_cifrado = 'v2:corrompido' WHERE id = ?1")
        .bind(s2.id)
        .execute(&pool)
        .await?;

    // Mesmo após listar_pendentes() isolar s2, s1 (anterior a s2) drena normalmente e s3 fica retido por s2
    let _ = fila.listar_pendentes().await?;
    assert_eq!(
        fila.item_bloqueador_conversa("conv_r2a_ant").await?,
        Some(s2.id)
    );
    let rel_ant = fila.drenar(2_010, &transp).await?;
    assert_eq!(rel_ant.enviados, vec![s1.id]);
    assert_eq!(rel_ant.pulados_por_trava_f6, vec![s3.id]);
    assert_eq!(
        fila.obter_estado_item(s1.id).await?,
        Some(EstadoItemFila::Enviado)
    );

    fila.descartar_item_travado(s2.id).await?;
    let rel_s3 = fila.drenar(2_020, &transp).await?;
    assert_eq!(rel_s3.enviados, vec![s3.id]);

    Ok(())
}

#[tokio::test]
async fn r3_achado_r2b_item_orfao_em_enviando_bloqueia_n_mais_1_e_recupera_no_abrir() -> Res {
    let pool = SqlitePool::connect("sqlite::memory:").await?;
    let chave_mestra = "chave-mestra-r3-r2b-0123456789abcdef0123";
    let perm = permissao_partida_limpa()?;
    let fila = FilaOfflineDesktop::abrir(pool.clone(), Cofre::novo(chave_mestra), &perm, 2).await?;

    let n1 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_crash".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"msg":"N"}"#.to_string(),
            visto_ate_evento_id: "g1:30".to_string(),
            visto_em_servidor_s: 3_000,
            criado_no_cliente_s: 3_000,
        })
        .await?;
    let n2 = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_crash".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"msg":"N+1"}"#.to_string(),
            visto_ate_evento_id: "g1:30".to_string(),
            visto_em_servidor_s: 3_001,
            criado_no_cliente_s: 3_001,
        })
        .await?;
    let livre = fila
        .enfileirar(PedidoEnfileirarOffline {
            conversa_id: "conv_livre".to_string(),
            tipo: TipoItemFilaOffline::MensagemConversa,
            nivel: NivelOperacaoOffline::Nivel2,
            corpo_json: r#"{"msg":"outra"}"#.to_string(),
            visto_ate_evento_id: "g1:31".to_string(),
            visto_em_servidor_s: 3_002,
            criado_no_cliente_s: 3_002,
        })
        .await?;

    // Simula crash/cancelamento deixando N em 'enviando' no SQLite enquanto N+1 está 'pendente'
    sqlx::query("UPDATE desktop_fila_offline SET estado = 'enviando' WHERE id = ?1")
        .bind(n1.id)
        .execute(&pool)
        .await?;

    // drenar() NUNCA pode deixar N+1 furar N enquanto N está em 'enviando' (outra conversa segue livre)
    let transp1 = MockTransportadorFila::novo();
    let rel1 = fila.drenar(3_010, &transp1).await?;
    assert_eq!(rel1.enviados, vec![livre.id]);
    assert_eq!(rel1.pulados_por_trava_f6, vec![n2.id]);
    assert!(
        !transp1
            .log_enviados()
            .iter()
            .any(|(id, _, _, _)| *id == n2.id)
    );

    // Reabrir via FilaOfflineDesktop::abrir recupera N para 'pendente' preservando a mesma Idempotency-Key
    let fila_reaberta =
        FilaOfflineDesktop::abrir(pool.clone(), Cofre::novo(chave_mestra), &perm, 2).await?;
    let n1_rec = fila_reaberta
        .obter_item(n1.id)
        .await?
        .ok_or("item N deveria existir após reabertura")?;
    assert_eq!(n1_rec.estado, EstadoItemFila::Pendente);
    assert_eq!(
        n1_rec.idempotency_key, n1.idempotency_key,
        "recuperação pós-crash deve preservar exatamente a mesma Idempotency-Key (F-2)"
    );

    // Próximo drenar envia N (com a mesma Idempotency-Key) ANTES de N+1
    let transp2 = MockTransportadorFila::novo();
    let rel2 = fila_reaberta.drenar(3_020, &transp2).await?;
    assert_eq!(rel2.enviados, vec![n1.id, n2.id]);

    let enviados = transp2.log_enviados();
    assert_eq!(enviados.len(), 2);
    assert_eq!(enviados[0].0, n1.id);
    assert_eq!(enviados[0].2, n1.idempotency_key);
    assert_eq!(enviados[1].0, n2.id);
    assert_eq!(enviados[1].2, n2.idempotency_key);

    Ok(())
}

// ---------- R2-1 e R2-2: s baixo em P-256 e contrato do Nível 3 do mobile ----------

/// Vetor de `s` alto comum com `crates/clientes-nativos/tests/verificadores.rs`,
/// `AssinaturaP256Test.kt` e `Nivel3ContratoTests.swift` (o `portal-testes/nivel3-contrato.test.mjs`
/// confere que os quatro trazem os mesmos valores). Assinatura da mensagem do vetor do Nível 3.
const VETOR_S_PUB: &str =
    "BGD-1LolWp0xyWHrdMY1bWjASbiSO2H6bOZpYi5g8p-2eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk";
const VETOR_S_ALTO: &str = "453f57337cdca35c3b2ff46c714a8461be254479337625de92750c319a5a58acba07e916ec03eadba29e7c70adb2bef57d95448ecb1c0ce23c726397ba36dd57";
const VETOR_S_BAIXO: &str = "453f57337cdca35c3b2ff46c714a8461be254479337625de92750c319a5a58ac45f816e813fc15255d61838f524d410a3f51b61edbfb91a2b747672b422c47fa";
const VETOR_N3_DESAFIO: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const VETOR_N3_HASH: &str = "635dacb2c06975d048f75251a5f7b035b1a70cd6bfbb1c9b788095d55a68a61f";
const VETOR_N3_SHA_MENSAGEM: &str =
    "216bff42560251a6bc4e3ba3536c997428cea54f36dfab798f6c3527ccc7cbbd";

fn hex_para_bytes(h: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !h.len().is_multiple_of(2) {
        return Err("hex com tamanho ímpar".into());
    }
    let mut out = Vec::with_capacity(h.len() / 2);
    for i in (0..h.len()).step_by(2) {
        let par = h.get(i..i + 2).ok_or("hex fora do limite")?;
        out.push(u8::from_str_radix(par, 16)?);
    }
    Ok(out)
}

/// `r||s` com `r = 07…07` e o `s` dado (32 bytes big-endian).
fn rs_com_s(s_be: [u8; 32]) -> Vec<u8> {
    let mut rs = vec![7u8; 32];
    rs.extend_from_slice(&s_be);
    rs
}

/// `a - b` em 32 bytes big-endian (a >= b), para montar as bordas a partir de `n`.
fn sub_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut emp = false;
    for ((o, &x), &y) in out.iter_mut().zip(a.iter()).zip(b.iter()).rev() {
        let (d1, e1) = x.overflowing_sub(y);
        let (d2, e2) = d1.overflowing_sub(u8::from(emp));
        *o = d2;
        emp = e1 || e2;
    }
    out
}

fn be_de_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

#[test]
fn r2_1_s_baixo_p256_vetor_comum_e_bordas() -> Res {
    let alto = hex_para_bytes(VETOR_S_ALTO)?;
    let baixo = hex_para_bytes(VETOR_S_BAIXO)?;
    assert_eq!(s_baixo_p256(&alto), baixo, "s alto vira n − s");
    assert_eq!(s_baixo_p256(&baixo), baixo, "s baixo fica como está");
    assert_eq!(alto[..32], s_baixo_p256(&alto)[..32], "r não muda");

    // n/2 fica; n/2 + 1 troca para n − (n/2 + 1); n − 1 vira 00…01.
    assert_eq!(
        s_baixo_p256(&rs_com_s(METADE_ORDEM_P256)),
        rs_com_s(METADE_ORDEM_P256)
    );
    let mut m1 = METADE_ORDEM_P256;
    m1[31] = m1[31].wrapping_add(1); // n/2 termina em 0xa8: sem vai-um
    assert_eq!(
        s_baixo_p256(&rs_com_s(m1))[32..],
        sub_be(&ORDEM_P256, &m1)[..]
    );
    let n_menos_1 = sub_be(&ORDEM_P256, &be_de_u64(1));
    assert_eq!(s_baixo_p256(&rs_com_s(n_menos_1))[32..], be_de_u64(1)[..]);
    // Empréstimo atravessando bytes: n − 256 e n − 2^16 voltam a 256 e 2^16.
    for k in [256u64, 0x1_0000, 0xff, 0x1_0000_0000] {
        let s = sub_be(&ORDEM_P256, &be_de_u64(k));
        assert_eq!(
            s_baixo_p256(&rs_com_s(s))[32..],
            be_de_u64(k)[..],
            "n − {k:#x}"
        );
    }
    // Fora de r||s de 64 bytes volta como está (quem chama recusa antes).
    assert_eq!(s_baixo_p256(&[1, 2, 3]), vec![1, 2, 3]);
    Ok(())
}

/// Assinador P-256 que devolve sempre o `r||s` do vetor com `s` alto (como um TPM que não
/// normaliza), para provar que os três pontos que assinam mandam `s` baixo ao servidor.
struct MockAssinadorP256Fixo {
    pub_sec1: Vec<u8>,
    rs: Vec<u8>,
    prompts: Mutex<Vec<String>>,
    mensagens: Mutex<Vec<Vec<u8>>>,
    assinadas: Mutex<Vec<Vec<u8>>>,
    atestacao: bool,
}

impl MockAssinadorP256Fixo {
    fn novo(rs: Vec<u8>) -> Result<Self, Box<dyn std::error::Error>> {
        let pub_sec1 =
            decodificar_base64url_sem_padding(VETOR_S_PUB).ok_or("chave do vetor inválida")?;
        Ok(Self {
            pub_sec1,
            rs,
            prompts: Mutex::new(Vec::new()),
            mensagens: Mutex::new(Vec::new()),
            assinadas: Mutex::new(Vec::new()),
            atestacao: true,
        })
    }

    fn sem_atestacao(mut self) -> Self {
        self.atestacao = false;
        self
    }
}

impl AssinadorChaveAparelho for MockAssinadorP256Fixo {
    fn algoritmo(&self) -> AlgoritmoChave {
        AlgoritmoChave::P256
    }

    fn chave_publica_bytes(&self) -> Vec<u8> {
        self.pub_sec1.clone()
    }

    fn assinar(&self, mensagem: &[u8]) -> Result<Vec<u8>, ErroDesktop> {
        if let Ok(mut g) = self.assinadas.lock() {
            g.push(mensagem.to_vec());
        }
        Ok(self.rs.clone())
    }

    fn assinar_nivel3_com_presenca(
        &self,
        resumo_servidor_exibido: &str,
        mensagem_canonica: &[u8],
    ) -> Result<Vec<u8>, ErroDesktop> {
        if let Ok(mut g) = self.prompts.lock() {
            g.push(resumo_servidor_exibido.to_string());
        }
        if let Ok(mut g) = self.mensagens.lock() {
            g.push(mensagem_canonica.to_vec());
        }
        Ok(self.rs.clone())
    }

    fn tem_atestacao_aparelho(&self) -> bool {
        self.atestacao
    }
}

#[test]
fn r2_1_dpop_e_prova_de_posse_p256_saem_com_s_baixo_e_jwk_ec() -> Res {
    let baixo = hex_para_bytes(VETOR_S_BAIXO)?;
    let mock = MockAssinadorP256Fixo::novo(hex_para_bytes(VETOR_S_ALTO)?)?;

    // Prova de posse (pareamento_nivel3.rs) e DPoP passam por assinar_para_servidor.
    assert_eq!(assinar_para_servidor(&mock, b"nonce-servidor-xyz")?, baixo);

    let jwt = construir_prova_dpop(
        &mock,
        "GET",
        "https://portal.exemplo/api/v1/conversas",
        1_700_000_000,
        None,
    )?;
    let partes: Vec<&str> = jwt.split('.').collect();
    assert_eq!(partes.len(), 3);
    let sig = decodificar_base64url_sem_padding(partes[2]).ok_or("assinatura DPoP")?;
    assert_eq!(sig, baixo, "DPoP ES256 com s baixo");
    let cab: serde_json::Value = serde_json::from_slice(
        &decodificar_base64url_sem_padding(partes[0]).ok_or("cabeçalho DPoP")?,
    )?;
    assert_eq!(cab["alg"], "ES256");
    // JWK como o servidor confere (jwk_igual_a_registrada): EC, P-256, x e y de 32 bytes da SEC1.
    let pub_sec1 = decodificar_base64url_sem_padding(VETOR_S_PUB).ok_or("pub")?;
    assert_eq!(cab["jwk"]["kty"], "EC");
    assert_eq!(cab["jwk"]["crv"], "P-256");
    assert_eq!(
        cab["jwk"]["x"],
        codificar_base64url_sem_padding(&pub_sec1[1..33])
    );
    assert_eq!(
        cab["jwk"]["y"],
        codificar_base64url_sem_padding(&pub_sec1[33..65])
    );

    // Porta que devolve DER (ou outro tamanho) em P-256 falha fechado, sem ir ao servidor.
    let der = MockAssinadorP256Fixo::novo(vec![0x30; 71])?;
    let Err(e) = assinar_para_servidor(&der, b"x") else {
        return Err("P-256 fora de r||s deveria falhar".into());
    };
    assert_eq!(e.codigo, "assinatura.p256_formato_invalido");
    // Ed25519 não muda.
    assert_eq!(
        assinatura_aparelho_para_servidor(AlgoritmoChave::Ed25519, vec![9; 64])?,
        vec![9; 64]
    );
    Ok(())
}

#[test]
fn r2_2_mensagem_nivel3_vetor_comum_igual_ao_servidor() -> Res {
    let m = montar_mensagem_nivel3_aparelho(VETOR_N3_DESAFIO, VETOR_N3_HASH);
    assert_eq!(m.len(), 133);
    assert_eq!(sha256_hex(&m), VETOR_N3_SHA_MENSAGEM);
    assert!(m.starts_with(b"nivel3/biometria-aparelho/v1\0"));
    Ok(())
}

#[test]
fn r2_2_get_do_servidor_desserializa_e_motivo_do_post() -> Res {
    // Formato de `ler_desafio` (crates/servico/src/c3_pessoas.rs), com acao_codigo nulo.
    let corpo = json!({
        "ok": true,
        "desafio_id": VETOR_N3_DESAFIO,
        "tipo": "nivel3",
        "acao_codigo": null,
        "acao_hash_sha256": VETOR_N3_HASH,
        "resumo_canonico": "Remover servidor SSH prod-1",
        "expira_em": 1_700_000_120,
        "metodos_aceitos": ["passkey", "aparelho"],
    });
    let r: ResumoDesafioNivel3Servidor = serde_json::from_value(corpo.clone())?;
    assert_eq!(r.expira_em_s, 1_700_000_120);
    assert_eq!(r.criado_em_s, None);
    assert_eq!(r.acao_codigo, None);
    assert!(r.aceita_aparelho());
    assert!(r.itens_lote.is_empty());

    let mut sem = corpo.clone();
    sem["metodos_aceitos"] = json!(["passkey"]);
    assert!(!serde_json::from_value::<ResumoDesafioNivel3Servidor>(sem)?.aceita_aparelho());
    let mut ausente = corpo.clone();
    if let Some(o) = ausente.as_object_mut() {
        o.remove("metodos_aceitos");
    }
    assert!(!serde_json::from_value::<ResumoDesafioNivel3Servidor>(ausente)?.aceita_aparelho());
    let mut nulo = corpo;
    nulo["metodos_aceitos"] = serde_json::Value::Null;
    assert!(!serde_json::from_value::<ResumoDesafioNivel3Servidor>(nulo)?.aceita_aparelho());
    assert_eq!(METODO_NIVEL3_APARELHO, "aparelho");

    assert_eq!(
        motivo_servidor_nivel3(
            br#"{"erro":{"codigo":"auth.atestacao_ausente"}}"#,
            "confirmacao_recusada"
        ),
        "atestacao_ausente"
    );
    assert_eq!(
        motivo_servidor_nivel3(b"<html>", "confirmacao_recusada"),
        "confirmacao_recusada"
    );
    assert_eq!(
        motivo_servidor_nivel3(
            br#"{"erro":{"codigo":"auth.X/../y"}}"#,
            "confirmacao_recusada"
        ),
        "confirmacao_recusada"
    );
    Ok(())
}

fn resumo_vetor(metodos: Option<Vec<&str>>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    resumo_vetor_expira(metodos, 1_700_000_120)
}

fn resumo_vetor_expira(
    metodos: Option<Vec<&str>>,
    expira_em: i64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut v = json!({
        "ok": true,
        "desafio_id": VETOR_N3_DESAFIO,
        "tipo": "nivel3",
        "acao_codigo": "remover_servidor_ssh",
        "acao_hash_sha256": VETOR_N3_HASH,
        "resumo_canonico": "Remover servidor SSH prod-1",
        "expira_em": expira_em,
    });
    if let (Some(m), Some(o)) = (metodos, v.as_object_mut()) {
        o.insert("metodos_aceitos".to_string(), json!(m));
    }
    Ok(serde_json::to_vec(&v)?)
}

fn sessao_admin_p256(
    http: Arc<MockHttp>,
    assinador: Arc<MockAssinadorP256Fixo>,
) -> Result<GerenciadorSessaoDesktop, Box<dyn std::error::Error>> {
    sessao_admin_com(http, assinador, Arc::new(MockRelogio::novo(1_700_000_010)))
}

/// B1: sessão admin com assinador e relógio escolhidos pelo teste.
fn sessao_admin_com(
    http: Arc<MockHttp>,
    assinador: Arc<dyn AssinadorChaveAparelho>,
    relogio: Arc<MockRelogio>,
) -> Result<GerenciadorSessaoDesktop, Box<dyn std::error::Error>> {
    let perm = permissao_partida_limpa()?;
    Ok(GerenciadorSessaoDesktop::novo(
        &perm,
        http,
        Arc::new(MockCofreMemoria::novo(Some(credencial_teste(
            EscopoAparelho::Admin,
        )))),
        assinador,
        relogio,
        Arc::new(MockLimpadorCache::novo()),
    )?)
}

#[tokio::test]
async fn r2_1_e_r2_2_confirmar_nivel3_p256_assina_mensagem_canonica_com_s_baixo() -> Res {
    let get = resumo_vetor(Some(vec!["passkey", "aparelho"]))?;
    let rota_get = format!("/api/v1/auth/nivel3/desafios/{VETOR_N3_DESAFIO}");
    let rota_post = format!("{rota_get}/confirmar");
    let (rg, rp) = (rota_get.clone(), rota_post.clone());
    let http = Arc::new(MockHttp::com_handler(move |req| {
        let corpo = if req.metodo == "GET" && req.rota == rg {
            get.clone()
        } else if req.metodo == "POST" && req.rota == rp {
            br#"{"ok":true}"#.to_vec()
        } else {
            return Ok(RespostaHttpDesktop {
                status: 404,
                cabecalhos: BTreeMap::new(),
                corpo: Vec::new(),
            });
        };
        Ok(RespostaHttpDesktop {
            status: 200,
            cabecalhos: BTreeMap::new(),
            corpo,
        })
    }));
    let assinador = Arc::new(MockAssinadorP256Fixo::novo(hex_para_bytes(VETOR_S_ALTO)?)?);
    let sessao = sessao_admin_p256(http.clone(), assinador.clone())?;

    let conf = confirmar_nivel3(
        &sessao,
        PedidoConfirmacaoNivel3Js {
            desafio_id: VETOR_N3_DESAFIO.to_string(),
        },
    )
    .await?;
    assert!(conf.confirmado());

    // Assinou a mensagem canônica do vetor (sha 216bff42…), e o prompt mostra o resumo do servidor.
    let mensagens = assinador
        .mensagens
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert_eq!(mensagens.len(), 1);
    assert_eq!(sha256_hex(&mensagens[0]), VETOR_N3_SHA_MENSAGEM);
    let prompts = assinador
        .prompts
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert!(prompts[0].contains("Remover servidor SSH prod-1"));

    // POST: só metodo e assinatura_aparelho, r||s Base64URL com s baixo.
    let chamadas = http.chamadas();
    let post = chamadas
        .iter()
        .find(|r| r.metodo == "POST" && r.rota == rota_post)
        .ok_or("POST /confirmar não enviado")?;
    let corpo: serde_json::Value = serde_json::from_slice(post.corpo.as_deref().unwrap_or(&[]))?;
    assert_eq!(
        corpo,
        json!({
            "metodo": "aparelho",
            "assinatura_aparelho": codificar_base64url_sem_padding(&hex_para_bytes(VETOR_S_BAIXO)?),
        })
    );
    // Os DPoP das duas chamadas também saíram com s baixo.
    for r in &chamadas {
        let dpop = r.cabecalhos.get("DPoP").ok_or("chamada sem DPoP")?;
        let sig = dpop.rsplit('.').next().ok_or("DPoP sem assinatura")?;
        assert_eq!(
            decodificar_base64url_sem_padding(sig).ok_or("DPoP b64")?,
            hex_para_bytes(VETOR_S_BAIXO)?
        );
    }
    Ok(())
}

#[tokio::test]
async fn r2_2_sem_aparelho_em_metodos_aceitos_nao_abre_prompt_nem_posta() -> Res {
    for metodos in [Some(vec!["passkey"]), None] {
        let get = resumo_vetor(metodos)?;
        let http = Arc::new(MockHttp::com_handler(move |_| {
            Ok(RespostaHttpDesktop {
                status: 200,
                cabecalhos: BTreeMap::new(),
                corpo: get.clone(),
            })
        }));
        let assinador = Arc::new(MockAssinadorP256Fixo::novo(hex_para_bytes(VETOR_S_ALTO)?)?);
        let sessao = sessao_admin_p256(http.clone(), assinador.clone())?;
        let Err(e) = confirmar_nivel3(
            &sessao,
            PedidoConfirmacaoNivel3Js {
                desafio_id: VETOR_N3_DESAFIO.to_string(),
            },
        )
        .await
        else {
            return Err("sem \"aparelho\" o desktop não pode confirmar".into());
        };
        assert_eq!(e.codigo, "nivel3.metodo_aparelho_desligado");
        assert!(
            assinador
                .prompts
                .lock()
                .map(|g| g.is_empty())
                .unwrap_or(false)
        );
        assert!(http.chamadas().iter().all(|r| r.metodo != "POST"));
    }
    Ok(())
}

#[tokio::test]
async fn r2_2_recusa_do_servidor_vira_motivo_sem_prefixo_auth() -> Res {
    let get = resumo_vetor(Some(vec!["passkey", "aparelho"]))?;
    let http = Arc::new(MockHttp::com_handler(move |req| {
        if req.metodo == "POST" {
            return Ok(RespostaHttpDesktop {
                status: 403,
                cabecalhos: BTreeMap::new(),
                corpo: br#"{"erro":{"codigo":"auth.atestacao_ausente","mensagem":"x"}}"#.to_vec(),
            });
        }
        Ok(RespostaHttpDesktop {
            status: 200,
            cabecalhos: BTreeMap::new(),
            corpo: get.clone(),
        })
    }));
    let assinador = Arc::new(MockAssinadorP256Fixo::novo(hex_para_bytes(VETOR_S_ALTO)?)?);
    let sessao = sessao_admin_p256(http, assinador)?;
    let Err(e) = confirmar_nivel3(
        &sessao,
        PedidoConfirmacaoNivel3Js {
            desafio_id: VETOR_N3_DESAFIO.to_string(),
        },
    )
    .await
    else {
        return Err("403 do servidor deveria falhar".into());
    };
    assert_eq!(e.status, 403);
    assert_eq!(e.codigo, "nivel3.atestacao_ausente");
    Ok(())
}

// ---------- R1-1, R1-2 e R1-3: pareamento no contrato do servidor, prazo e atestação ----------

/// Vetor comum do pareamento, calculado pelo algoritmo de `crates/clientes-nativos/src/pareamento.rs`
/// (o `portal-testes/nivel3-contrato.test.mjs` recalcula em Node e confere estes valores aqui).
const VETOR_PAR_DESAFIO: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const VETOR_PAR_NONCE_CLIENTE_BYTE: u8 = 0x11;
const VETOR_PAR_NONCE_SERVIDOR: &str =
    "eeadae01659dd91b15a857cdd360dfd545937d8ce74b6f67181a128a0ca43be4";
const VETOR_PAR_COMPROMISSO: &str =
    "7e84e8e928f74375b8c6361611f0b9c98678dca91b88a0d9a6ed1a5c1c8f7cdf";
const VETOR_PAR_SHA_COMMIT: &str =
    "77bf5d681cdb3f4cca13bdd99e810ac308be95ffd065bc7cd60a565e9afe5b81";
const VETOR_PAR_SHA_POSSE: &str =
    "66e374aae0be06947c61bf2055075982a10ad099844911a7593355a70ded9191";
const VETOR_PAR_CREDENCIAL: &str =
    "382769a0f40365e95be14a5d83ea077ef81895d193c0f779f364fc02e0e45f11";
const VETOR_PAR_SAS: &str = "2609";

// B2: vetor Ed25519 real, gerado no Node com `crypto.sign(null, mc, chave)` (Ed25519 puro)
// sobre a mensagem `commit-servidor/v1` do vetor do pareamento (`mc`, 223 bytes). Semente =
// sha256("nucleo-desktop-r2-4109/ed25519-servidor"); a outra chave usa
// sha256("nucleo-desktop-r2-4109/ed25519-outra"). Conferido no Node com `crypto.verify`.
const VETOR_ED_SERVIDOR_PUB: &str =
    "b83cb174f635da5cf4583fc9ff5efde40daaae17012470ec4de33ff904f374d7";
const VETOR_ED_SERVIDOR_SIG: &str = "71fd4ff88e4c17d2f7fdd16a44973e55aae233b202d77dc4a17d70f963ae9e6aefa9c534371db0506d6910eaead22bf2e8623d2c6dafbc2f66dfa36ac3dc2c0e";
const VETOR_ED_OUTRA_PUB: &str = "b7a7ba23afb4d0e3f1e5f54de24f2cd903e65f5127f4fa0dc44e558c62e39085";

#[test]
fn b2_verificador_ed25519_real_com_vetor_do_node() -> Res {
    let pub_sec1 = decodificar_base64url_sem_padding(VETOR_S_PUB).ok_or("pub")?;
    let nonce = [VETOR_PAR_NONCE_CLIENTE_BYTE; 32];
    let comp = calcular_compromisso_pareamento(&pub_sec1, &nonce);
    let mc = montar_mensagem_commit_servidor(
        VETOR_PAR_DESAFIO,
        &comp,
        VETOR_PAR_NONCE_SERVIDOR,
        1_700_000_120,
    );
    assert_eq!(sha256_hex(&mc), VETOR_PAR_SHA_COMMIT);
    let chave = hex_para_bytes(VETOR_ED_SERVIDOR_PUB)?;
    let sig = hex_para_bytes(VETOR_ED_SERVIDOR_SIG)?;
    let v = VerificadorEd25519Servidor;

    // 1. Assinatura válida passa.
    assert!(v.verificar_assinatura_servidor(&chave, &mc, &sig)?);
    // 2. Um bit trocado na mensagem (em cada posição) é recusado.
    for i in 0..mc.len() {
        let mut m = mc.clone();
        m[i] ^= 0x01;
        assert!(
            !v.verificar_assinatura_servidor(&chave, &m, &sig)?,
            "bit {i}"
        );
    }
    // 3. Outra chave é recusada.
    let outra = hex_para_bytes(VETOR_ED_OUTRA_PUB)?;
    assert!(!v.verificar_assinatura_servidor(&outra, &mc, &sig)?);

    // Fora do formato: recusa sem erro.
    let mut sig_bit = sig.clone();
    sig_bit[0] ^= 0x01;
    assert!(!v.verificar_assinatura_servidor(&chave, &mc, &sig_bit)?);
    assert!(!v.verificar_assinatura_servidor(&chave, &mc, &sig[..63])?);
    assert!(!v.verificar_assinatura_servidor(&chave[..31], &mc, &sig)?);
    assert!(!v.verificar_assinatura_servidor(&[], &mc, &[])?);
    Ok(())
}

#[test]
fn r1_1_vetores_do_pareamento_iguais_ao_servidor() -> Res {
    let pub_sec1 = decodificar_base64url_sem_padding(VETOR_S_PUB).ok_or("pub")?;
    let nonce = [VETOR_PAR_NONCE_CLIENTE_BYTE; 32];
    let nonce_hex = codificar_hex_teste(&nonce);
    let comp = calcular_compromisso_pareamento(&pub_sec1, &nonce);
    assert_eq!(comp, VETOR_PAR_COMPROMISSO);

    let mc = montar_mensagem_commit_servidor(
        VETOR_PAR_DESAFIO,
        &comp,
        VETOR_PAR_NONCE_SERVIDOR,
        1_700_000_120,
    );
    assert_eq!(mc.len(), 223);
    assert_eq!(sha256_hex(&mc), VETOR_PAR_SHA_COMMIT);

    let mp = montar_mensagem_prova_posse(
        VETOR_PAR_DESAFIO,
        &comp,
        VETOR_PAR_NONCE_SERVIDOR,
        &nonce_hex,
        AlgoritmoChave::P256,
        "desktop_win",
        "PC Trabalho",
    );
    assert_eq!(mp.len(), 314);
    assert_eq!(sha256_hex(&mp), VETOR_PAR_SHA_POSSE);
    assert!(mp.starts_with(b"pareamento-aparelho/reveal-posse/v1\0"));

    let cred = calcular_hash_codigo_curto(VETOR_PAR_DESAFIO, "AB23CD45EF");
    assert_eq!(cred, VETOR_PAR_CREDENCIAL);
    let sas = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: VETOR_PAR_DESAFIO,
        compromisso_hash: &comp,
        chave_publica_aparelho_b64url: VETOR_S_PUB,
        chave_publica_servidor_b64url: &codificar_base64url_sem_padding(&[0x22; 32]),
        credencial_hash: &cred,
        nonce_cliente_hex: &nonce_hex,
        nonce_servidor_hex: VETOR_PAR_NONCE_SERVIDOR,
    });
    assert_eq!(sas, VETOR_PAR_SAS);
    Ok(())
}

fn codificar_hex_teste(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::test]
async fn r1_1_pareamento_p256_assina_a_mensagem_de_posse_com_s_baixo() -> Res {
    let chave_servidor = b"chave-ed25519-servidor-32-bytes!".to_vec();
    let corpos = Arc::new(Mutex::new(Vec::new()));
    let http = servidor_pareamento_falso(
        chave_servidor.clone(),
        chave_servidor.clone(),
        Arc::clone(&corpos),
    );
    let assinador = MockAssinadorP256Fixo::novo(hex_para_bytes(VETOR_S_ALTO)?)?;
    let res = executar_pareamento_commit_reveal(
        &http,
        &assinador,
        &MockVerificadorServidor,
        pedido_pareamento_teste(chave_servidor),
    )
    .await?;
    assert!(res.aceito);

    let enviados = corpos.lock().map(|g| g.clone()).unwrap_or_default();
    let reveal = &enviados[1];
    assert_eq!(reveal["algoritmo"], "p256");
    assert_eq!(reveal["chave_publica"], VETOR_S_PUB);
    // A porta assinou exatamente a mensagem canônica de posse (uma vez), e saiu s baixo.
    let nonce_hex = reveal["nonce_cliente"].as_str().unwrap_or("");
    let esperada = montar_mensagem_prova_posse(
        "par_desafio_1234567890",
        &res.compromisso_hex,
        NONCE_SRV_TESTE,
        nonce_hex,
        AlgoritmoChave::P256,
        "desktop_win",
        "PC Trabalho",
    );
    let assinadas = assinador
        .assinadas
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert_eq!(assinadas, vec![esperada]);
    assert_eq!(
        reveal["prova_posse"],
        codificar_base64url_sem_padding(&hex_para_bytes(VETOR_S_BAIXO)?)
    );
    Ok(())
}

#[tokio::test]
async fn n1_revelar_recusado_nao_devolve_sas_local() -> Res {
    let chave_servidor = b"chave-ed25519-servidor-32-bytes!".to_vec();
    let corpos = Arc::new(Mutex::new(Vec::new()));
    let http = servidor_pareamento_falso_com_status_revelar(
        chave_servidor.clone(),
        chave_servidor.clone(),
        Arc::clone(&corpos),
        403,
    );
    let assinador = MockAssinadorP256Fixo::novo(hex_para_bytes(VETOR_S_ALTO)?)?;
    let res = executar_pareamento_commit_reveal(
        &http,
        &assinador,
        &MockVerificadorServidor,
        pedido_pareamento_teste(chave_servidor),
    )
    .await?;
    // O revelar chegou ao servidor e foi recusado: sem SAS para a pessoa comparar.
    assert_eq!(corpos.lock().map(|g| g.len()).unwrap_or(0), 2);
    assert!(!res.aceito);
    assert_eq!(res.status_http, 403);
    assert_eq!(res.sas_local, None);
    assert_eq!(res.estado_servidor, "recusado_no_reveal");
    Ok(())
}

#[tokio::test]
async fn r1_1_pareamento_recusa_plataforma_e_nome_fora_da_regra_sem_ir_a_rede() -> Res {
    let http = MockHttp::com_handler(|_| Err(ErroDesktop::erro_interno("x", "não devia chamar")));
    let assinador = MockAssinador::novo();
    for (plataforma, nome) in [
        ("windows", "PC Trabalho"),
        ("desktop_win", "   "),
        ("desktop_win", "PC\u{0007}"),
    ] {
        let mut pedido = pedido_pareamento_teste(b"chave-ed25519-servidor-32-bytes!".to_vec());
        pedido.plataforma = plataforma.to_string();
        pedido.nome_aparelho = nome.to_string();
        let Err(e) =
            executar_pareamento_commit_reveal(&http, &assinador, &MockVerificadorServidor, pedido)
                .await
        else {
            return Err(format!("plataforma {plataforma:?} / nome {nome:?} deveria falhar").into());
        };
        assert_eq!(e.status, 400);
    }
    let mut longo = pedido_pareamento_teste(b"chave-ed25519-servidor-32-bytes!".to_vec());
    longo.nome_aparelho = "a".repeat(81);
    assert!(
        executar_pareamento_commit_reveal(&http, &assinador, &MockVerificadorServidor, longo)
            .await
            .is_err()
    );
    assert!(http.chamadas().is_empty());
    Ok(())
}

/// Resultado do `confirmar_nivel3` e o servidor falso (para contar as chamadas).
type ConfirmacaoEServidor = (Result<(), ErroDesktop>, Arc<MockHttp>);

async fn confirmar_com_expira(
    expira_em: i64,
    assinador: Arc<MockAssinadorP256Fixo>,
) -> Result<ConfirmacaoEServidor, Box<dyn std::error::Error>> {
    let get = resumo_vetor_expira(Some(vec!["passkey", "aparelho"]), expira_em)?;
    let http = Arc::new(MockHttp::com_handler(move |req| {
        let corpo = if req.metodo == "GET" {
            get.clone()
        } else {
            br#"{"ok":true}"#.to_vec()
        };
        Ok(RespostaHttpDesktop {
            status: 200,
            cabecalhos: BTreeMap::new(),
            corpo,
        })
    }));
    let sessao = sessao_admin_p256(http.clone(), assinador)?;
    let r = confirmar_nivel3(
        &sessao,
        PedidoConfirmacaoNivel3Js {
            desafio_id: VETOR_N3_DESAFIO.to_string(),
        },
    )
    .await
    .map(|_| ());
    Ok((r, http))
}

#[test]
fn b1_prazo_efetivo_nunca_passa_de_120_s_contados_no_desktop() -> Res {
    let agora = 1_700_000_010;
    // Sem `criado_em` (o servidor de hoje não manda): nunca recusa por TTL; o prazo efetivo é
    // `min(expira_em, agora + 120)`.
    assert_eq!(prazo_efetivo_nivel3(agora + 120, None, agora)?, agora + 120);
    assert_eq!(prazo_efetivo_nivel3(agora + 121, None, agora)?, agora + 120);
    assert_eq!(prazo_efetivo_nivel3(agora + 125, None, agora)?, agora + 120);
    assert_eq!(
        prazo_efetivo_nivel3(agora + 3_600, None, agora)?,
        agora + 120
    );
    assert_eq!(prazo_efetivo_nivel3(agora + 30, None, agora)?, agora + 30);
    assert_eq!(prazo_efetivo_nivel3(agora + 1, None, agora)?, agora + 1);
    // B-1: no segundo exato do vencimento já está vencido (o servidor usa `expira_em <= agora`).
    let e = prazo_efetivo_nivel3(agora, None, agora)
        .err()
        .ok_or("vencimento no segundo exato devia recusar")?;
    assert_eq!(e.codigo, "nivel3.desafio_expirado");
    for restante in 1..=400 {
        let prazo = prazo_efetivo_nivel3(agora + restante, None, agora)?;
        assert!(prazo - agora <= 120 && prazo <= agora + restante);
    }
    // Vencido pelo relógio daqui.
    let e = prazo_efetivo_nivel3(agora - 1, None, agora)
        .err()
        .ok_or("vencido devia recusar")?;
    assert_eq!(e.codigo, "nivel3.desafio_expirado");
    // Com `criado_em`, o TTL é conhecido: 120 passa, 121 recusa (independe do relógio daqui).
    assert_eq!(
        prazo_efetivo_nivel3(agora + 100, Some(agora - 20), agora)?,
        agora + 100
    );
    let e = prazo_efetivo_nivel3(agora + 100, Some(agora - 21), agora)
        .err()
        .ok_or("TTL de 121 s devia recusar")?;
    assert_eq!(e.codigo, "nivel3.ttl_acima_120s");
    // B-2: com `criado_em`, servidor 400 s à frente (TTL legítimo de 120 s) não dá 520 s de
    // prompt: o prazo efetivo continua `agora + 120`.
    assert_eq!(
        prazo_efetivo_nivel3(agora + 520, Some(agora + 400), agora)?,
        agora + 120
    );
    for adiantado in -60..=600 {
        let p = prazo_efetivo_nivel3(agora + adiantado + 120, Some(agora + adiantado), agora)?;
        assert!(p - agora <= 120, "servidor {adiantado} s à frente");
    }
    Ok(())
}

#[tokio::test]
async fn b1_relogio_do_desktop_5_s_atrasado_continua_confirmando() -> Res {
    // Servidor criou o desafio com 120 s exatos; o relógio do desktop (…010) está 5 s atrás do
    // dele, então vê 125 s restantes. Antes recusava (`ttl_acima_120s`); agora confirma.
    let assinador = Arc::new(MockAssinadorP256Fixo::novo(hex_para_bytes(VETOR_S_ALTO)?)?);
    let (r, http) = confirmar_com_expira(1_700_000_135, assinador.clone()).await?;
    assert!(r.is_ok(), "relógio 5 s atrasado deve confirmar: {r:?}");
    assert_eq!(assinador.prompts.lock().map(|g| g.len()).unwrap_or(0), 1);
    assert_eq!(
        http.chamadas()
            .iter()
            .filter(|r| r.metodo == "POST")
            .count(),
        1
    );
    // Borda sem atraso continua passando.
    let assinador = Arc::new(MockAssinadorP256Fixo::novo(hex_para_bytes(VETOR_S_ALTO)?)?);
    let (r120, _) = confirmar_com_expira(1_700_000_130, assinador).await?;
    assert!(r120.is_ok(), "validade restante de 120 s passa: {r120:?}");
    Ok(())
}

/// Assinador que gasta `segundos` do relógio no prompt (a pessoa demorando no Windows Hello).
struct AssinadorQueDemora {
    interno: MockAssinadorP256Fixo,
    relogio: Arc<MockRelogio>,
    segundos: i64,
}

impl AssinadorChaveAparelho for AssinadorQueDemora {
    fn algoritmo(&self) -> AlgoritmoChave {
        self.interno.algoritmo()
    }
    fn chave_publica_bytes(&self) -> Vec<u8> {
        self.interno.chave_publica_bytes()
    }
    fn assinar(&self, mensagem: &[u8]) -> Result<Vec<u8>, ErroDesktop> {
        self.interno.assinar(mensagem)
    }
    fn assinar_nivel3_com_presenca(
        &self,
        resumo_servidor_exibido: &str,
        mensagem_canonica: &[u8],
    ) -> Result<Vec<u8>, ErroDesktop> {
        self.relogio.avancar(self.segundos);
        self.interno
            .assinar_nivel3_com_presenca(resumo_servidor_exibido, mensagem_canonica)
    }
    fn tem_atestacao_aparelho(&self) -> bool {
        self.interno.tem_atestacao_aparelho()
    }
}

#[tokio::test]
async fn b1_prompt_que_passa_do_prazo_efetivo_desiste_sem_post() -> Res {
    // Relógio 5 s atrasado (vê 125 s): prazo efetivo = agora + 120. A pessoa demora 120 s no
    // Windows Hello: chegou ao prazo contado daqui, então não envia (mesmo que o `expira_em`
    // do servidor, 125 s pelo relógio daqui, ainda não tenha passado).
    // B-1: 120 s gastos chegam ao prazo efetivo no segundo exato, que já não posta.
    for (segundos, deve_postar) in [(119, true), (120, false)] {
        let get = resumo_vetor_expira(Some(vec!["passkey", "aparelho"]), 1_700_000_135)?;
        let http = Arc::new(MockHttp::com_handler(move |req| {
            let corpo = if req.metodo == "GET" {
                get.clone()
            } else {
                br#"{"ok":true}"#.to_vec()
            };
            Ok(RespostaHttpDesktop {
                status: 200,
                cabecalhos: BTreeMap::new(),
                corpo,
            })
        }));
        let relogio = Arc::new(MockRelogio::novo(1_700_000_010));
        let assinador = Arc::new(AssinadorQueDemora {
            interno: MockAssinadorP256Fixo::novo(hex_para_bytes(VETOR_S_ALTO)?)?,
            relogio: Arc::clone(&relogio),
            segundos,
        });
        let sessao = sessao_admin_com(http.clone(), assinador, relogio)?;
        let r = confirmar_nivel3(
            &sessao,
            PedidoConfirmacaoNivel3Js {
                desafio_id: VETOR_N3_DESAFIO.to_string(),
            },
        )
        .await;
        let posts = http
            .chamadas()
            .iter()
            .filter(|r| r.metodo == "POST")
            .count();
        if deve_postar {
            assert!(r.is_ok(), "{segundos} s no prompt ainda cabe: {r:?}");
            assert_eq!(posts, 1);
        } else {
            let Err(e) = r else {
                return Err("prompt além do prazo efetivo devia desistir".into());
            };
            assert_eq!(e.codigo, "nivel3.desafio_expirado");
            assert_eq!(posts, 0);
        }
    }
    Ok(())
}

#[tokio::test]
async fn r1_3_sem_atestacao_nao_abre_o_windows_hello_e_segue_para_passkey() -> Res {
    let assinador =
        Arc::new(MockAssinadorP256Fixo::novo(hex_para_bytes(VETOR_S_ALTO)?)?.sem_atestacao());
    let (r, http) = confirmar_com_expira(1_700_000_120, assinador.clone()).await?;
    let Err(e) = r else {
        return Err("sem atestação o desktop não pode confirmar pelo aparelho".into());
    };
    assert_eq!(e.status, 403);
    assert_eq!(e.codigo, "nivel3.atestacao_ausente");
    assert!(
        assinador
            .prompts
            .lock()
            .map(|g| g.is_empty())
            .unwrap_or(false)
    );
    assert!(http.chamadas().iter().all(|r| r.metodo != "POST"));
    // O padrão da porta é sem atestação (o desktop ainda não tem atestação de TPM).
    struct PortaPadrao;
    impl AssinadorChaveAparelho for PortaPadrao {
        fn algoritmo(&self) -> AlgoritmoChave {
            AlgoritmoChave::P256
        }
        fn chave_publica_bytes(&self) -> Vec<u8> {
            Vec::new()
        }
        fn assinar(&self, _m: &[u8]) -> Result<Vec<u8>, ErroDesktop> {
            Ok(Vec::new())
        }
        fn assinar_nivel3_com_presenca(&self, _r: &str, _m: &[u8]) -> Result<Vec<u8>, ErroDesktop> {
            Ok(Vec::new())
        }
    }
    assert!(!PortaPadrao.tem_atestacao_aparelho());
    Ok(())
}

// Visualizador de mídia (D8): miniaturas entram na lista fechada, sem abrir mais nada.
#[test]
fn midia_proxy_miniatura_na_lista_fechada_com_lado_fixo() -> Res {
    let pedir = |rota: &str| {
        preparar_requisicao_midia(&RequisicaoMidiaLocal {
            metodo: "GET".to_string(),
            rota: rota.to_string(),
            cabecalhos: BTreeMap::new(),
        })
    };

    // Miniatura da área: mesma classe (e mesma CSP) do conteúdo; `lado` só 256 ou 1024.
    for rota in [
        "/api/v1/areas/vendas/arquivos/miniatura?caminho=fotos/a.jpg&lado=1024",
        "/api/v1/areas/vendas/arquivos/miniatura?lado=256&caminho=fotos/a.jpg",
        "/api/v1/areas/vendas/arquivos/miniatura?caminho=fotos/a.jpg",
    ] {
        let v = pedir(rota)?;
        assert!(matches!(v.classe, ClasseMidia::Conteudo { .. }), "{rota}");
    }
    // Miniatura da mídia opaca: continua sendo mídia opaca (404 sem oráculo).
    for rota in [
        "/api/v1/midias/AbCdEfGhIjKlMnOpQrStUvWx/miniatura?lado=1024",
        "/api/v1/midias/AbCdEfGhIjKlMnOpQrStUvWx/miniatura",
    ] {
        let v = pedir(rota)?;
        assert!(matches!(v.classe, ClasseMidia::MidiaOpaca { .. }), "{rota}");
    }

    for rota in [
        // lado fora da lista, vazio ou repetido
        "/api/v1/areas/vendas/arquivos/miniatura?caminho=fotos/a.jpg&lado=4096",
        "/api/v1/areas/vendas/arquivos/miniatura?caminho=fotos/a.jpg&lado=",
        "/api/v1/areas/vendas/arquivos/miniatura?caminho=fotos/a.jpg&lado=256&lado=1024",
        // sem caminho, com parâmetro novo, com travessia
        "/api/v1/areas/vendas/arquivos/miniatura?lado=256",
        "/api/v1/areas/vendas/arquivos/miniatura?caminho=fotos/a.jpg&formato=svg",
        "/api/v1/areas/vendas/arquivos/miniatura?caminho=../segredo.jpg",
        "/api/v1/areas/vendas/arquivos/miniatura/extra?caminho=a.jpg",
        // mídia opaca: só `lado`; id curto; sufixo que não é miniatura
        "/api/v1/midias/AbCdEfGhIjKlMnOpQrStUvWx/miniatura?caminho=a.jpg",
        "/api/v1/midias/AbCdEfGhIjKlMnOpQrStUvWx/miniatura?lado=512",
        "/api/v1/midias/curto/miniatura?lado=256",
        "/api/v1/midias/AbCdEfGhIjKlMnOpQrStUvWx/texto",
        // escala é só do PDF; lado não vale no conteúdo
        "/api/v1/areas/vendas/arquivos/miniatura?caminho=a.jpg&escala=2",
        "/api/v1/areas/vendas/arquivos/conteudo?caminho=a.jpg&lado=256",
        // remoto e Drive ficam fora do manipulador local de mídia
        "/api/v1/servidores/srv_1/arquivos/baixar?caminho=/etc/hostname",
        "/api/orq/drive/arquivo/abc/miniatura?lado=256",
    ] {
        assert!(pedir(rota).is_err(), "deveria recusar: {rota}");
    }
    Ok(())
}
