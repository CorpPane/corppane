#![forbid(unsafe_code)]
//! Suíte abrangente e adversarial do complemento de domínio puro do `CADERNO-5` v1.2 (Frente 17):
//! - `C5-04..C5-17`: autorização fail-closed, raízes de área, validação léxica, symlinks, `C5-07`,
//!   árvore, busca, operações estruturais, editor otimista, upload resumível `2 GiB`, `Range 206`,
//!   ETag forte, magic bytes, streams/taxa LRU, autenticação de mídia, prévias seguras (Markdown,
//!   SVG, PDF, HTML estático, HTML isolado `HMAC-SHA256`/base32 + tabela `CM-21`, CSV/Office) e
//!   `abrir_arquivo` efêmero;
//! - `C5-25..C5-29`: Terminal PTY persistente, acesso fechado, `RingBufferTerminal` `O(1)`, tetos
//!   `8`/`16`/`32`, taxa `600 req/min`, ociosidade `30 min`/`12 h`, encerramento `SIGHUP->SIGTERM->SIGKILL`
//!   / `Job Object`, `env` por lista branca (`EP10-12`) e WebSocket;
//! - `C5-35..C5-38`: Ditado local & externo (`R12`), validação dupla MIME + magic bytes, limites,
//!   motor local (`aquecer`, ociosidade, fila, segmentação, sandbox), glossário 3 escopos com
//!   substituição Unicode segura, fronteira `CM-28`/`CM-33.2` e `PUT /api/v1/config/ditado`.

use std::collections::BTreeSet;

use nucleo_arquivos_eventos::c5::arquivos_e_previas::{
    AcaoConclusaoUpload, BUSCA_MAX_NOS_VISITADOS, BUSCA_TIMEOUT_MS, CONTENT_TYPE_UPLOAD_FATIA,
    CSP_CONTEUDO, CSP_PREVIA, CSP_PREVIA_ISOLADA, ConfigRaizesProibidas, ContextoAutorizacaoC5,
    ContextoExibicaoSvg, ControladorAbrirArquivo, ControladorConversaoOffice, ControladorRenderPdf,
    ControladorStreamsMidia, DecisaoEntregaConteudo, DecisaoRange, DestinoImagemMarkdown,
    DestinoLinkMarkdown, DestinoUpload, EntradaCandidataBusca, EntradaDiscoArvore, EscalaPdf,
    EscopoAcessoConta, EscopoAparelho, EstadoCotaPessoaUpload, EstadoSessaoUpload,
    EstadoVolumeUpload, FetchSite, LIMITE_CSV_BYTES, LIMITE_EDITOR_TEXTO_BYTES,
    LIMITE_OFFICE_BYTES, LIMITE_PDF_BYTES, LIMITE_PREVIA_HTML_BYTES, MODO_ARQUIVO_CRIADO,
    MODO_PASTA_CRIADA, MetadadosFdForte, MotivoForaVersoes, PREVIA_ISOLADA_ESTADO_MAX_BYTES,
    PREVIA_ISOLADA_OCIOSIDADE_S, PREVIA_ISOLADA_TTL_MAX_S, PapelArea, PedidoAbrirArquivo,
    PedidoInicioUpload, PoliticaConflitoUpload, RegrasCaminhoAditivas, SuperficieAutenticacaoMidia,
    TETO_FATIA_UPLOAD_BYTES, TETO_UPLOAD_ANEXO_BYTES, TETO_UPLOAD_ARQUIVO_AREA_BYTES,
    TETO_UPLOAD_DITADO_BYTES, TETO_UPLOAD_DRIVE_BYTES, TTL_ABSOLUTO_UPLOAD_S,
    TTL_OCIOSIDADE_UPLOAD_S, TipoAlvoAbrirArquivo, TipoCriacaoItem, TipoEntradaFs, TipoItemArvore,
    TipoOperacaoC5, TipoPreviaArquivo, TipoSaidaOffice, aplicar_fatia_upload,
    assinatura_pdf_valida, avaliar_acesso_caminho_arquivo, avaliar_if_none_match,
    avaliar_if_range_etag, avaliar_range_http, cabecalhos_documento_previa_isolada,
    cabecalhos_entrega_binaria, cabecalhos_estado_previa_isolada,
    cabecalhos_lancador_previa_isolada, cabecalhos_pdf_original,
    cabecalhos_troca_entrar_previa_isolada, calcular_etag_forte_fd, calcular_etag_texto_sha256,
    cancelar_sessao_upload, celula_possui_prefixo_formula, classificar_imagem_markdown,
    classificar_link_markdown, classificar_previa_e_editavel, comparar_natural_ci,
    concluir_sessao_upload, decidir_entrega_conteudo, derivar_rotulo_previa_isolada,
    detectar_content_type_binario, eh_etag_forte, emitir_passe_previa_isolada, erro_acesso_symlink,
    especificacao_sandbox_office, especificacao_sandbox_pdf, executar_busca_arquivos,
    formatar_nome_disco_utf8, iniciar_sessao_upload, parsear_csv_tsv_paginado,
    passe_previa_isolada_ativo, preparar_leitura_texto, projetar_arvore_pasta,
    resolver_caminho_previa_isolada, resolver_destino_relativo_symlink_listagem,
    rota_permitida_manipulador_nativo, sessao_upload_expirada,
    validar_acesso_estado_previa_isolada, validar_acesso_midia_opaca, validar_apagar_item,
    validar_autenticacao_midia, validar_autorizacao_c5, validar_caminho_relativo_decodificado,
    validar_consulta_busca, validar_contexto_exibicao_svg, validar_criar_item,
    validar_escrita_texto, validar_limites_markdown_previa, validar_meta_pdf, validar_pagina_pdf,
    validar_parametros_arvore, validar_pedido_office, validar_previa_html_estatica,
    validar_raiz_area, validar_renomear_item, validar_tipo_arquivo_regular,
};
use nucleo_arquivos_eventos::c5::terminal_e_ditado::{
    AcaoEncerramentoPty, AcaoTerminal, AdmissaoDitadoLocal, ContextoAcessoTerminal,
    ControladorMotorDitadoLocal, DITADO_AQUECER_COOLDOWN_S, DITADO_DURACAO_MAX_MS,
    DITADO_DURACAO_MIN_MS, DITADO_LOCAL_CPU_QUOTA_PCT, DITADO_LOCAL_ESPERA_MAX_S,
    DITADO_LOCAL_MEMORY_MAX_BYTES, DITADO_LOCAL_TIMEOUT_S, DITADO_TAMANHO_MAX_BYTES,
    DesfechoTranscricao, EntradaEnvTerminal, EscopoContaAgenteTerminal, EscopoGlossario,
    EstadoAquecimentoLocal, EtapaEncerramentoPty, FormatoAudioDitado, GerenciadorSessoesTerminal,
    LeituraRingTerminal, ModoDitado, MotivoEncerramentoTerminal, MotorDitadoEfetivo,
    OrigemEntradaMensagem, PedidoAtualizarConfigDitado, PerfilAgenteTerminal, PlataformaPty,
    PoliticaTerminalNo, RespostaGetConfigDitado, RingBufferTerminal, TERMINAL_ENTRADA_MAX_BYTES,
    TERMINAL_OCIOSIDADE_SEM_CLIENTE_S, TERMINAL_RING_MAX_BYTES, TERMINAL_RING_MAX_LINHAS,
    TERMINAL_SIGHUP_ESPERA_MS, TERMINAL_SIGTERM_ESPERA_MS, TERMINAL_VIDA_MAXIMA_S, TermoGlossario,
    aplicar_glossario_pos_transcricao, avancar_encerramento_pty, calcular_oom_score_adj_pty,
    classificar_envio_ditado, construir_env_terminal, deve_reprocessar_idioma_local,
    especificacao_sandbox_ditado_local, montar_resposta_transcricao_ditado,
    politica_descarte_audio, resolver_glossario_efetivo, segmentar_audio_ditado_local,
    selecionar_motor_ditado, validar_acesso_terminal, validar_atualizacao_config_ditado,
    validar_cwd_terminal, validar_dimensoes_terminal, validar_formato_audio_ditado,
    validar_limites_audio_ditado, validar_permissao_glossario, validar_tamanho_entrada_terminal,
    validar_termo_glossario, validar_titular_ditado, validar_upgrade_ws_terminal,
};
use nucleo_arquivos_eventos::c5::versoes::ClassificacaoCaminho;
use nucleo_arquivos_eventos::c5::{
    CacheLruBytes, DecisaoTaxaLru, LimitadorTaxaLru, PapelConta, TipoAtor, TipoSinalTexto,
    codificar_base32_rfc4648_minusculo_sem_padding, hmac_sha256, zerar_segredo_bytes,
};
use nucleo_arquivos_eventos::texto::bytes_para_hex;

type Res = Result<(), Box<dyn std::error::Error>>;

fn ctx_membro_operador() -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5 {
        autenticado: true,
        cookie_legado_ou_auxiliar: false,
        parametro_proibido_na_query: false,
        autenticado_por_cookie: true,
        origem_nativa_com_cookie: false,
        origem_valida: true,
        fetch_site: FetchSite::SameOrigin,
        tipo_ator: TipoAtor::Pessoa,
        papel_conta: PapelConta::Membro,
        escopo_acesso: EscopoAcessoConta::Completo,
        escopo_aparelho: EscopoAparelho::Operacao,
        nivel3_confirmado: false,
        papel_area: Some(PapelArea::Operador),
        area_arquivada: false,
        autorizado_no_s22: true,
    }
}

fn ctx_terminal_valido(pessoa: &str) -> ContextoAcessoTerminal {
    ContextoAcessoTerminal {
        auth: ctx_membro_operador(),
        pessoa_atual: pessoa.to_owned(),
        dono_sessao: Some(pessoa.to_owned()),
        terminal_habilitado: true,
        dois_fatores_habilitado_instalacao: true,
        dois_fatores_ativo_conta: true,
    }
}

// =========================================================================
// 1. Primitivas compartilhadas: HMAC-SHA256, Base32, zeragem, LRU e fail-closed
// =========================================================================

#[test]
fn c5_primitivas_hmac_sha256_rfc4231_base32_rfc4648_e_zeragem() {
    // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
    let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        bytes_para_hex(&mac2),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // RFC 4231 Test Case 6: chave de 131 bytes (> 64 bytes -> hash da chave)
    let chave_longa = [0xaau8; 131];
    let mac6 = hmac_sha256(
        &chave_longa,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        bytes_para_hex(&mac6),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );

    // RFC 4648 base32 minúsculo sem padding
    assert_eq!(codificar_base32_rfc4648_minusculo_sem_padding(b""), "");
    assert_eq!(codificar_base32_rfc4648_minusculo_sem_padding(b"f"), "my");
    assert_eq!(
        codificar_base32_rfc4648_minusculo_sem_padding(b"fo"),
        "mzxq"
    );
    assert_eq!(
        codificar_base32_rfc4648_minusculo_sem_padding(b"foo"),
        "mzxw6"
    );
    assert_eq!(
        codificar_base32_rfc4648_minusculo_sem_padding(b"foobar"),
        "mzxw6ytboi"
    );
    let b32_128 = codificar_base32_rfc4648_minusculo_sem_padding(&mac2[..16]);
    assert_eq!(b32_128.len(), 26);
    assert!(
        b32_128
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    );

    // Zeragem com black_box
    let mut segredo = [0x5Au8; 32];
    zerar_segredo_bytes(&mut segredo);
    assert!(segredo.iter().all(|&b| b == 0));
}

#[test]
fn c5_limitador_taxa_lru_o1_e_relogio_fail_closed() {
    let mut lim = LimitadorTaxaLru::novo(2, 60, 2);

    // Preenche chave "a" e "b"
    assert_eq!(
        lim.registrar("a", 1_000),
        DecisaoTaxaLru::Permitido { restantes: 1 }
    );
    assert_eq!(
        lim.registrar("b", 1_001),
        DecisaoTaxaLru::Permitido { restantes: 1 }
    );
    // Toca "a" novamente -> "b" passa a ser a menos recente (LRU real!)
    assert_eq!(
        lim.registrar("a", 1_002),
        DecisaoTaxaLru::Permitido { restantes: 0 }
    );
    assert_eq!(
        lim.registrar("a", 1_003),
        DecisaoTaxaLru::Limitado { retry_after_s: 57 }
    );

    // Inserir "c" com capacidade 2 deve evictar "b" e manter "a"
    assert_eq!(
        lim.registrar("c", 1_004),
        DecisaoTaxaLru::Permitido { restantes: 1 }
    );
    assert_eq!(lim.chaves_ativas(), 2);
    // "a" ainda está limitada porque não foi evictada!
    assert!(matches!(
        lim.registrar("a", 1_005),
        DecisaoTaxaLru::Limitado { .. }
    ));

    // Recuo de relógio (agora_s < timestamps gravados): fail-closed, nunca esvazia a janela
    // e Retry-After permanece estritamente limitado ao teto da janela (1..=60).
    assert_eq!(
        lim.registrar("a", 500),
        DecisaoTaxaLru::Limitado { retry_after_s: 60 }
    );

    // Após janela expirar normalmente e podar chave vazia
    assert!(lim.podar_chave_se_vazia("a", 1_070));
    assert_eq!(lim.chaves_ativas(), 1);
}

#[test]
fn c5_cache_lru_bytes_eviccao_e_ttl_fail_closed() {
    let mut cache = CacheLruBytes::novo(100, 10, Some(300));
    assert!(!cache.inserir("enorme".to_owned(), vec![1u8; 101], 101, 1_000));
    assert!(cache.inserir("k1".to_owned(), vec![1u8; 60], 60, 1_000));
    assert!(cache.inserir("k2".to_owned(), vec![2u8; 40], 40, 1_001));
    assert_eq!(cache.bytes_usados(), 100);

    // Acessa k1 -> k2 vira cauda LRU
    assert!(cache.obter("k1", 1_010).is_some());
    // Inserir k3 (40 B) evicta k2 e mantém k1
    assert!(cache.inserir("k3".to_owned(), vec![3u8; 40], 40, 1_011));
    assert!(cache.obter("k2", 1_012).is_none());
    assert!(cache.obter("k1", 1_012).is_some());

    // Recuo de relógio (< inserido_em_s) trata entrada como expirada (fail-closed)
    assert!(cache.obter("k1", 900).is_none());
    // Expiração normal após TTL de 300 s
    assert!(cache.obter("k3", 1_311).is_none());
}

// =========================================================================
// 2. Autorização, raízes, validação léxica, symlinks e C5-07 (C5-04..C5-07)
// =========================================================================

#[test]
fn c5_04_ordem_fechada_autorizacao_e_zero_oraculo() -> Res {
    let aditivas = RegrasCaminhoAditivas::default();

    // 1. Parâmetro proibido na query -> 401
    let mut ctx = ContextoAutorizacaoC5::admin_valido(true);
    ctx.parametro_proibido_na_query = true;
    let err = validar_autorizacao_c5(&ctx, TipoOperacaoC5::Leitura, true, true)
        .err()
        .ok_or("esperava erro 401")?;
    assert_eq!(err.status, 401);

    // 2. Cookie legado -> 401
    let mut ctx = ContextoAutorizacaoC5::admin_valido(true);
    ctx.cookie_legado_ou_auxiliar = true;
    let err = validar_autorizacao_c5(&ctx, TipoOperacaoC5::Leitura, true, true)
        .err()
        .ok_or("esperava erro 401")?;
    assert_eq!(err.status, 401);

    // 3. so_apps -> 403 EM 100% DAS ROTAS, inclusive apontando para .git (antes do lookup -> zero oráculo!)
    let mut ctx = ctx_membro_operador();
    ctx.escopo_acesso = EscopoAcessoConta::SoApps;
    let err = avaliar_acesso_caminho_arquivo(
        &ctx,
        "trabalho",
        ".git/config",
        false,
        false,
        false,
        false,
        &aditivas,
    )
    .err()
    .ok_or("esperava 403 para so_apps")?;
    assert_eq!(err.status, 403);
    assert_eq!(err.codigo, "acesso.somente_apps");

    // 4. tipo_ator == servico -> 403
    let mut ctx = ContextoAutorizacaoC5::admin_valido(true);
    ctx.tipo_ator = TipoAtor::Servico;
    let err = validar_autorizacao_c5(&ctx, TipoOperacaoC5::Leitura, true, true)
        .err()
        .ok_or("esperava 403 para servico")?;
    assert_eq!(err.status, 403);

    // 5. escopo_aparelho == leitura -> 403 em mutação (antes de área/caminho)
    let mut ctx = ContextoAutorizacaoC5::admin_valido(true);
    ctx.escopo_aparelho = EscopoAparelho::Leitura;
    let err = avaliar_acesso_caminho_arquivo(
        &ctx,
        "trabalho",
        ".git/HEAD",
        true,
        false,
        false,
        false,
        &aditivas,
    )
    .err()
    .ok_or("esperava 403 leitura")?;
    assert_eq!(err.status, 403);
    assert_eq!(err.codigo, "acesso.aparelho_somente_leitura");

    // 6. somente_leitura / arquivada -> 403 em escrita, permitido em leitura
    let mut ctx = ctx_membro_operador();
    ctx.papel_area = Some(PapelArea::SomenteLeitura);
    assert!(validar_autorizacao_c5(&ctx, TipoOperacaoC5::Leitura, true, true).is_ok());
    let err = validar_autorizacao_c5(&ctx, TipoOperacaoC5::Mutacao, true, true)
        .err()
        .ok_or("esperava 403")?;
    assert_eq!(err.status, 403);

    let mut ctx = ctx_membro_operador();
    ctx.area_arquivada = true;
    let err = validar_autorizacao_c5(&ctx, TipoOperacaoC5::Mutacao, true, true)
        .err()
        .ok_or("esperava 403 arquivada")?;
    assert_eq!(err.status, 403);

    // 7. S-22 negado: 403 inclusive para administrador!
    let mut ctx = ContextoAutorizacaoC5::admin_valido(true);
    ctx.autorizado_no_s22 = false;
    let err = avaliar_acesso_caminho_arquivo(
        &ctx,
        "trabalho",
        "readme.md",
        false,
        false,
        false,
        false,
        &aditivas,
    )
    .err()
    .ok_or("esperava 403 S-22")?;
    assert_eq!(err.status, 403);
    assert_eq!(err.codigo, "no.nao_autorizado");

    // 8. Fetch Metadata PS-A5 com cookie cross-site -> 403
    let mut ctx = ContextoAutorizacaoC5::admin_valido(true);
    ctx.fetch_site = FetchSite::CrossSite;
    let err = validar_autorizacao_c5(&ctx, TipoOperacaoC5::LeituraConteudoCookie, true, true)
        .err()
        .ok_or("esperava 403 PS-A5")?;
    assert_eq!(err.status, 403);

    Ok(())
}

#[test]
fn c5_05_raizes_proibidas_e_validacao_lexica_completa() -> Res {
    let cfg = ConfigRaizesProibidas {
        pasta_dados_servico: Some("/var/lib/nucleo".to_owned()),
        pasta_chaves_cofre: Some("/etc/nucleo/chaves".to_owned()),
        socket_docker: Some("/run/docker.sock".to_owned()),
        extras_proibidos: vec!["/srv/segredos".to_owned()],
    };

    for proibido in [
        "/",
        "/etc",
        "/etc/ssh",
        "/home",
        "/root",
        "/root/proj",
        "/proc",
        "/proc/1",
        "/sys",
        "/dev",
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/var/lib/nucleo",
        "/var/lib/nucleo/sub",
        "/var", // ancestral de pasta_dados_servico!
        "/srv/segredos/cofre",
    ] {
        assert!(
            validar_raiz_area(proibido, &cfg).is_err(),
            "deveria recusar raiz proibida '{proibido}'"
        );
    }

    assert_eq!(
        validar_raiz_area("/srv/areas/projeto-a/", &cfg)?,
        "/srv/areas/projeto-a"
    );

    // Validação léxica C5-05.2 (TC5-01): 1 decodificação %XX e recusa de todos os vetores
    assert_eq!(
        validar_caminho_relativo_decodificado("docs/relatorio%20final.md")?,
        vec!["docs", "relatorio final.md"]
    );
    let long_comp = "a".repeat(256);
    let deep_path = vec!["d"; 65].join("/");
    let long_path = format!(
        "{}/{}/{}/{}/{}",
        "a".repeat(210),
        "b".repeat(210),
        "c".repeat(210),
        "d".repeat(210),
        "e".repeat(210)
    );
    let invalidos = [
        "",
        "../etc/passwd",
        "%2e%2e/etc/passwd",
        "%252e%252e/etc/passwd",
        "a/%252f/b",
        "a\\b",
        "a%5cb",
        "a\0b",
        "a%00b",
        "/etc/passwd",
        "%2fetc/passwd",
        "a//b",
        "./a",
        "a/./b",
        "a\x07b",
        "a\u{0085}b",
        "arquivo:ads",
        "CON",
        "dir/NUL.txt",
        "COM1",
        "LPT9.log",
        "pasta/arq.",
        "pasta/arq ",
        "quebrado%2",
        "invalido%ZZ",
        &long_comp,
        &deep_path,
        &long_path,
    ];
    for inv in invalidos {
        let err = validar_caminho_relativo_decodificado(inv)
            .err()
            .ok_or_else(|| format!("deveria recusar caminho '{inv}'"))?;
        assert_eq!(err.status, 400, "caminho '{inv}'");
        assert_eq!(err.codigo, "arquivo.caminho_invalido");
    }

    // Nome não-UTF-8 no disco (C5-05.3)
    let (escapado, abrivavel) = formatar_nome_disco_utf8(b"doc_\xFF\xFE.txt");
    assert_eq!(escapado, "doc_\\xFF\\xFE.txt");
    assert!(!abrivavel);

    Ok(())
}

#[test]
fn c5_06_c5_07_symlinks_tipos_e_precedencia_ps_a6_ps_a7() -> Res {
    let aditivas = RegrasCaminhoAditivas {
        componentes_ocultos_extras: Vec::new(),
        pastas_trancadas_extras: vec![".cofre-extra".to_owned()],
        arquivos_trancados_extras: vec!["segredo-custom.txt".to_owned()],
    };

    // Tipos de arquivo: apenas Regular passa; FIFO/Socket/Dispositivo/Pasta -> 404; Symlink -> 403
    assert!(validar_tipo_arquivo_regular(TipoEntradaFs::Regular).is_ok());
    for tipo_404 in [
        TipoEntradaFs::Pasta,
        TipoEntradaFs::Fifo,
        TipoEntradaFs::Socket,
        TipoEntradaFs::DispositivoBloco,
        TipoEntradaFs::DispositivoCaractere,
    ] {
        let e = validar_tipo_arquivo_regular(tipo_404)
            .err()
            .ok_or("esperava 404")?;
        assert_eq!(e.status, 404);
    }
    let e_sym = validar_tipo_arquivo_regular(TipoEntradaFs::Symlink)
        .err()
        .ok_or("esperava 403 symlink")?;
    assert_eq!(e_sym.status, 403);
    assert_eq!(e_sym.codigo, "arquivo.symlink_recusado");

    // Erro de symlink: 404 se destino for .git, 403 caso contrário
    assert_eq!(
        erro_acesso_symlink(Some("sub/.git/config"), &aditivas).status,
        404
    );
    assert_eq!(
        erro_acesso_symlink(Some("docs/a.md"), &aditivas).codigo,
        "arquivo.symlink_recusado"
    );

    // destino_relativo na listagem só quando dentro da área e fora de C5-07
    assert_eq!(
        resolver_destino_relativo_symlink_listagem("docs/sub", "../guia.md", &aditivas),
        Some("docs/guia.md".to_owned())
    );
    assert_eq!(
        resolver_destino_relativo_symlink_listagem("docs", "/etc/passwd", &aditivas),
        None
    );
    assert_eq!(
        resolver_destino_relativo_symlink_listagem("docs", "../../fora.txt", &aditivas),
        None
    );
    assert_eq!(
        resolver_destino_relativo_symlink_listagem("docs", "../.secrets/api.key", &aditivas),
        None
    );
    assert_eq!(
        resolver_destino_relativo_symlink_listagem("docs", "../.git/HEAD", &aditivas),
        None
    );

    // Precedência C5-07: .git -> 404; trancados (inclusive .claude/settings.local.json e .envrc e
    // regras aditivas) -> 403 para TODOS inclusive admin + auditoria
    let admin_n3 = ContextoAutorizacaoC5::admin_valido(true);
    let e_git = avaliar_acesso_caminho_arquivo(
        &admin_n3,
        "trabalho",
        "sub/.git/config",
        false,
        false,
        false,
        false,
        &aditivas,
    )
    .err()
    .ok_or("esperava 404 .git")?;
    assert_eq!(e_git.status, 404);

    for trancado in [
        ".secrets/prod.txt",
        ".env",
        ".ENV.prod",
        ".envrc",
        ".claude/settings.local.json",
        "dir/.cofre-extra/x.txt",
        "dir/segredo-custom.txt",
    ] {
        let e = avaliar_acesso_caminho_arquivo(
            &admin_n3, "trabalho", trancado, true, false, true, true, &aditivas,
        )
        .err()
        .ok_or_else(|| format!("esperava 403 para {trancado}"))?;
        assert_eq!(e.status, 403, "{trancado}");
        assert_eq!(e.codigo, "arquivo.caminho_trancado");
    }

    // Exceção .env.example permitida
    assert_eq!(
        avaliar_acesso_caminho_arquivo(
            &admin_n3,
            "trabalho",
            ".env.example",
            false,
            false,
            false,
            false,
            &aditivas,
        )?
        .classificacao,
        ClassificacaoCaminho::Comum
    );

    // PS-A7 (.mcp.json, .claude/settings.json, .github/workflows/ci.yml):
    // membro recebe 403; admin sem N3 recebe 403; admin em aparelho operacao recebe 403;
    // admin + pessoa + aparelho admin + N3 passa (e no upload exige permitir_execucao_automatica=true)
    let membro = ctx_membro_operador();
    let e_mem = avaliar_acesso_caminho_arquivo(
        &membro,
        "trabalho",
        ".mcp.json",
        true,
        false,
        false,
        true,
        &aditivas,
    )
    .err()
    .ok_or("esperava 403 membro PS-A7")?;
    assert_eq!(e_mem.codigo, "arquivo.execucao_automatica_restrita");

    let mut admin_op = ContextoAutorizacaoC5::admin_valido(true);
    admin_op.escopo_aparelho = EscopoAparelho::Operacao;
    assert!(
        avaliar_acesso_caminho_arquivo(
            &admin_op,
            "trabalho",
            ".github/workflows/ci.yml",
            true,
            false,
            false,
            true,
            &aditivas,
        )
        .is_err()
    );

    // Upload sem flag permitir_execucao_automatica -> 403
    assert!(
        avaliar_acesso_caminho_arquivo(
            &admin_n3,
            "trabalho",
            ".claude/settings.json",
            true,
            false,
            true,
            false,
            &aditivas,
        )
        .is_err()
    );
    // Com todas as 5 travas -> Ok!
    let ok_ps_a7 = avaliar_acesso_caminho_arquivo(
        &admin_n3,
        "trabalho",
        ".claude/settings.json",
        true,
        false,
        true,
        true,
        &aditivas,
    )?;
    assert_eq!(
        ok_ps_a7.classificacao,
        ClassificacaoCaminho::ExecucaoAutomatica
    );
    assert!(ok_ps_a7.exigiu_nivel3_ps_a7);

    Ok(())
}

// =========================================================================
// 3. Árvore, busca, operações estruturais e editor otimista (C5-08..C5-10)
// =========================================================================

#[test]
fn c5_08_arvore_ordem_natural_trancados_e_busca_rapida() -> Res {
    let aditivas = RegrasCaminhoAditivas::default();
    assert!(comparar_natural_ci("item2.txt", "item10.txt").is_lt());
    assert!(comparar_natural_ci("Doc1.md", "doc2.md").is_lt());
    assert_eq!(
        classificar_previa_e_editavel("guia.md"),
        (TipoPreviaArquivo::Markdown, true)
    );
    assert_eq!(
        classificar_previa_e_editavel("dados.csv"),
        (TipoPreviaArquivo::Office, true)
    );
    assert_eq!(
        classificar_previa_e_editavel("planilha.xlsx"),
        (TipoPreviaArquivo::Office, false)
    );

    // Parâmetros inválidos
    assert!(validar_parametros_arvore("", Some(0), Some(10), None).is_err());
    assert!(validar_parametros_arvore("", Some(4), Some(10), None).is_err());
    assert!(validar_parametros_arvore("", Some(1), Some(3_001), None).is_err());

    let params = validar_parametros_arvore("", Some(1), Some(500), None)?;
    let entradas = vec![
        EntradaDiscoArvore {
            nome_bytes: b".git".to_vec(),
            caminho_rel: ".git".to_owned(),
            tipo: TipoItemArvore::Pasta,
            tamanho: None,
            modificado_em: Some(10),
            gitignored: false,
            tem_repo_proprio: false,
            montagem_externa: false,
            destino_symlink_bruto: None,
        },
        EntradaDiscoArvore {
            nome_bytes: b".env".to_vec(),
            caminho_rel: ".env".to_owned(),
            tipo: TipoItemArvore::Arquivo,
            tamanho: Some(512),
            modificado_em: Some(999),
            gitignored: true,
            tem_repo_proprio: false,
            montagem_externa: false,
            destino_symlink_bruto: None,
        },
        EntradaDiscoArvore {
            nome_bytes: b"item10.txt".to_vec(),
            caminho_rel: "item10.txt".to_owned(),
            tipo: TipoItemArvore::Arquivo,
            tamanho: Some(10),
            modificado_em: Some(100),
            gitignored: false,
            tem_repo_proprio: false,
            montagem_externa: false,
            destino_symlink_bruto: None,
        },
        EntradaDiscoArvore {
            nome_bytes: b"item2.txt".to_vec(),
            caminho_rel: "item2.txt".to_owned(),
            tipo: TipoItemArvore::Arquivo,
            tamanho: Some(20),
            modificado_em: Some(100),
            gitignored: false,
            tem_repo_proprio: false,
            montagem_externa: false,
            destino_symlink_bruto: None,
        },
        EntradaDiscoArvore {
            nome_bytes: b"video.mp4".to_vec(),
            caminho_rel: "video.mp4".to_owned(),
            tipo: TipoItemArvore::Arquivo,
            tamanho: Some(1_000),
            modificado_em: Some(100),
            gitignored: false,
            tem_repo_proprio: false,
            montagem_externa: false,
            destino_symlink_bruto: None,
        },
        EntradaDiscoArvore {
            nome_bytes: b"zebra-subrepo".to_vec(),
            caminho_rel: "zebra-subrepo".to_owned(),
            tipo: TipoItemArvore::Pasta,
            tamanho: None,
            modificado_em: Some(100),
            gitignored: false,
            tem_repo_proprio: true,
            montagem_externa: false,
            destino_symlink_bruto: None,
        },
    ];

    let arv = projetar_arvore_pasta("trabalho", &params, &entradas, &[], &aditivas)?;
    // .git excluído; pasta vem primeiro; item2 antes de item10; .env trancado sem tamanho/modificado/previa
    assert!(arv.itens.iter().all(|i| i.nome != ".git"));
    assert_eq!(arv.itens[0].nome, "zebra-subrepo");
    assert!(arv.itens[0].tem_repo_proprio);
    let pos2 = arv
        .itens
        .iter()
        .position(|i| i.nome == "item2.txt")
        .ok_or("item2")?;
    let pos10 = arv
        .itens
        .iter()
        .position(|i| i.nome == "item10.txt")
        .ok_or("item10")?;
    assert!(pos2 < pos10);
    let env_item = arv.itens.iter().find(|i| i.nome == ".env").ok_or(".env")?;
    assert!(env_item.trancado);
    assert!(env_item.tamanho.is_none());
    assert!(env_item.modificado_em.is_none());
    assert!(env_item.previa.is_none());
    let vid = arv
        .itens
        .iter()
        .find(|i| i.nome == "video.mp4")
        .ok_or("video")?;
    assert!(vid.fora_versoes);
    assert_eq!(vid.motivo_fora_versoes, Some(MotivoForaVersoes::Pesado));

    // Busca rápida: sem acento + multi-palavra qualquer ordem + pula diretórios pesados/trancados/montagem
    assert!(validar_consulta_busca("a", Some(10)).is_err());
    assert!(validar_consulta_busca(&"x".repeat(121), Some(10)).is_err());
    assert!(validar_consulta_busca("ok", Some(201)).is_err());

    let q = validar_consulta_busca("acao relatorio", Some(50))?;
    let candidatos = vec![
        EntradaCandidataBusca {
            caminho_rel: "docs/Relatório_Ação_2026.md".to_owned(),
            tipo: TipoItemArvore::Arquivo,
            montagem_externa: false,
        },
        EntradaCandidataBusca {
            caminho_rel: "node_modules/pkg/relatorio_acao.js".to_owned(),
            tipo: TipoItemArvore::Arquivo,
            montagem_externa: false,
        },
        EntradaCandidataBusca {
            caminho_rel: ".secrets/relatorio_acao.txt".to_owned(),
            tipo: TipoItemArvore::Arquivo,
            montagem_externa: false,
        },
        EntradaCandidataBusca {
            caminho_rel: "externo/relatorio_acao.md".to_owned(),
            tipo: TipoItemArvore::Arquivo,
            montagem_externa: true,
        },
        EntradaCandidataBusca {
            caminho_rel: "target/debug/relatorio_acao".to_owned(),
            tipo: TipoItemArvore::Arquivo,
            montagem_externa: false,
        },
    ];
    let res = executar_busca_arquivos(&q, &candidatos, 12, &aditivas);
    assert_eq!(res.itens, vec!["docs/Relatório_Ação_2026.md"]);
    assert!(!res.truncado);

    // Timeout rígido 2 s
    let res_to = executar_busca_arquivos(&q, &candidatos, BUSCA_TIMEOUT_MS, &aditivas);
    assert!(res_to.estorou_tempo);
    assert!(res_to.truncado);

    // Teto 50.000 nós visitados
    let mut muitos = Vec::with_capacity(BUSCA_MAX_NOS_VISITADOS + 5);
    for idx in 0..(BUSCA_MAX_NOS_VISITADOS + 5) {
        muitos.push(EntradaCandidataBusca {
            caminho_rel: format!("pasta/outro_{idx}.txt"),
            tipo: TipoItemArvore::Arquivo,
            montagem_externa: false,
        });
    }
    let res_50k = executar_busca_arquivos(&q, &muitos, 50, &aditivas);
    assert!(res_50k.truncado);
    assert_eq!(res_50k.nos_visitados, BUSCA_MAX_NOS_VISITADOS);

    Ok(())
}

#[test]
fn c5_09_c5_10_estruturais_e_editor_otimista_409() -> Res {
    let ctx = ctx_membro_operador();
    let aditivas = RegrasCaminhoAditivas::default();

    // Criar arquivo e pasta com modos 0660 / 02770 e 409 em colisão
    let p_arq = validar_criar_item(
        &ctx,
        "trabalho",
        "notas/dia.md",
        TipoCriacaoItem::Arquivo,
        Some(b"# Dia\n"),
        false,
        &aditivas,
    )?;
    assert_eq!(p_arq.modo_unix, MODO_ARQUIVO_CRIADO);
    assert!(p_arq.etag_inicial.is_some());

    let p_dir = validar_criar_item(
        &ctx,
        "trabalho",
        "notas/sub",
        TipoCriacaoItem::Pasta,
        None,
        false,
        &aditivas,
    )?;
    assert_eq!(p_dir.modo_unix, MODO_PASTA_CRIADA);

    let err_dup = validar_criar_item(
        &ctx,
        "trabalho",
        "notas/dia.md",
        TipoCriacaoItem::Arquivo,
        None,
        true,
        &aditivas,
    )
    .err()
    .ok_or("esperava 409")?;
    assert_eq!(err_dup.status, 409);

    // Renomear: recusa colisão e mover pasta para dentro dela mesma
    assert!(validar_renomear_item(&ctx, "trabalho", "a", "a/b", false, &aditivas).is_err());
    assert_eq!(
        validar_renomear_item(&ctx, "trabalho", "a.txt", "b.txt", true, &aditivas)
            .err()
            .ok_or("409")?
            .status,
        409
    );

    // Apagar: recusa raiz; pasta não vazia exige recursivo + confirmacao
    assert_eq!(
        validar_apagar_item(
            &ctx, "trabalho", "", true, false, true, true, false, &aditivas
        )
        .err()
        .ok_or("403 raiz")?
        .status,
        403
    );
    assert_eq!(
        validar_apagar_item(
            &ctx, "trabalho", "pasta", true, false, true, false, false, &aditivas
        )
        .err()
        .ok_or("409 confirmacao")?
        .status,
        409
    );
    let ok_del = validar_apagar_item(
        &ctx, "trabalho", "pasta", true, false, true, true, false, &aditivas,
    )?;
    assert!(ok_del.recuperavel_por_versao);

    // Editor GET /texto (<= 4 MiB, UTF-8 estrito sem NUL, M-73) e PUT /conteudo (400/409/200)
    let leitura = preparar_leitura_texto(
        &ctx,
        "trabalho",
        "notas/dia.md",
        "ola\u{202E}mundo".as_bytes(),
        1_700_000_000,
        "text/markdown",
        &aditivas,
    )?;
    assert!(leitura.etag.starts_with("\"sha256:"));
    assert!(leitura.anomalia_unicode);
    assert!(leitura.sinais_texto.contains(&TipoSinalTexto::Direcao));

    // > 4 MiB -> 413
    let grande = vec![b'a'; LIMITE_EDITOR_TEXTO_BYTES + 1];
    assert_eq!(
        preparar_leitura_texto(
            &ctx,
            "trabalho",
            "big.txt",
            &grande,
            1,
            "text/plain",
            &aditivas
        )
        .err()
        .ok_or("413")?
        .status,
        413
    );
    // Byte nulo -> 415
    assert_eq!(
        preparar_leitura_texto(
            &ctx,
            "trabalho",
            "bin.dat",
            b"abc\0def",
            1,
            "text/plain",
            &aditivas
        )
        .err()
        .ok_or("415")?
        .status,
        415
    );

    // PUT sem etag_base -> 400
    assert_eq!(
        validar_escrita_texto(
            &ctx,
            "trabalho",
            "notas/dia.md",
            "novo",
            None,
            b"atual",
            10,
            &aditivas
        )
        .err()
        .ok_or("400")?
        .status,
        400
    );
    // PUT com etag divergente -> 409 com etag_atual
    let err_409 = validar_escrita_texto(
        &ctx,
        "trabalho",
        "notas/dia.md",
        "novo",
        Some("\"sha256:0000000000000000000000000000000000000000000000000000000000000000\""),
        b"conteudo-no-disco",
        1234,
        &aditivas,
    )
    .err()
    .ok_or("409")?;
    assert_eq!(err_409.status, 409);
    assert_eq!(err_409.codigo, "arquivo.conflito_versao");
    assert!(err_409.pode_repetir);
    let etag_disco = calcular_etag_texto_sha256(b"conteudo-no-disco");
    assert_eq!(
        err_409
            .detalhes
            .as_ref()
            .and_then(|d| d.get("etag_atual"))
            .and_then(|v| v.as_str()),
        Some(etag_disco.as_str())
    );

    // PUT com etag coincidente -> Ok com .orq-tmp-<16hex>
    let plano = validar_escrita_texto(
        &ctx,
        "trabalho",
        "notas/dia.md",
        "conteudo-novo",
        Some(&etag_disco),
        b"conteudo-no-disco",
        1234,
        &aditivas,
    )?;
    assert!(plano.nome_temporario.starts_with(".orq-tmp-"));
    assert_eq!(plano.nome_temporario.len(), ".orq-tmp-".len() + 16);

    Ok(())
}

// =========================================================================
// 4. Upload resumível até 2 GiB (C5-11, TC5-20)
// =========================================================================

#[test]
fn c5_11_upload_tetos_segmentos_ponto_prevalencia_global_e_ciclo_completo() -> Res {
    let aditivas = RegrasCaminhoAditivas::default();
    let admin_n3 = ContextoAutorizacaoC5::admin_valido(true);
    let volume_folgado = EstadoVolumeUpload {
        capacidade_total_bytes: 1_000_000_000_000, // 1 TB
        usado_atual_bytes: 100_000_000_000,        // 10% usado
        reservado_global_bytes: 0,
        sessoes_globais_ativas: 0,
    };
    let cota_ok = EstadoCotaPessoaUpload {
        sessoes_ativas: 0,
        reservado_bytes: 0,
        dois_paralelos_habilitados: true,
    };

    // Tetos por destino: ditado > 15 MiB, anexo > 100 MiB, drive > 200 MiB, arquivo_area > 2 GiB -> 413
    for (dest, tam) in [
        (DestinoUpload::Ditado, TETO_UPLOAD_DITADO_BYTES + 1),
        (DestinoUpload::Anexo, TETO_UPLOAD_ANEXO_BYTES + 1),
        (DestinoUpload::Drive, TETO_UPLOAD_DRIVE_BYTES + 1),
        (
            DestinoUpload::ArquivoArea,
            TETO_UPLOAD_ARQUIVO_AREA_BYTES + 1,
        ),
    ] {
        let ped = PedidoInicioUpload {
            pessoa: "ana".to_owned(),
            aparelho_id: Some("ap-1".to_owned()),
            destino: dest,
            area_id: Some("trabalho".to_owned()),
            caminho_rel: Some("arquivo.bin".to_owned()),
            mime: "application/octet-stream".to_owned(),
            tamanho_bytes: tam,
            politica_conflito: PoliticaConflitoUpload::Falhar,
            sha256_esperado: None,
            permitir_execucao_automatica: false,
        };
        let err = iniciar_sessao_upload(
            &admin_n3,
            &ped,
            &volume_folgado,
            &cota_ok,
            None,
            10_000,
            &aditivas,
        )
        .err()
        .ok_or("esperava 413")?;
        assert_eq!(err.status, 413);
    }

    // Recusa por padrão de segmento iniciado por '.' em arquivo_area (.htaccess -> 400; .env -> 403)
    let ped_dot = PedidoInicioUpload {
        pessoa: "ana".to_owned(),
        aparelho_id: None,
        destino: DestinoUpload::ArquivoArea,
        area_id: Some("trabalho".to_owned()),
        caminho_rel: Some(".htaccess".to_owned()),
        mime: "text/plain".to_owned(),
        tamanho_bytes: 100,
        politica_conflito: PoliticaConflitoUpload::Falhar,
        sha256_esperado: None,
        permitir_execucao_automatica: true,
    };
    assert_eq!(
        iniciar_sessao_upload(
            &admin_n3,
            &ped_dot,
            &volume_folgado,
            &cota_ok,
            None,
            10_000,
            &aditivas
        )
        .err()
        .ok_or("esperava 400 segmento oculto")?
        .codigo,
        "upload.segmento_oculto_recusado"
    );

    // Exceção estrita C5-07.4 com todas as 5 travas (.mcp.json) -> permitido!
    let ped_ps_a7 = PedidoInicioUpload {
        caminho_rel: Some(".mcp.json".to_owned()),
        permitir_execucao_automatica: true,
        ..ped_dot.clone()
    };
    assert!(
        iniciar_sessao_upload(
            &admin_n3,
            &ped_ps_a7,
            &volume_folgado,
            &cota_ok,
            None,
            10_000,
            &aditivas
        )
        .is_ok()
    );

    // Teto global (10% livres / < 85% ocupação) SEMPRE prevalece sobre cota individual de 4 GiB!
    let volume_apertado = EstadoVolumeUpload {
        capacidade_total_bytes: 50_000_000_000, // 50 GB
        usado_atual_bytes: 30_000_000_000,      // 20 GB livres -> 10% = 2 GB
        reservado_global_bytes: 1_000_000_000,  // 1 GB já reservado
        sessoes_globais_ativas: 1,
    };
    let cota_4gib = EstadoCotaPessoaUpload {
        sessoes_ativas: 1,
        reservado_bytes: 1_000_000_000,
        dois_paralelos_habilitados: true, // permitiria até 4 GiB para a pessoa
    };
    let ped_2gib = PedidoInicioUpload {
        pessoa: "ana".to_owned(),
        aparelho_id: Some("ap-1".to_owned()),
        destino: DestinoUpload::ArquivoArea,
        area_id: Some("trabalho".to_owned()),
        caminho_rel: Some("videos/demo.mp4".to_owned()),
        mime: "video/mp4".to_owned(),
        tamanho_bytes: 2_000_000_000, // soma global = 3 GB > 2 GB (10% dos 20 GB livres)
        politica_conflito: PoliticaConflitoUpload::Substituir,
        sha256_esperado: None,
        permitir_execucao_automatica: false,
    };
    let err_507 = iniciar_sessao_upload(
        &admin_n3,
        &ped_2gib,
        &volume_apertado,
        &cota_4gib,
        None,
        10_000,
        &aditivas,
    )
    .err()
    .ok_or("esperava 507 teto global")?;
    assert_eq!(err_507.status, 507);
    assert_eq!(err_507.codigo, "armazenamento.espaco_insuficiente");

    // Ciclo completo de upload com fatias, titular anti-oráculo 404, offset 409, hash 422 e auto fora_versoes
    let sha_ok = nucleo_arquivos_eventos::c5::sha256_hex(b"conteudo-video");
    let ped_ok = PedidoInicioUpload {
        pessoa: "ana".to_owned(),
        aparelho_id: Some("ap-1".to_owned()),
        destino: DestinoUpload::ArquivoArea,
        area_id: Some("trabalho".to_owned()),
        caminho_rel: Some("videos/demo.mp4".to_owned()),
        mime: "video/mp4".to_owned(),
        tamanho_bytes: 12_000_000, // 2 fatias
        politica_conflito: PoliticaConflitoUpload::Substituir,
        sha256_esperado: Some(sha_ok.clone()),
        permitir_execucao_automatica: false,
    };
    let mut sessao = iniciar_sessao_upload(
        &admin_n3,
        &ped_ok,
        &volume_folgado,
        &cota_ok,
        None,
        10_000,
        &aditivas,
    )?;
    assert_eq!(sessao.upload_id.len(), 32); // 128 bits hex

    // Outro titular ou outro aparelho -> 404 sem oráculo
    assert_eq!(
        aplicar_fatia_upload(
            &mut sessao,
            "outro",
            Some("ap-1"),
            CONTENT_TYPE_UPLOAD_FATIA,
            0,
            1024,
            10_010
        )
        .err()
        .ok_or("404 titular")?
        .status,
        404
    );
    assert_eq!(
        aplicar_fatia_upload(
            &mut sessao,
            "ana",
            Some("ap-2"),
            CONTENT_TYPE_UPLOAD_FATIA,
            0,
            1024,
            10_010
        )
        .err()
        .ok_or("404 aparelho")?
        .status,
        404
    );
    // Fatia > 8 MiB -> 413
    assert_eq!(
        aplicar_fatia_upload(
            &mut sessao,
            "ana",
            Some("ap-1"),
            CONTENT_TYPE_UPLOAD_FATIA,
            0,
            TETO_FATIA_UPLOAD_BYTES + 1,
            10_010,
        )
        .err()
        .ok_or("413 fatia")?
        .status,
        413
    );

    // Fatia 1 (8 MiB), offset errado (409), fatia 2 (resto)
    assert_eq!(
        aplicar_fatia_upload(
            &mut sessao,
            "ana",
            Some("ap-1"),
            CONTENT_TYPE_UPLOAD_FATIA,
            0,
            8_000_000,
            10_010
        )?,
        8_000_000
    );
    assert_eq!(
        aplicar_fatia_upload(
            &mut sessao,
            "ana",
            Some("ap-1"),
            CONTENT_TYPE_UPLOAD_FATIA,
            100,
            1_000,
            10_020
        )
        .err()
        .ok_or("409 offset")?
        .status,
        409
    );
    assert_eq!(
        aplicar_fatia_upload(
            &mut sessao,
            "ana",
            Some("ap-1"),
            CONTENT_TYPE_UPLOAD_FATIA,
            8_000_000,
            4_000_000,
            10_020
        )?,
        12_000_000
    );

    // Hash divergente -> 422
    assert_eq!(
        concluir_sessao_upload(
            &mut sessao,
            "ana",
            Some("ap-1"),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            true,
            10_030,
            &[],
        )
        .err()
        .ok_or("422 hash")?
        .status,
        422
    );

    // Conclusão correta: substitui + fora_versoes automático por extensão .mp4
    let res = concluir_sessao_upload(&mut sessao, "ana", Some("ap-1"), &sha_ok, true, 10_030, &[])?;
    assert_eq!(res.acao, AcaoConclusaoUpload::SubstituirExistente);
    assert!(res.fora_versoes_automatico);
    assert_eq!(sessao.estado, EstadoSessaoUpload::Concluida);

    // Expiração por ociosidade (30 min), teto 24 h e relógio fail-closed (recuo!)
    let mut s_exp = iniciar_sessao_upload(
        &admin_n3,
        &ped_ok,
        &volume_folgado,
        &cota_ok,
        None,
        20_000,
        &aditivas,
    )?;
    assert!(!sessao_upload_expirada(
        &s_exp,
        20_000 + TTL_OCIOSIDADE_UPLOAD_S - 1
    ));
    assert!(sessao_upload_expirada(
        &s_exp,
        20_000 + TTL_OCIOSIDADE_UPLOAD_S
    ));
    assert!(sessao_upload_expirada(
        &s_exp,
        20_000 + TTL_ABSOLUTO_UPLOAD_S
    ));
    assert!(sessao_upload_expirada(&s_exp, 19_999)); // recuo fail-closed
    cancelar_sessao_upload(&mut s_exp, "ana", Some("ap-1"))?;
    assert_eq!(s_exp.estado, EstadoSessaoUpload::Cancelada);

    Ok(())
}

// =========================================================================
// 5. Range 206, ETag forte, Magic Bytes, Streams e Auth Mídia (C5-12, C5-13)
// =========================================================================

#[test]
fn c5_12_c5_13_range_etag_magic_cabecalhos_streams_e_superficies() -> Res {
    // Range 206 intervalo único, 416 múltiplos / fora / 0 bytes, 200 sintaxe inválida
    assert_eq!(
        avaliar_range_http(Some("bytes=0-1"), 100),
        DecisaoRange::Parcial206 {
            inicio: 0,
            fim: 1,
            tamanho_total: 100
        }
    );
    assert_eq!(
        avaliar_range_http(Some("bytes=0-1"), 100).content_length(),
        Some(2)
    );
    assert_eq!(
        avaliar_range_http(Some("bytes=0-1"), 100)
            .content_range()
            .as_deref(),
        Some("bytes 0-1/100")
    );
    assert_eq!(
        avaliar_range_http(Some("bytes=90-"), 100),
        DecisaoRange::Parcial206 {
            inicio: 90,
            fim: 99,
            tamanho_total: 100
        }
    );
    assert_eq!(
        avaliar_range_http(Some("bytes=-10"), 100),
        DecisaoRange::Parcial206 {
            inicio: 90,
            fim: 99,
            tamanho_total: 100
        }
    );
    assert_eq!(
        avaliar_range_http(Some("bytes=0-1, 4-5"), 100),
        DecisaoRange::NaoSatisfativel416 { tamanho_total: 100 }
    );
    assert_eq!(
        avaliar_range_http(Some("bytes=100-110"), 100),
        DecisaoRange::NaoSatisfativel416 { tamanho_total: 100 }
    );
    assert_eq!(
        avaliar_range_http(Some("bytes=0-0"), 0),
        DecisaoRange::NaoSatisfativel416 { tamanho_total: 0 }
    );
    assert_eq!(
        avaliar_range_http(Some("bytes=invalido"), 100),
        DecisaoRange::Completo200 { tamanho_total: 100 }
    );
    assert_eq!(
        avaliar_range_http(Some("bytes=50-10"), 100),
        DecisaoRange::Completo200 { tamanho_total: 100 }
    );

    // ETag forte de fd, If-None-Match -> 304, If-Range forte
    let meta = MetadadosFdForte {
        dev: 17,
        ino: 999,
        size: 100,
        mtime_ns: 1_700_000_000_000,
        ctime_ns: 1_700_000_000_123,
    };
    let etag = calcular_etag_forte_fd(&meta);
    assert_eq!(etag, "\"17-999-100-1700000000000-1700000000123\"");
    assert!(eh_etag_forte(&etag));
    assert!(!eh_etag_forte(&format!("W/{etag}")));
    assert!(avaliar_if_none_match(Some(&etag), &etag));
    assert!(avaliar_if_range_etag(Some(&etag), &etag));
    assert!(!avaliar_if_range_etag(Some(&format!("W/{etag}")), &etag));

    assert_eq!(
        decidir_entrega_conteudo(Some(&etag), None, Some("bytes=0-1"), &etag, 100),
        DecisaoEntregaConteudo::NaoModificado304
    );
    assert_eq!(
        decidir_entrega_conteudo(None, Some("\"outro\""), Some("bytes=0-1"), &etag, 100),
        DecisaoEntregaConteudo::Entrega(DecisaoRange::Completo200 { tamanho_total: 100 })
    );

    // Magic bytes nos 512 B + cabeçalhos invariantes (zero Content-Encoding)
    assert_eq!(
        detectar_content_type_binario("foto.png", b"\x89PNG\r\n\x1a\nresto"),
        "image/png"
    );
    assert_eq!(
        detectar_content_type_binario("falso.png", b"<html><script>alert(1)</script></html>"),
        "application/octet-stream"
    );
    assert_eq!(
        detectar_content_type_binario("pagina.html", b"<!doctype html><html></html>"),
        "application/octet-stream"
    );
    assert_eq!(
        detectar_content_type_binario(
            "icone.svg",
            b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"
        ),
        "image/svg+xml"
    );
    assert_eq!(
        detectar_content_type_binario("som.ogg", b"OggS\x00\x02dados"),
        "audio/ogg"
    );

    let h = cabecalhos_entrega_binaria(
        "relatório 1.png",
        "image/png",
        &etag,
        DecisaoEntregaConteudo::Entrega(DecisaoRange::Parcial206 {
            inicio: 0,
            fim: 1,
            tamanho_total: 100,
        }),
    );
    assert_eq!(
        h.get("content-security-policy").map(String::as_str),
        Some(CSP_CONTEUDO)
    );
    assert_eq!(
        h.get("cross-origin-resource-policy").map(String::as_str),
        Some("same-origin")
    );
    assert_eq!(
        h.get("x-content-type-options").map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        h.get("referrer-policy").map(String::as_str),
        Some("no-referrer")
    );
    assert_eq!(h.get("cache-control").map(String::as_str), Some("no-store"));
    assert!(
        h.get("content-disposition")
            .is_some_and(|v| v.starts_with("attachment; filename*=UTF-8''"))
    );
    assert!(!h.contains_key("content-encoding"));

    // Controlador de streams (8/pessoa, 48 globais, revogação)
    let mut ctrl = ControladorStreamsMidia::novo(128);
    for _ in 0..8 {
        ctrl.adquirir_stream("ana", 1_000)?;
    }
    assert_eq!(
        ctrl.adquirir_stream("ana", 1_000)
            .err()
            .ok_or("429 9o stream")?
            .status,
        429
    );
    assert_eq!(ctrl.revogar_streams_pessoa("ana"), 8);
    assert_eq!(ctrl.ativos_global(), 0);

    // C5-13: recusa motor_sessao e __Secure-motor_midia (401); exige __Host-motor_web + PS-A5;
    // manipulador nativo aceita apenas GET/HEAD na lista fechada com Bearer+DPoP
    assert_eq!(
        validar_autenticacao_midia(
            &SuperficieAutenticacaoMidia::WebPwa {
                cookie_host_motor_web: true,
                cookie_motor_sessao: true,
                cookie_secure_motor_midia: false,
                fetch_site: FetchSite::SameOrigin,
                origem_permitida: true,
            },
            false,
            false,
        )
        .err()
        .ok_or("401 motor_sessao")?
        .status,
        401
    );
    assert_eq!(
        validar_autenticacao_midia(
            &SuperficieAutenticacaoMidia::WebPwa {
                cookie_host_motor_web: true,
                cookie_motor_sessao: false,
                cookie_secure_motor_midia: true,
                fetch_site: FetchSite::SameOrigin,
                origem_permitida: true,
            },
            false,
            false,
        )
        .err()
        .ok_or("401 midia legado")?
        .status,
        401
    );
    assert!(
        validar_autenticacao_midia(
            &SuperficieAutenticacaoMidia::ManipuladorNativo {
                bearer_valido: true,
                dpop_valido: true,
                metodo_http: "GET".to_owned(),
                rota: "/api/v1/areas/trabalho/arquivos/conteudo?caminho=a.png".to_owned(),
            },
            false,
            false,
        )
        .is_ok()
    );
    assert_eq!(
        validar_autenticacao_midia(
            &SuperficieAutenticacaoMidia::ManipuladorNativo {
                bearer_valido: true,
                dpop_valido: true,
                metodo_http: "POST".to_owned(),
                rota: "/api/v1/areas/trabalho/arquivos/conteudo".to_owned(),
            },
            false,
            false,
        )
        .err()
        .ok_or("403 metodo")?
        .status,
        403
    );

    // /api/v1/midias/{id} anti-IDOR 404 sem oráculo
    let ctx = ctx_membro_operador();
    assert_eq!(
        validar_acesso_midia_opaca(&ctx, "0123456789abcdef0123456789abcdef", false)
            .err()
            .ok_or("404 sem oraculo")?
            .status,
        404
    );
    assert_eq!(
        validar_acesso_midia_opaca(&ctx, "curto", true)
            .err()
            .ok_or("404 curto")?
            .status,
        404
    );
    assert!(validar_acesso_midia_opaca(&ctx, "0123456789abcdef0123456789abcdef", true).is_ok());

    Ok(())
}

// =========================================================================
// 6. Prévias seguras (Markdown, SVG, PDF, HTML estático/isolado, Office) e abrir_arquivo
// =========================================================================

#[test]
fn c5_14_markdown_svg_e_pdf_seguros() -> Res {
    let aditivas = RegrasCaminhoAditivas::default();
    let ctx = ctx_membro_operador();

    // Markdown: limites, links e zero imagem externa automática
    assert!(validar_limites_markdown_previa(1024, 500, 10).is_ok());
    assert_eq!(
        validar_limites_markdown_previa(3 * 1024 * 1024, 10, 1)
            .err()
            .ok_or("413")?
            .status,
        413
    );
    assert!(matches!(
        classificar_link_markdown("https://exemplo.com/doc", &aditivas),
        DestinoLinkMarkdown::ExternoSeguro { .. }
    ));
    assert_eq!(
        classificar_link_markdown("javascript:alert(1)", &aditivas),
        DestinoLinkMarkdown::Bloqueado
    );
    assert_eq!(
        classificar_link_markdown(".secrets/a.txt", &aditivas),
        DestinoLinkMarkdown::Bloqueado
    );
    assert_eq!(
        classificar_imagem_markdown("https://tracker.exemplo/px.png", &aditivas),
        DestinoImagemMarkdown::ExternaVirarLink {
            url: "https://tracker.exemplo/px.png".to_owned()
        }
    );
    assert_eq!(
        classificar_imagem_markdown("imgs/logo.png", &aditivas),
        DestinoImagemMarkdown::InternaArea {
            caminho: "imgs/logo.png".to_owned()
        }
    );

    // SVG somente em <img>
    assert!(validar_contexto_exibicao_svg(ContextoExibicaoSvg::TagImg).is_ok());
    assert!(validar_contexto_exibicao_svg(ContextoExibicaoSvg::Iframe).is_err());

    // PDF: assinatura, limites, escala, 16 MP, slots, cache LRU 256 MiB com checagem prévia C5-04/07
    assert!(assinatura_pdf_valida(b"%PDF-1.7\n..."));
    assert!(!assinatura_pdf_valida(b"<html>nao pdf</html>"));
    assert!(validar_meta_pdf(b"%PDF-1.7", 1_000, 10).is_ok());
    assert_eq!(
        validar_meta_pdf(b"%PDF-1.7", LIMITE_PDF_BYTES + 1, 10)
            .err()
            .ok_or("413")?
            .status,
        413
    );
    assert_eq!(
        validar_meta_pdf(b"%PDF-1.7", 1_000, 2_001)
            .err()
            .ok_or("422")?
            .status,
        422
    );
    assert_eq!(EscalaPdf::parsear("1.5")?, EscalaPdf::X1_5);
    assert!(EscalaPdf::parsear("3").is_err());
    assert!(validar_pagina_pdf(1, 10, 4000, 4000).is_ok());
    assert!(validar_pagina_pdf(1, 10, 5000, 4000).is_err()); // 20 MP > 16 MP

    let h_pdf = cabecalhos_pdf_original("contrato.pdf");
    assert_eq!(
        h_pdf.get("content-type").map(String::as_str),
        Some("application/pdf")
    );
    assert!(
        h_pdf
            .get("content-disposition")
            .is_some_and(|v| v.starts_with("inline; filename*=UTF-8''"))
    );
    assert_eq!(
        h_pdf.get("content-security-policy").map(String::as_str),
        Some(CSP_CONTEUDO)
    );
    let sb_pdf = especificacao_sandbox_pdf();
    assert!(sb_pdf.bloquear_rede_tcp && sb_pdf.bloquear_execve && sb_pdf.landlock_linux);

    let mut pdf_ctrl = ControladorRenderPdf::novo();
    pdf_ctrl.adquirir_slot("ana")?;
    assert_eq!(
        pdf_ctrl
            .adquirir_slot("ana")
            .err()
            .ok_or("1/pessoa")?
            .status,
        429
    );
    pdf_ctrl.adquirir_slot("bob")?;
    assert_eq!(
        pdf_ctrl
            .adquirir_slot("cris")
            .err()
            .ok_or("2 global")?
            .status,
        429
    );
    pdf_ctrl.liberar_slot("ana");
    pdf_ctrl.liberar_slot("bob");

    pdf_ctrl.gravar_cache("\"etag-1\"", 1, EscalaPdf::X1, vec![1, 2, 3], 1_000);
    // Consulta a caminho trancado falha com 403 ANTES de devolver do cache!
    assert_eq!(
        pdf_ctrl
            .consultar_cache(
                &ctx,
                "trabalho",
                ".secrets/doc.pdf",
                "\"etag-1\"",
                1,
                EscalaPdf::X1,
                1_001,
                &aditivas
            )
            .err()
            .ok_or("403 trancado")?
            .status,
        403
    );
    assert_eq!(
        pdf_ctrl.consultar_cache(
            &ctx,
            "trabalho",
            "docs/a.pdf",
            "\"etag-1\"",
            1,
            EscalaPdf::X1,
            1_001,
            &aditivas
        )?,
        Some(vec![1, 2, 3])
    );

    Ok(())
}

#[test]
fn c5_15_html_estatico_e_isolado_hmac_confinamento_e_tabela_cm21() -> Res {
    let aditivas = RegrasCaminhoAditivas::default();
    let ctx = ctx_membro_operador();

    // Prévia HTML estática (/previa)
    let h_est = validar_previa_html_estatica(&ctx, "trabalho", "demo/index.html", 1024, &aditivas)?;
    assert_eq!(
        h_est.get("content-security-policy").map(String::as_str),
        Some(CSP_PREVIA)
    );
    assert!(!CSP_PREVIA.contains("allow-scripts"));
    assert!(!CSP_PREVIA.contains("allow-same-origin"));
    assert_eq!(
        validar_previa_html_estatica(
            &ctx,
            "trabalho",
            "demo/index.html",
            LIMITE_PREVIA_HTML_BYTES + 1,
            &aditivas
        )
        .err()
        .ok_or("413")?
        .status,
        413
    );

    // Prévia HTML isolada: HMAC-SHA256 -> pv + 26 base32 minúsculos, distinto por pessoa/área/pasta
    let segredo = [0x42u8; 32];
    assert!(derivar_rotulo_previa_isolada(&[1u8; 16], "ana", "trabalho", "demo").is_err());
    let r1 = derivar_rotulo_previa_isolada(&segredo, "ana", "trabalho", "demo")?;
    let r2 = derivar_rotulo_previa_isolada(&segredo, "ana", "trabalho", "outra")?;
    let r3 = derivar_rotulo_previa_isolada(&segredo, "bob", "trabalho", "demo")?;
    assert!(r1.starts_with("pv"));
    assert_eq!(r1.len(), 28);
    assert_ne!(r1, r2);
    assert_ne!(r1, r3);

    // Colisão de rótulo -> 409
    let mut ocupados = BTreeSet::new();
    ocupados.insert(r1.clone());
    assert_eq!(
        emitir_passe_previa_isolada(
            &ctx,
            &segredo,
            Some("publicados-isolados.exemplo"),
            "ana",
            "trabalho",
            "demo/index.html",
            &ocupados,
            10_000,
            &aditivas,
        )
        .err()
        .ok_or("409 colisao")?
        .status,
        409
    );

    // Emissão válida + TTL 12 h / ociosidade 10 min / recuo fail-closed
    let passe = emitir_passe_previa_isolada(
        &ctx,
        &segredo,
        Some("publicados-isolados.exemplo"),
        "ana",
        "trabalho",
        "demo/index.html",
        &BTreeSet::new(),
        10_000,
        &aditivas,
    )?;
    assert_eq!(passe.rotulo, r1);
    assert!(passe.nome_cookie_host.starts_with("__Host-previa_"));
    assert!(passe_previa_isolada_ativo(
        &passe,
        10_000 + PREVIA_ISOLADA_OCIOSIDADE_S - 1
    ));
    assert!(!passe_previa_isolada_ativo(
        &passe,
        10_000 + PREVIA_ISOLADA_OCIOSIDADE_S
    ));
    assert!(!passe_previa_isolada_ativo(
        &passe,
        10_000 + PREVIA_ISOLADA_TTL_MAX_S
    ));
    assert!(!passe_previa_isolada_ativo(&passe, 9_999));

    // Confinamento estrito à pasta + descendentes; escape e C5-07 devolvem 404 sem oráculo
    assert_eq!(
        resolver_caminho_previa_isolada("demo", "assets/app.js", &aditivas)?,
        "demo/assets/app.js"
    );
    for bloqueado in [
        "../irma/x.html",
        "%2e%2e/irma/x.html",
        "%252e%252e/irma/x.html",
        "..\\irma\\x.html",
        "/etc/passwd",
        "/_nucleo/ponte/ping",
        "_nucleo/ponte/ping",
        ".git/config",
        ".env",
        ".secrets/chave.txt",
    ] {
        let e = resolver_caminho_previa_isolada("demo", bloqueado, &aditivas)
            .err()
            .ok_or_else(|| format!("esperava 404 em '{bloqueado}'"))?;
        assert_eq!(e.status, 404, "{bloqueado}");
    }

    // Estado opt-in (<= 1 MiB, OPTIONS cross-origin -> 403, sem CORS) e tabela CM-21 completa
    assert_eq!(
        validar_acesso_estado_previa_isolada(true, "OPTIONS", true, FetchSite::CrossSite, true, 0)
            .err()
            .ok_or("403 OPTIONS cross-origin")?
            .status,
        403
    );
    assert_eq!(
        validar_acesso_estado_previa_isolada(true, "PUT", false, FetchSite::SameOrigin, false, 10)
            .err()
            .ok_or("401 sem cookie")?
            .status,
        401
    );
    assert_eq!(
        validar_acesso_estado_previa_isolada(
            true,
            "PUT",
            true,
            FetchSite::SameOrigin,
            false,
            PREVIA_ISOLADA_ESTADO_MAX_BYTES + 1,
        )
        .err()
        .ok_or("413 estado")?
        .status,
        413
    );
    let h_estado =
        validar_acesso_estado_previa_isolada(true, "PUT", true, FetchSite::SameOrigin, false, 128)?;
    assert!(!h_estado.keys().any(|k| k.starts_with("access-control-")));

    let h_lanc = cabecalhos_lancador_previa_isolada(&r1, "publicados-isolados.exemplo")?;
    assert!(
        h_lanc
            .get("content-security-policy")
            .is_some_and(|v| v.contains(&format!(
                "form-action https://{r1}.publicados-isolados.exemplo"
            )))
    );
    assert_eq!(
        h_lanc.get("referrer-policy").map(String::as_str),
        Some("strict-origin")
    );

    let h_troca = cabecalhos_troca_entrar_previa_isolada();
    assert_eq!(
        h_troca.get("content-security-policy").map(String::as_str),
        Some("default-src 'none'; frame-ancestors 'none'")
    );
    let h_est_iso = cabecalhos_estado_previa_isolada();
    assert_eq!(
        h_est_iso.get("cache-control").map(String::as_str),
        Some("no-store")
    );

    let h_doc = cabecalhos_documento_previa_isolada();
    assert_eq!(
        h_doc.get("content-security-policy").map(String::as_str),
        Some(CSP_PREVIA_ISOLADA)
    );
    assert_eq!(
        h_doc.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    assert_eq!(
        h_doc.get("cross-origin-opener-policy").map(String::as_str),
        Some("same-origin")
    );
    assert_eq!(
        h_doc
            .get("cross-origin-resource-policy")
            .map(String::as_str),
        Some("same-origin")
    );

    Ok(())
}

#[test]
fn c5_16_c5_17_office_csv_e_abrir_arquivo_efemero() -> Res {
    let aditivas = RegrasCaminhoAditivas::default();
    let ctx = ctx_membro_operador();

    // CSV: células literais (fórmulas neutralizadas), teto 4 MiB, 256 cols
    let csv = b"col1,col2,col3\n=CMD|' /C calc'!A0,+1+1,@SUM(A1)\n";
    let pag = parsear_csv_tsv_paginado(csv, false, 1)?;
    assert!(pag.celulas_sempre_literais);
    assert_eq!(pag.linhas[1][0], "=CMD|' /C calc'!A0");
    assert!(celula_possui_prefixo_formula(&pag.linhas[1][0]));
    assert!(celula_possui_prefixo_formula(&pag.linhas[1][1]));
    assert!(celula_possui_prefixo_formula(&pag.linhas[1][2]));
    let csv_grande = vec![b'a'; LIMITE_CSV_BYTES + 1];
    assert_eq!(
        parsear_csv_tsv_paginado(&csv_grande, false, 1)
            .err()
            .ok_or("413 csv")?
            .status,
        413
    );

    // Office: <= 30 MiB, 501 sem conversor, 1 ativa + fila 8 (429), zero rede, cache LRU 1 GiB / 30 d
    assert_eq!(
        validar_pedido_office("doc.docx", 1_000, true)?,
        TipoSaidaOffice::PdfRasterizado
    );
    assert_eq!(
        validar_pedido_office("plan.xlsx", 1_000, true)?,
        TipoSaidaOffice::PlanilhaJsonLiteral
    );
    assert_eq!(
        validar_pedido_office("doc.docx", LIMITE_OFFICE_BYTES + 1, true)
            .err()
            .ok_or("413 office")?
            .status,
        413
    );
    assert_eq!(
        validar_pedido_office("doc.docx", 1_000, false)
            .err()
            .ok_or("501 sem conversor")?
            .status,
        501
    );
    let sb_off = especificacao_sandbox_office();
    assert!(
        sb_off.network_none
            && sb_off.ip_address_deny_any
            && sb_off.macros_desabilitadas
            && sb_off.xxe_e_links_externos_bloqueados
    );

    let mut off = ControladorConversaoOffice::novo();
    assert!(off.solicitar_conversao()?); // ativa
    for _ in 0..8 {
        assert!(!off.solicitar_conversao()?); // fila 1..8
    }
    assert_eq!(
        off.solicitar_conversao().err().ok_or("429 fila")?.status,
        429
    );
    off.concluir_conversao();
    assert!(!off.solicitar_conversao()?);

    off.gravar_cache(
        "\"e1\"",
        TipoSaidaOffice::PlanilhaJsonLiteral,
        vec![9, 8],
        10_000,
    );
    assert_eq!(
        off.consultar_cache(
            &ctx,
            "trabalho",
            "plan.xlsx",
            "\"e1\"",
            TipoSaidaOffice::PlanilhaJsonLiteral,
            10_005,
            &aditivas
        )?,
        Some(vec![9, 8])
    );
    // Recuo de relógio no cache 30 d -> fail-closed (miss)
    assert!(
        off.consultar_cache(
            &ctx,
            "trabalho",
            "plan.xlsx",
            "\"e1\"",
            TipoSaidaOffice::PlanilhaJsonLiteral,
            9_000,
            &aditivas
        )?
        .is_none()
    );

    // abrir_arquivo (C5-17): S-22, C5-05..07, linha 1..=1_000_000, sem id:, nunca replay, 10/min
    let mut abr = ControladorAbrirArquivo::novo(64);
    let ped_base = PedidoAbrirArquivo {
        area_sessao: "trabalho".to_owned(),
        area_alvo: "trabalho".to_owned(),
        no_id: "no-1".to_owned(),
        sessao_id: "ses-1".to_owned(),
        dono_sessao: "ana".to_owned(),
        caminho_bruto: "src/main.rs".to_owned(),
        linha: Some(42),
        tipo: TipoAlvoAbrirArquivo::Arquivo,
        eh_symlink: false,
    };

    // Bloqueios de segurança: linha=0, symlink, .secrets, /pdf/original, outra área
    let mut p_lin0 = ped_base.clone();
    p_lin0.linha = Some(0);
    assert_eq!(
        abr.preparar_evento(&ctx, &p_lin0, 1_000, &aditivas)
            .err()
            .ok_or("400 linha")?
            .status,
        400
    );

    let mut p_sec = ped_base.clone();
    p_sec.caminho_bruto = ".secrets/a".to_owned();
    assert_eq!(
        abr.preparar_evento(&ctx, &p_sec, 1_000, &aditivas)
            .err()
            .ok_or("403 sec")?
            .status,
        403
    );

    let mut p_pdf_orig = ped_base.clone();
    p_pdf_orig.caminho_bruto = "/api/v1/areas/trabalho/arquivos/pdf/original".to_owned();
    assert_eq!(
        abr.preparar_evento(&ctx, &p_pdf_orig, 1_000, &aditivas)
            .err()
            .ok_or("403 pdf orig")?
            .status,
        403
    );

    let mut p_outra = ped_base.clone();
    p_outra.area_alvo = "outra".to_owned();
    assert_eq!(
        abr.preparar_evento(&ctx, &p_outra, 1_000, &aditivas)
            .err()
            .ok_or("403 area")?
            .status,
        403
    );

    // 10 eventos permitidos na janela de 60 s; 11º -> 429
    for i in 0..10 {
        let ev = abr.preparar_evento(&ctx, &ped_base, 1_000 + i, &aditivas)?;
        assert_eq!(ev.nome_evento_sse, "tela.abrir_arquivo");
        assert!(!ev.incluir_id_cursor);
        assert!(!ev.persistir_em_replay);
        assert_eq!(ev.destinatario_exclusivo, "ana");
    }
    assert_eq!(
        abr.preparar_evento(&ctx, &ped_base, 1_010, &aditivas)
            .err()
            .ok_or("429 11o")?
            .status,
        429
    );
    // Recuo de relógio mantém 429 com retry_after_s <= 60
    let e_recuo = abr
        .preparar_evento(&ctx, &ped_base, 500, &aditivas)
        .err()
        .ok_or("429 recuo")?;
    assert_eq!(e_recuo.status, 429);

    Ok(())
}

// =========================================================================
// 7. Terminal Persistente (C5-25..C5-29, TC5-10, TC5-26, TC5-27)
// =========================================================================

#[test]
fn c5_25_a_c5_29_terminal_acesso_ring_tetos_encerramento_env_e_ws() -> Res {
    let aditivas = RegrasCaminhoAditivas::default();

    // Acesso fechado: terminal_habilitado=false, so_apps, servico, somente_leitura, arquivada,
    // não-dono inclusive admin, S-22 inclusive admin, 2FA ausente -> todos 403
    let mut ctx_desab = ctx_terminal_valido("ana");
    ctx_desab.terminal_habilitado = false;
    assert_eq!(
        validar_acesso_terminal(&ctx_desab, "trabalho", AcaoTerminal::AbrirSessao)
            .err()
            .ok_or("403 desab")?
            .codigo,
        "terminal.desabilitado_politica"
    );

    let mut ctx_admin_alheio = ctx_terminal_valido("admin");
    ctx_admin_alheio.auth = ContextoAutorizacaoC5::admin_valido(true);
    ctx_admin_alheio.dono_sessao = Some("ana".to_owned());
    assert_eq!(
        validar_acesso_terminal(&ctx_admin_alheio, "trabalho", AcaoTerminal::EnviarEntrada)
            .err()
            .ok_or("403 dono")?
            .codigo,
        "terminal.sessao_alheia"
    );

    let mut ctx_admin_no = ctx_terminal_valido("admin");
    ctx_admin_no.auth = ContextoAutorizacaoC5::admin_valido(true);
    ctx_admin_no.auth.autorizado_no_s22 = false;
    assert_eq!(
        validar_acesso_terminal(&ctx_admin_no, "trabalho", AcaoTerminal::AbrirSessao)
            .err()
            .ok_or("403 S-22")?
            .status,
        403
    );

    let mut ctx_sem_2fa = ctx_terminal_valido("ana");
    ctx_sem_2fa.dois_fatores_ativo_conta = false;
    assert_eq!(
        validar_acesso_terminal(&ctx_sem_2fa, "trabalho", AcaoTerminal::AbrirSessao)
            .err()
            .ok_or("403 2FA")?
            .codigo,
        "terminal.requer_2fa"
    );

    // Dimensões, tamanho de entrada, cwd
    assert!(validar_dimensoes_terminal(80, 24).is_ok());
    assert!(validar_dimensoes_terminal(19, 24).is_err());
    assert!(validar_dimensoes_terminal(501, 24).is_err());
    assert!(validar_dimensoes_terminal(80, 4).is_err());
    assert!(validar_dimensoes_terminal(80, 201).is_err());
    let entrada_max = vec![b'x'; TERMINAL_ENTRADA_MAX_BYTES];
    let entrada_acima = vec![b'x'; TERMINAL_ENTRADA_MAX_BYTES + 1];
    assert!(validar_tamanho_entrada_terminal(&entrada_max).is_ok());
    assert_eq!(
        validar_tamanho_entrada_terminal(&entrada_acima)
            .err()
            .ok_or("413")?
            .status,
        413
    );
    assert!(
        validar_cwd_terminal(
            Some("sub"),
            "/srv/areas/a",
            &["/srv/areas".to_owned()],
            &aditivas
        )
        .is_ok()
    );
    assert!(validar_cwd_terminal(Some(".secrets"), "/srv/areas/a", &[], &aditivas).is_err());
    assert!(
        validar_cwd_terminal(
            Some("sub"),
            "/srv/outro",
            &["/srv/areas".to_owned()],
            &aditivas
        )
        .is_err()
    );

    // RingBufferTerminal O(1): 512 KiB E 5.000 linhas + Truncado na reconexão
    let mut ring = RingBufferTerminal::novo();
    let s1 = ring.gravar(b"linha 1\n");
    let s2 = ring.gravar(b"linha 2\n");
    assert_eq!(s1, 1);
    assert_eq!(s2, 2);
    assert_eq!(ring.linhas_logicas(), 2);
    assert!(matches!(
        ring.ler_apos_last_event_id(1),
        LeituraRingTerminal::Delta { ref blocos } if blocos.len() == 1 && blocos[0].seq == 2
    ));

    // Rajada de 6.000 linhas: mantém <= 5.000 linhas e <= 512 KiB, emitindo Truncado para seq antiga
    for i in 0..6_000 {
        ring.gravar(format!("out-{i}\n").as_bytes());
    }
    assert!(ring.total_bytes() <= TERMINAL_RING_MAX_BYTES);
    assert!(ring.linhas_logicas() <= TERMINAL_RING_MAX_LINHAS);
    assert!(matches!(
        ring.ler_desde_seq(1),
        LeituraRingTerminal::Truncado { seq_inicio, .. } if seq_inicio > 1
    ));

    // Rajada única de 2 MiB: nunca ultrapassa 512 KiB
    let rajada = vec![b'A'; 2 * 1024 * 1024];
    ring.gravar(&rajada);
    assert!(ring.total_bytes() <= TERMINAL_RING_MAX_BYTES);
    assert!(ring.linhas_logicas() <= TERMINAL_RING_MAX_LINHAS);

    // GerenciadorSessoesTerminal: tetos 8/pessoa, 16/área, 32/nó + ociosidade 30 min / 12 h + revogação
    let pol = PoliticaTerminalNo {
        terminal_habilitado: true,
        ..PoliticaTerminalNo::default()
    };
    let mut mgr = GerenciadorSessoesTerminal::novo(pol, 128);
    let ctx_ana = ctx_terminal_valido("ana");
    let mut ids_ana = Vec::new();
    for _ in 0..8 {
        let aud = mgr.abrir_sessao(
            &ctx_ana,
            "trabalho",
            "no-1",
            "/srv/areas/trabalho",
            None,
            80,
            24,
            10_000,
            &aditivas,
        )?;
        ids_ana.push(aud.sessao_term_id);
    }
    // 9ª sessão da mesma pessoa -> 429 terminal.limite_sessoes
    assert_eq!(
        mgr.abrir_sessao(
            &ctx_ana,
            "trabalho",
            "no-1",
            "/srv/areas/trabalho",
            None,
            80,
            24,
            10_001,
            &aditivas
        )
        .err()
        .ok_or("429 9a sessao")?
        .codigo,
        "terminal.limite_sessoes"
    );

    // Mais 8 sessões de "bob" na mesma área -> 16/área atingido; 17ª de "cris" -> 429
    let ctx_bob = ctx_terminal_valido("bob");
    for _ in 0..8 {
        mgr.abrir_sessao(
            &ctx_bob,
            "trabalho",
            "no-1",
            "/srv/areas/trabalho",
            None,
            80,
            24,
            10_002,
            &aditivas,
        )?;
    }
    let ctx_cris = ctx_terminal_valido("cris");
    assert_eq!(
        mgr.abrir_sessao(
            &ctx_cris,
            "trabalho",
            "no-1",
            "/srv/areas/trabalho",
            None,
            80,
            24,
            10_003,
            &aditivas
        )
        .err()
        .ok_or("429 17a area")?
        .codigo,
        "terminal.limite_sessoes"
    );

    // Ociosidade 30 min sem cliente e vida máxima 12 h
    mgr.atualizar_clientes_conectados(&ids_ana[0], true, 10_005); // 1ª sessão tem cliente conectado
    let exp_30m = mgr.colher_expiradas(10_000 + TERMINAL_OCIOSIDADE_SEM_CLIENTE_S + 10);
    assert_eq!(exp_30m.len(), 15);
    assert!(
        exp_30m
            .iter()
            .all(|(_, m)| *m == MotivoEncerramentoTerminal::Ociosidade)
    );
    assert_eq!(mgr.total_sessoes_ativas(), 1); // só a com cliente sobreviveu
    let exp_12h = mgr.colher_expiradas(10_000 + TERMINAL_VIDA_MAXIMA_S);
    assert_eq!(exp_12h.len(), 1);
    assert_eq!(exp_12h[0].1, MotivoEncerramentoTerminal::LimiteVidaAbsoluta);

    // Máquina de estados de encerramento (C5-28): SIGHUP (2s) -> SIGTERM (3s) -> SIGKILL -> waitpid
    let (e1, a1) = avancar_encerramento_pty(
        PlataformaPty::LinuxPosix,
        EtapaEncerramentoPty::Inicio,
        true,
        0,
    );
    assert_eq!(
        a1,
        AcaoEncerramentoPty::EnviarSighupGrupo {
            aguardar_ms: TERMINAL_SIGHUP_ESPERA_MS
        }
    );
    let (e2, a2) = avancar_encerramento_pty(
        PlataformaPty::LinuxPosix,
        e1,
        true,
        TERMINAL_SIGHUP_ESPERA_MS,
    );
    assert_eq!(
        a2,
        AcaoEncerramentoPty::EnviarSigtermGrupo {
            aguardar_ms: TERMINAL_SIGTERM_ESPERA_MS
        }
    );
    let (e3, a3) = avancar_encerramento_pty(
        PlataformaPty::LinuxPosix,
        e2,
        true,
        TERMINAL_SIGTERM_ESPERA_MS,
    );
    assert_eq!(a3, AcaoEncerramentoPty::EnviarSigkillGrupo);
    let (e4, a4) = avancar_encerramento_pty(PlataformaPty::LinuxPosix, e3, false, 0);
    assert_eq!(e4, EtapaEncerramentoPty::ColhidoEFechado);
    assert_eq!(a4, AcaoEncerramentoPty::ExecutarWaitpidEFecharFds);

    let (_, a_win) = avancar_encerramento_pty(
        PlataformaPty::WindowsConPty,
        EtapaEncerramentoPty::Inicio,
        true,
        0,
    );
    assert_eq!(a_win, AcaoEncerramentoPty::TerminarJobObjectWindows);
    assert!(calcular_oom_score_adj_pty(0) > 0);
    assert!(calcular_oom_score_adj_pty(400) > 400);

    // Construtor de env por lista branca (C5-29.1/.2, EP10-12): perfil pessoal pronto incluído; time NUNCA!
    let env = construir_env_terminal(&EntradaEnvTerminal {
        home: "/home/ana".to_owned(),
        user: "ana".to_owned(),
        logname: "ana".to_owned(),
        shell: "/bin/bash".to_owned(),
        lang: "pt_BR.UTF-8".to_owned(),
        lc_all: "pt_BR.UTF-8".to_owned(),
        tz: "America/Sao_Paulo".to_owned(),
        path: "/home/ana/.local/bin:/usr/bin:/bin".to_owned(),
        area_id: "trabalho".to_owned(),
        perfis_agentes: vec![
            PerfilAgenteTerminal {
                provedor: "claude".to_owned(),
                escopo_conta: EscopoContaAgenteTerminal::Pessoal,
                conta_padrao: true,
                pronta: true,
                pasta_config_variavel: "CLAUDE_CONFIG_DIR".to_owned(),
                pasta_config_caminho: "/home/ana/.config/nucleo/perfis/claude-pessoal".to_owned(),
            },
            PerfilAgenteTerminal {
                provedor: "codex".to_owned(),
                escopo_conta: EscopoContaAgenteTerminal::Time,
                conta_padrao: true,
                pronta: true,
                pasta_config_variavel: "CODEX_HOME".to_owned(),
                pasta_config_caminho: "/var/lib/nucleo/perfis/codex-time".to_owned(),
            },
        ],
    })?;
    assert_eq!(env.get("TERM").map(String::as_str), Some("xterm-256color"));
    assert_eq!(env.get("COLORTERM").map(String::as_str), Some("truecolor"));
    assert_eq!(env.get("NUCLEO_TERMINAL").map(String::as_str), Some("1"));
    assert_eq!(env.get("NUCLEO_AREA").map(String::as_str), Some("trabalho"));
    assert_eq!(
        env.get("CLAUDE_CONFIG_DIR").map(String::as_str),
        Some("/home/ana/.config/nucleo/perfis/claude-pessoal")
    );
    assert!(!env.contains_key("CODEX_HOME")); // conta do time NUNCA entra!

    // WebSocket: Origin exato, nativo Bearer+DPoP sem Origin, proíbe credencial na query
    let permitidas = vec!["https://nucleo.exemplo".to_owned()];
    assert!(
        validar_upgrade_ws_terminal(Some("https://nucleo.exemplo"), &permitidas, false, &[])
            .is_ok()
    );
    assert!(validar_upgrade_ws_terminal(None, &permitidas, true, &[]).is_ok());
    assert_eq!(
        validar_upgrade_ws_terminal(Some("https://invasor.exemplo"), &permitidas, false, &[])
            .err()
            .ok_or("403 origin")?
            .status,
        403
    );
    assert_eq!(
        validar_upgrade_ws_terminal(
            Some("https://nucleo.exemplo"),
            &permitidas,
            false,
            &[("token".to_owned(), "segredo".to_owned())],
        )
        .err()
        .ok_or("401 query token")?
        .status,
        401
    );

    Ok(())
}

// =========================================================================
// 8. Ditado Local & Glossário (C5-35..C5-38, TC5-13, TC5-30)
// =========================================================================

#[test]
fn c5_35_a_c5_38_ditado_ssrf_magic_local_glossario_e_config() -> Res {
    // Seleção de motor + guarda SSRF R12
    assert_eq!(
        selecionar_motor_ditado(ModoDitado::Auto, false, None, true)?,
        MotorDitadoEfetivo::Local
    );
    assert_eq!(
        selecionar_motor_ditado(
            ModoDitado::Auto,
            true,
            Some("https://api.openai.com/v1/audio/transcriptions"),
            true,
        )?,
        MotorDitadoEfetivo::Externo
    );
    for ssrf in [
        "https://127.0.0.1/transcribe",
        "https://169.254.169.254/latest",
        "http://api.openai.com/v1",
        "https://user:pass@api.openai.com/v1",
        "https://intranet/v1",
    ] {
        assert!(
            selecionar_motor_ditado(ModoDitado::Externo, true, Some(ssrf), true).is_err(),
            "SSRF deveria bloquear '{ssrf}'"
        );
    }

    // Validação dupla MIME + magic bytes (415 em divergência ou falsificação)
    assert_eq!(
        validar_formato_audio_ditado("audio/mp4", b"\x00\x00\x00\x18ftypM4A ")?,
        FormatoAudioDitado::Mp4M4a
    );
    assert_eq!(
        validar_formato_audio_ditado("audio/webm; codecs=opus", &[0x1A, 0x45, 0xDF, 0xA3, 0x01])?,
        FormatoAudioDitado::Webm
    );
    assert_eq!(
        validar_formato_audio_ditado("audio/ogg", b"OggS\x00\x02")?,
        FormatoAudioDitado::Ogg
    );
    assert_eq!(
        validar_formato_audio_ditado("audio/x-wav", b"RIFF\x24\x00\x00\x00WAVEfmt ")?,
        FormatoAudioDitado::Wav
    );
    assert_eq!(
        validar_formato_audio_ditado("audio/mpeg", b"ID3\x04\x00")?,
        FormatoAudioDitado::Mpeg
    );
    assert_eq!(
        validar_formato_audio_ditado("audio/aac", b"ADIF\x00\x01")?,
        FormatoAudioDitado::Aac
    );
    // Texto/HTML renomeado para .m4a ou MIME divergente -> 415 ditado.formato_invalido
    assert_eq!(
        validar_formato_audio_ditado("audio/mp4", b"<html><script>x</script></html>")
            .err()
            .ok_or("415 falsificado")?
            .codigo,
        "ditado.formato_invalido"
    );
    assert_eq!(
        validar_formato_audio_ditado("audio/ogg", b"RIFF\x24\x00\x00\x00WAVEfmt ")
            .err()
            .ok_or("415 divergente")?
            .status,
        415
    );

    // Limites, anti-IDOR, idioma e descarte imediato
    assert!(validar_limites_audio_ditado(1_024, DITADO_DURACAO_MIN_MS).is_ok());
    assert!(validar_limites_audio_ditado(DITADO_TAMANHO_MAX_BYTES, DITADO_DURACAO_MAX_MS).is_ok());
    assert!(validar_limites_audio_ditado(1_024, 499).is_err());
    assert!(validar_limites_audio_ditado(1_024, DITADO_DURACAO_MAX_MS + 1).is_err());
    assert_eq!(
        validar_limites_audio_ditado(DITADO_TAMANHO_MAX_BYTES + 1, 1_000)
            .err()
            .ok_or("413 audio")?
            .status,
        413
    );

    let ctx_membro = ctx_membro_operador();
    assert!(validar_titular_ditado(&ctx_membro, "ana", "ana").is_ok());
    assert_eq!(
        validar_titular_ditado(&ctx_membro, "ana", "bob")
            .err()
            .ok_or("403 anti-IDOR")?
            .status,
        403
    );
    assert!(deve_reprocessar_idioma_local("pt-BR", Some("en")));
    assert!(!deve_reprocessar_idioma_local("pt-BR", Some("pt")));
    let desc = politica_descarte_audio(DesfechoTranscricao::Timeout);
    assert!(
        desc.apagar_temporario_imediatamente
            && !desc.incluir_em_backup
            && !desc.persistir_em_conteudo
    );

    // Motor local: aquecer cooldown 30 s, ocioso 10 min, 1 ativa + fila 4 / 60 s, 3/titular, segmentação 60 s / 1 s
    let mut local = ControladorMotorDitadoLocal::novo(10, 64);
    assert_eq!(
        local.aquecer(&ctx_membro, "ana", 1_000)?,
        EstadoAquecimentoLocal::Aquecendo
    );
    assert_eq!(
        local
            .aquecer(&ctx_membro, "ana", 1_000 + DITADO_AQUECER_COOLDOWN_S - 1)
            .err()
            .ok_or("429 cooldown")?
            .codigo,
        "ditado.aquecer_cooldown"
    );
    local.marcar_modelo_pronto(1_005);
    assert_eq!(
        local.aquecer(&ctx_membro, "ana", 1_000 + DITADO_AQUECER_COOLDOWN_S)?,
        EstadoAquecimentoLocal::Pronto
    );
    // Ocioso após 10 min (600 s) -> descarrega (0 MiB)
    assert!(local.avaliar_desligamento_ocioso(1_030 + 600));
    assert!(!local.modelo_carregado());

    // Concorrência: 1 ativa + 4 na fila (respeitando 3/titular); 6º pedido -> 429 ditado.ocupado
    assert_eq!(
        local.admitir_pedido(&ctx_membro, "p1", "ana", 2_000)?,
        AdmissaoDitadoLocal::IniciarAgora
    );
    assert_eq!(
        local.admitir_pedido(&ctx_membro, "p2", "ana", 2_001)?,
        AdmissaoDitadoLocal::Enfileirado { posicao: 1 }
    );
    assert_eq!(
        local.admitir_pedido(&ctx_membro, "p3", "ana", 2_002)?,
        AdmissaoDitadoLocal::Enfileirado { posicao: 2 }
    );
    // 4º da mesma titular -> 429 limite_titular
    assert_eq!(
        local
            .admitir_pedido(&ctx_membro, "p4", "ana", 2_003)
            .err()
            .ok_or("429 titular")?
            .codigo,
        "ditado.limite_concorrentes_titular"
    );
    assert_eq!(
        local.admitir_pedido(&ctx_membro, "p5", "bob", 2_004)?,
        AdmissaoDitadoLocal::Enfileirado { posicao: 3 }
    );
    assert_eq!(
        local.admitir_pedido(&ctx_membro, "p6", "bob", 2_005)?,
        AdmissaoDitadoLocal::Enfileirado { posicao: 4 }
    );
    assert_eq!(
        local
            .admitir_pedido(&ctx_membro, "p7", "cris", 2_006)
            .err()
            .ok_or("429 ocupado")?
            .codigo,
        "ditado.ocupado"
    );
    // Poda itens com espera >= 60 s
    let exp = local.podar_fila_expirada(2_005 + DITADO_LOCAL_ESPERA_MAX_S);
    assert_eq!(exp.len(), 4);
    assert_eq!(local.concluir_ativo(2_070), None);

    // Segmentação 60 s overlap 1 s e spec sandbox
    let segs = segmentar_audio_ditado_local(125_000);
    assert_eq!(segs.len(), 3);
    assert_eq!((segs[0].inicio_ms, segs[0].fim_ms), (0, 60_000));
    assert_eq!((segs[1].inicio_ms, segs[1].fim_ms), (59_000, 119_000));
    assert_eq!((segs[2].inicio_ms, segs[2].fim_ms), (118_000, 125_000));
    let sb = especificacao_sandbox_ditado_local();
    assert_eq!(sb.memory_max_bytes, DITADO_LOCAL_MEMORY_MAX_BYTES);
    assert_eq!(sb.cpu_quota_pct, DITADO_LOCAL_CPU_QUOTA_PCT);
    assert!(sb.ip_address_deny_any);
    assert_eq!(sb.timeout_parede_s, DITADO_LOCAL_TIMEOUT_S);

    // Glossário 3 escopos: permissões, teto 100 (422), união pessoa->area->global e substituição Unicode
    let mut ctx_ro = ctx_membro_operador();
    ctx_ro.papel_area = Some(PapelArea::SomenteLeitura);
    assert!(
        validar_permissao_glossario(&ctx_ro, EscopoGlossario::Pessoa, "ana", Some("ana"), true)
            .is_ok()
    );
    assert!(
        validar_permissao_glossario(&ctx_ro, EscopoGlossario::Area, "ana", None, true).is_err()
    );
    assert!(
        validar_permissao_glossario(&ctx_membro, EscopoGlossario::Global, "ana", None, true)
            .is_err()
    );

    assert_eq!(
        validar_termo_glossario("Núcleo", &[], 100, true)
            .err()
            .ok_or("422 cheio")?
            .codigo,
        "ditado.glossario_cheio"
    );
    assert!(validar_termo_glossario("ok\u{202E}bidi", &[], 0, true).is_err());

    let t_pessoa = vec![TermoGlossario {
        id: "g1".to_owned(),
        escopo: EscopoGlossario::Pessoa,
        escopo_id: "ana".to_owned(),
        termo_canonico: "NúcleoPro".to_owned(),
        termo_normalizado: "nucleopro".to_owned(),
        variacoes: vec!["nucleo pro".to_owned()],
    }];
    let t_area = vec![TermoGlossario {
        id: "g2".to_owned(),
        escopo: EscopoGlossario::Area,
        escopo_id: "trabalho".to_owned(),
        termo_canonico: "Coolify".to_owned(),
        termo_normalizado: "coolify".to_owned(),
        variacoes: vec!["culifai".to_owned(), "cool ify".to_owned()],
    }];
    let t_global = vec![TermoGlossario {
        id: "g3".to_owned(),
        escopo: EscopoGlossario::Global,
        escopo_id: "_".to_owned(),
        termo_canonico: "NucleoProGlobal".to_owned(),
        termo_normalizado: "nucleopro".to_owned(), // duplicado -> pessoa vence!
        variacoes: vec![],
    }];
    let efetivo = resolver_glossario_efetivo(&t_pessoa, &t_area, &t_global);
    assert_eq!(efetivo.len(), 2);
    assert_eq!(efetivo[0].termo_canonico, "NúcleoPro");

    // Substituição determinística pós-transcrição respeitando fronteiras Unicode e emojis
    let aplicada = aplicar_glossario_pos_transcricao(
        "🚀 Subir no culifai usando nucleo pro (e não em subculifaiX)!",
        &efetivo,
    );
    assert_eq!(
        aplicada,
        "🚀 Subir no Coolify usando NúcleoPro (e não em subculifaiX)!"
    );

    let resp = montar_resposta_transcricao_ditado(
        "dit-1",
        "Subir no culifai",
        &efetivo,
        3_000,
        MotorDitadoEfetivo::Local,
        "pt-BR",
    );
    assert_eq!(resp.texto, "Subir no Coolify");
    assert!(!resp.envio_automatico_permitido);

    // Fronteira CM-28/CM-33.2
    let rev = classificar_envio_ditado(true);
    assert_eq!(rev.origem_entrada, OrigemEntradaMensagem::App);
    assert!(rev.auxiliado_por_ditado);
    assert!(rev.valido_como_prova_dois_passos);
    assert!(!rev.valido_para_nivel3);

    let sem_rev = classificar_envio_ditado(false);
    assert_eq!(sem_rev.origem_entrada, OrigemEntradaMensagem::Ditado);
    assert!(!sem_rev.valido_como_prova_dois_passos);
    assert!(!sem_rev.valido_para_nivel3);

    // GET /config/ditado nunca tem campo de valor da chave; PUT exige admin + pessoa + admin + N3 + teste prévio
    let get_cfg = RespostaGetConfigDitado {
        modo: ModoDitado::Auto,
        motor_efetivo: Some(MotorDitadoEfetivo::Local),
        idioma_padrao: "pt-BR".to_owned(),
        modelo_local_disponivel: true,
        provedor_externo: Some("openai".to_owned()),
        chave_configurada: true,
        origem_chave: Some("cofre://time/OPENAI_API_KEY".to_owned()),
        ociosidade_min: 10,
        etag: "\"v1\"".to_owned(),
    };
    let json_get = serde_json::to_string(&get_cfg)?;
    assert!(!json_get.contains("sk-"));

    let ped_cfg = PedidoAtualizarConfigDitado {
        modo: ModoDitado::Externo,
        idioma_padrao: "pt-BR".to_owned(),
        provedor_externo: Some("openai".to_owned()),
        endpoint_externo: Some("https://api.openai.com/v1/audio/transcriptions".to_owned()),
        nova_chave_externa: Some("sk-secreto-teste-1234567890".to_owned()),
        remover_chave_externa: false,
        ociosidade_min: 15,
        etag_base: "\"v1\"".to_owned(),
    };
    // Membro -> 403
    assert_eq!(
        validar_atualizacao_config_ditado(&ctx_membro, &ped_cfg, "\"v1\"", Some(true))
            .err()
            .ok_or("403 membro")?
            .status,
        403
    );
    // Admin com N3 mas falha no teste prévio da chave -> 502 sem vazar a chave!
    let admin_n3 = ContextoAutorizacaoC5::admin_valido(true);
    let err_502 = validar_atualizacao_config_ditado(&admin_n3, &ped_cfg, "\"v1\"", Some(false))
        .err()
        .ok_or("502 teste chave")?;
    assert_eq!(err_502.status, 502);
    assert!(!err_502.mensagem.contains("sk-secreto"));

    // Admin com N3 e teste prévio ok -> sucesso!
    let ok_cfg = validar_atualizacao_config_ditado(&admin_n3, &ped_cfg, "\"v1\"", Some(true))?;
    assert!(ok_cfg.alterar_chave_cofre);
    assert_eq!(ok_cfg.ociosidade_min, 15);

    Ok(())
}

// =========================================================================
// 16. Regressões da Auditoria R1 — Achados #1..#14 (Rodada R2)
// =========================================================================

#[test]
fn c5_r2_achado_01_ancestrais_trancados_e_ps_a7_renomear_apagar() -> Res {
    let admin_n3 = ContextoAutorizacaoC5::admin_valido(true);
    let admin_sem_n3 = ContextoAutorizacaoC5::admin_valido(false);
    let membro = ctx_membro_operador();
    let aditivas = RegrasCaminhoAditivas {
        componentes_ocultos_extras: vec!["oculto_pai/interno".to_owned()],
        pastas_trancadas_extras: vec!["conf/segredo".to_owned()],
        arquivos_trancados_extras: vec!["infra/cofre/chaves.yaml".to_owned()],
    };

    // Ancestrais diretos de trancados 2-componentes (.config, .claude e regras aditivas):
    // bloqueados com 403 arquivo.caminho_trancado inclusive para admin + N3!
    for pasta_protegida in [
        ".config",
        "sub/.config",
        ".claude",
        "sub/.claude",
        "conf",
        "app/conf",
        "infra",
        "infra/cofre",
        "oculto_pai",
    ] {
        let e_ren_orig = validar_renomear_item(
            &admin_n3,
            "trabalho",
            pasta_protegida,
            "pasta-comum",
            false,
            &aditivas,
        )
        .err()
        .ok_or_else(|| format!("esperava 403 ao renomear origem '{pasta_protegida}'"))?;
        assert_eq!(e_ren_orig.status, 403, "origem {pasta_protegida}");
        assert_eq!(
            e_ren_orig.codigo, "arquivo.caminho_trancado",
            "origem {pasta_protegida}"
        );

        let e_ren_dest = validar_renomear_item(
            &admin_n3,
            "trabalho",
            "pasta-comum",
            pasta_protegida,
            false,
            &aditivas,
        )
        .err()
        .ok_or_else(|| format!("esperava 403 ao renomear destino '{pasta_protegida}'"))?;
        assert_eq!(e_ren_dest.status, 403, "destino {pasta_protegida}");
        assert_eq!(
            e_ren_dest.codigo, "arquivo.caminho_trancado",
            "destino {pasta_protegida}"
        );

        let e_del = validar_apagar_item(
            &admin_n3,
            "trabalho",
            pasta_protegida,
            true,
            false,
            true,
            true,
            false,
            &aditivas,
        )
        .err()
        .ok_or_else(|| format!("esperava 403 ao apagar '{pasta_protegida}'"))?;
        assert_eq!(e_del.status, 403, "apagar {pasta_protegida}");
        assert_eq!(
            e_del.codigo, "arquivo.caminho_trancado",
            "apagar {pasta_protegida}"
        );
    }

    // `.github` (ancestral PS-A7): exige admin + pessoa + aparelho Admin + N3
    for ctx_insuf in [&membro, &admin_sem_n3] {
        let e_ren = validar_renomear_item(
            ctx_insuf,
            "trabalho",
            ".github",
            "github-bak",
            false,
            &aditivas,
        )
        .err()
        .ok_or("esperava 403 .github renomear")?;
        assert_eq!(e_ren.status, 403);
        assert_eq!(e_ren.codigo, "arquivo.execucao_automatica_restrita");

        let e_del = validar_apagar_item(
            ctx_insuf, "trabalho", ".github", true, false, true, true, false, &aditivas,
        )
        .err()
        .ok_or("esperava 403 .github apagar")?;
        assert_eq!(e_del.status, 403);
        assert_eq!(e_del.codigo, "arquivo.execucao_automatica_restrita");
    }
    let mut admin_aparelho_op = ContextoAutorizacaoC5::admin_valido(true);
    admin_aparelho_op.escopo_aparelho = EscopoAparelho::Operacao;
    assert_eq!(
        validar_apagar_item(
            &admin_aparelho_op,
            "trabalho",
            ".github",
            true,
            true,
            false,
            false,
            false,
            &aditivas,
        )
        .err()
        .ok_or("esperava 403 aparelho operacao em .github")?
        .codigo,
        "arquivo.execucao_automatica_restrita"
    );

    // Admin humano com aparelho Admin + N3 consegue operar em `.github`
    assert!(
        validar_renomear_item(
            &admin_n3,
            "trabalho",
            ".github",
            "github-bak",
            false,
            &aditivas
        )
        .is_ok()
    );
    assert!(
        validar_apagar_item(
            &admin_n3, "trabalho", ".github", true, false, true, true, false, &aditivas
        )
        .is_ok()
    );

    Ok(())
}

#[test]
fn c5_r2_achado_02_arvore_fail_closed_e_symlink_profundidade_gt_1() -> Res {
    let aditivas = RegrasCaminhoAditivas::default();
    let params = validar_parametros_arvore("", Some(3), Some(100), None)?;
    let entradas = vec![
        // Nome não-portátil Windows (CON.txt) -> erro léxico NÃO faz fail-open para Comum!
        EntradaDiscoArvore {
            caminho_rel: "sub/CON.txt".to_owned(),
            nome_bytes: b"CON.txt".to_vec(),
            tipo: TipoItemArvore::Arquivo,
            tamanho: Some(9_999),
            modificado_em: Some(1_700_000_000),
            destino_symlink_bruto: None,
            montagem_externa: false,
            tem_repo_proprio: false,
            gitignored: false,
        },
        // Nome não-UTF-8 em pasta comum -> fail-closed como Trancado (sem tamanho nem modificado_em)
        EntradaDiscoArvore {
            caminho_rel: "sub/invalido".to_owned(),
            nome_bytes: vec![b'b', b'a', b'd', 0xff, b'.', b't', b'x', b't'],
            tipo: TipoItemArvore::Arquivo,
            tamanho: Some(1_234),
            modificado_em: Some(1_700_000_000),
            destino_symlink_bruto: None,
            montagem_externa: false,
            tem_repo_proprio: false,
            gitignored: false,
        },
        // Entrada sob `.git` com bytes inválidos -> ocultada como OcultoGit
        EntradaDiscoArvore {
            caminho_rel: ".git/objetos/bad".to_owned(),
            nome_bytes: vec![0xfe, 0xff],
            tipo: TipoItemArvore::Arquivo,
            tamanho: Some(42),
            modificado_em: Some(1_700_000_000),
            destino_symlink_bruto: None,
            montagem_externa: false,
            tem_repo_proprio: false,
            gitignored: false,
        },
        // Symlink em profundidade > 1: deve resolver relativo à pasta pai real (`docs/sub`), não à raiz `""`
        EntradaDiscoArvore {
            caminho_rel: "docs/sub/atalho-guia".to_owned(),
            nome_bytes: b"atalho-guia".to_vec(),
            tipo: TipoItemArvore::Link,
            tamanho: None,
            modificado_em: None,
            destino_symlink_bruto: Some("../guia.md".to_owned()),
            montagem_externa: false,
            tem_repo_proprio: false,
            gitignored: false,
        },
        // Symlink em profundidade > 1 que escapa da área -> destino_relativo = None
        EntradaDiscoArvore {
            caminho_rel: "docs/sub/atalho-fuga".to_owned(),
            nome_bytes: b"atalho-fuga".to_vec(),
            tipo: TipoItemArvore::Link,
            tamanho: None,
            modificado_em: None,
            destino_symlink_bruto: Some("../../../etc/passwd".to_owned()),
            montagem_externa: false,
            tem_repo_proprio: false,
            gitignored: false,
        },
    ];

    let resp = projetar_arvore_pasta("trabalho", &params, &entradas, &[], &aditivas)?;
    assert!(
        !resp.itens.iter().any(|i| i.caminho.contains(".git")),
        ".git com nome não-UTF-8 deve ser ocultado"
    );

    let item_con = resp
        .itens
        .iter()
        .find(|i| i.caminho == "sub/CON.txt")
        .ok_or("CON.txt presente como trancado")?;
    assert!(item_con.trancado);
    assert!(!item_con.abrivavel);
    assert_eq!(item_con.tamanho, None);
    assert_eq!(item_con.modificado_em, None);
    assert_eq!(item_con.previa, None);

    let item_non_utf8 = resp
        .itens
        .iter()
        .find(|i| i.caminho == "sub/invalido")
        .ok_or("nao-UTF-8 presente como trancado")?;
    assert!(item_non_utf8.trancado);
    assert!(!item_non_utf8.abrivavel);
    assert_eq!(item_non_utf8.tamanho, None);
    assert_eq!(item_non_utf8.modificado_em, None);

    let item_link_ok = resp
        .itens
        .iter()
        .find(|i| i.caminho == "docs/sub/atalho-guia")
        .ok_or("atalho-guia presente")?;
    assert_eq!(
        item_link_ok.destino_relativo.as_deref(),
        Some("docs/guia.md")
    );

    let item_link_fuga = resp
        .itens
        .iter()
        .find(|i| i.caminho == "docs/sub/atalho-fuga")
        .ok_or("atalho-fuga presente")?;
    assert_eq!(item_link_fuga.destino_relativo, None);

    Ok(())
}

#[test]
fn c5_r2_achado_03_manipulador_nativo_allowlist_e_cm18_query() -> Res {
    let id_32 = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1_-";
    let id_129 = "a".repeat(129);
    assert!(rota_permitida_manipulador_nativo(&format!(
        "/api/v1/midias/{id_32}"
    )));
    assert!(rota_permitida_manipulador_nativo(
        "/api/v1/areas/trabalho/arquivos/pdf/pagina/1"
    ));
    assert!(rota_permitida_manipulador_nativo(
        "/api/v1/areas/trabalho/arquivos/pdf/pagina/2000"
    ));

    for rota_invalida in [
        "/api/v1/midias/curto123",
        &format!("/api/v1/midias/{id_129}"),
        "/api/v1/midias/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!",
        "/api/v1/areas/trabalho/arquivos/conteudo#frag",
        "/api/v1/areas/trabalho/arquivos/conteudo\\x",
        "/api/v1/areas/trabalho/arquivos/conteudo%2f..%2fadmin",
        "/api/v1/areas/trabalho/arquivos/../admin",
        "/api/v1/areas/trabalho/arquivos/pdf/pagina/0",
        "/api/v1/areas/trabalho/arquivos/pdf/pagina/01",
        "/api/v1/areas/trabalho/arquivos/pdf/pagina/2001",
    ] {
        assert!(
            !rota_permitida_manipulador_nativo(rota_invalida),
            "rota deveria ser recusada: {rota_invalida}"
        );
    }

    // CM-18: query com parâmetro proibido devolve 401 acesso.parametro_proibido no manipulador nativo
    for rota_token in [
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=a.png&token=abc",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=a.png&%74oken=abc",
        "/api/v1/areas/trabalho/arquivos/previa?access_token=segredo",
    ] {
        let err = validar_autenticacao_midia(
            &SuperficieAutenticacaoMidia::ManipuladorNativo {
                bearer_valido: true,
                dpop_valido: true,
                metodo_http: "GET".to_owned(),
                rota: rota_token.to_owned(),
            },
            false,
            false,
        )
        .err()
        .ok_or_else(|| format!("esperava 401 CM-18 em '{rota_token}'"))?;
        assert_eq!(err.status, 401, "{rota_token}");
        assert_eq!(err.codigo, "acesso.parametro_proibido", "{rota_token}");
    }

    Ok(())
}

#[test]
fn c5_r2_achado_04_previa_isolada_csrf_emissao_e_estado_get_put_corp() -> Res {
    let aditivas = RegrasCaminhoAditivas::default();
    let segredo = [0x42u8; 32];

    // Emitir passe (POST) com origem inválida -> 403 CSRF
    let mut ctx_csrf = ctx_membro_operador();
    ctx_csrf.origem_valida = false;
    let err_csrf = emitir_passe_previa_isolada(
        &ctx_csrf,
        &segredo,
        Some("publicados-isolados.exemplo"),
        "ana",
        "trabalho",
        "demo/index.html",
        &BTreeSet::new(),
        10_000,
        &aditivas,
    )
    .err()
    .ok_or("esperava 403 CSRF na emissao do passe")?;
    assert_eq!(err_csrf.status, 403);
    assert_eq!(err_csrf.codigo, "acesso.origem_negada");

    // Emitir passe com leitor (somente_leitura) e origem válida -> permitido
    let mut ctx_leitor = ctx_membro_operador();
    ctx_leitor.papel_area = Some(PapelArea::SomenteLeitura);
    assert!(
        emitir_passe_previa_isolada(
            &ctx_leitor,
            &segredo,
            Some("publicados-isolados.exemplo"),
            "ana",
            "trabalho",
            "demo/index.html",
            &BTreeSet::new(),
            10_000,
            &aditivas,
        )
        .is_ok()
    );

    // `/_nucleo/previa/estado`: aceita estritamente GET e PUT; recusa POST/PATCH/DELETE (405)
    for metodo_proibido in ["POST", "PATCH", "DELETE"] {
        let err = validar_acesso_estado_previa_isolada(
            true,
            metodo_proibido,
            true,
            FetchSite::SameOrigin,
            false,
            10,
        )
        .err()
        .ok_or_else(|| format!("esperava 405 para {metodo_proibido}"))?;
        assert_eq!(err.status, 405, "{metodo_proibido}");
    }

    // GET com FetchSite != SameOrigin ou origin cross-origin -> 403
    assert_eq!(
        validar_acesso_estado_previa_isolada(true, "GET", true, FetchSite::CrossSite, false, 0)
            .err()
            .ok_or("403 GET CrossSite")?
            .status,
        403
    );
    assert_eq!(
        validar_acesso_estado_previa_isolada(true, "GET", true, FetchSite::SameOrigin, true, 0)
            .err()
            .ok_or("403 GET origin cross-origin")?
            .status,
        403
    );

    // GET válido devolve cabeçalhos CM-21 com Cross-Origin-Resource-Policy: same-origin
    let h_get =
        validar_acesso_estado_previa_isolada(true, "GET", true, FetchSite::SameOrigin, false, 0)?;
    assert_eq!(
        h_get
            .get("cross-origin-resource-policy")
            .map(String::as_str),
        Some("same-origin")
    );
    assert_eq!(
        cabecalhos_estado_previa_isolada()
            .get("cross-origin-resource-policy")
            .map(String::as_str),
        Some("same-origin")
    );

    Ok(())
}

#[test]
fn c5_r2_achado_05_terminal_cwd_ps_a5_e_env_endurecido() -> Res {
    let aditivas = RegrasCaminhoAditivas {
        componentes_ocultos_extras: vec!["segredo_extra".to_owned()],
        pastas_trancadas_extras: vec!["cofre/interno".to_owned()],
        arquivos_trancados_extras: vec![],
    };

    // cwd: recusa `..` em raiz_area e respeita aditivas (ocultos + multi-componente)
    assert!(validar_cwd_terminal(None, "/srv/areas/../etc", &[], &aditivas).is_err());
    assert!(validar_cwd_terminal(None, "/", &[], &aditivas).is_err());
    assert!(
        validar_cwd_terminal(Some("segredo_extra"), "/srv/areas/trabalho", &[], &aditivas).is_err()
    );
    assert!(
        validar_cwd_terminal(Some("cofre/interno"), "/srv/areas/trabalho", &[], &aditivas).is_err()
    );

    // PS-A5: SSE ConectarFluxo com cookie web + CrossSite -> 403 acesso.fetch_metadata_negado
    let mut ctx_sse = ctx_terminal_valido("ana");
    ctx_sse.auth.autenticado_por_cookie = true;
    ctx_sse.auth.fetch_site = FetchSite::CrossSite;
    let err_sse = validar_acesso_terminal(&ctx_sse, "trabalho", AcaoTerminal::ConectarFluxo)
        .err()
        .ok_or("esperava 403 PS-A5 no ConectarFluxo")?;
    assert_eq!(err_sse.status, 403);
    assert_eq!(err_sse.codigo, "acesso.fetch_metadata_negado");

    // construir_env_terminal: recusa variáveis perigosas, sem sufixo permitido, e provedor vazio
    let base_env = |provedor: &str, var: &str| EntradaEnvTerminal {
        home: "/home/ana".to_owned(),
        user: "ana".to_owned(),
        logname: "ana".to_owned(),
        shell: "/bin/bash".to_owned(),
        lang: "pt_BR.UTF-8".to_owned(),
        lc_all: "pt_BR.UTF-8".to_owned(),
        tz: "America/Sao_Paulo".to_owned(),
        path: "/usr/bin:/bin".to_owned(),
        area_id: "trabalho".to_owned(),
        perfis_agentes: vec![PerfilAgenteTerminal {
            provedor: provedor.to_owned(),
            escopo_conta: EscopoContaAgenteTerminal::Pessoal,
            conta_padrao: true,
            pronta: true,
            pasta_config_variavel: var.to_owned(),
            pasta_config_caminho: "/home/ana/.config/nucleo/perfis/p1".to_owned(),
        }],
    };

    for var_proibida in [
        "BASH_ENV",
        "ENV",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "GIT_SSH_COMMAND",
        "GIT_CONFIG_DIR",
        "HTTP_PROXY_HOME",
        "NUCLEO_SERVICO_HOME",
        "MOTOR_CONFIG_DIR",
        "SESSION_HOME",
        "COOKIE_CONFIG_DIR",
        "CARGO_HOME",
        "XDG_CONFIG_HOME",
        "CLAUDE_DIR",
        "_HOME",
        "_CONFIG_DIR",
    ] {
        assert!(
            construir_env_terminal(&base_env("claude", var_proibida)).is_err(),
            "variável deveria ser recusada: {var_proibida}"
        );
    }

    assert_eq!(
        construir_env_terminal(&base_env("   ", "CLAUDE_CONFIG_DIR"))
            .err()
            .ok_or("esperava 400 provedor vazio")?
            .codigo,
        "terminal.provedor_invalido"
    );

    Ok(())
}

#[test]
fn c5_r2_achado_06_ssrf_r12_ponto_duplo_e_ip_com_ponto_final() {
    for url_ssrf in [
        "https://127.0.0.1../v1/audio/transcriptions",
        "https://127.0.0.1./v1/audio/transcriptions",
        "https://169.254.169.254./latest/meta-data",
        "https://10.0.0.1./v1",
        "https://[::1]./v1",
        "https://.api.openai.com/v1",
    ] {
        assert!(
            selecionar_motor_ditado(ModoDitado::Externo, true, Some(url_ssrf), true).is_err(),
            "SSRF deveria ser recusada: {url_ssrf}"
        );
    }
}

#[test]
fn c5_r2_achado_07_raizes_proibidas_default_run_var_docker_sock() {
    let cfg = ConfigRaizesProibidas::default();
    for raiz_proibida in [
        "/run",
        "/var/run",
        "/var",
        "/run/docker.sock",
        "/var/run/docker.sock",
    ] {
        assert!(
            validar_raiz_area(raiz_proibida, &cfg).is_err(),
            "raiz proibida deveria ser recusada por default: {raiz_proibida}"
        );
    }
    assert!(validar_raiz_area("/srv/exemplo/areas/trabalho", &cfg).is_ok());
}

#[test]
fn c5_r2_achado_08_tripla_codificacao_percent_e_windows_con_espaco() -> Res {
    for invalido in [
        "%25252e%25252e/segredo",
        "docs/%253a.txt",
        "docs/%250a.txt",
        "docs/%252e%252e/x",
        "CON .txt",
        "NUL   .log",
        "sub/COM1 .csv",
    ] {
        assert!(
            validar_caminho_relativo_decodificado(invalido).is_err(),
            "caminho deveria ser recusado: {invalido}"
        );
    }
    // Percentual legítimo que não forma `%25XX` continua aceito
    assert_eq!(
        validar_caminho_relativo_decodificado("docs/a%20b.md")?,
        vec!["docs".to_owned(), "a b.md".to_owned()]
    );
    Ok(())
}

#[test]
fn c5_r2_achado_09_ring_buffer_sem_amplificacao_ram_e_partition_point() -> Res {
    let mut ring = RingBufferTerminal::novo();
    for _ in 0..524_288 {
        ring.gravar(b"x");
    }
    assert!(
        ring.ram_estimada_bytes() <= TERMINAL_RING_MAX_BYTES,
        "RAM estimada {} excedeu limite {}",
        ring.ram_estimada_bytes(),
        TERMINAL_RING_MAX_BYTES
    );
    assert!(
        ring.qtd_blocos() < 20_000,
        "blocos retidos {} deveriam estar limitados pelo overhead real",
        ring.qtd_blocos()
    );
    let primeiro = ring.primeiro_seq_retido().ok_or("primeiro seq retido")?;
    assert!(primeiro > 1);

    // Leitura a partir de um seq despejado -> Truncado
    assert!(matches!(
        ring.ler_desde_seq(1),
        LeituraRingTerminal::Truncado { seq_inicio, .. } if seq_inicio == primeiro
    ));

    // Leitura com partition_point no meio da janela retida devolve delta exato
    let ultimo = ring.ultimo_seq();
    let alvo = ultimo.saturating_sub(4);
    match ring.ler_desde_seq(alvo) {
        LeituraRingTerminal::Delta { blocos } => {
            assert_eq!(blocos.len(), 5);
            assert_eq!(blocos[0].seq, alvo);
            assert_eq!(blocos[4].seq, ultimo);
        }
        LeituraRingTerminal::Truncado { .. } => {
            return Err("esperava Delta no meio da janela retida".into());
        }
    }

    Ok(())
}

#[test]
fn c5_r2_achado_10_abrir_arquivo_sem_falso_positivo_e_sem_oraculo_git_symlink() -> Res {
    let ctx = ctx_membro_operador();
    let aditivas = RegrasCaminhoAditivas::default();
    let mut ctrl = ControladorAbrirArquivo::novo(64);

    // Caminhos legítimos do repositório contendo `/terminal/` ou `/pdf/original` NÃO sofrem falso positivo
    for caminho_ok in ["src/terminal/mod.rs", "docs/pdf/original.md"] {
        let ev = ctrl.preparar_evento(
            &ctx,
            &PedidoAbrirArquivo {
                area_sessao: "trabalho".to_owned(),
                area_alvo: "trabalho".to_owned(),
                no_id: "no-1".to_owned(),
                sessao_id: "sess-r2".to_owned(),
                dono_sessao: "ana".to_owned(),
                caminho_bruto: caminho_ok.to_owned(),
                linha: Some(10),
                tipo: TipoAlvoAbrirArquivo::Arquivo,
                eh_symlink: false,
            },
            1_000,
            &aditivas,
        )?;
        assert_eq!(ev.caminho, caminho_ok);
    }

    // Prefixos de rota de API ou esquema continuam bloqueados
    let err_api = ctrl
        .preparar_evento(
            &ctx,
            &PedidoAbrirArquivo {
                area_sessao: "trabalho".to_owned(),
                area_alvo: "trabalho".to_owned(),
                no_id: "no-1".to_owned(),
                sessao_id: "sess-r2".to_owned(),
                dono_sessao: "ana".to_owned(),
                caminho_bruto: "/api/v1/areas/trabalho/arquivos/pdf/original".to_owned(),
                linha: None,
                tipo: TipoAlvoAbrirArquivo::Arquivo,
                eh_symlink: false,
            },
            1_001,
            &aditivas,
        )
        .err()
        .ok_or("403 rota api")?;
    assert_eq!(err_api.status, 403);
    assert_eq!(err_api.codigo, "abrir_arquivo.destino_proibido");

    // `.git/HEAD` mesmo com `eh_symlink: true` deve devolver 404 (sem oráculo 403!)
    let err_git_link = ctrl
        .preparar_evento(
            &ctx,
            &PedidoAbrirArquivo {
                area_sessao: "trabalho".to_owned(),
                area_alvo: "trabalho".to_owned(),
                no_id: "no-1".to_owned(),
                sessao_id: "sess-r2".to_owned(),
                dono_sessao: "ana".to_owned(),
                caminho_bruto: ".git/HEAD".to_owned(),
                linha: None,
                tipo: TipoAlvoAbrirArquivo::Arquivo,
                eh_symlink: true,
            },
            1_002,
            &aditivas,
        )
        .err()
        .ok_or("esperava 404 em .git/HEAD symlink")?;
    assert_eq!(err_git_link.status, 404);

    Ok(())
}

#[test]
fn c5_r2_achado_11_glossario_leitura_pessoa_none_e_unicode_turco_i_dot() -> Res {
    let ctx = ctx_membro_operador();

    // Leitura de glossário Pessoa com dono = None -> fail-closed 403
    let err_none = validar_permissao_glossario(&ctx, EscopoGlossario::Pessoa, "ana", None, false)
        .err()
        .ok_or("esperava 403 leitura Pessoa com dono=None")?;
    assert_eq!(err_none.status, 403);
    assert_eq!(err_none.codigo, "ditado.glossario_alheio");

    // Leitura de glossário Pessoa com próprio dono -> Ok
    assert!(
        validar_permissao_glossario(&ctx, EscopoGlossario::Pessoa, "ana", Some("ana"), false)
            .is_ok()
    );

    // Normalização Unicode consistente com `İ` (U+0130) nos dois lados
    let validado = validar_termo_glossario("İstanbul", &["istanbul".to_owned()], 0, true)?;
    assert_eq!(validado.termo_normalizado, "istanbul");
    let termos = vec![TermoGlossario {
        id: "g-tr".to_owned(),
        escopo: EscopoGlossario::Pessoa,
        escopo_id: "ana".to_owned(),
        termo_canonico: "İstanbul".to_owned(),
        termo_normalizado: validado.termo_normalizado,
        variacoes: vec![],
    }];
    assert_eq!(
        aplicar_glossario_pos_transcricao("Viagem para istanbul em dezembro.", &termos),
        "Viagem para İstanbul em dezembro."
    );
    assert_eq!(
        aplicar_glossario_pos_transcricao("Viagem para İSTANBUL em dezembro.", &termos),
        "Viagem para İstanbul em dezembro."
    );

    Ok(())
}

#[test]
fn c5_r2_achado_12_13_14_upload_cancelar_concluida_previa_case_e_lru_sliding_ttl() -> Res {
    let ctx = ctx_membro_operador();
    let aditivas = RegrasCaminhoAditivas::default();
    let dados_upload = b"relatorio-r2";
    let sha_ok = nucleo_arquivos_eventos::c5::sha256_hex(dados_upload);

    // #12: cancelar_sessao_upload em sessão concluída -> 409 upload.estado_invalido
    let mut sessao = iniciar_sessao_upload(
        &ctx,
        &PedidoInicioUpload {
            pessoa: "ana".to_owned(),
            aparelho_id: Some("ap-1".to_owned()),
            destino: DestinoUpload::ArquivoArea,
            area_id: Some("trabalho".to_owned()),
            caminho_rel: Some("docs/relatorio.txt".to_owned()),
            mime: "text/plain".to_owned(),
            tamanho_bytes: dados_upload.len() as u64,
            politica_conflito: PoliticaConflitoUpload::Substituir,
            sha256_esperado: Some(sha_ok.clone()),
            permitir_execucao_automatica: false,
        },
        &EstadoVolumeUpload {
            capacidade_total_bytes: 100 * 1024 * 1024 * 1024,
            usado_atual_bytes: 20 * 1024 * 1024 * 1024,
            reservado_global_bytes: 0,
            sessoes_globais_ativas: 0,
        },
        &EstadoCotaPessoaUpload {
            sessoes_ativas: 0,
            reservado_bytes: 0,
            dois_paralelos_habilitados: false,
        },
        None,
        1_000,
        &aditivas,
    )?;
    aplicar_fatia_upload(
        &mut sessao,
        "ana",
        Some("ap-1"),
        CONTENT_TYPE_UPLOAD_FATIA,
        0,
        dados_upload.len() as u64,
        1_005,
    )?;
    let _acao =
        concluir_sessao_upload(&mut sessao, "ana", Some("ap-1"), &sha_ok, false, 1_010, &[])?;
    assert_eq!(sessao.estado, EstadoSessaoUpload::Concluida);
    let err_canc = cancelar_sessao_upload(&mut sessao, "ana", Some("ap-1"))
        .err()
        .ok_or("esperava 409 ao cancelar sessao concluida")?;
    assert_eq!(err_canc.status, 409);
    assert_eq!(err_canc.codigo, "upload.estado_invalido");
    assert_eq!(sessao.estado, EstadoSessaoUpload::Concluida);

    // #13: resolver_caminho_previa_isolada bloqueia `_NUCLEO/ponte` case-insensitive
    for caminho_ponte in [
        "_NUCLEO/ponte/ping",
        "/_NUCLEO/ponte/ping",
        "_Nucleo/Ponte",
        "sub/_NUCLEO/ponte/x",
    ] {
        let e = resolver_caminho_previa_isolada("demo", caminho_ponte, &aditivas)
            .err()
            .ok_or_else(|| format!("esperava 404 em '{caminho_ponte}'"))?;
        assert_eq!(e.status, 404, "{caminho_ponte}");
    }

    // #14: CacheLruBytes TTL deslizante "sem uso" (renova em hit, expira após ociosidade, fail-closed em recuo)
    let mut cache: CacheLruBytes<u32> = CacheLruBytes::novo(1_024, 64, Some(300));
    cache.inserir("k1".to_owned(), 7, 10, 1_000);
    // Hit em 1_250 renova ultimo_acesso_em_s -> 1_250
    assert_eq!(cache.obter("k1", 1_250), Some(&7));
    // Em 1_450 (450 s após inserção, mas só 200 s após último hit) segue vivo e renova para 1_450!
    assert_eq!(cache.obter("k1", 1_450), Some(&7));
    // Em 1_749 (299 s após 1_450) segue vivo e renova para 1_749
    assert_eq!(cache.obter("k1", 1_749), Some(&7));
    // Em 1_749 + 300 = 2_049 expira por ociosidade
    assert_eq!(cache.obter("k1", 2_049), None);

    // Recuo de relógio após hit renovado -> miss fail-closed
    cache.inserir("k2".to_owned(), 9, 10, 2_000);
    assert_eq!(cache.obter("k2", 2_100), Some(&9));
    assert_eq!(cache.obter("k2", 2_099), None);

    Ok(())
}

// =========================================================================
// 17. Regressões da Auditoria R2 — 3 micro-ajustes R3
// =========================================================================

#[test]
fn c5_r3_query_percent_nativo_abrir_api_routes_split_percent_e_xdg() -> Res {
    let ctx = ctx_membro_operador();
    let aditivas = RegrasCaminhoAditivas::default();

    // R2-ALTO-1: query %XX e `..` em nome de arquivo aceitos no manipulador nativo;
    // `#` / `\` na rota e `%` / `..` / `//` no path (`sem_query`) continuam recusados.
    for rota_ok in [
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=docs/relatorio%20final.png",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=fotos%2Fcapa.png",
        "/api/v1/areas/trabalho/arquivos/previa?caminho=relat%C3%B3rio.html",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=v1..v2.png",
    ] {
        assert!(
            rota_permitida_manipulador_nativo(rota_ok),
            "rota legítima deveria ser aceita: {rota_ok}"
        );
        assert!(
            validar_autenticacao_midia(
                &SuperficieAutenticacaoMidia::ManipuladorNativo {
                    bearer_valido: true,
                    dpop_valido: true,
                    metodo_http: "GET".to_owned(),
                    rota: rota_ok.to_owned(),
                },
                false,
                false,
            )
            .is_ok(),
            "auth mídia deveria aceitar: {rota_ok}"
        );
    }

    for rota_bad in [
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=a#frag",
        "/api/v1/areas/trabalho/arquivos/conteudo?caminho=a\\b",
        "/api/v1/areas/trabalho/arquivos/conteudo%2f..%2fadmin?caminho=a.png",
        "/api/v1/areas/trabalho/arquivos//conteudo?caminho=a.png",
    ] {
        assert!(
            !rota_permitida_manipulador_nativo(rota_bad),
            "rota inválida deveria ser recusada: {rota_bad}"
        );
    }

    // R2-ALTO-1: chave de query com dupla codificação `?%2574oken=1` -> fail-closed 401
    let err_dup_key = validar_autenticacao_midia(
        &SuperficieAutenticacaoMidia::ManipuladorNativo {
            bearer_valido: true,
            dpop_valido: true,
            metodo_http: "GET".to_owned(),
            rota: "/api/v1/areas/trabalho/arquivos/conteudo?%2574oken=1".to_owned(),
        },
        false,
        false,
    )
    .err()
    .ok_or("esperava 401 em ?%2574oken=1")?;
    assert_eq!(err_dup_key.status, 401);
    assert_eq!(err_dup_key.codigo, "acesso.parametro_proibido");

    // R2-MEDIO-1: ControladorAbrirArquivo aceita `api/routes.rs`, bloqueia `api/v1/...` e `/api/...`
    let mut ctrl = ControladorAbrirArquivo::novo(64);
    let ev_api_file = ctrl.preparar_evento(
        &ctx,
        &PedidoAbrirArquivo {
            area_sessao: "trabalho".to_owned(),
            area_alvo: "trabalho".to_owned(),
            no_id: "no-1".to_owned(),
            sessao_id: "sess-r3".to_owned(),
            dono_sessao: "ana".to_owned(),
            caminho_bruto: "api/routes.rs".to_owned(),
            linha: Some(1),
            tipo: TipoAlvoAbrirArquivo::Arquivo,
            eh_symlink: false,
        },
        1_000,
        &aditivas,
    )?;
    assert_eq!(ev_api_file.caminho, "api/routes.rs");

    let err_api_v1 = ctrl
        .preparar_evento(
            &ctx,
            &PedidoAbrirArquivo {
                area_sessao: "trabalho".to_owned(),
                area_alvo: "trabalho".to_owned(),
                no_id: "no-1".to_owned(),
                sessao_id: "sess-r3".to_owned(),
                dono_sessao: "ana".to_owned(),
                caminho_bruto: "api/v1/areas/trabalho/arquivos/pdf/original".to_owned(),
                linha: None,
                tipo: TipoAlvoAbrirArquivo::Arquivo,
                eh_symlink: false,
            },
            1_001,
            &aditivas,
        )
        .err()
        .ok_or("esperava 403 em api/v1/...")?;
    assert_eq!(err_api_v1.status, 403);
    assert_eq!(err_api_v1.codigo, "abrir_arquivo.destino_proibido");

    // R2-BAIXO-1 (a): bloqueia split-encoding `%25%32%35%32%65` e `%25%33%61`, aceita `desc_50%25.txt`
    for split_enc in ["%25%32%35%32%65", "docs/%25%33%61.txt"] {
        assert!(
            validar_caminho_relativo_decodificado(split_enc).is_err(),
            "split-encoding deveria ser recusado: {split_enc}"
        );
    }
    assert_eq!(
        validar_caminho_relativo_decodificado("desc_50%25.txt")?,
        vec!["desc_50%.txt".to_owned()]
    );

    // R2-BAIXO-1 (b): prefixo `XDG_` bloqueado em `nome_variavel_perfil_seguro`
    for xdg_var in ["XDG_STATE_HOME", "XDG_CUSTOM_CONFIG_DIR"] {
        assert!(
            construir_env_terminal(&EntradaEnvTerminal {
                home: "/home/ana".to_owned(),
                user: "ana".to_owned(),
                logname: "ana".to_owned(),
                shell: "/bin/bash".to_owned(),
                lang: "pt_BR.UTF-8".to_owned(),
                lc_all: "pt_BR.UTF-8".to_owned(),
                tz: "America/Sao_Paulo".to_owned(),
                path: "/usr/bin:/bin".to_owned(),
                area_id: "trabalho".to_owned(),
                perfis_agentes: vec![PerfilAgenteTerminal {
                    provedor: "claude".to_owned(),
                    escopo_conta: EscopoContaAgenteTerminal::Pessoal,
                    conta_padrao: true,
                    pronta: true,
                    pasta_config_variavel: xdg_var.to_owned(),
                    pasta_config_caminho: "/home/ana/.config/nucleo/perfis/p1".to_owned(),
                }],
            })
            .is_err(),
            "variável XDG deveria ser recusada: {xdg_var}"
        );
    }

    Ok(())
}
