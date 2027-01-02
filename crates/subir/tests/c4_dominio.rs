//! Suíte de domínio puro e segurança do Caderno 4 (`N4c` · v1.4):
//! `C4-02..C4-06`, `C4-09`, `C4-11..C4-13`, `C4-27..C4-31`.

use std::collections::BTreeMap;
use std::net::IpAddr;

use nucleo_subir::c4::dominios_e_proxy::{
    AlvoCookieSessao, BILHETE_TTL_PADRAO_S, ClasseRotaCsp, ConfiguracaoDominiosHospedagem,
    ContextoMolduraEErro401, ContextoMutacaoProxy, DecisaoMutacaoProxy, MAX_CORPO_ENTRAR_BYTES,
    RequisicaoEntrar, RotaPublicaProxy, SANDBOX_IFRAME_CARTAO, SANDBOX_IFRAME_PALCO,
    TipoAlvoBilhete, TipoHostIsolado, TipoRotaPublicaProxy, avaliar_politica_moldura_e_erro401,
    caminho_casa_prefixo, contem_parametro_proibido_query, dominios_colidem_ou_mesmo_etld,
    exigir_dominio_publicados, extrair_bilhete_corpo_entrar, extrair_etld_mais_um,
    filtrar_cookies_entrada, filtrar_set_cookies_saida, formatar_set_cookie_sessao,
    gerar_bilhete_troca, gerar_cabecalhos_seguros, validar_caminho_relativo,
    validar_dominios_hospedagem, validar_dominios_hospedagem_com, validar_emissao_bilhete_embutido,
    validar_fqdn_ascii, validar_requisicao_embutir, validar_requisicao_entrar, validar_ttl_bilhete,
    verificar_mutacao_proxy, verificar_upgrade_websocket,
};
use nucleo_subir::c4::manifesto_e_acesso::{
    AcessoPadraoApp, AreaIdentidade, ContaAcessoApp, DadosIdentidadeApp, EscopoAcesso,
    EscopoAparelho, EstadoConta, MAX_MANIFESTO_APP_BYTES, ModoEntradaProxyApp, PapelAreaIdentidade,
    PapelBaseApp, PapelConta, PoliticaAppAcesso, TemaNucleo, construir_payload_identidade,
    emitir_identidade_assinada, filtrar_cabecalhos_entrada_app, parsear_e_validar_manifesto_app,
    resolver_papel_app, validar_tema_nucleo, verificar_guarda_so_apps,
    verificar_identidade_assinada,
};
use nucleo_subir::c4::publicados::{
    ConfigHashPublicado, ConfigPublicadoDocker, ConfigPublicadoPorta, DOCKER_HIBERNACAO_S,
    EstadoAprovacaoPublicado, EstadoPublicado, EstadoTentativasSenha, ItemSnapshotFoto,
    MAX_ITENS_FOTO, MAX_TAMANHO_FOTO_BYTES, ModoPublicado, PORTAS_PROIBIDAS_ABSOLUTAS,
    PORTAS_RESTRITAS_C11_16_4, VisibilidadePublicado, cabecalho_robots_publicado,
    calcular_config_hash_sha256, canonizar_arquivos_permitidos_json, chave_rate_limit_ip,
    deve_hibernar_docker, eh_caminho_proibido_publicado, eh_porta_proibida_ou_restrita,
    exposicao_externa_autorizada, ip_proibido_dominio_proprio, pode_acordar_docker_hibernado,
    registrar_falha_senha, validar_dominio_proprio_publicado, validar_flags_visibilidade,
    validar_ips_dominio_proprio, validar_liberacao_pub15, validar_origem_aovivo,
    validar_publicado_docker, validar_publicado_porta, validar_requisicao_aovivo,
    validar_senha_publicado, validar_slug_publicado, validar_snapshot_foto,
    verificar_bloqueio_senha,
};
use nucleo_subir::c4::{
    ERRO_ACESSO_NAO_AUTENTICADO, ERRO_ACESSO_SOMENTE_APPS, ERRO_APP_ACESSO_NEGADO,
    ERRO_APP_EMBUTIR_NAO_AUTORIZADO, ERRO_APP_IDENTIDADE_INVALIDA, ERRO_APP_LIMITE_TAREFAS,
    ERRO_APP_MANIFESTO_INVALIDO, ERRO_APP_ROTA_PUBLICA_INVALIDA, ERRO_APP_WEBSOCKET_DESABILITADO,
    ERRO_HOSPEDAGEM_BILHETE_INVALIDO, ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
    ERRO_HOSPEDAGEM_COLISAO_DOMINIO_PUBLICADO, ERRO_HOSPEDAGEM_CONTENT_TYPE_NAO_SUPORTADO,
    ERRO_HOSPEDAGEM_CORPO_GRANDE_DEMAIS, ERRO_HOSPEDAGEM_DOMINIO_PUBLICADOS_AUSENTE,
    ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS, ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
    ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA, ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA,
    ERRO_PUBLICADO_BIND_NAO_LOOPBACK, ERRO_PUBLICADO_CAMINHO_PROIBIDO,
    ERRO_PUBLICADO_COLISAO_PORTA, ERRO_PUBLICADO_COLISAO_SLUG,
    ERRO_PUBLICADO_CONFIRMACAO_SERVICO_OBRIGATORIA, ERRO_PUBLICADO_DOMINIO_EM_USO,
    ERRO_PUBLICADO_DOMINIO_INVALIDO, ERRO_PUBLICADO_DOMINIO_RESERVADO,
    ERRO_PUBLICADO_DOMINIO_SSRF_RECUSADO, ERRO_PUBLICADO_EXTENSAO_NAO_PERMITIDA,
    ERRO_PUBLICADO_HASH_DIVERGENTE, ERRO_PUBLICADO_INDEXACAO_NAO_PERMITIDA,
    ERRO_PUBLICADO_LIMITE_ITENS, ERRO_PUBLICADO_LIMITE_TENTATIVAS_SENHA,
    ERRO_PUBLICADO_ORIGEM_INVALIDA, ERRO_PUBLICADO_PORTA_INVALIDA, ERRO_PUBLICADO_PORTA_RESTRITA,
    ERRO_PUBLICADO_RECURSOS_INVALIDOS, ERRO_PUBLICADO_SENHA_INVALIDA, ERRO_PUBLICADO_SLUG_INVALIDO,
    ERRO_PUBLICADO_TAMANHO_EXCEDIDO, ErroC4, SegredoTexto, codificar_base64url_sem_padding,
    codificar_hex, decodificar_base64url_sem_padding, hmac_sha256, igual_tempo_constante,
    igual_tempo_constante_32, sha256_hex,
};

type Res = Result<(), Box<dyn std::error::Error>>;

fn esperar_erro<T: std::fmt::Debug>(
    res: Result<T, ErroC4>,
) -> Result<ErroC4, Box<dyn std::error::Error>> {
    match res {
        Ok(ok) => Err(format!("esperava erro, mas obteve Ok({ok:?})").into()),
        Err(err) => Ok(err),
    }
}

fn manifesto_valido_json() -> serde_json::Value {
    serde_json::json!({
        "versao_manifesto": 1,
        "nome": "painel-vendas",
        "titulo": "Painel de Vendas",
        "descricao": "Gestão operacional de pedidos",
        "icone": "ativos/logo.svg",
        "visibilidade_areas": "area_origem",
        "suporta_areas": true,
        "acesso_padrao": "area",
        "papeis": ["administrador", "operador", "leitura"],
        "transporte": {
            "tipo": "tcp_loopback",
            "porta": 18080
        },
        "comandos": {
            "preparar": ["npm", "ci"],
            "iniciar": ["node", "server.mjs"]
        },
        "saude": {
            "caminho": "/saude",
            "timeout_inicial_s": 30,
            "intervalo_s": 15
        },
        "rotas_publicas": [
            {
                "prefixo": "/webhooks/stripe",
                "metodos": ["POST"],
                "tipo": "webhook",
                "taxa_max_ip_min": 60
            },
            {
                "prefixo": "/publico/status",
                "metodos": ["GET", "HEAD"],
                "tipo": "leitura_publica"
            }
        ],
        "websocket": true,
        "palco_permitido": true,
        "cartoes_prefixos": ["/cartoes/"],
        "coop_popups": false,
        "cookies_proprios": ["tema_local", "aba_ativa"],
        "pacotes_sistema": ["sqlite3", "ca-certificates"],
        "chaves": [
            {
                "nome": "STRIPE_WEBHOOK_SECRET",
                "obrigatoria": true,
                "descricao": "Segredo de assinatura do webhook Stripe"
            }
        ],
        "env_publico": {
            "NODE_ENV": "production",
            "TZ": "America/Sao_Paulo"
        },
        "recursos": {
            "memoria_max_mb": 512,
            "cpu_quota_pct": 100,
            "tarefas_max": 128
        },
        "tarefas_periodicas": [
            {
                "id": "sync_diario",
                "titulo": "Sincronização diária",
                "cron": "0 3 * * *",
                "comando": ["node", "jobs/sync.mjs"],
                "timeout_min": 15,
                "recuperar_perdida": true
            }
        ],
        "mcp": {
            "habilitado": true,
            "caminho": "/mcp",
            "instrucoes_rel": "docs/mcp.md"
        }
    })
}

fn dominios_base_validos() -> Result<
    nucleo_subir::c4::dominios_e_proxy::DominiosHospedagemValidados,
    Box<dyn std::error::Error>,
> {
    let cfg = ConfiguracaoDominiosHospedagem {
        dominio_portal: "portal.empresa.com.br".to_owned(),
        dominio_apps: "apps.empresa-apps.com.br".to_owned(),
        dominio_publicados: Some("pub.empresa-pub.com.br".to_owned()),
    };
    Ok(validar_dominios_hospedagem(&cfg, &[])?)
}

// ── 0. Primitivas criptográficas RFC 2104 / RFC 4231 / RFC 4648 e redação ───────────────────

#[test]
fn primitivas_hmac_rfc4231_base64url_e_segredo_redigido() -> Res {
    // RFC 4231 Test Case 1
    let tc1 = hmac_sha256(&[0x0b; 20], b"Hi There");
    assert_eq!(
        codificar_hex(&tc1),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );

    // RFC 4231 Test Case 2
    let tc2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        codificar_hex(&tc2),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // RFC 4231 Test Case 6 (chave > 64 bytes -> 131 bytes de 0xaa)
    let tc6 = hmac_sha256(
        &[0xaa; 131],
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        codificar_hex(&tc6),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );

    assert!(igual_tempo_constante_32(&tc1, &tc1));
    assert!(!igual_tempo_constante_32(&tc1, &tc2));
    assert!(igual_tempo_constante(b"abc", b"abc"));
    assert!(!igual_tempo_constante(b"abc", b"abd"));
    assert!(!igual_tempo_constante(b"abc", b"ab"));

    // Base64URL estrito sem padding (0, 1, 2, 3 e 32 bytes)
    for entrada in [
        &b""[..],
        &b"f"[..],
        &b"fo"[..],
        &b"foo"[..],
        &b"\xfb\xff\xfe\x00\x01"[..],
    ] {
        let enc = codificar_base64url_sem_padding(entrada);
        assert!(!enc.contains('='));
        assert!(!enc.contains('+'));
        assert!(!enc.contains('/'));
        let dec = decodificar_base64url_sem_padding(&enc)
            .ok_or("falha ao decodificar base64url válido")?;
        assert_eq!(dec, entrada);
    }
    // Rejeita padding, comprimento inválido (%4==1) e bits de cauda não-canônicos
    assert!(decodificar_base64url_sem_padding("Zm9v=").is_none());
    assert!(decodificar_base64url_sem_padding("A").is_none());
    assert!(decodificar_base64url_sem_padding("AB").is_none()); // v1=1 -> trailing bit != 0
    assert!(decodificar_base64url_sem_padding("AAB").is_none()); // v2=1 -> trailing bit != 0

    // SegredoTexto redigido no Debug
    let seg = SegredoTexto::novo("segredo_super_confidencial_123".to_owned());
    assert_eq!(format!("{seg:?}"), "[REDACTED]");
    assert_eq!(seg.expor(), "segredo_super_confidencial_123");
    Ok(())
}

// ── 1. C4-02: Dois domínios registráveis separados e PSL ─────────────────────────────

#[test]
fn c4_02_psl_tres_dominios_distintos_colisoes_e_501() -> Res {
    // Extração eTLD+1 em sufixos compostos PSL
    assert_eq!(
        extrair_etld_mais_um("portal.empresa.com.br")?,
        "empresa.com.br"
    );
    assert_eq!(
        extrair_etld_mais_um("apps.empresa.org.uk")?,
        "empresa.org.uk"
    );
    assert_eq!(extrair_etld_mais_um("a.sub.loja.com.au")?, "loja.com.au");
    assert_eq!(extrair_etld_mais_um("x.y.co.jp")?, "y.co.jp");
    assert_eq!(
        extrair_etld_mais_um("site-a.github.io")?,
        "site-a.github.io"
    );
    assert_eq!(
        extrair_etld_mais_um("sub.site-a.github.io")?,
        "site-a.github.io"
    );
    assert_eq!(
        extrair_etld_mais_um("portal.exemplo.invalid")?,
        "exemplo.invalid"
    );

    // Sufixo público nu e IP literal recusados
    assert_eq!(esperar_erro(validar_fqdn_ascii("com.br"))?.status, 400);
    assert_eq!(esperar_erro(validar_fqdn_ascii("co.uk"))?.status, 400);
    assert_eq!(esperar_erro(validar_fqdn_ascii("github.io"))?.status, 400);
    assert_eq!(esperar_erro(validar_fqdn_ascii("127.0.0.1"))?.status, 400);
    assert_eq!(
        esperar_erro(validar_fqdn_ascii("*.exemplo.com"))?.status,
        400
    );

    // 3 domínios com eTLD+1 distintos -> OK
    let validados = validar_dominios_hospedagem(
        &ConfiguracaoDominiosHospedagem {
            dominio_portal: "Portal.Empresa.Com.BR".to_owned(),
            dominio_apps: "apps.empresa-apps.com.br".to_owned(),
            dominio_publicados: Some("pub.empresa-pub.org.br".to_owned()),
        },
        &["site.cliente-externo.com".to_owned()],
    )?;
    assert_eq!(validados.dominio_portal, "portal.empresa.com.br");
    assert_eq!(validados.etld1_portal, "empresa.com.br");
    assert_eq!(
        exigir_dominio_publicados(&validados)?,
        "pub.empresa-pub.org.br"
    );

    // Mesmo eTLD+1 sob sufixo composto `.com.br` -> 400 hospedagem.dominios_nao_distintos
    let err_br = esperar_erro(validar_dominios_hospedagem(
        &ConfiguracaoDominiosHospedagem {
            dominio_portal: "portal.empresa.com.br".to_owned(),
            dominio_apps: "apps.empresa.com.br".to_owned(),
            dominio_publicados: Some("pub.outro.com.br".to_owned()),
        },
        &[],
    ))?;
    assert_eq!(err_br.status, 400);
    assert_eq!(err_br.codigo, ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS);

    // Mesmo eTLD+1 em subdomínio privado PSL (`github.io`) -> recusado; irmãos em github.io -> aceito
    assert!(dominios_colidem_ou_mesmo_etld(
        "a.site.github.io",
        "site.github.io"
    )?);
    assert!(!dominios_colidem_ou_mesmo_etld(
        "site-a.github.io",
        "site-b.github.io"
    )?);

    // Relação pai/filho bidirecional entre apps e publicados -> 400
    let err_pai = esperar_erro(validar_dominios_hospedagem(
        &ConfiguracaoDominiosHospedagem {
            dominio_portal: "portal.um.invalid".to_owned(),
            dominio_apps: "sub.dois.invalid".to_owned(),
            dominio_publicados: Some("dois.invalid".to_owned()),
        },
        &[],
    ))?;
    assert_eq!(err_pai.status, 400);
    assert_eq!(err_pai.codigo, ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS);

    // Colisão reversa contra dominios_proprios_publicados -> 409 hospedagem.colisao_dominio_publicado
    let err_col = esperar_erro(validar_dominios_hospedagem(
        &ConfiguracaoDominiosHospedagem {
            dominio_portal: "portal.um.com.br".to_owned(),
            dominio_apps: "apps.cliente.co.uk".to_owned(),
            dominio_publicados: Some("pub.tres.com.br".to_owned()),
        },
        &["loja.cliente.co.uk".to_owned()],
    ))?;
    assert_eq!(err_col.status, 409);
    assert_eq!(err_col.codigo, ERRO_HOSPEDAGEM_COLISAO_DOMINIO_PUBLICADO);

    // dominio_publicados ausente -> 501 hospedagem.dominio_publicados_ausente ao exigir
    let sem_pub = validar_dominios_hospedagem(
        &ConfiguracaoDominiosHospedagem {
            dominio_portal: "portal.exemplo.invalid".to_owned(),
            dominio_apps: "apps.exemplo-apps.invalid".to_owned(),
            dominio_publicados: None,
        },
        &[],
    )?;
    let err_501 = esperar_erro(exigir_dominio_publicados(&sem_pub))?;
    assert_eq!(err_501.status, 501);
    assert_eq!(err_501.codigo, ERRO_HOSPEDAGEM_DOMINIO_PUBLICADOS_AUSENTE);
    Ok(())
}

// ── 2. C4-03 / C4-04: Bilhete One-Time POST Exchange e Set-Cookie ───────────────────────────

#[test]
fn c4_03_c4_04_bilhete_caminho_entrar_e_cookies() -> Res {
    // caminho_relativo
    assert_eq!(validar_caminho_relativo(None)?, "/");
    assert_eq!(validar_caminho_relativo(Some(""))?, "/");
    assert_eq!(
        validar_caminho_relativo(Some("/pedidos/42?sessao=abc"))?,
        "/pedidos/42?sessao=abc"
    );

    for ruim in [
        "sem-barra",
        "//evil.com/a",
        "/a//b",
        "/a\\b",
        "/a/../b",
        "/a/%2e%2e/b",
        "/a/%252e%252e/b",
        "/http://evil.com",
        "/x?url=https://evil.com",
        "/x\x00y",
        "/x\x1fy",
        "/x\x7fy",
        "/x\u{0085}y",
        "/x\u{202E}y",
        "/ok?bilhete=abc",
        "/ok?TICKET=abc",
        "/ok?access_token=abc",
        "/ok?auth=abc",
        "/ok?code=abc",
        "/ok?%74oken=abc",
        "/ok#frag",
    ] {
        let err = esperar_erro(validar_caminho_relativo(Some(ruim)))?;
        assert_eq!(err.status, 400, "caminho ruim deveria dar 400: {ruim}");
        assert_eq!(err.codigo, ERRO_HOSPEDAGEM_CAMINHO_INVALIDO);
    }

    // `sessao` permitido, segredos proibidos
    assert!(!contem_parametro_proibido_query(
        "sessao=conv_123&aba=geral"
    ));
    assert!(contem_parametro_proibido_query("a=1&bilhete=xyz"));
    assert!(contem_parametro_proibido_query("CODE=123"));

    // Geração de bilhete 256 bits + SHA-256 + TTL 30..=60 (padrão 45)
    assert_eq!(validar_ttl_bilhete(None)?, BILHETE_TTL_PADRAO_S);
    assert_eq!(esperar_erro(validar_ttl_bilhete(Some(29)))?.status, 400);
    assert_eq!(esperar_erro(validar_ttl_bilhete(Some(61)))?.status, 400);

    let b1 = gerar_bilhete_troca(1_764_500_000, None)?;
    let b2 = gerar_bilhete_troca(1_764_500_000, Some(60))?;
    assert_eq!(b1.ttl_s, 45);
    assert_eq!(b1.expira_em, 1_764_500_045);
    assert_eq!(b2.expira_em, 1_764_500_060);
    assert_eq!(b1.bilhete_claro.len(), 43); // 32 bytes base64url sem padding
    assert_eq!(b1.bilhete_hash_sha256.len(), 64);
    assert_eq!(
        b1.bilhete_hash_sha256,
        sha256_hex(b1.bilhete_claro.expor().as_bytes())
    );
    assert_ne!(b1.bilhete_hash_sha256, b2.bilhete_hash_sha256);

    // Emissão de modo_embutido
    assert_eq!(
        esperar_erro(validar_emissao_bilhete_embutido(
            TipoAlvoBilhete::Publicado,
            true,
            true,
            &[],
            "/"
        ))?
        .status,
        400
    );
    let err_emb = esperar_erro(validar_emissao_bilhete_embutido(
        TipoAlvoBilhete::App,
        true,
        false,
        &["/cartoes/".to_owned()],
        "/dashboard",
    ))?;
    assert_eq!(err_emb.status, 403);
    assert_eq!(err_emb.codigo, ERRO_APP_EMBUTIR_NAO_AUTORIZADO);
    validar_emissao_bilhete_embutido(
        TipoAlvoBilhete::App,
        true,
        false,
        &["/cartoes/".to_owned()],
        "/cartoes/confirmar/1",
    )?;
    validar_emissao_bilhete_embutido(TipoAlvoBilhete::App, true, true, &[], "/dashboard")?;

    // Validação de POST /_nucleo/entrar
    let base_req = RequisicaoEntrar {
        metodo: "POST".to_owned(),
        query: None,
        content_type: Some("application/x-www-form-urlencoded; charset=utf-8".to_owned()),
        tamanho_corpo: 64,
        origin: Some("https://portal.exemplo.invalid".to_owned()),
        sec_fetch_site: Some("cross-site".to_owned()),
        modo_embutido: false,
        origem_portal: "https://portal.exemplo.invalid".to_owned(),
        origem_propria_host: "https://vendas.apps.exemplo-apps.invalid".to_owned(),
    };
    validar_requisicao_entrar(&base_req)?;

    // GET -> 405
    let mut r_get = base_req.clone();
    r_get.metodo = "GET".to_owned();
    assert_eq!(
        esperar_erro(validar_requisicao_entrar(&r_get))?.codigo,
        ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO
    );
    assert_eq!(esperar_erro(validar_requisicao_entrar(&r_get))?.status, 405);

    // Query com segredo -> 401 (mesmo em GET ou POST)
    let mut r_q = base_req.clone();
    r_q.query = Some("bilhete=abc".to_owned());
    let err_q = esperar_erro(validar_requisicao_entrar(&r_q))?;
    assert_eq!(err_q.status, 401);
    assert_eq!(err_q.codigo, ERRO_HOSPEDAGEM_BILHETE_INVALIDO);

    // Content-Type inválido -> 415
    let mut r_ct = base_req.clone();
    r_ct.content_type = Some("text/plain".to_owned());
    let err_ct = esperar_erro(validar_requisicao_entrar(&r_ct))?;
    assert_eq!(err_ct.status, 415);
    assert_eq!(err_ct.codigo, ERRO_HOSPEDAGEM_CONTENT_TYPE_NAO_SUPORTADO);

    // Corpo > 4 KiB -> 413
    let mut r_big = base_req.clone();
    r_big.tamanho_corpo = MAX_CORPO_ENTRAR_BYTES + 1;
    let err_big = esperar_erro(validar_requisicao_entrar(&r_big))?;
    assert_eq!(err_big.status, 413);
    assert_eq!(err_big.codigo, ERRO_HOSPEDAGEM_CORPO_GRANDE_DEMAIS);

    // Origin null / host irmão -> 403
    let mut r_null = base_req.clone();
    r_null.origin = Some("null".to_owned());
    assert_eq!(
        esperar_erro(validar_requisicao_entrar(&r_null))?.status,
        403
    );
    let mut r_irmao = base_req.clone();
    r_irmao.origin = Some("https://outro.apps.exemplo-apps.invalid".to_owned());
    assert_eq!(
        esperar_erro(validar_requisicao_entrar(&r_irmao))?.codigo,
        ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA
    );

    // modo_embutido == true: exige Origin do próprio app + Sec-Fetch-Site: same-origin
    let mut r_emb = base_req.clone();
    r_emb.modo_embutido = true;
    r_emb.content_type = Some("application/json".to_owned());
    r_emb.origin = Some("https://vendas.apps.exemplo-apps.invalid".to_owned());
    r_emb.sec_fetch_site = Some("same-origin".to_owned());
    validar_requisicao_entrar(&r_emb)?;

    let mut r_emb_sem_sfs = r_emb.clone();
    r_emb_sem_sfs.sec_fetch_site = Some("same-site".to_owned());
    assert_eq!(
        esperar_erro(validar_requisicao_entrar(&r_emb_sem_sfs))?.status,
        403
    );
    let mut r_emb_portal = r_emb.clone();
    r_emb_portal.origin = Some("https://portal.exemplo.invalid".to_owned());
    assert_eq!(
        esperar_erro(validar_requisicao_entrar(&r_emb_portal))?.status,
        403
    );

    // Extração de bilhete do corpo form e JSON
    let ext_form = extrair_bilhete_corpo_entrar(
        "application/x-www-form-urlencoded",
        format!("bilhete={}", b1.bilhete_claro.expor()).as_bytes(),
    )?;
    assert_eq!(ext_form.expor(), b1.bilhete_claro.expor());
    let ext_json = extrair_bilhete_corpo_entrar(
        "application/json",
        format!(r#"{{"bilhete":"{}"}}"#, b1.bilhete_claro.expor()).as_bytes(),
    )?;
    assert_eq!(ext_json.expor(), b1.bilhete_claro.expor());

    // /_nucleo/embutir proíbe qualquer query string (CM-22.1 d1)
    validar_requisicao_embutir("GET", None, true)?;
    assert_eq!(
        esperar_erro(validar_requisicao_embutir("GET", Some("path=/a"), true))?.status,
        400
    );
    assert_eq!(
        esperar_erro(validar_requisicao_embutir("GET", Some("bilhete=x"), true))?.status,
        401
    );
    assert_eq!(
        esperar_erro(validar_requisicao_embutir("GET", None, false))?.status,
        404
    );

    // Formatação exata dos Set-Cookie __Host-*
    let ck_topo = formatar_set_cookie_sessao(
        &AlvoCookieSessao::AppTopo {
            slug: "vendas".to_owned(),
        },
        "sid_abc123",
    )?;
    assert_eq!(
        ck_topo,
        "__Host-app_vendas=sid_abc123; HttpOnly; Secure; SameSite=Lax; Path=/"
    );
    assert!(!ck_topo.contains("Domain="));

    let ck_chips = formatar_set_cookie_sessao(
        &AlvoCookieSessao::AppEmbutido {
            slug: "vendas".to_owned(),
        },
        "sid_abc123",
    )?;
    assert_eq!(
        ck_chips,
        "__Host-app_emb_vendas=sid_abc123; HttpOnly; Secure; SameSite=None; Partitioned; Path=/"
    );

    let ck_pub = formatar_set_cookie_sessao(
        &AlvoCookieSessao::Publicado {
            slug: "meu-site".to_owned(),
            max_age_s: Some(1_209_600),
        },
        "sid_pub",
    )?;
    assert_eq!(
        ck_pub,
        "__Host-pub_meu-site=sid_pub; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=1209600"
    );

    let ck_previa = formatar_set_cookie_sessao(
        &AlvoCookieSessao::PreviaIsolada {
            id: "pv26charsabcdef".to_owned(),
            max_age_s: Some(43_200),
        },
        "sid_pv",
    )?;
    assert_eq!(
        ck_previa,
        "__Host-previa_pv26charsabcdef=sid_pv; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=43200"
    );
    Ok(())
}

// ── 3. C4-05 / C4-06.4: 5 Travas do Proxy e Tabela CSP CM-21 ────────────────────────────────

#[test]
fn c4_05_c4_06_travas_proxy_precedencia_cookies_e_csp_cm21() -> Res {
    let rotas_pub = vec![
        RotaPublicaProxy {
            prefixo: "/webhooks/stripe".to_owned(),
            metodos: vec!["POST".to_owned()],
            tipo: TipoRotaPublicaProxy::Webhook,
        },
        RotaPublicaProxy {
            prefixo: "/publico/feed".to_owned(),
            metodos: vec!["GET".to_owned(), "HEAD".to_owned()],
            tipo: TipoRotaPublicaProxy::LeituraPublica,
        },
    ];

    // Trava 1: mutação de host irmão (`same-site`), `cross-site`, `Origin: null` -> 403
    for (sfs, orig) in [
        (
            Some("same-site"),
            Some("https://outro.apps.exemplo-apps.invalid"),
        ),
        (Some("cross-site"), Some("https://atacante.invalid")),
        (None, Some("null")),
        (None, Some("https://outro.apps.exemplo-apps.invalid")),
        (None, None),
    ] {
        let err = esperar_erro(verificar_mutacao_proxy(&ContextoMutacaoProxy {
            metodo: "POST".to_owned(),
            caminho: "/api/pedidos".to_owned(),
            origem_propria_host: "https://vendas.apps.exemplo-apps.invalid".to_owned(),
            origin: orig.map(str::to_owned),
            sec_fetch_site: sfs.map(str::to_owned),
            tipo_host: TipoHostIsolado::App,
            rotas_publicas: rotas_pub.clone(),
        }))?;
        assert_eq!(err.status, 403);
        assert_eq!(err.codigo, ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA);
    }

    // Mutação same-origin -> permitida
    assert_eq!(
        verificar_mutacao_proxy(&ContextoMutacaoProxy {
            metodo: "POST".to_owned(),
            caminho: "/api/pedidos".to_owned(),
            origem_propria_host: "https://vendas.apps.exemplo-apps.invalid".to_owned(),
            origin: Some("https://vendas.apps.exemplo-apps.invalid".to_owned()),
            sec_fetch_site: Some("same-origin".to_owned()),
            tipo_host: TipoHostIsolado::App,
            rotas_publicas: rotas_pub.clone(),
        })?,
        DecisaoMutacaoProxy::PermitidaMesmaOrigem
    );

    // Exceção 1: POST /_nucleo/entrar
    assert_eq!(
        verificar_mutacao_proxy(&ContextoMutacaoProxy {
            metodo: "POST".to_owned(),
            caminho: "/_nucleo/entrar".to_owned(),
            origem_propria_host: "https://vendas.apps.exemplo-apps.invalid".to_owned(),
            origin: Some("https://portal.exemplo.invalid".to_owned()),
            sec_fetch_site: Some("cross-site".to_owned()),
            tipo_host: TipoHostIsolado::App,
            rotas_publicas: rotas_pub.clone(),
        })?,
        DecisaoMutacaoProxy::ExcecaoEntrar
    );

    // Exceção 2: POST /_nucleo/pub-senha em publicado com senha (same-origin OK, cross-site 403)
    assert_eq!(
        verificar_mutacao_proxy(&ContextoMutacaoProxy {
            metodo: "POST".to_owned(),
            caminho: "/_nucleo/pub-senha".to_owned(),
            origem_propria_host: "https://site.pub.exemplo-pub.invalid".to_owned(),
            origin: Some("https://site.pub.exemplo-pub.invalid".to_owned()),
            sec_fetch_site: Some("same-origin".to_owned()),
            tipo_host: TipoHostIsolado::Publicado {
                visibilidade_senha: true,
            },
            rotas_publicas: vec![],
        })?,
        DecisaoMutacaoProxy::ExcecaoPubSenha
    );
    assert_eq!(
        esperar_erro(verificar_mutacao_proxy(&ContextoMutacaoProxy {
            metodo: "POST".to_owned(),
            caminho: "/_nucleo/pub-senha".to_owned(),
            origem_propria_host: "https://site.pub.exemplo-pub.invalid".to_owned(),
            origin: Some("https://atacante.invalid".to_owned()),
            sec_fetch_site: Some("cross-site".to_owned()),
            tipo_host: TipoHostIsolado::Publicado {
                visibilidade_senha: true,
            },
            rotas_publicas: vec![],
        }))?
        .status,
        403
    );

    // Exceção 3: webhook declarado em rotas_publicas dispensa Origin/Sec-Fetch-Site
    assert_eq!(
        verificar_mutacao_proxy(&ContextoMutacaoProxy {
            metodo: "POST".to_owned(),
            caminho: "/webhooks/stripe/eventos".to_owned(),
            origem_propria_host: "https://vendas.apps.exemplo-apps.invalid".to_owned(),
            origin: None,
            sec_fetch_site: None,
            tipo_host: TipoHostIsolado::App,
            rotas_publicas: rotas_pub.clone(),
        })?,
        DecisaoMutacaoProxy::ExcecaoWebhookSemCredenciais
    );
    // Prefix boundary: `/webhooks/stripe2` NÃO casa `/webhooks/stripe`
    assert!(!caminho_casa_prefixo(
        "/webhooks/stripe2",
        "/webhooks/stripe"
    ));
    assert_eq!(
        esperar_erro(verificar_mutacao_proxy(&ContextoMutacaoProxy {
            metodo: "POST".to_owned(),
            caminho: "/webhooks/stripe2".to_owned(),
            origem_propria_host: "https://vendas.apps.exemplo-apps.invalid".to_owned(),
            origin: None,
            sec_fetch_site: None,
            tipo_host: TipoHostIsolado::App,
            rotas_publicas: rotas_pub.clone(),
        }))?
        .status,
        403
    );

    // OPTIONS cross-origin em /_nucleo/ponte/* -> 403
    assert_eq!(
        esperar_erro(verificar_mutacao_proxy(&ContextoMutacaoProxy {
            metodo: "OPTIONS".to_owned(),
            caminho: "/_nucleo/ponte/rascunho".to_owned(),
            origem_propria_host: "https://vendas.apps.exemplo-apps.invalid".to_owned(),
            origin: Some("https://outro.apps.exemplo-apps.invalid".to_owned()),
            sec_fetch_site: Some("same-site".to_owned()),
            tipo_host: TipoHostIsolado::App,
            rotas_publicas: vec![],
        }))?
        .status,
        403
    );

    // Trava 2: WebSocket
    assert_eq!(
        esperar_erro(verificar_upgrade_websocket(
            false,
            "https://vendas.apps.exemplo-apps.invalid",
            Some("https://vendas.apps.exemplo-apps.invalid"),
            true,
            None,
        ))?
        .codigo,
        ERRO_APP_WEBSOCKET_DESABILITADO
    );
    assert_eq!(
        esperar_erro(verificar_upgrade_websocket(
            true,
            "https://vendas.apps.exemplo-apps.invalid",
            Some("https://portal.exemplo.invalid"),
            true,
            None,
        ))?
        .status,
        403
    );
    verificar_upgrade_websocket(
        true,
        "https://vendas.apps.exemplo-apps.invalid",
        Some("https://vendas.apps.exemplo-apps.invalid"),
        true,
        None,
    )?;

    // Trava 3: Precedência obrigatória de rotas_publicas sobre palco_liberado + cartoes_prefixos
    let pol_pub = avaliar_politica_moldura_e_erro401(&ContextoMolduraEErro401 {
        tipo_host: TipoHostIsolado::App,
        metodo: "GET".to_owned(),
        caminho: "/publico/feed".to_owned(),
        origem_portal: "https://portal.exemplo.invalid".to_owned(),
        palco_liberado: true,
        cartoes_prefixos: vec!["/publico/".to_owned()],
        rotas_publicas: rotas_pub.clone(),
        sec_fetch_dest: Some("iframe".to_owned()),
        sec_fetch_mode: Some("navigate".to_owned()),
    });
    assert!(pol_pub.em_rota_publica);
    assert_eq!(pol_pub.frame_ancestors, "'none'");
    assert_eq!(pol_pub.x_frame_options.as_deref(), Some("DENY"));
    assert!(!pol_pub.permite_pagina_erro_401);
    assert!(pol_pub.remover_todos_cookies_e_identidade);

    // Palco liberado + GET + iframe + navigate fora de /_nucleo/* e rotas_publicas -> permite erro 401
    let pol_palco = avaliar_politica_moldura_e_erro401(&ContextoMolduraEErro401 {
        tipo_host: TipoHostIsolado::App,
        metodo: "GET".to_owned(),
        caminho: "/painel".to_owned(),
        origem_portal: "https://portal.exemplo.invalid".to_owned(),
        palco_liberado: true,
        cartoes_prefixos: vec![],
        rotas_publicas: rotas_pub.clone(),
        sec_fetch_dest: Some("iframe".to_owned()),
        sec_fetch_mode: Some("navigate".to_owned()),
    });
    assert_eq!(pol_palco.frame_ancestors, "https://portal.exemplo.invalid");
    assert!(pol_palco.x_frame_options.is_none());
    assert!(pol_palco.permite_pagina_erro_401);

    // POST ou fetch ou /_nucleo/* ou Publicado -> nunca página de erro 401
    let pol_post = avaliar_politica_moldura_e_erro401(&ContextoMolduraEErro401 {
        tipo_host: TipoHostIsolado::App,
        metodo: "POST".to_owned(),
        caminho: "/painel".to_owned(),
        origem_portal: "https://portal.exemplo.invalid".to_owned(),
        palco_liberado: true,
        cartoes_prefixos: vec![],
        rotas_publicas: vec![],
        sec_fetch_dest: Some("iframe".to_owned()),
        sec_fetch_mode: Some("navigate".to_owned()),
    });
    assert!(!pol_post.permite_pagina_erro_401);

    // Trava 5: higiene de cookies entrada e saída
    let ck_ent = filtrar_cookies_entrada(
        Some(
            "__Host-app_vendas=secret; __Host-motor_web=portal; irmao=x; tema_local=escuro; aba_ativa=2",
        ),
        &["tema_local".to_owned(), "aba_ativa".to_owned()],
        false,
    );
    assert_eq!(ck_ent.as_deref(), Some("tema_local=escuro; aba_ativa=2"));
    assert!(
        filtrar_cookies_entrada(Some("tema_local=escuro"), &["tema_local".to_owned()], true)
            .is_none()
    );

    let sc_saida = filtrar_set_cookies_saida(&[
        "tema_local=claro; Path=/; Secure; HttpOnly; SameSite=Lax".to_owned(),
        "plantado=1; Domain=apps.exemplo-apps.invalid; Path=/".to_owned(),
        "__Host-app_vendas=forjado; Path=/; Secure; HttpOnly".to_owned(),
        "__Host-pub_site=forjado; Path=/; Secure".to_owned(),
        "__Host-previa_pv1=forjado; Path=/; Secure".to_owned(),
        "__Host-motor_web=forjado; Path=/; Secure".to_owned(),
    ]);
    assert_eq!(
        sc_saida,
        vec!["tema_local=claro; Path=/; Secure; HttpOnly; SameSite=Lax".to_owned()]
    );

    // Tabela fechada CSP C4-06.4 (CM-21)
    let lanc = gerar_cabecalhos_seguros(&ClasseRotaCsp::LancadorApp {
        host_app_exato: "vendas.apps.exemplo-apps.invalid".to_owned(),
        csp_web_base: "default-src 'self'; form-action 'self'; frame-ancestors 'none'".to_owned(),
    })?;
    assert_eq!(
        lanc.obter("Content-Security-Policy"),
        Some(
            "default-src 'self'; form-action https://vendas.apps.exemplo-apps.invalid; frame-ancestors 'none'"
        )
    );
    assert_eq!(lanc.obter("Referrer-Policy"), Some("strict-origin"));
    assert_eq!(lanc.obter("Cache-Control"), Some("no-store"));

    let erro401 = gerar_cabecalhos_seguros(&ClasseRotaCsp::PaginaErro401 {
        hash_script_sha256: "AbCdEf123456".to_owned(),
        origem_portal: "https://portal.exemplo.invalid".to_owned(),
    })?;
    assert_eq!(erro401.status_forcado, Some(401));
    assert!(erro401.proibir_www_authenticate);
    assert!(erro401.remover_x_frame_options);
    assert!(erro401.obter("WWW-Authenticate").is_none());
    assert!(erro401.obter("X-Frame-Options").is_none());
    assert_eq!(
        erro401.obter("Content-Security-Policy"),
        Some(
            "default-src 'none'; script-src 'sha256-AbCdEf123456'; form-action 'none'; base-uri 'none'; frame-ancestors https://portal.exemplo.invalid"
        )
    );

    let ponte = gerar_cabecalhos_seguros(&ClasseRotaCsp::PonteApp)?;
    assert!(ponte.proibir_cors);
    assert!(ponte.obter("Access-Control-Allow-Origin").is_none());

    let pub_senha = gerar_cabecalhos_seguros(&ClasseRotaCsp::PubSenha {
        hash_style_sha256: "CssHash123".to_owned(),
    })?;
    assert_eq!(pub_senha.obter("X-Frame-Options"), Some("DENY"));
    assert_eq!(pub_senha.obter("Referrer-Policy"), Some("same-origin"));

    let lanc_pub = gerar_cabecalhos_seguros(&ClasseRotaCsp::LancadorPublicado {
        host_publicado_exato: "catalogo.pub.exemplo-pub.invalid".to_owned(),
        csp_web_base: "default-src 'self'".to_owned(),
    })?;
    assert_eq!(
        lanc_pub.obter("Content-Security-Policy"),
        Some("default-src 'self'; form-action https://catalogo.pub.exemplo-pub.invalid")
    );
    assert_eq!(lanc_pub.obter("Referrer-Policy"), Some("strict-origin"));

    let lanc_pv = gerar_cabecalhos_seguros(&ClasseRotaCsp::LancadorPreviaIsolada {
        host_previa_exato: "pvabcdef123456.pub.exemplo-pub.invalid".to_owned(),
        csp_web_base: "default-src 'self'; form-action 'none'".to_owned(),
    })?;
    assert_eq!(
        lanc_pv.obter("Content-Security-Policy"),
        Some("default-src 'self'; form-action https://pvabcdef123456.pub.exemplo-pub.invalid")
    );

    let entrar_hdr = gerar_cabecalhos_seguros(&ClasseRotaCsp::TrocaEntrar)?;
    assert_eq!(
        entrar_hdr.obter("Content-Security-Policy"),
        Some("default-src 'none'; frame-ancestors 'none'")
    );
    assert_eq!(entrar_hdr.obter("Referrer-Policy"), Some("no-referrer"));

    let embutir_hdr = gerar_cabecalhos_seguros(&ClasseRotaCsp::PaginaEmbutir {
        hash_script_sha256: "EmbutirHash123".to_owned(),
        origem_portal: "https://portal.exemplo.invalid".to_owned(),
    })?;
    assert!(embutir_hdr.remover_x_frame_options);
    assert_eq!(embutir_hdr.obter("Referrer-Policy"), Some("same-origin"));

    let ativos_hdr = gerar_cabecalhos_seguros(&ClasseRotaCsp::AtivosPonte)?;
    assert_eq!(
        ativos_hdr.obter("Cross-Origin-Resource-Policy"),
        Some("same-origin")
    );

    let prev_est = gerar_cabecalhos_seguros(&ClasseRotaCsp::PreviaEstado)?;
    assert!(prev_est.proibir_cors);
    assert_eq!(prev_est.obter("Cache-Control"), Some("no-store"));

    let norm = gerar_cabecalhos_seguros(&ClasseRotaCsp::RespostaNormal {
        permitir_frame_portal: Some("https://portal.exemplo.invalid".to_owned()),
        em_rota_publica: true,
        corp_cross_origin: false,
        coop_popups: true,
        cache_control_seguro_upstream: None,
    })?;
    // em_rota_publica sobrepõe permitir_frame_portal
    assert_eq!(
        norm.obter("Content-Security-Policy"),
        Some("frame-ancestors 'none'")
    );
    assert_eq!(norm.obter("X-Frame-Options"), Some("DENY"));
    assert_eq!(
        norm.obter("Cross-Origin-Resource-Policy"),
        Some("same-origin")
    );
    assert_eq!(
        norm.obter("Cross-Origin-Opener-Policy"),
        Some("same-origin-allow-popups")
    );
    assert_eq!(norm.obter("X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(norm.obter("Cache-Control"), Some("no-store"));

    assert!(!SANDBOX_IFRAME_PALCO.contains("allow-top-navigation"));
    assert!(SANDBOX_IFRAME_PALCO.contains("allow-popups-to-escape-sandbox"));
    assert!(!SANDBOX_IFRAME_CARTAO.contains("allow-popups"));
    Ok(())
}

// ── 4. C4-09 / C4-13: Manifesto estrito nucleo-app.json ─────────────────────────────────────

#[test]
fn c4_09_c4_13_manifesto_estrito_e_rotas_publicas() -> Res {
    let valido_bytes = serde_json::to_vec(&manifesto_valido_json())?;
    let m = parsear_e_validar_manifesto_app(&valido_bytes)?;
    assert_eq!(m.nome, "painel-vendas");
    assert!(m.dados_compartilhados_area_efetivo());

    // Teto > 64 KiB recusado
    let grande = vec![b' '; MAX_MANIFESTO_APP_BYTES + 1];
    assert_eq!(
        esperar_erro(parsear_e_validar_manifesto_app(&grande))?.codigo,
        ERRO_APP_MANIFESTO_INVALIDO
    );

    // deny_unknown_fields recusa campo desconhecido
    let mut com_extra = manifesto_valido_json();
    if let Some(obj) = com_extra.as_object_mut() {
        obj.insert("campo_desconhecido".to_owned(), serde_json::json!(true));
    }
    assert_eq!(
        esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(
            &com_extra
        )?))?
        .codigo,
        ERRO_APP_MANIFESTO_INVALIDO
    );

    // Slugs reservados e prefixo pv recusados
    for nome_proibido in [
        "portal", "api", "auth", "www", "previas", "pv123", "-abc", "a_b",
    ] {
        let mut j = manifesto_valido_json();
        j["nome"] = serde_json::json!(nome_proibido);
        let err = esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(&j)?))?;
        assert_eq!(err.status, 400, "nome proibido: {nome_proibido}");
        assert_eq!(err.codigo, ERRO_APP_MANIFESTO_INVALIDO);
    }

    // Título com M-73 bidi recusado
    let mut j_bidi = manifesto_valido_json();
    j_bidi["titulo"] = serde_json::json!("App \u{202E}falso");
    assert_eq!(
        esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(
            &j_bidi
        )?))?
        .codigo,
        ERRO_APP_MANIFESTO_INVALIDO
    );

    // UDS válido e inválido
    let mut j_uds = manifesto_valido_json();
    j_uds["transporte"] = serde_json::json!({"tipo": "uds", "socket_nome": "vendas_1.sock"});
    parsear_e_validar_manifesto_app(&serde_json::to_vec(&j_uds)?)?;

    j_uds["transporte"] = serde_json::json!({"tipo": "uds", "socket_nome": "../evil.sock"});
    assert_eq!(
        esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(
            &j_uds
        )?))?
        .status,
        400
    );

    // rotas_publicas proibidas (`C4-13`) -> 400 app.rota_publica_invalida
    for pref_ruim in [
        "/",
        "/api",
        "/api/",
        "/_nucleo",
        "/_nucleo/ponte",
        "/hooks/../admin",
        "/hooks//dup",
        "/hooks\\win",
        "/hooks/*",
        "sem-barra",
    ] {
        let mut j = manifesto_valido_json();
        j["rotas_publicas"] = serde_json::json!([
            {"prefixo": pref_ruim, "metodos": ["POST"], "tipo": "webhook"}
        ]);
        let err = esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(&j)?))?;
        assert_eq!(err.status, 400, "rota pública proibida: {pref_ruim}");
        assert_eq!(err.codigo, ERRO_APP_ROTA_PUBLICA_INVALIDA);
    }

    // leitura_publica com POST -> 400 app.rota_publica_invalida
    let mut j_lp = manifesto_valido_json();
    j_lp["rotas_publicas"] = serde_json::json!([
        {"prefixo": "/pub/dados", "metodos": ["POST"], "tipo": "leitura_publica"}
    ]);
    assert_eq!(
        esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(&j_lp)?))?.codigo,
        ERRO_APP_ROTA_PUBLICA_INVALIDA
    );

    // env_publico rejeita TOKEN/SECRET/PASSWORD/KEY e prefixo NUCLEO_
    for chave_proibida in [
        "API_TOKEN",
        "JWT_SECRET",
        "DB_PASSWORD",
        "STRIPE_KEY",
        "NUCLEO_APP_SLUG",
        "LD_PRELOAD",
    ] {
        let mut j = manifesto_valido_json();
        j["env_publico"] = serde_json::json!({ chave_proibida: "valor" });
        let err = esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(&j)?))?;
        assert_eq!(
            err.codigo, ERRO_APP_MANIFESTO_INVALIDO,
            "env: {chave_proibida}"
        );
    }

    // tarefas_periodicas > 10 ou timeout_min > 60 -> 422 app.limite_tarefas
    let mut j_t11 = manifesto_valido_json();
    let tarefas: Vec<serde_json::Value> = (0..11)
        .map(|i| {
            serde_json::json!({
                "id": format!("job_{i}"),
                "titulo": format!("Job {i}"),
                "intervalo_min": 10,
                "comando": ["node", "job.mjs"],
                "timeout_min": 5
            })
        })
        .collect();
    j_t11["tarefas_periodicas"] = serde_json::Value::Array(tarefas);
    let err_t11 = esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(
        &j_t11,
    )?))?;
    assert_eq!(err_t11.status, 422);
    assert_eq!(err_t11.codigo, ERRO_APP_LIMITE_TAREFAS);

    let mut j_to = manifesto_valido_json();
    j_to["tarefas_periodicas"][0]["timeout_min"] = serde_json::json!(61);
    let err_to = esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(&j_to)?))?;
    assert_eq!(err_to.status, 422);
    assert_eq!(err_to.codigo, ERRO_APP_LIMITE_TAREFAS);
    Ok(())
}

// ── 5. C4-12 / C4-11: Resolução papel_app, guarda so_apps e HMAC x-nucleo-identidade ────────

#[test]
fn c4_12_c4_11_acesso_so_apps_e_identidade_hmac() -> Res {
    let pol_area = PoliticaAppAcesso {
        papeis: vec!["dono".to_owned(), "editor".to_owned(), "leitor".to_owned()],
        acesso_padrao: AcessoPadraoApp::Area,
        pessoa_tem_acesso_ativo_area: true,
    };

    // Passo 1: conta inativa -> 401
    let err_inativa = esperar_erro(resolver_papel_app(
        &ContaAcessoApp {
            estado: EstadoConta::Suspensa,
            papel: PapelConta::Administrador,
            escopo_acesso: EscopoAcesso::Completo,
        },
        &pol_area,
        None,
        None,
    ))?;
    assert_eq!(err_inativa.status, 401);
    assert_eq!(err_inativa.codigo, ERRO_ACESSO_NAO_AUTENTICADO);

    // Passo 2: sem_acesso -> 403 mesmo com acesso_padrao=area ou todos_completos
    let membro = ContaAcessoApp {
        estado: EstadoConta::Ativa,
        papel: PapelConta::Usuario,
        escopo_acesso: EscopoAcesso::Completo,
    };
    let err_sem = esperar_erro(resolver_papel_app(
        &membro,
        &pol_area,
        Some(PapelBaseApp::SemAcesso),
        Some("editor"),
    ))?;
    assert_eq!(err_sem.status, 403);
    assert_eq!(err_sem.codigo, ERRO_APP_ACESSO_NEGADO);

    // Passo 2 positivo: papel customizado prevalece; sem customizado projeta administrador/leitura
    assert_eq!(
        resolver_papel_app(
            &membro,
            &pol_area,
            Some(PapelBaseApp::Operador),
            Some("editor")
        )?,
        "editor"
    );
    assert_eq!(
        resolver_papel_app(&membro, &pol_area, Some(PapelBaseApp::Administrador), None)?,
        "dono"
    );
    assert_eq!(
        resolver_papel_app(&membro, &pol_area, Some(PapelBaseApp::Leitura), None)?,
        "leitor"
    );

    // Passo 3: so_apps default-deny (mesmo com todos_completos) -> 403 acesso.somente_apps
    let so_apps = ContaAcessoApp {
        estado: EstadoConta::Ativa,
        papel: PapelConta::Usuario,
        escopo_acesso: EscopoAcesso::SoApps,
    };
    let pol_todos = PoliticaAppAcesso {
        papeis: vec!["dono".to_owned(), "leitor".to_owned()],
        acesso_padrao: AcessoPadraoApp::TodosCompletos,
        pessoa_tem_acesso_ativo_area: true,
    };
    let err_so = esperar_erro(resolver_papel_app(&so_apps, &pol_todos, None, None))?;
    assert_eq!(err_so.status, 403);
    assert_eq!(err_so.codigo, ERRO_ACESSO_SOMENTE_APPS);
    // Com concessão explícita positiva -> permitido
    assert_eq!(
        resolver_papel_app(&so_apps, &pol_todos, Some(PapelBaseApp::Leitura), None)?,
        "leitor"
    );

    // Passo 4: administrador recebe papeis[0] (salvo papel_custom)
    let admin = ContaAcessoApp {
        estado: EstadoConta::Ativa,
        papel: PapelConta::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
    };
    assert_eq!(resolver_papel_app(&admin, &pol_area, None, None)?, "dono");
    assert_eq!(
        resolver_papel_app(&admin, &pol_area, None, Some("editor"))?,
        "editor"
    );

    // Passo 5: membro sem registro explícito -> lista_explicita/somente_admins 403; area/todos_completos -> papeis[last]
    assert_eq!(
        resolver_papel_app(&membro, &pol_area, None, None)?,
        "leitor"
    );
    let mut pol_fora_area = pol_area.clone();
    pol_fora_area.pessoa_tem_acesso_ativo_area = false;
    assert_eq!(
        esperar_erro(resolver_papel_app(&membro, &pol_fora_area, None, None))?.status,
        403
    );
    for restrito in [
        AcessoPadraoApp::ListaExplicita,
        AcessoPadraoApp::SomenteAdmins,
    ] {
        let mut p = pol_area.clone();
        p.acesso_padrao = restrito;
        assert_eq!(
            esperar_erro(resolver_papel_app(&membro, &p, None, None))?.status,
            403
        );
    }
    assert_eq!(
        resolver_papel_app(&membro, &pol_todos, None, None)?,
        "leitor"
    );

    // Guarda das rotas so_apps (`C4-12.4`, `TC4-08`)
    let aut = vec!["app-a".to_owned()];
    verificar_guarda_so_apps(
        EscopoAcesso::SoApps,
        "GET",
        "/api/v1/apps",
        &aut,
        None,
        None,
    )?;
    verificar_guarda_so_apps(
        EscopoAcesso::SoApps,
        "GET",
        "/api/v1/apps/app-a",
        &aut,
        None,
        None,
    )?;
    verificar_guarda_so_apps(
        EscopoAcesso::SoApps,
        "POST",
        "/api/v1/apps/app-a/bilhete",
        &aut,
        None,
        None,
    )?;
    verificar_guarda_so_apps(
        EscopoAcesso::SoApps,
        "PUT",
        "/api/v1/apps/fixados",
        &aut,
        Some(&["app-a".to_owned()]),
        Some(EscopoAparelho::Operacao),
    )?;
    for (met, rota, fixados, ap) in [
        ("GET", "/api/v1/apps/app-b", None, None),
        ("POST", "/api/v1/apps/app-b/bilhete", None, None),
        ("GET", "/api/v1/apps/manifestos", None, None),
        ("GET", "/api/v1/apps/telas", None, None),
        ("POST", "/api/v1/apps/app-a/publicar", None, None),
        ("GET", "/api/v1/publicados", None, None),
        ("POST", "/api/v1/publicados/site/bilhete", None, None),
        (
            "POST",
            "/api/v1/areas/fin/arquivos/previa-isolada/bilhete",
            None,
            None,
        ),
        ("POST", "/api/v1/conversas/rascunhos/r1/abrir", None, None),
        (
            "PUT",
            "/api/v1/apps/fixados",
            Some(&["app-a".to_owned(), "app-b".to_owned()][..]),
            Some(EscopoAparelho::Operacao),
        ),
        (
            "PUT",
            "/api/v1/apps/fixados",
            Some(&["app-a".to_owned()][..]),
            Some(EscopoAparelho::Leitura),
        ),
    ] {
        let err = esperar_erro(verificar_guarda_so_apps(
            EscopoAcesso::SoApps,
            met,
            rota,
            &aut,
            fixados,
            ap,
        ))?;
        assert_eq!(
            err.status, 403,
            "rota deveria falhar para so_apps: {met} {rota}"
        );
        assert_eq!(err.codigo, ERRO_ACESSO_SOMENTE_APPS);
    }

    // C4-11: Identidade assinada x-nucleo-identidade
    let segredo = [0x42u8; 32];
    let agora = 1_764_500_000i64;
    let payload = construir_payload_identidade(
        DadosIdentidadeApp {
            app: "painel-vendas".to_owned(),
            pessoa: "ana@exemplo.invalid".to_owned(),
            nome: "Ana".to_owned(),
            papel: PapelConta::Usuario,
            papel_app: "operador".to_owned(),
            usuario_so: Some("ana".to_owned()),
            areas: Some(vec![AreaIdentidade {
                id: "comercial".to_owned(),
                nome: "Comercial".to_owned(),
                papel_area: PapelAreaIdentidade::Operador,
            }]),
            sessao_ref: "0123456789abcdef".to_owned(),
        },
        agora,
        Some(60),
    )?;
    let cabecalho = emitir_identidade_assinada(&payload, &segredo)?;

    let verif = verificar_identidade_assinada(&cabecalho, "painel-vendas", &segredo, agora + 30)?;
    assert_eq!(verif.pessoa, "ana@exemplo.invalid");
    assert_eq!(verif.papel, PapelConta::Usuario);
    assert_eq!(verif.papel_app, "operador");
    assert_eq!(verif.areas.as_ref().map(Vec::len), Some(1));

    // Adulteração, slug errado, expirado (> 60s), iat futuro (> agora + 5) -> 401
    let mut adulterado = cabecalho.clone();
    adulterado.push('A');
    assert_eq!(
        esperar_erro(verificar_identidade_assinada(
            &adulterado,
            "painel-vendas",
            &segredo,
            agora
        ))?
        .codigo,
        ERRO_APP_IDENTIDADE_INVALIDA
    );
    assert_eq!(
        esperar_erro(verificar_identidade_assinada(
            &cabecalho,
            "outro-app",
            &segredo,
            agora
        ))?
        .status,
        401
    );
    assert_eq!(
        esperar_erro(verificar_identidade_assinada(
            &cabecalho,
            "painel-vendas",
            &segredo,
            agora + 61
        ))?
        .status,
        401
    );
    assert_eq!(
        esperar_erro(verificar_identidade_assinada(
            &cabecalho,
            "painel-vendas",
            &segredo,
            agora - 6
        ))?
        .status,
        401
    );

    // x-nucleo-tema lista fechada
    assert_eq!(validar_tema_nucleo("claro")?, TemaNucleo::Claro);
    assert_eq!(validar_tema_nucleo("escuro")?, TemaNucleo::Escuro);
    assert_eq!(validar_tema_nucleo("sistema")?, TemaNucleo::Sistema);
    assert_eq!(esperar_erro(validar_tema_nucleo("azul"))?.status, 400);

    // Descarte case-insensitive na entrada (`C4-11.1`)
    let entrada = vec![
        ("X-Nucleo-Identidade".to_owned(), "forjado".to_owned()),
        ("X-NUCLEO-TEMA".to_owned(), "invalido".to_owned()),
        ("x-nucleo-mcp-contexto".to_owned(), "forjado".to_owned()),
        (
            "Authorization".to_owned(),
            "Bearer segredo_aparelho".to_owned(),
        ),
        (
            "Cookie".to_owned(),
            "__Host-motor_web=portal; __Host-app_vendas=sess; irmao=1; tema_local=escuro"
                .to_owned(),
        ),
        ("Accept".to_owned(), "application/json".to_owned()),
    ];
    let filtrados = filtrar_cabecalhos_entrada_app(
        &entrada,
        &["tema_local".to_owned()],
        ModoEntradaProxyApp::Autenticada,
    );
    assert_eq!(
        filtrados,
        vec![
            ("Accept".to_owned(), "application/json".to_owned()),
            ("cookie".to_owned(), "tema_local=escuro".to_owned()),
        ]
    );
    let filtrados_pub = filtrar_cabecalhos_entrada_app(
        &entrada,
        &["tema_local".to_owned()],
        ModoEntradaProxyApp::LeituraPublica,
    );
    assert_eq!(
        filtrados_pub,
        vec![("Accept".to_owned(), "application/json".to_owned())]
    );
    Ok(())
}

// ── 6. C4-27 / C4-28: Publicados (slug, foto, aovivo, docker e porta EP11-03) ───────────────

#[test]
fn c4_27_c4_28_publicados_slug_modos_docker_e_porta_ep11_03() -> Res {
    // Slug: 1..=41, sem reservados/pv*/colisão
    validar_slug_publicado("proposta-q4-2026", &["vendas".to_owned()], &[])?;
    assert_eq!(
        esperar_erro(validar_slug_publicado("pv12345", &[], &[]))?.codigo,
        ERRO_PUBLICADO_SLUG_INVALIDO
    );
    assert_eq!(
        esperar_erro(validar_slug_publicado("portal", &[], &[]))?.codigo,
        ERRO_PUBLICADO_SLUG_INVALIDO
    );
    assert_eq!(
        esperar_erro(validar_slug_publicado(&"a".repeat(42), &[], &[]))?.codigo,
        ERRO_PUBLICADO_SLUG_INVALIDO
    );
    assert_eq!(
        esperar_erro(validar_slug_publicado(
            "vendas",
            &["vendas".to_owned()],
            &[]
        ))?
        .codigo,
        ERRO_PUBLICADO_COLISAO_SLUG
    );

    // Modo foto: extensão, <= 200 itens, <= 50 MiB, recusa .git/trancados/nucleo-play.json/symlink
    let total = validar_snapshot_foto(
        "landing/index.html",
        &[
            ItemSnapshotFoto {
                caminho_rel: "landing/index.html".to_owned(),
                tamanho_bytes: 2_048,
                eh_symlink: false,
            },
            ItemSnapshotFoto {
                caminho_rel: "landing/estilo.css".to_owned(),
                tamanho_bytes: 1_024,
                eh_symlink: false,
            },
        ],
    )?;
    assert_eq!(total, 3_072);
    assert_eq!(
        esperar_erro(validar_snapshot_foto(
            "landing/script.sh",
            &[ItemSnapshotFoto {
                caminho_rel: "landing/script.sh".to_owned(),
                tamanho_bytes: 100,
                eh_symlink: false,
            }]
        ))?
        .codigo,
        ERRO_PUBLICADO_EXTENSAO_NAO_PERMITIDA
    );

    let muitos: Vec<ItemSnapshotFoto> = (0..=MAX_ITENS_FOTO)
        .map(|i| ItemSnapshotFoto {
            caminho_rel: format!("dir/arq_{i}.png"),
            tamanho_bytes: 10,
            eh_symlink: false,
        })
        .collect();
    assert_eq!(
        esperar_erro(validar_snapshot_foto("dir/index.html", &muitos))?.codigo,
        ERRO_PUBLICADO_LIMITE_ITENS
    );
    assert_eq!(
        esperar_erro(validar_snapshot_foto(
            "dir/index.html",
            &[ItemSnapshotFoto {
                caminho_rel: "dir/video.mp4".to_owned(),
                tamanho_bytes: MAX_TAMANHO_FOTO_BYTES + 1,
                eh_symlink: false,
            }]
        ))?
        .codigo,
        ERRO_PUBLICADO_TAMANHO_EXCEDIDO
    );
    for proibido in [
        ".git/config",
        "dir/.env",
        "dir/.secrets/token.txt",
        "dir/nucleo-play.json",
        "dir/chave.pem",
        "dir/id_rsa",
    ] {
        assert!(eh_caminho_proibido_publicado(proibido));
        assert_eq!(
            esperar_erro(validar_snapshot_foto(
                "dir/index.html",
                &[ItemSnapshotFoto {
                    caminho_rel: proibido.to_owned(),
                    tamanho_bytes: 10,
                    eh_symlink: false,
                }]
            ))?
            .codigo,
            ERRO_PUBLICADO_CAMINHO_PROIBIDO
        );
    }

    // Modo aovivo: exige subpasta real, proíbe raiz / ./ / ../ / /./ / /. / ocultos
    validar_origem_aovivo(
        "site/index.html",
        &["index.html".to_owned(), "css/app.css".to_owned()],
    )?;
    for orig_ruim in [
        "index.html",
        "./index.html",
        "../site/index.html",
        "site/./index.html",
        "site/.",
        ".oculta/index.html",
        "site/.env",
    ] {
        let err = esperar_erro(validar_origem_aovivo(orig_ruim, &[]))?;
        assert_eq!(
            err.status, 400,
            "aovivo deveria recusar com 400: {orig_ruim}"
        );
        assert_eq!(err.codigo, ERRO_PUBLICADO_ORIGEM_INVALIDA);
    }
    assert_eq!(
        esperar_erro(validar_origem_aovivo("site/nucleo-play.json", &[]))?.codigo,
        ERRO_PUBLICADO_CAMINHO_PROIBIDO
    );
    validar_requisicao_aovivo("/index.html", &["index.html".to_owned()])?;
    assert_eq!(
        esperar_erro(validar_requisicao_aovivo(
            "/../segredo",
            &["index.html".to_owned()]
        ))?
        .status,
        404
    );
    assert_eq!(
        esperar_erro(validar_requisicao_aovivo("/.env", &[".env".to_owned()]))?.status,
        404
    );

    // Modo docker: 127.0.0.1, recursos, hibernação 7d e wake só após auth + PUB-15
    let docker_ok = ConfigPublicadoDocker {
        bind_host: "127.0.0.1".to_owned(),
        porta_local: 19000,
        container_nome: "pub-metabase".to_owned(),
        memoria_max_mb: 512,
        cpu_quota_pct: 100,
        hibernar_inativo: true,
    };
    validar_publicado_docker(&docker_ok, &[18080])?;
    let mut docker_0000 = docker_ok.clone();
    docker_0000.bind_host = "0.0.0.0".to_owned();
    assert_eq!(
        esperar_erro(validar_publicado_docker(&docker_0000, &[]))?.codigo,
        ERRO_PUBLICADO_BIND_NAO_LOOPBACK
    );
    assert_eq!(
        esperar_erro(validar_publicado_docker(&docker_ok, &[19000]))?.codigo,
        ERRO_PUBLICADO_COLISAO_PORTA
    );
    let mut docker_mem = docker_ok.clone();
    docker_mem.memoria_max_mb = 32;
    assert_eq!(
        esperar_erro(validar_publicado_docker(&docker_mem, &[]))?.codigo,
        ERRO_PUBLICADO_RECURSOS_INVALIDOS
    );

    let agora = 1_765_000_000i64;
    assert!(deve_hibernar_docker(
        ModoPublicado::Docker,
        EstadoPublicado::Ativo,
        true,
        Some(agora - DOCKER_HIBERNACAO_S - 1),
        agora - DOCKER_HIBERNACAO_S - 10,
        agora,
    ));
    assert!(!deve_hibernar_docker(
        ModoPublicado::Porta,
        EstadoPublicado::Ativo,
        true,
        Some(agora - DOCKER_HIBERNACAO_S - 100),
        agora - DOCKER_HIBERNACAO_S - 200,
        agora,
    ));

    // Wake gate: visitante anônimo nunca acorda publicado publico sem aprovação PUB-15
    let cfg_docker_pub = ConfigHashPublicado {
        slug: "demo-docker".to_owned(),
        modo: ModoPublicado::Docker,
        visibilidade: VisibilidadePublicado::Publico,
        versao_senha: 1,
        dominio_proprio: None,
        origem_rel: "docker/demo".to_owned(),
        arquivos_permitidos: vec![],
        porta_local: Some(19000),
        permitir_embed_midia: false,
        permitir_indexacao: false,
    };
    let sem_pub15 = EstadoAprovacaoPublicado {
        config: cfg_docker_pub.clone(),
        aprovacao_hash_sha256: None,
    };
    assert_eq!(
        esperar_erro(pode_acordar_docker_hibernado(
            &sem_pub15,
            EstadoPublicado::Hibernado,
            false,
            false
        ))?
        .status,
        401
    );
    let com_pub15 = EstadoAprovacaoPublicado {
        aprovacao_hash_sha256: Some(calcular_config_hash_sha256(&cfg_docker_pub)),
        config: cfg_docker_pub,
    };
    assert!(pode_acordar_docker_hibernado(
        &com_pub15,
        EstadoPublicado::Hibernado,
        false,
        false
    )?);

    // Modo porta (`EP11-03` ampliada)
    for &p in PORTAS_PROIBIDAS_ABSOLUTAS
        .iter()
        .chain(PORTAS_RESTRITAS_C11_16_4.iter())
    {
        assert!(eh_porta_proibida_ou_restrita(p));
        let err = esperar_erro(validar_publicado_porta(
            &ConfigPublicadoPorta {
                bind_host: "127.0.0.1".to_owned(),
                porta_local: p,
                container_nome: None,
                visibilidade: VisibilidadePublicado::Time,
                confirmar_servico_proprio_ou_publico: None,
                hibernar_inativo_solicitado: Some(true),
            },
            &[],
            &[],
        ))?;
        assert_eq!(
            err.status, 400,
            "porta restrita/proibida deveria dar 400: {p}"
        );
        assert_eq!(err.codigo, ERRO_PUBLICADO_PORTA_RESTRITA);
    }

    // Porta privilegiada < 1024 fora da lista restrita -> 400 publicado.porta_invalida
    assert_eq!(
        esperar_erro(validar_publicado_porta(
            &ConfigPublicadoPorta {
                bind_host: "127.0.0.1".to_owned(),
                porta_local: 80,
                container_nome: None,
                visibilidade: VisibilidadePublicado::Time,
                confirmar_servico_proprio_ou_publico: None,
                hibernar_inativo_solicitado: None,
            },
            &[],
            &[]
        ))?
        .codigo,
        ERRO_PUBLICADO_PORTA_INVALIDA
    );

    // Exposição publico/senha sem confirmar_servico_proprio_ou_publico: true -> 422
    for vis in [VisibilidadePublicado::Publico, VisibilidadePublicado::Senha] {
        let err = esperar_erro(validar_publicado_porta(
            &ConfigPublicadoPorta {
                bind_host: "127.0.0.1".to_owned(),
                porta_local: 19500,
                container_nome: None,
                visibilidade: vis,
                confirmar_servico_proprio_ou_publico: Some(false),
                hibernar_inativo_solicitado: Some(true),
            },
            &[],
            &[],
        ))?;
        assert_eq!(err.status, 422);
        assert_eq!(err.codigo, ERRO_PUBLICADO_CONFIRMACAO_SERVICO_OBRIGATORIA);
    }

    // Modo porta válido força hibernar_inativo = false mesmo se solicitado true
    let porta_ok = validar_publicado_porta(
        &ConfigPublicadoPorta {
            bind_host: "127.0.0.1".to_owned(),
            porta_local: 19500,
            container_nome: None,
            visibilidade: VisibilidadePublicado::Publico,
            confirmar_servico_proprio_ou_publico: Some(true),
            hibernar_inativo_solicitado: Some(true),
        },
        &[3000],
        &[18080],
    )?;
    assert!(!porta_ok.hibernar_inativo);
    assert_eq!(porta_ok.porta_local, 19500);
    Ok(())
}

// ── 7. C4-29 / C4-30: Visibilidade, Rate-limit IPv6 /64, X-Robots-Tag e PUB-15 ──────────────

#[test]
fn c4_29_c4_30_senha_rate_limit_ipv6_64_robots_e_pub15() -> Res {
    // Senha 6..=200 chars UTF-8 (multibyte conta por caractere, não bytes)
    validar_senha_publicado("áéíóú1")?; // 6 chars UTF-8
    assert_eq!(
        esperar_erro(validar_senha_publicado("12345"))?.codigo,
        ERRO_PUBLICADO_SENHA_INVALIDA
    );
    assert_eq!(
        esperar_erro(validar_senha_publicado(&"é".repeat(201)))?.codigo,
        ERRO_PUBLICADO_SENHA_INVALIDA
    );
    validar_senha_publicado(&"é".repeat(200))?;

    // Rate-limit: normalização ::ffff:a.b.c.d e agrupamento IPv6 /64
    let ip_v4: IpAddr = "203.0.113.42".parse()?;
    let ip_mapped: IpAddr = "::ffff:203.0.113.42".parse()?;
    assert_eq!(chave_rate_limit_ip(ip_v4), "203.0.113.42");
    assert_eq!(chave_rate_limit_ip(ip_mapped), "203.0.113.42");

    let ip6_a: IpAddr = "2001:db8:abcd:12::1".parse()?;
    let ip6_b: IpAddr = "2001:db8:abcd:12:ffff:ffff:ffff:ffff".parse()?;
    let ip6_outro: IpAddr = "2001:db8:abcd:13::1".parse()?;
    assert_eq!(chave_rate_limit_ip(ip6_a), "2001:db8:abcd:12::/64");
    assert_eq!(chave_rate_limit_ip(ip6_a), chave_rate_limit_ip(ip6_b));
    assert_ne!(chave_rate_limit_ip(ip6_a), chave_rate_limit_ip(ip6_outro));

    // 10 falhas na janela -> 11ª bloqueada com 429 + retry_after_s; após 900s reseta
    let t0 = 1_765_000_000i64;
    let mut est = None;
    for i in 0..10 {
        verificar_bloqueio_senha(est.as_ref(), t0 + i).map_err(|b| b.erro)?;
        est = Some(registrar_falha_senha(est.as_ref(), t0 + i));
    }
    let bloq = match verificar_bloqueio_senha(est.as_ref(), t0 + 10) {
        Ok(()) => return Err("11ª tentativa deveria ser bloqueada com 429".into()),
        Err(b) => b,
    };
    assert_eq!(bloq.erro.status, 429);
    assert_eq!(bloq.erro.codigo, ERRO_PUBLICADO_LIMITE_TENTATIVAS_SENHA);
    assert!(bloq.retry_after_s > 0 && bloq.retry_after_s <= 900);
    // Após janela de 900 s -> desbloqueado
    verificar_bloqueio_senha(est.as_ref(), t0 + 900).map_err(|b| b.erro)?;

    // Flags indexacao / embed_midia só em publico
    assert_eq!(
        esperar_erro(validar_flags_visibilidade(
            VisibilidadePublicado::Time,
            true,
            false
        ))?
        .codigo,
        ERRO_PUBLICADO_INDEXACAO_NAO_PERMITIDA
    );

    // PUB-15: canonização de arquivos_permitidos_json + hash determinístico + fallback fail-closed
    assert_eq!(
        canonizar_arquivos_permitidos_json(&[
            "z.js".to_owned(),
            "a.css".to_owned(),
            "a.css".to_owned()
        ]),
        r#"["a.css","z.js"]"#
    );

    let cfg_a = ConfigHashPublicado {
        slug: "catalogo".to_owned(),
        modo: ModoPublicado::Aovivo,
        visibilidade: VisibilidadePublicado::Publico,
        versao_senha: 1,
        dominio_proprio: Some("catalogo.cliente.com.br".to_owned()),
        origem_rel: "catalogo/index.html".to_owned(),
        arquivos_permitidos: vec!["b.js".to_owned(), "a.css".to_owned()],
        porta_local: None,
        permitir_embed_midia: true,
        permitir_indexacao: true,
    };
    let mut cfg_b = cfg_a.clone();
    cfg_b.arquivos_permitidos = vec!["a.css".to_owned(), "b.js".to_owned()];
    let hash_a = calcular_config_hash_sha256(&cfg_a);
    let hash_b = calcular_config_hash_sha256(&cfg_b);
    assert_eq!(hash_a, hash_b);
    assert_eq!(hash_a.len(), 64);

    // Sem aprovação -> cai em time + pendente_liberacao=true + X-Robots-Tag: noindex, nofollow
    let sem_aprov = exposicao_externa_autorizada(&EstadoAprovacaoPublicado {
        config: cfg_a.clone(),
        aprovacao_hash_sha256: None,
    });
    assert!(!sem_aprov.exposicao_externa_autorizada);
    assert!(sem_aprov.pendente_liberacao);
    assert_eq!(sem_aprov.visibilidade_efetiva, VisibilidadePublicado::Time);
    assert!(!sem_aprov.dominio_proprio_ativo);
    assert!(!sem_aprov.permitir_indexacao_efetivo);
    assert_eq!(
        cabecalho_robots_publicado(&sem_aprov),
        Some("noindex, nofollow")
    );

    // Com aprovação exata -> liberado e indexável
    let com_aprov = exposicao_externa_autorizada(&EstadoAprovacaoPublicado {
        config: cfg_a.clone(),
        aprovacao_hash_sha256: Some(hash_a.clone()),
    });
    assert!(com_aprov.exposicao_externa_autorizada);
    assert!(!com_aprov.pendente_liberacao);
    assert_eq!(
        com_aprov.visibilidade_efetiva,
        VisibilidadePublicado::Publico
    );
    assert!(com_aprov.dominio_proprio_ativo);
    assert!(com_aprov.permitir_embed_midia_efetivo);
    assert!(com_aprov.permitir_indexacao_efetivo);
    assert_eq!(cabecalho_robots_publicado(&com_aprov), None);

    // Alterou origem_rel mantendo hash antigo -> hash diverge e cai em time!
    let mut cfg_alterada = cfg_a.clone();
    cfg_alterada.origem_rel = "outro/index.html".to_owned();
    let apos_mudanca = exposicao_externa_autorizada(&EstadoAprovacaoPublicado {
        config: cfg_alterada.clone(),
        aprovacao_hash_sha256: Some(hash_a.clone()),
    });
    assert!(!apos_mudanca.exposicao_externa_autorizada);
    assert!(apos_mudanca.pendente_liberacao);
    assert_eq!(
        apos_mudanca.visibilidade_efetiva,
        VisibilidadePublicado::Time
    );
    assert_eq!(
        esperar_erro(validar_liberacao_pub15(&hash_a, &cfg_alterada))?.codigo,
        ERRO_PUBLICADO_HASH_DIVERGENTE
    );
    Ok(())
}

// ── 8. C4-31: Domínio próprio + PSL bidirecional + anti-SSRF R12 ────────────────────────────

#[test]
fn c4_31_dominio_proprio_psl_e_ssrf() -> Res {
    let nucleo = dominios_base_validos()?;
    let ip_publico: IpAddr = "93.184.216.34".parse()?;

    // Domínio próprio válido (normalizado para minúsculas)
    let dom = validar_dominio_proprio_publicado(
        "Ofertas.ClienteExterno.Com.BR",
        &nucleo,
        &["outro.parceiro.com".to_owned()],
        &[ip_publico],
    )?;
    assert_eq!(dom, "ofertas.clienteexterno.com.br");

    // Domínio já em uso -> 409 publicado.dominio_em_uso
    assert_eq!(
        esperar_erro(validar_dominio_proprio_publicado(
            "outro.parceiro.com",
            &nucleo,
            &["outro.parceiro.com".to_owned()],
            &[ip_publico],
        ))?
        .codigo,
        ERRO_PUBLICADO_DOMINIO_EM_USO
    );

    // Sintaxe inválida (porta, caminho, curinga, IP literal, > 253) -> 400 publicado.dominio_invalido
    for inv in [
        "site.com:443",
        "site.com/caminho",
        "*.site.com",
        "93.184.216.34",
        "::1",
        &format!("{}.com", "a".repeat(64)),
    ] {
        assert_eq!(
            esperar_erro(validar_dominio_proprio_publicado(
                inv,
                &nucleo,
                &[],
                &[ip_publico]
            ))?
            .codigo,
            ERRO_PUBLICADO_DOMINIO_INVALIDO,
            "sintaxe inválida: {inv}"
        );
    }

    // Isolamento bidirecional + eTLD+1 contra os 3 domínios do núcleo -> 400 publicado.dominio_reservado
    for reservado in [
        "portal.empresa.com.br",
        "sub.portal.empresa.com.br",
        "empresa.com.br",       // domínio-pai do portal
        "outro.empresa.com.br", // mesmo eTLD+1 do portal
        "apps.empresa-apps.com.br",
        "x.empresa-apps.com.br", // mesmo eTLD+1 de apps
        "empresa-pub.com.br",    // domínio-pai de publicados
    ] {
        let err = esperar_erro(validar_dominio_proprio_publicado(
            reservado,
            &nucleo,
            &[],
            &[ip_publico],
        ))?;
        assert_eq!(err.status, 400, "reservado: {reservado}");
        assert_eq!(err.codigo, ERRO_PUBLICADO_DOMINIO_RESERVADO);
    }

    // TLDs locais/especiais -> 400 publicado.dominio_ssrf_recusado
    for local in [
        "teste.localhost",
        "impressora.local",
        "metadata.google.internal",
        "exemplo.invalid",
        "1.0.0.127.in-addr.arpa",
    ] {
        let err = esperar_erro(validar_dominio_proprio_publicado(
            local,
            &nucleo,
            &[],
            &[ip_publico],
        ))?;
        assert_eq!(err.status, 400, "local: {local}");
        assert_eq!(err.codigo, ERRO_PUBLICADO_DOMINIO_SSRF_RECUSADO);
    }

    // IPs privados, loopback, CGNAT, link-local, ULA, multicast, ::ffff:0:0/96 e 64:ff9b::/96 -> 400 SSRF
    for ip_str in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:93.184.216.34", // todo ::ffff:0:0/96 é recusado em C4-31.1
        "64:ff9b::127.0.0.1",
        "64:ff9b::93.184.216.34", // todo 64:ff9b::/96 é recusado em C4-31.1
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
    ] {
        let ip: IpAddr = ip_str.parse()?;
        assert!(
            ip_proibido_dominio_proprio(ip),
            "IP deveria ser proibido: {ip_str}"
        );
        // Mesmo misturado a um IP público, deve recusar (defesa contra DNS rebinding / multi-A)
        let err = esperar_erro(validar_ips_dominio_proprio(&[ip_publico, ip]))?;
        assert_eq!(err.status, 400);
        assert_eq!(err.codigo, ERRO_PUBLICADO_DOMINIO_SSRF_RECUSADO);
    }

    // Lista de IPs vazia -> 400 SSRF
    assert_eq!(
        esperar_erro(validar_ips_dominio_proprio(&[]))?.codigo,
        ERRO_PUBLICADO_DOMINIO_SSRF_RECUSADO
    );

    // Garantia de serialização 100% snake_case nos contratos públicos do C4
    let json_erro = serde_json::to_value(ErroC4::entrada_invalida(
        ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS,
        "teste",
    ))?;
    assert!(json_erro.get("pode_repetir").is_some());
    assert!(json_erro.get("podeRepetir").is_none());
    let mut mapa_vazio = BTreeMap::new();
    mapa_vazio.insert("k", "v");
    assert_eq!(mapa_vazio.len(), 1);
    Ok(())
}

// ── 9. Regressão cirúrgica R2 (auditoria: 1 médio + 4 baixos) ─────────────────────────

#[test]
fn r2_auditoria_2258_todos_os_5_achados() -> Res {
    // 1. [MÉDIO] filtrar_cookies_entrada: preserva __Host-* próprios do app (ex.: __Host-csrf),
    //    remove reservados do núcleo e exige allowlist cookies_proprios para cookies sem __Host-
    //    (inclusive __Secure-*).
    let filtrado_app = filtrar_cookies_entrada(
        Some("__Host-csrf=1; __Host-app_sess=secret; tema_local=x; lixo=1"),
        &["tema_local".to_owned()],
        false,
    );
    assert_eq!(filtrado_app.as_deref(), Some("__Host-csrf=1; tema_local=x"));
    let filtrado_extra = filtrar_cookies_entrada(
        Some(
            "__Host-csrf=1; __Host-motor_web=p; __Host-pub_x=2; __Host-previa_pv1=3; __Secure-motor_midia=4; __Secure-irmao=5; tema_local=x",
        ),
        &["tema_local".to_owned()],
        false,
    );
    assert_eq!(
        filtrado_extra.as_deref(),
        Some("__Host-csrf=1; tema_local=x")
    );
    assert!(
        filtrar_cookies_entrada(
            Some("__Host-csrf=1; tema_local=x"),
            &["tema_local".to_owned()],
            true,
        )
        .is_none()
    );

    // 2. [BAIXO] Janela deslizante real de 900 s em publicados (cenário da auditoria + recuo de relógio)
    let t0 = 1_765_100_000i64;
    // 1 falha em t0
    verificar_bloqueio_senha(None, t0).map_err(|b| b.erro)?;
    let mut est = Some(registrar_falha_senha(None, t0));
    // 9 falhas em t0 + 899 (total 10 na janela [t0..=t0+899])
    for _ in 0..9 {
        verificar_bloqueio_senha(est.as_ref(), t0 + 899).map_err(|b| b.erro)?;
        est = Some(registrar_falha_senha(est.as_ref(), t0 + 899));
    }
    // Nova tentativa imediata em t0 + 899 bloqueada (Retry-After = 1s até t0 expirar)
    let b_899 = match verificar_bloqueio_senha(est.as_ref(), t0 + 899) {
        Ok(()) => return Err("deveria bloquear em t0+899 após 10 falhas".into()),
        Err(b) => b,
    };
    assert_eq!(b_899.erro.status, 429);
    assert_eq!(b_899.retry_after_s, 1);

    // Em t0 + 900, apenas a falha de t0 expira; as 9 de t0 + 899 permanecem ativas!
    // Registra a 1ª falha em t0 + 900 (10ª na janela deslizante [t0+1..=t0+900]).
    verificar_bloqueio_senha(est.as_ref(), t0 + 900).map_err(|b| b.erro)?;
    est = Some(registrar_falha_senha(est.as_ref(), t0 + 900));
    // A 11ª tentativa dentro da janela deslizante em t0 + 900 DEVE bloquear com Retry-After = 899!
    let b_900 = match verificar_bloqueio_senha(est.as_ref(), t0 + 900) {
        Ok(()) => {
            return Err("11ª tentativa na janela deslizante em t0+900 deveria bloquear".into());
        }
        Err(b) => b,
    };
    assert_eq!(b_900.erro.status, 429);
    assert_eq!(b_900.erro.codigo, ERRO_PUBLICADO_LIMITE_TENTATIVAS_SENHA);
    assert_eq!(b_900.retry_after_s, 899);
    // Só libera quando as 9 falhas de t0 + 899 saírem da janela (t0 + 899 + 900 = t0 + 1799)
    verificar_bloqueio_senha(est.as_ref(), t0 + 1799).map_err(|b| b.erro)?;

    // Recuo de relógio de 1 dia (fail-closed): timestamps futuros contam como `agora` (mantém
    // bloqueado) e Retry-After permanece limitado estritamente a 1..=900.
    let t_recuo = t0 - 86_400;
    let b_recuo_est = match verificar_bloqueio_senha(est.as_ref(), t_recuo) {
        Ok(()) => {
            return Err("recuo de relógio após 10 falhas deve manter bloqueio fail-closed".into());
        }
        Err(b) => b,
    };
    assert_eq!(b_recuo_est.erro.status, 429);
    assert!((1..=900).contains(&b_recuo_est.retry_after_s));

    let estado_misto = EstadoTentativasSenha {
        falhas_em: {
            let mut v = vec![t_recuo; 10];
            v.push(t0 + 86_400); // futuro corrompido
            v
        },
    };
    let b_recuo = match verificar_bloqueio_senha(Some(&estado_misto), t_recuo) {
        Ok(()) => return Err("10 falhas atuais em t_recuo deveriam bloquear".into()),
        Err(b) => b,
    };
    assert_eq!(b_recuo.erro.status, 429);
    assert!((1..=900).contains(&b_recuo.retry_after_s));

    // 3. [BAIXO] Segmento `.` recusado em validar_rota_publica_app e caminho_casa_prefixo
    for seg_ponto in ["/", "/.", "/./", "/api/.", "/api/./", "/x/./y", "/./admin"] {
        let mut j = manifesto_valido_json();
        j["rotas_publicas"] = serde_json::json!([
            {"prefixo": seg_ponto, "metodos": ["POST"], "tipo": "webhook"}
        ]);
        let err = esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(&j)?))?;
        assert_eq!(
            err.codigo, ERRO_APP_ROTA_PUBLICA_INVALIDA,
            "rota pública com segmento ponto deveria falhar: {seg_ponto}"
        );
        assert!(
            !caminho_casa_prefixo(seg_ponto, "/api"),
            "caminho_casa_prefixo deveria recusar: {seg_ponto}"
        );
    }
    assert!(!caminho_casa_prefixo("/webhooks/./stripe", "/webhooks"));
    assert!(!caminho_casa_prefixo("/webhooks/%2e/stripe", "/webhooks"));
    assert!(!caminho_casa_prefixo("/webhooks/%252e/stripe", "/webhooks"));
    assert!(!caminho_casa_prefixo("/webhooks/stripe", "/webhooks/."));
    // Ponto legítimo dentro de nome de segmento segue permitido
    assert!(caminho_casa_prefixo(
        "/webhooks/v1.0/eventos",
        "/webhooks/v1.0"
    ));

    // 4. [BAIXO] Tabela PSL: com.cl, mod.uk, wordpress.com e railway.app removidos;
    //    co.cl e up.railway.app presentes.
    assert_eq!(extrair_etld_mais_um("portal.com.cl")?, "com.cl");
    assert_eq!(extrair_etld_mais_um("apps.com.cl")?, "com.cl");
    let err_cl = esperar_erro(validar_dominios_hospedagem(
        &ConfiguracaoDominiosHospedagem {
            dominio_portal: "portal.com.cl".to_owned(),
            dominio_apps: "apps.com.cl".to_owned(),
            dominio_publicados: Some("pub.outro-cl.cl".to_owned()),
        },
        &[],
    ))?;
    assert_eq!(err_cl.status, 400);
    assert_eq!(err_cl.codigo, ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS);

    assert!(dominios_colidem_ou_mesmo_etld(
        "a.wordpress.com",
        "b.wordpress.com"
    )?);
    assert!(dominios_colidem_ou_mesmo_etld(
        "a.railway.app",
        "b.railway.app"
    )?);
    assert!(dominios_colidem_ou_mesmo_etld("a.mod.uk", "b.mod.uk")?);
    assert!(!dominios_colidem_ou_mesmo_etld(
        "site-a.co.cl",
        "site-b.co.cl"
    )?);
    assert!(!dominios_colidem_ou_mesmo_etld(
        "app-a.up.railway.app",
        "app-b.up.railway.app"
    )?);

    // 5. [BAIXO] Authorization em rotas tipo webhook vs rotas autenticadas/leitura_publica
    let hdrs_webhook_basic = vec![
        ("X-Nucleo-Identidade".to_owned(), "forjado".to_owned()),
        ("DPoP".to_owned(), "prova_dpop".to_owned()),
        (
            "Cookie".to_owned(),
            "__Host-csrf=1; __Host-app_vendas=sess; tema_local=x".to_owned(),
        ),
        (
            "Authorization".to_owned(),
            "Basic YWR5ZW46c2VncmVkbw==".to_owned(),
        ),
        ("X-Stripe-Signature".to_owned(), "t=1,v1=abc".to_owned()),
    ];
    let wh_basic = filtrar_cabecalhos_entrada_app(
        &hdrs_webhook_basic,
        &["tema_local".to_owned()],
        ModoEntradaProxyApp::Webhook,
    );
    assert_eq!(
        wh_basic,
        vec![
            (
                "Authorization".to_owned(),
                "Basic YWR5ZW46c2VncmVkbw==".to_owned(),
            ),
            ("X-Stripe-Signature".to_owned(), "t=1,v1=abc".to_owned()),
        ]
    );

    // Em webhook, Authorization: Bearer do núcleo ainda é removido (TC4-04 / C4-11.1)
    let hdrs_webhook_bearer = vec![
        ("Authorization".to_owned(), "Bearer tok_aparelho".to_owned()),
        ("Cookie".to_owned(), "__Host-motor_web=portal".to_owned()),
        ("Content-Type".to_owned(), "application/json".to_owned()),
    ];
    let wh_bearer =
        filtrar_cabecalhos_entrada_app(&hdrs_webhook_bearer, &[], ModoEntradaProxyApp::Webhook);
    assert_eq!(
        wh_bearer,
        vec![("Content-Type".to_owned(), "application/json".to_owned())]
    );

    // Em rota autenticada, Authorization (Basic ou Bearer) e DPoP são sempre descartados,
    // enquanto __Host-csrf e cookies_proprios seguem preservados.
    let auth_out = filtrar_cabecalhos_entrada_app(
        &hdrs_webhook_basic,
        &["tema_local".to_owned()],
        ModoEntradaProxyApp::Autenticada,
    );
    assert_eq!(
        auth_out,
        vec![
            ("X-Stripe-Signature".to_owned(), "t=1,v1=abc".to_owned()),
            (
                "cookie".to_owned(),
                "__Host-csrf=1; tema_local=x".to_owned()
            ),
        ]
    );

    Ok(())
}

// ── 10. Regressão cirúrgica R3 (auditoria: B1, B2, B3 e nit recuo de relógio) ─────────

#[test]
fn r3_auditoria_2258_b1_b2_b3_e_recuo_relogio() -> Res {
    // B1: OPTIONS cross-origin fail-closed em /_nucleo/* e caminhos com `.`, `..`, `%2e`, `%252e`, `//`
    for caminho in [
        "/_nucleo/ponte/x",
        "/_nucleo/ponte/%252e/x",
        "/_NUCLEO/ponte/x",
        "/_nucleo",
        "/./x",
        "/%2e/x",
        "/.",
        "//x",
        "/../x",
    ] {
        let err = esperar_erro(verificar_mutacao_proxy(&ContextoMutacaoProxy {
            metodo: "OPTIONS".to_owned(),
            caminho: caminho.to_owned(),
            origem_propria_host: "https://vendas.apps.exemplo-apps.invalid".to_owned(),
            origin: Some("https://evil.example".to_owned()),
            sec_fetch_site: Some("cross-site".to_owned()),
            tipo_host: TipoHostIsolado::App,
            rotas_publicas: vec![],
        }))?;
        assert_eq!(
            err.status, 403,
            "OPTIONS cross-origin deveria retornar 403 para {caminho}"
        );
        assert_eq!(err.codigo, ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA);
    }

    // B2: cookies_proprios permite __Secure-* não-reservado e bloqueia __Secure-motor_midia e __Host-*
    let mut j_sec_ok = manifesto_valido_json();
    j_sec_ok["cookies_proprios"] =
        serde_json::json!(["__Secure-sess", "__Secure-authjs.session-token"]);
    let m_sec = parsear_e_validar_manifesto_app(&serde_json::to_vec(&j_sec_ok)?)?;
    let ck_sec = filtrar_cookies_entrada(
        Some("__Secure-sess=abc; __Secure-motor_midia=proibido; outro=1"),
        &m_sec.cookies_proprios,
        false,
    );
    assert_eq!(ck_sec.as_deref(), Some("__Secure-sess=abc"));

    for cookie_proibido in ["__Secure-motor_midia", "__Host-x"] {
        let mut j_bad = manifesto_valido_json();
        j_bad["cookies_proprios"] = serde_json::json!([cookie_proibido]);
        let err = esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(
            &j_bad,
        )?))?;
        assert_eq!(
            err.status, 400,
            "cookies_proprios deveria recusar {cookie_proibido}"
        );
        assert_eq!(err.codigo, ERRO_APP_MANIFESTO_INVALIDO);
    }

    // B3: `%` e `;` recusados em rotas_publicas e cartoes_prefixos
    for pref_b3 in ["/%61pi/", "/a%70i/", "/api;/", "/.;/"] {
        let mut j_rp = manifesto_valido_json();
        j_rp["rotas_publicas"] = serde_json::json!([
            {"prefixo": pref_b3, "metodos": ["POST"], "tipo": "webhook"}
        ]);
        let err_rp = esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(&j_rp)?))?;
        assert_eq!(
            err_rp.status, 400,
            "rotas_publicas deveria recusar {pref_b3}"
        );
        assert_eq!(err_rp.codigo, ERRO_APP_ROTA_PUBLICA_INVALIDA);

        let mut j_ct = manifesto_valido_json();
        j_ct["cartoes_prefixos"] = serde_json::json!([pref_b3]);
        let err_ct = esperar_erro(parsear_e_validar_manifesto_app(&serde_json::to_vec(&j_ct)?))?;
        assert_eq!(
            err_ct.status, 400,
            "cartoes_prefixos deveria recusar {pref_b3}"
        );
        assert_eq!(err_ct.codigo, ERRO_APP_MANIFESTO_INVALIDO);
    }

    // Nit: recuo de relógio de 1 s após 10 falhas mantém bloqueio; recuo de 1 dia limita Retry-After <= 900
    let t0 = 1_765_200_000i64;
    let mut est = None;
    for _ in 0..10 {
        verificar_bloqueio_senha(est.as_ref(), t0).map_err(|b| b.erro)?;
        est = Some(registrar_falha_senha(est.as_ref(), t0));
    }
    let bloq_1s = match verificar_bloqueio_senha(est.as_ref(), t0 - 1) {
        Ok(()) => return Err("recuo de 1 s após 10 falhas deve manter bloqueado".into()),
        Err(b) => b,
    };
    assert_eq!(bloq_1s.erro.status, 429);
    assert_eq!(bloq_1s.erro.codigo, ERRO_PUBLICADO_LIMITE_TENTATIVAS_SENHA);
    assert_eq!(bloq_1s.retry_after_s, 900);

    let bloq_1d = match verificar_bloqueio_senha(est.as_ref(), t0 - 86_400) {
        Ok(()) => return Err("recuo de 1 dia após 10 falhas deve manter bloqueado".into()),
        Err(b) => b,
    };
    assert_eq!(bloq_1d.erro.status, 429);
    assert!((1..=900).contains(&bloq_1d.retry_after_s));

    Ok(())
}

///  : `mesmo_site_aceito` aceita os três hosts irmãos no mesmo eTLD+1 e só
/// eles; pai e filho seguem recusados, e a colisão com domínio próprio segue estrita.
#[test]
fn mesmo_site_aceito_so_irmaos() -> Res {
    let cfg = |portal: &str, apps: &str, publicados: Option<&str>| ConfiguracaoDominiosHospedagem {
        dominio_portal: portal.to_owned(),
        dominio_apps: apps.to_owned(),
        dominio_publicados: publicados.map(str::to_owned),
    };
    let irma = cfg(
        "corppane.exemplo.com",
        "painel.exemplo.com",
        Some("apps.exemplo.com"),
    );

    // Desligada (e pela função antiga): recusa.
    let e = esperar_erro(validar_dominios_hospedagem(&irma, &[]))?;
    assert_eq!(e.codigo, ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS);
    let e = esperar_erro(validar_dominios_hospedagem_com(&irma, &[], false))?;
    assert_eq!(e.codigo, ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS);
    assert!(!e.mensagem.contains("irmãos"), "{}", e.mensagem);

    // Ligada: passa, normaliza e leva a opção no resultado.
    let v = validar_dominios_hospedagem_com(
        &cfg(
            "CorpPane.exemplo.com",
            "painel.exemplo.com",
            Some("Apps.exemplo.com"),
        ),
        &[],
        true,
    )?;
    assert_eq!(v.dominio_portal, "corppane.exemplo.com");
    assert_eq!(v.etld1_portal, "exemplo.com");
    assert_eq!(v.etld1_apps, "exemplo.com");
    assert_eq!(v.etld1_publicados.as_deref(), Some("exemplo.com"));
    assert!(v.mesmo_site_aceito);
    assert!(
        !validar_dominios_hospedagem(&cfg("portal.a.com", "apps.b.com", Some("pub.c.com")), &[])?
            .mesmo_site_aceito
    );
    // Sem publicados, só o par portal/apps.
    assert!(
        validar_dominios_hospedagem_com(
            &cfg("corppane.exemplo.com", "painel.exemplo.com", None),
            &[],
            true
        )
        .is_ok()
    );
    // Sufixo composto: irmãos em `empresa.com.br`.
    assert!(
        validar_dominios_hospedagem_com(
            &cfg(
                "portal.empresa.com.br",
                "apps.empresa.com.br",
                Some("pub.empresa.com.br")
            ),
            &[],
            true
        )
        .is_ok()
    );
    // Um par em outro eTLD+1 e os outros irmãos: aceito.
    assert!(
        validar_dominios_hospedagem_com(
            &cfg(
                "corppane.exemplo.com",
                "painel.exemplo.com",
                Some("corppane.dev")
            ),
            &[],
            true
        )
        .is_ok()
    );

    // Ligada, mas pai, filho, igual ou pais diferentes: recusa.
    for (portal, apps, publicados) in [
        (
            "corppane.exemplo.com",
            "painel.exemplo.com",
            "pub.apps.exemplo.com",
        ),
        (
            "corppane.exemplo.com",
            "apps.exemplo.com",
            "pub.apps.exemplo.com",
        ),
        (
            "corppane.exemplo.com",
            "painel.corppane.exemplo.com",
            "apps.exemplo.com",
        ),
        ("exemplo.com", "painel.exemplo.com", "apps.exemplo.com"),
        (
            "corppane.exemplo.com",
            "corppane.exemplo.com",
            "apps.exemplo.com",
        ),
        (
            "corppane.exemplo.com",
            "painel.exemplo.com",
            "x.pub.exemplo.com",
        ),
        (
            "a.corppane.exemplo.com",
            "painel.exemplo.com",
            "apps.exemplo.com",
        ),
    ] {
        let e = esperar_erro(validar_dominios_hospedagem_com(
            &cfg(portal, apps, Some(publicados)),
            &[],
            true,
        ))?;
        assert_eq!(
            e.codigo, ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS,
            "{portal} {apps} {publicados}"
        );
        assert!(e.mensagem.contains("irmãos"), "{}", e.mensagem);
    }

    // Domínio próprio de publicado no mesmo eTLD+1 de um interno: segue colisão (estrita).
    let e = esperar_erro(validar_dominios_hospedagem_com(
        &irma,
        &["loja.exemplo.com".to_owned()],
        true,
    ))?;
    assert_eq!(e.codigo, ERRO_HOSPEDAGEM_COLISAO_DOMINIO_PUBLICADO);
    assert!(validar_dominios_hospedagem_com(&irma, &["loja.cliente.com".to_owned()], true).is_ok());
    Ok(())
}

/// : cookie de sessão da hospedagem por caminho: `__Secure-{app,pub}_<slug>` com
/// `Path=/<slug>/`, sem `Domain`; embutido, prévia, slug ou sid inválidos recusam.
#[test]
fn cookie_de_sessao_por_caminho() -> Res {
    use nucleo_subir::c4::dominios_e_proxy::{
        formatar_set_cookie_sessao_caminho, nome_cookie_sessao_caminho,
    };
    let app = formatar_set_cookie_sessao_caminho(
        &AlvoCookieSessao::AppTopo {
            slug: "achados".to_owned(),
        },
        "abc_DEF-123",
    )?;
    assert_eq!(
        app,
        "__Secure-app_achados=abc_DEF-123; HttpOnly; Secure; SameSite=Lax; Path=/achados/"
    );
    let app_emb = formatar_set_cookie_sessao_caminho(
        &AlvoCookieSessao::AppEmbutido {
            slug: "achados".to_owned(),
        },
        "abc_DEF-123",
    )?;
    assert_eq!(
        app_emb,
        "__Secure-app_emb_achados=abc_DEF-123; HttpOnly; Secure; SameSite=None; Partitioned; Path=/achados/"
    );
    assert_eq!(
        nucleo_subir::c4::dominios_e_proxy::formatar_limpeza_cookie_embutido_legado(
            true, "achados"
        )?,
        "__Secure-app_achados=; HttpOnly; Secure; SameSite=None; Partitioned; Path=/achados/; Max-Age=0"
    );
    assert_eq!(
        nucleo_subir::c4::dominios_e_proxy::formatar_limpeza_cookie_embutido_legado(
            false, "achados"
        )?,
        "__Host-app_achados=; HttpOnly; Secure; SameSite=None; Partitioned; Path=/; Max-Age=0"
    );
    let publ = formatar_set_cookie_sessao_caminho(
        &AlvoCookieSessao::Publicado {
            slug: "relatorio".to_owned(),
            max_age_s: Some(60),
        },
        "sid",
    )?;
    assert_eq!(
        publ,
        "__Secure-pub_relatorio=sid; HttpOnly; Secure; SameSite=Lax; Path=/relatorio/; Max-Age=60"
    );
    assert!(!publ.to_ascii_lowercase().contains("domain="));
    assert_eq!(nome_cookie_sessao_caminho(true, "x"), "__Secure-pub_x");
    assert_eq!(nome_cookie_sessao_caminho(false, "x"), "__Secure-app_x");
    for alvo in [
        AlvoCookieSessao::PreviaIsolada {
            id: "pvabc".to_owned(),
            max_age_s: None,
        },
        AlvoCookieSessao::AppTopo {
            slug: "Achados".to_owned(),
        },
        AlvoCookieSessao::AppEmbutido {
            slug: "Achados".to_owned(),
        },
        AlvoCookieSessao::AppTopo {
            slug: "a/b".to_owned(),
        },
        AlvoCookieSessao::Publicado {
            slug: "relatorio".to_owned(),
            max_age_s: Some(0),
        },
    ] {
        assert!(
            formatar_set_cookie_sessao_caminho(&alvo, "sid").is_err(),
            "{alvo:?}"
        );
    }
    assert!(
        formatar_set_cookie_sessao_caminho(
            &AlvoCookieSessao::AppTopo {
                slug: "achados".to_owned()
            },
            "a;b"
        )
        .is_err()
    );
    Ok(())
}
