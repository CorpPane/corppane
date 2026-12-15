//! Suíte completa do domínio puro do Caderno 3 (`C3-04`, `C3-05`, `C3-12`, `C3-17..C3-21`,
//! `C3-24..C3-26`, `C3-28..C3-32`) em `nucleo_equipe::c3`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use nucleo_equipe::c3::ajudante::{
    AcaoAjudante, AcaoBordaEndereco, AcaoRedeConfirmar, AlvoNavegadorRuntime, ClasseOom,
    ContextoValidacaoAjudante, EscopoRedeLer, ItemBloqueioAuto, ItemBloqueioDelta,
    ItensBloqueioDelta, LimitesCgroupUnidade, MAX_QUADRO_AJUDANTE_BYTES, ModoAppUnidade,
    ModoAreaAjudante, ModoAtualizacao, ModoIsolamento, ModoNavegadorRuntime, ModoProxyWarp,
    ModoReceita, ModoRedeAplicar, ModoSuspensaoUsuario, OrigemAutorizacaoAjudante,
    RequisicaoAjudante, SemVer, gerar_diretivas_unidade_app, gerar_diretivas_unidade_membro,
    nome_unidade_app_permitida, oom_score_adjust, parsear_quadro_ajudante, validar_peer_ajudante,
    validar_requisicao_ajudante, validar_uid_gerenciado, validar_unidade_template_app,
};
use nucleo_equipe::c3::middleware_e_ip::{
    ConfigProxyConfiavel, CredencialRequisicao, DesafioConfirmacaoApresentado, EstadoContaAuth,
    ExigenciaConfirmacao, FluxoAuth, LimitadorForcaBrutaAuth, MAX_PESSOA_AUTH_BYTES,
    MetodoConfirmacao, MetodoHttp, OrigemConexao, PARAMETROS_PROIBIDOS, PedidoTentativaAuth,
    PoliticaAutorizacao, RequisicaoMiddleware, TTL_RESERVA_EM_VOO_S, avaliar_cadeia_autorizacao,
    chave_ip_normalizada, chave_limite_cgnat, ip_do_cliente, ip_do_cliente_com_cabecalhos,
    pode_emitir_cors_credentials, validar_pre_autenticacao,
};
use nucleo_equipe::c3::pessoas_e_areas::{
    AreaConviteEntrada, ContaResumoEmail, ContextoRebaixamentoSoApps, CorArea, EMAIL_MAX_BYTES,
    EntradaCriarArea, EntradaCriarConvite, EntradaPatchArea, EstadoAreaAtual, MembroAreaAtivo,
    MembroAreaProposto, MotivoCorridaRebaixamento, NamespaceDerrubar, OrigemCriacaoArea, PapelArea,
    PassoRebaixamentoExecutado, PoliticaAcessoArea, PropostaAutorizadoNo, RegistroNoUsuarioSo,
    arq34_ativo_na_area, contem_caminho_sensivel_c5_07_3, executar_rebaixamento_so_apps,
    gerar_link_convite, gerar_link_redefinicao_senha, resolver_area_ativa_automatica,
    sanitizar_destino_pos_login, validar_alteracao_papel_ou_estado, validar_arquivamento_area,
    validar_autorizados_no_a7, validar_combinacao_papel_escopo, validar_criacao_area,
    validar_criacao_convite, validar_edicao_email_conta, validar_email, validar_exclusao_conta,
    validar_patch_area, validar_reconexao_no_a7, validar_remocao_no_perfis_time,
    validar_repo_url_area, validar_senha_comprimento, validar_troca_area_ativa,
    validar_troca_dono_no_perfis, validar_vinculo_membro_area,
};
use nucleo_equipe::c3::{
    EscopoAcesso, EscopoAparelho, EstadoConta, PapelContaS4, TipoAtor, TipoDesafioConfirmacao,
    USUARIOS_SO_RESERVADOS,
};
use serde_json::json;

type Res = Result<(), Box<dyn std::error::Error>>;

const HASH_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HASH_64_OUTRO: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn politica_padrao() -> PoliticaAutorizacao {
    PoliticaAutorizacao {
        modo_producao: true,
        epoca_seguranca_global: 1,
        origens_permitidas: vec!["https://portal.exemplo.invalid".to_owned()],
        origens_nativas: vec![
            "https://app.local.invalid".to_owned(),
            "capacitor://localhost".to_owned(),
        ],
        exigir_2fa_admin: true,
        exigir_2fa_equipe: false,
    }
}

fn conta_admin_ativa() -> EstadoContaAuth {
    EstadoContaAuth {
        pessoa: "admin@exemplo.invalid".to_owned(),
        tipo_ator: TipoAtor::Pessoa,
        papel: PapelContaS4::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
        epoca_aparelhos: 1,
        totp_ativo: true,
        tem_passkey: true,
    }
}

fn conta_so_apps_ativa() -> EstadoContaAuth {
    EstadoContaAuth {
        pessoa: "apps@exemplo.invalid".to_owned(),
        tipo_ator: TipoAtor::Pessoa,
        papel: PapelContaS4::Usuario,
        escopo_acesso: EscopoAcesso::SoApps,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
        epoca_aparelhos: 1,
        totp_ativo: false,
        tem_passkey: false,
    }
}

fn conta_membro_ativa() -> EstadoContaAuth {
    EstadoContaAuth {
        pessoa: "membro@exemplo.invalid".to_owned(),
        tipo_ator: TipoAtor::Pessoa,
        papel: PapelContaS4::Usuario,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
        epoca_aparelhos: 1,
        totp_ativo: true,
        tem_passkey: false,
    }
}

fn contexto_ajudante_padrao() -> ContextoValidacaoAjudante {
    ContextoValidacaoAjudante {
        uid_servico_autorizado: 990,
        allowlist_pacotes: vec![
            "sqlite3".to_owned(),
            "ca-certificates".to_owned(),
            "python3".to_owned(),
        ],
        apps_autorizados_pasta: vec!["financeiro".to_owned(), "crm-web".to_owned()],
        versao_nucleo_atual: "1.4.2".to_owned(),
        versoes_mantidas_rollback: vec![
            "1.4.1".to_owned(),
            "1.4.0".to_owned(),
            "1.3.9".to_owned(),
            "1.3.0".to_owned(),
        ],
        agora_s: 1_800_000_000,
        ultimo_warp_reinicio_em: None,
        ultimo_warp_recadastro_em: None,
        alteracao_rede_aberta_n3: true,
        bloqueios_auto_na_hora: 0,
        total_bloqueios_ativos: 10,
    }
}

fn verificar_chaves_snake_case(valor: &serde_json::Value) -> Res {
    match valor {
        serde_json::Value::Object(mapa) => {
            for (chave, val) in mapa {
                let valida = !chave.is_empty()
                    && chave
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
                if !valida {
                    return Err(format!("chave JSON fora de snake_case: {chave:?}").into());
                }
                verificar_chaves_snake_case(val)?;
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

// =========================================================================
// 1. C3-04 — ip_do_cliente(), normalização IP e disjunção de UIDs
// =========================================================================

#[test]
fn c3_04_ip_do_cliente_disjuncao_tcp_e_normalizacao_ipv6() -> Res {
    let cfg = ConfigProxyConfiavel {
        uids_proxy_confiavel: vec![101, 102],
        uid_servico: 990,
        uid_ajudante: 0,
        uids_membros: vec![1000, 1001],
        prefixo_ipv6_bits: 64,
    };

    // Disjunção violada com uid_servico, uid_ajudante e uids_membros deve falhar
    for uid_colisao in [990, 0, 1000] {
        let mut cfg_ruim = cfg.clone();
        cfg_ruim.uids_proxy_confiavel.push(uid_colisao);
        let err = cfg_ruim
            .validar()
            .err()
            .ok_or("disjunção violada deveria falhar")?;
        assert_eq!(err.status, 400);
        assert_eq!(err.codigo, "proxy.uid_conflito_disjuncao");
    }

    // Prefixo IPv6 fora de {64, 56} falha
    let mut cfg_pref_ruim = cfg.clone();
    cfg_pref_ruim.prefixo_ipv6_bits = 48;
    assert!(cfg_pref_ruim.validar().is_err());

    // UdsProxy com UID fora de uids_proxy_confiavel é recusado imediatamente (403)
    let uds_intruso = OrigemConexao::UdsProxy {
        uid_peer: 1000,
        cabecalho_ip_encaminhado: Some("203.0.113.5".to_owned()),
    };
    let err = ip_do_cliente(&uds_intruso, &cfg)
        .err()
        .ok_or("UID intruso em UDS deveria ser recusado")?;
    assert_eq!(err.status, 403);
    assert_eq!(err.codigo, "proxy.uid_nao_autorizado");

    // UdsProxy confiável normaliza ::ffff:a.b.c.d para IPv4 puro
    let uds_ok = OrigemConexao::UdsProxy {
        uid_peer: 101,
        cabecalho_ip_encaminhado: Some("::ffff:203.0.113.77".to_owned()),
    };
    let resolvido = ip_do_cliente(&uds_ok, &cfg)?;
    assert_eq!(resolvido, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)));

    // TCP (inclusive 127.0.0.1) ignora 100% dos 5 cabeçalhos encaminhados / Cf-Access
    let tcp_loopback = OrigemConexao::Tcp(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let cabecalhos_forjados = vec![
        ("CF-Connecting-IP".to_owned(), "198.51.100.9".to_owned()),
        ("X-Forwarded-For".to_owned(), "203.0.113.10".to_owned()),
        ("X-Real-IP".to_owned(), "192.0.2.11".to_owned()),
        ("Forwarded".to_owned(), "for=198.51.100.12".to_owned()),
        (
            "Cf-Access-Jwt-Assertion".to_owned(),
            "eyJhbGciOiJSUzI1NiJ9.fake.sig".to_owned(),
        ),
    ];
    let ip_tcp = ip_do_cliente_com_cabecalhos(&tcp_loopback, &cabecalhos_forjados, &cfg)?;
    assert_eq!(ip_tcp, IpAddr::V4(Ipv4Addr::LOCALHOST));

    // Normalização chave_ip_normalizada
    let mapped_v6 = IpAddr::V6("::ffff:198.51.100.44".parse::<Ipv6Addr>()?);
    assert_eq!(chave_ip_normalizada(mapped_v6, 64)?, "198.51.100.44/32");

    let v6_a = IpAddr::V6("2001:db8:abcd:1234::1".parse::<Ipv6Addr>()?);
    let v6_b = IpAddr::V6("2001:db8:abcd:1234:ffff:eeee:dddd:9999".parse::<Ipv6Addr>()?);
    let v6_c = IpAddr::V6("2001:db8:abcd:12ff::1".parse::<Ipv6Addr>()?);
    assert_eq!(
        chave_ip_normalizada(v6_a, 64)?,
        chave_ip_normalizada(v6_b, 64)?
    );
    assert_eq!(chave_ip_normalizada(v6_a, 64)?, "2001:db8:abcd:1234::/64");
    assert_eq!(
        chave_ip_normalizada(v6_a, 56)?,
        chave_ip_normalizada(v6_c, 56)?
    );
    assert_eq!(chave_ip_normalizada(v6_a, 56)?, "2001:db8:abcd:1200::/56");
    assert!(chave_ip_normalizada(v6_a, 48).is_err());

    // Particionamento CGNAT
    assert_eq!(
        chave_limite_cgnat("203.0.113.1/32", Some("dev-1")),
        "aparelho:203.0.113.1/32:dev-1"
    );
    assert_eq!(
        chave_limite_cgnat("203.0.113.1/32", None),
        "anon:203.0.113.1/32"
    );
    Ok(())
}

// =========================================================================
// 2. C3-04.3 — Limitador de força bruta (reserva, janelas, relógio, LRU)
// =========================================================================

#[test]
fn c3_04_limitador_forca_bruta_completo_e_imune_a_relogio() -> Res {
    let mut lim = LimitadorForcaBrutaAuth::com_capacidade_lru_inexistentes(4);
    let ip = "203.0.113.10/32";
    let t0 = 10_000i64;

    // Refino ADR-004 (a): pedido sem campo de credencial devolve 400 sem incrementar lockout
    let err_vazio = lim
        .reservar(&PedidoTentativaAuth {
            pessoa: "ana@exemplo.invalid",
            ip_chave: ip,
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: true,
            tem_campo_credencial: false,
            agora_s: t0,
        })
        .err()
        .ok_or("pedido sem credencial deveria falhar")?;
    assert_eq!(err_vazio.status, 400);
    assert_eq!(lim.falhas_ativas_par("ana@exemplo.invalid", ip, t0), 0);

    // Máximo 1 verificação simultânea em voo por (pessoa, IP_chave) -> 429
    let r1 = lim.reservar(&PedidoTentativaAuth {
        pessoa: "ana@exemplo.invalid",
        ip_chave: ip,
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0,
    })?;
    let err_voo = lim
        .reservar(&PedidoTentativaAuth {
            pessoa: "ana@exemplo.invalid",
            ip_chave: ip,
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0,
        })
        .err()
        .ok_or("2ª verificação simultânea deveria receber 429")?;
    assert_eq!(err_voo.status, 429);
    assert_eq!(err_voo.retry_after_s, Some(1));
    lim.registrar_falha(r1, t0);

    // Completar 5 falhas no par -> 6ª recebe 429 com retry_after_s em 1..=900
    for i in 1..5 {
        let r = lim.reservar(&PedidoTentativaAuth {
            pessoa: "ana@exemplo.invalid",
            ip_chave: ip,
            fluxo: FluxoAuth::WebDoisPassos,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + i,
        })?;
        lim.registrar_falha(r, t0 + i);
    }
    let err_par = lim
        .reservar(&PedidoTentativaAuth {
            pessoa: "ana@exemplo.invalid",
            ip_chave: ip,
            fluxo: FluxoAuth::AparelhoDoisPassos,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + 10,
        })
        .err()
        .ok_or("6ª falha no par deveria retornar 429")?;
    assert_eq!(err_par.status, 429);
    let ra = err_par.retry_after_s.ok_or("retry_after_s ausente")?;
    assert!((1..=900).contains(&ra));

    // Sucesso em outra janela/conta libera vaga e zera contador do par
    let r_sucesso = lim.reservar(&PedidoTentativaAuth {
        pessoa: "bia@exemplo.invalid",
        ip_chave: "198.51.100.5/32",
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0,
    })?;
    lim.registrar_falha(r_sucesso, t0);
    assert_eq!(
        lim.falhas_ativas_par("bia@exemplo.invalid", "198.51.100.5/32", t0),
        1
    );
    let r_ok = lim.reservar(&PedidoTentativaAuth {
        pessoa: "bia@exemplo.invalid",
        ip_chave: "198.51.100.5/32",
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0 + 1,
    })?;
    lim.registrar_sucesso(r_ok);
    assert_eq!(
        lim.falhas_ativas_par("bia@exemplo.invalid", "198.51.100.5/32", t0 + 1),
        0
    );

    // 30 falhas por IP_chave em 6 pessoas (5 cada, já temos 5 de ana) -> 31ª recebe 429
    for idx in 1..6 {
        let p = format!("user{idx}@exemplo.invalid");
        for k in 0..5 {
            let ts = t0 + 20 + (idx - 1) * 5 + k;
            let r = lim.reservar(&PedidoTentativaAuth {
                pessoa: &p,
                ip_chave: ip,
                fluxo: FluxoAuth::WebEntrar,
                conta_existe: true,
                tem_campo_credencial: true,
                agora_s: ts,
            })?;
            lim.registrar_falha(r, ts);
        }
    }
    let err_ip = lim
        .reservar(&PedidoTentativaAuth {
            pessoa: "novo@exemplo.invalid",
            ip_chave: ip,
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + 60,
        })
        .err()
        .ok_or("31ª tentativa no mesmo IP deveria retornar 429")?;
    assert_eq!(err_ip.status, 429);

    // Primeira-entrada: teto 10 falhas / 24h por conta real, imune a despejo por rajada de
    // inexistentes, e sem bloquear login web!
    let conta_alvo = "dono@exemplo.invalid";
    for idx in 0..10 {
        let ip_distinto = format!("192.0.2.{}/32", idx + 1);
        let r = lim.reservar(&PedidoTentativaAuth {
            pessoa: conta_alvo,
            ip_chave: &ip_distinto,
            fluxo: FluxoAuth::AparelhoPrimeiraEntrada,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + idx,
        })?;
        lim.registrar_falha(r, t0 + idx);
    }
    // Enxurrada de 20 nomes inventados (acima da capacidade LRU 4) não despeja conta real
    for idx in 0..20 {
        let inventado = format!("fantasma{idx}@exemplo.invalid");
        let ip_inv = format!("2001:db8:{idx}::/64");
        let r = lim.reservar(&PedidoTentativaAuth {
            pessoa: &inventado,
            ip_chave: &ip_inv,
            fluxo: FluxoAuth::AparelhoPrimeiraEntrada,
            conta_existe: false,
            tem_campo_credencial: true,
            agora_s: t0 + 100,
        })?;
        lim.registrar_falha(r, t0 + 100);
    }
    assert_eq!(
        lim.falhas_ativas_primeira_entrada_real(conta_alvo, t0 + 200),
        10
    );
    let err_pe = lim
        .reservar(&PedidoTentativaAuth {
            pessoa: conta_alvo,
            ip_chave: "192.0.2.99/32",
            fluxo: FluxoAuth::AparelhoPrimeiraEntrada,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + 200,
        })
        .err()
        .ok_or("11ª falha em primeira-entrada em 24h deveria retornar 429")?;
    assert_eq!(err_pe.status, 429);
    let ra_24h = err_pe.retry_after_s.ok_or("retry_after_s 24h ausente")?;
    assert!((1..=86_400).contains(&ra_24h));

    // Mesmo com primeira-entrada bloqueada em 24h, login Web continua livre!
    let r_web_livre = lim.reservar(&PedidoTentativaAuth {
        pessoa: conta_alvo,
        ip_chave: "192.0.2.99/32",
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0 + 200,
    })?;
    lim.registrar_sucesso(r_web_livre);

    // Recuo de relógio (timestamps futuros) falha fechado: timestamps > agora permanecem ativos
    // e retry_after_s fica clamped ao teto da janela (900 s).
    lim.injetar_timestamps_par(
        "relogio@exemplo.invalid",
        "198.51.100.77/32",
        vec![t0 + 5_000, t0 + 6_000, t0 + 7_000, t0 + 8_000, t0 + 9_000],
    );
    let err_relogio = lim
        .reservar(&PedidoTentativaAuth {
            pessoa: "relogio@exemplo.invalid",
            ip_chave: "198.51.100.77/32",
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0,
        })
        .err()
        .ok_or("relógio recuado com 5 timestamps futuros deveria falhar fechado com 429")?;
    assert_eq!(err_relogio.status, 429);
    assert_eq!(err_relogio.retry_after_s, Some(900));
    Ok(())
}

// =========================================================================
// 3. C3-05 — Cadeia fechada de autorização (ordem estrita dos 9 passos)
// =========================================================================

#[test]
fn c3_05_cadeia_9_passos_e_todas_as_20_chaves_proibidas() -> Res {
    let pol = politica_padrao();
    assert_eq!(PARAMETROS_PROIBIDOS.len(), 20);

    // Passo 1: todas as 20 chaves (incl. case-insensitive e percent-encoded) -> 401
    for chave in PARAMETROS_PROIBIDOS {
        let mut req = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/areas");
        req.query = format!("ok=1&{}=segredo_ultra_confidencial", chave.to_uppercase());
        let err = avaliar_cadeia_autorizacao(&req, &pol)
            .err()
            .ok_or_else(|| format!("chave proibida {chave} deveria devolver 401"))?;
        assert_eq!(err.status, 401);
        assert!(!err.mensagem.contains("segredo_ultra_confidencial"));
    }
    let mut req_pct = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/areas");
    req_pct.query = "%74oken=abc".to_owned();
    assert_eq!(
        avaliar_cadeia_autorizacao(&req_pct, &pol)
            .err()
            .ok_or("percent-encoded deveria falhar")?
            .status,
        401
    );

    // Passo 2: origens_nativas ou Origin: null em sessao-web ou com Cookie -> 403
    for orig in ["https://app.local.invalid", "null"] {
        assert!(!pode_emitir_cors_credentials(Some(orig), &pol));
        let mut r_sw = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/sessao-web/atual");
        r_sw.origin = Some(orig.to_owned());
        assert_eq!(
            avaliar_cadeia_autorizacao(&r_sw, &pol)
                .err()
                .ok_or("sessao-web com origem nativa deveria devolver 403")?
                .status,
            403
        );
        let mut r_ck = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/areas");
        r_ck.origin = Some(orig.to_owned());
        r_ck.leva_cookie = true;
        assert_eq!(
            avaliar_cadeia_autorizacao(&r_ck, &pol)
                .err()
                .ok_or("cookie com origem nativa deveria devolver 403")?
                .status,
            403
        );
    }
    assert!(pode_emitir_cors_credentials(
        Some("https://portal.exemplo.invalid"),
        &pol
    ));

    // Passo 3 ANTES do Passo 4: sem credencial em /api/v1/areas COM Origin estranho -> 401!
    let mut r_sem_auth = RequisicaoMiddleware::nova(MetodoHttp::Post, "/api/v1/areas");
    r_sem_auth.origin = Some("https://evil.invalid".to_owned());
    let err_401 = avaliar_cadeia_autorizacao(&r_sem_auth, &pol)
        .err()
        .ok_or("sem auth deveria devolver 401")?;
    assert_eq!(err_401.status, 401);

    // Cookie legado motor_sessao -> 401
    let mut r_legado = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/areas");
    r_legado.credencial = CredencialRequisicao::CookieLegadoMotorSessao;
    r_legado.conta = Some(conta_admin_ativa());
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_legado, &pol)
            .err()
            .ok_or("motor_sessao deveria falhar")?
            .status,
        401
    );

    // [[token]] estático de pessoa em produção -> 401
    let mut r_tok = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/areas");
    r_tok.credencial = CredencialRequisicao::TokenEstaticoConfig {
        tipo_ator: TipoAtor::Pessoa,
    };
    r_tok.conta = Some(conta_admin_ativa());
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_tok, &pol)
            .err()
            .ok_or("token estático pessoa em produção deveria falhar")?
            .status,
        401
    );

    // Aparelho com epoca_aparelhos vencida ou revogado -> 401 aparelho_revogado
    let mut r_ap = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/areas");
    r_ap.conta = Some(conta_admin_ativa());
    r_ap.credencial = CredencialRequisicao::BearerDpopAparelho {
        aparelho_id: "dev-1".to_owned(),
        escopo: EscopoAparelho::Admin,
        dpop_valido: true,
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
        epoca_aparelhos: 0,
        revogado: false,
    };
    let err_ap = avaliar_cadeia_autorizacao(&r_ap, &pol)
        .err()
        .ok_or("epoca_aparelhos divergente deveria devolver 401")?;
    assert_eq!(err_ap.status, 401);
    assert_eq!(err_ap.codigo, "aparelho_revogado");

    // Passo 4: mutação por cookie autenticado com Origin estranho -> 403; WS/SSE e PS-A5 idem
    let mut r_csrf = RequisicaoMiddleware::nova(MetodoHttp::Post, "/api/v1/areas");
    r_csrf.conta = Some(conta_admin_ativa());
    r_csrf.credencial = CredencialRequisicao::CookieSessaoWeb {
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
    };
    r_csrf.origin = Some("https://evil.invalid".to_owned());
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_csrf, &pol)
            .err()
            .ok_or("CSRF origin estranho deveria falhar")?
            .status,
        403
    );

    let mut r_psa5 = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/areas/a/arquivos");
    r_psa5.conta = Some(conta_admin_ativa());
    r_psa5.credencial = CredencialRequisicao::CookieSessaoWeb {
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
    };
    r_psa5.rota_ps_a5 = true;
    r_psa5.sec_fetch_site = Some("cross-site".to_owned());
    r_psa5.origin = Some("https://portal.exemplo.invalid".to_owned());
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_psa5, &pol)
            .err()
            .ok_or("PS-A5 cross-site deveria devolver 403")?
            .status,
        403
    );

    // Passo 5: 2FA pendente (admin sem TOTP/Passkey) -> 403 auth.dois_passos_obrigatorio
    let mut admin_sem_2fa = conta_admin_ativa();
    admin_sem_2fa.totp_ativo = false;
    admin_sem_2fa.tem_passkey = false;
    let mut r_2fa = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/areas");
    r_2fa.conta = Some(admin_sem_2fa.clone());
    r_2fa.credencial = CredencialRequisicao::CookieSessaoWeb {
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
    };
    let err_2fa = avaliar_cadeia_autorizacao(&r_2fa, &pol)
        .err()
        .ok_or("admin sem 2FA deveria receber 403")?;
    assert_eq!(err_2fa.status, 403);
    assert_eq!(err_2fa.codigo, "auth.dois_passos_obrigatorio");

    // Rotas de ativação 2FA e sair continuam liberadas com 2FA pendente
    for (m, c) in [
        (MetodoHttp::Post, "/api/v1/config/conta/dois-passos/iniciar"),
        (
            MetodoHttp::Post,
            "/api/v1/config/conta/passkeys/registrar/iniciar",
        ),
        (MetodoHttp::Post, "/api/v1/sessao-web/sair"),
    ] {
        let mut r_lib = RequisicaoMiddleware::nova(m, c);
        r_lib.conta = Some(admin_sem_2fa.clone());
        r_lib.credencial = CredencialRequisicao::CookieSessaoWeb {
            versao_seguranca: 1,
            epoca_seguranca_global: 1,
        };
        r_lib.origin = Some("https://portal.exemplo.invalid".to_owned());
        r_lib.autorizacao_recurso_ok = true;
        let dec = avaliar_cadeia_autorizacao(&r_lib, &pol)?;
        assert_eq!(dec.pessoa, "admin@exemplo.invalid");
    }

    // Passo 6: tipo_ator == servico recusado em rota humana -> 403
    let mut conta_svc = conta_membro_ativa();
    conta_svc.tipo_ator = TipoAtor::Servico;
    let mut r_svc = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/areas");
    r_svc.conta = Some(conta_svc);
    r_svc.credencial = CredencialRequisicao::TokenEstaticoConfig {
        tipo_ator: TipoAtor::Servico,
    };
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_svc, &pol)
            .err()
            .ok_or("ator servico em rota humana deveria receber 403")?
            .status,
        403
    );

    // Pré-autenticação C3-05.2
    assert_eq!(
        validar_pre_autenticacao(
            "/api/v1/sessao-web/entrar",
            "token=123",
            Some("https://portal.exemplo.invalid"),
            false,
            &pol
        )
        .err()
        .ok_or("pre-auth ?token= deveria devolver 401")?
        .status,
        401
    );
    assert_eq!(
        validar_pre_autenticacao(
            "/api/v1/sessao-web/entrar",
            "",
            Some("https://evil.invalid"),
            false,
            &pol
        )
        .err()
        .ok_or("pre-auth origin estranho deveria devolver 403")?
        .status,
        403
    );
    validar_pre_autenticacao(
        "/api/v1/sessao-web/entrar",
        "",
        Some("https://portal.exemplo.invalid"),
        false,
        &pol,
    )?;
    Ok(())
}

// =========================================================================
// 4. C3-18.1/.2 + C4-12.4 — Guarda so_apps default-deny
// =========================================================================

#[test]
fn c3_18_so_apps_default_deny_allowlist_e_bloqueios() -> Res {
    let pol = politica_padrao();
    let base_so_apps = |m: MetodoHttp, caminho: &str| {
        let mut r = RequisicaoMiddleware::nova(m, caminho);
        r.conta = Some(conta_so_apps_ativa());
        r.credencial = CredencialRequisicao::CookieSessaoWeb {
            versao_seguranca: 1,
            epoca_seguranca_global: 1,
        };
        r.origin = Some("https://portal.exemplo.invalid".to_owned());
        r.apps_autorizados = vec!["app-a".to_owned()];
        r.autorizacao_recurso_ok = true;
        r
    };

    // Rotas permitidas (incl. extensão controlada C4-12.4)
    for (m, c) in [
        (MetodoHttp::Get, "/saude"),
        (MetodoHttp::Get, "/api/v1/sessao-web/atual"),
        (MetodoHttp::Post, "/api/v1/sessao-web/sair"),
        (MetodoHttp::Get, "/api/v1/config/conta"),
        (MetodoHttp::Patch, "/api/v1/config/conta"),
        (MetodoHttp::Post, "/api/v1/auth/titular/desafios"),
        (MetodoHttp::Get, "/api/v1/aparelhos"),
        (MetodoHttp::Post, "/api/v1/aparelhos/revogar-todos"),
        (MetodoHttp::Get, "/api/v1/apps"),
        (MetodoHttp::Get, "/api/v1/apps/app-a"),
        (MetodoHttp::Post, "/api/v1/apps/app-a/bilhete"),
        (MetodoHttp::Get, "/api/v1/apps/fixados"),
        (MetodoHttp::Get, "/api/v1/por-ti/avisos"),
        (MetodoHttp::Get, "/api/v1/avisos/av-1"),
        (MetodoHttp::Get, "/api/v1/push/vapid"),
    ] {
        let req = base_so_apps(m, c);
        let dec = avaliar_cadeia_autorizacao(&req, &pol)?;
        assert_eq!(dec.escopo_acesso, EscopoAcesso::SoApps);
    }

    // PUT /api/v1/apps/fixados só com app autorizado passa; incluindo app-b falha 403
    let mut fix_ok = base_so_apps(MetodoHttp::Put, "/api/v1/apps/fixados");
    fix_ok.apps_fixados_solicitados = vec!["app-a".to_owned()];
    avaliar_cadeia_autorizacao(&fix_ok, &pol)?;

    let mut fix_ruim = base_so_apps(MetodoHttp::Put, "/api/v1/apps/fixados");
    fix_ruim.apps_fixados_solicitados = vec!["app-a".to_owned(), "app-b".to_owned()];
    let err = avaliar_cadeia_autorizacao(&fix_ruim, &pol)
        .err()
        .ok_or("app-b em fixados deveria devolver 403")?;
    assert_eq!(err.status, 403);
    assert_eq!(err.codigo, "acesso.somente_apps");

    // POST /api/v1/leituras: somente recurso_tipo == "aviso"
    let mut leit_ok = base_so_apps(MetodoHttp::Post, "/api/v1/leituras");
    leit_ok.recurso_tipo_leitura = Some("aviso".to_owned());
    avaliar_cadeia_autorizacao(&leit_ok, &pol)?;

    let mut leit_ruim = base_so_apps(MetodoHttp::Post, "/api/v1/leituras");
    leit_ruim.recurso_tipo_leitura = Some("sessao".to_owned());
    assert_eq!(
        avaliar_cadeia_autorizacao(&leit_ruim, &pol)
            .err()
            .ok_or("leitura não-aviso deveria falhar")?
            .codigo,
        "acesso.somente_apps"
    );

    // GET /api/v1/fluxo: somente aviso/leitura
    let mut fluxo_ok = base_so_apps(MetodoHttp::Get, "/api/v1/fluxo");
    fluxo_ok.eh_ws_ou_sse = true;
    fluxo_ok.topicos_fluxo_solicitados = vec!["aviso".to_owned(), "leitura".to_owned()];
    let dec_fluxo = avaliar_cadeia_autorizacao(&fluxo_ok, &pol)?;
    assert_eq!(
        dec_fluxo.filtro_fluxo_so_apps,
        Some(vec!["aviso".to_owned(), "leitura".to_owned()])
    );

    let mut fluxo_ruim = base_so_apps(MetodoHttp::Get, "/api/v1/fluxo");
    fluxo_ruim.eh_ws_ou_sse = true;
    fluxo_ruim.topicos_fluxo_solicitados = vec!["aviso".to_owned(), "sessao".to_owned()];
    assert_eq!(
        avaliar_cadeia_autorizacao(&fluxo_ruim, &pol)
            .err()
            .ok_or("fluxo com tópico sessao deveria devolver 403")?
            .codigo,
        "acesso.somente_apps"
    );

    // Bloqueio absoluto (403 acesso.somente_apps) em todas as rotas fora da allowlist
    for (m, c) in [
        (MetodoHttp::Get, "/api/v1/apps/app-b"),
        (MetodoHttp::Post, "/api/v1/apps/app-b/bilhete"),
        (MetodoHttp::Get, "/api/v1/apps/manifestos"),
        (MetodoHttp::Get, "/api/v1/apps/telas"),
        (MetodoHttp::Post, "/api/v1/apps/app-a/publicar"),
        (MetodoHttp::Get, "/api/v1/sessoes"),
        (MetodoHttp::Get, "/api/v1/nos"),
        (MetodoHttp::Get, "/api/v1/permissoes"),
        (MetodoHttp::Get, "/api/v1/areas"),
        (MetodoHttp::Post, "/api/v1/uploads"),
        (MetodoHttp::Get, "/api/v1/midias/abc"),
        (MetodoHttp::Get, "/api/v1/habilidades"),
        (MetodoHttp::Get, "/api/v1/subir"),
        (MetodoHttp::Get, "/api/v1/conexoes"),
        (MetodoHttp::Get, "/api/v1/rede/estado"),
        (MetodoHttp::Get, "/api/v1/config/pessoas"),
        (MetodoHttp::Get, "/api/v1/publicados"),
        (MetodoHttp::Put, "/api/v1/sessao-web/area-ativa"),
        (MetodoHttp::Post, "/api/v1/auth/nivel3/desafios"),
        (MetodoHttp::Get, "/api/orq/equipe"),
        (MetodoHttp::Get, "/api/v1/apps/../sessoes"),
    ] {
        let req = base_so_apps(m, c);
        let err = avaliar_cadeia_autorizacao(&req, &pol)
            .err()
            .ok_or_else(|| format!("rota {c} deveria retornar 403 acesso.somente_apps"))?;
        assert_eq!(err.status, 403);
        assert_eq!(err.codigo, "acesso.somente_apps");
    }
    Ok(())
}

// =========================================================================
// 5. C3-05 passo 8 + C3-12 — Escopo de aparelho e admin_nivel3 vs titular_reauth
// =========================================================================

#[test]
fn c3_12_escopo_aparelho_e_separacao_admin_nivel3_vs_titular_reauth() -> Res {
    let pol = politica_padrao();
    let agora = 2_000_000i64;

    // Aparelho leitura: aceita GET e lista fechada (renovar/sair/push/leituras), recusa demais mutações
    let mut r_leitura_ok =
        RequisicaoMiddleware::nova(MetodoHttp::Post, "/api/v1/aparelhos/renovar");
    r_leitura_ok.conta = Some(conta_membro_ativa());
    r_leitura_ok.credencial = CredencialRequisicao::BearerDpopAparelho {
        aparelho_id: "dev-r".to_owned(),
        escopo: EscopoAparelho::Leitura,
        dpop_valido: true,
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
        epoca_aparelhos: 1,
        revogado: false,
    };
    r_leitura_ok.autorizacao_recurso_ok = true;
    avaliar_cadeia_autorizacao(&r_leitura_ok, &pol)?;

    let mut r_leitura_mut = RequisicaoMiddleware::nova(MetodoHttp::Put, "/api/v1/apps/fixados");
    r_leitura_mut.conta = Some(conta_membro_ativa());
    r_leitura_mut.credencial = r_leitura_ok.credencial.clone();
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_leitura_mut, &pol)
            .err()
            .ok_or("leitura em PUT fixados deveria falhar")?
            .codigo,
        "auth.aparelho_somente_leitura"
    );

    // Nível 3 administrativo: exige admin + pessoa + aparelho admin + desafio admin_nivel3
    let desafio_n3_ok = DesafioConfirmacaoApresentado {
        tipo: TipoDesafioConfirmacao::AdminNivel3,
        pessoa_titular: "admin@exemplo.invalid".to_owned(),
        acao_hash_sha256: HASH_64.to_owned(),
        metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
        criado_em: agora - 30,
        expira_em: agora + 90,
        consumido: false,
        em_primeiro_plano: true,
    };

    let mut r_n3 = RequisicaoMiddleware::nova(MetodoHttp::Post, "/api/v1/config/convites");
    r_n3.conta = Some(conta_admin_ativa());
    r_n3.credencial = CredencialRequisicao::BearerDpopAparelho {
        aparelho_id: "dev-admin".to_owned(),
        escopo: EscopoAparelho::Admin,
        dpop_valido: true,
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
        epoca_aparelhos: 1,
        revogado: false,
    };
    r_n3.exigencia = ExigenciaConfirmacao::AdminNivel3 {
        acao_hash_esperado: HASH_64.to_owned(),
    };
    r_n3.desafio = Some(desafio_n3_ok.clone());
    r_n3.agora_s = agora;
    r_n3.autorizacao_recurso_ok = true;
    avaliar_cadeia_autorizacao(&r_n3, &pol)?;

    // Aparelho operacao recusado em Nível 3
    let mut r_n3_op = r_n3.clone();
    r_n3_op.credencial = CredencialRequisicao::BearerDpopAparelho {
        aparelho_id: "dev-op".to_owned(),
        escopo: EscopoAparelho::Operacao,
        dpop_valido: true,
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
        epoca_aparelhos: 1,
        revogado: false,
    };
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_n3_op, &pol)
            .err()
            .ok_or("aparelho operacao em N3 deveria devolver 403")?
            .codigo,
        "auth.aparelho_requer_admin"
    );

    // TOTP sozinho recusado em Nível 3
    let mut r_n3_totp = r_n3.clone();
    let mut d_totp = desafio_n3_ok.clone();
    d_totp.metodo = MetodoConfirmacao::TotpSozinho;
    r_n3_totp.desafio = Some(d_totp);
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_n3_totp, &pol)
            .err()
            .ok_or("TOTP em N3 deveria devolver 403")?
            .codigo,
        "auth.totp_proibido_nivel3"
    );

    // Passkey com UP=true, UV=false recusada em Nível 3
    let mut r_n3_no_uv = r_n3.clone();
    let mut d_no_uv = desafio_n3_ok.clone();
    d_no_uv.metodo = MetodoConfirmacao::Passkey {
        uv: false,
        up: true,
    };
    r_n3_no_uv.desafio = Some(d_no_uv);
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_n3_no_uv, &pol)
            .err()
            .ok_or("UV=false em N3 deveria devolver 403")?
            .codigo,
        "auth.verificacao_usuario_obrigatoria"
    );

    // Isolamento de domínio: titular_reauth recusado em endpoint admin_nivel3
    let mut r_n3_dom = r_n3.clone();
    let mut d_tit = desafio_n3_ok.clone();
    d_tit.tipo = TipoDesafioConfirmacao::TitularReauth;
    r_n3_dom.desafio = Some(d_tit);
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_n3_dom, &pol)
            .err()
            .ok_or("titular_reauth em N3 deveria devolver 403")?
            .codigo,
        "auth.dominio_desafio_invalido"
    );

    // titular_reauth: funciona para so_apps/membro em aparelho operacao (sem exigir admin!)
    let mut r_tit = RequisicaoMiddleware::nova(MetodoHttp::Post, "/api/v1/aparelhos/revogar-todos");
    r_tit.conta = Some(conta_so_apps_ativa());
    r_tit.credencial = CredencialRequisicao::BearerDpopAparelho {
        aparelho_id: "dev-op-soapps".to_owned(),
        escopo: EscopoAparelho::Operacao,
        dpop_valido: true,
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
        epoca_aparelhos: 1,
        revogado: false,
    };
    r_tit.exigencia = ExigenciaConfirmacao::TitularReauth {
        acao_hash_esperado: HASH_64_OUTRO.to_owned(),
    };
    r_tit.agora_s = agora;
    r_tit.desafio = Some(DesafioConfirmacaoApresentado {
        tipo: TipoDesafioConfirmacao::TitularReauth,
        pessoa_titular: "apps@exemplo.invalid".to_owned(),
        acao_hash_sha256: HASH_64_OUTRO.to_owned(),
        metodo: MetodoConfirmacao::ChaveHardwareAparelho {
            presenca_usuario: true,
            escopo_aparelho: EscopoAparelho::Operacao,
        },
        criado_em: agora - 10,
        expira_em: agora + 110,
        consumido: false,
        em_primeiro_plano: true,
    });
    r_tit.autorizacao_recurso_ok = true;
    avaliar_cadeia_autorizacao(&r_tit, &pol)?;

    // Isolamento bidirecional: admin_nivel3 recusado em endpoint titular_reauth
    let mut r_tit_troca = r_tit.clone();
    if let Some(ref mut d) = r_tit_troca.desafio {
        d.tipo = TipoDesafioConfirmacao::AdminNivel3;
    }
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_tit_troca, &pol)
            .err()
            .ok_or("admin_nivel3 em titular_reauth deveria devolver 403")?
            .codigo,
        "auth.dominio_desafio_invalido"
    );
    Ok(())
}

// =========================================================================
// 6. C3-17 / C3-19 — Papéis S-4, último admin, convites e e-mail
// =========================================================================

#[test]
fn c3_17_c3_19_ultimo_admin_auto_alteracao_convites_senha_e_fragmento() -> Res {
    assert_eq!(
        validar_combinacao_papel_escopo(PapelContaS4::Administrador, EscopoAcesso::SoApps)
            .err()
            .ok_or("admin so_apps deveria falhar")?
            .status,
        409
    );

    // Auto-rebaixamento e auto-suspensão (2 admins) -> 409 conta.auto_alteracao_proibida
    let err_auto = validar_alteracao_papel_ou_estado(
        "admin1@exemplo.invalid",
        "admin1@exemplo.invalid",
        PapelContaS4::Administrador,
        EstadoConta::Ativa,
        PapelContaS4::Usuario,
        EstadoConta::Ativa,
        2,
    )
    .err()
    .ok_or("auto-rebaixamento deveria devolver 409")?;
    assert_eq!(err_auto.status, 409);
    assert_eq!(err_auto.codigo, "conta.auto_alteracao_proibida");

    // Último administrador ativo -> 409 conta.ultimo_administrador
    let err_ult = validar_alteracao_papel_ou_estado(
        "sistema",
        "admin1@exemplo.invalid",
        PapelContaS4::Administrador,
        EstadoConta::Ativa,
        PapelContaS4::Administrador,
        EstadoConta::Suspensa,
        1,
    )
    .err()
    .ok_or("suspensão do último admin deveria devolver 409")?;
    assert_eq!(err_ult.status, 409);
    assert_eq!(err_ult.codigo, "conta.ultimo_administrador");

    assert_eq!(
        validar_exclusao_conta(PapelContaS4::Administrador, EstadoConta::Ativa, 1)
            .err()
            .ok_or("exclusão do último admin deveria falhar")?
            .codigo,
        "conta.ultimo_administrador"
    );

    // Convite válido (padrão 24h) + limites 24..=168
    let conv_ok = EntradaCriarConvite {
        email: "Novo@Exemplo.Invalid".to_owned(),
        nome_sugerido: "Nova Pessoa".to_owned(),
        papel: PapelContaS4::Usuario,
        escopo_acesso: EscopoAcesso::Completo,
        usuario_so_sugerido: Some("nova_pessoa".to_owned()),
        areas: vec![AreaConviteEntrada {
            area_id: "trabalho".to_owned(),
            papel_area: PapelArea::Operador,
        }],
        apps: vec![],
        validade_horas: None,
        desafio_n3_hash: HASH_64.to_owned(),
    };
    let validado = validar_criacao_convite(&conv_ok, None)?;
    assert_eq!(validado.validade_horas, 24);
    assert_eq!(validado.email_normalizado, "novo@exemplo.invalid");

    for ruim_h in [23, 169] {
        let mut c = conv_ok.clone();
        c.validade_horas = Some(ruim_h);
        assert!(validar_criacao_convite(&c, None).is_err());
    }

    // Conta provisória com vínculo em areas_membros bloqueia convite so_apps
    let prov_com_area = ContaResumoEmail {
        pessoa: "prov-1".to_owned(),
        email: "prov@exemplo.invalid".to_owned(),
        estado: EstadoConta::ConvitePendente,
        tem_senha: false,
        areas_vinculadas: 1,
    };
    let conv_so_apps = EntradaCriarConvite {
        email: "prov@exemplo.invalid".to_owned(),
        nome_sugerido: "Prov".to_owned(),
        papel: PapelContaS4::Usuario,
        escopo_acesso: EscopoAcesso::SoApps,
        usuario_so_sugerido: None,
        areas: vec![],
        apps: vec![],
        validade_horas: Some(48),
        desafio_n3_hash: HASH_64.to_owned(),
    };
    assert_eq!(
        validar_criacao_convite(&conv_so_apps, Some(&prov_com_area))
            .err()
            .ok_or("convite so_apps com vínculo em área deveria dar 409")?
            .codigo,
        "conta.so_apps_vinculos_residuais"
    );

    // Convite sobre conta ativa/suspensa -> 409 conta.email_em_uso
    let conta_ativa = ContaResumoEmail {
        pessoa: "ana".to_owned(),
        email: "ana@exemplo.invalid".to_owned(),
        estado: EstadoConta::Ativa,
        tem_senha: true,
        areas_vinculadas: 1,
    };
    assert_eq!(
        validar_criacao_convite(&conv_ok, Some(&conta_ativa))
            .err()
            .ok_or("conta ativa deveria retornar email_em_uso")?
            .codigo,
        "conta.email_em_uso"
    );

    // Edição de e-mail: bloqueada em ativa/suspensa (409 conta.email_imutavel), aceita em provisória
    assert_eq!(
        validar_edicao_email_conta(&conta_ativa, "novo2@exemplo.invalid", false)
            .err()
            .ok_or("edição de e-mail em conta ativa deveria falhar")?
            .codigo,
        "conta.email_imutavel"
    );
    assert_eq!(
        validar_edicao_email_conta(&prov_com_area, "real@exemplo.invalid", false)?,
        "real@exemplo.invalid"
    );
    assert_eq!(
        validar_edicao_email_conta(&prov_com_area, "ocupado@exemplo.invalid", true)
            .err()
            .ok_or("e-mail duplicado deveria falhar")?
            .codigo,
        "conta.email_em_uso"
    );

    // Senha 12..=128 caracteres UTF-8
    assert!(validar_senha_comprimento("curta123456").is_err());
    validar_senha_comprimento("áéíóúçñ12345")?;
    assert!(validar_senha_comprimento(&"a".repeat(129)).is_err());

    // Links estritamente em fragmento #token= (nunca ?token=)
    let link = gerar_link_convite("https://portal.exemplo.invalid/", "abcdef0123456789xyz")?;
    assert_eq!(
        link,
        "https://portal.exemplo.invalid/convite#token=abcdef0123456789xyz"
    );
    assert!(!link.contains("?token="));
    let link_red =
        gerar_link_redefinicao_senha("https://portal.exemplo.invalid", "token_seguro_0123456789")?;
    assert_eq!(
        link_red,
        "https://portal.exemplo.invalid/redefinir-senha#token=token_seguro_0123456789"
    );

    // Anti-Open Redirect
    assert_eq!(
        sanitizar_destino_pos_login(Some("//evil.invalid"), EscopoAcesso::Completo),
        "/caixa"
    );
    assert_eq!(
        sanitizar_destino_pos_login(Some("/\\evil.invalid"), EscopoAcesso::SoApps),
        "/apps"
    );
    assert_eq!(
        sanitizar_destino_pos_login(Some("/conversas/123"), EscopoAcesso::Completo),
        "/conversas/123"
    );
    Ok(())
}

// =========================================================================
// 7. C3-18.3 — Máquina pura de rebaixamento completo -> so_apps
// =========================================================================

#[test]
fn c3_18_3_maquina_rebaixamento_so_apps_passos_e_compensacao() -> Res {
    // 1a: impedimento C10 -> 409 sem limpar nada e sem chamar ajudante
    let res_c10 = executar_rebaixamento_so_apps(&ContextoRebaixamentoSoApps {
        pessoa: "ana@exemplo.invalid".to_owned(),
        usuario_so: Some("ana".to_owned()),
        areas_afetadas: vec!["trabalho".to_owned()],
        impedimentos_c10_contas_agentes: vec!["conta-pessoal-1".to_owned()],
        recursos_c6_para_limpar: vec!["rotina-1".to_owned()],
        recursos_c7_para_limpar: vec!["perfil-1".to_owned()],
        sobras_c6_pos_limpeza: vec![],
        sobras_c7_pos_limpeza: vec![],
        erro_ajudante_suspender: None,
        corrida_transacao_passo3: None,
        compensacao_falhou: false,
    });
    assert!(!res_c10.concluido);
    assert!(!res_c10.limpou_passo_1b);
    assert!(!res_c10.chamou_ajudante_suspender);
    assert_eq!(
        res_c10.erro.as_ref().ok_or("erro ausente")?.codigo,
        "conta.so_apps_contas_de_agentes"
    );

    // 1b/1c: sobra de agenda após 1b -> 409 conta.so_apps_agenda_ativa sem chamar ajudante
    let res_c6 = executar_rebaixamento_so_apps(&ContextoRebaixamentoSoApps {
        pessoa: "ana@exemplo.invalid".to_owned(),
        usuario_so: Some("ana".to_owned()),
        areas_afetadas: vec!["trabalho".to_owned()],
        impedimentos_c10_contas_agentes: vec![],
        recursos_c6_para_limpar: vec!["rotina-1".to_owned()],
        recursos_c7_para_limpar: vec!["perfil-1".to_owned()],
        sobras_c6_pos_limpeza: vec!["lease-vivo-1".to_owned()],
        sobras_c7_pos_limpeza: vec![],
        erro_ajudante_suspender: None,
        corrida_transacao_passo3: None,
        compensacao_falhou: false,
    });
    assert!(res_c6.limpou_passo_1b);
    assert!(!res_c6.chamou_ajudante_suspender);
    assert_eq!(
        res_c6.erro.as_ref().ok_or("erro ausente")?.codigo,
        "conta.so_apps_agenda_ativa"
    );

    // 1c: sobra de navegador após 1b -> 409 conta.so_apps_recursos_navegador_ativos
    let res_c7 = executar_rebaixamento_so_apps(&ContextoRebaixamentoSoApps {
        pessoa: "ana@exemplo.invalid".to_owned(),
        usuario_so: Some("ana".to_owned()),
        areas_afetadas: vec![],
        impedimentos_c10_contas_agentes: vec![],
        recursos_c6_para_limpar: vec![],
        recursos_c7_para_limpar: vec!["cdp-1".to_owned()],
        sobras_c6_pos_limpeza: vec![],
        sobras_c7_pos_limpeza: vec!["chrome-sessao-1".to_owned()],
        erro_ajudante_suspender: None,
        corrida_transacao_passo3: None,
        compensacao_falhou: false,
    });
    assert_eq!(
        res_c7.erro.as_ref().ok_or("erro ausente")?.codigo,
        "conta.so_apps_recursos_navegador_ativos"
    );

    // Passo 2: falha no ajudante -> não anula usuario_so no banco
    let res_ajud = executar_rebaixamento_so_apps(&ContextoRebaixamentoSoApps {
        pessoa: "ana@exemplo.invalid".to_owned(),
        usuario_so: Some("ana".to_owned()),
        areas_afetadas: vec!["trabalho".to_owned()],
        impedimentos_c10_contas_agentes: vec![],
        recursos_c6_para_limpar: vec![],
        recursos_c7_para_limpar: vec![],
        sobras_c6_pos_limpeza: vec![],
        sobras_c7_pos_limpeza: vec![],
        erro_ajudante_suspender: Some("timeout UDS".to_owned()),
        corrida_transacao_passo3: None,
        compensacao_falhou: false,
    });
    assert!(res_ajud.chamou_ajudante_suspender);
    assert!(!res_ajud.usuario_so_anulado_no_banco);

    // Passo 3: corrida/recusa 409 após passo 2 -> compensação usuario_reativar + area_aplicar_acessos
    let res_corrida = executar_rebaixamento_so_apps(&ContextoRebaixamentoSoApps {
        pessoa: "ana@exemplo.invalid".to_owned(),
        usuario_so: Some("ana".to_owned()),
        areas_afetadas: vec!["trabalho".to_owned(), "marketing".to_owned()],
        impedimentos_c10_contas_agentes: vec![],
        recursos_c6_para_limpar: vec!["rotina-1".to_owned()],
        recursos_c7_para_limpar: vec![],
        sobras_c6_pos_limpeza: vec![],
        sobras_c7_pos_limpeza: vec![],
        erro_ajudante_suspender: None,
        corrida_transacao_passo3: Some(MotivoCorridaRebaixamento::VinculosResiduais {
            detalhes: vec!["area-nova".to_owned()],
        }),
        compensacao_falhou: false,
    });
    assert!(!res_corrida.concluido);
    let comp = res_corrida
        .compensacao
        .as_ref()
        .ok_or("plano de compensação deveria estar presente")?;
    assert_eq!(comp.usuario_so_reativar, "ana");
    assert_eq!(comp.areas_reaplicar_acessos, vec!["trabalho", "marketing"]);
    assert!(comp.limpeza_passo_1b_nao_desfeita);
    assert!(!comp.alerta_critico_admin_obrigatorio);
    assert_eq!(res_corrida.erro.as_ref().ok_or("erro ausente")?.status, 409);

    // Caminho feliz completo até o passo 4: derrubar("pessoa:ana@exemplo.invalid")
    let res_ok = executar_rebaixamento_so_apps(&ContextoRebaixamentoSoApps {
        pessoa: "ana@exemplo.invalid".to_owned(),
        usuario_so: Some("ana".to_owned()),
        areas_afetadas: vec!["trabalho".to_owned()],
        impedimentos_c10_contas_agentes: vec![],
        recursos_c6_para_limpar: vec!["r1".to_owned()],
        recursos_c7_para_limpar: vec!["p1".to_owned()],
        sobras_c6_pos_limpeza: vec![],
        sobras_c7_pos_limpeza: vec![],
        erro_ajudante_suspender: None,
        corrida_transacao_passo3: None,
        compensacao_falhou: false,
    });
    assert!(res_ok.concluido);
    assert!(res_ok.usuario_so_anulado_no_banco);
    assert!(res_ok.versao_seguranca_incrementada);
    assert_eq!(
        res_ok.namespace_derrubado.as_deref(),
        Some("pessoa:ana@exemplo.invalid")
    );
    assert!(matches!(
        res_ok.passos_executados.last(),
        Some(PassoRebaixamentoExecutado::Passo4DerrubarCascata { .. })
    ));
    Ok(())
}

// =========================================================================
// 8. C3-20 / C3-21 — Isolamento de nó A7 e os 4 namespaces de derrubar
// =========================================================================

#[test]
fn c3_20_c3_21_isolamento_no_a7_perfis_e_namespaces_derrubar() -> Res {
    let no = RegistroNoUsuarioSo {
        no_id: "no-linux-1".to_owned(),
        dono_pessoa: "admin@exemplo.invalid".to_owned(),
        usuario_so_fixado: "leo".to_owned(),
        uid_so_fixado: Some(1000),
        sistema_op: "linux".to_owned(),
        revogado: false,
    };

    validar_reconexao_no_a7(&no, "leo", Some(1000))?;
    assert_eq!(
        validar_reconexao_no_a7(&no, "ana", Some(1000))
            .err()
            .ok_or("usuario_so divergente deveria falhar")?
            .codigo,
        "conexao.usuario_so_divergente"
    );
    assert_eq!(
        validar_reconexao_no_a7(&no, "leo", Some(1001))
            .err()
            .ok_or("uid_so divergente deveria falhar")?
            .codigo,
        "conexao.usuario_so_divergente"
    );

    validar_autorizados_no_a7(
        &no,
        &[PropostaAutorizadoNo {
            pessoa: "admin@exemplo.invalid".to_owned(),
            escopo_acesso: EscopoAcesso::Completo,
            usuario_so: Some("leo".to_owned()),
            uid_so: Some(1000),
        }],
    )?;

    let err_a7 = validar_autorizados_no_a7(
        &no,
        &[PropostaAutorizadoNo {
            pessoa: "membro@exemplo.invalid".to_owned(),
            escopo_acesso: EscopoAcesso::Completo,
            usuario_so: Some("membro_a".to_owned()),
            uid_so: Some(1002),
        }],
    )
    .err()
    .ok_or("outro usuario_so deveria devolver 403 no.isolamento_usuario_so")?;
    assert_eq!(err_a7.status, 403);
    assert_eq!(err_a7.codigo, "no.isolamento_usuario_so");

    assert_eq!(
        validar_remocao_no_perfis_time(&["perfil-time-1".to_owned()])
            .err()
            .ok_or("perfis pendentes deveria devolver 409")?
            .codigo,
        "no.perfis_do_time_pendentes"
    );
    assert_eq!(
        validar_troca_dono_no_perfis(&["perfil-1".to_owned()])
            .err()
            .ok_or("troca de dono com perfis deveria devolver 409")?
            .codigo,
        "no.dono_com_perfis"
    );

    // Os 4 namespaces fechados de derrubar (C3-21.1)
    let ns_lista = [
        (NamespaceDerrubar::web("sha256abc")?, "web:sha256abc"),
        (NamespaceDerrubar::dev("ap-42")?, "dev:ap-42"),
        (
            NamespaceDerrubar::pessoa("ana@exemplo.invalid")?,
            "pessoa:ana@exemplo.invalid",
        ),
        (
            NamespaceDerrubar::pessoa_aparelhos("ana@exemplo.invalid")?,
            "pessoa:ana@exemplo.invalid:aparelhos",
        ),
    ];
    for (ns, esperado) in ns_lista {
        assert_eq!(ns.formatar(), esperado);
        assert_eq!(NamespaceDerrubar::parsear(esperado)?, ns);
    }
    assert!(NamespaceDerrubar::pessoa("com:dois:pontos").is_err());
    assert!(NamespaceDerrubar::parsear("desconhecido:1").is_err());
    Ok(())
}

// =========================================================================
// 9. C3-24..C3-26 — Múltiplas áreas, SSRF, imutabilidade, última ativa e ARQ-34
// =========================================================================

#[test]
fn c3_24_a_c3_26_multiplas_areas_e_arq34() -> Res {
    let area_ok = validar_criacao_area(
        &EntradaCriarArea {
            id: "engenharia-1".to_owned(),
            nome: "Engenharia".to_owned(),
            descricao: "Área de engenharia".to_owned(),
            cor: CorArea::Azul,
            politica_acesso: PoliticaAcessoArea::Lista,
            origem: OrigemCriacaoArea::Repositorio {
                repo_url: "https://github.com/org/repo.git".to_owned(),
            },
            membros: vec![MembroAreaProposto {
                pessoa: "membro@exemplo.invalid".to_owned(),
                escopo_acesso: EscopoAcesso::Completo,
                papel_area: PapelArea::Operador,
            }],
            cota_bytes: Some(1_048_576),
        },
        &[],
        &[],
    )?;
    assert_eq!(area_ok.raiz_rel, "engenharia-1");
    assert_eq!(area_ok.grupo_so, "orq-area-engenharia-1");

    // repo_url recusando http://, @, loopback, RFC1918, metadata, ::ffff:127.0.0.1
    for url_ruim in [
        "http://github.com/org/repo.git",
        "https://user:pass@github.com/org/repo.git",
        "https://127.0.0.1/repo.git",
        "https://[::1]/repo.git",
        "https://10.0.0.1/repo.git",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/repo.git",
        "https://[::ffff:127.0.0.1]/repo.git",
    ] {
        assert!(
            validar_repo_url_area(url_ruim).is_err(),
            "URL insegura deveria falhar: {url_ruim}"
        );
    }

    // Imutabilidade de id e raiz_rel em PATCH
    let estado_atual = EstadoAreaAtual {
        id: "engenharia-1".to_owned(),
        raiz_rel: "engenharia-1".to_owned(),
        etag: "v1".to_owned(),
        arquivada: false,
    };
    assert_eq!(
        validar_patch_area(
            &estado_atual,
            &EntradaPatchArea {
                etag_base: "v1".to_owned(),
                id_tentativa: Some("outro-id".to_owned()),
                raiz_rel_tentativa: None,
                nome: None,
                descricao: None,
                cor: None,
                politica_acesso: None,
                cota_bytes: None,
            }
        )
        .err()
        .ok_or("alterar id deveria falhar")?
        .codigo,
        "area.id_imutavel"
    );
    assert_eq!(
        validar_patch_area(
            &estado_atual,
            &EntradaPatchArea {
                etag_base: "v1".to_owned(),
                id_tentativa: None,
                raiz_rel_tentativa: Some("outra-raiz".to_owned()),
                nome: None,
                descricao: None,
                cor: None,
                politica_acesso: None,
                cota_bytes: None,
            }
        )
        .err()
        .ok_or("alterar raiz_rel deveria falhar")?
        .codigo,
        "area.raiz_rel_imutavel"
    );

    // so_apps recusado em areas_membros (409 area.so_apps_proibido)
    assert_eq!(
        validar_vinculo_membro_area(EscopoAcesso::SoApps, PapelArea::SomenteLeitura)
            .err()
            .ok_or("so_apps em areas_membros deveria falhar")?
            .codigo,
        "area.so_apps_proibido"
    );

    // Última área ativa -> 409 area.ultima_ativa
    assert_eq!(
        validar_arquivamento_area(false, 1)
            .err()
            .ok_or("arquivar última área ativa deveria dar 409")?
            .codigo,
        "area.ultima_ativa"
    );
    validar_arquivamento_area(false, 2)?;

    // Transição automática de area_ativa_id (PES-17)
    let ativas = vec!["area-b".to_owned(), "area-c".to_owned()];
    assert_eq!(
        resolver_area_ativa_automatica(EscopoAcesso::Completo, Some("area-arquivada"), &ativas),
        Some("area-b".to_owned())
    );
    assert_eq!(
        resolver_area_ativa_automatica(EscopoAcesso::SoApps, Some("area-b"), &ativas),
        None
    );
    assert_eq!(
        validar_troca_area_ativa(EscopoAcesso::Completo, "inexistente", &ativas)
            .err()
            .ok_or("área não autorizada deveria devolver 403")?
            .status,
        403
    );

    // ARQ-34 automático quando há membro não-admin ou todos_membros
    let so_admin = vec![MembroAreaAtivo {
        pessoa: "admin@exemplo.invalid".to_owned(),
        papel_conta: PapelContaS4::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
        estado_conta: EstadoConta::Ativa,
        papel_area: PapelArea::Administrador,
    }];
    assert!(!arq34_ativo_na_area(PoliticaAcessoArea::Lista, &so_admin));
    assert!(arq34_ativo_na_area(
        PoliticaAcessoArea::TodosMembros,
        &so_admin
    ));
    let mut com_membro = so_admin.clone();
    com_membro.push(MembroAreaAtivo {
        pessoa: "membro@exemplo.invalid".to_owned(),
        papel_conta: PapelContaS4::Usuario,
        escopo_acesso: EscopoAcesso::Completo,
        estado_conta: EstadoConta::Ativa,
        papel_area: PapelArea::Operador,
    });
    assert!(arq34_ativo_na_area(PoliticaAcessoArea::Lista, &com_membro));
    Ok(())
}

// =========================================================================
// 10. C3-28..C3-32 — Ajudante: envelope, matriz 6 × 15, validadores, OOM, systemd
// =========================================================================

#[test]
fn c3_28_a_c3_32_ajudante_envelope_matriz_6x15_validadores_e_systemd() -> Res {
    let ctx = contexto_ajudante_padrao();

    // SO_PEERCRED e UID gerenciado
    validar_peer_ajudante(990, 990)?;
    assert_eq!(
        validar_peer_ajudante(1000, 990)
            .err()
            .ok_or("peer diferente deveria falhar")?
            .status,
        403
    );
    assert!(validar_peer_ajudante(0, 0).is_err());
    validar_uid_gerenciado(1000, 990)?;
    assert!(validar_uid_gerenciado(999, 990).is_err());
    assert!(validar_uid_gerenciado(990, 990).is_err());

    // Quadro > 64 KiB recusado (413) e deny_unknown_fields no envelope e em acao
    let grande = vec![b' '; MAX_QUADRO_AJUDANTE_BYTES + 1];
    assert_eq!(
        parsear_quadro_ajudante(&grande)
            .err()
            .ok_or("quadro > 64 KiB deveria dar 413")?
            .status,
        413
    );

    let json_campo_extra_env = serde_json::to_vec(&json!({
        "v": 1,
        "id_operacao": "op_0123456789abcdef",
        "origem_autorizacao": "nivel3_direto",
        "solicitante_pessoa": "admin@exemplo.invalid",
        "desafio_n3_hash": HASH_64,
        "campo_intruso": true,
        "acao": { "tipo": "isolamento_conferir", "modo": "verificar" }
    }))?;
    assert!(parsear_quadro_ajudante(&json_campo_extra_env).is_err());

    let json_campo_extra_acao = serde_json::to_vec(&json!({
        "v": 1,
        "id_operacao": "op_0123456789abcdef",
        "origem_autorizacao": "nivel3_direto",
        "solicitante_pessoa": "admin@exemplo.invalid",
        "desafio_n3_hash": HASH_64,
        "acao": { "tipo": "isolamento_conferir", "modo": "verificar", "extra": 1 }
    }))?;
    assert!(parsear_quadro_ajudante(&json_campo_extra_acao).is_err());

    let json_op_desconhecida = serde_json::to_vec(&json!({
        "v": 1,
        "id_operacao": "op_0123456789abcdef",
        "origem_autorizacao": "nivel3_direto",
        "solicitante_pessoa": "admin@exemplo.invalid",
        "desafio_n3_hash": HASH_64,
        "acao": { "tipo": "executar_shell", "cmd": "id" }
    }))?;
    assert!(parsear_quadro_ajudante(&json_op_desconhecida).is_err());

    // Exercitar as 15 operações fechadas + verificar matriz 6 origens
    let acoes_15: Vec<AcaoAjudante> = vec![
        AcaoAjudante::UsuarioCriar {
            usuario_so: "maria_dev".to_owned(),
            grupo_principal: None,
            nome_exibicao_sanitizado: "Maria Dev".to_owned(),
        },
        AcaoAjudante::UsuarioSuspenderOuReativar {
            usuario_so: "maria_dev".to_owned(),
            modo: ModoSuspensaoUsuario::Suspender,
        },
        AcaoAjudante::AreaCriarOuArquivar {
            area_id: "engenharia".to_owned(),
            raiz_rel: "engenharia".to_owned(),
            modo: ModoAreaAjudante::Criar,
        },
        AcaoAjudante::AreaAplicarAcessos {
            area_id: "engenharia".to_owned(),
            raiz_rel: "engenharia".to_owned(),
            usuarios_rw: vec!["maria_dev".to_owned()],
            usuarios_ro: vec![],
        },
        AcaoAjudante::AppUnidadeGerir {
            app_slug: "financeiro".to_owned(),
            modo: ModoAppUnidade::Publicar,
            memoria_max_mb: Some(512),
            cpu_quota_pct: Some(100),
        },
        AcaoAjudante::PacoteInstalarAllowlist {
            pacotes: vec!["sqlite3".to_owned()],
        },
        AcaoAjudante::AtualizacaoAplicarAssinada {
            artefato_rel: "1.5.0/release-manifest.json".to_owned(),
            assinatura_rel: "1.5.0/release-manifest.json.minisig".to_owned(),
            versao_alvo: "1.5.0".to_owned(),
            modo: ModoAtualizacao::Atualizar,
        },
        AcaoAjudante::IsolamentoConferir {
            modo: ModoIsolamento::Verificar,
        },
        AcaoAjudante::ProxyWarpGerir {
            modo: ModoProxyWarp::Reiniciar,
            forcar_admin: false,
        },
        AcaoAjudante::NavegadorRuntimeGerir {
            modo: ModoNavegadorRuntime::Instalar,
            alvo: AlvoNavegadorRuntime::Playwright,
            versao: "1.52.0".to_owned(),
            sha256_esperado: HASH_64.to_owned(),
            assinatura_ed25519: None,
        },
        AcaoAjudante::ReceitaAplicar {
            receita_id: "systemd_hardening".to_owned(),
            modo: ModoReceita::Verificar,
            parametros_tipados: BTreeMap::new(),
        },
        AcaoAjudante::BordaEnderecoGerir {
            troca_id: "troca_01".to_owned(),
            acao: AcaoBordaEndereco::AplicarProvisorio,
            portal: "portal.a.invalid".to_owned(),
            apps: "apps.b.invalid".to_owned(),
            publicados: "pub.c.invalid".to_owned(),
            prazo_reversao_s: 120,
        },
        AcaoAjudante::RedeAplicar {
            modo: ModoRedeAplicar::Politica,
            versao: Some(2),
            documento_rel: Some("rede/2.json".to_owned()),
            hash_sha256: Some(HASH_64.to_owned()),
            prazo_reversao_s: Some(120),
            diferenca_sem_risco_trancar: Some(false),
            itens: None,
            lote_rel: None,
            adicionar: None,
            ligar: None,
            desligar: None,
        },
        AcaoAjudante::RedeConfirmar {
            alteracao_id: "alt_01".to_owned(),
            acao: AcaoRedeConfirmar::Confirmar,
            origem: Some("1.1.1.1".to_owned()),
        },
        AcaoAjudante::RedeLer {
            escopo: EscopoRedeLer::Estado,
        },
    ];
    assert_eq!(acoes_15.len(), 15);

    // Todas as 15 (política em rede_aplicar) passam sob nivel3_direto e gravam ajudante_operacoes
    for (idx, acao) in acoes_15.iter().enumerate() {
        let req = RequisicaoAjudante {
            v: 1,
            id_operacao: format!("op_nivel3_teste_{idx:04}"),
            origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
            convite_id: None,
            solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
            desafio_n3_hash: Some(HASH_64.to_owned()),
            acao: acao.clone(),
        };
        let bytes = serde_json::to_vec(&req)?;
        let parseada = parsear_quadro_ajudante(&bytes)?;
        let dec = validar_requisicao_ajudante(&parseada, &ctx)?;
        assert!(dec.grava_ajudante_operacoes);
    }

    // nivel3_direto DEVE recusar rede_aplicar bloqueio_auto (exclusivo de vigia_rede)
    let acao_bloqueio_auto = AcaoAjudante::RedeAplicar {
        modo: ModoRedeAplicar::BloqueioAuto,
        versao: None,
        documento_rel: None,
        hash_sha256: None,
        prazo_reversao_s: None,
        diferenca_sem_risco_trancar: None,
        itens: None,
        lote_rel: None,
        adicionar: Some(vec![ItemBloqueioAuto {
            cidr: "1.1.1.1/32".to_owned(),
            prazo_s: 3600,
        }]),
        ligar: None,
        desligar: None,
    };
    let req_n3_auto = RequisicaoAjudante {
        v: 1,
        id_operacao: "op_n3_bloqueio_auto_01".to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
        convite_id: None,
        solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
        desafio_n3_hash: Some(HASH_64.to_owned()),
        acao: acao_bloqueio_auto.clone(),
    };
    assert_eq!(
        validar_requisicao_ajudante(&req_n3_auto, &ctx)
            .err()
            .ok_or("nivel3_direto em bloqueio_auto deveria falhar")?
            .codigo,
        "ajudante.origem_incompativel_acao"
    );

    // vigia_rede aceita bloqueio_auto e impõe tetos 64/chamada e 600/hora
    let req_vigia_rede = RequisicaoAjudante {
        v: 1,
        id_operacao: "op_vigia_rede_auto_01".to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::VigiaRede,
        convite_id: None,
        solicitante_pessoa: None,
        desafio_n3_hash: None,
        acao: acao_bloqueio_auto,
    };
    let dec_vr = validar_requisicao_ajudante(&req_vigia_rede, &ctx)?;
    assert_eq!(dec_vr.verbo_canonico, "rede_bloqueio_auto");
    assert!(dec_vr.grava_ajudante_operacoes);

    let mut ctx_cheio_hora = ctx.clone();
    ctx_cheio_hora.bloqueios_auto_na_hora = 600;
    assert_eq!(
        validar_requisicao_ajudante(&req_vigia_rede, &ctx_cheio_hora)
            .err()
            .ok_or("teto 600/h deveria falhar")?
            .status,
        429
    );

    // convite: aceita estritamente usuario_criar e area_aplicar_acessos; recusa demais
    for acao in &acoes_15 {
        let req_conv = RequisicaoAjudante {
            v: 1,
            id_operacao: "op_convite_matriz_01".to_owned(),
            origem_autorizacao: OrigemAutorizacaoAjudante::Convite,
            convite_id: Some("conv-123".to_owned()),
            solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
            desafio_n3_hash: Some(HASH_64.to_owned()),
            acao: acao.clone(),
        };
        let esperado_ok = matches!(
            acao,
            AcaoAjudante::UsuarioCriar { .. } | AcaoAjudante::AreaAplicarAcessos { .. }
        );
        assert_eq!(
            validar_requisicao_ajudante(&req_conv, &ctx).is_ok(),
            esperado_ok
        );
    }

    // vigia_saude_warp: só reiniciar/recadastrar sem forcar_admin, com cooldown soberano 300s / 21600s
    let req_warp_ok = RequisicaoAjudante {
        v: 1,
        id_operacao: "op_warp_vigia_0001".to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::VigiaSaudeWarp,
        convite_id: None,
        solicitante_pessoa: None,
        desafio_n3_hash: None,
        acao: AcaoAjudante::ProxyWarpGerir {
            modo: ModoProxyWarp::Recadastrar,
            forcar_admin: false,
        },
    };
    validar_requisicao_ajudante(&req_warp_ok, &ctx)?;

    let mut ctx_warp_cd = ctx.clone();
    ctx_warp_cd.ultimo_warp_recadastro_em = Some(ctx.agora_s - 3600);
    assert_eq!(
        validar_requisicao_ajudante(&req_warp_ok, &ctx_warp_cd)
            .err()
            .ok_or("cooldown 6h deveria retornar 429")?
            .status,
        429
    );

    let req_warp_forcar = RequisicaoAjudante {
        v: 1,
        id_operacao: "op_warp_vigia_0002".to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::VigiaSaudeWarp,
        convite_id: None,
        solicitante_pessoa: None,
        desafio_n3_hash: None,
        acao: AcaoAjudante::ProxyWarpGerir {
            modo: ModoProxyWarp::Recadastrar,
            forcar_admin: true,
        },
    };
    assert!(validar_requisicao_ajudante(&req_warp_forcar, &ctx).is_err());

    // admin_sessao: politica segura OK, bloqueio_delta >= /24 e <= 7d público OK, privado/amplo recusado
    let req_as_delta_ok = RequisicaoAjudante {
        v: 1,
        id_operacao: "op_admin_sessao_001".to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::AdminSessao,
        convite_id: None,
        solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
        desafio_n3_hash: None,
        acao: AcaoAjudante::RedeAplicar {
            modo: ModoRedeAplicar::BloqueioDelta,
            versao: None,
            documento_rel: None,
            hash_sha256: None,
            prazo_reversao_s: None,
            diferenca_sem_risco_trancar: None,
            itens: Some(ItensBloqueioDelta {
                adicionar: vec![ItemBloqueioDelta {
                    cidr: "8.8.8.0/24".to_owned(),
                    prazo_s: Some(86_400),
                }],
                remover: vec![],
            }),
            lote_rel: None,
            adicionar: None,
            ligar: None,
            desligar: None,
        },
    };
    validar_requisicao_ajudante(&req_as_delta_ok, &ctx)?;

    // admin_sessao recusando faixa privada (R12) e /16 amplo
    for cidr_ruim in ["10.0.0.0/24", "8.8.0.0/16"] {
        let mut r_ruim = req_as_delta_ok.clone();
        r_ruim.acao = AcaoAjudante::RedeAplicar {
            modo: ModoRedeAplicar::BloqueioDelta,
            versao: None,
            documento_rel: None,
            hash_sha256: None,
            prazo_reversao_s: None,
            diferenca_sem_risco_trancar: None,
            itens: Some(ItensBloqueioDelta {
                adicionar: vec![ItemBloqueioDelta {
                    cidr: cidr_ruim.to_owned(),
                    prazo_s: Some(3600),
                }],
                remover: vec![],
            }),
            lote_rel: None,
            adicionar: None,
            ligar: None,
            desligar: None,
        };
        assert!(validar_requisicao_ajudante(&r_ruim, &ctx).is_err());
    }

    // C11-36.1 (DeepSeek 1214 #27): `hash_sha256` só acompanha `lote_rel`; com `itens`
    // no quadro é campo incompatível.
    let mut r_itens_hash = req_as_delta_ok.clone();
    if let AcaoAjudante::RedeAplicar { hash_sha256, .. } = &mut r_itens_hash.acao {
        *hash_sha256 = Some("ab".repeat(32));
    }
    assert_eq!(
        validar_requisicao_ajudante(&r_itens_hash, &ctx)
            .err()
            .map(|e| e.codigo),
        Some("ajudante.campo_incompativel_modo".to_owned())
    );

    // coleta_rede: só rede_ler (contadores/estado) com grava_ajudante_operacoes == false
    let req_coleta = RequisicaoAjudante {
        v: 1,
        id_operacao: "op_coleta_rede_0001".to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::ColetaRede,
        convite_id: None,
        solicitante_pessoa: None,
        desafio_n3_hash: None,
        acao: AcaoAjudante::RedeLer {
            escopo: EscopoRedeLer::Contadores,
        },
    };
    let dec_col = validar_requisicao_ajudante(&req_coleta, &ctx)?;
    assert!(!dec_col.grava_ajudante_operacoes);

    let req_coleta_conex = RequisicaoAjudante {
        acao: AcaoAjudante::RedeLer {
            escopo: EscopoRedeLer::Conexoes,
        },
        ..req_coleta
    };
    assert!(validar_requisicao_ajudante(&req_coleta_conex, &ctx).is_err());

    // Validadores rigorosos: usuários reservados, app_slug/sshd, pacotes allowlist, SemVer anti-downgrade
    for reservado in USUARIOS_SO_RESERVADOS
        .iter()
        .copied()
        .chain(["systemd-resolved", "ana; id"])
    {
        let req_res = RequisicaoAjudante {
            v: 1,
            id_operacao: "op_usuario_reservado_01".to_owned(),
            origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
            convite_id: None,
            solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
            desafio_n3_hash: Some(HASH_64.to_owned()),
            acao: AcaoAjudante::UsuarioCriar {
                usuario_so: reservado.to_owned(),
                grupo_principal: None,
                nome_exibicao_sanitizado: "Teste".to_owned(),
            },
        };
        assert!(validar_requisicao_ajudante(&req_res, &ctx).is_err());
    }

    assert_eq!(
        nome_unidade_app_permitida("financeiro")?,
        "orq-app@financeiro.service"
    );
    assert!(nome_unidade_app_permitida("sshd").is_err());
    assert!(validar_unidade_template_app("sshd.service").is_err());
    assert!(validar_unidade_template_app("systemd-journald.service").is_err());
    assert!(validar_unidade_template_app("orquestrador-servico.service").is_err());

    // Pacotes fora da allowlist ou flag -> 403 ajudante.pacote_nao_permitido
    for pkg_ruim in ["curl", "--force", "../evil"] {
        let req_pkg = RequisicaoAjudante {
            v: 1,
            id_operacao: "op_pacote_proibido_01".to_owned(),
            origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
            convite_id: None,
            solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
            desafio_n3_hash: Some(HASH_64.to_owned()),
            acao: AcaoAjudante::PacoteInstalarAllowlist {
                pacotes: vec![pkg_ruim.to_owned()],
            },
        };
        let err = validar_requisicao_ajudante(&req_pkg, &ctx)
            .err()
            .ok_or("pacote proibido deveria falhar")?;
        assert_eq!(err.status, 403);
        assert_eq!(err.codigo, "ajudante.pacote_nao_permitido");
    }

    // receita_aplicar recusa firewall_base (jamais contorna 13ª operação rede_aplicar)
    let req_rec_proib = RequisicaoAjudante {
        v: 1,
        id_operacao: "op_receita_proib_0001".to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
        convite_id: None,
        solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
        desafio_n3_hash: Some(HASH_64.to_owned()),
        acao: AcaoAjudante::ReceitaAplicar {
            receita_id: "firewall_base".to_owned(),
            modo: ModoReceita::Aplicar,
            parametros_tipados: BTreeMap::new(),
        },
    };
    assert_eq!(
        validar_requisicao_ajudante(&req_rec_proib, &ctx)
            .err()
            .ok_or("firewall_base em receita_aplicar deveria falhar")?
            .codigo,
        "ajudante.receita_nao_permitida"
    );

    // rede_confirmar recusa origem em faixa reservada/local (127.0.0.1 e RFC 5737)
    for orig_ruim in ["127.0.0.1", "198.51.100.25", "10.0.0.1"] {
        let req_orig_ruim = RequisicaoAjudante {
            v: 1,
            id_operacao: "op_rede_conf_ruim_01".to_owned(),
            origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
            convite_id: None,
            solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
            desafio_n3_hash: Some(HASH_64.to_owned()),
            acao: AcaoAjudante::RedeConfirmar {
                alteracao_id: "alt_01".to_owned(),
                acao: AcaoRedeConfirmar::Confirmar,
                origem: Some(orig_ruim.to_owned()),
            },
        };
        assert_eq!(
            validar_requisicao_ajudante(&req_orig_ruim, &ctx)
                .err()
                .ok_or("origem reservada em rede_confirmar deveria falhar")?
                .codigo,
            "rede.origem_prova_invalida"
        );
    }

    // SemVer estritamente crescente em atualizar (downgrade recusado)
    assert!(SemVer::parsear("1.4.2")? > SemVer::parsear("1.4.2-rc.1")?);
    assert!(SemVer::parsear("2.0.0")? > SemVer::parsear("1.99.99")?);
    let req_downgrade = RequisicaoAjudante {
        v: 1,
        id_operacao: "op_atualizacao_down_01".to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
        convite_id: None,
        solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
        desafio_n3_hash: Some(HASH_64.to_owned()),
        acao: AcaoAjudante::AtualizacaoAplicarAssinada {
            artefato_rel: "1.4.1/release-manifest.json".to_owned(),
            assinatura_rel: "1.4.1/release-manifest.json.minisig".to_owned(),
            versao_alvo: "1.4.1".to_owned(),
            modo: ModoAtualizacao::Atualizar,
        },
    };
    let err_dg = validar_requisicao_ajudante(&req_downgrade, &ctx)
        .err()
        .ok_or("downgrade deveria falhar")?;
    assert_eq!(err_dg.status, 409);
    assert_eq!(err_dg.codigo, "atualizacao.downgrade_recusado");

    // Hierarquia OOM: -500 < 0 < +200 < +500
    assert_eq!(oom_score_adjust(ClasseOom::Servico), -500);
    assert_eq!(oom_score_adjust(ClasseOom::Ajudante), -500);
    assert_eq!(oom_score_adjust(ClasseOom::Motor), 0);
    assert_eq!(oom_score_adjust(ClasseOom::SessaoAgente), 200);
    assert_eq!(oom_score_adjust(ClasseOom::ComandoFilho), 500);
    assert!(oom_score_adjust(ClasseOom::Servico) < oom_score_adjust(ClasseOom::Motor));
    assert!(oom_score_adjust(ClasseOom::Motor) < oom_score_adjust(ClasseOom::SessaoAgente));
    assert!(oom_score_adjust(ClasseOom::SessaoAgente) < oom_score_adjust(ClasseOom::ComandoFilho));

    // Diretivas systemd confinadas com IPAccounting=yes (C3-30.1)
    let dir_membro = gerar_diretivas_unidade_membro(
        "motor",
        "maria_dev",
        "/srv/areas",
        &["/srv/areas/engenharia".to_owned()],
        &LimitesCgroupUnidade::default(),
    )?;
    assert_eq!(dir_membro.nome_unidade, "orq-motor@maria_dev.service");
    assert_eq!(dir_membro.obter("NoNewPrivileges"), Some("yes"));
    assert_eq!(dir_membro.obter("ProtectSystem"), Some("strict"));
    assert_eq!(dir_membro.obter("ProtectHome"), Some("tmpfs"));
    assert_eq!(dir_membro.obter("IPAccounting"), Some("yes"));
    assert_eq!(
        dir_membro.obter("BindPaths"),
        Some("/home/maria_dev /srv/areas/engenharia")
    );
    assert!(
        dir_membro
            .renderizar_secao_service()
            .contains("IPAccounting=yes")
    );

    let dir_app = gerar_diretivas_unidade_app("financeiro", &LimitesCgroupUnidade::default())?;
    assert_eq!(dir_app.nome_unidade, "orq-app@financeiro.service");
    assert_eq!(dir_app.obter("IPAccounting"), Some("yes"));
    Ok(())
}

// =========================================================================
// 11. Garantia estrita de 100% snake_case em serde
// =========================================================================

#[test]
fn c3_serializacao_100_porcento_snake_case() -> Res {
    let amostras = vec![
        serde_json::to_value(OrigemConexao::UdsProxy {
            uid_peer: 101,
            cabecalho_ip_encaminhado: Some("203.0.113.1".to_owned()),
        })?,
        serde_json::to_value(conta_admin_ativa())?,
        serde_json::to_value(NamespaceDerrubar::pessoa_aparelhos("ana@exemplo.invalid")?)?,
        serde_json::to_value(EntradaCriarArea {
            id: "a1".to_owned(),
            nome: "A1".to_owned(),
            descricao: String::new(),
            cor: CorArea::Ambar,
            politica_acesso: PoliticaAcessoArea::TodosMembros,
            origem: OrigemCriacaoArea::PromoverPasta {
                area_origem_id: "principal".to_owned(),
                pasta_origem_rel: "sub/pasta".to_owned(),
            },
            membros: vec![],
            cota_bytes: Some(100),
        })?,
        serde_json::to_value(RequisicaoAjudante {
            v: 1,
            id_operacao: "op_snake_case_0001".to_owned(),
            origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
            convite_id: None,
            solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
            desafio_n3_hash: Some(HASH_64.to_owned()),
            acao: AcaoAjudante::AtualizacaoAplicarAssinada {
                artefato_rel: "1.5.0/release-manifest.json".to_owned(),
                assinatura_rel: "1.5.0/release-manifest.json.minisig".to_owned(),
                versao_alvo: "1.5.0".to_owned(),
                modo: ModoAtualizacao::Atualizar,
            },
        })?,
    ];
    for amostra in &amostras {
        verificar_chaves_snake_case(amostra)?;
    }
    Ok(())
}

// =========================================================================
// 12. Regressões da Auditoria R1 — Todos os 11 itens (#1..#11)
// =========================================================================

#[test]
fn r2_itens_1_2_5a_em_voo_ttl_lru_segregado_pessoa_254_e_relogio_fechado() -> Res {
    let mut lim = LimitadorForcaBrutaAuth::com_capacidades(4, 6, 4);
    let t0 = 50_000i64;

    // #1: reserva órfã expira automaticamente após TTL de 60 s (evitando lockout permanente)
    let r_orfa = lim.reservar(&PedidoTentativaAuth {
        pessoa: "ana@exemplo.invalid",
        ip_chave: "203.0.113.1/32",
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0,
    })?;
    assert_eq!(r_orfa.reservado_em(), t0);

    // Em t0 + 59 ainda bloqueia (429)
    assert_eq!(
        lim.reservar(&PedidoTentativaAuth {
            pessoa: "ana@exemplo.invalid",
            ip_chave: "203.0.113.1/32",
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + TTL_RESERVA_EM_VOO_S - 1,
        })
        .err()
        .ok_or("reserva em voo antes de 60 s deveria bloquear")?
        .status,
        429
    );

    // Em t0 + 60 a reserva órfã expira e nova reserva assume a vaga
    let r_nova = lim.reservar(&PedidoTentativaAuth {
        pessoa: "ana@exemplo.invalid",
        ip_chave: "203.0.113.1/32",
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0 + TTL_RESERVA_EM_VOO_S,
    })?;
    // Cancelar a reserva antiga expirada NÃO pode derrubar a vaga da nova reserva!
    lim.cancelar_reserva(r_orfa);
    assert_eq!(lim.total_em_voo(t0 + TTL_RESERVA_EM_VOO_S + 1), 1);
    lim.registrar_sucesso(r_nova);
    assert_eq!(lim.total_em_voo(t0 + TTL_RESERVA_EM_VOO_S + 1), 0);

    // #2: limite pessoa.len() <= 254 bytes
    let pessoa_255 = format!("{}@exemplo.invalid", "a".repeat(MAX_PESSOA_AUTH_BYTES));
    assert_eq!(
        lim.reservar(&PedidoTentativaAuth {
            pessoa: &pessoa_255,
            ip_chave: "203.0.113.2/32",
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: false,
            tem_campo_credencial: true,
            agora_s: t0,
        })
        .err()
        .ok_or("pessoa > 254 bytes deveria devolver 400")?
        .status,
        400
    );

    // #2: flood de /64 IPv6 distintos respeita o teto LRU sem crescer infinitamente e
    // nomes inexistentes não despejam pares reais (balde segregado)
    let r_real = lim.reservar(&PedidoTentativaAuth {
        pessoa: "real@exemplo.invalid",
        ip_chave: "198.51.100.1/32",
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0,
    })?;
    lim.registrar_falha(r_real, t0);

    for i in 0..30 {
        let ip_flood = format!("2001:db8:abcd:{i:x}::/64");
        let nome_inex = format!("flood{i}@exemplo.invalid");
        let rf = lim.reservar(&PedidoTentativaAuth {
            pessoa: &nome_inex,
            ip_chave: &ip_flood,
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: false,
            tem_campo_credencial: true,
            agora_s: t0 + 1,
        })?;
        lim.registrar_falha(rf, t0 + 1);
    }
    assert!(lim.total_chaves_falhas_ip() <= 6);
    assert!(lim.total_chaves_falhas_par() <= 8);
    assert_eq!(
        lim.falhas_ativas_par("real@exemplo.invalid", "198.51.100.1/32", t0 + 2),
        1
    );

    // #2: após expirar janela (900 s), consultar poda e apaga a chave vazia
    assert_eq!(
        lim.falhas_ativas_par("real@exemplo.invalid", "198.51.100.1/32", t0 + 1_000),
        0
    );
    let r_limpa_ip = lim.reservar(&PedidoTentativaAuth {
        pessoa: "real@exemplo.invalid",
        ip_chave: "198.51.100.1/32",
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0 + 1_000,
    })?;
    lim.registrar_sucesso(r_limpa_ip);
    assert_eq!(
        lim.falhas_ativas_par("real@exemplo.invalid", "198.51.100.1/32", t0 + 1_000),
        0
    );

    // #5a: relógio voltado em primeira-entrada falha fechado com retry_after_s == 86_400
    for i in 0..10 {
        let ip_d = format!("192.0.2.{}/32", i + 10);
        let r = lim.reservar(&PedidoTentativaAuth {
            pessoa: "alvo-pe@exemplo.invalid",
            ip_chave: &ip_d,
            fluxo: FluxoAuth::AparelhoPrimeiraEntrada,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + 5_000,
        })?;
        lim.registrar_falha(r, t0 + 5_000);
    }
    let err_recuo_pe = lim
        .reservar(&PedidoTentativaAuth {
            pessoa: "alvo-pe@exemplo.invalid",
            ip_chave: "192.0.2.99/32",
            fluxo: FluxoAuth::AparelhoPrimeiraEntrada,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0,
        })
        .err()
        .ok_or("relógio recuado em primeira-entrada deveria falhar fechado com 429")?;
    assert_eq!(err_recuo_pe.status, 429);
    assert_eq!(err_recuo_pe.retry_after_s, Some(86_400));
    Ok(())
}

#[test]
fn r2_itens_7_9_11a_2fa_titular_cf_duplicado_e_autorizacao_recurso_fail_closed() -> Res {
    let pol = politica_padrao();
    let cfg = ConfigProxyConfiavel {
        uids_proxy_confiavel: vec![101],
        uid_servico: 990,
        uid_ajudante: 0,
        uids_membros: vec![1000],
        prefixo_ipv6_bits: 64,
    };

    // #9: CF-Connecting-IP duplicado -> 400 proxy.ip_encaminhado_duplicado
    let uds = OrigemConexao::UdsProxy {
        uid_peer: 101,
        cabecalho_ip_encaminhado: None,
    };
    let dup = vec![
        ("CF-Connecting-IP".to_owned(), "203.0.113.1".to_owned()),
        ("cf-connecting-ip".to_owned(), "203.0.113.2".to_owned()),
    ];
    let err_dup = ip_do_cliente_com_cabecalhos(&uds, &dup, &cfg)
        .err()
        .ok_or("CF-Connecting-IP duplicado deveria devolver 400")?;
    assert_eq!(err_dup.status, 400);
    assert_eq!(err_dup.codigo, "proxy.ip_encaminhado_duplicado");

    // #7: 2FA pendente libera as 3 rotas /api/v1/auth/titular/* e bloqueia nivel3
    let mut admin_sem_2fa = conta_admin_ativa();
    admin_sem_2fa.totp_ativo = false;
    admin_sem_2fa.tem_passkey = false;
    for (m, c) in [
        (MetodoHttp::Post, "/api/v1/auth/titular/desafios"),
        (MetodoHttp::Get, "/api/v1/auth/titular/desafios/des_01"),
        (
            MetodoHttp::Post,
            "/api/v1/auth/titular/desafios/des_01/confirmar",
        ),
    ] {
        let mut r = RequisicaoMiddleware::nova(m, c);
        r.conta = Some(admin_sem_2fa.clone());
        r.credencial = CredencialRequisicao::CookieSessaoWeb {
            versao_seguranca: 1,
            epoca_seguranca_global: 1,
        };
        r.origin = Some("https://portal.exemplo.invalid".to_owned());
        r.autorizacao_recurso_ok = true;
        avaliar_cadeia_autorizacao(&r, &pol)?;
    }

    let mut r_n3_bloqueado =
        RequisicaoMiddleware::nova(MetodoHttp::Post, "/api/v1/auth/nivel3/desafios");
    r_n3_bloqueado.conta = Some(admin_sem_2fa);
    r_n3_bloqueado.credencial = CredencialRequisicao::CookieSessaoWeb {
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
    };
    r_n3_bloqueado.origin = Some("https://portal.exemplo.invalid".to_owned());
    r_n3_bloqueado.autorizacao_recurso_ok = true;
    assert_eq!(
        avaliar_cadeia_autorizacao(&r_n3_bloqueado, &pol)
            .err()
            .ok_or("nivel3 com 2FA pendente deveria retornar 403")?
            .codigo,
        "auth.dois_passos_obrigatorio"
    );

    // #11a: autorizacao_recurso_ok nasce false (fail-closed)
    let mut r_padrao = RequisicaoMiddleware::nova(MetodoHttp::Get, "/api/v1/areas");
    assert!(!r_padrao.autorizacao_recurso_ok);
    r_padrao.conta = Some(conta_admin_ativa());
    r_padrao.credencial = CredencialRequisicao::CookieSessaoWeb {
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
    };
    let err_rec = avaliar_cadeia_autorizacao(&r_padrao, &pol)
        .err()
        .ok_or("autorizacao_recurso_ok padrão false deveria falhar na etapa 9")?;
    assert_eq!(err_rec.status, 403);
    assert_eq!(err_rec.codigo, "recurso.acesso_negado");
    Ok(())
}

#[test]
fn r2_itens_3_8_11b_promover_pasta_c5_07_3_rebaixamento_ns_email_e_host_exato() -> Res {
    // #3: lista completa C5-07.3 bloqueada em qualquer segmento/subcaminho de promover_pasta
    for sensivel in [
        ".git",
        "proj/.git/hooks",
        ".secrets",
        ".env",
        ".env.local",
        "app/.envrc",
        ".ssh",
        "home/.ssh/keys",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".password-store",
        ".config/gcloud",
        "backup/.config/gcloud/creds",
    ] {
        assert!(
            contem_caminho_sensivel_c5_07_3(sensivel),
            "caminho sensível deveria ser bloqueado: {sensivel}"
        );
        let err = validar_criacao_area(
            &EntradaCriarArea {
                id: "nova-area".to_owned(),
                nome: "Nova".to_owned(),
                descricao: String::new(),
                cor: CorArea::Neutro,
                politica_acesso: PoliticaAcessoArea::Lista,
                origem: OrigemCriacaoArea::PromoverPasta {
                    area_origem_id: "principal".to_owned(),
                    pasta_origem_rel: sensivel.to_owned(),
                },
                membros: vec![],
                cota_bytes: None,
            },
            &[],
            &[],
        )
        .err()
        .ok_or_else(|| format!("promover_pasta deveria bloquear {sensivel}"))?;
        assert_eq!(err.status, 403);
        assert_eq!(err.codigo, "area.pasta_origem_sensivel");
    }
    assert!(!contem_caminho_sensivel_c5_07_3("app/.config/tema"));

    // #8: passo 4 com identificador/namespace inválido falha e aciona compensação (nunca concluido)
    let res_ns_inv = executar_rebaixamento_so_apps(&ContextoRebaixamentoSoApps {
        pessoa: "malformado:com:dois:pontos".to_owned(),
        usuario_so: Some("ana".to_owned()),
        areas_afetadas: vec!["trabalho".to_owned()],
        impedimentos_c10_contas_agentes: vec![],
        recursos_c6_para_limpar: vec![],
        recursos_c7_para_limpar: vec![],
        sobras_c6_pos_limpeza: vec![],
        sobras_c7_pos_limpeza: vec![],
        erro_ajudante_suspender: None,
        corrida_transacao_passo3: None,
        compensacao_falhou: false,
    });
    assert!(!res_ns_inv.concluido);
    assert!(!res_ns_inv.usuario_so_anulado_no_banco);
    assert!(res_ns_inv.namespace_derrubado.is_none());
    let comp = res_ns_inv
        .compensacao
        .as_ref()
        .ok_or("passo 4 inválido deveria acionar compensação")?;
    assert_eq!(comp.usuario_so_reativar, "ana");
    assert_eq!(comp.areas_reaplicar_acessos, vec!["trabalho"]);
    assert_eq!(
        res_ns_inv.erro.as_ref().ok_or("erro ausente")?.codigo,
        "derrubar.identificador_invalido"
    );

    // #8: validar_email recusa ':' e aplica teto <= 128 bytes
    assert!(validar_email("user:name@exemplo.invalid").is_err());
    let email_129 = format!("{}@exemplo.invalid", "a".repeat(EMAIL_MAX_BYTES - 15));
    assert_eq!(email_129.len(), 129);
    assert!(validar_email(&email_129).is_err());
    let email_128 = format!("{}@exemplo.invalid", "a".repeat(EMAIL_MAX_BYTES - 16));
    assert_eq!(email_128.len(), 128);
    assert_eq!(validar_email(&email_128)?, email_128);

    // #11b: host exato em gerar_link_convite (recusa http://localhost.atacante.example)
    for origem_ok in [
        "https://portal.exemplo.invalid",
        "http://localhost",
        "http://localhost:3000",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
    ] {
        let link = gerar_link_convite(origem_ok, "token_seguro_0123456789")?;
        assert!(link.contains("#token="));
    }
    for origem_ruim in [
        "http://localhost.atacante.example",
        "http://localhost@atacante.example",
        "http://127.0.0.1.atacante.example",
        "http://portal.exemplo.invalid",
        "https://user@portal.exemplo.invalid",
    ] {
        assert!(
            gerar_link_convite(origem_ruim, "token_seguro_0123456789").is_err(),
            "origem insegura deveria ser recusada: {origem_ruim}"
        );
    }
    Ok(())
}

#[test]
fn r2_itens_4_5b_6_10_ajudante_apps_vazios_warp_relogio_bind_e_coerencia() -> Res {
    let ctx = contexto_ajudante_padrao();

    // #4: apps_autorizados_pasta vazia recusa qualquer slug
    let mut ctx_sem_apps = ctx.clone();
    ctx_sem_apps.apps_autorizados_pasta = Vec::new();
    let req_app = RequisicaoAjudante {
        v: 1,
        id_operacao: "op_app_lista_vazia_01".to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
        convite_id: None,
        solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
        desafio_n3_hash: Some(HASH_64.to_owned()),
        acao: AcaoAjudante::AppUnidadeGerir {
            app_slug: "nao-autorizado".to_owned(),
            modo: ModoAppUnidade::Publicar,
            memoria_max_mb: Some(256),
            cpu_quota_pct: Some(50),
        },
    };
    let err_app = validar_requisicao_ajudante(&req_app, &ctx_sem_apps)
        .err()
        .ok_or("apps_autorizados_pasta vazia deveria recusar slug")?;
    assert_eq!(err_app.status, 403);
    assert_eq!(err_app.codigo, "ajudante.app_nao_autorizado");

    // #5b: relógio voltado em validar_cooldown_warp mantém cooldown ativo (fail-closed)
    let mut ctx_warp_futuro = ctx.clone();
    ctx_warp_futuro.ultimo_warp_reinicio_em = Some(ctx.agora_s + 120);
    ctx_warp_futuro.ultimo_warp_recadastro_em = Some(ctx.agora_s + 120);
    for (modo, esperado_ra) in [
        (ModoProxyWarp::Reiniciar, 300u64),
        (ModoProxyWarp::Recadastrar, 21_600u64),
    ] {
        let req_w = RequisicaoAjudante {
            v: 1,
            id_operacao: "op_warp_relogio_0001".to_owned(),
            origem_autorizacao: OrigemAutorizacaoAjudante::VigiaSaudeWarp,
            convite_id: None,
            solicitante_pessoa: None,
            desafio_n3_hash: None,
            acao: AcaoAjudante::ProxyWarpGerir {
                modo,
                forcar_admin: false,
            },
        };
        let err_w = validar_requisicao_ajudante(&req_w, &ctx_warp_futuro)
            .err()
            .ok_or("relógio voltado em WARP deveria manter cooldown ativo")?;
        assert_eq!(err_w.status, 429);
        assert_eq!(err_w.retry_after_s, Some(esperado_ra));
    }

    // #6: injeção de bind systemd (: % " ') e raiz canônica de áreas
    for caminho_ruim in [
        "/srv/areas/eng:/etc/passwd",
        "/srv/areas/%h",
        "/srv/areas/\"eng\"",
        "/srv/areas/'eng'",
        "/srv/areas/../etc",
        "/srv/areas-evil/eng",
        "/etc/shadow",
        "/home/outro",
        "/srv/areas/eng/sub",
    ] {
        assert!(
            gerar_diretivas_unidade_membro(
                "motor",
                "maria_dev",
                "/srv/areas",
                &[caminho_ruim.to_owned()],
                &LimitesCgroupUnidade::default(),
            )
            .is_err(),
            "BindPaths deveria recusar: {caminho_ruim}"
        );
    }
    for raiz_ruim in ["/", "/etc", "/var/lib/orquestrador", "/srv/areas:ro"] {
        assert!(
            gerar_diretivas_unidade_membro(
                "motor",
                "maria_dev",
                raiz_ruim,
                &[],
                &LimitesCgroupUnidade::default(),
            )
            .is_err(),
            "raiz de áreas insegura deveria falhar: {raiz_ruim}"
        );
    }

    // #10a: coerência estrita entre tipo usuario_reativar/usuario_suspender e modo
    let incoerente_reativar = serde_json::to_vec(&json!({
        "v": 1,
        "id_operacao": "op_incoerente_00001",
        "origem_autorizacao": "nivel3_direto",
        "solicitante_pessoa": "admin@exemplo.invalid",
        "desafio_n3_hash": HASH_64,
        "acao": {
            "tipo": "usuario_reativar",
            "usuario_so": "maria_dev",
            "modo": "suspender"
        }
    }))?;
    assert!(parsear_quadro_ajudante(&incoerente_reativar).is_err());

    let incoerente_suspender = serde_json::to_vec(&json!({
        "v": 1,
        "id_operacao": "op_incoerente_00002",
        "origem_autorizacao": "nivel3_direto",
        "solicitante_pessoa": "admin@exemplo.invalid",
        "desafio_n3_hash": HASH_64,
        "acao": {
            "tipo": "usuario_suspender",
            "usuario_so": "maria_dev",
            "modo": "reativar"
        }
    }))?;
    assert!(parsear_quadro_ajudante(&incoerente_suspender).is_err());

    let coerente_reativar = serde_json::to_vec(&json!({
        "v": 1,
        "id_operacao": "op_coerente_0000001",
        "origem_autorizacao": "nivel3_direto",
        "solicitante_pessoa": "admin@exemplo.invalid",
        "desafio_n3_hash": HASH_64,
        "acao": {
            "tipo": "usuario_reativar",
            "usuario_so": "maria_dev",
            "modo": "reativar"
        }
    }))?;
    let parsed_ok = parsear_quadro_ajudante(&coerente_reativar)?;
    let dec_ok = validar_requisicao_ajudante(&parsed_ok, &ctx)?;
    assert_eq!(dec_ok.verbo_canonico, "usuario_reativar");

    // #10b: grupo_principal deve ser exatamente usuario_so (recusa orq-area-* e grupos alheios)
    for grupo_ruim in ["orq-area-engenharia", "outro_usuario", "sudo"] {
        let req_grp = RequisicaoAjudante {
            v: 1,
            id_operacao: "op_grupo_invalido_01".to_owned(),
            origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
            convite_id: None,
            solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
            desafio_n3_hash: Some(HASH_64.to_owned()),
            acao: AcaoAjudante::UsuarioCriar {
                usuario_so: "maria_dev".to_owned(),
                grupo_principal: Some(grupo_ruim.to_owned()),
                nome_exibicao_sanitizado: "Maria Dev".to_owned(),
            },
        };
        assert_eq!(
            validar_requisicao_ajudante(&req_grp, &ctx)
                .err()
                .ok_or("grupo_principal divergente deveria devolver 403")?
                .status,
            403
        );
    }
    let req_grp_ok = RequisicaoAjudante {
        v: 1,
        id_operacao: "op_grupo_valido_0001".to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
        convite_id: None,
        solicitante_pessoa: Some("admin@exemplo.invalid".to_owned()),
        desafio_n3_hash: Some(HASH_64.to_owned()),
        acao: AcaoAjudante::UsuarioCriar {
            usuario_so: "maria_dev".to_owned(),
            grupo_principal: Some("maria_dev".to_owned()),
            nome_exibicao_sanitizado: "Maria Dev".to_owned(),
        },
    };
    validar_requisicao_ajudante(&req_grp_ok, &ctx)?;
    Ok(())
}

// =========================================================================
// 13. Regressões da Auditoria R2 — #R2-1, #R2-2, D1 e D2
// =========================================================================

#[test]
fn r3_r2_2_lru_real_preserva_lockout_quente_e_despeja_fria() -> Res {
    let mut lim = LimitadorForcaBrutaAuth::com_capacidades(2, 16, 4);
    let t0 = 100_000i64;
    let ip_quente = "203.0.113.10/32";
    let ip_fria = "203.0.113.20/32";
    let ip_nova = "203.0.113.30/32";
    let ip_nova2 = "203.0.113.40/32";

    // quente entra primeiro (T0+1), depois fria (T0+2)
    let r_q1 = lim.reservar(&PedidoTentativaAuth {
        pessoa: "quente@exemplo.invalid",
        ip_chave: ip_quente,
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0 + 1,
    })?;
    lim.registrar_falha(r_q1, t0 + 1);

    let r_f1 = lim.reservar(&PedidoTentativaAuth {
        pessoa: "fria@exemplo.invalid",
        ip_chave: ip_fria,
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0 + 2,
    })?;
    lim.registrar_falha(r_f1, t0 + 2);

    // quente recebe mais 4 falhas em T0+100..=T0+103 -> total 5 (bloqueada 429) e recém-tocada
    for dt in 100..=103 {
        let r = lim.reservar(&PedidoTentativaAuth {
            pessoa: "quente@exemplo.invalid",
            ip_chave: ip_quente,
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + dt,
        })?;
        lim.registrar_falha(r, t0 + dt);
    }
    assert_eq!(
        lim.reservar(&PedidoTentativaAuth {
            pessoa: "quente@exemplo.invalid",
            ip_chave: ip_quente,
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + 104,
        })
        .err()
        .ok_or("quente com 5 falhas deveria estar bloqueada em 429")?
        .status,
        429
    );

    // Inserir nova em T0+105: cap=2 deve despejar fria (T0+2) e PRESERVAR quente (T0+103/104)
    let r_n1 = lim.reservar(&PedidoTentativaAuth {
        pessoa: "nova@exemplo.invalid",
        ip_chave: ip_nova,
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0 + 105,
    })?;
    lim.registrar_falha(r_n1, t0 + 105);

    assert_eq!(
        lim.falhas_ativas_par("fria@exemplo.invalid", ip_fria, t0 + 105),
        0
    );
    assert_eq!(
        lim.reservar(&PedidoTentativaAuth {
            pessoa: "quente@exemplo.invalid",
            ip_chave: ip_quente,
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + 106,
        })
        .err()
        .ok_or("quente deveria manter lockout 429 após inserção de nova")?
        .status,
        429
    );

    // Segunda inserção dentro do throttle de 30 s (sem rodar podar_todas):
    // quente foi tocada em T0+106, nova em T0+105 -> nova2 despeja nova e ainda preserva quente!
    let r_n2 = lim.reservar(&PedidoTentativaAuth {
        pessoa: "nova2@exemplo.invalid",
        ip_chave: ip_nova2,
        fluxo: FluxoAuth::WebEntrar,
        conta_existe: true,
        tem_campo_credencial: true,
        agora_s: t0 + 107,
    })?;
    lim.registrar_falha(r_n2, t0 + 107);
    assert_eq!(
        lim.falhas_ativas_par("nova@exemplo.invalid", ip_nova, t0 + 108),
        0
    );
    assert_eq!(
        lim.reservar(&PedidoTentativaAuth {
            pessoa: "quente@exemplo.invalid",
            ip_chave: ip_quente,
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: true,
            tem_campo_credencial: true,
            agora_s: t0 + 108,
        })
        .err()
        .ok_or("quente deveria continuar bloqueada em 429 no despejo com throttle ativo")?
        .status,
        429
    );
    Ok(())
}

#[test]
fn r3_r2_1_lru_o1_amortizado_flood_16384_e_200_novos() -> Res {
    let mut lim = LimitadorForcaBrutaAuth::novo();
    let t0 = 200_000i64;

    // Enche exatamente as 16_384 chaves de falhas_ip / falhas_par_inexistentes
    for i in 0u32..16_384 {
        let ip_flood = format!("2001:db8:{:x}:{:x}::/64", i >> 8, i & 0xff);
        let r = lim.reservar(&PedidoTentativaAuth {
            pessoa: "flood@exemplo.invalid",
            ip_chave: &ip_flood,
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: false,
            tem_campo_credencial: true,
            agora_s: t0,
        })?;
        lim.registrar_falha(r, t0);
    }
    assert_eq!(lim.total_chaves_falhas_ip(), 16_384);

    // Medir 200 novos /64 sobre o mapa cheio: deve ser O(1) amortizado (bem abaixo de 1 s)
    let inicio = Instant::now();
    for i in 0u32..200 {
        let ip_novo = format!("2001:db8:ffff:{i:x}::/64");
        let r = lim.reservar(&PedidoTentativaAuth {
            pessoa: "flood@exemplo.invalid",
            ip_chave: &ip_novo,
            fluxo: FluxoAuth::WebEntrar,
            conta_existe: false,
            tem_campo_credencial: true,
            agora_s: t0 + 1,
        })?;
        lim.registrar_falha(r, t0 + 1);
    }
    let duracao = inicio.elapsed();
    assert!(
        duracao < Duration::from_secs(1),
        "200 inserções sobre LRU cheio levaram {duracao:?} (esperado < 1 s)"
    );
    assert_eq!(lim.total_chaves_falhas_ip(), 16_384);
    Ok(())
}

#[test]
fn r3_d1_d2_bind_caminho_proibido_e_porta_digitos_ascii() -> Res {
    // D1: RAIZES_PROIBIDAS_BIND também aplicada em caminho (ex.: raiz=/var/lib + /var/lib/orquestrador)
    for (raiz, caminho) in [
        ("/var/lib", "/var/lib/orquestrador"),
        ("/var/lib", "/var/lib/orquestrador-ajudante"),
    ] {
        let err = gerar_diretivas_unidade_membro(
            "motor",
            "maria_dev",
            raiz,
            &[caminho.to_owned()],
            &LimitesCgroupUnidade::default(),
        )
        .err()
        .ok_or_else(|| format!("BindPaths deveria recusar {caminho} sob {raiz}"))?;
        assert_eq!(err.status, 403);
        assert_eq!(err.codigo, "ajudante.bind_path_proibido");
    }

    // D2: porta estritamente dígitos ASCII (recusa +8080, vazia, não-dígito)
    for origem_ruim in [
        "http://localhost:+8080",
        "http://127.0.0.1:+8080",
        "http://[::1]:+8080",
        "http://localhost:",
        "http://localhost:0",
        "http://localhost:80a",
    ] {
        assert!(
            gerar_link_convite(origem_ruim, "token_seguro_0123456789").is_err(),
            "porta malformada deveria ser recusada: {origem_ruim}"
        );
    }
    Ok(())
}
