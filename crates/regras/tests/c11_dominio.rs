#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use nucleo_regras::c11::banda_e_contagem::{
    AcaoAplicadaCota, AcaoCota, AcaoCotaItem, AlvoLimiteTipo, AmostraBalde, CicloCotaMensal,
    ClasseBanda, ConexaoBruta, ConfigClasseBanda, ConfigCotaMensal, ContextoAlvosInterativos,
    ControladorTaxaExposicao, CrescimentoEntidade, DirecaoCota, EntradaLimiteItem, EstadoRedeNo,
    FluxoSaidaCandidato, GraoUsoRede, InterfaceEstadoNo, ItemExposicao, MapaDonosEntidades,
    MarcoInterfaceWan, OrigemClassificacaoBanda, ResultadoFiltroSalto, SerieUsoRede,
    SeveridadeAvisoRede, SituacaoExposicao, SoqueteExposicaoObservado, TipoEntidadeRede,
    TipoInterfaceRede, alinhar_balde_utc, aplicar_cardinalidade_balde, atribuir_conteiner,
    atribuir_unidade_sistema, avaliar_cota_mensal, avaliar_pico_wan, bytes_na_direcao_cota,
    calcular_delta_monotonico, calcular_delta_wan_com_marco, calcular_diff_exposicao,
    classes_banda_semente, classificar_soquete_exposicao, classificar_trafego_saida,
    contagem_conteiner_do_par_host, deve_manter_leitura_rapida_ao_vivo, filtrar_salto_delta,
    filtrar_uso_para_ator, formatar_conexoes_publicas, gravar_banda_em_ct_mark,
    interface_entra_no_total_maquina, ler_banda_de_ct_mark, validar_config_banda_e_classes,
    validar_estado_rede_no, validar_fechamento_exposicao_conteiner, validar_janela_consulta_uso,
    validar_limite_item,
};
use nucleo_regras::c11::bloqueios_e_escudos::{
    AvaliadorEscudoL4, BLOQUEIOS_MAXIMO_ATIVOS, BloqueioAtivoRef, CamadaBloqueio, ConfigEscudoL4,
    ConfigEscudoL7, ContextoValidacaoBloqueio, CorpoBloqueioDelta, DecisaoEscudoL4,
    DecisaoEscudoL7, ESCUDO_L4_MAX_ORIGENS_PADRAO, EntradaNovoBloqueio, EscudoL7,
    EstadoTaxaBloqueioAuto, EventoHttpL7, IndiceBloqueiosL7, ItemAdicionarBloqueioDelta,
    ItemBloqueioAuto, ModoEscudo, OrigemBloqueio, OrigemDinamicaProtegida, PedidoBloqueioAuto,
    PedidoBloqueioDelta, eh_bloqueio_amplo, escudo_l4_ativo_na_porta, normalizar_origem_escudo_l4,
    validar_copia_protegidos_ajudante, validar_nova_protecao, validar_novo_bloqueio,
    validar_pedido_bloqueio_delta,
};
use nucleo_regras::c11::firewall_e_emergencia::{
    AcaoConfirmarAjudante, AcaoPorta, AcaoReconciliacaoAlteracao, BloqueioAmploDocumento,
    CONTADOR_ESCUDO_L4_OBSERVAR_V4, CONTADOR_ESCUDO_L4_OBSERVAR_V6, CamadaBloqueioPolitica,
    ClasseBandaDocumento, ConjuntosProvaKernel, ContextoValidacaoAjudante, DiferencaPolitica,
    DocumentoPoliticaAjudante, ESCUDO_METER_TIMEOUT_S, ElementoConjuntoComPrazo, EntradaRegraPorta,
    EscutaExternaResumo, EstadoAlteracaoRede, EstadoUfwBase, EstadoVigiaAjudante, FaixaFecharAtiva,
    GanchoPorta, GestorFirewallDetectado, LimiteBandaDocumento, ModoEscudoDocumento,
    ModoGestaoFirewall, MotivoPolitica, OrigensPorta, ParametrosCompilacaoPolitica,
    PedidoRedeConfirmar, PedidoUnidadesContadas, PoliticaPadraoUfw, PortaManterUfw, ProtocoloPorta,
    ProvaAcessoCompilacao, RegraPortaDocumento, RegraUfwOrqEstado, RetratoEstadoKernel,
    TipoAlteracaoRede, UfwBaseSpec, VigiaArmadoEstado, abrir_alteracao_duas_fases,
    avaliar_deriva_politica, avaliar_exigencia_duas_fases, calcular_hash_politica_kernel,
    compilar_bloqueio_delta_nft_json, compilar_politica_nft_json,
    decodificar_e_conferir_documento_politica, gerar_token_ct, gravar_token_ct_em_mark,
    isencao_emergencia_ativa, mark_corresponde_token_ct, modos_gestao_permitidos,
    montar_documento_firewall_base, reconciliar_alteracao_pos_religada,
    remocao_regra_porta_exige_duas_fases, validar_confirmacao_alteracao,
    validar_documento_politica_ajudante, validar_mudanca_emergencia,
    validar_origem_prova_confirmacao, validar_pedido_unidades_contadas, validar_regra_porta,
    verificar_receita_firewall_base,
};
use nucleo_regras::c11::{
    AtorRede, CONJUNTO_BLOQUEIO_AMPLO_V4, CONJUNTO_BLOQUEIO_AMPLO_V6, CONJUNTO_BLOQUEIO_AUTO_V4,
    CONJUNTO_BLOQUEIO_AUTO_V6, CONJUNTO_BLOQUEIO_V4, CONJUNTO_BLOQUEIO_V6, CONJUNTO_EMERGENCIA_V4,
    CONJUNTO_EMERGENCIA_V6, CONJUNTO_ESCUDO_METER_V4, CONJUNTO_ESCUDO_METER_V6,
    CONJUNTO_PROTEGIDOS_V4, CONJUNTO_PROTEGIDOS_V6, CONJUNTO_PROVA_TAMANHO, CONJUNTO_PROVA_V4,
    CONJUNTO_PROVA_V6, CONJUNTO_TAMANHO_PADRAO, CidrCanonico, ContextoCadeiaC804,
    DISPOSITIVO_IFB_ENTRADA, ERRO_ALTERACAO_EM_ANDAMENTO, ERRO_ALTERACAO_VENCIDA,
    ERRO_APARELHO_SOMENTE_LEITURA, ERRO_APLICACAO_PENDENTE, ERRO_BLOQUEIO_AMPLO_SEM_ALTERACAO,
    ERRO_BLOQUEIO_COBRE_PROTEGIDO, ERRO_BLOQUEIO_DERRUBA_SESSAO, ERRO_BLOQUEIO_FAIXA_RESERVADA,
    ERRO_BLOQUEIOS_MAXIMO, ERRO_EMERGENCIA_COBERTA_POR_FECHAR, ERRO_EMERGENCIA_DIVERGENTE,
    ERRO_EMERGENCIA_SEM_PROVA, ERRO_ENTRADA_INVALIDA, ERRO_EXIGE_DUAS_FASES,
    ERRO_GARANTIAS_ACIMA_DE_100, ERRO_GESTAO_SOMENTE_LEITURA, ERRO_HASH_DIVERGENTE,
    ERRO_INTERATIVO_ABAIXO_DO_PISO, ERRO_ITEM_INTERATIVO, ERRO_JANELA_INVALIDA,
    ERRO_LIMITES_MAXIMO, ERRO_NAO_AUTENTICADO, ERRO_ORIGEM_AUTORIZACAO_NEGADA,
    ERRO_ORIGEM_BLOQUEADA, ERRO_ORIGEM_HTTP_NEGADA, ERRO_ORIGEM_INVALIDA,
    ERRO_ORIGEM_PROVA_INVALIDA, ERRO_PORTA_PROIBIDA, ERRO_PORTA_SO_ORIGEM_RESTRITA,
    ERRO_RATE_LIMIT, ERRO_REQUER_ADMINISTRADOR, ERRO_REQUER_NIVEL3, ERRO_REQUER_PESSOA,
    ERRO_SOMENTE_APPS, ERRO_TOKEN_INVALIDO, ERRO_USAR_FLUXO_EMERGENCIA, ErroC11, EscopoAcessoRede,
    EscopoAparelhoRede, EscopoFaixaReservada, FamiliaIp, OperacaoAjudanteRede, OperacaoHttpRede,
    OrigemAutorizacaoAjudante, PREFIXO_COMENTARIO_UFW, PapelContaRede, ProvaNivel3Rede,
    TABELA_NFT_COMPLETA, TipoAtorRede, TokenConfirmacao, VisibilidadeLeituraRede,
    autorizar_operacao_ajudante, autorizar_operacao_http, classificar_faixa_reservada,
    cobertura_atinge_metade_ou_mais, comentario_ufw_para_id, eh_comentario_ufw_do_nucleo,
    igual_tempo_constante, sha256_hex, soma_cobertura_v4, soma_cobertura_v6,
};
use serde_json::Value;

// ── Utilitários determinísticos de teste ────────────────────────────────────────────────────

struct RngSplitMix64(u64);

impl RngSplitMix64 {
    fn novo(semente: u64) -> Self {
        Self(semente)
    }

    fn proximo_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn proximo_u32(&mut self) -> u32 {
        (self.proximo_u64() >> 32) as u32
    }

    fn proximo_u128(&mut self) -> u128 {
        (u128::from(self.proximo_u64()) << 64) | u128::from(self.proximo_u64())
    }
}

/// Implementação completamente independente por array de bytes para provar `C11-43`.
fn referencia_intervalo_bytes(bytes: &[u8], prefixo: u8) -> (String, String) {
    let mut inicio = bytes.to_vec();
    let mut fim = bytes.to_vec();
    let total_bits = (bytes.len() * 8) as u8;
    for bit_idx in prefixo..total_bits {
        let byte_idx = (bit_idx / 8) as usize;
        let bit_no_byte = 7 - (bit_idx % 8);
        let mascara = 1u8 << bit_no_byte;
        inicio[byte_idx] &= !mascara;
        fim[byte_idx] |= mascara;
    }
    let hex_ini: String = inicio.iter().map(|b| format!("{b:02x}")).collect();
    let hex_fim: String = fim.iter().map(|b| format!("{b:02x}")).collect();
    (hex_ini, hex_fim)
}

fn validar_chaves_snake_case(valor: &Value, caminho: &str) {
    match valor {
        Value::Object(mapa) => {
            for (k, v) in mapa {
                assert!(
                    !k.is_empty()
                        && k.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                    "Chave JSON fora de snake_case em {caminho}: '{k}'"
                );
                validar_chaves_snake_case(v, &format!("{caminho}.{k}"));
            }
        }
        Value::Array(itens) => {
            for (i, item) in itens.iter().enumerate() {
                validar_chaves_snake_case(item, &format!("{caminho}[{i}]"));
            }
        }
        _ => {}
    }
}

fn ator_admin() -> AtorRede {
    AtorRede {
        pessoa: "admin@exemplo.invalid".to_owned(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel: PapelContaRede::Administrador,
        escopo_acesso: EscopoAcessoRede::Completo,
        escopo_aparelho: EscopoAparelhoRede::Admin,
        conta_ativa: true,
        dois_fatores_pendente: false,
    }
}

fn doc_politica_base() -> DocumentoPoliticaAjudante {
    DocumentoPoliticaAjudante {
        versao: 1,
        motivo: MotivoPolitica::Gestao,
        interface_wan: "eth0".to_owned(),
        gestao_firewall: ModoGestaoFirewall::Ufw,
        porta_emergencia: 22,
        porta_emergencia_anterior: None,
        emergencia_origens: vec!["qualquer".to_owned()],
        protegidos: vec!["192.0.2.10/32".to_owned()],
        portas: Vec::new(),
        bloqueios_amplos: Vec::new(),
        escudo_l4_modo: ModoEscudoDocumento::Desligado,
        escudo_l4_novas_por_min: 30,
        portas_com_gestor_banimento: Vec::new(),
        banda_ligada: false,
        link_subida_kbit: None,
        link_descida_kbit: None,
        classes_banda: None,
        limites_banda: Vec::new(),
        ufw_base: None,
        prazo_reversao_s: Some(90),
    }
}

fn ctx_ajudante_base() -> ContextoValidacaoAjudante {
    ContextoValidacaoAjudante {
        gestor_detectado: GestorFirewallDetectado::Ufw,
        wan_rota_padrao: "eth0".to_owned(),
        portas_emergencia_descobertas: vec![22],
        protegidos_ajudante: vec![CidrCanonico::parse("192.0.2.1/32").unwrap()],
        ips_locais_maquina: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))],
        unidades_interativas: vec![
            "orq-servico.service".to_owned(),
            "orq-tunel.service".to_owned(),
            "orq-no.service".to_owned(),
        ],
        portas_interativas_extras: vec![9443],
        diferenca: DiferencaPolitica {
            muda_gestao_firewall: true,
            ..Default::default()
        },
    }
}

// ── 1. SHA-256 puro, nomes fixos do kernel e TokenConfirmacao [REDACTED] ────────────────────

#[test]
fn c11_sha256_puro_vetores_fips_180_4_e_token_redatado() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let um_milhao_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&um_milhao_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );

    assert!(igual_tempo_constante(b"igual", b"igual"));
    assert!(!igual_tempo_constante(b"igual", b"iguak"));
    assert!(!igual_tempo_constante(b"curto", b"curto_mais"));

    let segredo = "segredo_super_confidencial_256_bits_nao_pode_vazar_em_logs_01234";
    let tok = TokenConfirmacao::novo_alta_entropia(segredo).unwrap();
    let dbg = format!("{tok:?}");
    let disp = format!("{tok}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("segredo_super"));
    assert_eq!(disp, "[REDACTED]");
    assert!(tok.conferir_hash(&tok.hash_sha256_hex()));
    assert!(!tok.conferir_hash(&sha256_hex(b"outro")));

    // Serialização transparente em JSON string (não array de bytes!)
    let json_val = serde_json::to_value(&tok).unwrap();
    assert_eq!(json_val, Value::String(segredo.to_owned()));
    let decodificado: TokenConfirmacao = serde_json::from_value(json_val).unwrap();
    assert_eq!(decodificado, tok);

    // Nomes fixos do kernel (`C11-03.2`)
    assert_eq!(TABELA_NFT_COMPLETA, "inet orq_rede");
    assert_eq!(CONJUNTO_BLOQUEIO_V4, "bloqueio_v4");
    assert_eq!(CONJUNTO_BLOQUEIO_V6, "bloqueio_v6");
    assert_eq!(CONJUNTO_BLOQUEIO_AMPLO_V4, "bloqueio_amplo_v4");
    assert_eq!(CONJUNTO_BLOQUEIO_AMPLO_V6, "bloqueio_amplo_v6");
    assert_eq!(CONJUNTO_PROTEGIDOS_V4, "protegidos_v4");
    assert_eq!(CONJUNTO_PROTEGIDOS_V6, "protegidos_v6");
    assert_eq!(CONJUNTO_EMERGENCIA_V4, "emergencia_v4");
    assert_eq!(CONJUNTO_EMERGENCIA_V6, "emergencia_v6");
    assert_eq!(CONJUNTO_BLOQUEIO_AUTO_V4, "bloqueio_auto_v4");
    assert_eq!(CONJUNTO_BLOQUEIO_AUTO_V6, "bloqueio_auto_v6");
    assert_eq!(CONJUNTO_ESCUDO_METER_V4, "escudo_meter_v4");
    assert_eq!(CONJUNTO_ESCUDO_METER_V6, "escudo_meter_v6");
    assert_eq!(CONJUNTO_PROVA_V4, "prova_v4");
    assert_eq!(CONJUNTO_PROVA_V6, "prova_v6");
    assert_eq!(CONJUNTO_TAMANHO_PADRAO, 65_536);
    assert_eq!(CONJUNTO_PROVA_TAMANHO, 4_096);
    assert_eq!(DISPOSITIVO_IFB_ENTRADA, "orq-ifb0");
    assert_eq!(PREFIXO_COMENTARIO_UFW, "orq:");
    assert_eq!(
        comentario_ufw_para_id("regra_0001").unwrap(),
        "orq:regra_0001"
    );
    assert!(eh_comentario_ufw_do_nucleo("orq:regra_0001"));
    assert!(!eh_comentario_ufw_do_nucleo("ufw-externo"));
}

// ── 2. Teste de propriedade obrigatório (`C11-43`): 10.000 faixas CIDR + ::ffff: ────────────

#[test]
fn c11_43_propriedade_10000_cidrs_ipv4_ipv6_e_ipv4_mapeado() {
    let mut rng = RngSplitMix64::novo(0x0C11_2026_1202_0043);

    // 5.000 faixas IPv4 pseudo-aleatórias determinísticas
    for _ in 0..5_000 {
        let bruto = rng.proximo_u32();
        let prefixo = (rng.proximo_u32() % 33) as u8;
        let ip = Ipv4Addr::from(bruto);
        let entrada = format!("{ip}/{prefixo}");
        let cidr = CidrCanonico::parse(&entrada).unwrap();

        assert_eq!(cidr.familia(), FamiliaIp::Ipv4);
        assert_eq!(cidr.prefixo(), prefixo);

        let (esp_ini, esp_fim) = referencia_intervalo_bytes(&ip.octets(), prefixo);
        assert_eq!(cidr.inicio_hex().len(), 8);
        assert_eq!(cidr.fim_hex().len(), 8);
        assert_eq!(cidr.inicio_hex(), esp_ini);
        assert_eq!(cidr.fim_hex(), esp_fim);
        assert!(cidr.inicio_hex() <= cidr.fim_hex());
        assert!(cidr.contem_ip(IpAddr::V4(ip)));
        assert!(cidr.contem_ip(cidr.ip_rede()));
        assert!(cidr.contem_ip(IpAddr::V4(Ipv4Addr::from(cidr.fim_v4().unwrap()))));

        if cidr.inicio_v4().unwrap() > 0 {
            let antes = Ipv4Addr::from(cidr.inicio_v4().unwrap() - 1);
            assert!(!cidr.contem_ip(IpAddr::V4(antes)));
        }
        if cidr.fim_v4().unwrap() < u32::MAX {
            let depois = Ipv4Addr::from(cidr.fim_v4().unwrap() + 1);
            assert!(!cidr.contem_ip(IpAddr::V4(depois)));
        }

        // Roundtrip canônico
        let rt = CidrCanonico::parse(&cidr.texto_canonico()).unwrap();
        assert_eq!(rt, cidr);
    }

    // 5.000 faixas IPv6 pseudo-aleatórias determinísticas (incluindo faixas ::ffff:)
    for i in 0..5_000usize {
        if i.is_multiple_of(10) {
            // 500 casos explícitos de IPv4-mapped `::ffff:a.b.c.d/<96..=128>` -> deve virar IPv4!
            let v4_u32 = rng.proximo_u32();
            let v4 = Ipv4Addr::from(v4_u32);
            let pref_v4 = (rng.proximo_u32() % 33) as u8;
            let pref_v6 = 96 + pref_v4;
            let v6 = v4.to_ipv6_mapped();
            let cidr = CidrCanonico::parse(&format!("{v6}/{pref_v6}")).unwrap();

            assert_eq!(cidr.familia(), FamiliaIp::Ipv4);
            assert_eq!(cidr.prefixo(), pref_v4);
            let (esp_ini, esp_fim) = referencia_intervalo_bytes(&v4.octets(), pref_v4);
            assert_eq!(cidr.inicio_hex(), esp_ini);
            assert_eq!(cidr.fim_hex(), esp_fim);
            assert!(cidr.contem_ip(IpAddr::V6(v6)));
            assert!(cidr.contem_ip(IpAddr::V4(v4)));
        } else {
            let mut bruto = rng.proximo_u128();
            // Evitar colidir acidentalmente com ::ffff:0:0/96 neste ramo
            if (bruto >> 32) == 0xffff {
                bruto ^= 1u128 << 127;
            }
            let prefixo = (rng.proximo_u32() % 129) as u8;
            let ip = Ipv6Addr::from(bruto);
            let cidr = CidrCanonico::parse(&format!("{ip}/{prefixo}")).unwrap();

            assert_eq!(cidr.familia(), FamiliaIp::Ipv6);
            assert_eq!(cidr.prefixo(), prefixo);

            let (esp_ini, esp_fim) = referencia_intervalo_bytes(&ip.octets(), prefixo);
            assert_eq!(cidr.inicio_hex().len(), 32);
            assert_eq!(cidr.fim_hex().len(), 32);
            assert_eq!(cidr.inicio_hex(), esp_ini);
            assert_eq!(cidr.fim_hex(), esp_fim);
            assert!(cidr.inicio_hex() <= cidr.fim_hex());
            assert!(cidr.contem_ip(IpAddr::V6(ip)));
            assert!(cidr.contem_ip(cidr.ip_rede()));
            assert!(cidr.contem_ip(IpAddr::V6(Ipv6Addr::from(cidr.fim_u128()))));

            let rt = CidrCanonico::parse(&cidr.texto_canonico()).unwrap();
            assert_eq!(rt, cidr);
        }
    }

    // Cobertura combinada >= 50% e faixas reservadas (`C11-21.4`)
    let metades_v4 = vec![
        CidrCanonico::parse("0.0.0.0/1").unwrap(),
        CidrCanonico::parse("128.0.0.0/1").unwrap(),
    ];
    assert_eq!(soma_cobertura_v4(&metades_v4), 1u64 << 32);
    assert!(cobertura_atinge_metade_ou_mais(&metades_v4));

    let metade_v6 = vec![CidrCanonico::parse("::/1").unwrap()];
    assert!(soma_cobertura_v6(&metade_v6).atinge_metade_ou_mais());
    assert!(cobertura_atinge_metade_ou_mais(&metade_v6));

    // Precedência de `Sempre` sobre `Privada`
    let sempre_e_privada = CidrCanonico::parse("0.0.0.0/1").unwrap();
    assert_eq!(
        classificar_faixa_reservada(&sempre_e_privada)
            .unwrap()
            .escopo,
        EscopoFaixaReservada::Sempre
    );
    let privada_v4 = CidrCanonico::parse("10.20.30.0/24").unwrap();
    assert_eq!(
        classificar_faixa_reservada(&privada_v4).unwrap().escopo,
        EscopoFaixaReservada::Privada
    );
    let publica_v4 = CidrCanonico::parse("203.0.113.0/24").unwrap();
    assert!(classificar_faixa_reservada(&publica_v4).is_none());
}

// ── 3. Matriz fechada C11-05 / C11-41 / C11-36.4 (TC11-17, TC11-32, TC11-33) ────────────────

#[test]
fn tc11_32_e_tc11_33_matriz_autorizacao_http_e_origens_ajudante() {
    // Ordem C8-04: sem credencial + Origin ruim => 401 ANTES de 403 Origin (`TC11-33`)
    let ctx_sem_auth = ContextoCadeiaC804 {
        tem_parametros_proibidos: false,
        fronteira_nativa_ok: true,
        autenticado: false,
        origin_e_fetch_metadata_ok: false,
        ator: None,
    };
    let err = autorizar_operacao_http(
        &ctx_sem_auth,
        OperacaoHttpRede::LerEstadoUsoAoVivo,
        None,
        None,
        1000,
    )
    .unwrap_err();
    assert_eq!(err.status, 401);
    assert_eq!(err.codigo, ERRO_NAO_AUTENTICADO);

    // Com credencial + Origin ruim => 403
    let admin = ator_admin();
    let ctx_origin_ruim = ContextoCadeiaC804 {
        tem_parametros_proibidos: false,
        fronteira_nativa_ok: true,
        autenticado: true,
        origin_e_fetch_metadata_ok: false,
        ator: Some(&admin),
    };
    let err = autorizar_operacao_http(
        &ctx_origin_ruim,
        OperacaoHttpRede::LerEstadoUsoAoVivo,
        None,
        None,
        1000,
    )
    .unwrap_err();
    assert_eq!(err.status, 403);
    assert_eq!(err.codigo, ERRO_ORIGEM_HTTP_NEGADA);

    // `so_apps` => 403 acesso.somente_apps em 100% das rotas (`TC11-17`)
    let mut so_apps = ator_admin();
    so_apps.escopo_acesso = EscopoAcessoRede::SoApps;
    let ctx_so_apps = ContextoCadeiaC804 {
        tem_parametros_proibidos: false,
        fronteira_nativa_ok: true,
        autenticado: true,
        origin_e_fetch_metadata_ok: true,
        ator: Some(&so_apps),
    };
    for op in [
        OperacaoHttpRede::LerEstadoUsoAoVivo,
        OperacaoHttpRede::LerConexoesExposicao,
        OperacaoHttpRede::LerConfigAdmin,
        OperacaoHttpRede::MutarAdminSemNivel3,
        OperacaoHttpRede::MutarAdminComNivel3,
        OperacaoHttpRede::ConfirmarOuCancelarAlteracao,
    ] {
        let e = autorizar_operacao_http(&ctx_so_apps, op, None, None, 1000).unwrap_err();
        assert_eq!(e.status, 403);
        assert_eq!(e.codigo, ERRO_SOMENTE_APPS);
    }

    // `tipo_ator == servico` => 403 em todas as rotas HTTP (`C11-41`)
    let mut servico = ator_admin();
    servico.tipo_ator = TipoAtorRede::Servico;
    let ctx_srv = ContextoCadeiaC804 {
        tem_parametros_proibidos: false,
        fronteira_nativa_ok: true,
        autenticado: true,
        origin_e_fetch_metadata_ok: true,
        ator: Some(&servico),
    };
    assert_eq!(
        autorizar_operacao_http(
            &ctx_srv,
            OperacaoHttpRede::MutarAdminSemNivel3,
            None,
            None,
            1000
        )
        .unwrap_err()
        .codigo,
        ERRO_REQUER_PESSOA
    );

    // Membro só lê suas próprias entidades; bloqueado em conexões/exposição/mutações
    let membro = AtorRede {
        pessoa: "membro-a@exemplo.invalid".to_owned(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel: PapelContaRede::Usuario,
        escopo_acesso: EscopoAcessoRede::Completo,
        escopo_aparelho: EscopoAparelhoRede::Operacao,
        conta_ativa: true,
        dois_fatores_pendente: false,
    };
    let ctx_membro = ContextoCadeiaC804 {
        tem_parametros_proibidos: false,
        fronteira_nativa_ok: true,
        autenticado: true,
        origin_e_fetch_metadata_ok: true,
        ator: Some(&membro),
    };
    assert_eq!(
        autorizar_operacao_http(
            &ctx_membro,
            OperacaoHttpRede::LerEstadoUsoAoVivo,
            None,
            None,
            1000
        )
        .unwrap(),
        VisibilidadeLeituraRede::SomentePropriasEntidades
    );
    assert_eq!(
        autorizar_operacao_http(
            &ctx_membro,
            OperacaoHttpRede::LerConexoesExposicao,
            None,
            None,
            1000
        )
        .unwrap_err()
        .codigo,
        ERRO_REQUER_ADMINISTRADOR
    );

    // Nível 3: fail-closed sob recuo de relógio (`agora < emitido_em`) e válido na janela
    let hash_acao = sha256_hex(b"abrir:tcp:8443");
    let prova_n3 = ProvaNivel3Rede {
        desafio_id: "des_1234567890123456".to_owned(),
        pessoa: admin.pessoa.clone(),
        hash_acao: hash_acao.clone(),
        tela_segura_cm43: true,
        emitido_em: 1_000,
        expira_em: 1_120,
        consumido: false,
        via_notificacao_ou_offline: false,
        via_ditado: false,
    };
    let ctx_admin = ContextoCadeiaC804 {
        tem_parametros_proibidos: false,
        fronteira_nativa_ok: true,
        autenticado: true,
        origin_e_fetch_metadata_ok: true,
        ator: Some(&admin),
    };
    assert!(
        autorizar_operacao_http(
            &ctx_admin,
            OperacaoHttpRede::MutarAdminComNivel3,
            Some(&prova_n3),
            Some(&hash_acao),
            1_050,
        )
        .is_ok()
    );
    // Recuo de relógio => recusado!
    assert_eq!(
        autorizar_operacao_http(
            &ctx_admin,
            OperacaoHttpRede::MutarAdminComNivel3,
            Some(&prova_n3),
            Some(&hash_acao),
            999,
        )
        .unwrap_err()
        .codigo,
        ERRO_REQUER_NIVEL3
    );

    // Tabela completa `C11-36.4` + `C11-36.5` (`EP11-01` + `EP11-11`, `TC11-32`)
    let trilha_coleta = autorizar_operacao_ajudante(
        OperacaoAjudanteRede::LerContadores,
        OrigemAutorizacaoAjudante::ColetaRede,
    )
    .unwrap();
    assert_eq!(trilha_coleta.verbo_canonico, "rede_ler");
    assert!(!trilha_coleta.grava_ajudante_operacoes);

    let trilha_ler_admin = autorizar_operacao_ajudante(
        OperacaoAjudanteRede::LerExposicao,
        OrigemAutorizacaoAjudante::AdminSessao,
    )
    .unwrap();
    assert_eq!(trilha_ler_admin.verbo_canonico, "rede_ler");
    assert!(trilha_ler_admin.grava_ajudante_operacoes);
    assert!(trilha_ler_admin.exige_solicitante_pessoa);
    assert!(!trilha_ler_admin.exige_desafio_n3_hash);

    // `coleta_rede` NÃO lê conexões nem exposição
    assert_eq!(
        autorizar_operacao_ajudante(
            OperacaoAjudanteRede::LerConexoes,
            OrigemAutorizacaoAjudante::ColetaRede,
        )
        .unwrap_err()
        .codigo,
        ERRO_ORIGEM_AUTORIZACAO_NEGADA
    );
    assert_eq!(
        autorizar_operacao_ajudante(
            OperacaoAjudanteRede::LerExposicao,
            OrigemAutorizacaoAjudante::ColetaRede,
        )
        .unwrap_err()
        .codigo,
        ERRO_ORIGEM_AUTORIZACAO_NEGADA
    );

    // `bloqueio_auto`: SOMENTE `vigia_rede`, sem `solicitante_pessoa` nem `desafio_n3_hash`
    let trilha_auto = autorizar_operacao_ajudante(
        OperacaoAjudanteRede::AplicarBloqueioAuto,
        OrigemAutorizacaoAjudante::VigiaRede,
    )
    .unwrap();
    assert_eq!(trilha_auto.verbo_canonico, "rede_bloqueio_auto");
    assert!(trilha_auto.grava_ajudante_operacoes);
    assert!(!trilha_auto.exige_solicitante_pessoa);
    assert!(!trilha_auto.exige_desafio_n3_hash);
    for proibida in [
        OrigemAutorizacaoAjudante::Nivel3Direto,
        OrigemAutorizacaoAjudante::AdminSessao,
        OrigemAutorizacaoAjudante::ColetaRede,
    ] {
        assert!(
            autorizar_operacao_ajudante(OperacaoAjudanteRede::AplicarBloqueioAuto, proibida)
                .is_err()
        );
    }

    // `admin_sessao` em `politica` só quando sem risco de trancar acesso
    assert!(
        autorizar_operacao_ajudante(
            OperacaoAjudanteRede::AplicarPolitica {
                diferenca_sem_risco_trancar: false,
            },
            OrigemAutorizacaoAjudante::AdminSessao,
        )
        .is_err()
    );
    assert!(
        autorizar_operacao_ajudante(
            OperacaoAjudanteRede::AplicarPolitica {
                diferenca_sem_risco_trancar: true,
            },
            OrigemAutorizacaoAjudante::AdminSessao,
        )
        .is_ok()
    );
    // `unidades_contadas`: somente `nivel3_direto`
    assert!(
        autorizar_operacao_ajudante(
            OperacaoAjudanteRede::AplicarUnidadesContadas,
            OrigemAutorizacaoAjudante::Nivel3Direto,
        )
        .is_ok()
    );
    assert!(
        autorizar_operacao_ajudante(
            OperacaoAjudanteRede::AplicarUnidadesContadas,
            OrigemAutorizacaoAjudante::AdminSessao,
        )
        .is_err()
    );
}

// ── 4. Firewall, deriva, rede_portas, emergência, 2 fases e compilador JSON nft ─────────────

#[test]
fn tc11_07_e_tc11_08_rede_portas_vetores_abuso_completos() {
    // 2375 e 10255 com qualquer e com CIDR => 403 rede.porta_proibida
    for porta in [2375u16, 4243, 2379, 2380, 10250, 10255] {
        for origens in [
            vec!["qualquer".to_owned()],
            vec!["203.0.113.0/24".to_owned()],
        ] {
            let e = validar_regra_porta(
                &EntradaRegraPorta {
                    acao: AcaoPorta::Abrir,
                    proto: ProtocoloPorta::Tcp,
                    porta_inicio: porta,
                    porta_fim: None,
                    origens,
                    gancho: None,
                    comentario: None,
                },
                ModoGestaoFirewall::Ufw,
                22,
                false,
            )
            .unwrap_err();
            assert_eq!(e.status, 403);
            assert_eq!(e.codigo, ERRO_PORTA_PROIBIDA);
        }
    }

    // `5432` e `9092`: `"qualquer"` misturado e `/0` => `400 rede.origem_invalida`
    for porta in [5432u16, 9092] {
        for invalidas in [
            vec!["qualquer".to_owned(), "203.0.113.0/24".to_owned()],
            vec!["0.0.0.0/0".to_owned()],
            vec!["::/0".to_owned()],
            vec!["::ffff:0:0/96".to_owned()],
        ] {
            let e = validar_regra_porta(
                &EntradaRegraPorta {
                    acao: AcaoPorta::Abrir,
                    proto: ProtocoloPorta::Tcp,
                    porta_inicio: porta,
                    porta_fim: None,
                    origens: invalidas,
                    gancho: None,
                    comentario: None,
                },
                ModoGestaoFirewall::Ufw,
                22,
                false,
            )
            .unwrap_err();
            assert_eq!(e.status, 400);
            assert_eq!(e.codigo, ERRO_ORIGEM_INVALIDA);
        }

        // `qualquer`, `/1+/1`, `/7` IPv4 e `/16` IPv6 => `409 rede.porta_so_origem_restrita`
        for amplas in [
            vec!["qualquer".to_owned()],
            vec!["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()],
            vec!["0.0.0.0/7".to_owned()],
            vec!["2000::/16".to_owned()],
        ] {
            let e = validar_regra_porta(
                &EntradaRegraPorta {
                    acao: AcaoPorta::Abrir,
                    proto: ProtocoloPorta::Tcp,
                    porta_inicio: porta,
                    porta_fim: None,
                    origens: amplas,
                    gancho: None,
                    comentario: None,
                },
                ModoGestaoFirewall::Ufw,
                22,
                false,
            )
            .unwrap_err();
            assert_eq!(e.status, 409);
            assert_eq!(e.codigo, ERRO_PORTA_SO_ORIGEM_RESTRITA);
        }

        // CIDR restrito (`/8..=/32` IPv4 e `/32..=/128` IPv6) => Ok
        let ok = validar_regra_porta(
            &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: porta,
                porta_fim: None,
                origens: vec!["203.0.113.0/24".to_owned(), "2001:db8::/32".to_owned()],
                gancho: None,
                comentario: Some("acesso restrito".to_owned()),
            },
            ModoGestaoFirewall::Ufw,
            22,
            true,
        )
        .unwrap();
        assert!(ok.escuta_so_no_laco);
    }

    // Faixa de 101 portas => 400; faixa de 100 portas sem porta restrita => Ok; faixa 8000..=8099 com `qualquer` => 409 (cobre 8086/8088)
    assert!(
        validar_regra_porta(
            &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 18000,
                porta_fim: Some(18100),
                origens: vec!["qualquer".to_owned()],
                gancho: None,
                comentario: None,
            },
            ModoGestaoFirewall::Ufw,
            22,
            false,
        )
        .is_err()
    );
    assert!(
        validar_regra_porta(
            &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 18000,
                porta_fim: Some(18099),
                origens: vec!["qualquer".to_owned()],
                gancho: None,
                comentario: None,
            },
            ModoGestaoFirewall::Ufw,
            22,
            false,
        )
        .is_ok()
    );
    assert_eq!(
        validar_regra_porta(
            &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 8000,
                porta_fim: Some(8099),
                origens: vec!["qualquer".to_owned()],
                gancho: None,
                comentario: None,
            },
            ModoGestaoFirewall::Ufw,
            22,
            false,
        )
        .unwrap_err()
        .codigo,
        ERRO_PORTA_SO_ORIGEM_RESTRITA
    );

    // Comentário fora do ASCII => 400
    assert!(
        validar_regra_porta(
            &EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 8443,
                porta_fim: None,
                origens: vec!["qualquer".to_owned()],
                gancho: None,
                comentario: Some("porta café".to_owned()),
            },
            ModoGestaoFirewall::Ufw,
            22,
            false,
        )
        .is_err()
    );

    // `fechar` cobrindo porta de emergência em ambos os ganchos => `409 rede.usar_fluxo_emergencia`
    for gancho in [GanchoPorta::Entrada, GanchoPorta::AntesDoNat] {
        let e = validar_regra_porta(
            &EntradaRegraPorta {
                acao: AcaoPorta::Fechar,
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 20,
                porta_fim: Some(25),
                origens: Vec::new(),
                gancho: Some(gancho),
                comentario: None,
            },
            ModoGestaoFirewall::Ufw,
            22,
            false,
        )
        .unwrap_err();
        assert_eq!(e.status, 409);
        assert_eq!(e.codigo, ERRO_USAR_FLUXO_EMERGENCIA);
    }

    // `somente_leitura` recusa com `409 rede.gestao_somente_leitura`
    let e = validar_regra_porta(
        &EntradaRegraPorta {
            acao: AcaoPorta::Abrir,
            proto: ProtocoloPorta::Tcp,
            porta_inicio: 443,
            porta_fim: None,
            origens: vec!["qualquer".to_owned()],
            gancho: None,
            comentario: None,
        },
        ModoGestaoFirewall::SomenteLeitura,
        22,
        false,
    )
    .unwrap_err();
    assert_eq!(e.status, 409);
    assert_eq!(e.codigo, ERRO_GESTAO_SOMENTE_LEITURA);

    // Remoção de regra: duas fases quando afeta emergência ou nó pareado
    assert!(remocao_regra_porta_exige_duas_fases(
        ProtocoloPorta::Tcp,
        22,
        22,
        22,
        &[]
    ));
    assert!(remocao_regra_porta_exige_duas_fases(
        ProtocoloPorta::Tcp,
        9443,
        9443,
        22,
        &[9443]
    ));
    assert!(!remocao_regra_porta_exige_duas_fases(
        ProtocoloPorta::Tcp,
        8080,
        8080,
        22,
        &[9443]
    ));
}

#[test]
fn tc11_04_tc11_05_tc11_06_emergencia_duas_fases_prova_ct_mark_e_reconciliacao() {
    // Porta fora das descobertas => `409 rede.emergencia_divergente`
    let err = validar_mudanca_emergencia(2222, Some(22), &["qualquer".to_owned()], &[22], &[], &[])
        .unwrap_err();
    assert_eq!(err.status, 409);
    assert_eq!(err.codigo, ERRO_EMERGENCIA_DIVERGENTE);

    // Fechar emergência para todos => recusado
    assert_eq!(
        validar_mudanca_emergencia(22, Some(22), &[], &[22], &[], &[])
            .unwrap_err()
            .codigo,
        ERRO_ORIGEM_INVALIDA
    );

    // Coberta por regra fechar ativa => `409 rede.emergencia_coberta_por_fechar`
    assert_eq!(
        validar_mudanca_emergencia(
            2222,
            Some(22),
            &["qualquer".to_owned()],
            &[22, 2222],
            &[FaixaFecharAtiva {
                proto: ProtocoloPorta::Tcp,
                porta_inicio: 2220,
                porta_fim: 2230,
            }],
            &[],
        )
        .unwrap_err()
        .codigo,
        ERRO_EMERGENCIA_COBERTA_POR_FECHAR
    );

    // Coberta por `rede_limites` => `409 rede.item_interativo`
    assert_eq!(
        validar_mudanca_emergencia(
            2222,
            Some(22),
            &["qualquer".to_owned()],
            &[22, 2222],
            &[],
            &[2222],
        )
        .unwrap_err()
        .codigo,
        ERRO_ITEM_INTERATIVO
    );

    // Escuta simultânea `22` + `2222` => mantém 22 transitória e exige prova na 2222
    let plano = validar_mudanca_emergencia(
        2222,
        Some(22),
        &["203.0.113.0/24".to_owned()],
        &[22, 2222],
        &[],
        &[],
    )
    .unwrap();
    assert!(plano.manter_porta_anterior_transitoria);
    assert!(!plano.eh_ressincronizacao);
    assert!(plano.isencao_emergencia_antes_bloqueios);

    // `token_ct`: não-zero, distinto do anterior, preserva bits `0..15` da banda!
    let t1 = gerar_token_ct(None, 0);
    assert_ne!(t1 & 0xffff_0000, 0);
    assert_eq!(t1 & 0x0000_ffff, 0);
    let t2 = gerar_token_ct(Some(t1), (t1 >> 16) as u16);
    assert_ne!(t1, t2);
    let mark_com_banda = gravar_banda_em_ct_mark(0, ClasseBanda::Agentes.codigo_ct_mark());
    let mark_combinado = gravar_token_ct_em_mark(mark_com_banda, t2);
    assert!(mark_corresponde_token_ct(mark_combinado, t2));
    assert!(!mark_corresponde_token_ct(mark_combinado, t1));
    assert_eq!(
        ler_banda_de_ct_mark(mark_combinado),
        ClasseBanda::Agentes.codigo_ct_mark()
    );

    // Abertura de alteração: só 1 aberta por vez (`409 rede.alteracao_em_andamento`)
    let tok = TokenConfirmacao::de_bytes_256([0xAB; 32]);
    assert_eq!(
        abrir_alteracao_duas_fases(
            true,
            "alt_1234567890abcdef",
            TipoAlteracaoRede::Emergencia,
            1,
            2,
            &tok,
            true,
            1_000,
            90,
            Some(22),
        )
        .unwrap_err()
        .codigo,
        ERRO_ALTERACAO_EM_ANDAMENTO
    );

    let mut alt = abrir_alteracao_duas_fases(
        false,
        "alt_1234567890abcdef",
        TipoAlteracaoRede::Emergencia,
        1,
        2,
        &tok,
        true,
        1_000,
        90,
        Some(22),
    )
    .unwrap();

    // Antes de `aplicacao_ok = true`, não se confirma (`C11-19.2`) e reconciliação mantém nascendo (`TC11-04`)
    let provas_vazias = ConjuntosProvaKernel::default();
    let ips_locais = [IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))];
    assert_eq!(
        validar_confirmacao_alteracao(
            &alt,
            &tok,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            &ips_locais,
            &provas_vazias,
            1_010,
        )
        .unwrap_err()
        .codigo,
        ERRO_APLICACAO_PENDENTE
    );
    assert_eq!(
        reconciliar_alteracao_pos_religada(&alt, &EstadoVigiaAjudante::default(), 1_010),
        AcaoReconciliacaoAlteracao::ManterNascendo
    );

    alt.aplicacao_ok = true;

    // Religada de `40 s` dentro do prazo de `90 s`: `vigia_armado = None` => encerra como `revertida_timeout` (`TC11-04`)
    assert!(matches!(
        reconciliar_alteracao_pos_religada(&alt, &EstadoVigiaAjudante::default(), 1_040),
        AcaoReconciliacaoAlteracao::EncerrarComoRevertidaTimeout {
            restaurar_versao: 1,
            encerrar_bloqueios_amplos: true,
            emitir_aviso_critico: true
        }
    ));
    // Com vigia ativo batendo o ID => segue aguardando confirmação válida
    assert_eq!(
        reconciliar_alteracao_pos_religada(
            &alt,
            &EstadoVigiaAjudante {
                vigia_armado: Some(VigiaArmadoEstado {
                    alteracao_id: alt.id.clone(),
                    confirma_ate: alt.confirma_ate,
                }),
                voltas_feitas: Vec::new(),
            },
            1_040,
        ),
        AcaoReconciliacaoAlteracao::AguardandoConfirmacaoValida
    );

    // Origens reservadas/locais recusadas com `400 rede.origem_prova_invalida` (`TC11-03`, `TC11-06`)
    for origem_proibida in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), // IP da própria máquina
    ] {
        let e = validar_origem_prova_confirmacao(origem_proibida, &ips_locais).unwrap_err();
        assert_eq!(e.status, 400);
        assert_eq!(e.codigo, ERRO_ORIGEM_PROVA_INVALIDA);
    }

    // Sem prova => `409 rede.emergencia_sem_prova` (mantém vigia armado!)
    let e_sem_prova = validar_confirmacao_alteracao(
        &alt,
        &tok,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
        &ips_locais,
        &provas_vazias,
        1_020,
    )
    .unwrap_err();
    assert_eq!(e_sem_prova.status, 409);
    assert_eq!(e_sem_prova.codigo, ERRO_EMERGENCIA_SEM_PROVA);

    // Token errado => `409 rede.token_invalido`; depois do prazo => `410 rede.alteracao_vencida` (`TC11-05`)
    let tok_errado = TokenConfirmacao::novo("token_errado_qualquer").unwrap();
    assert_eq!(
        validar_confirmacao_alteracao(
            &alt,
            &tok_errado,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            &ips_locais,
            &provas_vazias,
            1_020,
        )
        .unwrap_err()
        .codigo,
        ERRO_TOKEN_INVALIDO
    );
    assert_eq!(
        validar_confirmacao_alteracao(
            &alt,
            &tok,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            &ips_locais,
            &provas_vazias,
            1_090,
        )
        .unwrap_err()
        .codigo,
        ERRO_ALTERACAO_VENCIDA
    );
    // Recuo de relógio => recusado fail-closed!
    assert!(
        validar_confirmacao_alteracao(
            &alt,
            &tok,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            &ips_locais,
            &provas_vazias,
            950,
        )
        .is_err()
    );

    // Prova IPv6 por `/64`: sessão nova em `2001:db8:cafe:1::10` valida confirmação de `2001:db8:cafe:1::99`!
    let mut provas = ConjuntosProvaKernel::default();
    provas.registrar_prova_wan("2001:db8:cafe:1::10".parse().unwrap());
    assert_eq!(
        validar_confirmacao_alteracao(
            &alt,
            &tok,
            Some("2001:db8:cafe:2::10".parse().unwrap()), // outro /64 -> falha!
            &ips_locais,
            &provas,
            1_025,
        )
        .unwrap_err()
        .codigo,
        ERRO_EMERGENCIA_SEM_PROVA
    );
    let ok = validar_confirmacao_alteracao(
        &alt,
        &tok,
        Some("2001:db8:cafe:1::99".parse().unwrap()),
        &ips_locais,
        &provas,
        1_025,
    )
    .unwrap();
    assert_eq!(ok.estado, EstadoAlteracaoRede::Confirmada);
    assert!(ok.desarmar_vigia);
    assert_eq!(ok.remover_regra_porta_emergencia_anterior, Some(22));

    // Segunda confirmação idempotente (`TC11-05`)
    alt.estado = EstadoAlteracaoRede::Confirmada;
    alt.prova_ok = true;
    alt.prova_origem = ok.prova_origem.clone();
    let ok2 = validar_confirmacao_alteracao(&alt, &tok, None, &ips_locais, &provas, 1_500).unwrap();
    assert!(ok2.idempotente);
    assert!(!ok2.desarmar_vigia);
}

#[test]
fn tc11_03_tc11_22_tc11_23_tc11_24_ajudante_deriva_firewall_base_e_nft_json() {
    // `TC11-22`: gestores e modos permitidos
    assert_eq!(
        modos_gestao_permitidos(GestorFirewallDetectado::Firewalld),
        vec![ModoGestaoFirewall::SomenteLeitura]
    );
    assert_eq!(
        modos_gestao_permitidos(GestorFirewallDetectado::IptablesLegado),
        vec![ModoGestaoFirewall::SomenteLeitura]
    );
    assert_eq!(
        modos_gestao_permitidos(GestorFirewallDetectado::Ufw),
        vec![ModoGestaoFirewall::SomenteLeitura, ModoGestaoFirewall::Ufw]
    );
    assert_eq!(
        modos_gestao_permitidos(GestorFirewallDetectado::Nenhum),
        vec![
            ModoGestaoFirewall::SomenteLeitura,
            ModoGestaoFirewall::NftProprio
        ]
    );

    // `TC11-23`: Deriva ignora `bloqueio_*`, `bloqueio_auto_*`, `escudo_meter_*`, `prova_*`, contadores e vencimento de amplos
    let base = RetratoEstadoKernel {
        cadeias_tabela_propria: vec!["entrada".to_owned(), "pre_roteamento".to_owned()],
        emergencia_v4: vec!["203.0.113.0/24".to_owned()],
        protegidos_v4: vec!["192.0.2.1/32".to_owned()],
        bloqueio_amplo_v4: vec![
            ElementoConjuntoComPrazo {
                cidr: "198.51.100.0/22".to_owned(),
                expira_em: Some(2_000),
            },
            ElementoConjuntoComPrazo {
                cidr: "203.0.113.0/22".to_owned(),
                expira_em: Some(900), // já vencido em agora = 1_000
            },
        ],
        regras_ufw_orq: vec![RegraUfwOrqEstado {
            id: "porta_0001".to_owned(),
            proto: ProtocoloPorta::Tcp,
            porta_inicio: 443,
            porta_fim: 443,
            origens: vec!["qualquer".to_owned()],
            comentario: "orq:porta_0001".to_owned(),
        }],
        ufw_base: Some(EstadoUfwBase {
            ativo: true,
            entrada: PoliticaPadraoUfw::Negar,
            saida: PoliticaPadraoUfw::Liberar,
            roteamento: PoliticaPadraoUfw::Negar,
        }),
        ..Default::default()
    };
    let mut observado_igual = base.clone();
    observado_igual.bloqueio_amplo_v4.pop(); // amplo vencido saiu do kernel -> NÃO é deriva!
    observado_igual.bloqueio_amplo_v4[0].expira_em = Some(1_500); // TTL restante diferente -> NÃO é deriva!
    observado_igual.bloqueio_v4.push(ElementoConjuntoComPrazo {
        cidr: "198.51.100.9/32".to_owned(),
        expira_em: Some(5_000),
    });
    observado_igual
        .bloqueio_auto_v4
        .push(ElementoConjuntoComPrazo {
            cidr: "198.51.100.8/32".to_owned(),
            expira_em: Some(1_600),
        });
    observado_igual
        .escudo_meter_v4
        .push("198.51.100.8".to_owned());
    observado_igual
        .contadores_bytes
        .push(("bloqueios".to_owned(), 999_999));

    let res_sem_deriva = avaliar_deriva_politica(&base, &observado_igual, 1_000).unwrap();
    assert!(!res_sem_deriva.tem_deriva);
    assert_eq!(
        calcular_hash_politica_kernel(&base, 1_000).unwrap(),
        res_sem_deriva.hash_observado
    );

    let mut observado_alterado = base.clone();
    observado_alterado.regras_ufw_orq.clear();
    let res_com_deriva = avaliar_deriva_politica(&base, &observado_alterado, 1_000).unwrap();
    assert!(res_com_deriva.tem_deriva);
    assert!(
        res_com_deriva
            .diferencas
            .contains(&"regras_ufw_orq".to_owned())
    );
    assert!(res_com_deriva.chave_dedup_aviso.is_some());

    // `TC11-03`: campo desconhecido (`deny_unknown_fields`) e hash divergente recusados
    let mut doc = doc_politica_base();
    let mut valor_json = serde_json::to_value(&doc).unwrap();
    valor_json
        .as_object_mut()
        .unwrap()
        .insert("campo_malicioso".to_owned(), Value::Bool(true));
    let bytes_adulterados = serde_json::to_vec(&valor_json).unwrap();
    let hash_adulterado = sha256_hex(&bytes_adulterados);
    assert!(
        decodificar_e_conferir_documento_politica(&bytes_adulterados, &hash_adulterado).is_err()
    );

    let bytes_validos = serde_json::to_vec(&doc).unwrap();
    assert_eq!(
        decodificar_e_conferir_documento_politica(&bytes_validos, &sha256_hex(b"errado"))
            .unwrap_err()
            .codigo,
        ERRO_HASH_DIVERGENTE
    );
    assert!(
        decodificar_e_conferir_documento_politica(&bytes_validos, &sha256_hex(&bytes_validos))
            .is_ok()
    );

    // `deny_unknown_fields` também em `PedidoRedeConfirmar` e `PedidoUnidadesContadas`
    assert!(
        serde_json::from_str::<PedidoRedeConfirmar>(
            r#"{"alteracao_id":"alt_1","acao":"confirmar","extra":1}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<PedidoUnidadesContadas>(r#"{"ligar":["ssh.service"],"extra":true}"#)
            .is_err()
    );
    assert!(
        validar_pedido_unidades_contadas(&PedidoUnidadesContadas {
            ligar: vec!["orq-tunel.service".to_owned()],
            desligar: Vec::new(),
        })
        .is_ok()
    );
    assert!(
        validar_pedido_unidades_contadas(&PedidoUnidadesContadas {
            ligar: vec!["../etc/passwd.service".to_owned()],
            desligar: Vec::new(),
        })
        .is_err()
    );

    // Decisão soberana de duas fases + prova (`C11-19.1`, `C11-37.5`)
    let ex_em = avaliar_exigencia_duas_fases(&DiferencaPolitica {
        muda_porta_ou_origens_emergencia: true,
        ..Default::default()
    });
    assert!(ex_em.exige_duas_fases && ex_em.exige_prova_ssh);

    let ex_amplo_l4 = avaliar_exigencia_duas_fases(&DiferencaPolitica {
        adiciona_bloqueio_amplo_l4: true,
        ..Default::default()
    });
    assert!(ex_amplo_l4.exige_duas_fases && ex_amplo_l4.exige_prova_ssh);

    let ex_amplo_l7 = avaliar_exigencia_duas_fases(&DiferencaPolitica {
        adiciona_bloqueio_amplo_l7_apenas: true,
        ..Default::default()
    });
    assert!(ex_amplo_l7.exige_duas_fases && !ex_amplo_l7.exige_prova_ssh);

    let ex_sem_risco = avaliar_exigencia_duas_fases(&DiferencaPolitica {
        remove_bloqueio_amplo_apenas: true,
        muda_banda_itens_apenas: true,
        muda_unidades_contadas_apenas: true,
        ..Default::default()
    });
    assert!(!ex_sem_risco.exige_duas_fases && !ex_sem_risco.exige_prova_ssh);

    // `C11-37`: ajudante recusa emergência sem prazo (`rede.exige_duas_fases`) e protegido `/0`
    let ctx = ctx_ajudante_base();
    doc.prazo_reversao_s = None;
    assert_eq!(
        validar_documento_politica_ajudante(&doc, &ctx, 1_000)
            .unwrap_err()
            .codigo,
        ERRO_EXIGE_DUAS_FASES
    );
    doc.prazo_reversao_s = Some(90);
    doc.protegidos = vec!["0.0.0.0/0".to_owned()];
    assert_eq!(
        validar_documento_politica_ajudante(&doc, &ctx, 1_000)
            .unwrap_err()
            .codigo,
        ERRO_ORIGEM_INVALIDA
    );
    doc.protegidos = vec!["192.0.2.10/32".to_owned()];
    assert!(validar_documento_politica_ajudante(&doc, &ctx, 1_000).is_ok());

    // `TC11-24`: receita `firewall_base`
    let diag = verificar_receita_firewall_base(
        GestorFirewallDetectado::Nenhum,
        &[
            EscutaExternaResumo {
                proto: ProtocoloPorta::Tcp,
                porta: 22,
                dono: "ssh.service".to_owned(),
                endereco: "0.0.0.0".to_owned(),
            },
            EscutaExternaResumo {
                proto: ProtocoloPorta::Tcp,
                porta: 8080,
                dono: "app.service".to_owned(),
                endereco: "0.0.0.0".to_owned(),
            },
        ],
        22,
    )
    .unwrap();
    assert_eq!(diag.ficariam_fechadas.len(), 1);
    assert_eq!(diag.ficariam_fechadas[0].porta, 8080);

    let doc_fb = montar_documento_firewall_base(
        2,
        "eth0",
        22,
        vec!["qualquer".to_owned()],
        vec!["192.0.2.10/32".to_owned()],
        vec![PortaManterUfw {
            id: "porta_web_01".to_owned(),
            proto: ProtocoloPorta::Tcp,
            porta_inicio: 443,
            porta_fim: None,
            origens: vec!["qualquer".to_owned()],
            comentario: Some("https".to_owned()),
        }],
        &[22],
        90,
    )
    .unwrap();
    assert!(doc_fb.ufw_base.is_some());
    let mut ctx_nenhum = ctx.clone();
    ctx_nenhum.gestor_detectado = GestorFirewallDetectado::Nenhum;
    ctx_nenhum.diferenca = DiferencaPolitica {
        usa_ufw_base: true,
        ..Default::default()
    };
    let ex_fb = validar_documento_politica_ajudante(&doc_fb, &ctx_nenhum, 1_000).unwrap();
    assert!(ex_fb.exige_duas_fases && ex_fb.exige_prova_ssh);

    // Compilador JSON tipado para `nft` (`C11-06`, `C11-18.5`, `C11-19.2`, `C11-37.3`, `C11-43`)
    let mut doc_nft = doc_politica_base();
    doc_nft.gestao_firewall = ModoGestaoFirewall::NftProprio;
    doc_nft.escudo_l4_modo = ModoEscudoDocumento::Ligado;
    doc_nft.portas.push(RegraPortaDocumento {
        id: "fechar_cnt_01".to_owned(),
        acao: AcaoPorta::Fechar,
        gancho: GanchoPorta::AntesDoNat,
        proto: ProtocoloPorta::Tcp,
        porta_inicio: 8080,
        porta_fim: 8080,
        origens: vec!["203.0.113.0/24".to_owned()],
        comentario: "conteiner".to_owned(),
    });
    doc_nft.bloqueios_amplos.push(BloqueioAmploDocumento {
        cidr: "198.51.100.0/22".to_owned(),
        camada: CamadaBloqueioPolitica::L4,
        expira_em: Some(2_000),
    });

    let tx = compilar_politica_nft_json(&ParametrosCompilacaoPolitica {
        documento: &doc_nft,
        protegidos_ajudante: &[CidrCanonico::parse("192.0.2.1/32").unwrap()],
        manter_porta_emergencia_anterior: false,
        prova_ativa: Some(ProvaAcessoCompilacao {
            token_ct: 0x0007_0000,
            prazo_reversao_s: 90,
        }),
        agora_s: 1_000,
    })
    .unwrap();

    let json_str = serde_json::to_string(&tx).unwrap();
    // NUNCA emite flush ruleset (`C11-04.1`)
    assert!(!json_str.contains("ruleset"));
    // Preserva `bloqueio_v4/v6`, `bloqueio_auto_v4/v6`, `escudo_meter_v4/v6` (sem flush neles!)
    for preservado in [
        "bloqueio_v4",
        "bloqueio_v6",
        "bloqueio_auto_v4",
        "bloqueio_auto_v6",
        "escudo_meter_v4",
        "escudo_meter_v6",
    ] {
        let flush_padrao = format!(
            r#""flush":{{"set":{{"family":"inet","table":"orq_rede","name":"{preservado}"}}}}"#
        );
        assert!(
            !json_str.contains(&flush_padrao),
            "Conjunto preservado {preservado} não pode sofrer flush!"
        );
    }
    // Com `emergencia_origens == ["qualquer"]`, NÃO há isenção `@emergencia_v4` antes dos bloqueios (`C11-18.5`)
    assert!(!isencao_emergencia_ativa(&OrigensPorta::Qualquer));
    assert!(!json_str.contains("orq:emergencia_origens_v4"));

    // Com `emergencia_origens != ["qualquer"]`, DEVE emitir `@emergencia_v4` após `@protegidos_v4` (`C11-18.5`)
    let mut doc_em_restrita = doc_nft.clone();
    doc_em_restrita.emergencia_origens = vec!["203.0.113.0/24".to_owned()];
    let tx_em_restrita = compilar_politica_nft_json(&ParametrosCompilacaoPolitica {
        documento: &doc_em_restrita,
        protegidos_ajudante: &[CidrCanonico::parse("192.0.2.1/32").unwrap()],
        manter_porta_emergencia_anterior: true,
        prova_ativa: None,
        agora_s: 1_000,
    })
    .unwrap();
    let json_em_restrita = serde_json::to_string(&tx_em_restrita).unwrap();
    assert!(json_em_restrita.contains("orq:emergencia_origens_v4"));
    assert!(json_em_restrita.contains("orq:emergencia_restringir_v4"));
    assert!(!json_em_restrita.contains("ruleset"));
    // Cadeia `prova` em `filter + 10` (`prio: 10`), `entrada` em `-10`, `pre_roteamento` em `-155`, com `iifname == eth0` e `ct mark`
    assert!(json_str.contains(r#""name":"prova","type":"filter","hook":"input","prio":10"#));
    assert!(json_str.contains(r#""name":"entrada","type":"filter","hook":"input","prio":-10"#));
    assert!(
        json_str
            .contains(r#""name":"pre_roteamento","type":"filter","hook":"prerouting","prio":-155"#)
    );
    assert!(json_str.contains(r#""left":{"meta":{"key":"iifname"}},"right":"eth0""#));
    assert!(json_str.contains("orq:prova_marcar_nova"));
    assert!(json_str.contains("@prova_v4"));
    assert!(json_str.contains("@prova_v6"));
    assert!(json_str.contains("ffff:ffff:ffff:ffff::"));

    // Delta de bloqueios sem recarregar tabela
    let tx_delta = compilar_bloqueio_delta_nft_json(
        &[(CidrCanonico::parse("203.0.113.55/32").unwrap(), Some(3_600))],
        &[CidrCanonico::parse("2001:db8:abcd:1::/64").unwrap()],
    );
    let delta_str = serde_json::to_string(&tx_delta).unwrap();
    assert!(delta_str.contains("bloqueio_v4"));
    assert!(delta_str.contains("bloqueio_auto_v6"));
    assert!(!delta_str.contains("flush"));
}

// ── 5. Bloqueios, proteções, lotes, benchmark trie L7 65.536 e escudos L7/L4 ────────────────

#[test]
fn tc11_09_tc11_10_tc11_11_bloqueios_protecoes_e_lotes_ajudante() {
    let mut ctx = ContextoValidacaoBloqueio {
        tem_nivel3: false,
        total_ativos_atual: 0,
        duplicado_ativo: false,
        protegidos_fixos: vec![CidrCanonico::parse("192.0.2.0/24").unwrap()],
        protegidos_ajudante: vec![CidrCanonico::parse("198.51.100.1/32").unwrap()],
        protecoes_dinamicas: vec![OrigemDinamicaProtegida {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            rotulo: "admin@exemplo.invalid".to_owned(),
            ultimo_acesso_em: Some(1_000),
        }],
        ips_locais_maquina: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))],
        alteracao_bloqueio_amplo_aberta_id: None,
        exigir_alteracao_amplo_aberta: true,
    };

    // Faixa reservada `sempre` recusada mesmo com N3
    ctx.tem_nivel3 = true;
    assert_eq!(
        validar_novo_bloqueio(
            &EntradaNovoBloqueio {
                cidr: "127.0.0.1/32".to_owned(),
                camada: CamadaBloqueio::Ambas,
                origem: OrigemBloqueio::Manual,
                motivo: "teste".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            &ctx,
            1_000,
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIO_FAIXA_RESERVADA
    );

    // Faixa `privada` sem N3 => recusada; com N3 => aceita
    ctx.tem_nivel3 = false;
    assert_eq!(
        validar_novo_bloqueio(
            &EntradaNovoBloqueio {
                cidr: "10.0.0.5/32".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "teste".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            &ctx,
            1_000,
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIO_FAIXA_RESERVADA
    );
    ctx.tem_nivel3 = true;
    assert!(
        validar_novo_bloqueio(
            &EntradaNovoBloqueio {
                cidr: "10.0.0.5/32".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "teste".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            &ctx,
            1_000,
        )
        .is_ok()
    );

    // Proteção fixa / do ajudante => `409 rede.bloqueio_cobre_protegido`
    assert_eq!(
        validar_novo_bloqueio(
            &EntradaNovoBloqueio {
                cidr: "198.51.100.0/24".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "cobre ajudante".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            &ctx,
            1_000,
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIO_COBRE_PROTEGIDO
    );

    // Proteção dinâmica: manual sem confirmar_derrubar => `409 rede.bloqueio_derruba_sessao`; escudo nunca bloqueia (`TC11-10`)
    assert_eq!(
        validar_novo_bloqueio(
            &EntradaNovoBloqueio {
                cidr: "203.0.113.10/32".to_owned(),
                camada: CamadaBloqueio::L7,
                origem: OrigemBloqueio::Manual,
                motivo: "derruba admin".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            &ctx,
            1_100,
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIO_DERRUBA_SESSAO
    );
    let ok_derrubar = validar_novo_bloqueio(
        &EntradaNovoBloqueio {
            cidr: "203.0.113.10/32".to_owned(),
            camada: CamadaBloqueio::L7,
            origem: OrigemBloqueio::Manual,
            motivo: "derruba confirmado".to_owned(),
            expira_em: Some(2_000),
            confirmar_derrubar: true,
            alteracao_id: None,
        },
        &ctx,
        1_100,
    )
    .unwrap();
    assert_eq!(
        ok_derrubar.sessoes_derrubadas,
        vec!["admin@exemplo.invalid"]
    );
    assert_eq!(
        validar_novo_bloqueio(
            &EntradaNovoBloqueio {
                cidr: "203.0.113.10/32".to_owned(),
                camada: CamadaBloqueio::L7,
                origem: OrigemBloqueio::AutoL7,
                motivo: "escudo".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            &ctx,
            900, // inclusive sob recuo de relógio, proteção dinâmica segue fail-closed!
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIO_COBRE_PROTEGIDO
    );

    // Bloqueio amplo que cobre IP da própria máquina (`203.0.113.1`) => `409 rede.bloqueio_faixa_reservada`
    assert!(eh_bloqueio_amplo(
        &CidrCanonico::parse("203.0.112.0/23").unwrap()
    ));
    assert_eq!(
        validar_novo_bloqueio(
            &EntradaNovoBloqueio {
                cidr: "203.0.112.0/23".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "cobre ip local".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: true,
                alteracao_id: None,
            },
            &ctx,
            1_000,
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIO_FAIXA_RESERVADA
    );

    // Bloqueio amplo público sem alteração aberta => `409 rede.bloqueio_amplo_sem_alteracao`
    assert!(eh_bloqueio_amplo(
        &CidrCanonico::parse("198.18.0.0/23").unwrap()
    ));
    assert_eq!(
        validar_novo_bloqueio(
            &EntradaNovoBloqueio {
                cidr: "198.18.0.0/23".to_owned(),
                camada: CamadaBloqueio::L4,
                origem: OrigemBloqueio::Manual,
                motivo: "amplo".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: true,
                alteracao_id: None,
            },
            &ctx,
            1_000,
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIO_AMPLO_SEM_ALTERACAO
    );

    // Teto global `65.536` => `409 rede.bloqueios_maximo`
    ctx.total_ativos_atual = BLOQUEIOS_MAXIMO_ATIVOS;
    assert_eq!(
        validar_novo_bloqueio(
            &EntradaNovoBloqueio {
                cidr: "203.0.113.99/32".to_owned(),
                camada: CamadaBloqueio::L7,
                origem: OrigemBloqueio::Manual,
                motivo: "cheio".to_owned(),
                expira_em: Some(2_000),
                confirmar_derrubar: false,
                alteracao_id: None,
            },
            &ctx,
            1_000,
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIOS_MAXIMO
    );

    // Inserir proteção encerra bloqueios cobertos na mesma transação (`TC11-10`)
    let nova_prot = validar_nova_protecao(
        "203.0.113.0/24",
        "escritorio",
        0,
        &[
            BloqueioAtivoRef {
                id: "blq_1".to_owned(),
                cidr: CidrCanonico::parse("203.0.113.55/32").unwrap(),
            },
            BloqueioAtivoRef {
                id: "blq_2".to_owned(),
                cidr: CidrCanonico::parse("198.51.100.55/32").unwrap(),
            },
        ],
    )
    .unwrap();
    assert_eq!(nova_prot.bloqueios_a_encerrar, vec!["blq_1"]);

    // Cópia do ajudante: máximo 64 (`C11-37.4`)
    let sessenta_e_cinco: Vec<String> = (1..=65).map(|i| format!("203.0.113.{i}/32")).collect();
    assert!(validar_copia_protegidos_ajudante(&sessenta_e_cinco).is_err());

    // `TC11-11`: `bloqueio_delta` inline 257 recusado, arquivo 8.192 aceito, excesso > 65.536 recusado
    let itens_257: Vec<ItemAdicionarBloqueioDelta> = (0..257)
        .map(|i| ItemAdicionarBloqueioDelta {
            cidr: format!("198.51.{}.{}/32", 1 + (i / 250), 1 + (i % 250)),
            prazo_s: Some(3_600),
        })
        .collect();
    assert!(
        validar_pedido_bloqueio_delta(
            &PedidoBloqueioDelta {
                itens: Some(CorpoBloqueioDelta {
                    adicionar: itens_257,
                    remover: Vec::new(),
                }),
                lote_rel: None,
                hash_sha256: None,
            },
            None,
            OrigemAutorizacaoAjudante::Nivel3Direto,
            0,
            0,
            &[],
            &[],
        )
        .is_err()
    );

    let corpo_8192 = CorpoBloqueioDelta {
        adicionar: (0..8_192)
            .map(|i| ItemAdicionarBloqueioDelta {
                cidr: format!("198.18.{}.{}/32", (i / 256) % 256, i % 256),
                prazo_s: Some(3_600),
            })
            .collect(),
        remover: Vec::new(),
    };
    let bytes_lote = serde_json::to_vec(&corpo_8192).unwrap();
    let hash_lote = sha256_hex(&bytes_lote);
    let ok_lote = validar_pedido_bloqueio_delta(
        &PedidoBloqueioDelta {
            itens: None,
            lote_rel: Some("rede/bloqueios-01.json".to_owned()),
            hash_sha256: Some(hash_lote.clone()),
        },
        Some(&bytes_lote),
        OrigemAutorizacaoAjudante::Nivel3Direto,
        1_000,
        0,
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(ok_lote.total_ativos_resultante, 9_192);

    // Ultrapassando `65.536` no kernel => `409 rede.bloqueios_maximo`
    assert_eq!(
        validar_pedido_bloqueio_delta(
            &PedidoBloqueioDelta {
                itens: None,
                lote_rel: Some("rede/bloqueios-02.json".to_owned()),
                hash_sha256: Some(hash_lote),
            },
            Some(&bytes_lote),
            OrigemAutorizacaoAjudante::Nivel3Direto,
            60_000,
            0,
            &[],
            &[],
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIOS_MAXIMO
    );

    // `TC11-32`: `bloqueio_auto` `600/h` persistido entre religadas e fail-closed sob recuo de relógio
    let mut taxa = EstadoTaxaBloqueioAuto::default();
    for lote in 0..10 {
        let qtd = if lote < 9 { 64 } else { 24 }; // 9*64 + 24 = 600
        let pedido = PedidoBloqueioAuto {
            adicionar: (0..qtd)
                .map(|i| ItemBloqueioAuto {
                    cidr: format!("198.51.100.{}/32", 1 + ((lote * 64 + i) % 250)),
                    prazo_s: 600,
                })
                .collect(),
        };
        taxa.validar_e_consumir(&pedido, 0, &[], &[], 10_000 + lote as i64)
            .unwrap();
    }
    // Simular religada do `ajudante` serializando e recarregando o estado!
    let json_taxa = serde_json::to_string(&taxa).unwrap();
    let mut taxa_apos_religada: EstadoTaxaBloqueioAuto = serde_json::from_str(&json_taxa).unwrap();
    let item_601 = PedidoBloqueioAuto {
        adicionar: vec![ItemBloqueioAuto {
            cidr: "203.0.113.200/32".to_owned(),
            prazo_s: 600,
        }],
    };
    assert_eq!(
        taxa_apos_religada
            .validar_e_consumir(&item_601, 0, &[], &[], 10_500)
            .unwrap_err()
            .codigo,
        ERRO_RATE_LIMIT
    );
    // Recuo de relógio NÃO zera o teto!
    assert_eq!(
        taxa_apos_religada
            .validar_e_consumir(&item_601, 0, &[], &[], 5_000)
            .unwrap_err()
            .codigo,
        ERRO_RATE_LIMIT
    );
}

#[test]
fn c11_42_e_tc11_12_benchmark_trie_l7_65536_faixas_sem_varredura_linear() {
    let mut indice = IndiceBloqueiosL7::novo();
    let mut rng = RngSplitMix64::novo(0x00C1_1426_5536);

    // Inserir exatamente 65.536 faixas (49.152 IPv4 + 16.384 IPv6)
    let mut amostra_bloqueada_v4 = Vec::with_capacity(64);
    for i in 0..49_152u32 {
        let a = 11 + ((i >> 16) % 200) as u8;
        let b = ((i >> 8) & 0xff) as u8;
        let c = (i & 0xff) as u8;
        let ip = Ipv4Addr::new(a, b, c, 1);
        let pref = if i.is_multiple_of(4) { 24 } else { 32 };
        let cidr = CidrCanonico::de_v4(ip, pref).unwrap();
        indice.inserir(&cidr);
        if amostra_bloqueada_v4.len() < 64 {
            amostra_bloqueada_v4.push(IpAddr::V4(ip));
        }
    }
    let mut amostra_bloqueada_v6 = Vec::with_capacity(64);
    for i in 0..16_384u32 {
        let seg1 = 0x2001u128 << 112;
        let seg2 = 0x0db8u128 << 96;
        let seg3 = u128::from(i) << 64;
        let ip = Ipv6Addr::from(seg1 | seg2 | seg3 | 1);
        let cidr = CidrCanonico::de_v6(ip, 64).unwrap();
        indice.inserir(&cidr);
        if amostra_bloqueada_v6.len() < 64 {
            amostra_bloqueada_v6.push(IpAddr::V6(ip));
        }
    }

    // Correção funcional: hits, IPv4-mapped hit, miss e soquete local (`None`)
    for &ip in &amostra_bloqueada_v4 {
        let e = indice.decidir_requisicao_http(Some(ip)).unwrap_err();
        assert_eq!(e.status, 403);
        assert_eq!(e.codigo, ERRO_ORIGEM_BLOQUEADA);
        if let IpAddr::V4(v4) = ip {
            assert!(indice.contem_ip(IpAddr::V6(v4.to_ipv6_mapped())));
        }
    }
    for &ip in &amostra_bloqueada_v6 {
        assert!(indice.contem_ip(ip));
    }
    assert!(indice.decidir_requisicao_http(None).is_ok()); // soquete local `C11-23.3`
    assert!(
        indice
            .decidir_requisicao_http(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))))
            .is_ok()
    );

    // Benchmark p99 com 2.000 consultas mistas sobre a trie de 65.536 faixas (`C11-42`: p99 <= 20 µs)
    let mut consultas = Vec::with_capacity(2_000);
    for i in 0..2_000usize {
        match i % 3 {
            0 => consultas.push(amostra_bloqueada_v4[i % amostra_bloqueada_v4.len()]),
            1 => consultas.push(amostra_bloqueada_v6[i % amostra_bloqueada_v6.len()]),
            _ => consultas.push(IpAddr::V4(Ipv4Addr::from(rng.proximo_u32()))),
        }
    }

    // Aquecimento
    let mut hits = 0usize;
    for &ip in &consultas {
        if indice.contem_ip(ip) {
            hits += 1;
        }
    }
    assert!(hits > 0);

    let mut tempos_ns = Vec::with_capacity(2_000);
    for &ip in &consultas {
        let t0 = Instant::now();
        let _ = std::hint::black_box(indice.contem_ip(std::hint::black_box(ip)));
        tempos_ns.push(t0.elapsed().as_nanos());
    }
    tempos_ns.sort_unstable();
    let p99_ns = tempos_ns[(tempos_ns.len() * 99) / 100];
    assert!(
        p99_ns <= 20_000,
        "p99 da trie L7 com 65.536 faixas excedeu 20 µs: {p99_ns} ns (nos_v4={}, nos_v6={})",
        indice.total_nos_v4(),
        indice.total_nos_v6()
    );
    // Prova de compressão: <= 2 * N nós
    assert!(indice.total_nos_v4() <= 49_152 * 2 + 2);
    assert!(indice.total_nos_v6() <= 16_384 * 2 + 2);
}

#[test]
fn tc11_13_e_tc11_14_escudos_l7_e_l4() {
    // `TC11-13`: Escudo L7 (observar vs ligado, reincidência 15m..24h, autenticado/protegido ignorados, LRU)
    let cfg_obs = ConfigEscudoL7 {
        modo: ModoEscudo::Observar,
        por_min: 60,
        por_hora: 600,
        max_origens_em_memoria: 4,
    };
    let mut esc_obs = EscudoL7::novo(cfg_obs).unwrap();
    let ip_atk = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    let mut observou = false;
    for _ in 0..61 {
        if matches!(
            esc_obs.registrar_evento(EventoHttpL7 {
                ip_cliente: Some(ip_atk),
                autenticado: false,
                credencial_valida: false,
                status_http: 401,
                protegido_fixo_ou_dinamico: false,
                agora_s: 1_000,
            }),
            DecisaoEscudoL7::Observado { duracao_s: 900, .. }
        ) {
            observou = true;
        }
    }
    assert!(observou);

    // Modo ligado: dobra a cada reincidência em 7d até teto 24h (`900 -> 1800 -> ... -> 86400`)
    let mut esc_lig = EscudoL7::novo(ConfigEscudoL7 {
        modo: ModoEscudo::Ligado,
        por_min: 60,
        por_hora: 600,
        max_origens_em_memoria: 3,
    })
    .unwrap();
    // Autenticado e protegido nunca contam
    assert_eq!(
        esc_lig.registrar_evento(EventoHttpL7 {
            ip_cliente: Some(ip_atk),
            autenticado: true,
            credencial_valida: true,
            status_http: 404,
            protegido_fixo_ou_dinamico: false,
            agora_s: 1_000,
        }),
        DecisaoEscudoL7::Ignorado
    );
    assert_eq!(
        esc_lig.registrar_evento(EventoHttpL7 {
            ip_cliente: Some(ip_atk),
            autenticado: false,
            credencial_valida: false,
            status_http: 401,
            protegido_fixo_ou_dinamico: true,
            agora_s: 1_000,
        }),
        DecisaoEscudoL7::Ignorado
    );

    let duracoes_esperadas = [
        900, 1_800, 3_600, 7_200, 14_400, 28_800, 57_600, 86_400, 86_400,
    ];
    let mut t = 10_000i64;
    for &esperada in &duracoes_esperadas {
        let mut duracao_obtida = None;
        for _ in 0..61 {
            if let DecisaoEscudoL7::Bloquear { duracao_s, .. } =
                esc_lig.registrar_evento(EventoHttpL7 {
                    ip_cliente: Some(ip_atk),
                    autenticado: false,
                    credencial_valida: false,
                    status_http: 403,
                    protegido_fixo_ou_dinamico: false,
                    agora_s: t,
                })
            {
                duracao_obtida = Some(duracao_s);
            }
        }
        assert_eq!(duracao_obtida, Some(esperada));
        t += 120;
    }

    // Teto LRU anti-DoS mantém no máximo 3 origens em memória
    for oct in 10..20u8 {
        let _ = esc_lig.registrar_evento(EventoHttpL7 {
            ip_cliente: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, oct))),
            autenticado: false,
            credencial_valida: false,
            status_http: 404,
            protegido_fixo_ou_dinamico: false,
            agora_s: t,
        });
    }
    assert_eq!(esc_lig.total_origens_rastreadas(), 3);

    // `TC11-14` & `TC11-21`: Escudo L4 agrupa IPv6 em `/64`, respeita `C11-18.5` e gestor de banimento
    let mut l4 = AvaliadorEscudoL4::novo(ConfigEscudoL4 {
        modo: ModoEscudo::Ligado,
        novas_por_min: 5,
        max_conexoes_simultaneas: Some(10),
        max_origens_em_memoria: ESCUDO_L4_MAX_ORIGENS_PADRAO,
    })
    .unwrap();
    let prot = [CidrCanonico::parse("192.0.2.1/32").unwrap()];

    // Gestor de banimento ativo na porta -> escudo L4 desligado automaticamente
    assert!(!escudo_l4_ativo_na_porta(ModoEscudo::Ligado, true));
    assert_eq!(
        l4.avaliar_nova_conexao(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            true,
            true,
            &prot,
            &OrigensPorta::Qualquer,
            1,
            1_000,
        ),
        DecisaoEscudoL4::DesligadoOuDelegadoBanimento
    );

    // Origem protegida sempre isenta
    assert_eq!(
        l4.avaliar_nova_conexao(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            true,
            false,
            &prot,
            &OrigensPorta::Qualquer,
            1,
            1_000,
        ),
        DecisaoEscudoL4::Isento
    );

    // Múltiplos endereços distintos dentro do mesmo `/64` IPv6 disparam bloqueio `auto_l4` `/64` por `600 s`
    let mut disparou_v6 = None;
    for host in 1..=6u16 {
        let ip: IpAddr = format!("2001:db8:abcd:1::{host}").parse().unwrap();
        assert_eq!(
            normalizar_origem_escudo_l4(ip).texto_canonico(),
            "2001:db8:abcd:1::/64"
        );
        let dec = l4.avaliar_nova_conexao(
            ip,
            true,
            false,
            &prot,
            &OrigensPorta::Qualquer, // `qualquer` NÃO isenta no `C11-18.5`!
            1,
            1_000,
        );
        if let DecisaoEscudoL4::BloquearAutoL4 {
            chave, duracao_s, ..
        } = dec
        {
            disparou_v6 = Some((chave, duracao_s));
        }
    }
    let (chave_v6, dur_v6) = disparou_v6.unwrap();
    assert_eq!(chave_v6.texto_canonico(), "2001:db8:abcd:1::/64");
    assert_eq!(dur_v6, 600);

    // `TC11-21`: teto de conexões simultâneas
    assert!(matches!(
        l4.avaliar_nova_conexao(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)),
            false,
            false,
            &prot,
            &OrigensPorta::Qualquer,
            11,
            1_000,
        ),
        DecisaoEscudoL4::BloquearAutoL4 {
            motivo: "escudo_l4_conexoes_simultaneas",
            ..
        }
    ));
}

// ── 6. Contagem, cota mensal, picos, banda, limites e exposição ─────────────────────────────

#[test]
fn tc11_15_a_tc11_31_contagem_cota_picos_banda_e_exposicao() {
    // `TC11-15`: delta monotônico, troca RX<->TX de contêiner, filtro de salto e interfaces excluídas
    assert_eq!(calcular_delta_monotonico(Some(1_000), 1_500), 500);
    assert_eq!(calcular_delta_monotonico(Some(1_500), 300), 300); // reinício -> delta = atual
    assert!(!interface_entra_no_total_maquina(
        "lo",
        TipoInterfaceRede::Laco
    ));
    assert!(!interface_entra_no_total_maquina(
        "orq-ifb0",
        TipoInterfaceRede::Ifb
    ));
    assert!(interface_entra_no_total_maquina(
        "eth0",
        TipoInterfaceRede::Fisica
    ));

    let cnt = contagem_conteiner_do_par_host(9_000, 4_000, false);
    assert_eq!(cnt.bytes_entrada, Some(4_000));
    assert_eq!(cnt.bytes_saida, Some(9_000));
    let cnt_host = contagem_conteiner_do_par_host(9_000, 4_000, true);
    assert!(cnt_host.rede_host && cnt_host.bytes_entrada.is_none());

    // Salto > 1.5x link (100 Mbit/s em 10 s -> max 187.5 MB)
    assert!(matches!(
        filtrar_salto_delta(200_000_000, 10, Some(100_000)),
        ResultadoFiltroSalto::DescartadoSalto { .. }
    ));
    assert_eq!(
        filtrar_salto_delta(150_000_000, 10, Some(100_000)),
        ResultadoFiltroSalto::Aceito(150_000_000)
    );
    // Sem link declarado: teto 25 Gbit/s
    assert!(matches!(
        filtrar_salto_delta(35_000_000_000, 10, None),
        ResultadoFiltroSalto::DescartadoSalto { .. }
    ));

    // `TC11-16`: marco WAN com boot_id igual vs novo
    let marco = MarcoInterfaceWan {
        interface: "eth0".to_owned(),
        boot_id: "11111111-2222-3333-4444-555555555555".to_owned(),
        rx_bytes: 5_000,
        tx_bytes: 8_000,
        gravado_em: 1_000,
    };
    assert_eq!(
        calcular_delta_wan_com_marco(Some(&marco), &marco.boot_id, 6_200, 9_500),
        (1_200, 1_500)
    );
    assert_eq!(
        calcular_delta_wan_com_marco(
            Some(&marco),
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            700,
            900
        ),
        (700, 900)
    );

    // `TC11-17`: atribuição e isolamento estrito de membro (nunca vaza terceiro nem `outros`)
    let mut usuarios = HashMap::new();
    usuarios.insert("membro_a".to_owned(), "membro-a@exemplo.invalid".to_owned());
    assert_eq!(
        atribuir_unidade_sistema("orq-app@meu-app.service", &usuarios),
        (TipoEntidadeRede::App, "meu-app".to_owned(), true)
    );
    assert_eq!(
        atribuir_unidade_sistema("orq-motor@membro_a.service", &usuarios),
        (
            TipoEntidadeRede::Pessoa,
            "membro-a@exemplo.invalid".to_owned(),
            true
        )
    );
    let mut pubs = HashMap::new();
    pubs.insert("pub_cnt_1".to_owned(), "pub-1".to_owned());
    assert_eq!(
        atribuir_conteiner("pub_cnt_1", &pubs),
        (TipoEntidadeRede::Publicado, "pub-1".to_owned())
    );

    let mut donos = MapaDonosEntidades::default();
    donos
        .apps_por_dono
        .insert("app-a".to_owned(), "membro-a@exemplo.invalid".to_owned());
    donos
        .apps_por_dono
        .insert("app-b".to_owned(), "membro-b@exemplo.invalid".to_owned());
    let membro_a = AtorRede {
        pessoa: "membro-a@exemplo.invalid".to_owned(),
        tipo_ator: TipoAtorRede::Pessoa,
        papel: PapelContaRede::Usuario,
        escopo_acesso: EscopoAcessoRede::Completo,
        escopo_aparelho: EscopoAparelhoRede::Operacao,
        conta_ativa: true,
        dois_fatores_pendente: false,
    };
    let series = vec![
        SerieUsoRede {
            entidade_tipo: TipoEntidadeRede::App,
            entidade_ref: "app-a".to_owned(),
            inclui_laco: true,
            pontos: vec![(60, 10, 20)],
        },
        SerieUsoRede {
            entidade_tipo: TipoEntidadeRede::App,
            entidade_ref: "app-b".to_owned(),
            inclui_laco: true,
            pontos: vec![(60, 100, 200)],
        },
        SerieUsoRede {
            entidade_tipo: TipoEntidadeRede::Outros,
            entidade_ref: "outros".to_owned(),
            inclui_laco: false,
            pontos: vec![(60, 999, 999)],
        },
    ];
    let visiveis = filtrar_uso_para_ator(&membro_a, series, &donos).unwrap();
    assert_eq!(visiveis.len(), 1);
    assert_eq!(visiveis[0].entidade_ref, "app-a");

    // `TC11-18`: 2.000 entidades -> WAN + 64 + outros; validação de janela (`400 rede.janela_invalida`)
    let mut amostras = vec![AmostraBalde {
        entidade_tipo: TipoEntidadeRede::Interface,
        entidade_ref: "eth0".to_owned(),
        bytes_entrada: 50_000,
        bytes_saida: 60_000,
        inclui_laco: false,
    }];
    for i in 0..2_000u64 {
        amostras.push(AmostraBalde {
            entidade_tipo: TipoEntidadeRede::Unidade,
            entidade_ref: format!("u{i}.service"),
            bytes_entrada: i + 1,
            bytes_saida: i + 1,
            inclui_laco: true,
        });
    }
    let balde = aplicar_cardinalidade_balde(GraoUsoRede::Minuto, Some("eth0"), amostras);
    assert_eq!(balde.len(), 66); // WAN + 64 + outros
    assert_eq!(balde[0].entidade_ref, "eth0");
    assert_eq!(
        balde.last().unwrap().entidade_tipo,
        TipoEntidadeRede::Outros
    );

    assert_eq!(
        alinhar_balde_utc(1_700_000_055, GraoUsoRede::Minuto).unwrap(),
        1_700_000_040
    );
    assert!(validar_janela_consulta_uso(0, 48 * 3_600, GraoUsoRede::Minuto, 50).is_ok());
    assert_eq!(
        validar_janela_consulta_uso(0, 48 * 3_600 + 1, GraoUsoRede::Minuto, 50)
            .unwrap_err()
            .codigo,
        ERRO_JANELA_INVALIDA
    );
    assert!(!deve_manter_leitura_rapida_ao_vivo(0, Some(1_000), 1_060));
    assert!(deve_manter_leitura_rapida_ao_vivo(0, Some(1_000), 1_059));
    assert!(!deve_manter_leitura_rapida_ao_vivo(0, Some(1_000), 999)); // recuo fail-closed

    // `TC11-19`: cota mensal (`70/85/95/100%`, `projecao_7d` antes dia 20, `limitar_pesado`)
    assert_eq!(bytes_na_direcao_cota(DirecaoCota::Soma, 100, 250), 350);
    let cfg_cota = ConfigCotaMensal {
        cota_mensal_bytes: Some(10 * 1_073_741_824), // 10 GiB
        cota_direcao: DirecaoCota::Saida,
        cota_dia_inicio: 15,
        cota_fuso: "America/Sao_Paulo".to_owned(),
        cota_acao: AcaoCota::LimitarPesado,
        cota_limitar_kbit: 10_000,
        banda_ligada: true,
    };
    let ciclo = CicloCotaMensal {
        id_ciclo: "2026-12-15".to_owned(),
        inicio_em: 1_000_000,
        fim_em: 1_000_000 + 30 * 86_400,
        dia_no_ciclo: 12,
    };
    let mut ja_emitidos = BTreeSet::new();
    let r1 = avaliar_cota_mensal(
        &cfg_cota,
        &ciclo,
        1_000_000 + 12 * 86_400,
        10 * 1_073_741_824, // 100%
        5 * 1_073_741_824,
        7 * 86_400,
        &ja_emitidos,
    )
    .unwrap()
    .unwrap();
    assert_eq!(r1.novos_avisos.len(), 5); // 70, 85, 95, 100 e projecao_7d
    assert_eq!(
        r1.novos_avisos[0].severidade,
        SeveridadeAvisoRede::Informativo
    );
    assert_eq!(
        r1.acao_aplicada,
        AcaoAplicadaCota::LimitarClassePesado { teto_kbit: 10_000 }
    );
    for a in &r1.novos_avisos {
        ja_emitidos.insert(a.chave_dedup.clone());
    }
    let r2 = avaliar_cota_mensal(
        &cfg_cota,
        &ciclo,
        1_000_000 + 12 * 86_400 + 60,
        10 * 1_073_741_824,
        5 * 1_073_741_824,
        7 * 86_400,
        &ja_emitidos,
    )
    .unwrap()
    .unwrap();
    assert!(r2.novos_avisos.is_empty()); // deduplicado!

    // `TC11-20`: pico > max(3*mediana, piso) com top 5 e throttle 1/h
    let cresc: Vec<CrescimentoEntidade> = (1..=8)
        .map(|i| CrescimentoEntidade {
            entidade_tipo: TipoEntidadeRede::App,
            entidade_ref: format!("app-{i}"),
            crescimento_kbit: i * 1_000,
        })
        .collect();
    let pico = avaliar_pico_wan(
        100_000,
        &[10_000, 12_000, 15_000, 20_000, 22_000, 25_000, 30_000], // mediana = 20_000 -> 3x = 60_000
        50_000,
        &cresc,
        None,
        10_000,
    )
    .unwrap();
    assert_eq!(pico.limiar_kbit, 60_000);
    assert_eq!(pico.top_entidades.len(), 5);
    assert_eq!(pico.top_entidades[0].entidade_ref, "app-8");
    // Mesmo na mesma hora ou recuo de relógio => throttled
    assert!(avaliar_pico_wan(100_000, &[20_000], 50_000, &cresc, Some(10_000), 11_000).is_none());
    assert!(avaliar_pico_wan(100_000, &[20_000], 50_000, &cresc, Some(10_000), 9_000).is_none());

    // `TC11-25`: banda, semente 20%, invariante aritmética `link * garantia >= 200.000`
    let semente = classes_banda_semente();
    assert!(
        validar_config_banda_e_classes(true, "eth0", Some(10_000), Some(10_000), &semente).is_ok()
    );
    // `interface_wan = ""` recusado
    assert!(
        validar_config_banda_e_classes(true, "", Some(10_000), Some(10_000), &semente).is_err()
    );
    // `interativo = 15%` em `10 Mbit/s` => `150.000 < 200.000` => `409 rede.interativo_abaixo_do_piso`
    let mut reduzida = semente;
    reduzida[0].garantia_pct = 15;
    assert_eq!(
        validar_config_banda_e_classes(true, "eth0", Some(10_000), Some(10_000), &reduzida)
            .unwrap_err()
            .codigo,
        ERRO_INTERATIVO_ABAIXO_DO_PISO
    );
    // Soma > 100% => `rede.garantias_acima_de_100`
    let mut soma_alta = semente;
    soma_alta[1].garantia_pct = 40;
    assert_eq!(
        validar_config_banda_e_classes(false, "eth0", None, None, &soma_alta)
            .unwrap_err()
            .codigo,
        ERRO_GARANTIAS_ACIMA_DE_100
    );

    // `TC11-28`: `rede_limites` (65º item, `item_interativo`, prioridade `item > unidade > tipo > outros`)
    let ctx_int = ContextoAlvosInterativos {
        porta_emergencia: 22,
        unidade_tunel_borda: Some("cloudflared.service".to_owned()),
        unidade_servico: "orq-servico.service".to_owned(),
        unidades_nos: vec!["orq-no.service".to_owned()],
        portas_nos: vec![9443],
    };
    let item_ok = EntradaLimiteItem {
        alvo_tipo: AlvoLimiteTipo::App,
        alvo_ref: "app-pesado".to_owned(),
        classe: ClasseBanda::Pesado,
        teto_saida_kbit: Some(2_000),
        teto_entrada_kbit: Some(2_000),
        cota_mensal_bytes: None,
        cota_acao: AcaoCotaItem::Avisar,
        cota_limitar_kbit: None,
    };
    assert!(validar_limite_item(&item_ok, 0, true, &ctx_int).is_ok());
    assert_eq!(
        validar_limite_item(&item_ok, 64, true, &ctx_int)
            .unwrap_err()
            .codigo,
        ERRO_LIMITES_MAXIMO
    );
    for invalido in [
        EntradaLimiteItem {
            classe: ClasseBanda::Interativo,
            ..item_ok.clone()
        },
        EntradaLimiteItem {
            alvo_tipo: AlvoLimiteTipo::PortaLocal,
            alvo_ref: "tcp:22".to_owned(),
            ..item_ok.clone()
        },
        EntradaLimiteItem {
            alvo_tipo: AlvoLimiteTipo::Unidade,
            alvo_ref: "cloudflared.service".to_owned(),
            ..item_ok.clone()
        },
        EntradaLimiteItem {
            alvo_tipo: AlvoLimiteTipo::Unidade,
            alvo_ref: "orq-servico.service".to_owned(),
            ..item_ok.clone()
        },
        EntradaLimiteItem {
            alvo_tipo: AlvoLimiteTipo::Unidade,
            alvo_ref: "orq-no.service".to_owned(),
            ..item_ok.clone()
        },
    ] {
        assert_eq!(
            validar_limite_item(&invalido, 0, true, &ctx_int)
                .unwrap_err()
                .codigo,
            ERRO_ITEM_INTERATIVO
        );
    }

    let mut lim_map = BTreeMap::new();
    lim_map.insert(
        (AlvoLimiteTipo::App, "app-x".to_owned()),
        ClasseBanda::Pesado,
    );
    let mut uni_map = BTreeMap::new();
    uni_map.insert("orq-app@app-x.service".to_owned(), ClasseBanda::Servicos);
    let mut tipo_map = BTreeMap::new();
    tipo_map.insert(TipoEntidadeRede::App, ClasseBanda::Agentes);

    let c1 = classificar_trafego_saida(
        &FluxoSaidaCandidato {
            alvo_item: Some((AlvoLimiteTipo::App, "app-x".to_owned())),
            unidade: Some("orq-app@app-x.service".to_owned()),
            tipo_entidade: Some(TipoEntidadeRede::App),
            eh_interativo_nativo: false,
        },
        &lim_map,
        &uni_map,
        &tipo_map,
    );
    assert_eq!(c1.classe, ClasseBanda::Pesado);
    assert_eq!(c1.origem, OrigemClassificacaoBanda::Item);

    // `TC11-29` & `TC11-30`: exposição de contêiner + fechamento `antes_do_nat` + rate limit fail-closed
    let soq_cnt = SoqueteExposicaoObservado {
        proto: ProtocoloPorta::Tcp,
        endereco_escuta: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        porta: 8080,
        dono: "meu-cnt".to_owned(),
        publicado_por_conteiner: true,
        udp_cliente_sem_porta_fixa: false,
    };
    assert_eq!(
        classificar_soquete_exposicao(&soq_cnt, true, false),
        SituacaoExposicao::ExpostoPorConteiner
    );
    assert_eq!(
        classificar_soquete_exposicao(&soq_cnt, true, true),
        SituacaoExposicao::Filtrado
    );
    let soq_udp_cli = SoqueteExposicaoObservado {
        proto: ProtocoloPorta::Udp,
        endereco_escuta: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        porta: 51820,
        dono: "tunel".to_owned(),
        publicado_por_conteiner: false,
        udp_cliente_sem_porta_fixa: true,
    };
    assert_eq!(
        classificar_soquete_exposicao(&soq_udp_cli, false, false),
        SituacaoExposicao::Filtrado
    );
    assert_eq!(
        classificar_soquete_exposicao(
            &SoqueteExposicaoObservado {
                endereco_escuta: IpAddr::V4(Ipv4Addr::LOCALHOST),
                ..soq_cnt.clone()
            },
            false,
            false
        ),
        SituacaoExposicao::SoLaco
    );
    let fechar_cnt = validar_fechamento_exposicao_conteiner(
        ProtocoloPorta::Tcp,
        8080,
        None,
        vec!["203.0.113.0/24".to_owned()],
        ModoGestaoFirewall::Ufw,
        22,
        Some("fechar cnt".to_owned()),
    )
    .unwrap();
    assert_eq!(fechar_cnt.gancho, GanchoPorta::AntesDoNat);

    let diff = calcular_diff_exposicao(
        &[ItemExposicao {
            item_chave: "tcp:443:nginx".to_owned(),
            situacao: SituacaoExposicao::Exposto,
        }],
        &[
            ItemExposicao {
                item_chave: "tcp:443:nginx".to_owned(),
                situacao: SituacaoExposicao::Exposto,
            },
            ItemExposicao {
                item_chave: "tcp:8080:meu-cnt".to_owned(),
                situacao: SituacaoExposicao::ExpostoPorConteiner,
            },
        ],
    );
    assert_eq!(diff.itens_novos_expostos.len(), 1);
    assert_eq!(
        diff.chaves_dedup_avisos,
        vec!["rede.exposicao:tcp:8080:meu-cnt"]
    );

    let mut rl_exp = ControladorTaxaExposicao::default();
    assert!(rl_exp.tentar_verificar(1_000).is_ok());
    let e_rl = rl_exp.tentar_verificar(1_020).unwrap_err();
    assert_eq!(e_rl.status, 429);
    assert_eq!(e_rl.detalhes.unwrap()["retry_after_s"], 40);
    // Sob recuo de relógio: fail-closed com `retry_after_s <= 60`!
    let e_recuo = rl_exp.tentar_verificar(500).unwrap_err();
    assert_eq!(e_recuo.status, 429);
    assert_eq!(e_recuo.detalhes.unwrap()["retry_after_s"], 60);
    assert!(rl_exp.tentar_verificar(1_060).is_ok());

    // `TC11-31`: `no.estado.rede` (<= 16 interfaces) e `conexoes` (/24, /48, 2.000 linhas)
    let est_no = EstadoRedeNo {
        interfaces: vec![InterfaceEstadoNo {
            nome: "eth0".to_owned(),
            bytes_recebidos: 100,
            bytes_enviados: 200,
            rota_padrao: true,
        }],
        lido_em: 1_000,
    };
    let ents_no = validar_estado_rede_no("no-win-01", &est_no).unwrap();
    assert_eq!(ents_no[0].entidade_ref, "no:no-win-01:eth0");
    let dezessete = EstadoRedeNo {
        interfaces: (0..17)
            .map(|i| InterfaceEstadoNo {
                nome: format!("eth{i}"),
                bytes_recebidos: 0,
                bytes_enviados: 0,
                rota_padrao: false,
            })
            .collect(),
        lido_em: 1_000,
    };
    assert!(validar_estado_rede_no("no-win-01", &dezessete).is_err());

    let conexoes_brutas: Vec<ConexaoBruta> = (0..2_005usize)
        .map(|i| ConexaoBruta {
            proto: ProtocoloPorta::Tcp,
            porta_local: 443,
            endereco_remoto: if i.is_multiple_of(2) {
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, (i % 250) as u8))
            } else {
                "2001:db8:abcd:1234::5".parse().unwrap()
            },
            estado: "ESTABLISHED".to_owned(),
            dono: "orq-servico.service".to_owned(),
        })
        .collect();
    let masc = formatar_conexoes_publicas(&conexoes_brutas, false);
    assert!(masc.truncado);
    assert!(!masc.registrar_auditoria_completo);
    assert_eq!(masc.conexoes.len(), 2_000);
    assert_eq!(masc.conexoes[0].endereco_remoto, "203.0.113.0/24");
    assert_eq!(masc.conexoes[1].endereco_remoto, "2001:db8:abcd::/48");
    let comp = formatar_conexoes_publicas(&conexoes_brutas[..1], true);
    assert!(comp.registrar_auditoria_completo);
    assert_eq!(comp.conexoes[0].endereco_remoto, "203.0.113.0");
}

// ── 7. Auditoria 100% snake_case de contratos serializáveis ─────────────────────────────────

#[test]
fn c11_contratos_json_100_por_cento_snake_case() {
    let erro = ErroC11::conflito(ERRO_INTERATIVO_ABAIXO_DO_PISO, "piso").com_regra("C11-31");
    validar_chaves_snake_case(&serde_json::to_value(&erro).unwrap(), "erro");

    let mut doc = doc_politica_base();
    doc.classes_banda = Some(vec![ClasseBandaDocumento {
        classe: "interativo".to_owned(),
        garantia_pct: 20,
        teto_pct: 100,
        prioridade: 0,
    }]);
    doc.limites_banda.push(LimiteBandaDocumento {
        alvo_tipo: "app".to_owned(),
        alvo_ref: "app-1".to_owned(),
        classe: "pesado".to_owned(),
        teto_saida_kbit: Some(2_000),
        teto_entrada_kbit: Some(2_000),
    });
    validar_chaves_snake_case(&serde_json::to_value(&doc).unwrap(), "doc_politica");

    let classes = classes_banda_semente();
    validar_chaves_snake_case(&serde_json::to_value(classes).unwrap(), "classes");

    let item = EntradaLimiteItem {
        alvo_tipo: AlvoLimiteTipo::App,
        alvo_ref: "app-1".to_owned(),
        classe: ClasseBanda::Servicos,
        teto_saida_kbit: Some(5_000),
        teto_entrada_kbit: Some(5_000),
        cota_mensal_bytes: Some(200_000_000),
        cota_acao: AcaoCotaItem::Limitar,
        cota_limitar_kbit: Some(1_000),
    };
    validar_chaves_snake_case(&serde_json::to_value(&item).unwrap(), "limite_item");

    let bloco = EntradaNovoBloqueio {
        cidr: "203.0.113.5/32".to_owned(),
        camada: CamadaBloqueio::Ambas,
        origem: OrigemBloqueio::Manual,
        motivo: "abuso".to_owned(),
        expira_em: Some(2_000),
        confirmar_derrubar: false,
        alteracao_id: None,
    };
    validar_chaves_snake_case(&serde_json::to_value(&bloco).unwrap(), "novo_bloqueio");

    let cfg_cota = ConfigCotaMensal {
        cota_mensal_bytes: Some(2_000_000_000),
        cota_direcao: DirecaoCota::Soma,
        cota_dia_inicio: 1,
        cota_fuso: "UTC".to_owned(),
        cota_acao: AcaoCota::Avisar,
        cota_limitar_kbit: 10_000,
        banda_ligada: false,
    };
    validar_chaves_snake_case(&serde_json::to_value(&cfg_cota).unwrap(), "config_cota");

    let cfg_cls = ConfigClasseBanda {
        classe: ClasseBanda::Interativo,
        garantia_pct: 20,
        teto_pct: 100,
        prioridade: 0,
    };
    validar_chaves_snake_case(&serde_json::to_value(cfg_cls).unwrap(), "config_classe");

    let pedido_confirmar = PedidoRedeConfirmar {
        alteracao_id: "alt_1234567890abcdef".to_owned(),
        acao: AcaoConfirmarAjudante::Confirmar,
        origem: Some("203.0.113.5".to_owned()),
    };
    validar_chaves_snake_case(
        &serde_json::to_value(&pedido_confirmar).unwrap(),
        "pedido_confirmar",
    );
}

// ── 8. Regressões R2 — Auditoria adversarial (achados #1..#8 + poda de trie) ──────────

#[test]
fn r2_achado_1_escopo_aparelho_leitura_bloqueado_em_todas_mutacoes() {
    let mut admin_leitura = ator_admin();
    admin_leitura.escopo_aparelho = EscopoAparelhoRede::Leitura;
    let ctx_leitura = ContextoCadeiaC804 {
        tem_parametros_proibidos: false,
        fronteira_nativa_ok: true,
        autenticado: true,
        origin_e_fetch_metadata_ok: true,
        ator: Some(&admin_leitura),
    };

    // Leituras continuam permitidas para aparelho com escopo `leitura`
    for op in [
        OperacaoHttpRede::LerEstadoUsoAoVivo,
        OperacaoHttpRede::LerConexoesExposicao,
        OperacaoHttpRede::LerConfigAdmin,
    ] {
        assert_eq!(
            autorizar_operacao_http(&ctx_leitura, op, None, None, 1_000).unwrap(),
            VisibilidadeLeituraRede::Tudo
        );
    }

    // Mutações sem N3 e confirmar/cancelar alteração DEVEM falhar com 403 `rede.aparelho_somente_leitura`
    for op in [
        OperacaoHttpRede::MutarAdminSemNivel3,
        OperacaoHttpRede::ConfirmarOuCancelarAlteracao,
    ] {
        let err = autorizar_operacao_http(&ctx_leitura, op, None, None, 1_000).unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.codigo, ERRO_APARELHO_SOMENTE_LEITURA);
    }

    // Mutação com N3 também falha com 403 mesmo com prova N3 válida
    let hash_acao = sha256_hex(b"abrir:tcp:8443");
    let prova_n3 = ProvaNivel3Rede {
        desafio_id: "des_1234567890123456".to_owned(),
        pessoa: admin_leitura.pessoa.clone(),
        hash_acao: hash_acao.clone(),
        tela_segura_cm43: true,
        emitido_em: 1_000,
        expira_em: 1_120,
        consumido: false,
        via_notificacao_ou_offline: false,
        via_ditado: false,
    };
    let err_n3 = autorizar_operacao_http(
        &ctx_leitura,
        OperacaoHttpRede::MutarAdminComNivel3,
        Some(&prova_n3),
        Some(&hash_acao),
        1_050,
    )
    .unwrap_err();
    assert_eq!(err_n3.status, 403);
    assert_eq!(err_n3.codigo, ERRO_REQUER_NIVEL3);

    // Aparelho `operacao` e `admin` podem executar mutações sem N3 e confirmar/cancelar
    for escopo in [EscopoAparelhoRede::Operacao, EscopoAparelhoRede::Admin] {
        let mut ator = ator_admin();
        ator.escopo_aparelho = escopo;
        let ctx = ContextoCadeiaC804 {
            tem_parametros_proibidos: false,
            fronteira_nativa_ok: true,
            autenticado: true,
            origin_e_fetch_metadata_ok: true,
            ator: Some(&ator),
        };
        assert!(
            autorizar_operacao_http(
                &ctx,
                OperacaoHttpRede::MutarAdminSemNivel3,
                None,
                None,
                1_000
            )
            .is_ok()
        );
        assert!(
            autorizar_operacao_http(
                &ctx,
                OperacaoHttpRede::ConfirmarOuCancelarAlteracao,
                None,
                None,
                1_000
            )
            .is_ok()
        );
    }
}

#[test]
fn r2_achados_2_e_3_nft_lo_protegidos_fechar_negacao_observar_timeout_e_destroy() {
    let mut doc = doc_politica_base();
    doc.gestao_firewall = ModoGestaoFirewall::Ufw;
    doc.emergencia_origens = vec!["203.0.113.0/24".to_owned()];
    doc.escudo_l4_modo = ModoEscudoDocumento::Observar;
    doc.portas = vec![
        RegraPortaDocumento {
            id: "abrir_https_01".to_owned(),
            acao: AcaoPorta::Abrir,
            gancho: GanchoPorta::Entrada,
            proto: ProtocoloPorta::Tcp,
            porta_inicio: 443,
            porta_fim: 443,
            origens: vec!["qualquer".to_owned()],
            comentario: "https".to_owned(),
        },
        RegraPortaDocumento {
            id: "fechar_ent_01".to_owned(),
            acao: AcaoPorta::Fechar,
            gancho: GanchoPorta::Entrada,
            proto: ProtocoloPorta::Tcp,
            porta_inicio: 8081,
            porta_fim: 8081,
            origens: vec!["203.0.113.0/24".to_owned()],
            comentario: "interno_v4".to_owned(),
        },
        RegraPortaDocumento {
            id: "fechar_cnt_01".to_owned(),
            acao: AcaoPorta::Fechar,
            gancho: GanchoPorta::AntesDoNat,
            proto: ProtocoloPorta::Tcp,
            porta_inicio: 8080,
            porta_fim: 8080,
            origens: vec!["2001:db8:1::/48".to_owned()],
            comentario: "conteiner_v6".to_owned(),
        },
    ];

    let tx = compilar_politica_nft_json(&ParametrosCompilacaoPolitica {
        documento: &doc,
        protegidos_ajudante: &[CidrCanonico::parse("192.0.2.1/32").unwrap()],
        manter_porta_emergencia_anterior: false,
        prova_ativa: None,
        agora_s: 1_000,
    })
    .unwrap();

    let valor = serde_json::to_value(&tx).unwrap();
    let cmds = valor["nftables"].as_array().unwrap();

    // (2a) `iifname == "lo" accept` presente na cadeia `entrada` mesmo no modo `ufw`
    let regra_laco = cmds
        .iter()
        .find(|c| c.pointer("/add/rule/comment").and_then(Value::as_str) == Some("orq:laco"))
        .expect("regra orq:laco obrigatória em modo Ufw");
    assert_eq!(regra_laco["add"]["rule"]["chain"], "entrada");
    let expr_laco = regra_laco["add"]["rule"]["expr"].as_array().unwrap();
    assert_eq!(expr_laco[0]["match"]["op"], "==");
    assert_eq!(expr_laco[0]["match"]["left"]["meta"]["key"], "iifname");
    assert_eq!(expr_laco[0]["match"]["right"], "lo");
    assert!(expr_laco[1].get("accept").is_some());

    // (2b) Nenhum `accept` amplo em `pre_roteamento` (protegidos nunca furam `fechar/antes_do_nat`)
    for c in cmds {
        if c.pointer("/add/rule/chain").and_then(Value::as_str) == Some("pre_roteamento") {
            let exprs = c["add"]["rule"]["expr"].as_array().unwrap();
            assert!(
                !exprs.iter().any(|e| e.get("accept").is_some()),
                "pre_roteamento não deve emitir accept: {c}"
            );
        }
    }

    // (2b) Todas as regras de bloqueio e escudo L4 isentam `@protegidos_v4`/`@protegidos_v6` via `!=`
    let mut viu_escudo_443_v4 = false;
    let mut viu_escudo_443_v6 = false;
    for c in cmds {
        let Some(comment) = c.pointer("/add/rule/comment").and_then(Value::as_str) else {
            continue;
        };
        let exprs = c["add"]["rule"]["expr"].as_array().unwrap();
        let texto_expr = serde_json::to_string(exprs).unwrap();
        if comment.starts_with("orq:drop_bloqueio_") {
            let esperado_prot = if comment.ends_with("_v6") {
                "@protegidos_v6"
            } else {
                "@protegidos_v4"
            };
            assert!(
                exprs.iter().any(|e| {
                    e.pointer("/match/op").and_then(Value::as_str) == Some("!=")
                        && e.pointer("/match/right").and_then(Value::as_str) == Some(esperado_prot)
                }),
                "regra {comment} deve isentar {esperado_prot}: {texto_expr}"
            );
            assert!(
                exprs.iter().any(|e| {
                    e.pointer("/match/left/meta/key").and_then(Value::as_str) == Some("iifname")
                }),
                "regra {comment} deve restringir iifname (!= lo ou wan): {texto_expr}"
            );
        }
        if comment == "orq:escudo_l4_v4" || comment == "orq:escudo_l4_v6" {
            let esperado_prot = if comment.ends_with("_v6") {
                "@protegidos_v6"
            } else {
                "@protegidos_v4"
            };
            assert!(
                exprs.iter().any(|e| {
                    e.pointer("/match/op").and_then(Value::as_str) == Some("!=")
                        && e.pointer("/match/right").and_then(Value::as_str) == Some(esperado_prot)
                }),
                "escudo {comment} deve isentar {esperado_prot}"
            );
            // (3b) Chave do `meter` DEVE gravar timeout explícito
            let meter = exprs.iter().find(|e| e.get("meter").is_some()).unwrap();
            assert_eq!(
                meter["meter"]["key"]["elem"]["timeout"],
                ESCUDO_METER_TIMEOUT_S
            );
            if texto_expr.contains("443") {
                if comment.ends_with("_v4") {
                    viu_escudo_443_v4 = true;
                } else {
                    viu_escudo_443_v6 = true;
                }
            }
        }
        // (2c) Regras `fechar` com origens permitidas usam negação `!=` + `drop`, ZERO `accept`
        if comment == "orq:fechar_ent_01" || comment == "orq:fechar_cnt_01" {
            assert!(
                !exprs.iter().any(|e| e.get("accept").is_some()),
                "regra fechar {comment} não pode emitir accept: {texto_expr}"
            );
            assert!(
                exprs.iter().any(|e| e.get("drop").is_some()),
                "regra fechar {comment} deve terminar em drop: {texto_expr}"
            );
            assert!(
                exprs.iter().any(|e| {
                    e.pointer("/match/left/meta/key").and_then(Value::as_str) == Some("iifname")
                }),
                "regra fechar {comment} deve guardar iifname"
            );
        }
    }
    assert!(viu_escudo_443_v4 && viu_escudo_443_v6);

    // (2c) Em `fechar_ent_01` (só IPv4 permitido), bloqueia IPv4 `!= { ... }` E todo IPv6 (`nfproto == ipv6`)
    let regras_fechar_ent: Vec<&Value> = cmds
        .iter()
        .filter(|c| {
            c.pointer("/add/rule/comment").and_then(Value::as_str) == Some("orq:fechar_ent_01")
        })
        .collect();
    assert_eq!(regras_fechar_ent.len(), 2);
    assert!(
        regras_fechar_ent
            .iter()
            .any(|r| { serde_json::to_string(r).unwrap().contains(r#""op":"!=""#) })
    );
    assert!(regras_fechar_ent.iter().any(|r| {
        serde_json::to_string(r)
            .unwrap()
            .contains(r#""right":"ipv6""#)
    }));

    // (2c) Em `NftProprio`, `fechar` na porta 8081 com origens permitidas NÃO cria nenhum `accept` para 8081
    let mut doc_nft_proprio = doc.clone();
    doc_nft_proprio.gestao_firewall = ModoGestaoFirewall::NftProprio;
    let tx_prop = compilar_politica_nft_json(&ParametrosCompilacaoPolitica {
        documento: &doc_nft_proprio,
        protegidos_ajudante: &[CidrCanonico::parse("192.0.2.1/32").unwrap()],
        manter_porta_emergencia_anterior: false,
        prova_ativa: None,
        agora_s: 1_000,
    })
    .unwrap();
    let val_prop = serde_json::to_value(&tx_prop).unwrap();
    for c in val_prop["nftables"].as_array().unwrap() {
        if let Some(exprs) = c.pointer("/add/rule/expr").and_then(Value::as_array) {
            let s = serde_json::to_string(exprs).unwrap();
            if s.contains("8081") {
                assert!(
                    !exprs.iter().any(|e| e.get("accept").is_some()),
                    "Fechar na porta 8081 não pode emitir accept em NftProprio: {s}"
                );
            }
        }
    }

    // (3a) Contadores nomeados declarados ANTES das regras que os referenciam em modo `Observar`
    for nome_cnt in [
        CONTADOR_ESCUDO_L4_OBSERVAR_V4,
        CONTADOR_ESCUDO_L4_OBSERVAR_V6,
    ] {
        let pos_decl = cmds
            .iter()
            .position(|c| {
                c.pointer("/add/counter/name").and_then(Value::as_str) == Some(nome_cnt)
                    && c.pointer("/add/counter/family").and_then(Value::as_str) == Some("inet")
                    && c.pointer("/add/counter/table").and_then(Value::as_str) == Some("orq_rede")
            })
            .expect("declaração add.counter obrigatória em Observar");
        let pos_uso = cmds
            .iter()
            .position(|c| {
                c.pointer("/add/rule/expr")
                    .and_then(Value::as_array)
                    .is_some_and(|exprs| {
                        exprs
                            .iter()
                            .any(|e| e.get("counter").and_then(Value::as_str) == Some(nome_cnt))
                    })
            })
            .expect("regra usando contador nomeado obrigatória em Observar");
        assert!(pos_decl < pos_uso);
    }

    // (3b) Conjuntos `escudo_meter_v4` e `escudo_meter_v6` declaram `timeout`
    for nome_meter in [CONJUNTO_ESCUDO_METER_V4, CONJUNTO_ESCUDO_METER_V6] {
        let set_decl = cmds
            .iter()
            .find(|c| c.pointer("/add/set/name").and_then(Value::as_str) == Some(nome_meter))
            .expect("declaração add.set escudo_meter_* obrigatória");
        assert_eq!(set_decl["add"]["set"]["timeout"], ESCUDO_METER_TIMEOUT_S);
    }

    // (3c) `compilar_bloqueio_delta_nft_json` usa `destroy` e nunca `delete`
    let tx_delta = compilar_bloqueio_delta_nft_json(
        &[(CidrCanonico::parse("203.0.113.55/32").unwrap(), Some(3_600))],
        &[
            CidrCanonico::parse("203.0.113.66/32").unwrap(),
            CidrCanonico::parse("2001:db8:abcd:1::/64").unwrap(),
        ],
    );
    let delta_str = serde_json::to_string(&tx_delta).unwrap();
    assert!(delta_str.contains(r#""destroy":{"element""#));
    assert!(!delta_str.contains(r#""delete""#));
}

#[test]
fn r2_achado_4_fronteira_soberana_ajudante() {
    let ctx = ctx_ajudante_base();

    // (4a) `limites_banda`: rejeita maiúsculas, injeção em `alvo_ref`, classe inválida e porta interativa
    for (alvo_tipo, alvo_ref, classe, codigo_esp) in [
        ("PORTA_LOCAL", "tcp:8080", "pesado", ERRO_ENTRADA_INVALIDA),
        ("app", "meu-app", "INTERATIVO", ERRO_ITEM_INTERATIVO),
        ("app", "meu-app", "SERVICOS", ERRO_ENTRADA_INVALIDA),
        (
            "porta_local",
            "TCP:22; rm -rf /",
            "pesado",
            ERRO_ENTRADA_INVALIDA,
        ),
        ("porta_local", "TCP:8080", "pesado", ERRO_ENTRADA_INVALIDA),
        ("porta_local", "tcp:22", "pesado", ERRO_ITEM_INTERATIVO),
        (
            "unidade",
            "bad;unit.service",
            "pesado",
            ERRO_ENTRADA_INVALIDA,
        ),
        (
            "unidade",
            "orq-servico.service",
            "pesado",
            ERRO_ITEM_INTERATIVO,
        ),
    ] {
        let mut doc = doc_politica_base();
        doc.limites_banda.push(LimiteBandaDocumento {
            alvo_tipo: alvo_tipo.to_owned(),
            alvo_ref: alvo_ref.to_owned(),
            classe: classe.to_owned(),
            teto_saida_kbit: Some(2_000),
            teto_entrada_kbit: None,
        });
        let err = validar_documento_politica_ajudante(&doc, &ctx, 1_000).unwrap_err();
        assert_eq!(
            err.codigo, codigo_esp,
            "falha inesperada para ({alvo_tipo}, {alvo_ref}, {classe})"
        );
    }

    // Limites válidos passam
    let mut doc_lim_ok = doc_politica_base();
    doc_lim_ok.limites_banda.push(LimiteBandaDocumento {
        alvo_tipo: "porta_local".to_owned(),
        alvo_ref: "tcp:8080".to_owned(),
        classe: "pesado".to_owned(),
        teto_saida_kbit: Some(2_000),
        teto_entrada_kbit: Some(2_000),
    });
    doc_lim_ok.limites_banda.push(LimiteBandaDocumento {
        alvo_tipo: "unidade".to_owned(),
        alvo_ref: "meu-app.service".to_owned(),
        classe: "servicos".to_owned(),
        teto_saida_kbit: Some(5_000),
        teto_entrada_kbit: None,
    });
    assert!(validar_documento_politica_ajudante(&doc_lim_ok, &ctx, 1_000).is_ok());

    // (4b) `banda_ligada == true` exige `classes_banda.is_some()` (nunca assume 20% implícito)
    let mut doc_banda_sem_classes = doc_politica_base();
    doc_banda_sem_classes.banda_ligada = true;
    doc_banda_sem_classes.link_subida_kbit = Some(100_000);
    doc_banda_sem_classes.link_descida_kbit = Some(100_000);
    doc_banda_sem_classes.classes_banda = None;
    assert_eq!(
        validar_documento_politica_ajudante(&doc_banda_sem_classes, &ctx, 1_000)
            .unwrap_err()
            .codigo,
        ERRO_ENTRADA_INVALIDA
    );
    doc_banda_sem_classes.classes_banda = Some(
        classes_banda_semente()
            .into_iter()
            .map(|c| ClasseBandaDocumento {
                classe: match c.classe {
                    ClasseBanda::Interativo => "interativo",
                    ClasseBanda::Servicos => "servicos",
                    ClasseBanda::Agentes => "agentes",
                    ClasseBanda::Outros => "outros",
                    ClasseBanda::Pesado => "pesado",
                }
                .to_owned(),
                garantia_pct: c.garantia_pct,
                teto_pct: c.teto_pct,
                prioridade: c.prioridade,
            })
            .collect(),
    );
    assert!(validar_documento_politica_ajudante(&doc_banda_sem_classes, &ctx, 1_000).is_ok());

    // (4c) `doc.portas[i].id` validado via `comentario_ufw_para_id` (recusa injeção com `;` / `\n`)
    let mut doc_id_ruim = doc_politica_base();
    doc_id_ruim.portas.push(RegraPortaDocumento {
        id: "x; id\n".to_owned(),
        acao: AcaoPorta::Abrir,
        gancho: GanchoPorta::Entrada,
        proto: ProtocoloPorta::Tcp,
        porta_inicio: 443,
        porta_fim: 443,
        origens: vec!["qualquer".to_owned()],
        comentario: "https".to_owned(),
    });
    assert_eq!(
        validar_documento_politica_ajudante(&doc_id_ruim, &ctx, 1_000)
            .unwrap_err()
            .codigo,
        ERRO_ENTRADA_INVALIDA
    );

    // (4d) `bloqueios_amplos` parseia e exige `eh_bloqueio_amplo` ANTES de pular expirados
    for cidr_ruim in ["nao_e_cidr", "203.0.113.0/24", "2001:db8:1::/48"] {
        let mut doc_amp = doc_politica_base();
        doc_amp.bloqueios_amplos.push(BloqueioAmploDocumento {
            cidr: cidr_ruim.to_owned(),
            camada: CamadaBloqueioPolitica::L4,
            expira_em: Some(1), // já expirado em agora_s = 1_000, mas ainda deve falhar!
        });
        assert_eq!(
            validar_documento_politica_ajudante(&doc_amp, &ctx, 1_000)
                .unwrap_err()
                .codigo,
            ERRO_ORIGEM_INVALIDA,
            "cidr expirado inválido/específico {cidr_ruim} deve ser recusado"
        );
    }
    let mut doc_amp_exp_ok = doc_politica_base();
    doc_amp_exp_ok
        .bloqueios_amplos
        .push(BloqueioAmploDocumento {
            cidr: "198.51.100.0/22".to_owned(),
            camada: CamadaBloqueioPolitica::L4,
            expira_em: Some(1),
        });
    assert!(validar_documento_politica_ajudante(&doc_amp_exp_ok, &ctx, 1_000).is_ok());

    // (4e) `doc.ufw_base.is_some()` força `exige_duas_fases = true` e `exige_prova_ssh = true`
    // mesmo quando `ctx.diferenca.usa_ufw_base == false`
    let mut ctx_sem_flag = ctx.clone();
    ctx_sem_flag.gestor_detectado = GestorFirewallDetectado::Nenhum;
    ctx_sem_flag.diferenca = DiferencaPolitica::default();
    let mut doc_ufw_base = doc_politica_base();
    doc_ufw_base.motivo = MotivoPolitica::ReceitaFirewall;
    doc_ufw_base.ufw_base = Some(UfwBaseSpec {
        habilitar_ufw: true,
        politica_entrada: PoliticaPadraoUfw::Negar,
        politica_saida: PoliticaPadraoUfw::Liberar,
        politica_roteamento: PoliticaPadraoUfw::Negar,
        porta_emergencia: 22,
        emergencia_origens: vec!["qualquer".to_owned()],
        portas_manter: Vec::new(),
    });
    doc_ufw_base.prazo_reversao_s = None;
    assert_eq!(
        validar_documento_politica_ajudante(&doc_ufw_base, &ctx_sem_flag, 1_000)
            .unwrap_err()
            .codigo,
        ERRO_EXIGE_DUAS_FASES
    );
    doc_ufw_base.prazo_reversao_s = Some(90);
    let exig = validar_documento_politica_ajudante(&doc_ufw_base, &ctx_sem_flag, 1_000).unwrap();
    assert!(exig.exige_duas_fases && exig.exige_prova_ssh);
}

///  (DeepSeek 1214 #6): com `emergencia_origens` restrita, `portas_manter` e `rede_portas`
/// não reabrem a porta de emergência para `qualquer` nem para origem fora dela.
#[test]
fn deepseek6_abertura_da_porta_de_emergencia_fica_dentro_de_emergencia_origens() {
    let mut ctx = ctx_ajudante_base();
    ctx.portas_emergencia_descobertas = vec![2222];

    // `rede_portas` (portas do documento), gestão ufw.
    let mut doc = doc_politica_base();
    doc.porta_emergencia = 2222;
    doc.emergencia_origens = vec!["10.0.0.0/8".to_owned()];
    let abrir = |origens: &[&str]| RegraPortaDocumento {
        id: "abrir_ssh_alt_01".to_owned(),
        acao: AcaoPorta::Abrir,
        gancho: GanchoPorta::Entrada,
        proto: ProtocoloPorta::Tcp,
        porta_inicio: 2220,
        porta_fim: 2230,
        origens: origens.iter().map(|o| (*o).to_owned()).collect(),
        comentario: "ssh alternativo".to_owned(),
    };
    for ruim in [
        &["qualquer"][..],
        &["192.0.2.0/24"],
        &["10.1.0.0/16", "192.0.2.0/24"],
    ] {
        doc.portas = vec![abrir(ruim)];
        assert_eq!(
            validar_documento_politica_ajudante(&doc, &ctx, 1_000)
                .unwrap_err()
                .codigo,
            ERRO_ORIGEM_INVALIDA,
            "rede_portas com {ruim:?} reabre a emergência"
        );
    }
    doc.portas = vec![abrir(&["10.1.2.0/24"])];
    assert!(validar_documento_politica_ajudante(&doc, &ctx, 1_000).is_ok());
    // Com `emergencia_origens = ["qualquer"]` nada muda.
    doc.emergencia_origens = vec!["qualquer".to_owned()];
    doc.portas = vec![abrir(&["qualquer"])];
    assert!(validar_documento_politica_ajudante(&doc, &ctx, 1_000).is_ok());

    // `ufw_base.portas_manter` (receita firewall_base).
    let mut ctx_nenhum = ctx.clone();
    ctx_nenhum.gestor_detectado = GestorFirewallDetectado::Nenhum;
    let mut doc_ufw = doc_politica_base();
    doc_ufw.motivo = MotivoPolitica::ReceitaFirewall;
    doc_ufw.porta_emergencia = 2222;
    doc_ufw.emergencia_origens = vec!["10.0.0.0/8".to_owned()];
    let manter = |origens: &[&str]| UfwBaseSpec {
        habilitar_ufw: true,
        politica_entrada: PoliticaPadraoUfw::Negar,
        politica_saida: PoliticaPadraoUfw::Liberar,
        politica_roteamento: PoliticaPadraoUfw::Negar,
        porta_emergencia: 2222,
        emergencia_origens: vec!["10.0.0.0/8".to_owned()],
        portas_manter: vec![PortaManterUfw {
            id: "ssh_alt_01".to_owned(),
            proto: ProtocoloPorta::Tcp,
            porta_inicio: 2222,
            porta_fim: None,
            origens: origens.iter().map(|o| (*o).to_owned()).collect(),
            comentario: Some("ssh alternativo".to_owned()),
        }],
    };
    for ruim in [&["qualquer"][..], &["192.0.2.0/24"]] {
        doc_ufw.ufw_base = Some(manter(ruim));
        assert_eq!(
            validar_documento_politica_ajudante(&doc_ufw, &ctx_nenhum, 1_000)
                .unwrap_err()
                .codigo,
            ERRO_ORIGEM_INVALIDA,
            "portas_manter com {ruim:?} reabre a emergência"
        );
    }
    doc_ufw.ufw_base = Some(manter(&["10.1.2.0/24"]));
    assert!(validar_documento_politica_ajudante(&doc_ufw, &ctx_nenhum, 1_000).is_ok());
}

#[test]
fn r2_achado_5_bloqueio_delta_remover_e_lote_rel_estrito() {
    // Remoção de prefixo amplo recusada mesmo para `Nivel3Direto`
    for amplo in ["198.51.100.0/23", "2001:db8::/47"] {
        let ped = PedidoBloqueioDelta {
            itens: Some(CorpoBloqueioDelta {
                adicionar: Vec::new(),
                remover: vec![amplo.to_owned()],
            }),
            lote_rel: None,
            hash_sha256: None,
        };
        assert_eq!(
            validar_pedido_bloqueio_delta(
                &ped,
                None,
                OrigemAutorizacaoAjudante::Nivel3Direto,
                10,
                1,
                &[],
                &[],
            )
            .unwrap_err()
            .codigo,
            ERRO_ORIGEM_INVALIDA
        );
    }

    // Remoção de faixa `sempre` recusada mesmo para `Nivel3Direto`
    let ped_sempre = PedidoBloqueioDelta {
        itens: Some(CorpoBloqueioDelta {
            adicionar: Vec::new(),
            remover: vec!["127.0.0.1/32".to_owned()],
        }),
        lote_rel: None,
        hash_sha256: None,
    };
    assert_eq!(
        validar_pedido_bloqueio_delta(
            &ped_sempre,
            None,
            OrigemAutorizacaoAjudante::Nivel3Direto,
            10,
            1,
            &[],
            &[],
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIO_FAIXA_RESERVADA
    );

    // Remoção de faixa `privada` recusada para `AdminSessao`, aceita para `Nivel3Direto`
    let ped_priv = PedidoBloqueioDelta {
        itens: Some(CorpoBloqueioDelta {
            adicionar: Vec::new(),
            remover: vec!["10.20.30.5/32".to_owned()],
        }),
        lote_rel: None,
        hash_sha256: None,
    };
    assert_eq!(
        validar_pedido_bloqueio_delta(
            &ped_priv,
            None,
            OrigemAutorizacaoAjudante::AdminSessao,
            10,
            1,
            &[],
            &[],
        )
        .unwrap_err()
        .codigo,
        ERRO_BLOQUEIO_FAIXA_RESERVADA
    );
    assert!(
        validar_pedido_bloqueio_delta(
            &ped_priv,
            None,
            OrigemAutorizacaoAjudante::Nivel3Direto,
            10,
            1,
            &[],
            &[],
        )
        .is_ok()
    );

    // Validação estrita de `lote_rel`: `rede/bloqueios-[a-zA-Z0-9._-]+.json`
    let corpo = CorpoBloqueioDelta {
        adicionar: vec![ItemAdicionarBloqueioDelta {
            cidr: "203.0.113.5/32".to_owned(),
            prazo_s: Some(3_600),
        }],
        remover: Vec::new(),
    };
    let bytes = serde_json::to_vec(&corpo).unwrap();
    let hash = sha256_hex(&bytes);
    for rel_invalido in [
        "rede/outro.json",
        "outro/bloqueios-01.json",
        "rede/bloqueios-.json",
        "rede/bloqueios-a..b.json",
        "rede/bloqueios-a\\b.json",
        "rede/bloqueios-a/b.json",
        "rede/bloqueios-a\0.json",
        "rede/bloqueios-a\n.json",
        "rede/bloqueios-a b.json",
    ] {
        let ped = PedidoBloqueioDelta {
            itens: None,
            lote_rel: Some(rel_invalido.to_owned()),
            hash_sha256: Some(hash.clone()),
        };
        assert_eq!(
            validar_pedido_bloqueio_delta(
                &ped,
                Some(&bytes),
                OrigemAutorizacaoAjudante::Nivel3Direto,
                0,
                0,
                &[],
                &[],
            )
            .unwrap_err()
            .codigo,
            ERRO_ENTRADA_INVALIDA,
            "lote_rel inválido deveria ser recusado: {rel_invalido:?}"
        );
    }
    let ped_ok = PedidoBloqueioDelta {
        itens: None,
        lote_rel: Some("rede/bloqueios-lote_01.a-b.json".to_owned()),
        hash_sha256: Some(hash),
    };
    assert!(
        validar_pedido_bloqueio_delta(
            &ped_ok,
            Some(&bytes),
            OrigemAutorizacaoAjudante::Nivel3Direto,
            0,
            0,
            &[],
            &[],
        )
        .is_ok()
    );
}

#[test]
fn r2_achados_6_e_7_token_escudo_l4_lru_colisao_v6_e_poda_trie() {
    // (#6) `TokenConfirmacao::drop` anti-DSE e `igual_tempo_constante`
    let tok = TokenConfirmacao::de_bytes_256([0x5A; 32]);
    let hash = tok.hash_sha256_hex();
    assert!(tok.conferir_hash(&hash));
    assert!(igual_tempo_constante(b"", b""));
    assert!(!igual_tempo_constante(b"abc", b"abd"));
    assert!(!igual_tempo_constante(b"abc", b"abcd"));
    drop(tok);

    // (#7) `ConfigEscudoL4` recusa `max_origens_em_memoria = 0`
    assert!(
        AvaliadorEscudoL4::novo(ConfigEscudoL4 {
            modo: ModoEscudo::Ligado,
            novas_por_min: 5,
            max_conexoes_simultaneas: None,
            max_origens_em_memoria: 0,
        })
        .is_err()
    );

    // (#7) Teto LRU `O(log N)` em `AvaliadorEscudoL4` limita `total_origens_rastreadas`
    let mut l4 = AvaliadorEscudoL4::novo(ConfigEscudoL4 {
        modo: ModoEscudo::Ligado,
        novas_por_min: 5,
        max_conexoes_simultaneas: None,
        max_origens_em_memoria: 4,
    })
    .unwrap();
    for oct in 1..=20u8 {
        let _ = l4.avaliar_nova_conexao(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, oct)),
            false,
            false,
            &[],
            &OrigensPorta::Qualquer,
            1,
            1_000,
        );
    }
    assert_eq!(l4.total_origens_rastreadas(), 4);

    // (#7) Colisão `/64` sobre `/128` protegido: rajada de outro host do mesmo `/64` é `Isento`
    let protegidos_v6 = [CidrCanonico::parse("2001:db8:abcd:1::1/128").unwrap()];
    for host in 2..=12u16 {
        let ip: IpAddr = format!("2001:db8:abcd:1::{host}").parse().unwrap();
        let dec = l4.avaliar_nova_conexao(
            ip,
            false,
            false,
            &protegidos_v6,
            &OrigensPorta::Qualquer,
            1,
            1_000,
        );
        assert_eq!(
            dec,
            DecisaoEscudoL4::Isento,
            "não pode emitir bloqueio /64 sobre /128 protegido"
        );
    }

    // Mesma proteção para `emergencia_origens` na porta de emergência (`C11-18.5`)
    let em_v6 = OrigensPorta::Cidrs(vec![CidrCanonico::parse("2001:db8:beef:1::1/128").unwrap()]);
    for host in 2..=12u16 {
        let ip: IpAddr = format!("2001:db8:beef:1::{host}").parse().unwrap();
        assert_eq!(
            l4.avaliar_nova_conexao(ip, true, false, &[], &em_v6, 1, 1_000),
            DecisaoEscudoL4::Isento
        );
    }

    // (#7 bônus) Poda e reciclagem via freelist em `TrieV4` e `TrieV6`
    let mut trie = IndiceBloqueiosL7::novo();
    let mut v4_cidrs = Vec::new();
    for i in 0..200u16 {
        let c = if i.is_multiple_of(2) {
            CidrCanonico::de_v4(Ipv4Addr::new(198, 18, (i / 2) as u8, 1), 32).unwrap()
        } else {
            CidrCanonico::de_v4(Ipv4Addr::new(198, 19, (i / 2) as u8, 0), 24).unwrap()
        };
        trie.inserir(&c);
        v4_cidrs.push(c);
    }
    // Prefixos sobrepostos (pai `/24` + dois filhos `/32`) para exercitar split e bypass
    let v4_pai = CidrCanonico::parse("198.20.5.0/24").unwrap();
    let v4_filho_a = CidrCanonico::parse("198.20.5.10/32").unwrap();
    let v4_filho_b = CidrCanonico::parse("198.20.5.20/32").unwrap();
    trie.inserir(&v4_pai);
    trie.inserir(&v4_filho_a);
    trie.inserir(&v4_filho_b);

    let mut v6_cidrs = Vec::new();
    for i in 0..100u16 {
        let (ip, pref) = if i.is_multiple_of(4) {
            (
                Ipv6Addr::from((0x2001_0db8u128 << 96) | (u128::from(i) << 80)),
                48,
            )
        } else {
            (
                Ipv6Addr::from((0x2001_0db9u128 << 96) | (u128::from(i) << 64) | 1),
                64,
            )
        };
        let c = CidrCanonico::de_v6(ip, pref).unwrap();
        trie.inserir(&c);
        v6_cidrs.push(c);
    }
    let pico_v4 = trie.total_nos_v4();
    let pico_v6 = trie.total_nos_v6();
    assert!(trie.total_nos_ativos_v4() > 1);
    assert!(trie.total_nos_ativos_v6() > 1);

    // Remover pai mantém filhos ativos; remover um filho mantém o outro; remover todos limpa
    assert!(trie.remover(&v4_pai));
    assert!(!trie.contem_ip(IpAddr::V4(Ipv4Addr::new(198, 20, 5, 1))));
    assert!(trie.contem_ip(IpAddr::V4(Ipv4Addr::new(198, 20, 5, 10))));
    assert!(trie.contem_ip(IpAddr::V4(Ipv4Addr::new(198, 20, 5, 20))));
    assert!(trie.remover(&v4_filho_a));
    assert!(!trie.contem_ip(IpAddr::V4(Ipv4Addr::new(198, 20, 5, 10))));
    assert!(trie.contem_ip(IpAddr::V4(Ipv4Addr::new(198, 20, 5, 20))));
    assert!(trie.remover(&v4_filho_b));
    assert!(!trie.contem_ip(IpAddr::V4(Ipv4Addr::new(198, 20, 5, 20))));

    // Remove primeira metade e valida que a segunda metade continua intacta (testa bypass de 1 filho)
    for c in &v4_cidrs[..100] {
        assert!(trie.remover(c));
    }
    for c in &v4_cidrs[100..] {
        assert!(trie.contem_ip(c.ip_rede()));
    }
    for c in &v4_cidrs[100..] {
        assert!(trie.remover(c));
    }
    for c in &v6_cidrs {
        assert!(trie.remover(c));
    }

    // Todos os nós (exceto raiz) foram podados para a freelist
    assert_eq!(trie.total_nos_ativos_v4(), 1);
    assert_eq!(trie.total_nos_ativos_v6(), 1);
    assert!(!trie.contem_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
    assert!(!trie.contem_ip("2001:db8::1".parse().unwrap()));

    // Reinserção recicla a freelist sem inflar o vetor interno além do pico anterior
    for c in &v4_cidrs {
        trie.inserir(c);
    }
    for c in &v6_cidrs {
        trie.inserir(c);
    }
    assert!(trie.total_nos_v4() <= pico_v4);
    assert!(trie.total_nos_v6() <= pico_v6);
    assert!(trie.contem_ip(v4_cidrs[0].ip_rede()));
    assert!(trie.contem_ip(v6_cidrs[0].ip_rede()));
}

#[test]
fn r2_achado_8_overflow_extremos_e_interfaces_no_windows_macos() {
    // `filtrar_salto_delta` não entra em pânico com valores extremos
    assert!(matches!(
        filtrar_salto_delta(u64::MAX, u64::MAX, Some(u64::MAX)),
        ResultadoFiltroSalto::Aceito(_)
    ));
    assert!(matches!(
        filtrar_salto_delta(u64::MAX, u64::MAX, None),
        ResultadoFiltroSalto::Aceito(_)
    ));

    // `avaliar_cota_mensal` com `i64::MIN..=i64::MAX` não entra em pânico
    let cfg_cota = ConfigCotaMensal {
        cota_mensal_bytes: Some(10 * 1_073_741_824),
        cota_direcao: DirecaoCota::Soma,
        cota_dia_inicio: 1,
        cota_fuso: "UTC".to_owned(),
        cota_acao: AcaoCota::Avisar,
        cota_limitar_kbit: 10_000,
        banda_ligada: false,
    };
    let ciclo_extremo = CicloCotaMensal {
        id_ciclo: "extremo".to_owned(),
        inicio_em: i64::MIN,
        fim_em: i64::MAX,
        dia_no_ciclo: 1,
    };
    let res_ext1 = avaliar_cota_mensal(
        &cfg_cota,
        &ciclo_extremo,
        i64::MAX,
        1_000_000,
        500_000,
        86_400,
        &BTreeSet::new(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(res_ext1.usado_bytes, 1_000_000);
    let res_ext2 = avaliar_cota_mensal(
        &cfg_cota,
        &ciclo_extremo,
        0,
        1_000_000,
        500_000,
        86_400,
        &BTreeSet::new(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(res_ext2.usado_bytes, 1_000_000);

    // `compilar_politica_nft_json` com `expira_em = i64::MAX` e `agora_s = i64::MIN` não faz overflow
    let mut doc_ttl = doc_politica_base();
    doc_ttl.bloqueios_amplos.push(BloqueioAmploDocumento {
        cidr: "198.51.100.0/22".to_owned(),
        camada: CamadaBloqueioPolitica::L4,
        expira_em: Some(i64::MAX),
    });
    let tx_ttl = compilar_politica_nft_json(&ParametrosCompilacaoPolitica {
        documento: &doc_ttl,
        protegidos_ajudante: &[],
        manter_porta_emergencia_anterior: false,
        prova_ativa: None,
        agora_s: i64::MIN,
    })
    .unwrap();
    let ttl_str = serde_json::to_string(&tx_ttl).unwrap();
    assert!(ttl_str.contains(&u64::MAX.to_string()));

    // `validar_estado_rede_no` aceita nomes de interfaces Windows/macOS/Linux e respeita `<= 160`
    let est_multi = EstadoRedeNo {
        interfaces: vec![
            InterfaceEstadoNo {
                nome: "Ethernet 2".to_owned(),
                bytes_recebidos: 100,
                bytes_enviados: 200,
                rota_padrao: true,
            },
            InterfaceEstadoNo {
                nome: "Wi-Fi".to_owned(),
                bytes_recebidos: 300,
                bytes_enviados: 400,
                rota_padrao: false,
            },
            InterfaceEstadoNo {
                nome: "en0".to_owned(),
                bytes_recebidos: 500,
                bytes_enviados: 600,
                rota_padrao: false,
            },
        ],
        lido_em: 1_000,
    };
    let ents = validar_estado_rede_no("pc-win-01", &est_multi).unwrap();
    assert_eq!(ents[0].entidade_ref, "no:pc-win-01:Ethernet 2");
    assert_eq!(ents[1].entidade_ref, "no:pc-win-01:Wi-Fi");
    assert_eq!(ents[2].entidade_ref, "no:pc-win-01:en0");

    // Recusa vazio, controles, espaços nas pontas e `entidade_ref > 160` bytes
    let nome_148_ok = "a".repeat(148); // "no:n1:" (6) + 148 = 154 <= 160
    assert!(
        validar_estado_rede_no(
            "n1",
            &EstadoRedeNo {
                interfaces: vec![InterfaceEstadoNo {
                    nome: nome_148_ok,
                    bytes_recebidos: 0,
                    bytes_enviados: 0,
                    rota_padrao: false,
                }],
                lido_em: 1_000,
            },
        )
        .is_ok()
    );
    let nome_estoura = "a".repeat(155); // "no:n1:" (6) + 155 = 161 > 160
    for nome_invalido in [
        "",
        " eth0",
        "eth0 ",
        "eth0\n",
        "eth0\0",
        nome_estoura.as_str(),
    ] {
        assert!(
            validar_estado_rede_no(
                "n1",
                &EstadoRedeNo {
                    interfaces: vec![InterfaceEstadoNo {
                        nome: nome_invalido.to_owned(),
                        bytes_recebidos: 0,
                        bytes_enviados: 0,
                        rota_padrao: false,
                    }],
                    lido_em: 1_000,
                },
            )
            .is_err(),
            "nome de interface inválido deveria ser recusado: {nome_invalido:?}"
        );
    }
}
