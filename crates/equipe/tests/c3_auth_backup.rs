//! Suíte abrangente da Frente 15 (`CADERNO-3` §2 `C3-06..C3-16` + §6 `C3-34..C3-39`)
//! em `nucleo_equipe::c3::{autenticacao_2fa, backup_r2}`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{self, Read, Seek, SeekFrom, Write};

use nucleo_equipe::c3::autenticacao_2fa::{
    AssercaoWebAuthn, ClaimsIdTokenOidc, ConfigEmailEnvioEntrada, ConfigOidc, ConfigWebAuthn,
    ContextoConfirmacaoTotp, DadosSessaoWebAtual, DesafioConfirmacaoDom,
    EntradaPrimeiraEntradaPasso2, EnvelopeEntrarWeb, EnvelopeRecuperarSenha,
    EnvelopeRedefinirSenha, EnvelopeVerificarDoisPassos, EstadoDesafioAuth, EstadoFluxoOidc,
    FinalidadeMfaTrust, LimitadorRecuperacaoSenha, MENSAGEM_RECUPERACAO_NEUTRA, MetodoMfaSessao,
    MetodoPre2fa, ModoCookieWeb, ModoTlsSmtp, ParametrosAparelhoLembrado, ParametrosCriarSessaoWeb,
    PasskeyRegistrada, PedidoConfirmarDesafio, PedidoRevogarTodosAparelhos,
    PedidoSolicitarRecuperacao, PlanoVerificacaoSenha, PoliticaDoisPassos, RastreadorAlertasAcesso,
    RegistroAparelhoLembrado, SegredoBytes, SegredoTexto, TTL_APARELHO_LEMBRADO_S,
    TTL_DESAFIO_PRE_2FA_S, TTL_SESSAO_WEB_ABSOLUTO_S, TTL_SESSAO_WEB_INATIVIDADE_S,
    TTL_TOKEN_RECUPERACAO_SENHA_S, TipoDesafioPre2fa, TipoDesafioWebAuthn, TokenEstaticoConfig,
    avaliar_primeira_entrada_passo2, calcular_acao_hash_confirmacao,
    calcular_challenge_webauthn_confirmacao, calcular_pkce_s256, cifrar_passkey_json,
    cifrar_segredo_totp, codificar_base32_rfc4648, codificar_base64_url_sem_pad,
    codificar_crockford_80bits, codificar_hex_minusculo, confirmar_ativacao_totp,
    construir_set_cookie_limpar_sessao_web, construir_set_cookie_sessao_web,
    consumir_codigo_recuperacao, criar_desafio_pre_2fa, criar_desafio_webauthn, criar_sessao_web,
    decifrar_segredo_totp, decodificar_base32_rfc4648, decodificar_crockford_80bits,
    decodificar_hex, erro_credenciais_invalidas, escopo_cofre_email_envio,
    executar_revogar_todos_aparelhos, extrair_cookie_sessao_web,
    gerar_lote_codigos_recuperacao_com_entropia, gerar_otpauth_uri, gerar_totp_c3,
    gerar_totp_digitos, hkdf_sha256, hkdf_sha256_extract, hmac_sha1, hmac_sha256,
    igualdade_tempo_constante, iniciar_ativacao_totp_com_segredo, montar_resposta_sessao_atual,
    normalizar_codigo_recuperacao, planejar_verificacao_senha_login,
    preparar_persistencia_email_envio, processar_solicitar_recuperacao_senha,
    redefinir_senha_com_token, registrar_aparelho_lembrado, revogar_codigos_recuperacao_anteriores,
    sanitizar_retornar_pos_login, sha1, sha256, sha256_hex, validar_aparelho_lembrado,
    validar_assercao_webauthn_confirmacao, validar_assercao_webauthn_login,
    validar_ativar_exigir_2fa_equipe, validar_bootstrap_primeiro_admin, validar_comprimento_senha,
    validar_conclusao_oidc, validar_config_email_envio, validar_config_webauthn,
    validar_desativacao_totp, validar_destino_smtp_ssrf, validar_hash_argon2id_phc,
    validar_remocao_passkey, validar_tokens_estaticos_subida, validar_vigencia_sessao_web,
    verificar_e_consumir_desafio_pre_2fa, verificar_totp_com_anti_replay,
};
use nucleo_equipe::c3::backup_r2::{
    AcaoPosRestauracao, ArtefatoCandidatoBackup, ChaveBackupMestra, ChaveDiarioA5,
    ConfigBackupR2Entrada, ContextoStagingRestauracao, ContextoTrocaAtomicaRestauracao,
    CorpoManifestoBackup, DecisaoRetratoLocal, EnvelopeRestaurarBackup, EstadoBaseRestaurada,
    EstadoContaRestaurada, EtapaRestauracao, EventoSegurancaA5, HMAC_GENESE_A5, LeitorChunksSlice,
    ManifestoBackup, MaquinaRestauracaoBackup, MetadadosArtefatoCifragem, MetodoExtracaoSqlite,
    MotivoInvalidacaoEpocaA5, NovoEventoDiarioA5, PoliticaRetencaoBackup,
    RelatorioIntegridadeSqlite, SnapshotRetencao, TAMANHO_CHUNK_BACKUP_BYTES, TipoArtefatoBackup,
    VERSAO_FORMATO_BACKUP, VersoesEsquemaSuportadas, acrescentar_entrada_diario_a5,
    aes256_gcm_cifrar, aes256_gcm_decifrar, aplicar_acao_pos_restauracao_a5,
    assinar_manifesto_backup, avaliar_diario_a5_pos_restauracao, avaliar_retrato_local_disco,
    cifrar_artefato_em_chunks, cifrar_artefato_streaming, construir_aad_chunk,
    decifrar_artefato_em_chunks, derivar_chave_artefato, derivar_chaves_snapshot,
    derivar_nonce_chunk, eh_artefato_busca_db, escopo_cofre_backup_r2,
    filtrar_conteudo_incremental_novo, planejar_retencao_r2, preparar_config_backup_r2,
    serializar_jsonl_diario_a5, validar_endpoint_r2_ssrf, validar_escopo_pre_empacotamento,
    verificar_manifesto_backup,
};
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::{
    EscopoAcesso, EscopoAparelho, EstadoConta, PapelContaS4, TipoAtor, TipoDesafioConfirmacao,
};
use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use serde_json::Value;
use sha2::{Digest, Sha256};

type Res = Result<(), Box<dyn std::error::Error>>;

const CHAVE_MESTRA_COFRE: &str = "chave-mestra-de-teste-com-mais-de-32-caracteres-2026";
const CHAVE_MESTRA_COFRE_V2: &str = "chave-mestra-rotacionada-versao-2-com-32-chars-ok";
const PEPPER_RECUPERACAO: &[u8] = b"pepper-mestre-recuperacao-2fa-de-teste-32-bytes!";

fn conta_admin() -> EstadoContaAuth {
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

fn conta_membro() -> EstadoContaAuth {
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

fn conta_so_apps() -> EstadoContaAuth {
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

fn cfg_webauthn_padrao() -> ConfigWebAuthn {
    ConfigWebAuthn {
        rp_id: "portal.exemplo.invalid".to_owned(),
        rp_origin: "https://portal.exemplo.invalid".to_owned(),
        origens_permitidas: vec!["https://portal.exemplo.invalid".to_owned()],
        origens_nativas: vec![
            "https://app.local.invalid".to_owned(),
            "capacitor://localhost".to_owned(),
        ],
        permitir_localhost_teste: false,
    }
}

fn verificar_chaves_snake_case(valor: &Value) -> Result<(), String> {
    match valor {
        Value::Object(mapa) => {
            for (chave, v) in mapa {
                let valida = !chave.is_empty()
                    && chave
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
                if !valida {
                    return Err(format!("chave fora de snake_case: {chave}"));
                }
                verificar_chaves_snake_case(v)?;
            }
            Ok(())
        }
        Value::Array(itens) => {
            for item in itens {
                verificar_chaves_snake_case(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

// =========================================================================
// 1. Vetores oficiais RFC 4231, RFC 2202, RFC 5869, RFC 6238 e NIST SP 800-38D
// =========================================================================

#[test]
fn vetores_oficiais_sha_hmac_rfc4231_e_hkdf_rfc5869() -> Res {
    // FIPS 180-4 SHA-1 e SHA-256
    assert_eq!(
        codificar_hex_minusculo(&sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        codificar_hex_minusculo(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // RFC 2202 HMAC-SHA1 (caso 1, 2 e 6 com chave > 64 bytes)
    assert_eq!(
        codificar_hex_minusculo(&hmac_sha1(&[0x0bu8; 20], b"Hi There")),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
    assert_eq!(
        codificar_hex_minusculo(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
    assert_eq!(
        codificar_hex_minusculo(&hmac_sha1(
            &[0xaau8; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "aa4ae5e15272d00e95705637ce8a3b55ed402112"
    );

    // RFC 4231 HMAC-SHA256 (casos 1, 2 e 6)
    assert_eq!(
        codificar_hex_minusculo(&hmac_sha256(&[0x0bu8; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        codificar_hex_minusculo(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        codificar_hex_minusculo(&hmac_sha256(
            &[0xaau8; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );

    // RFC 5869 HKDF-SHA256 Test Case 1
    let ikm = [0x0bu8; 22];
    let sal = decodificar_hex("000102030405060708090a0b0c")?;
    let info = decodificar_hex("f0f1f2f3f4f5f6f7f8f9")?;
    let prk = hkdf_sha256_extract(&sal, &ikm);
    assert_eq!(
        codificar_hex_minusculo(&prk),
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    );
    let okm = hkdf_sha256(&sal, &ikm, &info, 42)?;
    assert_eq!(
        codificar_hex_minusculo(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );

    // RFC 5869 HKDF-SHA256 Test Case 3 (sal e info vazios)
    let okm3 = hkdf_sha256(&[], &ikm, &[], 42)?;
    assert_eq!(
        codificar_hex_minusculo(&okm3),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    );

    assert!(igualdade_tempo_constante(b"igual", b"igual"));
    assert!(!igualdade_tempo_constante(b"igual", b"igxal"));
    assert!(!igualdade_tempo_constante(b"abc", b"abcd"));
    Ok(())
}

#[test]
fn vetores_oficiais_totp_rfc6238_e_anti_replay_c3_09() -> Res {
    // Segredo oficial RFC 6238 Appendix B (SHA-1, 20 bytes)
    let segredo = b"12345678901234567890";
    let segredo_b32 = codificar_base32_rfc4648(segredo);
    assert_eq!(segredo_b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(decodificar_base32_rfc4648(&segredo_b32)?, segredo);

    let vetores_rfc6238: &[(i64, &str, &str)] = &[
        (59, "94287082", "287082"),
        (1_111_111_109, "07081804", "081804"),
        (1_111_111_111, "14050471", "050471"),
        (1_234_567_890, "89005924", "005924"),
        (2_000_000_000, "69279037", "279037"),
        (20_000_000_000, "65353130", "353130"),
    ];
    for &(unix_s, esperado_8, esperado_6) in vetores_rfc6238 {
        assert_eq!(gerar_totp_digitos(segredo, unix_s, 30, 8)?, esperado_8);
        assert_eq!(gerar_totp_c3(&segredo_b32, unix_s)?, esperado_6);
    }

    // Janela ±1 aceita passo -1, 0, +1 e recusa ±2
    let t_base = 1_234_567_890i64;
    let passo_base = t_base / 30;
    let cod_menos_2 = gerar_totp_c3(&segredo_b32, t_base - 60)?;
    let cod_menos_1 = gerar_totp_c3(&segredo_b32, t_base - 30)?;
    let cod_atual = gerar_totp_c3(&segredo_b32, t_base)?;
    let cod_mais_1 = gerar_totp_c3(&segredo_b32, t_base + 30)?;
    let cod_mais_2 = gerar_totp_c3(&segredo_b32, t_base + 60)?;

    assert!(verificar_totp_com_anti_replay(&segredo_b32, &cod_menos_2, t_base, None).is_err());
    assert!(verificar_totp_com_anti_replay(&segredo_b32, &cod_mais_2, t_base, None).is_err());
    assert_eq!(
        verificar_totp_com_anti_replay(&segredo_b32, &cod_menos_1, t_base, None)?,
        passo_base - 1
    );
    let passo_usado = verificar_totp_com_anti_replay(&segredo_b32, &cod_atual, t_base, None)?;
    assert_eq!(passo_usado, passo_base);

    // Anti-replay estrito: reuso no mesmo passo ou passo anterior devolve 401 totp.replay_bloqueado
    let Err(err_mesmo) =
        verificar_totp_com_anti_replay(&segredo_b32, &cod_atual, t_base, Some(passo_usado))
    else {
        return Err("reuso no mesmo passo deveria falhar".into());
    };
    assert_eq!(err_mesmo.status, 401);
    assert_eq!(err_mesmo.codigo, "totp.replay_bloqueado");

    let Err(err_anterior) =
        verificar_totp_com_anti_replay(&segredo_b32, &cod_menos_1, t_base, Some(passo_usado))
    else {
        return Err("passo anterior dentro de ±1 deveria falhar".into());
    };
    assert_eq!(err_anterior.status, 401);
    assert_eq!(err_anterior.codigo, "totp.replay_bloqueado");

    // Passo seguinte (+1) avança monotonicamente
    let passo_prox =
        verificar_totp_com_anti_replay(&segredo_b32, &cod_mais_1, t_base, Some(passo_usado))?;
    assert_eq!(passo_prox, passo_base + 1);

    // Recuo de relógio permanece fail-closed contra totp_ultimo_passo mais alto
    assert!(
        verificar_totp_com_anti_replay(&segredo_b32, &cod_atual, t_base - 30, Some(passo_prox))
            .is_err()
    );
    Ok(())
}

#[test]
fn vetores_oficiais_aes256_gcm_nist_sp800_38d() -> Res {
    // Test Case 13: Key = 0^256, IV = 0^96, PT = empty, AAD = empty
    let (ct13, tag13) = aes256_gcm_cifrar(&[0u8; 32], &[0u8; 12], &[], &[])?;
    assert!(ct13.is_empty());
    assert_eq!(
        codificar_hex_minusculo(&tag13),
        "530f8afbc74536b9a963b4f1c4cb738b"
    );
    assert_eq!(
        aes256_gcm_decifrar(&[0u8; 32], &[0u8; 12], &[], &ct13, &tag13)?,
        Vec::<u8>::new()
    );

    // Test Case 14: Key = 0^256, IV = 0^96, PT = 0^128, AAD = empty
    let (ct14, tag14) = aes256_gcm_cifrar(&[0u8; 32], &[0u8; 12], &[], &[0u8; 16])?;
    assert_eq!(
        codificar_hex_minusculo(&ct14),
        "cea7403d4d606b6e074ec5d3baf39d18"
    );
    assert_eq!(
        codificar_hex_minusculo(&tag14),
        "d0d1c8a799996bf0265b98b5d48ab919"
    );

    // Test Case 16: Key 256-bit, IV 96-bit, PT 60 B, AAD 20 B
    let key16_vec =
        decodificar_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")?;
    let key16: [u8; 32] = key16_vec.try_into().map_err(|_| "tamanho key16")?;
    let iv16_vec = decodificar_hex("cafebabefacedbaddecaf888")?;
    let iv16: [u8; 12] = iv16_vec.try_into().map_err(|_| "tamanho iv16")?;
    let pt16 = decodificar_hex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    )?;
    let aad16 = decodificar_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")?;
    let (ct16, tag16) = aes256_gcm_cifrar(&key16, &iv16, &aad16, &pt16)?;
    assert_eq!(
        codificar_hex_minusculo(&ct16),
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
         8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
    );
    assert_eq!(
        codificar_hex_minusculo(&tag16),
        "76fc6ece0f4e1768cddf8853bb2d551b"
    );
    assert_eq!(
        aes256_gcm_decifrar(&key16, &iv16, &aad16, &ct16, &tag16)?,
        pt16
    );

    // Qualquer bit adulterado em ciphertext, AAD ou tag falha
    let mut ct_alt = ct16.clone();
    ct_alt[0] ^= 0x01;
    assert!(aes256_gcm_decifrar(&key16, &iv16, &aad16, &ct_alt, &tag16).is_err());
    let mut aad_alt = aad16.clone();
    aad_alt[0] ^= 0x01;
    assert!(aes256_gcm_decifrar(&key16, &iv16, &aad_alt, &ct16, &tag16).is_err());
    let mut tag_alt = tag16;
    tag_alt[15] ^= 0x80;
    assert!(aes256_gcm_decifrar(&key16, &iv16, &aad16, &ct16, &tag_alt).is_err());
    Ok(())
}

// =========================================================================
// 2. C3-06 — Argon2id PHC, Anti-enumeração, Bootstrap e `?retornar=`
// =========================================================================

#[test]
fn c3_06_argon2id_phc_anti_enumeracao_e_retornar_seguro() -> Res {
    // 16 bytes de sal e 32 bytes de hash em base64 padrão sem padding
    let phc_ok = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let params = validar_hash_argon2id_phc(phc_ok)?;
    assert_eq!(params.versao, 19);
    assert_eq!(params.memoria_kib, 19_456);
    assert_eq!(params.iteracoes, 2);
    assert_eq!(params.paralelismo, 1);
    assert_eq!(params.tamanho_sal_bytes, 16);
    assert_eq!(params.tamanho_hash_bytes, 32);

    // Fracos ou algoritmos incorretos são recusados
    for invalido in [
        "$argon2i$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$argon2id$v=18$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$argon2id$v=19$m=19455,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$argon2id$v=19$m=19456,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$argon2id$v=19$m=19456,t=2,p=0$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "texto-claro",
    ] {
        assert!(
            validar_hash_argon2id_phc(invalido).is_err(),
            "PHC deveria falhar: {invalido}"
        );
    }

    // Comprimento UTF-8 12..=128
    assert!(validar_comprimento_senha("curta123456").is_err());
    assert!(validar_comprimento_senha("áéíóúç123456").is_ok());
    assert!(validar_comprimento_senha(&"x".repeat(129)).is_err());

    // Anti-enumeração e trabalho Argon2id equivalente
    assert_eq!(
        planejar_verificacao_senha_login(Some(EstadoConta::Ativa), true, "senha-forte-1234"),
        PlanoVerificacaoSenha::VerificarContraHashReal
    );
    assert_eq!(
        planejar_verificacao_senha_login(None, false, "senha-forte-1234"),
        PlanoVerificacaoSenha::VerificarContraHashEnfeite
    );
    assert_eq!(
        planejar_verificacao_senha_login(Some(EstadoConta::Suspensa), true, "senha-forte-1234"),
        PlanoVerificacaoSenha::VerificarContraHashEnfeite
    );
    assert_eq!(
        planejar_verificacao_senha_login(Some(EstadoConta::Ativa), true, "curta"),
        PlanoVerificacaoSenha::VerificarContraHashEnfeite
    );
    let err = erro_credenciais_invalidas();
    assert_eq!(err.status, 401);
    assert_eq!(err.codigo, "auth.credenciais_invalidas");

    // Bootstrap 1º admin só com 0 admins e TTL <= 1 h
    assert!(validar_bootstrap_primeiro_admin(0, 1000, 4600, 2000).is_ok());
    assert!(validar_bootstrap_primeiro_admin(1, 1000, 4600, 2000).is_err());
    assert!(validar_bootstrap_primeiro_admin(0, 1000, 4601, 2000).is_err());
    assert!(validar_bootstrap_primeiro_admin(0, 1000, 4600, 999).is_err());

    // `?retornar=` Open Redirect + M-73
    assert_eq!(
        sanitizar_retornar_pos_login(Some("/sessoes/42?aba=1#fim"), EscopoAcesso::Completo),
        "/sessoes/42?aba=1#fim"
    );
    for malicioso in [
        "//evil.invalid/phish",
        "/\\evil.invalid",
        "\\evil.invalid",
        "https://evil.invalid",
        "http://evil.invalid",
        "javascript:alert(1)",
        "/%5cevil.invalid",
        "/caixa\r\nSet-Cookie: x=1",
        "/caixa/\u{202E}txt.exe",
        "/caixa/\u{200B}oculto",
        "/caixa/\u{E0041}tag",
        "relativo-sem-barra",
    ] {
        assert_eq!(
            sanitizar_retornar_pos_login(Some(malicioso), EscopoAcesso::Completo),
            "/caixa",
            "vetor completo deveria cair em /caixa: {malicioso}"
        );
        assert_eq!(
            sanitizar_retornar_pos_login(Some(malicioso), EscopoAcesso::SoApps),
            "/apps",
            "vetor so_apps deveria cair em /apps: {malicioso}"
        );
    }
    Ok(())
}

// =========================================================================
// 3. C3-07 — Sessões Web, Cookies, Legado, Token Estático e OIDC
// =========================================================================

#[test]
fn c3_07_sessao_web_cookies_legado_tokens_e_oidc() -> Res {
    let conta = conta_admin();
    let token_opaco = "tok_sessao_web_opaco_com_mais_de_256_bits_de_entropia_ok_1234";
    let sessao = criar_sessao_web(&ParametrosCriarSessaoWeb {
        id_opaco: SegredoTexto::novo(token_opaco),
        pessoa: conta.pessoa.clone(),
        versao_seguranca: 1,
        epoca_seguranca_global: 1,
        ip_criacao: "203.0.113.10/32".to_owned(),
        ua_resumo: "Firefox/132".to_owned(),
        mfa_verificado_em: Some(10_000),
        mfa_metodo: Some(MetodoMfaSessao::Totp),
        agora_s: 10_000,
    })?;
    assert_eq!(sessao.sessao_hash, sha256_hex(token_opaco.as_bytes()));

    // Amortização 60 s: com +59 s não atualiza; com +60 s atualiza e respeita teto 30 d
    let est_59 = validar_vigencia_sessao_web(&sessao, &conta, 1, 10_059)?;
    assert!(!est_59.deve_atualizar_ultimo_uso);
    let est_60 = validar_vigencia_sessao_web(&sessao, &conta, 1, 10_060)?;
    assert!(est_60.deve_atualizar_ultimo_uso);
    assert_eq!(est_60.novo_ultimo_uso_em, 10_060);

    // Inatividade 14 d expira
    assert!(
        validar_vigencia_sessao_web(&sessao, &conta, 1, 10_000 + TTL_SESSAO_WEB_INATIVIDADE_S)
            .is_err()
    );
    // Teto absoluto 30 d limita novo_expira_em mesmo renovando
    let mut sessao_tardia = sessao.clone();
    sessao_tardia.ultimo_uso_em = 10_000 + TTL_SESSAO_WEB_ABSOLUTO_S - 1_000;
    sessao_tardia.expira_em = 10_000 + TTL_SESSAO_WEB_ABSOLUTO_S;
    let est_teto = validar_vigencia_sessao_web(
        &sessao_tardia,
        &conta,
        1,
        10_000 + TTL_SESSAO_WEB_ABSOLUTO_S - 100,
    )?;
    assert_eq!(est_teto.novo_expira_em, 10_000 + TTL_SESSAO_WEB_ABSOLUTO_S);
    assert!(
        validar_vigencia_sessao_web(
            &sessao_tardia,
            &conta,
            1,
            10_000 + TTL_SESSAO_WEB_ABSOLUTO_S
        )
        .is_err()
    );
    // Recuo de relógio (fail-closed)
    assert!(validar_vigencia_sessao_web(&sessao, &conta, 1, 9_999).is_err());

    // Cookies: produção __Host-motor_web vs dev loopback explícito
    let cookie_prod = construir_set_cookie_sessao_web(
        token_opaco,
        TTL_SESSAO_WEB_INATIVIDADE_S as u64,
        &ModoCookieWeb::ProducaoHttps,
    )?;
    assert!(cookie_prod.starts_with("__Host-motor_web="));
    assert!(cookie_prod.contains("HttpOnly; Secure; SameSite=Strict; Path=/"));
    assert!(!cookie_prod.contains("Domain="));

    assert!(
        construir_set_cookie_sessao_web(
            token_opaco,
            3600,
            &ModoCookieWeb::DevHttpLoopback {
                flag_dev_explicita: false,
                host_loopback: "localhost".to_owned(),
            }
        )
        .is_err()
    );
    assert!(
        construir_set_cookie_sessao_web(
            token_opaco,
            3600,
            &ModoCookieWeb::DevHttpLoopback {
                flag_dev_explicita: true,
                host_loopback: "portal.exemplo.invalid".to_owned(),
            }
        )
        .is_err()
    );
    let cookie_dev = construir_set_cookie_sessao_web(
        token_opaco,
        3600,
        &ModoCookieWeb::DevHttpLoopback {
            flag_dev_explicita: true,
            host_loopback: "127.0.0.1".to_owned(),
        },
    )?;
    assert!(cookie_dev.starts_with("motor_web="));
    assert!(!cookie_dev.contains("Secure"));
    assert!(
        construir_set_cookie_limpar_sessao_web(&ModoCookieWeb::ProducaoHttps)?
            .contains("Max-Age=0")
    );

    // Cookie legado `motor_sessao` -> 401 permanente
    let Err(err_legado) = extrair_cookie_sessao_web(
        &[("motor_sessao".to_owned(), "valor-antigo".to_owned())],
        &ModoCookieWeb::ProducaoHttps,
    ) else {
        return Err("cookie legado deveria devolver 401".into());
    };
    assert_eq!(err_legado.status, 401);
    assert_eq!(err_legado.codigo, "auth.cookie_legado_bloqueado");

    // Token estático com tipo_ator == pessoa impede subida em produção
    assert!(
        validar_tokens_estaticos_subida(
            &[TokenEstaticoConfig {
                nome: "cli".to_owned(),
                tipo_ator: TipoAtor::Pessoa,
            }],
            true
        )
        .is_err()
    );
    assert!(
        validar_tokens_estaticos_subida(
            &[TokenEstaticoConfig {
                nome: "monitor".to_owned(),
                tipo_ator: TipoAtor::Servico,
            }],
            true
        )
        .is_ok()
    );

    // `GET /sessao-web/atual`: `so_apps` sempre devolve areas = [] e area_ativa = None
    let resp_so_apps = montar_resposta_sessao_atual(DadosSessaoWebAtual {
        conta: &conta_so_apps(),
        email: "apps@exemplo.invalid",
        nome: "Apps",
        modo_auth: "local",
        politica_2fa: &PoliticaDoisPassos::default(),
        areas_disponiveis: vec!["trabalho".to_owned()],
        area_ativa: Some("trabalho".to_owned()),
        capacidades: vec!["apps".to_owned()],
        versao_ativos: "v1",
    });
    assert!(resp_so_apps.areas.is_empty());
    assert!(resp_so_apps.area_ativa.is_none());

    // OIDC PKCE S256 + state/nonce único + iss/aud/exp + somente conta existente/ativa
    let cfg_oidc = ConfigOidc {
        issuer_esperado: "https://idp.exemplo.invalid".to_owned(),
        client_id: "cliente-portal".to_owned(),
        exigir_https_issuer: true,
    };
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = calcular_pkce_s256(verifier)?;
    let mut fluxo = EstadoFluxoOidc {
        state_hash: sha256_hex(b"state-unico-123"),
        nonce_hash: sha256_hex(b"nonce-unico-456"),
        code_challenge_s256: challenge,
        metodo_pkce: "S256".to_owned(),
        criado_em: 5_000,
        expira_em: 5_200,
        consumido: false,
    };
    let claims = ClaimsIdTokenOidc {
        iss: "https://idp.exemplo.invalid".to_owned(),
        aud: vec!["cliente-portal".to_owned()],
        azp: None,
        sub: "sub-1".to_owned(),
        email: "Admin@Exemplo.Invalid".to_owned(),
        email_verified: true,
        nonce: "nonce-unico-456".to_owned(),
        exp: 5_500,
        iat: 5_050,
        nbf: Some(5_000),
    };
    let mut fluxo_plain = fluxo.clone();
    fluxo_plain.metodo_pkce = "plain".to_owned();
    assert!(
        validar_conclusao_oidc(
            &cfg_oidc,
            &mut fluxo_plain,
            "state-unico-123",
            verifier,
            &claims,
            true,
            5_100
        )
        .is_err()
    );

    let mut fluxo_inex = fluxo.clone();
    let Err(err_inex) = validar_conclusao_oidc(
        &cfg_oidc,
        &mut fluxo_inex,
        "state-unico-123",
        verifier,
        &claims,
        false,
        5_100,
    ) else {
        return Err("OIDC não pode criar conta inexistente".into());
    };
    assert_eq!(err_inex.status, 403);
    assert_eq!(err_inex.codigo, "auth.oidc_conta_inexistente");

    let email_oidc = validar_conclusao_oidc(
        &cfg_oidc,
        &mut fluxo,
        "state-unico-123",
        verifier,
        &claims,
        true,
        5_100,
    )?;
    assert_eq!(email_oidc, "admin@exemplo.invalid");
    // Reuso do mesmo state/nonce é bloqueado
    assert!(
        validar_conclusao_oidc(
            &cfg_oidc,
            &mut fluxo,
            "state-unico-123",
            verifier,
            &claims,
            true,
            5_101
        )
        .is_err()
    );
    Ok(())
}

// =========================================================================
// 4. C3-08 — Pré-2FA (5 falhas queima, vínculo estrito, anti-oráculo primeira-entrada)
// =========================================================================

#[test]
fn c3_08_pre_2fa_queima_em_5_falhas_e_primeira_entrada_anti_oraculo() -> Res {
    let (mut des, resp) = criar_desafio_pre_2fa(
        "desafio_pre_2fa_web_128bits_abcdef0123456789",
        TipoDesafioPre2fa::Pre2faWeb,
        Some("membro@exemplo.invalid"),
        "https://portal.exemplo.invalid",
        "203.0.113.20/32",
        vec![MetodoPre2fa::Totp, MetodoPre2fa::Recuperacao],
        10_000,
    )?;
    assert!(resp.requer_dois_passos);
    assert_eq!(resp.expira_em, 10_000 + TTL_DESAFIO_PRE_2FA_S);

    // Origem ou IP diferente -> 401
    assert!(
        verificar_e_consumir_desafio_pre_2fa(
            &mut des,
            Some("membro@exemplo.invalid"),
            "https://outra.exemplo.invalid",
            "203.0.113.20/32",
            true,
            10_010,
        )
        .is_err()
    );
    assert!(
        verificar_e_consumir_desafio_pre_2fa(
            &mut des,
            Some("membro@exemplo.invalid"),
            "https://portal.exemplo.invalid",
            "203.0.113.99/32",
            true,
            10_010,
        )
        .is_err()
    );

    // 4 falhas mantêm aberto; 5ª queima atomicamente
    for tentativa in 1..=4u8 {
        assert!(
            verificar_e_consumir_desafio_pre_2fa(
                &mut des,
                Some("membro@exemplo.invalid"),
                "https://portal.exemplo.invalid",
                "203.0.113.20/32",
                false,
                10_010 + i64::from(tentativa),
            )
            .is_err()
        );
        assert_eq!(des.tentativas, tentativa);
        assert_eq!(des.estado, EstadoDesafioAuth::Aberto);
    }
    assert!(
        verificar_e_consumir_desafio_pre_2fa(
            &mut des,
            Some("membro@exemplo.invalid"),
            "https://portal.exemplo.invalid",
            "203.0.113.20/32",
            false,
            10_020,
        )
        .is_err()
    );
    assert_eq!(des.estado, EstadoDesafioAuth::Queimado);
    // Mesmo código certo após queimado -> 401
    assert!(
        verificar_e_consumir_desafio_pre_2fa(
            &mut des,
            Some("membro@exemplo.invalid"),
            "https://portal.exemplo.invalid",
            "203.0.113.20/32",
            true,
            10_021,
        )
        .is_err()
    );

    // `primeira-entrada` anti-oráculo (`CM-9.6` / `M-25`):
    // Conta inelegível (já tem aparelho), mas TOTP errado -> 401 uniforme (nunca 403!)
    let (mut des_pe_inel, _) = criar_desafio_pre_2fa(
        "desafio_pe_inel_128bits_abcdef0123456789",
        TipoDesafioPre2fa::Pre2faPrimeiraEntrada,
        Some("membro@exemplo.invalid"),
        "https://app.local.invalid",
        "2001:db8:abcd:1::/64",
        vec![MetodoPre2fa::Totp],
        20_000,
    )?;
    let Err(err_antes_totp) = avaliar_primeira_entrada_passo2(
        &mut des_pe_inel,
        &EntradaPrimeiraEntradaPasso2 {
            origem_http: "https://app.local.invalid".to_owned(),
            ip_prefixo: "2001:db8:abcd:1::/64".to_owned(),
            senha_valida: true,
            conta_existe_e_ativa: true,
            totp_ativo: true,
            totp_valido: false,
            aparelhos_ativos_qtd: 2,
            passkeys_ativas_qtd: 1,
            agora_s: 20_010,
        },
    ) else {
        return Err("TOTP errado deveria devolver 401".into());
    };
    assert_eq!(err_antes_totp.status, 401);
    assert_eq!(err_antes_totp.codigo, "auth.credenciais_invalidas");

    // Somente com senha + TOTP válidos sai 403 de inelegibilidade
    let Err(err_pos_fatores) = avaliar_primeira_entrada_passo2(
        &mut des_pe_inel,
        &EntradaPrimeiraEntradaPasso2 {
            origem_http: "https://app.local.invalid".to_owned(),
            ip_prefixo: "2001:db8:abcd:1::/64".to_owned(),
            senha_valida: true,
            conta_existe_e_ativa: true,
            totp_ativo: true,
            totp_valido: true,
            aparelhos_ativos_qtd: 1,
            passkeys_ativas_qtd: 0,
            agora_s: 20_020,
        },
    ) else {
        return Err("conta inelegível deveria devolver 403 após 2 fatores".into());
    };
    assert_eq!(err_pos_fatores.status, 403);
    assert_eq!(err_pos_fatores.codigo, "auth.primeira_entrada_inelegivel");

    // Conta elegível (0 aparelhos, 0 Passkeys) cria aparelho estritamente `leitura` + sino
    let (mut des_pe_ok, _) = criar_desafio_pre_2fa(
        "desafio_pe_ok_128bits_abcdef012345678900",
        TipoDesafioPre2fa::Pre2faPrimeiraEntrada,
        Some("membro@exemplo.invalid"),
        "https://app.local.invalid",
        "2001:db8:abcd:1::/64",
        vec![MetodoPre2fa::Totp],
        20_100,
    )?;
    let dec_pe = avaliar_primeira_entrada_passo2(
        &mut des_pe_ok,
        &EntradaPrimeiraEntradaPasso2 {
            origem_http: "https://app.local.invalid".to_owned(),
            ip_prefixo: "2001:db8:abcd:1::/64".to_owned(),
            senha_valida: true,
            conta_existe_e_ativa: true,
            totp_ativo: true,
            totp_valido: true,
            aparelhos_ativos_qtd: 0,
            passkeys_ativas_qtd: 0,
            agora_s: 20_120,
        },
    )?;
    assert_eq!(dec_pe.escopo_aparelho_criado, EscopoAparelho::Leitura);
    assert!(dec_pe.emitir_aviso_sino);
    assert_eq!(des_pe_ok.estado, EstadoDesafioAuth::Consumido);
    Ok(())
}

// =========================================================================
// 5. C3-09 + C3-10 — TOTP Cofre v2, Política, Aparelho Lembrado e Crockford 80 bits
// =========================================================================

#[test]
fn c3_09_totp_cofre_v2_politica_e_aparelho_lembrado() -> Res {
    let cofre = Cofre::novo(CHAVE_MESTRA_COFRE);
    let segredo_20b: [u8; 20] = *b"12345678901234567890";

    // Reconfiguração exige reauth do titular
    assert!(
        iniciar_ativacao_totp_com_segredo(
            &cofre,
            "admin@exemplo.invalid",
            "Nucleo:Portal/Prod?",
            &segredo_20b,
            true,
            false,
            1_700_000_000,
        )
        .is_err()
    );

    let pendente = iniciar_ativacao_totp_com_segredo(
        &cofre,
        "admin@exemplo.invalid",
        "Nucleo:Portal/Prod?",
        &segredo_20b,
        true,
        true,
        1_700_000_000,
    )?;
    assert!(pendente.totp_pendente_enc.starts_with("v2:"));
    // URI escapou `:`, `/`, `?` no emissor e `@` na conta
    assert!(
        pendente.otpauth_uri.expor().starts_with(
            "otpauth://totp/Nucleo%3APortal%2FProd%3F:admin%40exemplo.invalid?secret="
        )
    );

    // AAD fail-closed (`R13`): ciphertext de admin NÃO abre para membro
    assert!(
        decifrar_segredo_totp(
            &cofre,
            "membro@exemplo.invalid",
            &pendente.totp_pendente_enc
        )
        .is_err()
    );
    // Rotação de chave mestra preserva abertura
    let cofre_rot = Cofre::com_rotacao((2, CHAVE_MESTRA_COFRE_V2), &[(1, CHAVE_MESTRA_COFRE)])?;
    let aberto_rot = decifrar_segredo_totp(
        &cofre_rot,
        "admin@exemplo.invalid",
        &pendente.totp_pendente_enc,
    )?;
    assert_eq!(aberto_rot.expor(), pendente.segredo_manual.expor());

    // Confirmação de reconfiguração dispara versao_seguranca += 1 + cascata CM-15
    let codigo_agora = gerar_totp_c3(pendente.segredo_manual.expor(), 1_700_000_030)?;
    let efeito = confirmar_ativacao_totp(
        &cofre,
        "admin@exemplo.invalid",
        &pendente.totp_pendente_enc,
        pendente.criado_em,
        pendente.expira_em,
        &codigo_agora,
        &ContextoConfirmacaoTotp {
            totp_ja_estava_ativo: true,
            totp_ultimo_passo_anterior: None,
            existem_outras_sessoes_ou_aparelhos_sem_2fa: false,
            agora_s: 1_700_000_030,
        },
    )?;
    assert!(efeito.incrementar_versao_seguranca);
    assert!(efeito.disparar_cascata_cm15);
    assert!(efeito.gravar_diario_a5_alterar_2fa);

    // Política: desativar último fator obrigatório -> 409 auth.ultimo_fator_obrigatorio
    let pol = PoliticaDoisPassos::default();
    assert!(pol.exigir_2fa_admin);
    assert!(!pol.permitir_lembrar_aparelho_admin);
    let Err(err_ult) =
        validar_desativacao_totp(PapelContaS4::Administrador, &pol, false, true, true)
    else {
        return Err("desativar último fator obrigatório deveria devolver 409".into());
    };
    assert_eq!(err_ult.status, 409);
    assert_eq!(err_ult.codigo, "auth.ultimo_fator_obrigatorio");
    // Com Passkey ativa, permite desativar TOTP
    assert!(validar_desativacao_totp(PapelContaS4::Administrador, &pol, true, true, true).is_ok());

    // Ligar exigir_2fa_equipe exige 2FA próprio do admin (409 caso contrário)
    let Err(err_pol) = validar_ativar_exigir_2fa_equipe(false, false) else {
        return Err("admin sem 2FA próprio não pode ligar exigir_2fa_equipe".into());
    };
    assert_eq!(err_pol.status, 409);
    assert!(validar_ativar_exigir_2fa_equipe(true, false).is_ok());

    // Aparelho lembrado: bloqueado para admin por padrão; máx. 10 despejando o mais antigo para usuário
    let mut ativos_admin: Vec<RegistroAparelhoLembrado> = Vec::new();
    let Err(err_adm_trust) = registrar_aparelho_lembrado(
        &mut ativos_admin,
        &pol,
        &ParametrosAparelhoLembrado {
            token_opaco: SegredoTexto::novo("trust_token_admin_00000000000000000000000001"),
            pessoa: "admin@exemplo.invalid".to_owned(),
            papel: PapelContaS4::Administrador,
            versao_seguranca: 1,
            epoca_seguranca_global: 1,
            ua_resumo: "Chrome".to_owned(),
            modo_cookie: ModoCookieWeb::ProducaoHttps,
            agora_s: 1000,
        },
    ) else {
        return Err("aparelho lembrado deveria ser bloqueado para admin por padrão".into());
    };
    assert_eq!(err_adm_trust.status, 403);

    let mut ativos_membro: Vec<RegistroAparelhoLembrado> = Vec::new();
    let mut primeiro_hash = String::new();
    for i in 0..11usize {
        let tok = format!("trust_token_membro_00000000000000000000_{i:02}");
        let res = registrar_aparelho_lembrado(
            &mut ativos_membro,
            &pol,
            &ParametrosAparelhoLembrado {
                token_opaco: SegredoTexto::novo(tok),
                pessoa: "membro@exemplo.invalid".to_owned(),
                papel: PapelContaS4::Usuario,
                versao_seguranca: 1,
                epoca_seguranca_global: 1,
                ua_resumo: "Safari".to_owned(),
                modo_cookie: ModoCookieWeb::ProducaoHttps,
                agora_s: 1_000 + (i as i64) * 10,
            },
        )?;
        if i == 0 {
            primeiro_hash = res.registro.token_hash.clone();
            assert!(res.set_cookie.starts_with("__Host-motor_mfa_trust="));
            assert!(res.despejados_token_hashes.is_empty());
        }
        if i == 10 {
            assert_eq!(res.despejados_token_hashes, vec![primeiro_hash.clone()]);
        }
    }
    assert_eq!(ativos_membro.len(), 10);

    // Nunca dispensa Nível 3, titular_reauth nem pareamento
    let ultimo_reg = ativos_membro.last().ok_or("lista vazia")?;
    let membro = conta_membro();
    assert!(
        validar_aparelho_lembrado(
            ultimo_reg,
            &membro,
            &pol,
            1,
            FinalidadeMfaTrust::LoginWeb,
            2000
        )
        .is_ok()
    );
    for proibida in [
        FinalidadeMfaTrust::AdminNivel3,
        FinalidadeMfaTrust::TitularReauth,
        FinalidadeMfaTrust::PareamentoAparelho,
    ] {
        let Err(e) = validar_aparelho_lembrado(ultimo_reg, &membro, &pol, 1, proibida, 2000) else {
            return Err("aparelho lembrado nunca pode dispensar N3/reauth/pareamento".into());
        };
        assert_eq!(e.status, 403);
    }
    // Expira aos 30 d
    assert!(
        validar_aparelho_lembrado(
            ultimo_reg,
            &membro,
            &pol,
            1,
            FinalidadeMfaTrust::LoginWeb,
            ultimo_reg.criado_em + TTL_APARELHO_LEMBRADO_S,
        )
        .is_err()
    );
    // `otpauth` recusa caracteres de controle
    assert!(
        gerar_otpauth_uri(
            "Emissor\nMal",
            "u@e.invalid",
            &codificar_base32_rfc4648(&segredo_20b)
        )
        .is_err()
    );
    // `cifrar_segredo_totp` rejeita segredo curto
    assert!(cifrar_segredo_totp(&cofre, "a@b.invalid", "MZXW6===").is_err());
    Ok(())
}

#[test]
fn c3_10_codigos_recuperacao_crockford_80bits_normalizacao_e_consumo_unico() -> Res {
    let bytes_10 = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32];
    let cod = codificar_crockford_80bits(&bytes_10);
    assert_eq!(cod.len(), 19); // XXXX-XXXX-XXXX-XXXX
    assert_eq!(decodificar_crockford_80bits(&cod)?, bytes_10);

    // Normalização tolerante: O/0, I/L/1, minúsculas, espaços e sem hífens
    assert_eq!(
        normalizar_codigo_recuperacao("oOiI-lL01-abcd efgh")?,
        "00111101ABCDEFGH"
    );
    // 'U' é proibido no alfabeto Crockford Base32
    assert!(normalizar_codigo_recuperacao("UUUU-0000-0000-0000").is_err());

    let mut entropias = Vec::new();
    for i in 0..10u8 {
        let mut c = [i.wrapping_add(1); 10];
        c[0] = i;
        let s = [i.wrapping_add(0x40); 16];
        entropias.push((c, s));
    }
    // Quantidade fora de 8..=10 falha
    assert!(
        gerar_lote_codigos_recuperacao_com_entropia(
            "membro@exemplo.invalid",
            "lote_0001",
            PEPPER_RECUPERACAO,
            &entropias[..7],
            10_000,
        )
        .is_err()
    );

    let mut lote = gerar_lote_codigos_recuperacao_com_entropia(
        "membro@exemplo.invalid",
        "lote_0001",
        PEPPER_RECUPERACAO,
        &entropias,
        10_000,
    )?;
    assert_eq!(lote.codigos_exibir_uma_vez.len(), 10);
    assert_eq!(lote.registros_banco.len(), 10);

    // Usa o primeiro código com caixa trocada e espaços extras
    let codigo_sujo = lote.codigos_exibir_uma_vez[0]
        .expor()
        .to_ascii_lowercase()
        .replace('-', " ")
        .replace('0', "o")
        .replace('1', "l");
    let res = consumir_codigo_recuperacao(
        &mut lote.registros_banco,
        PEPPER_RECUPERACAO,
        "membro@exemplo.invalid",
        &codigo_sujo,
        10_050,
    )?;
    assert_eq!(res.restantes, 9);
    assert_eq!(res.aviso_sino, "Código de recuperação utilizado · restam 9");

    // Reuso do mesmo código falha com 401
    let Err(err_reuso) = consumir_codigo_recuperacao(
        &mut lote.registros_banco,
        PEPPER_RECUPERACAO,
        "membro@exemplo.invalid",
        lote.codigos_exibir_uma_vez[0].expor(),
        10_060,
    ) else {
        return Err("código de recuperação não pode ser usado 2x".into());
    };
    assert_eq!(err_reuso.status, 401);

    // Regeneração exige titular_reauth e revoga todo o lote anterior
    assert!(
        revogar_codigos_recuperacao_anteriores(
            &mut lote.registros_banco,
            "membro@exemplo.invalid",
            false,
            10_100
        )
        .is_err()
    );
    let revogados = revogar_codigos_recuperacao_anteriores(
        &mut lote.registros_banco,
        "membro@exemplo.invalid",
        true,
        10_100,
    )?;
    assert_eq!(revogados, 9);
    // Código não usado mas revogado falha
    assert!(
        consumir_codigo_recuperacao(
            &mut lote.registros_banco,
            PEPPER_RECUPERACAO,
            "membro@exemplo.invalid",
            lote.codigos_exibir_uma_vez[1].expor(),
            10_110,
        )
        .is_err()
    );
    Ok(())
}

// =========================================================================
// 6. C3-11 + C3-12 + C3-13.2 — Passkey (UV, sign_count), N3 vs Titular e `revogar-todos`
// =========================================================================

#[test]
fn c3_11_passkey_uv_obrigatorio_e_clonagem_sign_count() -> Res {
    let cfg = cfg_webauthn_padrao();
    validar_config_webauthn(&cfg)?;
    let cofre = Cofre::novo(CHAVE_MESTRA_COFRE);
    let enc_pk = cifrar_passkey_json(&cofre, "admin@exemplo.invalid", r#"{"cred":"ok"}"#)?;
    assert!(enc_pk.starts_with("v2:"));
    assert!(
        cofre
            .abrir_no_escopo(
                &EscopoCofre::Personalizado {
                    escopo: "passkey".to_owned(),
                    id: "membro@exemplo.invalid".to_owned()
                },
                &enc_pk
            )
            .is_none()
    );

    // Recusa origens nativas (403)
    let Err(err_nativa) = criar_desafio_webauthn(
        "desafio_webauthn_login_128bits_0001",
        TipoDesafioWebAuthn::WebauthnLogin,
        Some("admin@exemplo.invalid"),
        "https://app.local.invalid",
        &cfg,
        10_000,
    ) else {
        return Err("origem nativa deveria ser bloqueada em WebAuthn".into());
    };
    assert_eq!(err_nativa.status, 403);

    let mut passkey = PasskeyRegistrada {
        id: "pky_01".to_owned(),
        pessoa: "admin@exemplo.invalid".to_owned(),
        credencial_id_b64: "credencial_passkey_id_0123456789".to_owned(),
        apelido: "YubiKey Principal".to_owned(),
        passkey_json_enc: enc_pk,
        aaguid: "00000000-0000-0000-0000-000000000000".to_owned(),
        sign_count: 5,
        suporta_uv: true,
        backup_eligivel: false,
        criado_em: 9_000,
        ultimo_uso_em: None,
        revogada_em: None,
    };
    let pub_meta = passkey.como_metadados_publicos();
    let meta_json = serde_json::to_string(&pub_meta)?;
    assert!(!meta_json.contains("v2:"));

    // UP=true com UV=false -> 403 auth.verificacao_usuario_obrigatoria
    let mut des1 = criar_desafio_webauthn(
        "desafio_webauthn_login_128bits_0002",
        TipoDesafioWebAuthn::WebauthnLogin,
        Some("admin@exemplo.invalid"),
        "https://portal.exemplo.invalid",
        &cfg,
        10_000,
    )?;
    let assercao_sem_uv = AssercaoWebAuthn {
        desafio_id: des1.id.clone(),
        origem_requisicao: "https://portal.exemplo.invalid".to_owned(),
        rp_id_assercao: "portal.exemplo.invalid".to_owned(),
        origem_assercao: "https://portal.exemplo.invalid".to_owned(),
        credencial_id_b64: passkey.credencial_id_b64.clone(),
        up: true,
        uv: false,
        sign_count: 6,
        assinatura_valida: true,
        acao_hash_no_challenge: None,
    };
    let Err(err_uv) = validar_assercao_webauthn_login(
        &cfg,
        &mut des1,
        &mut passkey,
        &assercao_sem_uv,
        true,
        10_010,
    ) else {
        return Err("UV=false deveria devolver 403".into());
    };
    assert_eq!(err_uv.status, 403);
    assert_eq!(err_uv.codigo, "auth.verificacao_usuario_obrigatoria");

    // Login válido avança sign_count 5 -> 6
    let mut assercao_ok = assercao_sem_uv;
    assercao_ok.uv = true;
    let res_ok =
        validar_assercao_webauthn_login(&cfg, &mut des1, &mut passkey, &assercao_ok, true, 10_020)?;
    assert_eq!(res_ok.mfa_metodo, MetodoMfaSessao::Passkey);
    assert_eq!(res_ok.sign_count_atualizado, 6);

    // sign_count estagnado (6 <= 6) -> 401 passkey.clonagem_suspeita + revogação + alerta crítico
    let mut des2 = criar_desafio_webauthn(
        "desafio_webauthn_login_128bits_0003",
        TipoDesafioWebAuthn::WebauthnLogin,
        Some("admin@exemplo.invalid"),
        "https://portal.exemplo.invalid",
        &cfg,
        10_050,
    )?;
    assercao_ok.desafio_id = des2.id.clone();
    let Err(err_clone) =
        validar_assercao_webauthn_login(&cfg, &mut des2, &mut passkey, &assercao_ok, true, 10_060)
    else {
        return Err("sign_count estagnado deveria disparar clonagem suspeita".into());
    };
    assert_eq!(err_clone.status, 401);
    assert_eq!(err_clone.codigo, "passkey.clonagem_suspeita");
    assert!(passkey.revogada_em.is_some());
    assert_eq!(
        err_clone
            .detalhes
            .as_deref()
            .and_then(|d| d.get("alerta_critico"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // Remoção da última Passkey com 2FA obrigatório e TOTP desligado -> 409
    let Err(err_rem) = validar_remocao_passkey(
        PapelContaS4::Administrador,
        &PoliticaDoisPassos::default(),
        false,
        1,
        true,
    ) else {
        return Err("remover última Passkey obrigatória deveria retornar 409".into());
    };
    assert_eq!(err_rem.status, 409);
    assert_eq!(err_rem.codigo, "auth.ultimo_fator_obrigatorio");
    Ok(())
}

#[test]
fn c3_12_e_c3_13_2_isolamento_nivel3_vs_titular_e_revogar_todos() -> Res {
    let resumo = r#"{"acao":"aparelhos.revogar_todos"}"#;
    let hash_n3 = calcular_acao_hash_confirmacao(
        TipoDesafioConfirmacao::AdminNivel3,
        "admin@exemplo.invalid",
        "aparelhos.revogar_todos",
        resumo,
    );
    let hash_tit = calcular_acao_hash_confirmacao(
        TipoDesafioConfirmacao::TitularReauth,
        "admin@exemplo.invalid",
        "aparelhos.revogar_todos",
        resumo,
    );
    // Domínio criptográfico isolado: mesmo payload gera hashes completamente distintos
    assert_ne!(hash_n3, hash_tit);

    // Desafio `titular_reauth` recusado em endpoint `admin_nivel3`
    let admin = conta_admin();
    let mut des_tit = DesafioConfirmacaoDom::criar(
        "desafio_titular_0000000000000001",
        TipoDesafioConfirmacao::TitularReauth,
        &admin.pessoa,
        "backup.restaurar",
        r#"{"backup_id":"bkp_20261202_01"}"#,
        120,
        1_000,
    )?;
    // Outro usuário não lê o resumo soberano
    assert!(
        des_tit
            .consultar_resumo_soberano("membro@exemplo.invalid", 1_010)
            .is_err()
    );
    assert_eq!(
        des_tit.consultar_resumo_soberano(&admin.pessoa, 1_010)?,
        r#"{"backup_id":"bkp_20261202_01"}"#
    );
    let Err(err_cross) = des_tit.confirmar_e_consumir(&PedidoConfirmarDesafio {
        tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
        conta: &admin,
        eh_cookie_web: true,
        escopo_aparelho: None,
        acao_codigo_esperado: "backup.restaurar",
        resumo_canonico_esperado: r#"{"backup_id":"bkp_20261202_01"}"#,
        metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
        em_primeiro_plano: true,
        agora_s: 1_020,
    }) else {
        return Err("titular_reauth nunca pode passar em admin_nivel3".into());
    };
    assert_eq!(err_cross.status, 403);
    assert_eq!(err_cross.codigo, "auth.dominio_desafio_invalido");

    // TOTP sozinho estritamente proibido em admin_nivel3
    let mut des_n3 = DesafioConfirmacaoDom::criar(
        "desafio_nivel3_00000000000000001",
        TipoDesafioConfirmacao::AdminNivel3,
        &admin.pessoa,
        "backup.restaurar",
        r#"{"backup_id":"bkp_20261202_01"}"#,
        120,
        1_000,
    )?;
    let Err(err_totp_n3) = des_n3.confirmar_e_consumir(&PedidoConfirmarDesafio {
        tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
        conta: &admin,
        eh_cookie_web: true,
        escopo_aparelho: None,
        acao_codigo_esperado: "backup.restaurar",
        resumo_canonico_esperado: r#"{"backup_id":"bkp_20261202_01"}"#,
        metodo: MetodoConfirmacao::TotpSozinho,
        em_primeiro_plano: true,
        agora_s: 1_020,
    }) else {
        return Err("TOTP sozinho não pode confirmar Nível 3".into());
    };
    assert_eq!(err_totp_n3.status, 403);
    assert_eq!(err_totp_n3.codigo, "auth.totp_proibido_nivel3");

    // Passkey com challenge vinculado em Nível 3 exige UV=true
    let cfg = cfg_webauthn_padrao();
    let mut pk_n3 = PasskeyRegistrada {
        id: "pky_n3".to_owned(),
        pessoa: admin.pessoa.clone(),
        credencial_id_b64: "credencial_n3_0123456789abcdef".to_owned(),
        apelido: "Admin Key".to_owned(),
        passkey_json_enc: "v2:1:sal:iv:tag:ct".to_owned(),
        aaguid: String::new(),
        sign_count: 10,
        suporta_uv: true,
        backup_eligivel: false,
        criado_em: 500,
        ultimo_uso_em: None,
        revogada_em: None,
    };
    let challenge_n3 =
        calcular_challenge_webauthn_confirmacao(des_n3.tipo, &des_n3.id, &des_n3.acao_hash_sha256);
    let assercao_n3_sem_uv = AssercaoWebAuthn {
        desafio_id: des_n3.id.clone(),
        origem_requisicao: cfg.rp_origin.clone(),
        rp_id_assercao: cfg.rp_id.clone(),
        origem_assercao: cfg.rp_origin.clone(),
        credencial_id_b64: pk_n3.credencial_id_b64.clone(),
        up: true,
        uv: false,
        sign_count: 11,
        assinatura_valida: true,
        acao_hash_no_challenge: Some(challenge_n3.clone()),
    };
    assert_eq!(
        validar_assercao_webauthn_confirmacao(
            &cfg,
            &des_n3,
            &mut pk_n3,
            &assercao_n3_sem_uv,
            1_025
        )
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "auth.verificacao_usuario_obrigatoria".to_owned()))
    );
    let mut assercao_n3_ok = assercao_n3_sem_uv;
    assercao_n3_ok.uv = true;
    validar_assercao_webauthn_confirmacao(&cfg, &des_n3, &mut pk_n3, &assercao_n3_ok, 1_025)?;

    // `revogar-todos` sob `titular_reauth`: funciona para membro e so_apps (fora de `leitura`)
    for conta_alvo in [conta_membro(), conta_so_apps()] {
        let mut des_rev = DesafioConfirmacaoDom::criar(
            "desafio_revogar_todos_0000000001",
            TipoDesafioConfirmacao::TitularReauth,
            &conta_alvo.pessoa,
            "aparelhos.revogar_todos",
            resumo,
            120,
            2_000,
        )?;
        // Aparelho `leitura` -> 403
        let Err(err_leit) = executar_revogar_todos_aparelhos(
            &conta_alvo,
            &mut des_rev,
            &PedidoRevogarTodosAparelhos {
                eh_cookie_web: false,
                escopo_aparelho: Some(EscopoAparelho::Leitura),
                resumo_canonico_json: resumo.to_owned(),
                metodo: MetodoConfirmacao::ChaveHardwareAparelho {
                    presenca_usuario: true,
                    escopo_aparelho: EscopoAparelho::Leitura,
                },
                em_primeiro_plano: true,
                agora_s: 2_010,
            },
        ) else {
            return Err("aparelho leitura não pode revogar-todos".into());
        };
        assert_eq!(err_leit.status, 403);

        // Em sessão Web/PWA sem Passkey (ou aparelho operacao) -> 200 + epoca_aparelhos += 1
        let ef = executar_revogar_todos_aparelhos(
            &conta_alvo,
            &mut des_rev,
            &PedidoRevogarTodosAparelhos {
                eh_cookie_web: true,
                escopo_aparelho: None,
                resumo_canonico_json: resumo.to_owned(),
                metodo: MetodoConfirmacao::SenhaETotpWeb {
                    conta_tem_passkey: false,
                },
                em_primeiro_plano: true,
                agora_s: 2_020,
            },
        )?;
        assert_eq!(ef.nova_epoca_aparelhos, 2);
        assert!(ef.preservar_sessao_web_atual);
        assert_eq!(
            ef.namespace_derrubar,
            format!("pessoa:{}:aparelhos", conta_alvo.pessoa)
        );
    }
    Ok(())
}

// =========================================================================
// 7. C3-14 + C3-15 — E-mail TLS/R12, Recuperação `#token=`, Rate-Limit e ENT-05
// =========================================================================

#[test]
fn c3_14_email_envio_tls_r12_e_recuperacao_senha_fail_closed() -> Res {
    let cofre = Cofre::novo(CHAVE_MESTRA_COFRE);

    // SMTP texto claro proibido
    let smtp_claro = ConfigEmailEnvioEntrada::SmtpTls {
        host: "smtp.resend.com".to_owned(),
        porta: 25,
        modo_tls: ModoTlsSmtp::TextoClaro,
        usuario: "resend".to_owned(),
        senha: SegredoTexto::novo("segredo-smtp-123"),
        remetente: "noreply@exemplo.invalid".to_owned(),
    };
    assert_eq!(
        validar_config_email_envio(&smtp_claro)
            .err()
            .map(|e| e.codigo),
        Some("email.tls_obrigatorio".to_owned())
    );

    // SMTP privado/interno bloqueado por R12
    for host_bad in [
        "127.0.0.1",
        "10.0.0.5",
        "169.254.169.254",
        "[::1]",
        "mail.internal",
        "smtp.local",
    ] {
        let smtp_bad = ConfigEmailEnvioEntrada::SmtpTls {
            host: host_bad.to_owned(),
            porta: 587,
            modo_tls: ModoTlsSmtp::StarttlsObrigatorio,
            usuario: "u".to_owned(),
            senha: SegredoTexto::novo("s"),
            remetente: "noreply@exemplo.invalid".to_owned(),
        };
        assert!(
            validar_config_email_envio(&smtp_bad).is_err(),
            "host SMTP deveria ser bloqueado: {host_bad}"
        );
    }

    // API HTTPS sob R12 (recusa http:// e destinos privados)
    for url_bad in [
        "http://api.resend.com/emails",
        "https://127.0.0.1/emails",
        "https://169.254.169.254/latest",
        "https://[::ffff:10.0.0.1]/emails",
        "https://user:pass@api.resend.com/emails",
        "https://mail.internal/emails",
        "https://mail.home.arpa/emails",
    ] {
        let api_bad = ConfigEmailEnvioEntrada::ApiHttps {
            endpoint_url: url_bad.to_owned(),
            api_key: SegredoTexto::novo("re_secret_123456"),
            remetente: "noreply@exemplo.invalid".to_owned(),
        };
        assert!(
            validar_config_email_envio(&api_bad).is_err(),
            "URL API deveria falhar: {url_bad}"
        );
    }

    let api_ok = ConfigEmailEnvioEntrada::ApiHttps {
        endpoint_url: "https://api.resend.com/emails".to_owned(),
        api_key: SegredoTexto::novo("re_secret_super_privado_999"),
        remetente: "noreply@exemplo.invalid".to_owned(),
    };
    // Falha no e-mail de teste impede persistência
    assert_eq!(
        preparar_persistencia_email_envio(&cofre, &api_ok, false)
            .err()
            .map(|e| e.status),
        Some(502)
    );
    let (pub_email, enc_email) = preparar_persistencia_email_envio(&cofre, &api_ok, true)?;
    assert!(enc_email.starts_with("v2:"));
    assert!(!serde_json::to_string(&pub_email)?.contains("re_secret_super_privado_999"));

    // Recuperação de senha: 404 quando desligado
    let mut lim = LimitadorRecuperacaoSenha::novo(32);
    let mut ped = PedidoSolicitarRecuperacao {
        email_envio_habilitado: false,
        origem_publica: "https://portal.exemplo.invalid".to_owned(),
        email: "membro@exemplo.invalid".to_owned(),
        ip_chave: "203.0.113.50/32".to_owned(),
        conta_estado: Some(EstadoConta::Ativa),
        pessoa_real: Some("membro@exemplo.invalid".to_owned()),
        id_registro_novo: "rec_1".to_owned(),
        token_opaco_novo: SegredoTexto::novo("tok_rec_256bits_0123456789abcdef0123456789"),
        agora_s: 100_000,
    };
    assert_eq!(
        processar_solicitar_recuperacao_senha(&mut lim, &ped)
            .err()
            .map(|e| e.status),
        Some(404)
    );

    // Ligado: resposta 200 neutra para conta existente, inexistente e suspensa; link só em #token=
    ped.email_envio_habilitado = true;
    let dec_ativa = processar_solicitar_recuperacao_senha(&mut lim, &ped)?;
    assert_eq!(
        dec_ativa.resposta_http_200.mensagem,
        MENSAGEM_RECUPERACAO_NEUTRA
    );
    let link = dec_ativa
        .link_fragmento
        .as_ref()
        .ok_or("link ausente")?
        .expor();
    assert!(link.contains("/redefinir-senha#token="));
    assert!(!link.contains("?token="));
    let mut reg_tok = dec_ativa.novo_registro.ok_or("registro ausente")?;
    assert_eq!(reg_tok.expira_em, 100_000 + TTL_TOKEN_RECUPERACAO_SENHA_S);

    let ped_inex = PedidoSolicitarRecuperacao {
        email: "naoexiste@exemplo.invalid".to_owned(),
        conta_estado: None,
        pessoa_real: None,
        agora_s: 100_010,
        ..ped.clone()
    };
    let dec_inex = processar_solicitar_recuperacao_senha(&mut lim, &ped_inex)?;
    assert_eq!(dec_inex.resposta_http_200, dec_ativa.resposta_http_200);
    assert!(dec_inex.novo_registro.is_none());

    // 3/conta/h -> 4ª devolve 429 + Retry-After (inclusive sob recuo de relógio)
    for i in 1..=2i64 {
        ped.agora_s = 100_000 + i * 10;
        processar_solicitar_recuperacao_senha(&mut lim, &ped)?;
    }
    // Recuo de relógio para antes do timestamp: continua bloqueado e Retry-After <= 3600
    ped.agora_s = 99_500;
    let Err(err_429_conta) = processar_solicitar_recuperacao_senha(&mut lim, &ped) else {
        return Err("4ª tentativa/conta/h deveria retornar 429 mesmo sob recuo".into());
    };
    assert_eq!(err_429_conta.status, 429);
    assert!(
        err_429_conta
            .retry_after_s
            .is_some_and(|r| (1..=3_600).contains(&r))
    );

    // 10/IP/h -> 11ª de contas diferentes no mesmo IP devolve 429
    let mut lim_ip = LimitadorRecuperacaoSenha::novo(16);
    for i in 0..10usize {
        lim_ip.verificar_e_registrar(
            &format!("u{i}@exemplo.invalid"),
            "198.51.100.7/32",
            false,
            200_000 + i as i64,
        )?;
    }
    let Err(err_429_ip) =
        lim_ip.verificar_e_registrar("u10@exemplo.invalid", "198.51.100.7/32", false, 200_020)
    else {
        return Err("11ª tentativa/IP/h deveria retornar 429".into());
    };
    assert_eq!(err_429_ip.status, 429);
    // Teto LRU respeitado sob rajada de e-mails inexistentes
    for i in 0..50usize {
        let _ = lim_ip.verificar_e_registrar(
            &format!("fake{i}@exemplo.invalid"),
            &format!("198.51.100.{}/32", 20 + i),
            false,
            200_100 + i as i64,
        );
    }
    assert!(lim_ip.total_chaves_inexistentes() <= 16);
    assert!(lim_ip.total_chaves_ip() <= 16);

    // Redefinição com token via CAS + versao_seguranca += 1; reuso recusado
    let ef_reset = redefinir_senha_com_token(
        &mut reg_tok,
        "tok_rec_256bits_0123456789abcdef0123456789",
        "NovaSenhaSuperForte!2026",
        100_500,
    )?;
    assert!(ef_reset.incrementar_versao_seguranca);
    assert!(ef_reset.revogar_todas_sessoes_web);
    assert!(ef_reset.revogar_todos_aparelhos);
    assert!(ef_reset.gravar_diario_a5_trocar_senha);
    assert!(
        redefinir_senha_com_token(
            &mut reg_tok,
            "tok_rec_256bits_0123456789abcdef0123456789",
            "OutraSenhaSuperForte!2026",
            100_600,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn c3_15_ent05_origens_conhecidas_20_90d_e_deduplicacao_rajada_429() -> Res {
    let mut rast = RastreadorAlertasAcesso::novo(64);
    let pessoa = "membro@exemplo.invalid";

    // 1º acesso histórico: grava sem emitir alerta
    let r1 = rast.registrar_autenticacao_sucesso(
        pessoa,
        "203.0.113.1/32",
        "Chrome/Linux",
        Some("BR"),
        1_000_000,
    );
    assert!(r1.primeiro_acesso_historico);
    assert!(r1.alerta.is_none());

    // Mesmo IP + UA dentro de 90 d -> sem alerta
    let r_rep = rast.registrar_autenticacao_sucesso(
        pessoa,
        "203.0.113.1/32",
        "Chrome/Linux",
        Some("BR"),
        1_000_500,
    );
    assert!(!r_rep.origem_nova);
    assert!(r_rep.alerta.is_none());

    // 19 origens novas (total = 20) geram alertas; a 21ª despeja a mais antiga (`ultimo_visto_em`)
    for i in 2..=21u32 {
        let r = rast.registrar_autenticacao_sucesso(
            pessoa,
            &format!("203.0.113.{i}/32"),
            "Firefox/Linux",
            Some("US"),
            1_000_600 + i64::from(i) * 100,
        );
        assert!(r.origem_nova);
        let alerta = r.alerta.ok_or("esperava alerta para origem nova")?;
        assert!(alerta.destinatarios_titular_e_admins);
        assert_eq!(alerta.pais.as_deref(), Some("US"));
        if i == 21 {
            assert_eq!(r.origens_despejadas, 1);
        }
    }
    let origens = rast.origens_da_pessoa(pessoa);
    assert_eq!(origens.len(), 20);
    assert!(!origens.iter().any(|o| o.ip_prefixo == "203.0.113.1/32"));

    // Reutilizar a origem mais antiga (`203.0.113.2/32`) renova `ultimo_visto_em`; a 22ª despeja `203.0.113.3/32`
    let r_renova = rast.registrar_autenticacao_sucesso(
        pessoa,
        "203.0.113.2/32",
        "Firefox/Linux",
        Some("US"),
        1_003_000,
    );
    assert!(r_renova.alerta.is_none());
    let r_22 = rast.registrar_autenticacao_sucesso(
        pessoa,
        "203.0.113.22/32",
        "Firefox/Linux",
        Some("BR"),
        1_003_100,
    );
    assert_eq!(r_22.origens_despejadas, 1);
    let origens_pos_22 = rast.origens_da_pessoa(pessoa);
    assert_eq!(origens_pos_22.len(), 20);
    assert!(
        origens_pos_22
            .iter()
            .any(|o| o.ip_prefixo == "203.0.113.2/32")
    );
    assert!(
        !origens_pos_22
            .iter()
            .any(|o| o.ip_prefixo == "203.0.113.3/32")
    );

    // Após 90 dias, origens vencem e origem antiga volta a gerar alerta
    let depois_90d = 1_000_000 + 91 * 86_400;
    let r_pos90 = rast.registrar_autenticacao_sucesso(
        pessoa,
        "203.0.113.21/32",
        "Firefox/Linux",
        None,
        depois_90d,
    );
    assert!(r_pos90.origem_nova);
    assert!(r_pos90.alerta.is_some());

    // Deduplicação de alerta de rajada 429 (máx. 1/conta/15 min; fail-closed sob recuo)
    assert!(
        rast.registrar_rajada_429(
            "inexistente@exemplo.invalid",
            false,
            "/entrar",
            "1.2.3.4/32",
            50_000
        )
        .is_none()
    );
    let a1 = rast.registrar_rajada_429(pessoa, true, "/entrar", "1.2.3.4/32", 50_000);
    assert!(a1.is_some());
    // Dentro de 15 min (899 s) ou com relógio voltado (49_900 s) -> suprimido
    assert!(
        rast.registrar_rajada_429(pessoa, true, "/entrar", "1.2.3.4/32", 50_899)
            .is_none()
    );
    assert!(
        rast.registrar_rajada_429(pessoa, true, "/entrar", "1.2.3.4/32", 49_900)
            .is_none()
    );
    // Aos 15 min (900 s) -> emite novamente
    assert!(
        rast.registrar_rajada_429(pessoa, true, "/entrar", "1.2.3.4/32", 50_900)
            .is_some()
    );
    Ok(())
}

// =========================================================================
// 8. C3-34..C3-36 — Backup R2: Escopo, HKDF, Chunks 1 MiB, Manifesto, SSRF R12 e Retenção
// =========================================================================

#[test]
fn c3_34_a_c3_36_backup_escopo_chunks_manifesto_ssrf_retencao_e_disco() -> Res {
    let versoes = VersoesEsquemaSuportadas {
        nucleo_min: 1,
        nucleo_max: 50,
        eventos_min: 1,
        eventos_max: 10,
        app_max: 100,
    };
    let mut tab_nucleo = BTreeMap::new();
    tab_nucleo.insert("auth_contas".to_owned(), 4);
    tab_nucleo.insert("areas".to_owned(), 2);
    let mut tab_eventos = BTreeMap::new();
    tab_eventos.insert("registro".to_owned(), 120);

    let nucleo_ok = ArtefatoCandidatoBackup {
        nome: "nucleo.db".to_owned(),
        tipo: TipoArtefatoBackup::BancoNucleo,
        caminho_rel: "nucleo.db".to_owned(),
        contem_chave_backup_mestra: false,
        integridade_sqlite: Some(RelatorioIntegridadeSqlite {
            nome_artefato: "nucleo.db".to_owned(),
            metodo_extracao: MetodoExtracaoSqlite::VacuumInto,
            integrity_check: "ok".to_owned(),
            foreign_key_violacoes: 0,
            user_version: 49,
            contagens_tabelas: tab_nucleo.clone(),
        }),
        sha256_conteudo: None,
    };
    let eventos_ok = ArtefatoCandidatoBackup {
        nome: "eventos.db".to_owned(),
        tipo: TipoArtefatoBackup::BancoEventos,
        caminho_rel: "eventos.db".to_owned(),
        contem_chave_backup_mestra: false,
        integridade_sqlite: Some(RelatorioIntegridadeSqlite {
            nome_artefato: "eventos.db".to_owned(),
            metodo_extracao: MetodoExtracaoSqlite::OnlineBackupApi,
            integrity_check: "ok".to_owned(),
            foreign_key_violacoes: 0,
            user_version: 2,
            contagens_tabelas: tab_eventos.clone(),
        }),
        sha256_conteudo: None,
    };

    assert!(
        validar_escopo_pre_empacotamento(&[nucleo_ok.clone(), eventos_ok.clone()], &versoes)
            .is_ok()
    );
    assert!(eh_artefato_busca_db("dados/busca.db"));

    // Recusa busca.db, chave mestra e cópia crua
    let busca_bad = ArtefatoCandidatoBackup {
        nome: "busca.db".to_owned(),
        tipo: TipoArtefatoBackup::BancoApp,
        caminho_rel: "busca.db".to_owned(),
        contem_chave_backup_mestra: false,
        integridade_sqlite: nucleo_ok.integridade_sqlite.clone(),
        sha256_conteudo: None,
    };
    assert_eq!(
        validar_escopo_pre_empacotamento(
            &[nucleo_ok.clone(), eventos_ok.clone(), busca_bad],
            &versoes
        )
        .err()
        .map(|e| e.codigo),
        Some("backup.busca_db_excluido".to_owned())
    );

    let chave_bad = ArtefatoCandidatoBackup {
        nome: "config.enc".to_owned(),
        tipo: TipoArtefatoBackup::ConfigCifrada,
        caminho_rel: "chave_backup_mestra.key".to_owned(),
        contem_chave_backup_mestra: true,
        integridade_sqlite: None,
        sha256_conteudo: None,
    };
    assert_eq!(
        validar_escopo_pre_empacotamento(
            &[nucleo_ok.clone(), eventos_ok.clone(), chave_bad],
            &versoes
        )
        .err()
        .map(|e| e.codigo),
        Some("backup.chave_mestra_proibida_no_artefato".to_owned())
    );

    let mut copia_crua = nucleo_ok.clone();
    if let Some(ref mut rel) = copia_crua.integridade_sqlite {
        rel.metodo_extracao = MetodoExtracaoSqlite::CopiaCruaArquivo;
    }
    assert_eq!(
        validar_escopo_pre_empacotamento(&[copia_crua, eventos_ok], &versoes)
            .err()
            .map(|e| e.codigo),
        Some("backup.copia_crua_proibida".to_owned())
    );

    // Conteúdo incremental content-addressed deduplica por SHA-256
    let sha_a = sha256_hex(b"anexo-a");
    let sha_b = sha256_hex(b"anexo-b");
    let mut ja_no_bucket = HashSet::new();
    ja_no_bucket.insert(sha_a.clone());
    let novos = filtrar_conteudo_incremental_novo(
        &[
            ("drive/a.bin".to_owned(), sha_a),
            ("drive/b.bin".to_owned(), sha_b.clone()),
            ("drive/b_dup.bin".to_owned(), sha_b.clone()),
        ],
        &ja_no_bucket,
    );
    assert_eq!(novos, vec![("drive/b.bin".to_owned(), sha_b)]);

    // HKDF-SHA256 + AES-256-GCM em chunks (incluindo artefato > 1 MiB) + anti-truncamento/reordenação
    let chave_mestra = ChaveBackupMestra::nova(vec![0x42u8; 32])?;
    let sal = [0x11u8; 32];
    let nonce_nucleo = [0x22u8; 12];
    let nonce_eventos = [0x23u8; 12];
    let backup_id = "bkp_20261202_040000";
    let chaves = derivar_chaves_snapshot(&chave_mestra, &sal, backup_id)?;
    assert_ne!(chaves.k_cifra(), chaves.k_manifesto());
    assert_ne!(
        derivar_nonce_chunk(&nonce_nucleo, 0),
        derivar_nonce_chunk(&nonce_nucleo, 1)
    );
    assert_eq!(
        construir_aad_chunk(backup_id, "nucleo.db", 2, true)?,
        "v1:bkp_20261202_040000:nucleo.db:2:1"
    );

    // Roundtrip real com chunks de 1 MiB (> 1 MiB = 2 chunks)
    let dados_grandes: Vec<u8> = (0..1_100_000usize).map(|i| (i % 251) as u8).collect();
    let cif_grande = cifrar_artefato_em_chunks(
        &chaves,
        backup_id,
        "nucleo.db",
        TipoArtefatoBackup::BancoNucleo,
        &nonce_nucleo,
        &dados_grandes,
        TAMANHO_CHUNK_BACKUP_BYTES,
    )?;
    assert_eq!(cif_grande.chunks.len(), 2);
    assert!(!cif_grande.chunks[0].eh_ultimo);
    assert!(cif_grande.chunks[1].eh_ultimo);
    let dec_grande = decifrar_artefato_em_chunks(
        &chaves,
        backup_id,
        &cif_grande.entrada_manifesto,
        &cif_grande.chunks,
    )?;
    assert_eq!(dec_grande, dados_grandes);

    // Ataques de truncamento, reordenação e adulteração de 1 bit em chunk pequeno (4 chunks)
    let dados_3 = vec![0xABu8; 200];
    let cif_3 = cifrar_artefato_em_chunks(
        &chaves,
        backup_id,
        "eventos.db",
        TipoArtefatoBackup::BancoEventos,
        &nonce_eventos,
        &dados_3,
        64,
    )?;
    assert_eq!(cif_3.chunks.len(), 4);

    // (a) Remover último chunk (truncamento)
    assert!(
        decifrar_artefato_em_chunks(
            &chaves,
            backup_id,
            &cif_3.entrada_manifesto,
            &cif_3.chunks[..3],
        )
        .is_err()
    );
    // (b) Mesmo tentando forjar `eh_ultimo = true` no chunk 0, o AAD AES-256-GCM recusa!
    let mut chunk0_truncado = cif_3.chunks[0].clone();
    chunk0_truncado.eh_ultimo = true;
    let mut entrada_forjada = cif_3.entrada_manifesto.clone();
    entrada_forjada.chunks_qtd = 1;
    assert!(
        decifrar_artefato_em_chunks(
            &chaves,
            backup_id,
            &entrada_forjada,
            std::slice::from_ref(&chunk0_truncado),
        )
        .is_err()
    );
    let aad_chunk0_ult = construir_aad_chunk(backup_id, "eventos.db", 0, true)?;
    let k_eventos = derivar_chave_artefato(&chaves, "eventos.db")?;
    assert!(
        aes256_gcm_decifrar(
            &k_eventos,
            &derivar_nonce_chunk(&nonce_eventos, 0),
            aad_chunk0_ult.as_bytes(),
            &chunk0_truncado.ciphertext,
            &chunk0_truncado.tag,
        )
        .is_err()
    );
    // (c) Trocar ordem de 2 chunks
    let mut trocados = cif_3.chunks.clone();
    trocados.swap(0, 1);
    assert!(
        decifrar_artefato_em_chunks(&chaves, backup_id, &cif_3.entrada_manifesto, &trocados)
            .is_err()
    );
    // (d) Adulterar 1 bit no ciphertext do chunk 1
    let mut bitflip = cif_3.chunks.clone();
    bitflip[1].ciphertext[0] ^= 0x01;
    assert!(
        decifrar_artefato_em_chunks(&chaves, backup_id, &cif_3.entrada_manifesto, &bitflip)
            .is_err()
    );

    // Manifesto assinado e adulteração de 1 byte recusada antes de qualquer chunk
    let manifesto = assinar_manifesto_backup(
        CorpoManifestoBackup {
            versao_formato: VERSAO_FORMATO_BACKUP,
            backup_id: backup_id.to_owned(),
            criado_em: 1_760_000_000,
            versao_nucleo: "0.1.0".to_owned(),
            sal_backup_b64: codificar_base64_url_sem_pad(&sal),
            nonce_base_b64: None,
            artefatos: vec![
                cif_3.entrada_manifesto.clone(),
                cif_grande.entrada_manifesto.clone(),
            ],
        },
        &chaves,
    )?;
    assert!(verificar_manifesto_backup(&manifesto, &chave_mestra).is_ok());

    let mut manifesto_adulterado = manifesto.clone();
    manifesto_adulterado.criado_em += 1;
    let Err(err_hmac) = verificar_manifesto_backup(&manifesto_adulterado, &chave_mestra) else {
        return Err("manifesto adulterado deveria falhar HMAC".into());
    };
    assert_eq!(err_hmac.status, 422);
    assert_eq!(err_hmac.codigo, "backup.manifesto_hmac_invalido");

    // SSRF R12 no endpoint R2
    assert_eq!(
        validar_endpoint_r2_ssrf("https://conta123.r2.cloudflarestorage.com/")?,
        "https://conta123.r2.cloudflarestorage.com"
    );
    for endpoint_bad in [
        "http://conta123.r2.cloudflarestorage.com",
        "https://127.0.0.1:9000",
        "https://10.0.0.1",
        "https://172.16.0.5",
        "https://192.168.1.10",
        "https://169.254.169.254/latest",
        "https://[::1]",
        "https://[fc00::1]",
        "https://[fe80::1]",
        "https://[::ffff:127.0.0.1]",
        "https://user:pass@conta123.r2.cloudflarestorage.com",
        "https://minio.local",
        "https://r2.internal",
        "https://r2.home.arpa",
        "https://1.0.0.127.in-addr.arpa",
    ] {
        assert!(
            validar_endpoint_r2_ssrf(endpoint_bad).is_err(),
            "endpoint R2 deveria ser bloqueado por R12: {endpoint_bad}"
        );
    }

    // Config R2: bucket público recusado; credenciais cifradas em v2 e redigidas
    let cofre = Cofre::novo(CHAVE_MESTRA_COFRE);
    let mut cfg_r2 = ConfigBackupR2Entrada {
        endpoint_url: "https://conta123.r2.cloudflarestorage.com".to_owned(),
        bucket: "backups-nucleo-privado".to_owned(),
        bucket_privado: false,
        prefixo: "nucleo/".to_owned(),
        access_key_id: SegredoTexto::novo("AKIA_R2_SEGREDO_001"),
        secret_access_key: SegredoTexto::novo("SECRET_R2_MUITO_PRIVADO_999"),
        retencao: PoliticaRetencaoBackup::default(),
    };
    assert!(preparar_config_backup_r2(&cofre, &cfg_r2, true).is_err());
    cfg_r2.bucket_privado = true;
    assert!(preparar_config_backup_r2(&cofre, &cfg_r2, false).is_err());
    let (pub_r2, enc_r2) = preparar_config_backup_r2(&cofre, &cfg_r2, true)?;
    assert!(enc_r2.starts_with("v2:"));
    let pub_r2_json = serde_json::to_string(&pub_r2)?;
    assert!(!pub_r2_json.contains("AKIA_R2_SEGREDO_001"));
    assert!(!pub_r2_json.contains("SECRET_R2_MUITO_PRIVADO_999"));

    // Retenção determinística 14 diários / 8 semanais / 6 mensais
    let base_dia = 1_760_000_000i64 - (1_760_000_000i64 % 86_400) + 14_400; // 04:00 UTC
    let mut snaps = Vec::new();
    for dia in 0..240i64 {
        snaps.push(SnapshotRetencao {
            backup_id: format!("bkp_dia_{dia:04}_0000"),
            criado_em: base_dia - dia * 86_400,
        });
    }
    let plano = planejar_retencao_r2(&snaps, &PoliticaRetencaoBackup::default())?;
    // 14 diários mais recentes todos mantidos; retenção total <= 14 + 8 + 6 = 28 e >= 14
    assert!(plano.manter.len() >= 14 && plano.manter.len() <= 28);
    assert_eq!(plano.manter.len() + plano.remover.len(), 240);
    for dia in 0..14 {
        assert!(plano.manter.contains(&format!("bkp_dia_{dia:04}_0000")));
    }

    // Pausa de retrato local em disco >= 85%
    assert_eq!(
        avaliar_retrato_local_disco(84),
        DecisaoRetratoLocal::Executar { retencao_dias: 14 }
    );
    assert_eq!(
        avaliar_retrato_local_disco(85),
        DecisaoRetratoLocal::PausadoPorDiscoCheio {
            uso_disco_pct: 85,
            limiar_pct: 85,
            emitir_aviso_admin: true,
        }
    );
    Ok(())
}

// =========================================================================
// 9. C3-37 + C3-38 — Restauração 7 Etapas e Diário A5 ("revogar -> voltar -> ir de novo")
// =========================================================================

#[test]
fn c3_37_e_c3_38_restauracao_7_etapas_e_diario_a5_integro_vs_adulterado() -> Res {
    let chave_mestra = ChaveBackupMestra::nova(vec![0x55u8; 32])?;
    let chave_a5 = ChaveDiarioA5::nova(vec![0x77u8; 32])?;
    let sal = [0x33u8; 32];
    let nonce_nucleo = [0x44u8; 12];
    let nonce_eventos = [0x45u8; 12];
    let backup_id = "bkp_20261202_040001";
    let snapshot_ts = 1_760_000_000i64;
    let chaves = derivar_chaves_snapshot(&chave_mestra, &sal, backup_id)?;

    let mut contagens_nucleo = BTreeMap::new();
    contagens_nucleo.insert("auth_contas".to_owned(), 3);
    contagens_nucleo.insert("sessoes_dispositivo".to_owned(), 2);
    let mut contagens_eventos = BTreeMap::new();
    contagens_eventos.insert("registro".to_owned(), 50);

    let mut art_nucleo = cifrar_artefato_em_chunks(
        &chaves,
        backup_id,
        "nucleo.db",
        TipoArtefatoBackup::BancoNucleo,
        &nonce_nucleo,
        b"conteudo-sqlite-nucleo-simulado-valido",
        16,
    )?;
    art_nucleo.entrada_manifesto.user_version = Some(49);
    art_nucleo.entrada_manifesto.contagens_tabelas = Some(contagens_nucleo.clone());

    let mut art_eventos = cifrar_artefato_em_chunks(
        &chaves,
        backup_id,
        "eventos.db",
        TipoArtefatoBackup::BancoEventos,
        &nonce_eventos,
        b"conteudo-sqlite-eventos-simulado-valido",
        16,
    )?;
    art_eventos.entrada_manifesto.user_version = Some(2);
    art_eventos.entrada_manifesto.contagens_tabelas = Some(contagens_eventos.clone());

    let manifesto = assinar_manifesto_backup(
        CorpoManifestoBackup {
            versao_formato: VERSAO_FORMATO_BACKUP,
            backup_id: backup_id.to_owned(),
            criado_em: snapshot_ts,
            versao_nucleo: "0.1.0".to_owned(),
            sal_backup_b64: codificar_base64_url_sem_pad(&sal),
            nonce_base_b64: None,
            artefatos: vec![
                art_nucleo.entrada_manifesto.clone(),
                art_eventos.entrada_manifesto.clone(),
            ],
        },
        &chaves,
    )?;

    let mut chunks_mapa = BTreeMap::new();
    chunks_mapa.insert("nucleo.db".to_owned(), art_nucleo.chunks.clone());
    chunks_mapa.insert("eventos.db".to_owned(), art_eventos.chunks.clone());

    let versoes = VersoesEsquemaSuportadas {
        nucleo_min: 1,
        nucleo_max: 50,
        eventos_min: 1,
        eventos_max: 5,
        app_max: 50,
    };
    let relatorios_ok = vec![
        RelatorioIntegridadeSqlite {
            nome_artefato: "nucleo.db".to_owned(),
            metodo_extracao: MetodoExtracaoSqlite::VacuumInto,
            integrity_check: "ok".to_owned(),
            foreign_key_violacoes: 0,
            user_version: 49,
            contagens_tabelas: contagens_nucleo.clone(),
        },
        RelatorioIntegridadeSqlite {
            nome_artefato: "eventos.db".to_owned(),
            metodo_extracao: MetodoExtracaoSqlite::VacuumInto,
            integrity_check: "ok".to_owned(),
            foreign_key_violacoes: 0,
            user_version: 2,
            contagens_tabelas: contagens_eventos.clone(),
        },
    ];

    // Monta cadeia A5 cobrindo eventos antes e depois do snapshot (todas as 8 classes fechadas!)
    let mut entradas_a5 = Vec::new();
    let mut ultimo_seq = 0u64;
    let mut ultimo_hmac = HMAC_GENESE_A5.to_owned();
    let eventos_seq = vec![
        // seq 1: anterior ao snapshot (não precisa reaplicar, mas entra na verificação da cadeia)
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::Alterar2fa,
            pessoa: "admin@exemplo.invalid".to_owned(),
            alvo_id: String::new(),
            nova_versao_seguranca: Some(2),
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts - 500,
        },
        // seq 2..=8: pós-snapshot (devem ser reaplicados em ordem)
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::RevogarAparelho,
            pessoa: "conta_a@exemplo.invalid".to_owned(),
            alvo_id: "dev_roubado_01".to_owned(),
            nova_versao_seguranca: None,
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts + 10,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::TrocarSenha,
            pessoa: "conta_b@exemplo.invalid".to_owned(),
            alvo_id: String::new(),
            nova_versao_seguranca: Some(2),
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts + 20,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::RevogarSessaoWeb,
            pessoa: "conta_c@exemplo.invalid".to_owned(),
            alvo_id: "sess_hash_antiga_c".to_owned(),
            nova_versao_seguranca: None,
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts + 30,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::RevogarTodosAparelhos,
            pessoa: "conta_a@exemplo.invalid".to_owned(),
            alvo_id: String::new(),
            nova_versao_seguranca: None,
            nova_epoca_aparelhos: Some(3),
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts + 40,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::AlterarPapel,
            pessoa: "conta_b@exemplo.invalid".to_owned(),
            alvo_id: String::new(),
            nova_versao_seguranca: Some(3),
            nova_epoca_aparelhos: None,
            novo_papel: Some(PapelContaS4::Usuario),
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts + 50,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::AlterarEscopoAcesso,
            pessoa: "conta_b@exemplo.invalid".to_owned(),
            alvo_id: String::new(),
            nova_versao_seguranca: Some(4),
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: Some(EscopoAcesso::SoApps),
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts + 60,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::SuspenderConta,
            pessoa: "conta_c@exemplo.invalid".to_owned(),
            alvo_id: String::new(),
            nova_versao_seguranca: Some(2),
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts + 70,
        },
    ];
    for ev in &eventos_seq {
        let ent = acrescentar_entrada_diario_a5(&chave_a5, ultimo_seq, &ultimo_hmac, ev)?;
        ultimo_seq = ent.seq;
        ultimo_hmac = ent.cadeia_hmac_sha256.clone();
        entradas_a5.push(ent);
    }
    let jsonl_integro = serializar_jsonl_diario_a5(&entradas_a5)?;

    // Exige confirmar_substituicao: true e Nível 3
    assert!(MaquinaRestauracaoBackup::iniciar(backup_id, false, true).is_err());
    assert!(MaquinaRestauracaoBackup::iniciar(backup_id, true, false).is_err());

    // Ciclo completo das 7 etapas (diário A5 íntegro)
    let mut maq = MaquinaRestauracaoBackup::iniciar(backup_id, true, true)?;
    // Pular etapa 1 -> conflito
    assert_eq!(
        maq.etapa2_autenticar_manifesto(manifesto.clone(), &chave_mestra)
            .err()
            .map(|e| e.codigo),
        Some("backup.etapa_fora_de_ordem".to_owned())
    );
    // Staging 0755 recusado
    assert!(
        maq.etapa1_validar_staging(&ContextoStagingRestauracao {
            modo_dir_staging: 0o755,
            aberto_com_o_nofollow: true,
            mesmo_filesystem_dados: true,
        })
        .is_err()
    );
    maq.etapa1_validar_staging(&ContextoStagingRestauracao {
        modo_dir_staging: 0o700,
        aberto_com_o_nofollow: true,
        mesmo_filesystem_dados: true,
    })?;
    maq.etapa2_autenticar_manifesto(manifesto.clone(), &chave_mestra)?;
    let mut arq_nucleo_staging = tempfile::tempfile()?;
    maq.etapa3_decifrar_artefatos_streaming(chunks_mapa.len(), |entrada| {
        let chunks = chunks_mapa.get(&entrada.nome).ok_or_else(|| {
            nucleo_equipe::c3::ErroC3::improprio("backup.artefato_ausente", "ausente")
        })?;
        let destino: Box<dyn Write> = if entrada.nome == "nucleo.db" {
            let copia = arq_nucleo_staging.try_clone().map_err(|_| {
                nucleo_equipe::c3::ErroC3::improprio("backup.escrita_stream_falhou", "clone")
            })?;
            Box::new(copia)
        } else {
            Box::new(io::sink())
        };
        Ok((LeitorChunksSlice::novo(chunks), destino))
    })?;
    assert_eq!(maq.artefatos_decifrados_qtd(), 2);
    arq_nucleo_staging.seek(SeekFrom::Start(0))?;
    let mut nucleo_decifrado_staging = Vec::new();
    arq_nucleo_staging.read_to_end(&mut nucleo_decifrado_staging)?;
    assert_eq!(
        nucleo_decifrado_staging.as_slice(),
        b"conteudo-sqlite-nucleo-simulado-valido"
    );

    // user_version desconhecido ou contagem divergente recusa antes da troca
    let mut rel_uv_bad = relatorios_ok.clone();
    rel_uv_bad[0].user_version = 999;
    assert_eq!(
        maq.etapa4_verificar_bancos_sqlite(&rel_uv_bad, &versoes)
            .err()
            .map(|e| e.codigo),
        Some("backup.user_version_desconhecido".to_owned())
    );
    let mut rel_cnt_bad = relatorios_ok.clone();
    rel_cnt_bad[0]
        .contagens_tabelas
        .insert("auth_contas".to_owned(), 2);
    assert_eq!(
        maq.etapa4_verificar_bancos_sqlite(&rel_cnt_bad, &versoes)
            .err()
            .map(|e| e.codigo),
        Some("backup.contagens_tabelas_divergentes".to_owned())
    );

    maq.etapa4_verificar_bancos_sqlite(&relatorios_ok, &versoes)?;
    maq.etapa5_registrar_reconstrucao_busca_fts(true)?;
    let acao_a5 = maq.etapa6_avaliar_diario_a5(&chave_a5, Some(&jsonl_integro), true, 1, 1)?;
    let AcaoPosRestauracao::ReaplicarEntradas {
        ref entradas,
        ultimo_seq_verificado,
    } = acao_a5
    else {
        return Err("diário íntegro deveria reaplicar entradas".into());
    };
    assert_eq!(ultimo_seq_verificado, 8);
    assert_eq!(entradas.len(), 7); // seq 2..=8 (seq > seq_snapshot)

    // Simula reaplicação sobre o snapshot (TC3-32 "revogar -> voltar -> ir de novo")
    let mut base_restaurada = EstadoBaseRestaurada {
        epoca_seguranca_global: 1,
        contas: BTreeMap::from([
            (
                "conta_a@exemplo.invalid".to_owned(),
                EstadoContaRestaurada {
                    pessoa: "conta_a@exemplo.invalid".to_owned(),
                    papel: PapelContaS4::Usuario,
                    escopo_acesso: EscopoAcesso::Completo,
                    estado: EstadoConta::Ativa,
                    versao_seguranca: 1,
                    epoca_aparelhos: 1,
                    senha_hash_ativo: None,
                    redefinicao_senha_obrigatoria: false,
                    totp_segredo_enc_ativo: None,
                    totp_ativo: false,
                    reenrollment_2fa_obrigatorio: false,
                    aparelhos_revogados: BTreeSet::new(),
                    sessoes_web_revogadas: BTreeSet::new(),
                },
            ),
            (
                "conta_b@exemplo.invalid".to_owned(),
                EstadoContaRestaurada {
                    pessoa: "conta_b@exemplo.invalid".to_owned(),
                    papel: PapelContaS4::Administrador,
                    escopo_acesso: EscopoAcesso::Completo,
                    estado: EstadoConta::Ativa,
                    versao_seguranca: 1,
                    epoca_aparelhos: 1,
                    senha_hash_ativo: Some(hash_argon2id_exemplo(1)),
                    redefinicao_senha_obrigatoria: false,
                    totp_segredo_enc_ativo: None,
                    totp_ativo: false,
                    reenrollment_2fa_obrigatorio: false,
                    aparelhos_revogados: BTreeSet::new(),
                    sessoes_web_revogadas: BTreeSet::new(),
                },
            ),
            (
                "conta_c@exemplo.invalid".to_owned(),
                EstadoContaRestaurada {
                    pessoa: "conta_c@exemplo.invalid".to_owned(),
                    papel: PapelContaS4::Usuario,
                    escopo_acesso: EscopoAcesso::Completo,
                    estado: EstadoConta::Ativa,
                    versao_seguranca: 1,
                    epoca_aparelhos: 1,
                    senha_hash_ativo: None,
                    redefinicao_senha_obrigatoria: false,
                    totp_segredo_enc_ativo: None,
                    totp_ativo: false,
                    reenrollment_2fa_obrigatorio: false,
                    aparelhos_revogados: BTreeSet::new(),
                    sessoes_web_revogadas: BTreeSet::new(),
                },
            ),
        ]),
    };
    let aplicadas = aplicar_acao_pos_restauracao_a5(&mut base_restaurada, &acao_a5)?;
    assert_eq!(aplicadas, 7);
    assert_eq!(base_restaurada.epoca_seguranca_global, 1);
    assert!(
        base_restaurada.contas["conta_a@exemplo.invalid"]
            .aparelhos_revogados
            .contains("dev_roubado_01")
    );
    assert_eq!(
        base_restaurada.contas["conta_a@exemplo.invalid"].epoca_aparelhos,
        3
    );
    assert_eq!(
        base_restaurada.contas["conta_b@exemplo.invalid"].versao_seguranca,
        4
    );
    assert_eq!(
        base_restaurada.contas["conta_b@exemplo.invalid"].papel,
        PapelContaS4::Usuario
    );
    assert_eq!(
        base_restaurada.contas["conta_b@exemplo.invalid"].escopo_acesso,
        EscopoAcesso::SoApps
    );
    assert_eq!(
        base_restaurada.contas["conta_c@exemplo.invalid"].estado,
        EstadoConta::Suspensa
    );
    assert!(
        base_restaurada.contas["conta_c@exemplo.invalid"]
            .sessoes_web_revogadas
            .contains("sess_hash_antiga_c")
    );

    let resumo_final = maq.etapa7_concluir_troca_atomica(&ContextoTrocaAtomicaRestauracao {
        copia_anterior_preservada: true,
        troca_atomica_rename_ok: true,
        saude_http_status: 200,
        integrity_check_pos_troca: "ok".to_owned(),
        duracao_total_s: 28,
    })?;
    assert_eq!(maq.etapa_atual(), EtapaRestauracao::Etapa7Concluida);
    assert!(resumo_final.dentro_meta_p9_300s);
    assert_eq!(resumo_final.bancos_verificados_qtd, 2);

    // Diário A5 ausente, truncado ou adulterado -> FORÇA IncrementarEpocaSegurancaGlobal (+1)
    let acao_ausente = avaliar_diario_a5_pos_restauracao(&chave_a5, None, true, snapshot_ts, 1, 7);
    assert_eq!(
        acao_ausente,
        AcaoPosRestauracao::IncrementarEpocaSegurancaGlobal {
            nova_epoca_seguranca_global: 8,
            motivo: MotivoInvalidacaoEpocaA5::DiarioAusente,
            invalidar_todas_sessoes_e_tokens: true,
        }
    );

    let jsonl_truncado = serializar_jsonl_diario_a5(&entradas_a5[..1])?;
    let acao_trunc = avaliar_diario_a5_pos_restauracao(
        &chave_a5,
        Some(&jsonl_truncado),
        true,
        snapshot_ts,
        3,
        7,
    );
    assert_eq!(
        acao_trunc,
        AcaoPosRestauracao::IncrementarEpocaSegurancaGlobal {
            nova_epoca_seguranca_global: 8,
            motivo: MotivoInvalidacaoEpocaA5::DiarioTruncado,
            invalidar_todas_sessoes_e_tokens: true,
        }
    );

    let mut entradas_adulteradas = entradas_a5.clone();
    entradas_adulteradas[3].cadeia_hmac_sha256 =
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned();
    let jsonl_hmac_bad = serializar_jsonl_diario_a5(&entradas_adulteradas)?;
    let acao_hmac_bad = avaliar_diario_a5_pos_restauracao(
        &chave_a5,
        Some(&jsonl_hmac_bad),
        true,
        snapshot_ts,
        1,
        7,
    );
    assert_eq!(
        acao_hmac_bad,
        AcaoPosRestauracao::IncrementarEpocaSegurancaGlobal {
            nova_epoca_seguranca_global: 8,
            motivo: MotivoInvalidacaoEpocaA5::CadeiaHmacQuebrada,
            invalidar_todas_sessoes_e_tokens: true,
        }
    );

    // Aplicando na base restaurada, epoca_seguranca_global sobe e invalida 100% das sessões/tokens
    aplicar_acao_pos_restauracao_a5(&mut base_restaurada, &acao_hmac_bad)?;
    assert_eq!(base_restaurada.epoca_seguranca_global, 8);
    Ok(())
}

// =========================================================================
// 10. Higiene `C3-43`: 100% `snake_case`, `deny_unknown_fields` e `Debug` `[REDACTED]`
// =========================================================================

#[test]
fn c3_43_snake_case_deny_unknown_fields_e_debug_redacted() -> Res {
    // 1. `deny_unknown_fields` nos envelopes de entrada
    assert!(
        serde_json::from_str::<EnvelopeEntrarWeb>(
            r#"{"pessoa":"a@b.invalid","senha":"123","extra":true}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EnvelopeVerificarDoisPassos>(
            r#"{"desafio_id":"x","desconhecido":1}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EnvelopeRecuperarSenha>(r#"{"email":"a@b.invalid","extra":1}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<EnvelopeRedefinirSenha>(
            r#"{"token":"t","nova_senha":"s","extra":1}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EnvelopeRestaurarBackup>(
            r#"{"backup_id":"bkp_1234567890","chave_backup_b64":"abc","confirmar_substituicao":true,"extra":1}"#
        )
        .is_err()
    );

    // 2. `Debug` `[REDACTED]` em todos os tipos com segredos
    let ent_login: EnvelopeEntrarWeb =
        serde_json::from_str(r#"{"pessoa":"a@b.invalid","senha":"SENHA_ULTRA_SECRETA_XYZ"}"#)?;
    assert!(!format!("{ent_login:?}").contains("SENHA_ULTRA_SECRETA_XYZ"));
    assert!(format!("{ent_login:?}").contains("[REDACTED]"));

    let ent_reset: EnvelopeRedefinirSenha = serde_json::from_str(
        r#"{"token":"TOKEN_SECRETO_123","nova_senha":"NOVA_SENHA_SECRETA_456"}"#,
    )?;
    let dbg_reset = format!("{ent_reset:?}");
    assert!(!dbg_reset.contains("TOKEN_SECRETO_123"));
    assert!(!dbg_reset.contains("NOVA_SENHA_SECRETA_456"));
    assert!(dbg_reset.contains("[REDACTED]"));

    let ent_rest: EnvelopeRestaurarBackup = serde_json::from_str(
        r#"{"backup_id":"bkp_20261202_001","chave_backup_b64":"CHAVE_BACKUP_SECRETA","confirmar_substituicao":true}"#,
    )?;
    assert!(!format!("{ent_rest:?}").contains("CHAVE_BACKUP_SECRETA"));
    assert!(format!("{ent_rest:?}").contains("[REDACTED]"));

    let seg_bytes = SegredoBytes::novo(b"BYTES_SECRETOS_RAW".to_vec());
    assert_eq!(format!("{seg_bytes:?}"), "[REDACTED]");

    let chave_bkp = ChaveBackupMestra::nova(b"CHAVE_MESTRA_BACKUP_0123456789AB".to_vec())?;
    assert_eq!(format!("{chave_bkp:?}"), "ChaveBackupMestra([REDACTED])");
    let chave_a5 = ChaveDiarioA5::nova(b"CHAVE_A5_SECRETA_0123456789ABCDE".to_vec())?;
    assert_eq!(format!("{chave_a5:?}"), "ChaveDiarioA5([REDACTED])");

    // 3. 100% snake_case nas estruturas serializadas de saída
    let resp_sessao = montar_resposta_sessao_atual(DadosSessaoWebAtual {
        conta: &conta_admin(),
        email: "admin@exemplo.invalid",
        nome: "Admin",
        modo_auth: "local",
        politica_2fa: &PoliticaDoisPassos::default(),
        areas_disponiveis: vec!["trabalho".to_owned()],
        area_ativa: Some("trabalho".to_owned()),
        capacidades: vec!["admin".to_owned()],
        versao_ativos: "1",
    });
    verificar_chaves_snake_case(&serde_json::to_value(&resp_sessao)?)?;
    verificar_chaves_snake_case(&serde_json::to_value(
        DecisaoRetratoLocal::PausadoPorDiscoCheio {
            uso_disco_pct: 90,
            limiar_pct: 85,
            emitir_aviso_admin: true,
        },
    )?)?;
    verificar_chaves_snake_case(&serde_json::to_value(
        AcaoPosRestauracao::IncrementarEpocaSegurancaGlobal {
            nova_epoca_seguranca_global: 2,
            motivo: MotivoInvalidacaoEpocaA5::CadeiaHmacQuebrada,
            invalidar_todas_sessoes_e_tokens: true,
        },
    )?)?;
    verificar_chaves_snake_case(&serde_json::to_value(PoliticaRetencaoBackup::default())?)?;
    Ok(())
}

// =========================================================================
// 11. Auditoria R2 — Fechamento integral dos achados #1..#10
// =========================================================================

fn hash_argon2id_exemplo(tag: u8) -> String {
    let sal = codificar_base64_url_sem_pad(&[tag; 16])
        .replace('-', "+")
        .replace('_', "/");
    let saida = codificar_base64_url_sem_pad(&[tag.wrapping_add(0x40); 32])
        .replace('-', "+")
        .replace('_', "/");
    format!("$argon2id$v=19$m=19456,t=2,p=1${sal}${saida}")
}

fn ler_vm_rss_bytes() -> Option<u64> {
    let conteudo = std::fs::read_to_string("/proc/self/status").ok()?;
    for linha in conteudo.lines() {
        if let Some(resto) = linha.strip_prefix("VmRSS:") {
            let kib: u64 = resto.split_whitespace().next()?.parse().ok()?;
            return kib.checked_mul(1024);
        }
    }
    None
}

#[test]
fn r2_achado_1_sem_reuso_chave_nonce_entre_artefatos() -> Res {
    let chave_mestra = ChaveBackupMestra::nova(vec![0x91u8; 32])?;
    let sal = [0x21u8; 32];
    let backup_id = "bkp_20261202_r2_a1";
    let chaves = derivar_chaves_snapshot(&chave_mestra, &sal, backup_id)?;

    // (a) Derivação de chave exclusiva por artefato (`HKDF-SHA256(k_cifra, "nucleo-backup-v1|artefato|" || nome)`)
    let k_nucleo = derivar_chave_artefato(&chaves, "nucleo.db")?;
    let k_eventos = derivar_chave_artefato(&chaves, "eventos.db")?;
    assert_ne!(&*k_nucleo, &*k_eventos);
    assert_ne!(&*k_nucleo, chaves.k_cifra());
    assert_ne!(&*k_eventos, chaves.k_cifra());

    let p1 = b"BLOCO_SECRETO_NUCLEO_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_00001";
    let p2 = b"BLOCO_SECRETO_EVENTO_9876543210_ZYXWVUTSRQPONMLKJIHGFEDCBA_00002";
    assert_eq!(p1.len(), p2.len());

    // Mesmo com o mesmo nonce_base passado isoladamente, k_artefato diferente já impede C1^C2 == P1^P2
    let nonce_repetido = [0xAAu8; 12];
    let cif_n_rep = cifrar_artefato_em_chunks(
        &chaves,
        backup_id,
        "nucleo.db",
        TipoArtefatoBackup::BancoNucleo,
        &nonce_repetido,
        p1,
        TAMANHO_CHUNK_BACKUP_BYTES,
    )?;
    let cif_e_rep = cifrar_artefato_em_chunks(
        &chaves,
        backup_id,
        "eventos.db",
        TipoArtefatoBackup::BancoEventos,
        &nonce_repetido,
        p2,
        TAMANHO_CHUNK_BACKUP_BYTES,
    )?;
    let c1_xor_c2: Vec<u8> = cif_n_rep.chunks[0]
        .ciphertext
        .iter()
        .zip(cif_e_rep.chunks[0].ciphertext.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let p1_xor_p2: Vec<u8> = p1.iter().zip(p2.iter()).map(|(a, b)| a ^ b).collect();
    assert_ne!(c1_xor_c2, p1_xor_p2);

    // (b) Manifesto com `nonce_base_b64` repetido entre artefatos é RECUSADO em assinar e verificar
    let Err(err_assinar) = assinar_manifesto_backup(
        CorpoManifestoBackup {
            versao_formato: VERSAO_FORMATO_BACKUP,
            backup_id: backup_id.to_owned(),
            criado_em: 1_760_000_000,
            versao_nucleo: "0.1.0".to_owned(),
            sal_backup_b64: codificar_base64_url_sem_pad(&sal),
            nonce_base_b64: None,
            artefatos: vec![
                cif_n_rep.entrada_manifesto.clone(),
                cif_e_rep.entrada_manifesto.clone(),
            ],
        },
        &chaves,
    ) else {
        return Err("assinar_manifesto_backup deveria recusar nonce_base_b64 duplicado".into());
    };
    assert_eq!(err_assinar.status, 422);
    assert_eq!(err_assinar.codigo, "backup.nonce_artefato_duplicado");

    // Também recusa manifesto recebido de fora com `nonce_base_b64` duplicado na verificação pré-chunk
    let manifesto_forjado = ManifestoBackup {
        versao_formato: VERSAO_FORMATO_BACKUP,
        backup_id: backup_id.to_owned(),
        criado_em: 1_760_000_000,
        versao_nucleo: "0.1.0".to_owned(),
        sal_backup_b64: codificar_base64_url_sem_pad(&sal),
        nonce_base_b64: None,
        artefatos: vec![
            cif_e_rep.entrada_manifesto.clone(),
            cif_n_rep.entrada_manifesto.clone(),
        ],
        hmac_sha256: "0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
    };
    let Err(err_verif) = verificar_manifesto_backup(&manifesto_forjado, &chave_mestra) else {
        return Err("verificar_manifesto_backup deveria recusar nonce_base_b64 duplicado".into());
    };
    assert_eq!(err_verif.status, 422);
    assert_eq!(err_verif.codigo, "backup.nonce_artefato_duplicado");

    // Com nonces distintos por artefato, assina, verifica e decifra integralmente
    let nonce_n = [0xA1u8; 12];
    let nonce_e = [0xB2u8; 12];
    let cif_n = cifrar_artefato_em_chunks(
        &chaves,
        backup_id,
        "nucleo.db",
        TipoArtefatoBackup::BancoNucleo,
        &nonce_n,
        p1,
        TAMANHO_CHUNK_BACKUP_BYTES,
    )?;
    let cif_e = cifrar_artefato_em_chunks(
        &chaves,
        backup_id,
        "eventos.db",
        TipoArtefatoBackup::BancoEventos,
        &nonce_e,
        p2,
        TAMANHO_CHUNK_BACKUP_BYTES,
    )?;
    let c1_xor_c2_dist: Vec<u8> = cif_n.chunks[0]
        .ciphertext
        .iter()
        .zip(cif_e.chunks[0].ciphertext.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    assert_ne!(c1_xor_c2_dist, p1_xor_p2);

    let manifesto_ok = assinar_manifesto_backup(
        CorpoManifestoBackup {
            versao_formato: VERSAO_FORMATO_BACKUP,
            backup_id: backup_id.to_owned(),
            criado_em: 1_760_000_000,
            versao_nucleo: "0.1.0".to_owned(),
            sal_backup_b64: codificar_base64_url_sem_pad(&sal),
            nonce_base_b64: None,
            artefatos: vec![
                cif_n.entrada_manifesto.clone(),
                cif_e.entrada_manifesto.clone(),
            ],
        },
        &chaves,
    )?;
    let chaves_verif = verificar_manifesto_backup(&manifesto_ok, &chave_mestra)?;
    assert_eq!(
        decifrar_artefato_em_chunks(
            &chaves_verif,
            backup_id,
            &cif_n.entrada_manifesto,
            &cif_n.chunks
        )?,
        p1
    );
    assert_eq!(
        decifrar_artefato_em_chunks(
            &chaves_verif,
            backup_id,
            &cif_e.entrada_manifesto,
            &cif_e.chunks
        )?,
        p2
    );
    Ok(())
}

#[test]
fn r2_achado_2_streaming_16mib_integridade_e_ram_menor_32mib() -> Res {
    const TOTAL_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB exatos (`TC3-38`)
    const TETO_DELTA_RAM_BYTES: u64 = 32 * 1024 * 1024;

    struct LeitorDeterministico16MiB {
        restantes: u64,
        pos: u64,
        hasher: Sha256,
        rss_pico: u64,
    }

    impl Read for LeitorDeterministico16MiB {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.restantes == 0 {
                return Ok(0);
            }
            let n = usize::try_from(self.restantes.min(buf.len() as u64)).unwrap_or(buf.len());
            for (i, slot) in buf[..n].iter_mut().enumerate() {
                let idx = self.pos.wrapping_add(i as u64);
                *slot = ((idx.wrapping_mul(31)) ^ (idx >> 8) ^ 0x5A) as u8;
            }
            self.hasher.update(&buf[..n]);
            self.pos += n as u64;
            self.restantes -= n as u64;
            if let Some(rss) = ler_vm_rss_bytes() {
                self.rss_pico = self.rss_pico.max(rss);
            }
            Ok(n)
        }
    }

    struct EstadoVerificadorStreaming {
        hasher: Sha256,
        bytes_escritos: u64,
        rss_pico: u64,
    }

    struct EscritorVerificador(std::rc::Rc<std::cell::RefCell<EstadoVerificadorStreaming>>);

    impl Write for EscritorVerificador {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut st = self.0.borrow_mut();
            st.hasher.update(buf);
            st.bytes_escritos += buf.len() as u64;
            if let Some(rss) = ler_vm_rss_bytes() {
                st.rss_pico = st.rss_pico.max(rss);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let chave_mestra = ChaveBackupMestra::nova(vec![0x7Au8; 32])?;
    let sal = [0x3Bu8; 32];
    let nonce_art = [0x4Cu8; 12];
    let backup_id = "bkp_20261202_stream16m";
    let chaves = derivar_chaves_snapshot(&chave_mestra, &sal, backup_id)?;

    let rss_inicio = ler_vm_rss_bytes().unwrap_or(0);
    let mut leitor = LeitorDeterministico16MiB {
        restantes: TOTAL_BYTES,
        pos: 0,
        hasher: Sha256::new(),
        rss_pico: rss_inicio,
    };
    let mut arq_cifrado = tempfile::tempfile()?;

    // Cifragem streaming real 1 MiB/chunk direto para arquivo temporário
    let meta = MetadadosArtefatoCifragem {
        backup_id,
        nome_artefato: "nucleo.db",
        tipo: TipoArtefatoBackup::BancoNucleo,
        nonce_base_artefato: &nonce_art,
        tamanho_chunk: TAMANHO_CHUNK_BACKUP_BYTES,
    };
    let entrada = cifrar_artefato_streaming(&chaves, &meta, &mut leitor, &mut arq_cifrado)?;
    let sha_original = codificar_hex_minusculo(leitor.hasher.finalize().as_slice());
    let rss_pico_cif = leitor.rss_pico.max(ler_vm_rss_bytes().unwrap_or(0));

    assert_eq!(entrada.tamanho_claro, TOTAL_BYTES);
    assert_eq!(entrada.chunks_qtd, 16);
    assert_eq!(entrada.sha256_claro, sha_original);

    let manifesto = assinar_manifesto_backup(
        CorpoManifestoBackup {
            versao_formato: VERSAO_FORMATO_BACKUP,
            backup_id: backup_id.to_owned(),
            criado_em: 1_760_000_000,
            versao_nucleo: "0.1.0".to_owned(),
            sal_backup_b64: codificar_base64_url_sem_pad(&sal),
            nonce_base_b64: None,
            artefatos: vec![entrada],
        },
        &chaves,
    )?;

    // Restauração streaming real (Etapas 1..3) sem acumular os 16 MiB em RAM
    arq_cifrado.seek(SeekFrom::Start(0))?;
    let mut maq = MaquinaRestauracaoBackup::iniciar(backup_id, true, true)?;
    maq.etapa1_validar_staging(&ContextoStagingRestauracao {
        modo_dir_staging: 0o700,
        aberto_com_o_nofollow: true,
        mesmo_filesystem_dados: true,
    })?;
    maq.etapa2_autenticar_manifesto(manifesto, &chave_mestra)?;

    let estado_verif = std::rc::Rc::new(std::cell::RefCell::new(EstadoVerificadorStreaming {
        hasher: Sha256::new(),
        bytes_escritos: 0,
        rss_pico: rss_pico_cif,
    }));
    maq.etapa3_decifrar_artefatos_streaming(1, |_ent| {
        let leitor_arq = arq_cifrado.try_clone().map_err(|_| {
            nucleo_equipe::c3::ErroC3::improprio("backup.leitura_stream_falhou", "clone")
        })?;
        Ok((
            leitor_arq,
            EscritorVerificador(std::rc::Rc::clone(&estado_verif)),
        ))
    })?;

    assert_eq!(
        maq.etapa_atual(),
        EtapaRestauracao::Etapa3ArtefatosDecifrados
    );
    assert_eq!(maq.artefatos_decifrados_qtd(), 1);

    let final_st = estado_verif.borrow();
    let sha_decifrado = codificar_hex_minusculo(final_st.hasher.clone().finalize().as_slice());
    assert_eq!(final_st.bytes_escritos, TOTAL_BYTES);
    assert_eq!(sha_decifrado, sha_original);

    let rss_pico_total = final_st.rss_pico.max(ler_vm_rss_bytes().unwrap_or(0));
    let delta_rss_bytes = rss_pico_total.saturating_sub(rss_inicio);
    println!(
        "STREAMING_16MIB_PROVA: inicio_kib={} pico_kib={} delta_kib={} delta_mib={:.2} chunks=16 sha256={}",
        rss_inicio / 1024,
        rss_pico_total / 1024,
        delta_rss_bytes / 1024,
        (delta_rss_bytes as f64) / (1024.0 * 1024.0),
        sha_decifrado
    );
    assert!(
        delta_rss_bytes < TETO_DELTA_RAM_BYTES,
        "delta RAM streaming ({delta_rss_bytes} B) excedeu teto de 32 MiB"
    );
    Ok(())
}

#[test]
fn r2_achado_3_passkey_terceiro_recusada_em_desafio_vinculado() -> Res {
    let cfg = cfg_webauthn_padrao();
    let mut desafio = criar_desafio_webauthn(
        "des_r2_passkey_vinculado_0123456789",
        TipoDesafioWebAuthn::WebauthnLogin,
        Some("alice@exemplo.invalid"),
        "https://portal.exemplo.invalid",
        &cfg,
        10_000,
    )?;
    let cofre = Cofre::novo(CHAVE_MESTRA_COFRE);
    let enc_pk = cifrar_passkey_json(&cofre, "mallory@exemplo.invalid", r#"{"cred":"ok"}"#)?;
    let mut passkey_mallory = PasskeyRegistrada {
        id: "pk_mallory".to_owned(),
        pessoa: "mallory@exemplo.invalid".to_owned(),
        credencial_id_b64: "cred_mallory_b64".to_owned(),
        apelido: "Chave Mallory".to_owned(),
        passkey_json_enc: enc_pk,
        aaguid: "00000000-0000-0000-0000-000000000000".to_owned(),
        sign_count: 5,
        suporta_uv: true,
        backup_eligivel: false,
        criado_em: 9_000,
        revogada_em: None,
        ultimo_uso_em: None,
    };
    let assercao = AssercaoWebAuthn {
        desafio_id: desafio.id.clone(),
        origem_requisicao: "https://portal.exemplo.invalid".to_owned(),
        rp_id_assercao: cfg.rp_id.clone(),
        origem_assercao: cfg.rp_origin.clone(),
        credencial_id_b64: "cred_mallory_b64".to_owned(),
        up: true,
        uv: true,
        sign_count: 6,
        assinatura_valida: true,
        acao_hash_no_challenge: None,
    };

    let Err(err) = validar_assercao_webauthn_login(
        &cfg,
        &mut desafio,
        &mut passkey_mallory,
        &assercao,
        true,
        10_010,
    ) else {
        return Err("passkey de terceiro deveria ser recusada com 401".into());
    };
    assert_eq!(err.status, 401);
    assert_eq!(err.codigo, "passkey.assercao_invalida");
    assert_eq!(passkey_mallory.sign_count, 5);
    assert!(passkey_mallory.revogada_em.is_none());
    assert_eq!(desafio.estado, EstadoDesafioAuth::Aberto);

    // Mesmo com sign_count regressivo, terceiro não pode acionar revogação da credencial
    let mut assercao_clone_terceiro = assercao;
    assercao_clone_terceiro.sign_count = 1;
    let Err(err2) = validar_assercao_webauthn_login(
        &cfg,
        &mut desafio,
        &mut passkey_mallory,
        &assercao_clone_terceiro,
        true,
        10_015,
    ) else {
        return Err("passkey de terceiro deveria falhar antes do sign_count".into());
    };
    assert_eq!(err2.status, 401);
    assert_eq!(err2.codigo, "passkey.assercao_invalida");
    assert!(passkey_mallory.revogada_em.is_none());
    Ok(())
}

#[test]
fn r2_achado_4_diario_a5_invalida_senha_totp_antigos_e_reaplica_seq_maior() -> Res {
    let cofre = Cofre::novo(CHAVE_MESTRA_COFRE);
    let chave_a5 = ChaveDiarioA5::nova(vec![0x88u8; 32])?;
    let snapshot_ts = 1_760_100_000i64;
    let ts_totp = 1_760_100_120i64;

    let hash_antigo = hash_argon2id_exemplo(0x11);
    let hash_novo = hash_argon2id_exemplo(0x22);
    let seg_totp_antigo = codificar_base32_rfc4648(&[0x33u8; 20]);
    let seg_totp_novo = codificar_base32_rfc4648(&[0x44u8; 20]);
    let totp_antigo_b = cifrar_segredo_totp(&cofre, "conta_b@exemplo.invalid", &seg_totp_antigo)?;
    let totp_antigo_d = cifrar_segredo_totp(&cofre, "conta_d@exemplo.invalid", &seg_totp_antigo)?;
    let totp_novo_d = cifrar_segredo_totp(&cofre, "conta_d@exemplo.invalid", &seg_totp_novo)?;
    let codigo_totp_antigo = gerar_totp_c3(&seg_totp_antigo, ts_totp)?;
    let codigo_totp_novo = gerar_totp_c3(&seg_totp_novo, ts_totp)?;

    // Cadeia A5:
    // seq=1 (no snapshot): anterior
    // seq=2 (seq > seq_snapshot=1, MAS criado_em = snap - 5 por recuo NTP/janela!) -> DEVE reaplicar!
    // seq=3: TrocarSenha de conta_b sem novo hash -> limpa senha antiga + força redefinição (401)
    // seq=4: Alterar2fa de conta_b sem novo TOTP -> limpa TOTP antigo + força re-enrollment (401)
    // seq=5: TrocarSenha de conta_d com novo hash PHC -> antiga dá 401, nova dá Ok
    // seq=6: Alterar2fa de conta_d com novo segredo v2: -> antigo dá 401, novo dá Ok
    let eventos = vec![
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::RevogarSessaoWeb,
            pessoa: "conta_a@exemplo.invalid".to_owned(),
            alvo_id: "sess_no_snapshot".to_owned(),
            nova_versao_seguranca: None,
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts - 100,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::RevogarAparelho,
            pessoa: "conta_a@exemplo.invalid".to_owned(),
            alvo_id: "dev_ntp_skew".to_owned(),
            nova_versao_seguranca: None,
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts - 5,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::TrocarSenha,
            pessoa: "conta_b@exemplo.invalid".to_owned(),
            alvo_id: String::new(),
            nova_versao_seguranca: Some(2),
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts + 10,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::Alterar2fa,
            pessoa: "conta_b@exemplo.invalid".to_owned(),
            alvo_id: String::new(),
            nova_versao_seguranca: Some(3),
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts + 20,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::TrocarSenha,
            pessoa: "conta_d@exemplo.invalid".to_owned(),
            alvo_id: String::new(),
            nova_versao_seguranca: Some(2),
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: Some(hash_novo.clone()),
            novo_totp_segredo_enc: None,
            novo_totp_ativo: None,
            criado_em: snapshot_ts + 30,
        },
        NovoEventoDiarioA5 {
            evento_tipo: EventoSegurancaA5::Alterar2fa,
            pessoa: "conta_d@exemplo.invalid".to_owned(),
            alvo_id: String::new(),
            nova_versao_seguranca: Some(3),
            nova_epoca_aparelhos: None,
            novo_papel: None,
            novo_escopo_acesso: None,
            novo_senha_hash: None,
            novo_totp_segredo_enc: Some(totp_novo_d),
            novo_totp_ativo: Some(true),
            criado_em: snapshot_ts + 40,
        },
    ];

    let mut entradas = Vec::new();
    let mut seq = 0u64;
    let mut hmac_ant = HMAC_GENESE_A5.to_owned();
    for ev in &eventos {
        let ent = acrescentar_entrada_diario_a5(&chave_a5, seq, &hmac_ant, ev)?;
        seq = ent.seq;
        hmac_ant = ent.cadeia_hmac_sha256.clone();
        entradas.push(ent);
    }
    let jsonl = serializar_jsonl_diario_a5(&entradas)?;

    let acao = avaliar_diario_a5_pos_restauracao(&chave_a5, Some(&jsonl), true, snapshot_ts, 1, 1);
    let AcaoPosRestauracao::ReaplicarEntradas {
        entradas: ref reaplicar,
        ultimo_seq_verificado,
    } = acao
    else {
        return Err("esperava ReaplicarEntradas".into());
    };
    assert_eq!(ultimo_seq_verificado, 6);
    // seq 2..=6 reaplicados (inclusive seq=2 com criado_em = snap - 5!); seq=1 ignorado
    let seqs: Vec<u64> = reaplicar.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![2, 3, 4, 5, 6]);

    let mut base = EstadoBaseRestaurada {
        epoca_seguranca_global: 1,
        contas: BTreeMap::from([
            (
                "conta_a@exemplo.invalid".to_owned(),
                EstadoContaRestaurada {
                    pessoa: "conta_a@exemplo.invalid".to_owned(),
                    papel: PapelContaS4::Usuario,
                    escopo_acesso: EscopoAcesso::Completo,
                    estado: EstadoConta::Ativa,
                    versao_seguranca: 1,
                    epoca_aparelhos: 1,
                    senha_hash_ativo: None,
                    redefinicao_senha_obrigatoria: false,
                    totp_segredo_enc_ativo: None,
                    totp_ativo: false,
                    reenrollment_2fa_obrigatorio: false,
                    aparelhos_revogados: BTreeSet::new(),
                    sessoes_web_revogadas: BTreeSet::new(),
                },
            ),
            (
                "conta_b@exemplo.invalid".to_owned(),
                EstadoContaRestaurada {
                    pessoa: "conta_b@exemplo.invalid".to_owned(),
                    papel: PapelContaS4::Usuario,
                    escopo_acesso: EscopoAcesso::Completo,
                    estado: EstadoConta::Ativa,
                    versao_seguranca: 1,
                    epoca_aparelhos: 1,
                    senha_hash_ativo: Some(hash_antigo.clone()),
                    redefinicao_senha_obrigatoria: false,
                    totp_segredo_enc_ativo: Some(totp_antigo_b),
                    totp_ativo: true,
                    reenrollment_2fa_obrigatorio: false,
                    aparelhos_revogados: BTreeSet::new(),
                    sessoes_web_revogadas: BTreeSet::new(),
                },
            ),
            (
                "conta_d@exemplo.invalid".to_owned(),
                EstadoContaRestaurada {
                    pessoa: "conta_d@exemplo.invalid".to_owned(),
                    papel: PapelContaS4::Usuario,
                    escopo_acesso: EscopoAcesso::Completo,
                    estado: EstadoConta::Ativa,
                    versao_seguranca: 1,
                    epoca_aparelhos: 1,
                    senha_hash_ativo: Some(hash_antigo.clone()),
                    redefinicao_senha_obrigatoria: false,
                    totp_segredo_enc_ativo: Some(totp_antigo_d),
                    totp_ativo: true,
                    reenrollment_2fa_obrigatorio: false,
                    aparelhos_revogados: BTreeSet::new(),
                    sessoes_web_revogadas: BTreeSet::new(),
                },
            ),
        ]),
    };

    // Antes de reaplicar A5, credenciais antigas do snapshot funcionavam
    base.contas["conta_b@exemplo.invalid"].verificar_login_senha_pos_restauracao(&hash_antigo)?;
    base.contas["conta_b@exemplo.invalid"].verificar_totp_pos_restauracao(
        &cofre,
        &codigo_totp_antigo,
        ts_totp,
        None,
    )?;

    aplicar_acao_pos_restauracao_a5(&mut base, &acao)?;

    // (b) seq=2 com criado_em < snap foi reaplicado
    assert!(
        base.contas["conta_a@exemplo.invalid"]
            .aparelhos_revogados
            .contains("dev_ntp_skew")
    );
    assert!(
        !base.contas["conta_a@exemplo.invalid"]
            .sessoes_web_revogadas
            .contains("sess_no_snapshot")
    );

    // (a) conta_b: senha antiga e TOTP antigo do snapshot retornam 401 (TC3-32)
    let conta_b = &base.contas["conta_b@exemplo.invalid"];
    assert!(conta_b.redefinicao_senha_obrigatoria);
    assert!(conta_b.senha_hash_ativo.is_none());
    assert!(conta_b.reenrollment_2fa_obrigatorio);
    assert!(!conta_b.totp_ativo);
    assert!(conta_b.totp_segredo_enc_ativo.is_none());
    assert_eq!(
        conta_b
            .verificar_login_senha_pos_restauracao(&hash_antigo)
            .err()
            .map(|e| e.status),
        Some(401)
    );
    assert_eq!(
        conta_b
            .verificar_totp_pos_restauracao(&cofre, &codigo_totp_antigo, ts_totp, None)
            .err()
            .map(|e| e.status),
        Some(401)
    );

    // (a) conta_d: senha antiga e TOTP antigo retornam 401; novo hash e novo TOTP passam
    let conta_d = &base.contas["conta_d@exemplo.invalid"];
    assert_eq!(
        conta_d
            .verificar_login_senha_pos_restauracao(&hash_antigo)
            .err()
            .map(|e| e.status),
        Some(401)
    );
    conta_d.verificar_login_senha_pos_restauracao(&hash_novo)?;
    assert_eq!(
        conta_d
            .verificar_totp_pos_restauracao(&cofre, &codigo_totp_antigo, ts_totp, None)
            .err()
            .map(|e| e.status),
        Some(401)
    );
    conta_d.verificar_totp_pos_restauracao(&cofre, &codigo_totp_novo, ts_totp, None)?;
    Ok(())
}

#[test]
fn r2_achado_5_smtp_ssrf_bloqueia_todas_8_formas_inet_aton() -> Res {
    let hosts_inet_aton = [
        "127.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "10.1",
        "2852039166",
        "0xa9fea9fe",
        "0",
    ];
    for host in hosts_inet_aton {
        let entrada = ConfigEmailEnvioEntrada::SmtpTls {
            host: host.to_owned(),
            porta: 587,
            modo_tls: ModoTlsSmtp::StarttlsObrigatorio,
            usuario: "bot".to_owned(),
            senha: SegredoTexto::novo("segredo-smtp"),
            remetente: "noreply@exemplo.invalid".to_owned(),
        };
        let Err(err) = validar_config_email_envio(&entrada) else {
            return Err(format!("host SMTP inet_aton '{host}' deveria ser bloqueado (R12)").into());
        };
        assert_eq!(err.status, 400);
        assert_eq!(
            err.codigo, "email.ssrf_bloqueado",
            "host '{host}' retornou código inesperado: {}",
            err.codigo
        );
    }

    // Host público legítimo continua aceito pela guarda SSRF única
    let dest_ok = validar_destino_smtp_ssrf("smtp.resend.com", 587)?;
    assert_eq!(dest_ok.host, "smtp.resend.com");
    assert_eq!(dest_ok.porta, 587);
    Ok(())
}

#[test]
fn r2_achado_6_mapa_lru_valor_sem_vazamento_apos_toques_repetidos() -> Res {
    let cap = 4usize;
    let toques = (cap * 4).max(32) + 8;
    let mut rast = RastreadorAlertasAcesso::novo(cap);

    // Insere chave "quente" e toca >= (cap * 4).max(32) vezes (disparando compactação interna)
    rast.registrar_autenticacao_sucesso(
        "quente@exemplo.invalid",
        "203.0.113.1/32",
        "Chrome",
        Some("BR"),
        1_000,
    );
    rast.registrar_rajada_429(
        "quente@exemplo.invalid",
        true,
        "/entrar",
        "203.0.113.1/32",
        1_000,
    );
    for i in 1..=toques {
        let ts = 1_000 + (i as i64) * 10;
        let origens = rast.origens_da_pessoa("quente@exemplo.invalid");
        assert_eq!(origens.len(), 1);
        rast.registrar_autenticacao_sucesso(
            "quente@exemplo.invalid",
            "203.0.113.1/32",
            "Chrome",
            Some("BR"),
            ts,
        );
        // Também toca `ultimo_alerta_429_por_pessoa` via `get_mut_tocando`
        let _ = rast.registrar_rajada_429(
            "quente@exemplo.invalid",
            true,
            "/entrar",
            "203.0.113.1/32",
            ts,
        );
    }

    // Agora insere chaves novas suficientes para despejar "quente"
    for j in 0..(cap + 6) {
        let pessoa = format!("nova_{j}@exemplo.invalid");
        let ts = 5_000 + (j as i64) * 10;
        rast.registrar_autenticacao_sucesso(&pessoa, "198.51.100.1/32", "Firefox", Some("BR"), ts);
        let _ = rast.registrar_rajada_429(&pessoa, true, "/entrar", "198.51.100.1/32", ts);
        assert!(
            rast.total_contas_rastreadas() <= cap,
            "origens_por_pessoa vazou acima da capacidade {cap}: {}",
            rast.total_contas_rastreadas()
        );
        assert!(
            rast.total_contas_dedup_429() <= cap,
            "ultimo_alerta_429_por_pessoa vazou acima da capacidade {cap}: {}",
            rast.total_contas_dedup_429()
        );
    }

    // "quente" foi despejada corretamente (não ficou presa para sempre)
    assert!(rast.origens_da_pessoa("quente@exemplo.invalid").is_empty());
    Ok(())
}

#[test]
fn r2_achado_7_open_redirect_percent_encoding_e_m73_completo() -> Res {
    let payloads_perigosos = [
        "/%2f%2fevil.com",
        "/%2F/evil.com",
        "/%09/evil.com",
        "/%1f/evil.com",
        "/%5C/evil.com",
        "/x\u{2028}y",
        "/x\u{2029}y",
        "/x\u{061c}y",
        "/x\u{00ad}y",
        "/x\u{180e}y",
        "/x\u{034f}y",
        "/x\u{115f}y",
        "/x\u{3164}y",
        "/x\u{ffa0}y",
    ];
    for p in payloads_perigosos {
        assert_eq!(
            sanitizar_retornar_pos_login(Some(p), EscopoAcesso::Completo),
            "/caixa",
            "payload '{p:?}' deveria cair no fallback /caixa"
        );
        assert_eq!(
            sanitizar_retornar_pos_login(Some(p), EscopoAcesso::SoApps),
            "/apps",
            "payload '{p:?}' deveria cair no fallback /apps"
        );
    }
    // Percent-encoding seguro de espaço/UTF-8 em query continua aceito
    assert_eq!(
        sanitizar_retornar_pos_login(Some("/caixa?q=ol%C3%A1%20mundo"), EscopoAcesso::Completo),
        "/caixa?q=ol%C3%A1%20mundo"
    );
    Ok(())
}

#[test]
fn r2_achado_8_segredos_zeroizing_partial_eq_constante_e_cofre_sem_value() -> Res {
    let s1 = SegredoTexto::novo("segredo-igual-123");
    let s2 = SegredoTexto::novo("segredo-igual-123");
    let s3 = SegredoTexto::novo("segredo-dif-999");
    assert!(s1 == s2);
    assert!(s1 != s3);
    assert_eq!(format!("{s1:?}"), "[REDACTED]");

    let b1 = SegredoBytes::novo(vec![0xABu8; 32]);
    let b2 = SegredoBytes::novo(vec![0xABu8; 32]);
    let b3 = SegredoBytes::novo(vec![0xCDu8; 32]);
    assert!(b1 == b2);
    assert!(b1 != b3);
    assert_eq!(format!("{b1:?}"), "[REDACTED]");

    let cm1 = ChaveBackupMestra::nova(vec![0x11u8; 32])?;
    let cm2 = ChaveBackupMestra::nova(vec![0x11u8; 32])?;
    let cm3 = ChaveBackupMestra::nova(vec![0x22u8; 32])?;
    assert!(cm1 == cm2);
    assert!(cm1 != cm3);

    let ca1 = ChaveDiarioA5::nova(vec![0x33u8; 32])?;
    let ca2 = ChaveDiarioA5::nova(vec![0x33u8; 32])?;
    let ca3 = ChaveDiarioA5::nova(vec![0x44u8; 32])?;
    assert!(ca1 == ca2);
    assert!(ca1 != ca3);

    // Persistência cifrada no Cofre (sem serde_json::Value temporário) preserva JSON válido
    let cofre = Cofre::novo(CHAVE_MESTRA_COFRE);
    let cfg_email = ConfigEmailEnvioEntrada::SmtpTls {
        host: "smtp.resend.com".to_owned(),
        porta: 587,
        modo_tls: ModoTlsSmtp::StarttlsObrigatorio,
        usuario: "resend".to_owned(),
        senha: SegredoTexto::novo("re_secret_12345"),
        remetente: "alertas@exemplo.invalid".to_owned(),
    };
    let (_pub_email, enc_email) = preparar_persistencia_email_envio(&cofre, &cfg_email, true)?;
    let aberto_email = cofre
        .abrir_no_escopo(&escopo_cofre_email_envio(), &enc_email)
        .ok_or("esperava abrir segredo de e-mail no cofre")?;
    let val_email: Value = serde_json::from_str(&aberto_email)?;
    assert_eq!(val_email["tipo"], "smtp_tls");
    assert_eq!(val_email["senha"], "re_secret_12345");

    let cfg_r2 = ConfigBackupR2Entrada {
        endpoint_url: "https://conta123.r2.cloudflarestorage.com".to_owned(),
        bucket: "backups-nucleo".to_owned(),
        bucket_privado: true,
        prefixo: "nucleo/".to_owned(),
        access_key_id: SegredoTexto::novo("ak_r2_123"),
        secret_access_key: SegredoTexto::novo("sk_r2_456"),
        retencao: PoliticaRetencaoBackup::default(),
    };
    let (_pub_r2, enc_r2) = preparar_config_backup_r2(&cofre, &cfg_r2, true)?;
    let aberto_r2 = cofre
        .abrir_no_escopo(&escopo_cofre_backup_r2(), &enc_r2)
        .ok_or("esperava abrir credenciais R2 no cofre")?;
    let val_r2: Value = serde_json::from_str(&aberto_r2)?;
    assert_eq!(val_r2["access_key_id"], "ak_r2_123");
    assert_eq!(val_r2["secret_access_key"], "sk_r2_456");
    Ok(())
}

#[test]
fn r2_achado_9_envelope_restaurar_backup_campo_chave_backup() -> Res {
    let env: EnvelopeRestaurarBackup = serde_json::from_str(
        r#"{"backup_id":"bkp_20261202_009","chave_backup":"CHAVE_C3_39_SECRETA","confirmar_substituicao":true}"#,
    )?;
    assert_eq!(env.backup_id, "bkp_20261202_009");
    assert_eq!(env.chave_backup.expor(), "CHAVE_C3_39_SECRETA");
    assert!(env.confirmar_substituicao);
    let dbg = format!("{env:?}");
    assert!(!dbg.contains("CHAVE_C3_39_SECRETA"));
    assert!(dbg.contains("[REDACTED]"));

    // Continua recusando campos desconhecidos sob deny_unknown_fields
    assert!(
        serde_json::from_str::<EnvelopeRestaurarBackup>(
            r#"{"backup_id":"bkp_20261202_009","chave_backup":"abc","confirmar_substituicao":true,"campo_extra":1}"#
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn r2_achado_10_oidc_state_consumido_em_erro_e_validacao_azp() -> Res {
    let cfg_oidc = ConfigOidc {
        issuer_esperado: "https://idp.exemplo.invalid".to_owned(),
        client_id: "cliente-portal".to_owned(),
        exigir_https_issuer: true,
    };
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = calcular_pkce_s256(verifier)?;
    let fluxo_base = EstadoFluxoOidc {
        state_hash: sha256_hex(b"state-r2-unico"),
        nonce_hash: sha256_hex(b"nonce-r2-unico"),
        code_challenge_s256: challenge,
        metodo_pkce: "S256".to_owned(),
        criado_em: 5_000,
        expira_em: 5_200,
        consumido: false,
    };
    let claims_ok = ClaimsIdTokenOidc {
        iss: "https://idp.exemplo.invalid".to_owned(),
        aud: vec!["cliente-portal".to_owned()],
        azp: None,
        sub: "sub-r2".to_owned(),
        email: "alice@exemplo.invalid".to_owned(),
        email_verified: true,
        nonce: "nonce-r2-unico".to_owned(),
        exp: 5_500,
        iat: 5_050,
        nbf: Some(5_000),
    };

    // (a) Erro após validar `state` (ex.: `nonce` inválido) JÁ consome `estado.consumido = true`
    let mut fluxo_erro = fluxo_base.clone();
    let mut claims_nonce_bad = claims_ok.clone();
    claims_nonce_bad.nonce = "nonce-errado".to_owned();
    let Err(err_nonce) = validar_conclusao_oidc(
        &cfg_oidc,
        &mut fluxo_erro,
        "state-r2-unico",
        verifier,
        &claims_nonce_bad,
        true,
        5_100,
    ) else {
        return Err("esperava erro de nonce OIDC".into());
    };
    assert_eq!(err_nonce.codigo, "auth.oidc_nonce_invalido");
    assert!(fluxo_erro.consumido);

    // Tentativa subsequente de replay com os claims corretos falha imediatamente por reuso de state
    let Err(err_replay) = validar_conclusao_oidc(
        &cfg_oidc,
        &mut fluxo_erro,
        "state-r2-unico",
        verifier,
        &claims_ok,
        true,
        5_105,
    ) else {
        return Err("esperava bloqueio de replay após consumo em erro".into());
    };
    assert_eq!(err_replay.status, 401);
    assert_eq!(err_replay.codigo, "auth.oidc_estado_reutilizado");

    // (b) `aud.len() > 1` exige `azp == client_id`
    let mut claims_multi_sem_azp = claims_ok.clone();
    claims_multi_sem_azp.aud = vec!["cliente-portal".to_owned(), "outro-app".to_owned()];
    claims_multi_sem_azp.azp = None;
    let mut fluxo_azp1 = fluxo_base.clone();
    let Err(err_azp_ausente) = validar_conclusao_oidc(
        &cfg_oidc,
        &mut fluxo_azp1,
        "state-r2-unico",
        verifier,
        &claims_multi_sem_azp,
        true,
        5_100,
    ) else {
        return Err("aud.len() > 1 sem azp deveria falhar".into());
    };
    assert_eq!(err_azp_ausente.status, 401);
    assert_eq!(err_azp_ausente.codigo, "auth.oidc_azp_invalido");
    assert!(fluxo_azp1.consumido);

    let mut claims_multi_azp_errado = claims_multi_sem_azp.clone();
    claims_multi_azp_errado.azp = Some("outro-app".to_owned());
    let mut fluxo_azp2 = fluxo_base.clone();
    let Err(err_azp_div) = validar_conclusao_oidc(
        &cfg_oidc,
        &mut fluxo_azp2,
        "state-r2-unico",
        verifier,
        &claims_multi_azp_errado,
        true,
        5_100,
    ) else {
        return Err("aud.len() > 1 com azp divergente deveria falhar".into());
    };
    assert_eq!(err_azp_div.status, 401);
    assert_eq!(err_azp_div.codigo, "auth.oidc_azp_invalido");

    let mut claims_multi_azp_ok = claims_multi_sem_azp;
    claims_multi_azp_ok.azp = Some("cliente-portal".to_owned());
    let mut fluxo_azp3 = fluxo_base;
    let email = validar_conclusao_oidc(
        &cfg_oidc,
        &mut fluxo_azp3,
        "state-r2-unico",
        verifier,
        &claims_multi_azp_ok,
        true,
        5_100,
    )?;
    assert_eq!(email, "alice@exemplo.invalid");
    assert!(fluxo_azp3.consumido);
    Ok(())
}
