#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use nucleo_conectores::c5_cofres::cofres::{
    ChaveMestraLocal, CofrePublico, CofreRegistro, ContaAgenteDependente, CredencialCofre,
    EntradaCadastroCofre, EscopoCofreCadastro, EscopoReferenciaLocal, EstadoCofre,
    MAX_COFRES_RESTRITOS, OperacaoCofre, ProvedorCofre, ReferenciaChave,
    TIMEOUT_TESTE_COFRE_MAX_MS, TesteConexaoAprovado, TesteConexaoCofre, autorizar_operacao_cofre,
    desempacotar_credencial_cofre, empacotar_credencial_cofre, listar_cofres_visiveis,
    preparar_cadastro_cofre, projetar_cofre_para_ator, sanitizar_erro_cofre,
    validar_chave_mestra_local, validar_endpoint_cofre_https, validar_endpoint_cofre_https_com_dns,
    validar_limite_cofres_restritos, validar_remocao_chave_sem_conta_agente,
    validar_remocao_cofre_sem_chaves, validar_teste_conexao_cofre,
};
use nucleo_conectores::c5_cofres::descoberta::{
    AcumuladorDescoberta, AgregadorEstadoIntegracoes, CACHE_INTEGRACOES_TTL_S,
    ClassificacaoArquivoDescoberta, EntradaIntegracaoBruta, EstadoIntegracao,
    MAX_ARQUIVO_DESCOBERTA_BYTES, MAX_LOCAIS_POR_SINAL, MotivoIgnoradoDescoberta, OrigemIntegracao,
    RATE_LIMIT_FORCAR_MAX, TipoSinalDescoberta, classificar_arquivo_descoberta,
    eh_variavel_publica, escanear_env_bytes, escanear_script_bytes, inferir_servico_por_nome,
    sanitizar_destino_integracao, varrer_diretorio_descoberta, varrer_entradas_descoberta,
};
use nucleo_conectores::c5_cofres::pedidos_e_chaves::{
    ChavePublica, CodigoSaidaOrqChave, EntradaGuardarPedidoChave, EntradaPedirChave,
    ErroProvedorResolucao, EscopoChave, EstadoPedidoChave, FonteResolucaoChaves,
    NotificacaoAgenteChaveGuardada, OperacaoChave, OrigemResolucaoChave, PoliticaResolucaoOrqChave,
    RedatorSegredos, RepositorioResolucaoMemoria, ResultadoAuditoriaOrqChave,
    SUFIXO_MASCARADO_CURTO, TTL_PEDIDO_CHAVE_S, TipoValorChave, ValorChaveSecreta,
    autorizar_operacao_chave, calcular_sufixo_mascarado, criar_pedido_chave, guardar_pedido_chave,
    listar_nomes_alcancaveis_orq_chave, resolver_orq_chave, validar_nome_chave,
};
use nucleo_conectores::c5_cofres::{
    AtorCofre, ERRO_ACESSO_NEGADO, ERRO_APARELHO_SOMENTE_LEITURA, ERRO_ATOR_SOMENTE_PESSOA,
    ERRO_CHAVE_CICLO_REFERENCIA, ERRO_CHAVE_COFRE_INCOMPATIVEL, ERRO_CHAVE_MESTRA_INVALIDA,
    ERRO_CHAVE_NAO_ENCONTRADA, ERRO_CHAVE_NOME_INVALIDO, ERRO_CHAVE_PROFUNDIDADE_EXCEDIDA,
    ERRO_CHAVE_REFERENCIADA_CONTA_AGENTE, ERRO_CHAVE_VALOR_INVALIDO, ERRO_COFRE_TEM_CHAVES,
    ERRO_ENDPOINT_SSRF_BLOQUEADO, ERRO_INTEGRACAO_RATE_LIMIT, ERRO_LIMITE_RESTRITOS,
    ERRO_NIVEL3_ADMIN_EXIGIDO, ERRO_PEDIDO_EXPIRADO, ERRO_PEDIDO_INVALIDO,
    ERRO_PEDIDO_JA_RESOLVIDO, ERRO_PEDIDO_TITULAR_DIVERGENTE, ERRO_REAUTENTICACAO_TITULAR_EXIGIDA,
    ERRO_REFERENCIA_INVALIDA, ERRO_SO_APPS_PROIBIDO, ERRO_TELA_SEGURA_EXIGIDA,
    ERRO_TESTE_CONEXAO_FALHOU, ERRO_TESTE_CONEXAO_OBRIGATORIO, ERRO_TIMEOUT_INVALIDO,
    EscopoAcessoConta, EscopoAparelho, PapelConta, ProvaNivel3Admin, ProvaReautenticacaoTitular,
    TipoAtor, calcular_hash_acao_canonico, validar_reautenticacao_titular,
};
use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::ResolvedorDns;
use serde_json::Value;
use zeroize::Zeroizing;

const CHAVE_MESTRA_FORTE: &str = "7f4c9a2e1b8d60f3e5a1c4b7d9e2038f!K9#pQ2";
const AGORA: i64 = 1_764_675_000;

struct DnsFixo {
    ips: Vec<IpAddr>,
}

impl ResolvedorDns for DnsFixo {
    fn resolver<'a>(
        &'a self,
        _host: &'a str,
        porta: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
        let ips = self.ips.clone();
        Box::pin(async move {
            Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, porta))
                .collect())
        })
    }
}

fn conferir_chaves_snake_case(valor: &Value, caminho: &str) {
    match valor {
        Value::Object(mapa) => {
            for (k, v) in mapa {
                assert!(
                    k.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                    "Chave JSON fora de snake_case em {caminho}.{k}"
                );
                conferir_chaves_snake_case(v, &format!("{caminho}.{k}"));
            }
        }
        Value::Array(itens) => {
            for (idx, item) in itens.iter().enumerate() {
                conferir_chaves_snake_case(item, &format!("{caminho}[{idx}]"));
            }
        }
        _ => {}
    }
}

fn ator_admin(pessoa: &str, aparelho: EscopoAparelho) -> AtorCofre {
    AtorCofre {
        pessoa: pessoa.to_owned(),
        tipo_ator: TipoAtor::Pessoa,
        papel: PapelConta::Administrador,
        escopo_acesso: EscopoAcessoConta::Completo,
        escopo_aparelho: aparelho,
    }
}

fn ator_membro(pessoa: &str, aparelho: EscopoAparelho) -> AtorCofre {
    AtorCofre {
        pessoa: pessoa.to_owned(),
        tipo_ator: TipoAtor::Pessoa,
        papel: PapelConta::Usuario,
        escopo_acesso: EscopoAcessoConta::Completo,
        escopo_aparelho: aparelho,
    }
}

fn ator_so_apps(pessoa: &str) -> AtorCofre {
    AtorCofre {
        pessoa: pessoa.to_owned(),
        tipo_ator: TipoAtor::Pessoa,
        papel: PapelConta::Usuario,
        escopo_acesso: EscopoAcessoConta::SoApps,
        escopo_aparelho: EscopoAparelho::Operacao,
    }
}

fn prova_titular_valida(pessoa: &str, hash_acao: &str) -> ProvaReautenticacaoTitular {
    ProvaReautenticacaoTitular {
        desafio_id: "des_titular_001".to_owned(),
        pessoa: pessoa.to_owned(),
        hash_acao: hash_acao.to_owned(),
        tela_segura_cm43: true,
        emitido_em: AGORA - 10,
        expira_em: AGORA + 110,
        consumido: false,
        via_notificacao_ou_offline: false,
    }
}

fn prova_nivel3_valida(pessoa: &str, hash_acao: &str) -> ProvaNivel3Admin {
    ProvaNivel3Admin {
        desafio_id: "des_nivel3_001".to_owned(),
        pessoa: pessoa.to_owned(),
        hash_acao: hash_acao.to_owned(),
        tela_segura_cm43: true,
        emitido_em: AGORA - 15,
        expira_em: AGORA + 105,
        consumido: false,
        via_notificacao_ou_offline: false,
        via_ditado: false,
    }
}

fn cofre_reg(
    id: &str,
    nome: &str,
    provedor: ProvedorCofre,
    escopo: EscopoCofreCadastro,
    dono_pessoa: Option<&str>,
    prioridade: i32,
    lista_acesso: &[&str],
) -> CofreRegistro {
    CofreRegistro {
        id: id.to_owned(),
        nome: nome.to_owned(),
        provedor,
        escopo,
        dono_pessoa: dono_pessoa.map(str::to_owned),
        prioridade,
        credencial_enc: if provedor.eh_externo() {
            Some("v2:1:sal:iv:tag:corpo".to_owned())
        } else {
            None
        },
        estado: EstadoCofre::Ativo,
        cofres_visiveis: if provedor.eh_externo() {
            vec!["Prod".to_owned()]
        } else {
            Vec::new()
        },
        ultimo_teste_em: Some(AGORA - 60),
        erro_resumo_sanitizado: None,
        lista_acesso: lista_acesso.iter().map(|s| (*s).to_owned()).collect(),
    }
}

// ============================================================================================
// C5-39 · Referências estritas, chave mestra de alta entropia e empacotamento HKDF-R13 v2
// ============================================================================================

#[test]
fn c5_39_parser_estrito_referencias_cofre_pass_op() {
    let r1 = ReferenciaChave::parsear("cofre://pessoal/OPENAI_API_KEY").unwrap();
    assert_eq!(
        r1,
        ReferenciaChave::LocalHkdf {
            escopo: EscopoReferenciaLocal::Pessoal,
            nome: "OPENAI_API_KEY".to_owned(),
        }
    );
    assert_eq!(r1.provedor(), ProvedorCofre::LocalHkdf);
    assert_eq!(r1.canonica(), "cofre://pessoal/OPENAI_API_KEY");

    let r2 = ReferenciaChave::parsear("cofre://time/GITHUB_SYNC_TOKEN").unwrap();
    assert_eq!(r2.canonica(), "cofre://time/GITHUB_SYNC_TOKEN");

    let r3 = ReferenciaChave::parsear("pass://Meu Cofre/Stripe Prod/api_key").unwrap();
    assert_eq!(
        r3,
        ReferenciaChave::ProtonPass {
            cofre: "Meu Cofre".to_owned(),
            item: "Stripe Prod".to_owned(),
            campo: "api_key".to_owned(),
        }
    );
    assert_eq!(r3.provedor(), ProvedorCofre::ProtonPass);
    assert_eq!(r3.canonica(), "pass://Meu Cofre/Stripe Prod/api_key");

    let r4 = ReferenciaChave::parsear("op://Infra/Cloudflare/token").unwrap();
    assert_eq!(r4.provedor(), ProvedorCofre::Onepassword);
    assert_eq!(r4.canonica(), "op://Infra/Cloudflare/token");

    for invalida in [
        "",
        " cofre://time/KEY",
        "cofre://time/KEY ",
        "op://Prod/Item/campo ",
        "op:// Prod/Item/campo",
        "op://Prod/ Item/campo",
        "op://Prod/Item/campo\n",
        "op://Prod/Item/campo\0",
        "op://Prod/Item/cam\u{202E}po",
        "op://Prod/Item/cam\u{200B}po",
        "op://Prod/Item/cam\x07po",
        "op://../Item/campo",
        "op://Prod/a..b/campo",
        "op://Prod/./campo",
        "op://Prod//campo",
        "op:///Item/campo",
        "op://Prod/Item/",
        "op://Prod/Item",
        "op://Prod/Item/Campo/Extra",
        "op://Prod\\Item/Campo",
        "op://Prod/Item/Campo?attribute=otp",
        "op://Prod/Item/Campo#frag",
        "pass://Prod/Item",
        "cofre://time/A",
        "cofre://time/chave_min",
        "cofre://time/CHAVE-HIFEN",
        "cofre://time/KEY/EXTRA",
        "cofre://global/KEY",
        "COFRE://time/KEY",
        "OP://Prod/Item/Campo",
        "PASS://Prod/Item/Campo",
        "http://exemplo.com/chave",
        "vault://time/KEY",
    ] {
        let err = ReferenciaChave::parsear(invalida).unwrap_err();
        assert_eq!(err.status, 400, "referência: {invalida:?}");
        assert_eq!(err.codigo, ERRO_REFERENCIA_INVALIDA, "ref: {invalida:?}");
    }
}

#[test]
fn c5_39_chave_mestra_entropia_e_empacotamento_hkdf_r13_v2() {
    // Chave mestra forte passa e oculta material em Debug
    let mestre = ChaveMestraLocal::validar(CHAVE_MESTRA_FORTE).unwrap();
    let dbg_mestre = format!("{mestre:?}");
    assert!(dbg_mestre.contains("[REDACTED]"));
    assert!(!dbg_mestre.contains(CHAVE_MESTRA_FORTE));

    // Chave mestra fraca, curta, periódica, monotônica, com bordas ou controles é recusada
    for fraca in [
        "",
        "curta-demais-1234567890",
        " 7f4c9a2e1b8d60f3e5a1c4b7d9e2038f!K9#pQ2",
        "7f4c9a2e1b8d60f3e5a1c4b7d9e2038f!K9#pQ2 ",
        "7f4c9a2e1b8d60f3e5a1c4b7d9e2038f\nK9#pQ2",
        "7f4c9a2e1b8d60f3e5a1c4b7d9e2038f\0K9#pQ2",
        "7f4c9a2e1b8d60f3e5a1c4b7d9e2038f\u{202E}K9#pQ2",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "01234567890123456789012345678901",
        "Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!Ab1!",
        "abcdefghijklmnopqrstuvwxyz012345",
        "zyxwvutsrqponmlkjihgfedcba987654",
    ] {
        let err = validar_chave_mestra_local(fraca).unwrap_err();
        assert_eq!(err.status, 400, "chave: {fraca:?}");
        assert_eq!(err.codigo, ERRO_CHAVE_MESTRA_INVALIDA, "chave: {fraca:?}");
    }

    // Empacotamento HKDF-R13 v2 + Debug [REDACTED] + isolamento de escopo + sem downgrade v1
    let cofre = mestre.abrir_cofre().unwrap();
    let token_raw = "ops_TokenServicoSuperConfidencial_99887766";
    let cred = CredencialCofre::nova(token_raw).unwrap();
    let dbg_cred = format!("{cred:?}");
    assert!(dbg_cred.contains("[REDACTED]"));
    assert!(!dbg_cred.contains(token_raw));

    let enc = empacotar_credencial_cofre(
        &cofre,
        EscopoCofreCadastro::Pessoal,
        "cfr_01",
        Some("leo"),
        &cred,
    )
    .unwrap();
    assert!(enc.starts_with("v2:"));
    assert!(!enc.contains(token_raw));

    let aberta = desempacotar_credencial_cofre(
        &cofre,
        EscopoCofreCadastro::Pessoal,
        "cfr_01",
        Some("leo"),
        &enc,
    )
    .unwrap();
    assert_eq!(aberta.expor(), token_raw);

    // Escopo, titular ou id divergentes falham no AAD/HKDF
    assert!(
        desempacotar_credencial_cofre(
            &cofre,
            EscopoCofreCadastro::Pessoal,
            "cfr_01",
            Some("ana"),
            &enc,
        )
        .is_err()
    );
    assert!(
        desempacotar_credencial_cofre(
            &cofre,
            EscopoCofreCadastro::Pessoal,
            "cfr_02",
            Some("leo"),
            &enc,
        )
        .is_err()
    );
    assert!(
        desempacotar_credencial_cofre(&cofre, EscopoCofreCadastro::Time, "cfr_01", None, &enc,)
            .is_err()
    );

    // Recusa downgrade v1:
    let err_v1 = desempacotar_credencial_cofre(
        &cofre,
        EscopoCofreCadastro::Time,
        "cfr_01",
        None,
        "v1:aaaa:bbbb:cccc",
    )
    .unwrap_err();
    assert_eq!(err_v1.status, 400);
}

// ============================================================================================
// C5-40 · Matriz fechada de autorização, limite de 20 restritos, projeção e ON DELETE RESTRICT
// ============================================================================================

#[test]
fn c5_40_matriz_autorizacao_e_teto_20_restritos() {
    let hash = calcular_hash_acao_canonico("cofre.criar", &["cfr_p1", "pessoal"]);

    // 1. so_apps -> 403 em TODAS as operações
    let sa = ator_so_apps("joao");
    for op in [
        OperacaoCofre::Listar,
        OperacaoCofre::Consultar,
        OperacaoCofre::Criar,
        OperacaoCofre::Testar,
        OperacaoCofre::RotacionarCredencial,
        OperacaoCofre::AlterarAcessos,
        OperacaoCofre::Remover,
    ] {
        let err = autorizar_operacao_cofre(
            &sa,
            op,
            EscopoCofreCadastro::Pessoal,
            Some("joao"),
            &[],
            None,
            None,
            &hash,
            AGORA,
        )
        .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.codigo, ERRO_SO_APPS_PROIBIDO);
    }

    // 2. tipo_ator != pessoa -> 403 em tudo
    let srv = AtorCofre {
        pessoa: "sistema".to_owned(),
        tipo_ator: TipoAtor::Servico,
        papel: PapelConta::Administrador,
        escopo_acesso: EscopoAcessoConta::Completo,
        escopo_aparelho: EscopoAparelho::Admin,
    };
    let err_srv = autorizar_operacao_cofre(
        &srv,
        OperacaoCofre::Listar,
        EscopoCofreCadastro::Time,
        None,
        &[],
        None,
        None,
        &hash,
        AGORA,
    )
    .unwrap_err();
    assert_eq!(err_srv.status, 403);
    assert_eq!(err_srv.codigo, ERRO_ATOR_SOMENTE_PESSOA);

    // 3. Pessoal: membro (não-admin) em aparelho operacao + reautenticação do titular -> OK!
    let membro_op = ator_membro("ana", EscopoAparelho::Operacao);
    let prova_ana = prova_titular_valida("ana", &hash);
    for op in [
        OperacaoCofre::Criar,
        OperacaoCofre::RotacionarCredencial,
        OperacaoCofre::Remover,
    ] {
        autorizar_operacao_cofre(
            &membro_op,
            op,
            EscopoCofreCadastro::Pessoal,
            Some("ana"),
            &[],
            Some(&prova_ana),
            None,
            &hash,
            AGORA,
        )
        .unwrap();
    }

    // Pessoal em aparelho leitura -> 403 mesmo com reautenticação válida
    let membro_leit = ator_membro("ana", EscopoAparelho::Leitura);
    let err_leit = autorizar_operacao_cofre(
        &membro_leit,
        OperacaoCofre::Criar,
        EscopoCofreCadastro::Pessoal,
        Some("ana"),
        &[],
        Some(&prova_ana),
        None,
        &hash,
        AGORA,
    )
    .unwrap_err();
    assert_eq!(err_leit.status, 403);
    assert_eq!(err_leit.codigo, ERRO_APARELHO_SOMENTE_LEITURA);

    // Pessoal sem reautenticação ou com reautenticação de outra pessoa ou tela insegura -> 403
    assert_eq!(
        autorizar_operacao_cofre(
            &membro_op,
            OperacaoCofre::Criar,
            EscopoCofreCadastro::Pessoal,
            Some("ana"),
            &[],
            None,
            None,
            &hash,
            AGORA,
        )
        .unwrap_err()
        .codigo,
        ERRO_REAUTENTICACAO_TITULAR_EXIGIDA
    );
    let prova_outro = prova_titular_valida("bruno", &hash);
    assert_eq!(
        autorizar_operacao_cofre(
            &membro_op,
            OperacaoCofre::Criar,
            EscopoCofreCadastro::Pessoal,
            Some("ana"),
            &[],
            Some(&prova_outro),
            None,
            &hash,
            AGORA,
        )
        .unwrap_err()
        .codigo,
        ERRO_REAUTENTICACAO_TITULAR_EXIGIDA
    );
    let mut prova_sem_tela = prova_ana.clone();
    prova_sem_tela.tela_segura_cm43 = false;
    assert_eq!(
        autorizar_operacao_cofre(
            &membro_op,
            OperacaoCofre::Criar,
            EscopoCofreCadastro::Pessoal,
            Some("ana"),
            &[],
            Some(&prova_sem_tela),
            None,
            &hash,
            AGORA,
        )
        .unwrap_err()
        .codigo,
        ERRO_TELA_SEGURA_EXIGIDA
    );

    // Admin tentando mexer no cofre pessoal de outra pessoa -> 403
    let admin_adm = ator_admin("leo", EscopoAparelho::Admin);
    let prova_leo_n3 = prova_nivel3_valida("leo", &hash);
    let prova_leo_tit = prova_titular_valida("leo", &hash);
    assert_eq!(
        autorizar_operacao_cofre(
            &admin_adm,
            OperacaoCofre::Remover,
            EscopoCofreCadastro::Pessoal,
            Some("ana"),
            &[],
            Some(&prova_leo_tit),
            Some(&prova_leo_n3),
            &hash,
            AGORA,
        )
        .unwrap_err()
        .codigo,
        ERRO_ACESSO_NEGADO
    );

    // 4. Restrito e Time: exclusivamente administrador + pessoa + aparelho admin + Nível 3 CM-27
    for escopo in [EscopoCofreCadastro::Restrito, EscopoCofreCadastro::Time] {
        autorizar_operacao_cofre(
            &admin_adm,
            OperacaoCofre::Criar,
            escopo,
            None,
            &[],
            None,
            Some(&prova_leo_n3),
            &hash,
            AGORA,
        )
        .unwrap();

        // Admin em aparelho operacao -> 403
        let admin_op = ator_admin("leo", EscopoAparelho::Operacao);
        assert_eq!(
            autorizar_operacao_cofre(
                &admin_op,
                OperacaoCofre::Criar,
                escopo,
                None,
                &[],
                None,
                Some(&prova_leo_n3),
                &hash,
                AGORA,
            )
            .unwrap_err()
            .codigo,
            ERRO_NIVEL3_ADMIN_EXIGIDO
        );

        // Membro -> 403
        assert_eq!(
            autorizar_operacao_cofre(
                &membro_op,
                OperacaoCofre::Criar,
                escopo,
                None,
                &[],
                Some(&prova_ana),
                None,
                &hash,
                AGORA,
            )
            .unwrap_err()
            .codigo,
            ERRO_NIVEL3_ADMIN_EXIGIDO
        );

        // Nível 3 via ditado ou notificação -> 403
        let mut p_ditado = prova_leo_n3.clone();
        p_ditado.via_ditado = true;
        assert_eq!(
            autorizar_operacao_cofre(
                &admin_adm,
                OperacaoCofre::Criar,
                escopo,
                None,
                &[],
                None,
                Some(&p_ditado),
                &hash,
                AGORA,
            )
            .unwrap_err()
            .codigo,
            ERRO_NIVEL3_ADMIN_EXIGIDO
        );
    }

    // 5. Teto de 20 cofres restritos -> 422 cofre.limite_restritos
    validar_limite_cofres_restritos(EscopoCofreCadastro::Restrito, MAX_COFRES_RESTRITOS - 1)
        .unwrap();
    let err_lim =
        validar_limite_cofres_restritos(EscopoCofreCadastro::Restrito, MAX_COFRES_RESTRITOS)
            .unwrap_err();
    assert_eq!(err_lim.status, 422);
    assert_eq!(err_lim.codigo, ERRO_LIMITE_RESTRITOS);
    validar_limite_cofres_restritos(EscopoCofreCadastro::Time, 50).unwrap();
}

#[test]
fn c5_40_projecao_segura_e_on_delete_restrict_ep10_11() {
    let cofres = vec![
        cofre_reg(
            "cfr_p_ana",
            "Pessoal Ana",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Pessoal,
            Some("ana"),
            10,
            &[],
        ),
        cofre_reg(
            "cfr_p_leo",
            "Pessoal Leo",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Pessoal,
            Some("leo"),
            10,
            &[],
        ),
        cofre_reg(
            "cfr_r_fin",
            "Financeiro",
            ProvedorCofre::Onepassword,
            EscopoCofreCadastro::Restrito,
            None,
            5,
            &["bruno"],
        ),
        cofre_reg(
            "cfr_r_dev",
            "Dev",
            ProvedorCofre::ProtonPass,
            EscopoCofreCadastro::Restrito,
            None,
            10,
            &["ana", "bruno"],
        ),
        cofre_reg(
            "cfr_time",
            "Time",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Time,
            None,
            100,
            &[],
        ),
    ];

    // Debug de CofreRegistro redige credencial_enc
    let dbg_reg = format!("{:?}", cofres[2]);
    assert!(dbg_reg.contains("[REDACTED]"));
    assert!(!dbg_reg.contains("v2:1:sal:iv:tag:corpo"));

    // Ana (não-admin): vê Pessoal Ana, Dev (está na lista) e Time; NÃO vê Pessoal Leo nem Financeiro
    let ana = ator_membro("ana", EscopoAparelho::Operacao);
    let vis_ana = listar_cofres_visiveis(&cofres, &ana).unwrap();
    let ids_ana: Vec<&str> = vis_ana.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids_ana, vec!["cfr_p_ana", "cfr_r_dev", "cfr_time"]);
    for c in &vis_ana {
        assert!(
            c.lista_acesso.is_none(),
            "não-admin não pode ver lista_acesso"
        );
        let j = serde_json::to_string(c).unwrap();
        assert!(!j.contains("credencial"));
        assert!(!j.contains("lista_acesso"));
    }

    // Ana tentando acessar Financeiro diretamente -> 403
    let err_fin = projetar_cofre_para_ator(&cofres[2], &ana).unwrap_err();
    assert_eq!(err_fin.status, 403);
    assert_eq!(err_fin.codigo, ERRO_ACESSO_NEGADO);

    // Leo (admin): vê seu pessoal + todos os restritos + time (NÃO vê Pessoal Ana) e vê lista_acesso
    let leo = ator_admin("leo", EscopoAparelho::Admin);
    let vis_leo = listar_cofres_visiveis(&cofres, &leo).unwrap();
    let ids_leo: Vec<&str> = vis_leo.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids_leo,
        vec!["cfr_p_leo", "cfr_r_fin", "cfr_r_dev", "cfr_time"]
    );
    assert_eq!(
        vis_leo[1].lista_acesso.as_deref(),
        Some(&["bruno".to_owned()][..])
    );

    // ON DELETE RESTRICT: cofre com chaves -> 409 cofre.tem_chaves com apenas { chaves_qtd }
    validar_remocao_cofre_sem_chaves(0).unwrap();
    let err_tem = validar_remocao_cofre_sem_chaves(4).unwrap_err();
    assert_eq!(err_tem.status, 409);
    assert_eq!(err_tem.codigo, ERRO_COFRE_TEM_CHAVES);
    assert_eq!(
        err_tem.detalhes.as_deref(),
        Some(&serde_json::json!({ "chaves_qtd": 4 }))
    );

    // ON DELETE RESTRICT: chave referenciada por conta de agente (EP10-11)
    let conta_leo = ContaAgenteDependente {
        conta_id: "cta_01".to_owned(),
        apelido: "Claude Principal".to_owned(),
        dono_pessoa: Some("leo".to_owned()),
        escopo_time: false,
        pessoas_autorizadas: vec![],
    };
    // Visível ao dono/admin -> informa { conta_id, apelido }
    let err_vis =
        validar_remocao_chave_sem_conta_agente(std::slice::from_ref(&conta_leo), &leo).unwrap_err();
    assert_eq!(err_vis.status, 409);
    assert_eq!(err_vis.codigo, ERRO_CHAVE_REFERENCIADA_CONTA_AGENTE);
    assert_eq!(
        err_vis.detalhes.as_deref(),
        Some(&serde_json::json!({
            "conta_id": "cta_01",
            "apelido": "Claude Principal"
        }))
    );

    // Não visível a Ana -> 409 sem vazar conta_id nem apelido!
    let err_oculto = validar_remocao_chave_sem_conta_agente(&[conta_leo], &ana).unwrap_err();
    assert_eq!(err_oculto.status, 409);
    assert_eq!(err_oculto.codigo, ERRO_CHAVE_REFERENCIADA_CONTA_AGENTE);
    let txt_oculto = serde_json::to_string(&err_oculto).unwrap();
    assert!(!txt_oculto.contains("cta_01"));
    assert!(!txt_oculto.contains("Claude Principal"));
}

#[tokio::test]
async fn c5_40_teste_conexao_obrigatorio_ssrf_r12_e_sanitizacao() {
    let segredo_raw = "ops_SegredoUltraPrivado+/=123456";
    let cred = CredencialCofre::nova(segredo_raw).unwrap();

    // Endpoint HTTPS sob R12: bloqueia HTTP, privados, loopback, metadata, IPv4-mapped, credenciais, porta 0
    for ruim in [
        "http://api.1password.com/v1",
        "https://127.0.0.1/v1",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/v1",
        "https://[::ffff:127.0.0.1]/v1",
        "https://[::ffff:0:127.0.0.1]/v1",
        "https://[64:ff9b::169.254.169.254]/v1",
        "https://localhost/v1",
        "https://cofre.internal/v1",
        "https://user:pass@api.1password.com/v1",
        "https://api.1password.com:0/v1",
        " https://api.1password.com/v1",
        "https://api.1password.com/v1\u{202E}",
    ] {
        let err = validar_endpoint_cofre_https(ruim).unwrap_err();
        assert_eq!(err.status, 400, "endpoint: {ruim:?}");
        assert_eq!(
            err.codigo, ERRO_ENDPOINT_SSRF_BLOQUEADO,
            "endpoint: {ruim:?}"
        );
    }

    // DNS pinning R12: IP público OK; DNS rebinding para privado bloqueado
    let dns_pub = DnsFixo {
        ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    };
    let pin = validar_endpoint_cofre_https_com_dns("https://api.1password.com/v1", &dns_pub)
        .await
        .unwrap();
    assert_eq!(pin.host, "api.1password.com");

    let dns_rebinding = DnsFixo {
        ips: vec![IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe,
        ))],
    };
    let err_dns =
        validar_endpoint_cofre_https_com_dns("https://api.1password.com/v1", &dns_rebinding)
            .await
            .unwrap_err();
    assert_eq!(err_dns.status, 400);
    assert_eq!(err_dns.codigo, ERRO_ENDPOINT_SSRF_BLOQUEADO);

    // Timeout > 15 s ou 0 -> 400; não executado -> 400
    let mut teste = TesteConexaoCofre {
        provedor: ProvedorCofre::Onepassword,
        endpoint_https: Some("https://api.1password.com/v1".to_owned()),
        timeout_ms: TIMEOUT_TESTE_COFRE_MAX_MS + 1,
        executado: true,
        sucesso: true,
        duracao_ms: 250,
        cofres_visiveis: vec!["Prod".to_owned()],
        testado_em: Some(AGORA),
        erro_bruto: None,
    };
    assert_eq!(
        validar_teste_conexao_cofre(&teste, Some(&cred))
            .unwrap_err()
            .codigo,
        ERRO_TIMEOUT_INVALIDO
    );

    teste.timeout_ms = 15_000;
    teste.executado = false;
    assert_eq!(
        validar_teste_conexao_cofre(&teste, Some(&cred))
            .unwrap_err()
            .codigo,
        ERRO_TESTE_CONEXAO_OBRIGATORIO
    );

    // Falha no teste sanitiza literal, Base64 e URL-encoded da credencial
    let b64 = STANDARD.encode(segredo_raw.as_bytes());
    let b64_url = URL_SAFE_NO_PAD.encode(segredo_raw.as_bytes());
    let url_enc = "ops_SegredoUltraPrivado%2B%2F%3D123456";
    let erro_vazando = format!(
        "HTTP 401 Authorization: Bearer {segredo_raw} | b64={b64} | u={b64_url} | q={url_enc}"
    );
    let sanitizado = sanitizar_erro_cofre(&erro_vazando, Some(&cred));
    assert!(!sanitizado.contains(segredo_raw));
    assert!(!sanitizado.contains(&b64));
    assert!(!sanitizado.contains(&b64_url));
    assert!(!sanitizado.contains(url_enc));

    teste.executado = true;
    teste.sucesso = false;
    teste.erro_bruto = Some(Zeroizing::new(erro_vazando));
    let err_falha = validar_teste_conexao_cofre(&teste, Some(&cred)).unwrap_err();
    assert_eq!(err_falha.status, 502);
    assert_eq!(err_falha.codigo, ERRO_TESTE_CONEXAO_FALHOU);
    assert!(!err_falha.mensagem.contains(segredo_raw));
    assert!(!err_falha.mensagem.contains(&b64));

    // preparar_cadastro_cofre recusa persistir com teste falho e persiste quando aprovado
    let cofre_hkdf = Cofre::novo(CHAVE_MESTRA_FORTE);
    let admin = ator_admin("leo", EscopoAparelho::Admin);
    let hash = calcular_hash_acao_canonico("cofre.criar", &["cfr_op1"]);
    let p_n3 = prova_nivel3_valida("leo", &hash);
    let entrada_falha = EntradaCadastroCofre {
        cofre_id: "cfr_op1",
        nome: "1Password Time",
        provedor: ProvedorCofre::Onepassword,
        escopo: EscopoCofreCadastro::Time,
        dono_pessoa: None,
        prioridade: 10,
        lista_acesso: &[],
        credencial: Some(&cred),
        teste_conexao: Some(&teste),
        restritos_existentes: 0,
    };
    assert_eq!(
        preparar_cadastro_cofre(
            &entrada_falha,
            &admin,
            &cofre_hkdf,
            None,
            Some(&p_n3),
            &hash,
            AGORA
        )
        .unwrap_err()
        .status,
        502
    );

    let mut teste_ok = teste.clone();
    teste_ok.sucesso = true;
    teste_ok.erro_bruto = None;
    let entrada_ok = EntradaCadastroCofre {
        teste_conexao: Some(&teste_ok),
        ..entrada_falha
    };
    let criado = preparar_cadastro_cofre(
        &entrada_ok,
        &admin,
        &cofre_hkdf,
        None,
        Some(&p_n3),
        &hash,
        AGORA,
    )
    .unwrap();
    assert_eq!(criado.estado, EstadoCofre::Ativo);
    let enc = criado.credencial_enc.as_deref().unwrap();
    assert!(enc.starts_with("v2:"));
    let recuperada =
        desempacotar_credencial_cofre(&cofre_hkdf, EscopoCofreCadastro::Time, "cfr_op1", None, enc)
            .unwrap();
    assert_eq!(recuperada.expor(), segredo_raw);
}

// ============================================================================================
// C5-41 · pedir_chave (EP10-11), guardar_pedido_chave, sufixo mascarado e notificação sem valor
// ============================================================================================

#[test]
fn c5_41_pedir_chave_ep10_11_sufixo_mascarado_e_guardar() {
    // EP10-11: nenhum prefixo reservado no espaço ^[A-Z0-9_]{2,64}$
    for valido in [
        "AB",
        "OPENAI_API_KEY",
        "AGENTE_CLAUDE_1",
        "ORQ_INTERNO_TOKEN",
        "CONTA_CODEX_PROD",
        "SYSTEM_SECRET_KEY",
        &"A".repeat(64),
    ] {
        validar_nome_chave(valido).unwrap();
    }
    for invalido in [
        "A",
        &"A".repeat(65),
        "openai_key",
        "OPENAI-KEY",
        " OPENAI_KEY",
        "OPENAI KEY",
        "OPENAI\0KEY",
        "OPENAI\u{202E}KEY",
    ] {
        assert_eq!(
            validar_nome_chave(invalido).unwrap_err().codigo,
            ERRO_CHAVE_NOME_INVALIDO
        );
    }

    // calcular_sufixo_mascarado exato de C5-41.2
    assert_eq!(calcular_sufixo_mascarado(""), SUFIXO_MASCARADO_CURTO);
    assert_eq!(calcular_sufixo_mascarado("12345678901"), "••••••••");
    assert_eq!(calcular_sufixo_mascarado("áéíóúâêîôûç"), "••••••••");
    assert_eq!(calcular_sufixo_mascarado("abcdefgh1234"), "••••1234");
    assert_eq!(calcular_sufixo_mascarado("áéíóúâêîôûçñ"), "••••ôûçñ");
    assert_eq!(
        calcular_sufixo_mascarado("sk_live_secreto_9876"),
        "••••9876"
    );

    // criar_pedido_chave com TTL exato de 24 h (86.400 s) e rejeição de M-73/controles
    let entrada_ok = EntradaPedirChave {
        nome: "STRIPE_SECRET_KEY".to_owned(),
        servico: "Stripe".to_owned(),
        pra: "Sincronizar faturas de assinaturas".to_owned(),
        onde: Some("Dashboard Stripe > API Keys".to_owned()),
        app: None,
    };
    let (pedido, resp_tool, ev) = criar_pedido_chave(
        "pch_001",
        "ana",
        "ses_100",
        "financeiro",
        &entrada_ok,
        AGORA,
    )
    .unwrap();
    assert_eq!(pedido.expira_em - pedido.criado_em, TTL_PEDIDO_CHAVE_S);
    assert_eq!(pedido.estado, EstadoPedidoChave::Pendente);
    assert!(resp_tool.ok && resp_tool.aguardando_pessoa);
    assert_eq!(ev.estado, EstadoPedidoChave::Pendente);

    // M-73 / controle / excesso de tamanho rejeitados em servico e pra
    let mut entrada_bidi = entrada_ok.clone();
    entrada_bidi.pra = "usar\u{202E}chave".to_owned();
    assert_eq!(
        criar_pedido_chave("pch_002", "ana", "ses_100", "fin", &entrada_bidi, AGORA)
            .unwrap_err()
            .codigo,
        ERRO_PEDIDO_INVALIDO
    );
    let mut entrada_serv_longo = entrada_ok.clone();
    entrada_serv_longo.servico = "S".repeat(81);
    assert_eq!(
        criar_pedido_chave(
            "pch_003",
            "ana",
            "ses_100",
            "fin",
            &entrada_serv_longo,
            AGORA
        )
        .unwrap_err()
        .codigo,
        ERRO_PEDIDO_INVALIDO
    );

    // guardar_pedido_chave (app_slug == None): titular não-admin + aparelho operacao + reauth -> OK
    let cofre_hkdf = Cofre::novo(CHAVE_MESTRA_FORTE);
    let cofre_ana = cofre_reg(
        "cfr_p_ana",
        "Pessoal Ana",
        ProvedorCofre::LocalHkdf,
        EscopoCofreCadastro::Pessoal,
        Some("ana"),
        10,
        &[],
    );
    let ana_op = ator_membro("ana", EscopoAparelho::Operacao);
    let hash_g = calcular_hash_acao_canonico("chave.guardar", &["pch_001", "cfr_p_ana"]);
    let p_ana = prova_titular_valida("ana", &hash_g);
    let valor_secreto = "sk_li\x76e_SuperSegredoStripe_4321";

    let guardado = guardar_pedido_chave(
        &EntradaGuardarPedidoChave {
            pedido: &pedido,
            cofre_destino: &cofre_ana,
            valor_bruto: valor_secreto,
            tela_segura_cm43: true,
            prova_titular: Some(&p_ana),
            prova_nivel3: None,
            hash_acao_esperado: &hash_g,
            agora_s: AGORA + 60,
        },
        &ana_op,
        &cofre_hkdf,
    )
    .unwrap();

    assert_eq!(guardado.sufixo_mascarado, "••••4321");
    assert_eq!(
        guardado.notificacao_agente,
        NotificacaoAgenteChaveGuardada {
            nome: "STRIPE_SECRET_KEY".to_owned(),
            guardada: true,
        }
    );
    let notif_json = serde_json::to_string(&guardado.notificacao_agente).unwrap();
    assert!(!notif_json.contains(valor_secreto));
    assert!(!notif_json.contains("4321"));
    assert!(!notif_json.contains("••••"));
    assert_eq!(
        cofre_hkdf
            .abrir_no_escopo(&guardado.escopo_hkdf, &guardado.valor_enc)
            .as_deref(),
        Some(valor_secreto)
    );

    // Vetores negativos em guardar_pedido_chave:
    // Outra pessoa -> 403
    let bruno_op = ator_membro("bruno", EscopoAparelho::Operacao);
    assert_eq!(
        guardar_pedido_chave(
            &EntradaGuardarPedidoChave {
                pedido: &pedido,
                cofre_destino: &cofre_ana,
                valor_bruto: valor_secreto,
                tela_segura_cm43: true,
                prova_titular: Some(&prova_titular_valida("bruno", &hash_g)),
                prova_nivel3: None,
                hash_acao_esperado: &hash_g,
                agora_s: AGORA + 60,
            },
            &bruno_op,
            &cofre_hkdf,
        )
        .unwrap_err()
        .codigo,
        ERRO_PEDIDO_TITULAR_DIVERGENTE
    );

    // tela_segura_cm43 == false -> 403
    assert_eq!(
        guardar_pedido_chave(
            &EntradaGuardarPedidoChave {
                pedido: &pedido,
                cofre_destino: &cofre_ana,
                valor_bruto: valor_secreto,
                tela_segura_cm43: false,
                prova_titular: Some(&p_ana),
                prova_nivel3: None,
                hash_acao_esperado: &hash_g,
                agora_s: AGORA + 60,
            },
            &ana_op,
            &cofre_hkdf,
        )
        .unwrap_err()
        .codigo,
        ERRO_TELA_SEGURA_EXIGIDA
    );

    // Expirado (> 24 h) -> 410
    let err_exp = guardar_pedido_chave(
        &EntradaGuardarPedidoChave {
            pedido: &pedido,
            cofre_destino: &cofre_ana,
            valor_bruto: valor_secreto,
            tela_segura_cm43: true,
            prova_titular: Some(&p_ana),
            prova_nivel3: None,
            hash_acao_esperado: &hash_g,
            agora_s: AGORA + TTL_PEDIDO_CHAVE_S + 1,
        },
        &ana_op,
        &cofre_hkdf,
    )
    .unwrap_err();
    assert_eq!(err_exp.status, 410);
    assert_eq!(err_exp.codigo, ERRO_PEDIDO_EXPIRADO);

    // Já resolvido -> 409
    let mut pedido_res = pedido.clone();
    pedido_res.estado = EstadoPedidoChave::Guardada;
    assert_eq!(
        guardar_pedido_chave(
            &EntradaGuardarPedidoChave {
                pedido: &pedido_res,
                cofre_destino: &cofre_ana,
                valor_bruto: valor_secreto,
                tela_segura_cm43: true,
                prova_titular: Some(&p_ana),
                prova_nivel3: None,
                hash_acao_esperado: &hash_g,
                agora_s: AGORA + 60,
            },
            &ana_op,
            &cofre_hkdf,
        )
        .unwrap_err()
        .codigo,
        ERRO_PEDIDO_JA_RESOLVIDO
    );

    // Valor com \n, \r, \0, vazio ou > 8.192 bytes -> 400
    for val_ruim in [
        "",
        "linha1\nlinha2",
        "linha1\rlinha2",
        "abc\0def",
        &"x".repeat(8_193),
    ] {
        assert_eq!(
            ValorChaveSecreta::validar(val_ruim).unwrap_err().codigo,
            ERRO_CHAVE_VALOR_INVALIDO
        );
    }

    // guardar_pedido_chave com app_slug -> exige Nível 3 admin + aparelho admin + EscopoCofre::Personalizado("app", slug)
    let (pedido_app, _, _) = criar_pedido_chave(
        "pch_app_1",
        "leo",
        "ses_200",
        "dev",
        &EntradaPedirChave {
            nome: "APP_WEBHOOK_SECRET".to_owned(),
            servico: "App Interno".to_owned(),
            pra: "Assinar webhooks do app caixa".to_owned(),
            onde: None,
            app: Some("caixa".to_owned()),
        },
        AGORA,
    )
    .unwrap();
    let cofre_time_local = cofre_reg(
        "cfr_time_local",
        "Time Local",
        ProvedorCofre::LocalHkdf,
        EscopoCofreCadastro::Time,
        None,
        100,
        &[],
    );
    let leo_op = ator_admin("leo", EscopoAparelho::Operacao);
    let leo_adm = ator_admin("leo", EscopoAparelho::Admin);
    let hash_app = calcular_hash_acao_canonico("chave.guardar", &["pch_app_1", "caixa"]);
    let p_n3_app = prova_nivel3_valida("leo", &hash_app);

    // Aparelho operacao recusado em pedido com app
    assert_eq!(
        guardar_pedido_chave(
            &EntradaGuardarPedidoChave {
                pedido: &pedido_app,
                cofre_destino: &cofre_time_local,
                valor_bruto: "whsec_app_caixa_99887766",
                tela_segura_cm43: true,
                prova_titular: None,
                prova_nivel3: Some(&p_n3_app),
                hash_acao_esperado: &hash_app,
                agora_s: AGORA + 10,
            },
            &leo_op,
            &cofre_hkdf,
        )
        .unwrap_err()
        .codigo,
        ERRO_NIVEL3_ADMIN_EXIGIDO
    );

    // Cofre pessoal incompatível com chave de app -> 400 chave.cofre_incompativel
    let cofre_p_leo = cofre_reg(
        "cfr_p_leo",
        "Pessoal Leo",
        ProvedorCofre::LocalHkdf,
        EscopoCofreCadastro::Pessoal,
        Some("leo"),
        10,
        &[],
    );
    assert_eq!(
        guardar_pedido_chave(
            &EntradaGuardarPedidoChave {
                pedido: &pedido_app,
                cofre_destino: &cofre_p_leo,
                valor_bruto: "whsec_app_caixa_99887766",
                tela_segura_cm43: true,
                prova_titular: None,
                prova_nivel3: Some(&p_n3_app),
                hash_acao_esperado: &hash_app,
                agora_s: AGORA + 10,
            },
            &leo_adm,
            &cofre_hkdf,
        )
        .unwrap_err()
        .codigo,
        ERRO_CHAVE_COFRE_INCOMPATIVEL
    );

    // Sucesso com EscopoCofre::Personalizado { escopo: "app", id: "caixa" }
    let res_app = guardar_pedido_chave(
        &EntradaGuardarPedidoChave {
            pedido: &pedido_app,
            cofre_destino: &cofre_time_local,
            valor_bruto: "whsec_app_caixa_99887766",
            tela_segura_cm43: true,
            prova_titular: None,
            prova_nivel3: Some(&p_n3_app),
            hash_acao_esperado: &hash_app,
            agora_s: AGORA + 10,
        },
        &leo_adm,
        &cofre_hkdf,
    )
    .unwrap();
    assert_eq!(
        res_app.escopo_hkdf,
        EscopoCofre::Personalizado {
            escopo: "app".to_owned(),
            id: "caixa".to_owned(),
        }
    );
    // Isolamento criptográfico: outro app não decifra o valor cifrado de "caixa"
    assert!(
        cofre_hkdf
            .abrir_no_escopo(
                &EscopoCofre::Personalizado {
                    escopo: "app".to_owned(),
                    id: "outro-app".to_owned(),
                },
                &res_app.valor_enc
            )
            .is_none()
    );

    // autorizar_operacao_chave: pessoal por membro operacao OK; time/restrito/app só Nível 3 admin
    autorizar_operacao_chave(
        &ana_op,
        OperacaoChave::Rotacionar,
        EscopoChave::Pessoal,
        "ana",
        Some(&p_ana),
        None,
        &hash_g,
        AGORA,
    )
    .unwrap();
    assert_eq!(
        autorizar_operacao_chave(
            &ana_op,
            OperacaoChave::Remover,
            EscopoChave::Time,
            "_",
            Some(&p_ana),
            None,
            &hash_g,
            AGORA,
        )
        .unwrap_err()
        .codigo,
        ERRO_NIVEL3_ADMIN_EXIGIDO
    );
}

// ============================================================================================
// C5-42 · Ordem determinística `orq-chave`, recursão <= 2, ciclos, exit codes, auditoria e redator
// ============================================================================================

#[test]
fn c5_42_ordem_deterministica_orq_chave_recursao_ciclo_e_auditoria() {
    let cofres = vec![
        cofre_reg(
            "cfr_p_ext",
            "Pessoal Externo",
            ProvedorCofre::ProtonPass,
            EscopoCofreCadastro::Pessoal,
            Some("ana"),
            5,
            &[],
        ),
        cofre_reg(
            "cfr_p_loc",
            "Pessoal Local",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Pessoal,
            Some("ana"),
            20,
            &[],
        ),
        cofre_reg(
            "cfr_r_b",
            "Restrito B",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Restrito,
            None,
            10,
            &["ana"],
        ),
        cofre_reg(
            "cfr_r_a",
            "Restrito A",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Restrito,
            None,
            10,
            &["ana"],
        ),
        cofre_reg(
            "cfr_r_top",
            "Restrito Top",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Restrito,
            None,
            1,
            &["ana"],
        ),
        cofre_reg(
            "cfr_r_negado",
            "Restrito Só Admin",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Restrito,
            None,
            0,
            &["bruno"],
        ),
        cofre_reg(
            "cfr_time_loc",
            "Time Local",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Time,
            None,
            50,
            &[],
        ),
        cofre_reg(
            "cfr_time_op",
            "Time 1Password",
            ProvedorCofre::Onepassword,
            EscopoCofreCadastro::Time,
            None,
            60,
            &[],
        ),
    ];

    let mut repo = RepositorioResolucaoMemoria::novo();
    // Chave presente em TODAS as 5 camadas para provar precedência exata
    repo.inserir_env("CAMADAS_KEY", "valor_da_env_sessao");
    repo.inserir_no_cofre("cfr_p_loc", "CAMADAS_KEY", "valor_pessoal_local");
    repo.inserir_no_cofre("cfr_p_ext", "CAMADAS_KEY", "valor_pessoal_ext");
    repo.inserir_no_cofre("cfr_r_top", "CAMADAS_KEY", "valor_restrito_top");
    repo.inserir_no_cofre("cfr_time_loc", "CAMADAS_KEY", "valor_time");
    repo.inserir_chave_solta("trabalho", "CAMADAS_KEY", "valor_solta");

    // Desempate determinístico por (prioridade, id) entre cfr_r_a e cfr_r_b (ambos prioridade 10)
    repo.inserir_no_cofre("cfr_r_b", "EMPATE_KEY", "valor_r_b");
    repo.inserir_no_cofre("cfr_r_a", "EMPATE_KEY", "valor_r_a");

    // Chave presente apenas no restrito negado para Ana
    repo.inserir_no_cofre("cfr_r_negado", "SO_ADMIN_KEY", "valor_restrito_negado");

    // Chave apenas em solta da área
    repo.inserir_chave_solta("trabalho", "SOLTA_KEY", "valor_chave_solta_area");

    // Chave apenas no time
    repo.inserir_no_cofre("cfr_time_loc", "TIME_KEY", "valor_time_only");

    let ana = ator_membro("ana", EscopoAparelho::Operacao);
    let leo = ator_admin("leo", EscopoAparelho::Admin);
    let mut pol = PoliticaResolucaoOrqChave {
        permitir_env_sessao: true,
        permitir_chave_solta_area: true,
        area_id: Some("trabalho".to_owned()),
        sessao_id: Some("ses_cli_01".to_owned()),
        uid_esperado: Some(1000),
        uid_peer: Some(1000),
    };

    // Camada 1: env vence
    let r1 = resolver_orq_chave("CAMADAS_KEY", &ana, &cofres, &pol, &repo, AGORA);
    assert_eq!(r1.codigo_saida, CodigoSaidaOrqChave::Sucesso);
    assert_eq!(r1.codigo_saida.codigo_exit(), 0);
    assert_eq!(r1.origem, Some(OrigemResolucaoChave::EnvSessao));
    assert_eq!(r1.valor.as_ref().unwrap().expor(), "valor_da_env_sessao");
    // Auditoria nunca contém o segredo
    let audit_json = serde_json::to_string(&r1.auditoria).unwrap();
    assert!(!audit_json.contains("valor_da_env_sessao"));
    assert_eq!(r1.auditoria.resultado, ResultadoAuditoriaOrqChave::Sucesso);
    assert_eq!(r1.auditoria.sessao_id.as_deref(), Some("ses_cli_01"));

    // Desligando env -> Camada 2: cofre pessoal local vence pessoal externo e restrito
    pol.permitir_env_sessao = false;
    let r2 = resolver_orq_chave("CAMADAS_KEY", &ana, &cofres, &pol, &repo, AGORA);
    assert_eq!(r2.origem, Some(OrigemResolucaoChave::CofrePessoalLocal));
    assert_eq!(r2.cofre_id.as_deref(), Some("cfr_p_loc"));
    assert_eq!(r2.valor.as_ref().unwrap().expor(), "valor_pessoal_local");

    // Camada 3: empate em prioridade (10) entre cfr_r_b e cfr_r_a -> cfr_r_a vence por id
    let r3 = resolver_orq_chave("EMPATE_KEY", &ana, &cofres, &pol, &repo, AGORA);
    assert_eq!(r3.origem, Some(OrigemResolucaoChave::CofreRestrito));
    assert_eq!(r3.cofre_id.as_deref(), Some("cfr_r_a"));
    assert_eq!(r3.valor.as_ref().unwrap().expor(), "valor_r_a");

    // Camada 4: cofre do time
    let r4 = resolver_orq_chave("TIME_KEY", &ana, &cofres, &pol, &repo, AGORA);
    assert_eq!(r4.origem, Some(OrigemResolucaoChave::CofreTime));
    assert_eq!(r4.valor.as_ref().unwrap().expor(), "valor_time_only");

    // Camada 5: chave solta (habilitada -> ok; desabilitada -> exit 2)
    let r5 = resolver_orq_chave("SOLTA_KEY", &ana, &cofres, &pol, &repo, AGORA);
    assert_eq!(r5.origem, Some(OrigemResolucaoChave::ChaveSoltaArea));
    assert_eq!(r5.valor.as_ref().unwrap().expor(), "valor_chave_solta_area");

    pol.permitir_chave_solta_area = false;
    let r5_off = resolver_orq_chave("SOLTA_KEY", &ana, &cofres, &pol, &repo, AGORA);
    assert_eq!(r5_off.codigo_saida, CodigoSaidaOrqChave::NaoEncontrada);
    assert_eq!(r5_off.codigo_saida.codigo_exit(), 2);
    assert_eq!(
        r5_off.erro.as_ref().unwrap().codigo,
        ERRO_CHAVE_NAO_ENCONTRADA
    );

    // Restrito não autorizado para Ana -> exit 3; para Admin Leo -> exit 0!
    let r_neg = resolver_orq_chave("SO_ADMIN_KEY", &ana, &cofres, &pol, &repo, AGORA);
    assert_eq!(r_neg.codigo_saida, CodigoSaidaOrqChave::AcessoNegado);
    assert_eq!(r_neg.codigo_saida.codigo_exit(), 3);
    assert_eq!(
        r_neg.auditoria.resultado,
        ResultadoAuditoriaOrqChave::AcessoNegado
    );

    let r_adm = resolver_orq_chave("SO_ADMIN_KEY", &leo, &cofres, &pol, &repo, AGORA);
    assert_eq!(r_adm.codigo_saida, CodigoSaidaOrqChave::Sucesso);
    assert_eq!(
        r_adm.valor.as_ref().unwrap().expor(),
        "valor_restrito_negado"
    );

    // UID divergente (SO_PEERCRED) -> exit 3
    let mut pol_uid_errado = pol.clone();
    pol_uid_errado.uid_peer = Some(2000);
    let r_uid = resolver_orq_chave("TIME_KEY", &ana, &cofres, &pol_uid_errado, &repo, AGORA);
    assert_eq!(r_uid.codigo_saida, CodigoSaidaOrqChave::AcessoNegado);
    assert_eq!(r_uid.codigo_saida.codigo_exit(), 3);

    // so_apps -> exit 3
    let r_sa = resolver_orq_chave(
        "TIME_KEY",
        &ator_so_apps("ana"),
        &cofres,
        &pol,
        &repo,
        AGORA,
    );
    assert_eq!(r_sa.codigo_saida, CodigoSaidaOrqChave::AcessoNegado);
    assert_eq!(r_sa.codigo_saida.codigo_exit(), 3);

    // Recursão até profundidade exata 2: OK; profundidade 3: bloqueada; ciclo: bloqueado!
    repo.inserir_no_cofre("cfr_p_loc", "PROF2_KEY", "cofre://time/PONTE_1");
    repo.inserir_no_cofre("cfr_time_loc", "PONTE_1", "op://Prod/Stripe/api_key");
    repo.inserir_referencia_externa(
        "cfr_time_op",
        "op://Prod/Stripe/api_key",
        "sk_live_resolvido_profundidade_2",
    );
    let r_prof2 = resolver_orq_chave("PROF2_KEY", &ana, &cofres, &pol, &repo, AGORA);
    assert_eq!(r_prof2.codigo_saida, CodigoSaidaOrqChave::Sucesso);
    assert_eq!(r_prof2.profundidade_usada, 2);
    assert_eq!(
        r_prof2.valor.as_ref().unwrap().expor(),
        "sk_live_resolvido_profundidade_2"
    );

    // Profundidade 3 (excede limite de 2) -> exit 4 + ERRO_CHAVE_PROFUNDIDADE_EXCEDIDA
    repo.inserir_no_cofre("cfr_p_loc", "PROF3_KEY", "cofre://time/PONTE_A");
    repo.inserir_no_cofre("cfr_time_loc", "PONTE_A", "cofre://time/PONTE_B");
    repo.inserir_no_cofre("cfr_time_loc", "PONTE_B", "op://Prod/Stripe/api_key");
    let r_prof3 = resolver_orq_chave("PROF3_KEY", &ana, &cofres, &pol, &repo, AGORA);
    assert_eq!(
        r_prof3.codigo_saida,
        CodigoSaidaOrqChave::ErroProvedorOuTimeout
    );
    assert_eq!(r_prof3.codigo_saida.codigo_exit(), 4);
    assert_eq!(
        r_prof3.erro.as_ref().unwrap().codigo,
        ERRO_CHAVE_PROFUNDIDADE_EXCEDIDA
    );
    assert_eq!(
        r_prof3.auditoria.resultado,
        ResultadoAuditoriaOrqChave::ProfundidadeExcedida
    );

    // Ciclo direto e ciclo de 2 nós -> exit 4 + ERRO_CHAVE_CICLO_REFERENCIA
    repo.inserir_no_cofre("cfr_time_loc", "LOOP_A", "cofre://time/LOOP_B");
    repo.inserir_no_cofre("cfr_time_loc", "LOOP_B", "cofre://time/LOOP_A");
    let r_ciclo = resolver_orq_chave("LOOP_A", &ana, &cofres, &pol, &repo, AGORA);
    assert_eq!(r_ciclo.codigo_saida.codigo_exit(), 4);
    assert_eq!(
        r_ciclo.erro.as_ref().unwrap().codigo,
        ERRO_CHAVE_CICLO_REFERENCIA
    );
    assert_eq!(
        r_ciclo.auditoria.resultado,
        ResultadoAuditoriaOrqChave::CicloDetectado
    );

    // Erro de provedor/timeout -> exit 4
    let mut repo_timeout = repo.clone();
    repo_timeout.simular_erro_cofre("cfr_time_op", ErroProvedorResolucao::Timeout);
    let r_to = resolver_orq_chave("PROF2_KEY", &ana, &cofres, &pol, &repo_timeout, AGORA);
    assert_eq!(r_to.codigo_saida.codigo_exit(), 4);
    assert_eq!(
        r_to.auditoria.resultado,
        ResultadoAuditoriaOrqChave::ErroProvedor
    );

    // Listagem `--listar`: apenas nomes e origens alcançáveis (sem cfr_r_negado nem valores)
    let mut mapa_chaves = BTreeMap::new();
    mapa_chaves.insert("cfr_p_loc".to_owned(), vec!["MINHA_KEY".to_owned()]);
    mapa_chaves.insert("cfr_r_negado".to_owned(), vec!["SECRETA_ADMIN".to_owned()]);
    mapa_chaves.insert("cfr_time_loc".to_owned(), vec!["TIME_KEY".to_owned()]);
    let lista =
        listar_nomes_alcancaveis_orq_chave(&ana, &cofres, &pol, &[], &mapa_chaves, &[]).unwrap();
    let nomes: Vec<&str> = lista.iter().map(|i| i.nome.as_str()).collect();
    assert_eq!(nomes, vec!["MINHA_KEY", "TIME_KEY"]);
}

#[test]
fn c5_42_redator_automatico_segredos_literal_base64_e_urlencoded() {
    let segredo = "sk_live_Segredo+Teste/Igual=9988";
    let b64_std = STANDARD.encode(segredo.as_bytes());
    let b64_url = URL_SAFE_NO_PAD.encode(segredo.as_bytes());
    let url_enc = "sk_live_Segredo%2BTeste%2FIgual%3D9988";

    let mut redator = RedatorSegredos::novo();
    redator.registrar("STRIPE_KEY", segredo);
    redator.registrar("CURTO", "1234567"); // < 8 bytes ignorado

    let dbg = format!("{redator:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(segredo));

    let saida = redator.redigir_texto(&format!(
        "lit={segredo} b64={b64_std} u={b64_url} q={url_enc} curto=1234567"
    ));
    assert!(!saida.contains(segredo));
    assert!(!saida.contains(&b64_std));
    assert!(!saida.contains(&b64_url));
    assert!(!saida.contains(url_enc));
    assert_eq!(
        saida,
        "lit=[SEGREDO_REDIGIDO:STRIPE_KEY] b64=[SEGREDO_REDIGIDO:STRIPE_KEY] u=[SEGREDO_REDIGIDO:STRIPE_KEY] q=[SEGREDO_REDIGIDO:STRIPE_KEY] curto=1234567"
    );

    let mut payload = serde_json::json!({
        "msg": format!("token {b64_std}"),
        "nested": [format!("url={url_enc}")]
    });
    assert!(redator.redigir_json(&mut payload));
    let txt = serde_json::to_string(&payload).unwrap();
    assert!(!txt.contains(segredo));
    assert!(!txt.contains(&b64_std));
    assert!(!txt.contains(url_enc));
}

#[test]
fn c5_42_redator_json_escapado_e_curto_explicito() {
    let seg_aspas = r#"segredo-"com"-barra\e-1234"#;
    let mut redator = RedatorSegredos::novo();
    redator.registrar("CHAVE_ASPAS", seg_aspas);

    let texto_json = r#"log={"eco":"segredo-\"com\"-barra\\e-1234"}"#;
    let saida_texto = redator.redigir_texto(texto_json);
    assert!(!saida_texto.contains("segredo-"), "{saida_texto}");
    assert!(
        saida_texto.contains("[SEGREDO_REDIGIDO:CHAVE_ASPAS]"),
        "{saida_texto}"
    );

    let mut curto = RedatorSegredos::novo();
    curto.registrar_incluso_curto("CURTA_5B", r#"ab"cd"#);
    assert_eq!(
        curto.redigir_texto(r#"ab"cd"#),
        "[SEGREDO_REDIGIDO:CURTA_5B]"
    );
    assert_eq!(
        curto.redigir_texto(r#"{"eco":"ab\"cd"}"#),
        r#"{"eco":"[SEGREDO_REDIGIDO:CURTA_5B]"}"#
    );
    let mut j = serde_json::json!({ r#"ab"cd"#: r#"Bearer ab"cd"#, "num": 42 });
    assert!(curto.redigir_json(&mut j));
    assert_eq!(
        j,
        serde_json::json!({
            "[SEGREDO_REDIGIDO:CURTA_5B]": "Bearer [SEGREDO_REDIGIDO:CURTA_5B]",
            "num": 42
        })
    );
}

// ============================================================================================
// C5-43 · Varredura de chaves soltas / referências (zero valores) e agregador INT-02
// ============================================================================================

#[test]
fn c5_43_descoberta_chaves_soltas_zero_valores_e_limite_3_locais() {
    // Classificação estrita
    assert_eq!(
        classificar_arquivo_descoberta(".env", 32, b"KEY=1"),
        ClassificacaoArquivoDescoberta::EnvSecreto
    );
    assert_eq!(
        classificar_arquivo_descoberta("api/.env.production", 32, b"KEY=1"),
        ClassificacaoArquivoDescoberta::EnvSecreto
    );
    for ex in [".env.example", ".env.sample", ".env.template", ".env.dist"] {
        assert_eq!(
            classificar_arquivo_descoberta(ex, 32, b"KEY=1"),
            ClassificacaoArquivoDescoberta::Ignorado(MotivoIgnoradoDescoberta::ExemploEnv)
        );
    }
    for ignorado in [
        ".git/.env",
        "node_modules/pkg/.env",
        "target/debug/.env",
        ".venv/.env",
    ] {
        assert_eq!(
            classificar_arquivo_descoberta(ignorado, 32, b"KEY=1"),
            ClassificacaoArquivoDescoberta::Ignorado(MotivoIgnoradoDescoberta::DiretorioIgnorado)
        );
    }
    assert_eq!(
        classificar_arquivo_descoberta(".env", MAX_ARQUIVO_DESCOBERTA_BYTES + 1, b"KEY=1"),
        ClassificacaoArquivoDescoberta::Ignorado(MotivoIgnoradoDescoberta::TamanhoExcedido)
    );
    assert_eq!(
        classificar_arquivo_descoberta(".env", 10, b"KEY=1\0bin"),
        ClassificacaoArquivoDescoberta::Ignorado(MotivoIgnoradoDescoberta::Binario)
    );

    // Variáveis públicas ignoradas
    for pub_var in [
        "PUBLIC_URL",
        "NEXT_PUBLIC_SITE",
        "VITE_API_BASE",
        "NODE_ENV",
        "PORT",
        "HOST",
        "TZ",
    ] {
        assert!(eh_variavel_publica(pub_var), "var pública: {pub_var}");
    }

    // Garantia absoluta de ZERO valor armazenado ou retornado
    let segredo_1 = "sk_live_VALOR_ABSOLUTAMENTE_SECRETO_111";
    let segredo_2 = "sk-ant-VALOR_SECRETO_CLAUDE_222";
    let env_conteudo = format!(
        "# comentario\n\
         NODE_ENV=production\n\
         PORT=8080\n\
         HOST=127.0.0.1\n\
         TZ=UTC\n\
         PUBLIC_APP=foo\n\
         NEXT_PUBLIC_KEY=bar\n\
         VITE_MODE=prod\n\
         STRIPE_SECRET_KEY={segredo_1}\n\
         export ANTHROPIC_API_KEY={segredo_2}\n"
    );
    let script_conteudo = concat!(
        "#!/usr/bin/env bash\n",
        "TOKEN=$(orq-chave CLOUDFLARE_API_TOKEN)\n",
        "STRIPE_OP=$(op read \"op://Meu Cofre/Stripe Prod/secret_key\")\n",
        "GH_PASS=$(pass-cli item view pass://Time/GitHub/pat)\n",
        "orq-chave --listar\n",
    );

    let res = varrer_entradas_descoberta(&[
        (".env", env_conteudo.as_bytes()),
        (".env.example", b"EXAMPLE_ONLY_KEY=fake\n"),
        (".git/.env", b"GIT_INTERNO_KEY=ignorar\n"),
        ("node_modules/a/.env", b"NODE_MOD_KEY=ignorar\n"),
        ("scripts/deploy.sh", script_conteudo.as_bytes()),
    ]);

    assert_eq!(res.arquivos_analisados, 2);
    assert_eq!(res.arquivos_ignorados, 3);

    let json_res = serde_json::to_string(&res).unwrap();
    let dbg_res = format!("{res:?}");
    assert!(!json_res.contains(segredo_1));
    assert!(!json_res.contains(segredo_2));
    assert!(!dbg_res.contains(segredo_1));
    assert!(!dbg_res.contains(segredo_2));
    assert!(!json_res.contains("NODE_ENV"));
    assert!(!json_res.contains("NEXT_PUBLIC_KEY"));
    assert!(!json_res.contains("EXAMPLE_ONLY_KEY"));
    assert!(!json_res.contains("GIT_INTERNO_KEY"));

    assert!(res.sinais.iter().any(|s| {
        s.nome_variavel == "STRIPE_SECRET_KEY"
            && s.servico_inferido == "stripe"
            && s.tipo_sinal == TipoSinalDescoberta::ChaveSoltaEnv
    }));
    assert!(res.sinais.iter().any(|s| {
        s.nome_variavel == "ANTHROPIC_API_KEY"
            && s.servico_inferido == "anthropic"
            && s.tipo_sinal == TipoSinalDescoberta::ChaveSoltaEnv
    }));
    assert!(res.sinais.iter().any(|s| {
        s.nome_variavel == "CLOUDFLARE_API_TOKEN"
            && s.servico_inferido == "cloudflare"
            && s.tipo_sinal == TipoSinalDescoberta::ChamadaOrqChave
    }));
    assert!(res.sinais.iter().any(|s| {
        s.nome_variavel == "STRIPE_OP"
            && s.servico_inferido == "stripe"
            && s.tipo_sinal == TipoSinalDescoberta::ReferenciaOnepassword
    }));
    assert!(res.sinais.iter().any(|s| {
        s.nome_variavel == "GH_PASS" && s.tipo_sinal == TipoSinalDescoberta::ReferenciaProtonPass
    }));

    // Limite estrito de no máximo 3 localizações por sinal
    let mut acum = AcumuladorDescoberta::novo();
    for i in 1..=6 {
        let caminho = format!("servicos/s{i}/.env");
        escanear_env_bytes(
            &caminho,
            b"OPENAI_API_KEY=sk-segredo-descartado\n",
            &mut acum,
        )
        .unwrap();
    }
    let soltas = acum.finalizar_chaves_soltas();
    assert_eq!(soltas.len(), 1);
    assert_eq!(soltas[0].locais.len(), MAX_LOCAIS_POR_SINAL);
    assert_eq!(soltas[0].locais[0].caminho, "servicos/s1/.env");
    assert_eq!(soltas[0].locais[2].caminho, "servicos/s3/.env");

    // Varredura em disco temporário respeitando diretórios ignorados e > 1 MiB
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join(".env"), b"STRIPE_KEY=sk_segredo_em_disco\n").unwrap();
    fs::write(tmp.path().join(".env.example"), b"EXEMPLO_KEY=nao\n").unwrap();
    fs::create_dir_all(tmp.path().join("node_modules")).unwrap();
    fs::write(
        tmp.path().join("node_modules/.env"),
        b"DEPENDENCIA_KEY=nao\n",
    )
    .unwrap();
    fs::create_dir_all(tmp.path().join("scripts")).unwrap();
    fs::write(
        tmp.path().join("scripts/run.sh"),
        b"export RESEND_KEY=$(orq-chave RESEND_API_KEY)\n",
    )
    .unwrap();

    let res_disco = varrer_diretorio_descoberta(tmp.path(), 2_000).unwrap();
    let json_disco = serde_json::to_string(&res_disco).unwrap();
    assert!(!json_disco.contains("sk_segredo_em_disco"));
    assert!(!json_disco.contains("EXEMPLO_KEY"));
    assert!(!json_disco.contains("DEPENDENCIA_KEY"));
    assert!(
        res_disco
            .sinais
            .iter()
            .any(|s| s.nome_variavel == "STRIPE_KEY")
    );
    assert!(
        res_disco
            .sinais
            .iter()
            .any(|s| s.nome_variavel == "RESEND_API_KEY")
    );
    assert_eq!(inferir_servico_por_nome("RESEND_API_KEY"), "email");

    // Script > 1 MiB ignorado
    let mut acum_big = AcumuladorDescoberta::novo();
    let big = vec![b'a'; (MAX_ARQUIVO_DESCOBERTA_BYTES as usize) + 10];
    assert!(!escanear_script_bytes("scripts/big.sh", &big, &mut acum_big).unwrap());
}

#[test]
fn c5_43_agregador_estado_integracoes_cache_120s_rate_limit_6_min_e_sanitizacao() {
    let mut agr = AgregadorEstadoIntegracoes::novo();
    let ana = ator_membro("ana", EscopoAparelho::Operacao);
    let sa = ator_so_apps("ana");

    // so_apps -> 403
    assert_eq!(
        agr.consultar_estado(&sa, false, AGORA, Vec::new)
            .unwrap_err()
            .codigo,
        ERRO_SO_APPS_PROIBIDO
    );

    // Sanitização de destinos (URL com credenciais/query/segredo no path e CLI com args secretos)
    assert_eq!(
        sanitizar_destino_integracao(
            "https://user:senha@mcp.stripe.com/v1/sk_li\x76e_segredo123456789012345?api_key=xyz#top"
        ),
        "https://mcp.stripe.com"
    );
    assert_eq!(
        sanitizar_destino_integracao(
            "API_KEY=segredo123 /usr/local/bin/mcp-github --token=ghp_secreto -H Authorization:Bearer"
        ),
        "mcp-github"
    );

    let mut coletas = 0usize;
    let montar_brutas = |cont: &mut usize| -> Vec<EntradaIntegracaoBruta> {
        *cont += 1;
        vec![
            EntradaIntegracaoBruta {
                nome: "Stripe MCP".to_owned(),
                origem: OrigemIntegracao::ConectorMcp,
                destino_bruto: Zeroizing::new(
                    "https://u:p@mcp.stripe.com/mcp?token=segredo_query".to_owned(),
                ),
                estado: EstadoIntegracao::Conectada,
                cabecalhos_secretos: vec![(
                    "Authorization".to_owned(),
                    Zeroizing::new("Bearer sk_live_nao_expor".to_owned()),
                )],
                argumentos_sensiveis: vec![Zeroizing::new("--secret=nao_expor".to_owned())],
                ultima_verificacao_em: Some(AGORA),
            },
            EntradaIntegracaoBruta {
                nome: "GitHub Local".to_owned(),
                origem: OrigemIntegracao::CliLocal,
                destino_bruto: Zeroizing::new("/usr/bin/gh-mcp --api-key=ghp_nao_expor".to_owned()),
                estado: EstadoIntegracao::PrecisaAutorizar,
                cabecalhos_secretos: vec![],
                argumentos_sensiveis: vec![Zeroizing::new("--api-key=ghp_nao_expor".to_owned())],
                ultima_verificacao_em: None,
            },
        ]
    };

    // 1ª chamada popula cache (120 s)
    let r1 = agr
        .consultar_estado(&ana, false, AGORA, || montar_brutas(&mut coletas))
        .unwrap();
    assert!(!r1.do_cache);
    assert_eq!(coletas, 1);
    assert_eq!(r1.expira_em, AGORA + CACHE_INTEGRACOES_TTL_S);
    let json_r1 = serde_json::to_string(&r1).unwrap();
    assert!(!json_r1.contains("sk_live_nao_expor"));
    assert!(!json_r1.contains("segredo_query"));
    assert!(!json_r1.contains("ghp_nao_expor"));
    assert!(!json_r1.contains("u:p@"));

    // 2ª chamada dentro de 120 s usa cache sem recoletar
    let r2 = agr
        .consultar_estado(&ana, false, AGORA + 119, || montar_brutas(&mut coletas))
        .unwrap();
    assert!(r2.do_cache);
    assert_eq!(coletas, 1);

    // Após 120 s expira cache e recoleta
    let r3 = agr
        .consultar_estado(&ana, false, AGORA + 120, || montar_brutas(&mut coletas))
        .unwrap();
    assert!(!r3.do_cache);
    assert_eq!(coletas, 2);

    // Rate limit 6/min para ?forcar=1: 6 passam, 7ª devolve 429
    let base_rl = AGORA + 500;
    for i in 0..RATE_LIMIT_FORCAR_MAX {
        let rf = agr
            .consultar_estado(&ana, true, base_rl + (i as i64), || {
                montar_brutas(&mut coletas)
            })
            .unwrap();
        assert!(!rf.do_cache);
    }
    let err_429 = agr
        .consultar_estado(&ana, true, base_rl + 10, || montar_brutas(&mut coletas))
        .unwrap_err();
    assert_eq!(err_429.status, 429);
    assert_eq!(err_429.codigo, ERRO_INTEGRACAO_RATE_LIMIT);
    assert!(err_429.pode_repetir);

    // Após 60 s da 1ª chamada forçada, volta a permitir
    let r_apos_janela = agr
        .consultar_estado(&ana, true, base_rl + 60, || montar_brutas(&mut coletas))
        .unwrap();
    assert!(!r_apos_janela.do_cache);
}

// ============================================================================================
// Contrato transversal: 100% snake_case em todos os payloads serializados
// ============================================================================================

#[test]
fn c5_todos_contratos_json_em_snake_case_estrito() {
    let amostras: Vec<(&str, Value)> = vec![
        (
            "cofre_publico",
            serde_json::to_value(CofrePublico {
                id: "cfr_1".to_owned(),
                nome: "Time".to_owned(),
                provedor: ProvedorCofre::ProtonPass,
                escopo: EscopoCofreCadastro::Restrito,
                dono_pessoa: None,
                prioridade: 10,
                estado: EstadoCofre::Ativo,
                cofres_visiveis: vec!["Prod".to_owned()],
                ultimo_teste_em: Some(AGORA),
                erro_resumo_sanitizado: None,
                lista_acesso: Some(vec!["ana".to_owned()]),
            })
            .unwrap(),
        ),
        (
            "referencia_chave",
            serde_json::to_value(ReferenciaChave::Onepassword {
                cofre: "Prod".to_owned(),
                item: "Stripe".to_owned(),
                campo: "secret".to_owned(),
            })
            .unwrap(),
        ),
        (
            "chave_publica",
            serde_json::to_value(ChavePublica {
                id: "chv_1".to_owned(),
                nome: "STRIPE_KEY".to_owned(),
                escopo: EscopoChave::Pessoal,
                dono_ou_app_id: "ana".to_owned(),
                cofre_id: "cfr_1".to_owned(),
                tipo_valor: TipoValorChave::SecretoLocal,
                sufixo_mascarado: "••••1234".to_owned(),
                servico: "Stripe".to_owned(),
                finalidade: "Cobrança".to_owned(),
                expira_em: None,
                criado_em: AGORA,
                rotacionado_em: AGORA,
            })
            .unwrap(),
        ),
        (
            "notificacao_agente",
            serde_json::to_value(NotificacaoAgenteChaveGuardada {
                nome: "STRIPE_KEY".to_owned(),
                guardada: true,
            })
            .unwrap(),
        ),
        (
            "erro_s44",
            serde_json::to_value(validar_remocao_cofre_sem_chaves(2).unwrap_err()).unwrap(),
        ),
        (
            "teste_conexao_aprovado",
            serde_json::to_value(TesteConexaoAprovado {
                provedor: ProvedorCofre::Onepassword,
                endpoint_validado: Some("https://api.1password.com/v1".to_owned()),
                cofres_visiveis: vec!["Prod".to_owned()],
                duracao_ms: 120,
                testado_em: AGORA,
            })
            .unwrap(),
        ),
        (
            "resultado_descoberta",
            serde_json::to_value(varrer_entradas_descoberta(&[(
                ".env",
                b"OPENAI_API_KEY=sk-descartado\n",
            )]))
            .unwrap(),
        ),
    ];

    for (rotulo, val) in amostras {
        conferir_chaves_snake_case(&val, rotulo);
    }
}

// ============================================================================================
// Regressões Auditoria R2 · 1 Crítico, 4 Altos, 3 Médios e 1 Baixo (4 subitens)
// ============================================================================================

#[test]
fn r2_critico1_env_multiline_nao_vaza_valor_interno() {
    let conteudo = concat!(
        "TLS_PRIVATE_KEY=\"-----BEGIN PRIVATE KEY-----\n",
        "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw\n",
        "MySecretPemLastLine99==\n",
        "-----END PRIVATE KEY-----\"\n",
        "WEBHOOK_SECRET=\"linha1\n",
        "SegredoVazadoInterno=valor\n",
        "linha3\"\n",
        "SINGLE_QUOTED='primeira\n",
        "VazadoAspasSimples=segredo\n",
        "terceira'\n",
        "ESCAPED_DOUBLE=\"antes\\\"ainda_dentro\n",
        "VazadoComEscape=segredo\n",
        "depois\"\n",
        "CRASE_KEY=`linha_a\n",
        "VazadoCrase=segredo\n",
        "linha_b`\n",
        "STRIPE_FINAL_KEY=sk_live_apos_multiline\n",
    );

    let res = varrer_entradas_descoberta(&[(".env", conteudo.as_bytes())]);
    let nomes: Vec<&str> = res
        .sinais
        .iter()
        .map(|s| s.nome_variavel.as_str())
        .collect();
    assert_eq!(
        nomes,
        vec![
            "CRASE_KEY",
            "ESCAPED_DOUBLE",
            "SINGLE_QUOTED",
            "STRIPE_FINAL_KEY",
            "TLS_PRIVATE_KEY",
            "WEBHOOK_SECRET",
        ]
    );

    let json = serde_json::to_string(&res).unwrap();
    let dbg = format!("{res:?}");
    for proibido in [
        "MYSECRETPEMLASTLINE99",
        "MySecretPemLastLine99",
        "SEGREDOVAZADOINTERNO",
        "SegredoVazadoInterno",
        "VAZADOASPASSIMPLES",
        "VAZADOCOMESCAPE",
        "VAZADOCRASE",
        "sk_live_apos_multiline",
    ] {
        assert!(!json.contains(proibido), "vazou em JSON: {proibido}");
        assert!(!dbg.contains(proibido), "vazou em Debug: {proibido}");
    }

    // Conferir linhas exatas após valores multiline
    let stripe = res
        .sinais
        .iter()
        .find(|s| s.nome_variavel == "STRIPE_FINAL_KEY")
        .unwrap();
    assert_eq!(stripe.locais[0].linha, 17);
}

#[test]
fn r2_alto2_redator_intercalacao_basic_3_offsets_percent_misto_anti_cascata_e_perf() {
    let seg = "sk_live_Segredo+Teste/Igual=9988";
    let mut redator = RedatorSegredos::novo();
    redator.registrar("STRIPE_KEY", seg);

    // 1. Intercalação com zero-width, bidi, C0/DEL/C1 e tags Unicode
    let intercalado = "v=\u{200B}sk_live_\u{200B}Seg\u{202E}redo\x07+Teste/Igual\u{FEFF}=99\u{E0041}88 fim\u{202E}fora";
    let out_inter = redator.redigir_texto(intercalado);
    assert!(!out_inter.contains("Segredo"));
    assert!(!out_inter.contains("9988"));
    assert!(out_inter.contains("[SEGREDO_REDIGIDO:STRIPE_KEY]"));
    // Preserva caractere M-73 fora do segredo
    assert!(out_inter.ends_with(" fim\u{202E}fora"));

    // 2. Basic Auth nos 3 offsets (admin: len 6 % 3 == 0, abc: len 4 % 3 == 1, user: len 5 % 3 == 2)
    for prefixo in ["admin:", "abc:", "user:"] {
        let combinado = format!("{prefixo}{seg}");
        let b64_std = STANDARD.encode(combinado.as_bytes());
        let b64_url = URL_SAFE_NO_PAD.encode(combinado.as_bytes());
        let linha = format!("Authorization: Basic {b64_std} | url={b64_url}");
        let redigida = redator.redigir_texto(&linha);
        assert!(
            redigida.contains("[SEGREDO_REDIGIDO:STRIPE_KEY]"),
            "offset não redigido para prefixo {prefixo:?}: {redigida}"
        );
        // Nenhuma fatia Base64 longa do segredo sobrevive
        assert!(!redigida.contains(&b64_std[6..]));
        assert!(!redigida.contains(&b64_url[6..]));
    }

    // 3. Percent-encoding misto (%2b...%2F...%3d) e com '/' crua (%2b.../...%3d)
    let misto1 = "url=https://x.test/?k=sk_live_Segredo%2bTeste%2FIgual%3d9988";
    let misto2 = "url=https://x.test/sk_live_Segredo%2bTeste/Igual%3d9988";
    assert_eq!(
        redator.redigir_texto(misto1),
        "url=https://x.test/?k=[SEGREDO_REDIGIDO:STRIPE_KEY]"
    );
    assert_eq!(
        redator.redigir_texto(misto2),
        "url=https://x.test/[SEGREDO_REDIGIDO:STRIPE_KEY]"
    );

    // 4. Anti-cascata: dois segredos, inclusive um que casa parte do próprio texto do marcador
    let mut r_casc = RedatorSegredos::novo();
    r_casc.registrar("CHAVE_UM", "segredo_alfa_123456");
    r_casc.registrar("CHAVE_DOIS", "SEGREDO_REDIGIDO");
    let out_casc = r_casc.redigir_texto("a=segredo_alfa_123456 b=SEGREDO_REDIGIDO");
    assert_eq!(
        out_casc,
        "a=[SEGREDO_REDIGIDO:CHAVE_UM] b=[SEGREDO_REDIGIDO:CHAVE_DOIS]"
    );

    // 5. Caminho rápido 0-alocação em miss
    assert!(matches!(
        redator.redigir_texto_cow("texto comum sem nenhum segredo registrado"),
        Cow::Borrowed(_)
    ));

    // 6. Desempenho O(N): 100 segredos × 512 KiB
    let mut r_perf = RedatorSegredos::novo();
    for i in 0..100usize {
        r_perf.registrar(
            &format!("SEGREDO_{i:03}"),
            &format!("tok_perf_unico_{i:03}_ABCDEFGH123456"),
        );
    }
    let mut bloco = "linha de log operacional normal sem credenciais\n".repeat(11_000);
    assert!(bloco.len() >= 512 * 1024);
    bloco.push_str("fim=tok_perf_unico_042_ABCDEFGH123456");

    let t0 = Instant::now();
    let saida_perf = r_perf.redigir_texto(&bloco);
    let duracao = t0.elapsed();
    assert!(!saida_perf.contains("tok_perf_unico_042_ABCDEFGH123456"));
    assert!(saida_perf.ends_with("fim=[SEGREDO_REDIGIDO:SEGREDO_042]"));
    assert!(
        duracao.as_secs() < 2,
        "redação de 100 segredos × 512 KiB levou {:?} (acima do orçamento O(N))",
        duracao
    );
}

#[test]
fn r2_alto3_sanitizar_destino_uris_nao_http_e_comando_com_aspas() {
    assert_eq!(
        sanitizar_destino_integracao("redis://:SuperSecretRedisPass@10.0.0.5:6379"),
        "redis://10.0.0.5:6379"
    );
    assert_eq!(
        sanitizar_destino_integracao("postgres://admin:PgPass123@db.local:5432/app"),
        "postgres://db.local:5432"
    );
    assert_eq!(
        sanitizar_destino_integracao("wss://user:tok@ws.example.com/feed?token=x"),
        "wss://ws.example.com"
    );
    assert_eq!(
        sanitizar_destino_integracao(
            "AUTH=\"Bearer sk_live_secret_998877\" /usr/local/bin/mcp-server --secret=abc"
        ),
        "mcp-server"
    );
    assert_eq!(
        sanitizar_destino_integracao(
            "env -i TOKEN='sk_live_999' /opt/ferramentas/mcp-cli --flag=1"
        ),
        "mcp-cli"
    );
    // Aspas não fechadas -> nunca vazar token
    let ambiguo = sanitizar_destino_integracao(
        "AUTH=\"Bearer sk_live_secret_998877 /usr/local/bin/mcp-server",
    );
    assert_eq!(ambiguo, "[comando_local]");
    assert!(!ambiguo.contains("sk_live_secret_998877"));
}

#[test]
fn r2_alto4_listar_orq_chave_valida_so_peercred_e_identidade() {
    let cofres = vec![cofre_reg(
        "cfr_time",
        "Time",
        ProvedorCofre::LocalHkdf,
        EscopoCofreCadastro::Time,
        None,
        10,
        &[],
    )];
    let mut mapa = BTreeMap::new();
    mapa.insert("cfr_time".to_owned(), vec!["TIME_KEY".to_owned()]);

    // UID divergente (SO_PEERCRED) -> 403
    let ana = ator_membro("ana", EscopoAparelho::Operacao);
    let pol_uid_ruim = PoliticaResolucaoOrqChave {
        uid_esperado: Some(1000),
        uid_peer: Some(2000),
        ..PoliticaResolucaoOrqChave::default()
    };
    let err_uid = listar_nomes_alcancaveis_orq_chave(&ana, &cofres, &pol_uid_ruim, &[], &mapa, &[])
        .unwrap_err();
    assert_eq!(err_uid.status, 403);
    assert_eq!(err_uid.codigo, ERRO_ACESSO_NEGADO);

    // pessoa vazia -> 403
    let ator_vazio = ator_membro("", EscopoAparelho::Operacao);
    let pol_ok = PoliticaResolucaoOrqChave::default();
    let err_vazio =
        listar_nomes_alcancaveis_orq_chave(&ator_vazio, &cofres, &pol_ok, &[], &mapa, &[])
            .unwrap_err();
    assert_eq!(err_vazio.status, 403);
    assert_eq!(err_vazio.codigo, ERRO_ACESSO_NEGADO);
}

#[test]
fn r2_alto5_zero_leitura_em_cofre_proibido_e_zero_oraculo_pessoal_alheio() {
    struct FonteEspia {
        inner: RepositorioResolucaoMemoria,
        leituras_cofre: Mutex<Vec<String>>,
        leituras_ext: Mutex<Vec<String>>,
    }

    impl FonteResolucaoChaves for FonteEspia {
        fn buscar_env_sessao(&self, nome: &str) -> Option<Zeroizing<String>> {
            self.inner.buscar_env_sessao(nome)
        }
        fn buscar_no_cofre(
            &self,
            cofre_id: &str,
            nome: &str,
        ) -> Result<Option<Zeroizing<String>>, ErroProvedorResolucao> {
            self.leituras_cofre
                .lock()
                .unwrap()
                .push(cofre_id.to_owned());
            self.inner.buscar_no_cofre(cofre_id, nome)
        }
        fn buscar_referencia_externa(
            &self,
            cofre_id: &str,
            referencia: &ReferenciaChave,
        ) -> Result<Option<Zeroizing<String>>, ErroProvedorResolucao> {
            self.leituras_ext.lock().unwrap().push(cofre_id.to_owned());
            self.inner.buscar_referencia_externa(cofre_id, referencia)
        }
        fn buscar_chave_solta_area(&self, area: &str, nome: &str) -> Option<Zeroizing<String>> {
            self.inner.buscar_chave_solta_area(area, nome)
        }
        fn contem_metadado_no_cofre(&self, cofre_id: &str, nome: &str) -> bool {
            self.inner.contem_metadado_no_cofre(cofre_id, nome)
        }
        fn contem_metadado_referencia_externa(
            &self,
            cofre_id: &str,
            referencia: &ReferenciaChave,
        ) -> bool {
            self.inner
                .contem_metadado_referencia_externa(cofre_id, referencia)
        }
    }

    let mut cfr_op_leo = cofre_reg(
        "cfr_p_op_leo",
        "1Password Leo",
        ProvedorCofre::Onepassword,
        EscopoCofreCadastro::Pessoal,
        Some("leo"),
        10,
        &[],
    );
    cfr_op_leo.cofres_visiveis = vec!["VaultLeo".to_owned()];

    let cofres = vec![
        cofre_reg(
            "cfr_p_loc_leo",
            "Pessoal Leo",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Pessoal,
            Some("leo"),
            10,
            &[],
        ),
        cfr_op_leo,
        cofre_reg(
            "cfr_r_admin",
            "Restrito Admin",
            ProvedorCofre::LocalHkdf,
            EscopoCofreCadastro::Restrito,
            None,
            5,
            &["leo"],
        ),
    ];

    let mut repo = RepositorioResolucaoMemoria::novo();
    repo.inserir_no_cofre("cfr_p_loc_leo", "SEGREDO_DO_LEO", "segredo_pessoal_leo");
    repo.inserir_referencia_externa(
        "cfr_p_op_leo",
        "op://VaultLeo/Banco/senha",
        "senha_banco_leo",
    );
    repo.inserir_no_cofre("cfr_r_admin", "CHAVE_RESTRITA", "valor_restrito");

    let espia = FonteEspia {
        inner: repo,
        leituras_cofre: Mutex::new(Vec::new()),
        leituras_ext: Mutex::new(Vec::new()),
    };

    let ana = ator_membro("ana", EscopoAparelho::Operacao);
    let pol = PoliticaResolucaoOrqChave::default();

    // 1. Ana consulta chave pessoal existente de Leo vs inexistente: AMBAS devolvem exit 2 (sem oráculo)
    let r_existe = resolver_orq_chave(
        "cofre://pessoal/SEGREDO_DO_LEO",
        &ana,
        &cofres,
        &pol,
        &espia,
        AGORA,
    );
    let r_nao_existe = resolver_orq_chave(
        "cofre://pessoal/NAO_EXISTE_NO_LEO",
        &ana,
        &cofres,
        &pol,
        &espia,
        AGORA,
    );
    let r_op_leo = resolver_orq_chave(
        "op://VaultLeo/Banco/senha",
        &ana,
        &cofres,
        &pol,
        &espia,
        AGORA,
    );

    assert_eq!(r_existe.codigo_saida, CodigoSaidaOrqChave::NaoEncontrada);
    assert_eq!(
        r_nao_existe.codigo_saida,
        CodigoSaidaOrqChave::NaoEncontrada
    );
    assert_eq!(r_op_leo.codigo_saida, CodigoSaidaOrqChave::NaoEncontrada);

    // 2. Ana consulta chave em cofre restrito proibido: devolve exit 3 SEM ler valor no cofre!
    let r_rest = resolver_orq_chave("CHAVE_RESTRITA", &ana, &cofres, &pol, &espia, AGORA);
    assert_eq!(r_rest.codigo_saida, CodigoSaidaOrqChave::AcessoNegado);

    // ZERO chamadas de busca de segredo em cofres de Leo ou no restrito proibido!
    assert!(espia.leituras_cofre.lock().unwrap().is_empty());
    assert!(espia.leituras_ext.lock().unwrap().is_empty());
}

#[test]
fn r2_medio6_teste_conexao_debug_redacted_e_sanitizacao_basic_bearer_multi_arroba() {
    let seg_url = "https://user:p@ssSecret99@api.example.com/v1";
    let erro_cru = format!(
        "falha em {seg_url} com {{\"Authorization\":\"Bearer sk_json_secret_99\",\"Alt\":\"Basic dXNlcjpzZW5oYQ==\"}}"
    );
    let teste = TesteConexaoCofre {
        provedor: ProvedorCofre::Onepassword,
        endpoint_https: Some(seg_url.to_owned()),
        timeout_ms: 5_000,
        executado: true,
        sucesso: false,
        duracao_ms: 100,
        cofres_visiveis: vec![],
        testado_em: Some(AGORA),
        erro_bruto: Some(Zeroizing::new(erro_cru.clone())),
    };

    // Debug de TesteConexaoCofre redige erro_bruto e endpoint_https
    let dbg = format!("{teste:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("p@ssSecret99"));
    assert!(!dbg.contains("sk_json_secret_99"));
    assert!(!dbg.contains("dXNlcjpzZW5oYQ=="));

    // sanitizar_erro_cofre remove múltiplos `@`, Bearer dentro de JSON e Basic <b64>
    let limpo = sanitizar_erro_cofre(&erro_cru, None);
    assert!(!limpo.contains("p@ssSecret99"));
    assert!(!limpo.contains("sk_json_secret_99"));
    assert!(!limpo.contains("dXNlcjpzZW5oYQ=="));
    assert!(limpo.contains("https://[CREDENCIAL_OMITIDA]@api.example.com/v1"));

    // Também cobre Basic Auth com credencial fornecida nos 3 offsets Base64
    let cred = CredencialCofre::nova("ops_MinhaCredencial9988").unwrap();
    let basic_offset1 = STANDARD.encode("abc:ops_MinhaCredencial9988".as_bytes());
    let limpo_b = sanitizar_erro_cofre(&format!("hdr: Basic {basic_offset1}"), Some(&cred));
    assert!(!limpo_b.contains(&basic_offset1));
    assert!(!limpo_b.contains("ops_MinhaCredencial9988"));
}

#[test]
fn r2_medio7_ssrf_r12_bloqueia_arpa_local_internal_localhost_e_arroba_vazio() {
    for bloqueado in [
        "https://arpa/v1",
        "https://foo.arpa/v1",
        "https://foo.arpa./v1",
        "https://local/v1",
        "https://foo.local./v1",
        "https://internal/v1",
        "https://foo.internal./v1",
        "https://localhost./v1",
        "https://sub.localhost/v1",
        "https://home.arpa/v1",
        "https://x.home.arpa./v1",
        "https://@api.1password.com/v1",
    ] {
        let err = validar_endpoint_cofre_https(bloqueado).unwrap_err();
        assert_eq!(err.status, 400, "endpoint: {bloqueado:?}");
        assert_eq!(
            err.codigo, ERRO_ENDPOINT_SSRF_BLOQUEADO,
            "endpoint: {bloqueado:?}"
        );
    }
}

#[test]
fn r2_medio8_rate_limit_resiliente_a_recuo_de_relogio_e_i64_min() {
    let mut agr = AgregadorEstadoIntegracoes::novo();
    let ana = ator_membro("ana", EscopoAparelho::Operacao);

    // 1. Chamada em t=1000, seguida de recuo de relógio para 950..955 (descarta t=1000 no futuro)
    agr.consultar_estado(&ana, true, 1_000, Vec::new).unwrap();
    for ts in 950..=955 {
        agr.consultar_estado(&ana, true, ts, Vec::new).unwrap();
    }
    // 7ª chamada em 955 estoura 6/min com retry_after_s estritamente em 1..=60 (jamais 105!)
    let err = agr.consultar_estado(&ana, true, 955, Vec::new).unwrap_err();
    assert_eq!(err.status, 429);
    let retry = err
        .detalhes
        .as_ref()
        .and_then(|d| d.get("retry_after_s"))
        .and_then(Value::as_i64)
        .unwrap();
    assert!(
        (1..=60).contains(&retry),
        "retry_after_s fora de 1..=60: {retry}"
    );
    assert_eq!(retry, 55);

    // Avanço para 1020 libera normalmente (entradas 950..955 expiraram)
    agr.consultar_estado(&ana, true, 1_020, Vec::new).unwrap();

    // Extremo i64::MIN não faz overflow nem produz retry_after_s fora de 1..=60
    let mut agr_min = AgregadorEstadoIntegracoes::novo();
    for _ in 0..RATE_LIMIT_FORCAR_MAX {
        agr_min
            .consultar_estado(&ana, true, i64::MIN, Vec::new)
            .unwrap();
    }
    let err_min = agr_min
        .consultar_estado(&ana, true, i64::MIN, Vec::new)
        .unwrap_err();
    let retry_min = err_min
        .detalhes
        .as_ref()
        .and_then(|d| d.get("retry_after_s"))
        .and_then(Value::as_i64)
        .unwrap();
    assert!((1..=60).contains(&retry_min));
}

#[test]
fn r2_baixo9_defesa_em_profundidade() {
    let hash = calcular_hash_acao_canonico("op", &["x"]);

    // 9a. validar_reautenticacao_titular recusa so_apps e TipoAtor::Servico mesmo se chamada direta
    let sa = ator_so_apps("ana");
    let p_ana = prova_titular_valida("ana", &hash);
    assert_eq!(
        validar_reautenticacao_titular(&sa, Some(&p_ana), &hash, AGORA, "C5-40.1")
            .unwrap_err()
            .codigo,
        ERRO_SO_APPS_PROIBIDO
    );
    let srv = AtorCofre {
        pessoa: "ana".to_owned(),
        tipo_ator: TipoAtor::Servico,
        papel: PapelConta::Administrador,
        escopo_acesso: EscopoAcessoConta::Completo,
        escopo_aparelho: EscopoAparelho::Admin,
    };
    assert_eq!(
        validar_reautenticacao_titular(&srv, Some(&p_ana), &hash, AGORA, "C5-40.1")
            .unwrap_err()
            .codigo,
        ERRO_ATOR_SOMENTE_PESSOA
    );

    // 9b. guardar_pedido_chave verifica estado terminal (409) ANTES de TTL expirado (410)
    let (mut pedido_guardado, _, _) = criar_pedido_chave(
        "pch_term_1",
        "ana",
        "ses_1",
        "fin",
        &EntradaPedirChave {
            nome: "KEY_TERMINAL".to_owned(),
            servico: "Stripe".to_owned(),
            pra: "Teste estado terminal".to_owned(),
            onde: None,
            app: None,
        },
        AGORA,
    )
    .unwrap();
    pedido_guardado.estado = EstadoPedidoChave::Guardada;

    let cofre_hkdf = Cofre::novo(CHAVE_MESTRA_FORTE);
    let cofre_ana = cofre_reg(
        "cfr_p_ana",
        "Pessoal Ana",
        ProvedorCofre::LocalHkdf,
        EscopoCofreCadastro::Pessoal,
        Some("ana"),
        10,
        &[],
    );
    let ana_op = ator_membro("ana", EscopoAparelho::Operacao);
    let err_term = guardar_pedido_chave(
        &EntradaGuardarPedidoChave {
            pedido: &pedido_guardado,
            cofre_destino: &cofre_ana,
            valor_bruto: "sk_live_teste_1234",
            tela_segura_cm43: true,
            prova_titular: Some(&p_ana),
            prova_nivel3: None,
            hash_acao_esperado: &hash,
            // Muito além do TTL de 24 h — ainda assim deve responder 409 (não 410)!
            agora_s: AGORA + TTL_PEDIDO_CHAVE_S + 3_600,
        },
        &ana_op,
        &cofre_hkdf,
    )
    .unwrap_err();
    assert_eq!(err_term.status, 409);
    assert_eq!(err_term.codigo, ERRO_PEDIDO_JA_RESOLVIDO);

    // 9c. EntradaIntegracaoBruta mantém campos sensíveis em Zeroizing e redige no Debug
    let entrada_bruta = EntradaIntegracaoBruta {
        nome: "Stripe".to_owned(),
        origem: OrigemIntegracao::ConectorMcp,
        destino_bruto: Zeroizing::new("https://u:super_secret_dest@mcp.stripe.com".to_owned()),
        estado: EstadoIntegracao::Conectada,
        cabecalhos_secretos: vec![(
            "Authorization".to_owned(),
            Zeroizing::new("Bearer super_secret_hdr".to_owned()),
        )],
        argumentos_sensiveis: vec![Zeroizing::new("--secret=super_secret_arg".to_owned())],
        ultima_verificacao_em: Some(AGORA),
    };
    let dbg_ent = format!("{entrada_bruta:?}");
    assert!(dbg_ent.contains("[REDACTED]"));
    assert!(!dbg_ent.contains("super_secret_dest"));
    assert!(!dbg_ent.contains("super_secret_hdr"));
    assert!(!dbg_ent.contains("super_secret_arg"));
}

// ============================================================================================
// Regressões R3 — auditoria (R2-1..R2-5)
// ============================================================================================

#[test]
fn r3_r2_1_fusao_intervalos_sobrepostos_redator() {
    // (a) Sobreposição parcial entre dois segredos distintos
    let mut red_ab = RedatorSegredos::novo();
    red_ab.registrar("KEY_A", "AAAA1111");
    red_ab.registrar("KEY_B", "1111BBBB99999999");
    let out_ab = red_ab.redigir_texto("val=AAAA1111BBBB99999999");
    assert_eq!(out_ab, "val=[SEGREDO_REDIGIDO:KEY_A]");
    assert!(!out_ab.contains("AAAA1111"));
    assert!(!out_ab.contains("BBBB99999999"));

    // Fronteiras UTF-8 preservadas ao redor de sobreposição
    let out_utf8 = red_ab.redigir_texto("olá=AAAA1111BBBB99999999—fim");
    assert_eq!(out_utf8, "olá=[SEGREDO_REDIGIDO:KEY_A]—fim");

    // (b) Self-overlap do mesmo segredo
    let mut red_self = RedatorSegredos::novo();
    red_self.registrar("SELF_TOK", "AAAA1111AAAA");
    let out_self = red_self.redigir_texto("x=AAAA1111AAAA1111AAAA");
    assert_eq!(out_self, "x=[SEGREDO_REDIGIDO:SELF_TOK]");
    assert!(!out_self.contains("AAAA"));
    assert!(!out_self.contains("1111"));

    // (c) Sobreposição parcial em texto percent-encoded misto
    let mut red_pct = RedatorSegredos::novo();
    red_pct.registrar("K1", "abc+1234");
    red_pct.registrar("K2", "1234+xyz9999");
    let out_pct = red_pct.redigir_texto("q=abc%2b1234%2Bxyz9999");
    assert_eq!(out_pct, "q=[SEGREDO_REDIGIDO:K1]");
    assert!(!out_pct.contains("abc"));
    assert!(!out_pct.contains("1234"));
    assert!(!out_pct.contains("xyz9999"));
}

#[test]
fn r3_r2_2_segredo_com_tab_e_intercalacao() {
    let mut red = RedatorSegredos::novo();
    red.registrar("TAB_KEY", "abc\t12345678");

    // Literal contendo `\t` (que dispara `precisa_normalizar == true`)
    let out_lit = red.redigir_texto("out=abc\t12345678");
    assert_eq!(out_lit, "out=[SEGREDO_REDIGIDO:TAB_KEY]");
    assert!(!out_lit.contains("12345678"));
    assert!(!out_lit.contains("abc\t"));

    // Intercalação de largura-zero sobre o segredo contendo `\t`
    let out_inter = red.redigir_texto("out=abc\t\u{200B}12345678");
    assert_eq!(out_inter, "out=[SEGREDO_REDIGIDO:TAB_KEY]");
    assert!(!out_inter.contains("12345678"));

    // Percent-encoded `\t` (`%09`)
    let out_pct = red.redigir_texto("out=abc%0912345678");
    assert_eq!(out_pct, "out=[SEGREDO_REDIGIDO:TAB_KEY]");
    assert!(!out_pct.contains("12345678"));
}

#[test]
fn r3_r2_3_sanitizar_destino_fallback_uri_sem_vazamento_senha() {
    let casos_bloqueados = [
        (
            "postgres://admin:SecretPass123#frag@db.local:5432/app",
            "postgres://[redigido]",
            "SecretPass123",
        ),
        (
            "https://user:SecretPass123#bad@api.example.com/v1",
            "https://[redigido]",
            "SecretPass123",
        ),
        (
            "amqp://guest:SuperPass99#1@mq.internal:5672/vhost",
            "amqp://[redigido]",
            "SuperPass99",
        ),
        (
            "redis://user:SecretPass123/0",
            "redis://[redigido]",
            "SecretPass123",
        ),
        // Senha estritamente numérica antes de `#` e `@` (quando Url::parse aceitaria como porta)
        (
            "postgres://admin:12345#frag@db.local:5432/app",
            "postgres://[redigido]",
            "12345",
        ),
        // Porta inválida (0 ou > 65535)
        ("redis://user:0/0", "redis://[redigido]", ":0"),
        ("redis://user:70000/0", "redis://[redigido]", "70000"),
    ];

    for (entrada, esperado, proibido) in casos_bloqueados {
        let sanitizado = sanitizar_destino_integracao(entrada);
        assert_eq!(
            sanitizado, esperado,
            "sanitização inesperada para {entrada:?}: {sanitizado:?}"
        );
        assert!(
            !sanitizado.contains(proibido),
            "vazou trecho proibido {proibido:?} em {sanitizado:?}"
        );
    }

    // Controles legítimos seguem funcionando normalmente
    assert_eq!(
        sanitizar_destino_integracao("redis://redis:6379/0"),
        "redis://redis:6379"
    );
    assert_eq!(
        sanitizar_destino_integracao("https://registry.npmjs.org/@scope/pkg"),
        "https://registry.npmjs.org"
    );
    assert_eq!(
        sanitizar_destino_integracao("http://[::1]:8080/v1?secret=nao"),
        "http://[::1]:8080"
    );
}

#[test]
fn r3_r2_4_comentario_env_com_igual_aspas_nao_cega_arquivo() {
    let conteudo = concat!(
        "# exemplo: AUTH=\"Bearer token_nao_fechado\n",
        "STRIPE_SECRET_KEY=sk_live_segredo_real_01\n",
        "OPENAI_API_KEY=sk-segredo_real_02\n",
    );
    let mut acc = AcumuladorDescoberta::novo();
    let escaneado = escanear_env_bytes(".env", conteudo.as_bytes(), &mut acc).unwrap();
    assert!(escaneado);

    let sinais = acc.finalizar_todos();
    let nomes: Vec<&str> = sinais.iter().map(|s| s.nome_variavel.as_str()).collect();
    assert_eq!(nomes, vec!["OPENAI_API_KEY", "STRIPE_SECRET_KEY"]);

    let json = serde_json::to_string(&sinais).unwrap();
    assert!(!json.contains("sk_live_segredo_real_01"));
    assert!(!json.contains("sk-segredo_real_02"));
    assert!(!json.contains("token_nao_fechado"));

    // Também com BOM UTF-8, espaços/tabs antes de `#` e aspas simples/crase não fechadas
    let conteudo_bom = concat!(
        "\u{FEFF}   # nota: AUTH='nao_fecha\n",
        "\t# outra: CMD=`nao_fecha\n",
        "GITHUB_TOKEN=ghp_segredo_real_03\n",
    );
    let mut acc_bom = AcumuladorDescoberta::novo();
    escanear_env_bytes(".env.local", conteudo_bom.as_bytes(), &mut acc_bom).unwrap();
    let sinais_bom = acc_bom.finalizar_todos();
    let nomes_bom: Vec<&str> = sinais_bom
        .iter()
        .map(|s| s.nome_variavel.as_str())
        .collect();
    assert_eq!(nomes_bom, vec!["GITHUB_TOKEN"]);
}

#[test]
fn r3_r2_5_redacao_bearer_token_basic_entre_aspas() {
    let amostras = [
        (
            "falha auth: Bearer \"segredo_aspas_123\" recusado",
            "segredo_aspas_123",
        ),
        (
            "falha auth: Token \"segredo_tok_456\" expirado",
            "segredo_tok_456",
        ),
        (
            "falha auth: Token 'segredo_simples_789' inválido",
            "segredo_simples_789",
        ),
        (
            "falha auth: Basic \"dXNlcjpzZW5oYV9iNjQ=\" negado",
            "dXNlcjpzZW5oYV9iNjQ=",
        ),
        (
            "json: \"header\":\"Bearer \\\"segredo_escapado_999\\\"\"",
            "segredo_escapado_999",
        ),
        (
            "\"Authorization\":\"Bearer sk_json_secret_99\"",
            "sk_json_secret_99",
        ),
    ];

    for (bruto, proibido) in amostras {
        let limpo = sanitizar_erro_cofre(bruto, None);
        assert!(
            !limpo.contains(proibido),
            "vazou {proibido:?} em sanitizar_erro_cofre({bruto:?}) => {limpo:?}"
        );
        assert!(
            limpo.contains("[CREDENCIAL_OMITIDA]"),
            "marcador ausente para {bruto:?} => {limpo:?}"
        );
    }
}
