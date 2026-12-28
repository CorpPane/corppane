#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Item do cofre para uso por agente e concessões (migração 084, `cofre_itens.rs`), sobre as
//! migrações oficiais. A chave é gravada pelo repositório (o valor sai cifrado de verdade); o valor
//! de teste não tem relação com credencial alguma.

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
use nucleo_arquivos_eventos::c5::repositorio::{
    AQuemConcessao, EscopoChaveC5, EscopoCofreC5, ModeloItemCofre, PedidoConcessaoCofre,
    PedidoCriarCofre, PedidoSalvarChave, ProvedorCofre, RepositorioC5, SaidaItemCofre,
    TipoItemCofre, TipoValorChave, UsoItemCofre, UsuarioItemCofre, normalizar_alvo_cofre,
    origem_de_url_cofre,
};
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use sqlx::SqlitePool;
use tempfile::TempDir;

const AGORA: i64 = 1_780_000_000;
const MESTRA: &str = "chave-mestra-de-teste-do-cofre-itens-com-32-bytes-ou-mais";
const VALOR: &str = "valor-de-teste-cofre-itens-0123456789";

struct Amb {
    _dir: TempDir,
    repo: RepositorioC5,
    n: SqlitePool,
    cofre: Cofre,
}

async fn amb() -> Amb {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let repo = RepositorioC5::abrir_sobre_esquema_oficial(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    )
    .await
    .unwrap();
    let n = repo.pool_nucleo().clone();
    for (pessoa, papel) in [
        ("ana", "usuario"),
        ("bia", "usuario"),
        ("adm", "administrador"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
             VALUES (?1, ?1 || '@exemplo.invalid', ?1, ?2, 'oidc', 1, 1)",
        )
        .bind(pessoa)
        .bind(papel)
        .execute(&n)
        .await
        .unwrap();
    }
    for (id, escopo, dono) in [
        ("cofre-ana", "pessoal", Some("ana")),
        ("cofre-time", "time", None),
    ] {
        sqlx::query(
            "INSERT INTO cofres_externos \
                (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
                 cofres_visiveis_json, criado_por, criado_em, atualizado_em, etag) \
             VALUES (?1, ?1, 'local_hkdf', ?2, ?3, 100, NULL, 'nao_testado', '[]', 'adm', ?4, ?4, \
                     '\"etag-fixo\"')",
        )
        .bind(id)
        .bind(escopo)
        .bind(dono)
        .bind(AGORA)
        .execute(&n)
        .await
        .unwrap();
    }
    Amb {
        _dir: dir,
        repo,
        n,
        cofre: Cofre::novo(MESTRA),
    }
}

fn ctx_membro() -> ContextoAutorizacaoC5 {
    let mut c = ContextoAutorizacaoC5::admin_valido(false);
    c.papel_conta = PapelConta::Membro;
    c
}

async fn chave(a: &Amb, nome: &str, escopo: EscopoChaveC5) -> String {
    let pessoal = escopo == EscopoChaveC5::Pessoal;
    let (ctx, pessoa, cofre_id) = if pessoal {
        (ctx_membro(), "ana", "cofre-ana")
    } else {
        (
            ContextoAutorizacaoC5::admin_valido(true),
            "adm",
            "cofre-time",
        )
    };
    a.repo
        .salvar_chave_cofre(
            &ctx,
            pessoa,
            pessoal,
            &a.cofre,
            &PedidoSalvarChave {
                nome: nome.to_owned(),
                escopo,
                dono_ou_app_id: pessoal.then(|| "ana".to_owned()),
                cofre_id: cofre_id.to_owned(),
                valor: VALOR.to_owned(),
                servico: "teste".to_owned(),
                finalidade: "cofre-itens".to_owned(),
                expira_em: None,
            },
            AGORA,
        )
        .await
        .unwrap()
        .id
}

fn usuario(pessoa: &str, funcionario: Option<i64>, area: &str) -> UsuarioItemCofre {
    UsuarioItemCofre {
        pessoa: pessoa.to_owned(),
        funcionario_id: funcionario,
        area_id: area.to_owned(),
    }
}

fn http(url: &str) -> SaidaItemCofre {
    SaidaItemCofre::Intermediado {
        url: url.to_owned(),
    }
}

#[test]
fn alvos_normalizados() {
    assert_eq!(
        normalizar_alvo_cofre("https://API.GitHub.com/").unwrap(),
        "https://api.github.com"
    );
    assert_eq!(
        normalizar_alvo_cofre("https://api.exemplo.com:443").unwrap(),
        "https://api.exemplo.com"
    );
    assert_eq!(
        normalizar_alvo_cofre("https://api.exemplo.com:8443").unwrap(),
        "https://api.exemplo.com:8443"
    );
    assert_eq!(
        normalizar_alvo_cofre("conector:docs-1").unwrap(),
        "conector:docs-1"
    );
    for ruim in [
        "http://api.exemplo.com",
        "https://api.exemplo.com/v1",
        "https://u:s@api.exemplo.com",
        "https://",
        "conector:Docs",
        "https://api.exemplo.com:0",
    ] {
        assert!(normalizar_alvo_cofre(ruim).is_err(), "{ruim}");
    }
    assert_eq!(
        origem_de_url_cofre("https://api.github.com/repos/x?y=1").as_deref(),
        Some("https://api.github.com")
    );
    assert_eq!(origem_de_url_cofre("https://u@api.github.com/"), None);
    assert_eq!(origem_de_url_cofre("http://api.github.com/"), None);
}

#[tokio::test]
async fn item_de_area_so_vale_na_area_e_so_sai_para_os_alvos() {
    let a = amb().await;
    let k = chave(&a, "GH_TOKEN", EscopoChaveC5::Pessoal).await;
    // Item antigo: intermediado, sem alvo → não sai do servidor.
    let r = a
        .repo
        .abrir_item_para_saida(
            &a.cofre,
            &usuario("ana", None, "trabalho"),
            "GH_TOKEN",
            &http("https://api.github.com/user"),
            AGORA,
        )
        .await;
    assert_eq!(r.unwrap_err().codigo, "chave.alvo_nao_permitido");

    // Só o dono define o modelo.
    let modelo = ModeloItemCofre {
        tipo: TipoItemCofre::Env,
        uso: UsoItemCofre::Intermediado,
        alvos: vec!["https://api.github.com".to_owned()],
        area_id: Some("trabalho".to_owned()),
    };
    let r = a
        .repo
        .definir_modelo_item("bia", PapelConta::Membro, &k, &modelo, AGORA)
        .await;
    assert_eq!(r.unwrap_err().codigo, "chave.sem_gestao");
    a.repo
        .definir_modelo_item("ana", PapelConta::Membro, &k, &modelo, AGORA)
        .await
        .unwrap();

    let v = a
        .repo
        .abrir_item_para_saida(
            &a.cofre,
            &usuario("ana", Some(3), "trabalho"),
            "GH_TOKEN",
            &http("https://api.github.com/user"),
            AGORA,
        )
        .await
        .unwrap();
    assert_eq!(v.valor.as_str(), VALOR);
    assert!(!format!("{v:?}").contains(VALOR), "Debug não mostra valor");

    // Outra área, outra origem, processo: não abre.
    let outra_area = a
        .repo
        .item_para_agente(&usuario("ana", None, "casa"), "GH_TOKEN", AGORA)
        .await;
    assert_eq!(outra_area.unwrap_err().status, 404);
    let r = a
        .repo
        .abrir_item_para_saida(
            &a.cofre,
            &usuario("ana", None, "trabalho"),
            "GH_TOKEN",
            &http("https://outro.exemplo.com/"),
            AGORA,
        )
        .await;
    assert_eq!(r.unwrap_err().codigo, "chave.alvo_nao_permitido");
    let r = a
        .repo
        .abrir_item_para_saida(
            &a.cofre,
            &usuario("ana", None, "trabalho"),
            "GH_TOKEN",
            &SaidaItemCofre::Processo {
                executavel: "gh".to_owned(),
            },
            AGORA,
        )
        .await;
    assert_eq!(r.unwrap_err().codigo, "chave.uso_nao_processo");

    // Toda tentativa foi auditada, sem valor.
    let ev = a.repo.pool_eventos().clone();
    let (n_aud, com_valor): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), SUM(instr(detalhes_json || alvo || motivo, ?1) > 0) \
           FROM auditoria_c5 WHERE categoria = 'chave' AND acao = 'usar_agente'",
    )
    .bind(VALOR)
    .fetch_one(&ev)
    .await
    .unwrap();
    assert_eq!(n_aud, 4);
    assert_eq!(com_valor, 0);
    let _ = &a.n;
}

#[tokio::test]
async fn chave_do_time_so_chega_ao_agente_por_concessao_e_revogada_nega() {
    let a = amb().await;
    let k = chave(&a, "API_TIME", EscopoChaveC5::Time).await;
    a.repo
        .definir_modelo_item(
            "adm",
            PapelConta::Administrador,
            &k,
            &ModeloItemCofre {
                tipo: TipoItemCofre::Api,
                uso: UsoItemCofre::Processo,
                alvos: vec![],
                area_id: None,
            },
            AGORA,
        )
        .await
        .unwrap();
    let saida = SaidaItemCofre::Processo {
        executavel: "aws".to_owned(),
    };
    // Bia vê a chave do time na tela, mas o agente dela não usa sem concessão.
    let r = a
        .repo
        .abrir_item_para_saida(
            &a.cofre,
            &usuario("bia", Some(7), "trabalho"),
            "API_TIME",
            &saida,
            AGORA,
        )
        .await;
    assert_eq!(r.unwrap_err().status, 404);

    // Membro não concede chave do time.
    let pedido = PedidoConcessaoCofre {
        a_quem: AQuemConcessao::Funcionario(7),
        area_id: Some("trabalho".to_owned()),
        expira_em: None,
    };
    let r = a
        .repo
        .conceder_item("bia", PapelConta::Membro, &k, &pedido, AGORA)
        .await;
    assert_eq!(r.unwrap_err().codigo, "chave.sem_gestao");
    let c = a
        .repo
        .conceder_item("adm", PapelConta::Administrador, &k, &pedido, AGORA)
        .await
        .unwrap();
    let r = a
        .repo
        .conceder_item("adm", PapelConta::Administrador, &k, &pedido, AGORA)
        .await;
    assert_eq!(r.unwrap_err().codigo, "concessao.ja_existe");

    // Agente 7 usa na área da concessão; agente 8 e outra área, não.
    let v = a
        .repo
        .abrir_item_para_saida(
            &a.cofre,
            &usuario("bia", Some(7), "trabalho"),
            "API_TIME",
            &saida,
            AGORA,
        )
        .await
        .unwrap();
    assert_eq!(v.item.uso, UsoItemCofre::Processo);
    for u in [
        usuario("bia", Some(8), "trabalho"),
        usuario("bia", Some(7), "casa"),
    ] {
        let r = a
            .repo
            .abrir_item_para_saida(&a.cofre, &u, "API_TIME", &saida, AGORA)
            .await;
        assert_eq!(r.unwrap_err().status, 404, "{u:?}");
    }

    // Revogar: quem não concedeu nem é administrador não revoga; depois de revogar, nega.
    let r = a
        .repo
        .revogar_concessao_item("bia", PapelConta::Membro, &c.concessao_id, AGORA + 1)
        .await;
    assert_eq!(r.unwrap_err().codigo, "concessao.revogacao_nao_permitida");
    a.repo
        .revogar_concessao_item("adm", PapelConta::Administrador, &c.concessao_id, AGORA + 1)
        .await
        .unwrap();
    let r = a
        .repo
        .abrir_item_para_saida(
            &a.cofre,
            &usuario("bia", Some(7), "trabalho"),
            "API_TIME",
            &saida,
            AGORA + 2,
        )
        .await;
    assert_eq!(r.unwrap_err().status, 404);
    let lista = a
        .repo
        .listar_concessoes_item("adm", PapelConta::Administrador, &k)
        .await
        .unwrap();
    assert_eq!(lista.len(), 1);
    assert_eq!(lista[0].motivo_revogacao.as_deref(), Some("dono"));
}

#[tokio::test]
async fn senha_nunca_abre_para_agente_nem_vai_a_processo() {
    let a = amb().await;
    let k = chave(&a, "SITE_SENHA", EscopoChaveC5::Pessoal).await;
    let r = a
        .repo
        .definir_modelo_item(
            "ana",
            PapelConta::Membro,
            &k,
            &ModeloItemCofre {
                tipo: TipoItemCofre::Senha,
                uso: UsoItemCofre::Processo,
                alvos: vec![],
                area_id: None,
            },
            AGORA,
        )
        .await;
    assert_eq!(r.unwrap_err().codigo, "chave.senha_nao_vai_a_processo");
    a.repo
        .definir_modelo_item(
            "ana",
            PapelConta::Membro,
            &k,
            &ModeloItemCofre {
                tipo: TipoItemCofre::Senha,
                uso: UsoItemCofre::Intermediado,
                alvos: vec!["https://site.exemplo.com".to_owned()],
                area_id: None,
            },
            AGORA,
        )
        .await
        .unwrap();
    let r = a
        .repo
        .abrir_item_para_saida(
            &a.cofre,
            &usuario("ana", None, "trabalho"),
            "SITE_SENHA",
            &http("https://site.exemplo.com/login"),
            AGORA,
        )
        .await;
    assert_eq!(r.unwrap_err().codigo, "chave.senha_so_no_navegador");
}

#[tokio::test]
async fn recifra_em_lotes_para_a_versao_ativa_sem_perder_valor() {
    use nucleo_fundacao::cofre::{EscopoCofre, versao_do_cifrado};
    const MESTRA_2: &str = "chave-mestra-nova-de-teste-do-cofre-itens-versao-dois";
    let a = amb().await;
    let k_time = chave(&a, "API_TIME", EscopoChaveC5::Time).await;
    let k_ana = chave(&a, "API_ANA", EscopoChaveC5::Pessoal).await;

    // Versão 1 ativa: nada a fazer.
    let r = a.repo.recifrar_lote_c5(&a.cofre, 10).await.unwrap();
    assert_eq!((r.recifrados, r.falhas, r.faltam), (0, 0, 0));

    // Versão 2 ativa com a 1 como anterior: um lote de 1 deixa 1 faltando; o segundo zera.
    let c2 = Cofre::com_rotacao((2, MESTRA_2), &[(1, MESTRA)]).unwrap();
    let r = a.repo.recifrar_lote_c5(&c2, 1).await.unwrap();
    assert_eq!((r.recifrados, r.falhas, r.faltam), (1, 0, 1));
    let r = a.repo.recifrar_lote_c5(&c2, 10).await.unwrap();
    assert_eq!((r.recifrados, r.falhas, r.faltam), (1, 0, 0));

    // Só com a 2, os dois valores abrem nos seus escopos.
    let so_2 = Cofre::com_rotacao((2, MESTRA_2), &[]).unwrap();
    for (id, escopo) in [
        (k_time, EscopoCofre::Time("_".to_owned())),
        (k_ana, EscopoCofre::Pessoa("ana".to_owned())),
    ] {
        let enc: String = sqlx::query_scalar("SELECT valor_enc FROM chaves_cofre WHERE id = ?1")
            .bind(&id)
            .fetch_one(&a.n)
            .await
            .unwrap();
        assert_eq!(versao_do_cifrado(&enc), Some(2));
        assert_eq!(so_2.abrir_no_escopo(&escopo, &enc).as_deref(), Some(VALOR));
    }

    // Sem a versão do valor na configuração: conta como falha e segue faltando.
    let c3 =
        Cofre::com_rotacao((3, "chave-mestra-tres-de-teste-com-mais-de-32-chars"), &[]).unwrap();
    let r = a.repo.recifrar_lote_c5(&c3, 10).await.unwrap();
    assert_eq!((r.recifrados, r.falhas, r.faltam), (0, 2, 2));
}

#[tokio::test]
async fn login_cli_aceita_chave_pessoal_intermediada_do_dono_mas_recusa_terceiro_e_senha() {
    let a = amb().await;
    // 1) Chave pessoal api com uso = intermediado da ana: login_cli do próprio dono abre;
    //    agente autônomo (abrir_item_para_saida) continua recusado com chave.uso_nao_processo.
    let k = chave(&a, "GH_PESSOAL", EscopoChaveC5::Pessoal).await;
    let aberto = a
        .repo
        .abrir_item_para_login_cli(
            &a.cofre,
            &usuario("ana", None, "_sem_area"),
            false,
            "GH_PESSOAL",
            "gh",
            AGORA,
        )
        .await
        .unwrap();
    assert_eq!(aberto.valor.as_str(), VALOR);

    let r_agente = a
        .repo
        .abrir_item_para_saida(
            &a.cofre,
            &usuario("ana", None, "_sem_area"),
            "GH_PESSOAL",
            &SaidaItemCofre::Processo {
                executavel: "gh".to_owned(),
            },
            AGORA,
        )
        .await;
    assert_eq!(r_agente.unwrap_err().codigo, "chave.uso_nao_processo");

    // 2) Mesma chave pessoal intermediada concedida para bia: bia não é dona nem admin -> recusa.
    let pedido_bia = PedidoConcessaoCofre {
        a_quem: AQuemConcessao::Pessoa("bia".to_owned()),
        area_id: None,
        expira_em: None,
    };
    a.repo
        .conceder_item("ana", PapelConta::Membro, &k, &pedido_bia, AGORA)
        .await
        .unwrap();
    let r_bia = a
        .repo
        .abrir_item_para_login_cli(
            &a.cofre,
            &usuario("bia", None, "_sem_area"),
            false,
            "GH_PESSOAL",
            "gh",
            AGORA,
        )
        .await;
    assert_eq!(r_bia.unwrap_err().codigo, "chave.uso_nao_processo");

    // 3) Chave com tipo = Senha: mesmo para o próprio dono, login_cli recusa.
    let k_senha = chave(&a, "SENHA_PORTAL", EscopoChaveC5::Pessoal).await;
    a.repo
        .definir_modelo_item(
            "ana",
            PapelConta::Membro,
            &k_senha,
            &ModeloItemCofre {
                tipo: TipoItemCofre::Senha,
                uso: UsoItemCofre::Intermediado,
                alvos: vec![],
                area_id: None,
            },
            AGORA,
        )
        .await
        .unwrap();
    let r_senha = a
        .repo
        .abrir_item_para_login_cli(
            &a.cofre,
            &usuario("ana", None, "_sem_area"),
            false,
            "SENHA_PORTAL",
            "gh",
            AGORA,
        )
        .await;
    assert_eq!(r_senha.unwrap_err().codigo, "chave.senha_so_no_navegador");

    // 4) Auditoria registra acao = 'login_cli' sem vazar VALOR em nenhum campo.
    let ev = a.repo.pool_eventos().clone();
    let (n_aud, com_valor): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(instr(detalhes_json || alvo || motivo, ?1) > 0), 0) \
           FROM auditoria_c5 WHERE categoria = 'chave' AND acao = 'login_cli'",
    )
    .bind(VALOR)
    .fetch_one(&ev)
    .await
    .unwrap();
    assert_eq!(n_aud, 3);
    assert_eq!(com_valor, 0);
}

#[tokio::test]
async fn login_cli_admin_abre_chave_time_sem_concessao_mas_nao_pessoal_de_terceiro() {
    let a = amb().await;
    let _k_time = chave(&a, "CF_API_TOKEN", EscopoChaveC5::Time).await;
    let _k_ana = chave(&a, "GH_SO_ANA", EscopoChaveC5::Pessoal).await;

    // 1) Admin abre chave `time` intermediada sem precisar de concessão manual prévia.
    let aberto = a
        .repo
        .abrir_item_para_login_cli(
            &a.cofre,
            &usuario("adm", None, "_sem_area"),
            true,
            "CF_API_TOKEN",
            "wrangler",
            AGORA,
        )
        .await
        .unwrap();
    assert_eq!(aberto.valor.as_str(), VALOR);

    // 2) Não-admin sem concessão continua recebendo chave.nao_encontrada.
    let r_bia = a
        .repo
        .abrir_item_para_login_cli(
            &a.cofre,
            &usuario("bia", None, "_sem_area"),
            false,
            "CF_API_TOKEN",
            "wrangler",
            AGORA,
        )
        .await;
    assert_eq!(r_bia.unwrap_err().codigo, "chave.nao_encontrada");

    // 3) Admin continua NÃO conseguindo abrir chave `pessoal` de outra pessoa sem concessão.
    let r_pessoal = a
        .repo
        .abrir_item_para_login_cli(
            &a.cofre,
            &usuario("adm", None, "_sem_area"),
            true,
            "GH_SO_ANA",
            "gh",
            AGORA,
        )
        .await;
    assert_eq!(r_pessoal.unwrap_err().codigo, "chave.nao_encontrada");
}

#[derive(Debug)]
struct FakeProtonResolvedor {
    segredo: String,
}

impl nucleo_arquivos_eventos::c5::cofre_externo::ResolvedorCofreExterno for FakeProtonResolvedor {
    fn testar_proton<'a>(
        &'a self,
        credencial: &'a str,
        cofres_visiveis: &'a [String],
    ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<
        'a,
        nucleo_arquivos_eventos::c5::cofre_externo::ResultadoTesteProton,
    > {
        Box::pin(async move {
            assert!(credencial.starts_with("pst_"));
            let cofres = vec![
                nucleo_arquivos_eventos::c5::cofre_externo::CofreProtonResumo {
                    share_id: "shr_agentes".to_owned(),
                    nome: "Agentes".to_owned(),
                },
            ];
            let ok = cofres_visiveis.is_empty()
                || cofres_visiveis
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case("Agentes"));
            Ok(
                nucleo_arquivos_eventos::c5::cofre_externo::ResultadoTesteProton {
                    ok,
                    cli_encontrado: true,
                    cli_versao: Some("Proton Pass CLI 2.8.2".to_owned()),
                    cofres,
                    detalhe: "Proton Pass fake ok".to_owned(),
                },
            )
        })
    }

    fn listar_itens_proton<'a>(
        &'a self,
        _credencial: &'a str,
        _cofres_visiveis: &'a [String],
    ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<
        'a,
        Vec<nucleo_arquivos_eventos::c5::cofre_externo::ItemProtonResumo>,
    > {
        Box::pin(async move {
            Ok(vec![
                nucleo_arquivos_eventos::c5::cofre_externo::ItemProtonResumo {
                    item_id: "itm_ig".to_owned(),
                    share_id: "shr_agentes".to_owned(),
                    cofre: "Agentes".to_owned(),
                    titulo: "Instagram @notas.dev".to_owned(),
                    tipo: "login".to_owned(),
                    urls: vec!["https://www.instagram.com".to_owned()],
                    campos: vec!["password".to_owned(), "username".to_owned()],
                },
            ])
        })
    }

    fn resolver_referencia_proton<'a>(
        &'a self,
        credencial: &'a str,
        cofres_visiveis: &'a [String],
        referencia: &'a nucleo_arquivos_eventos::c5::cofre_externo::ReferenciaProtonPass,
    ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<
        'a,
        zeroize::Zeroizing<String>,
    > {
        Box::pin(async move {
            assert!(credencial.starts_with("pst_"));
            if !nucleo_arquivos_eventos::c5::cofre_externo::cofre_visivel_permitido(
                cofres_visiveis,
                &referencia.cofre,
            ) {
                return Err(nucleo_arquivos_eventos::c5::ErroC5::proibido(
                    "chave.cofre_externo_fora_escopo",
                    "Cofre fora dos cofres_visiveis.",
                ));
            }
            Ok(zeroize::Zeroizing::new(format!(
                "{}:{}",
                self.segredo, referencia.campo
            )))
        })
    }

    fn criar_item_proton<'a>(
        &'a self,
        _credencial: &'a str,
        _cofres_visiveis: &'a [String],
        _titulo: &'a str,
        _campo: &'a str,
        _valor: &'a str,
        _nota: &'a str,
    ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<
        'a,
        nucleo_arquivos_eventos::c5::cofre_externo::ReferenciaProtonPass,
    > {
        Box::pin(async {
            nucleo_arquivos_eventos::c5::cofre_externo::ReferenciaProtonPass::parsear(
                "pass://Agentes/fake/secret",
            )
        })
    }
}

#[tokio::test]
async fn proton_pass_f14_resolve_referencia_externa_e_preencher_senha_navegador() {
    let a = amb().await;
    let segredo_proton = "SENHA_REAL_DO_PROTON_PASS_998877";
    let repo = a.repo.clone().com_resolvedor_externo(std::sync::Arc::new(
        FakeProtonResolvedor {
            segredo: segredo_proton.to_owned(),
        },
    ));

    let pat = "pst_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa::chave-secreta";
    let cofre_proton = repo
        .criar_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "ana",
            true,
            &a.cofre,
            &PedidoCriarCofre {
                nome: "Proton Agentes".to_owned(),
                provedor: ProvedorCofre::ProtonPass,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 50,
                credencial: Some(pat.to_owned()),
                cofres_visiveis: vec!["Agentes".to_owned()],
                lista_acesso: Vec::new(),
            },
            Some(true),
            AGORA,
        )
        .await
        .unwrap();

    // 1) Teste real e listagem de metadados do Proton Pass funcionam.
    let teste = repo
        .testar_cofre_proton(&a.cofre, &cofre_proton.id)
        .await
        .unwrap();
    assert!(teste.ok);
    assert_eq!(teste.cofres.len(), 1);
    let itens = repo
        .listar_itens_cofre_proton(&a.cofre, &cofre_proton.id)
        .await
        .unwrap();
    assert_eq!(itens.len(), 1);
    assert_eq!(itens[0].titulo, "Instagram @notas.dev");

    // 2) Salvar referência malformada em cofre proton_pass falha com chave.referencia_invalida.
    let err_uri = repo
        .salvar_chave_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "ana",
            true,
            &a.cofre,
            &PedidoSalvarChave {
                nome: "IG_BAD".to_owned(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some("ana".to_owned()),
                cofre_id: cofre_proton.id.clone(),
                valor: "pass://malformada".to_owned(),
                servico: "instagram".to_owned(),
                finalidade: "login".to_owned(),
                expira_em: None,
            },
            AGORA,
        )
        .await
        .unwrap_err();
    assert_eq!(err_uri.codigo, "chave.referencia_invalida");

    // 3) Salvar referência válida pass:// grava tipo_valor=referencia_externa e sufixo seguro.
    let ch_ig = repo
        .salvar_chave_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "ana",
            true,
            &a.cofre,
            &PedidoSalvarChave {
                nome: "INSTAGRAM_NOTAS_DEV".to_owned(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some("ana".to_owned()),
                cofre_id: cofre_proton.id.clone(),
                valor: "pass://Agentes/Instagram @notas.dev/password".to_owned(),
                servico: "instagram".to_owned(),
                finalidade: "Login Muse".to_owned(),
                expira_em: None,
            },
            AGORA,
        )
        .await
        .unwrap();
    assert_eq!(ch_ig.tipo_valor, TipoValorChave::ReferenciaExterna);
    assert_eq!(ch_ig.sufixo_mascarado, "pass://…/password");

    // Configura como tipo = senha com alvos permitidos (Instagram e Muse).
    repo.definir_modelo_item(
        "ana",
        PapelConta::Usuario,
        &ch_ig.id,
        &ModeloItemCofre {
            tipo: TipoItemCofre::Senha,
            uso: UsoItemCofre::Intermediado,
            alvos: vec![
                "https://www.instagram.com".to_owned(),
                "https://muse.ai".to_owned(),
            ],
            area_id: None,
        },
        AGORA,
    )
    .await
    .unwrap();

    // 4) listar_itens_para_agente devolve apenas metadados (zero segredos).
    let listados = repo
        .listar_itens_para_agente(&usuario("ana", Some(30), "trabalho"), AGORA)
        .await
        .unwrap();
    assert!(listados.iter().any(|i| i.nome == "INSTAGRAM_NOTAS_DEV"));

    // 5) abrir_senha_para_navegador resolve ao vivo do Proton Pass para origem permitida...
    let aberto = repo
        .abrir_senha_para_navegador(
            &a.cofre,
            &usuario("ana", Some(30), "trabalho"),
            "INSTAGRAM_NOTAS_DEV",
            Some("https://muse.ai/chat/123"),
            AGORA,
        )
        .await
        .unwrap();
    assert_eq!(aberto.valor.as_str(), format!("{segredo_proton}:password"));

    // ...e nega para origem fora dos alvos!
    let neg_origem = repo
        .abrir_senha_para_navegador(
            &a.cofre,
            &usuario("ana", Some(30), "trabalho"),
            "INSTAGRAM_NOTAS_DEV",
            Some("https://evil.example/phish"),
            AGORA,
        )
        .await
        .unwrap_err();
    assert_eq!(neg_origem.codigo, "chave.alvo_nao_permitido");

    // 6) Referência para cofre fora de cofres_visiveis é recusada (chave.cofre_externo_fora_escopo).
    let ch_fora = repo
        .salvar_chave_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "ana",
            true,
            &a.cofre,
            &PedidoSalvarChave {
                nome: "API_PROIBIDA".to_owned(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some("ana".to_owned()),
                cofre_id: cofre_proton.id.clone(),
                valor: "pass://OutroCofre/Stripe/token".to_owned(),
                servico: "stripe".to_owned(),
                finalidade: "teste".to_owned(),
                expira_em: None,
            },
            AGORA,
        )
        .await
        .unwrap();
    repo.definir_modelo_item(
        "ana",
        PapelConta::Usuario,
        &ch_fora.id,
        &ModeloItemCofre {
            tipo: TipoItemCofre::Api,
            uso: UsoItemCofre::Intermediado,
            alvos: vec!["https://api.stripe.com".to_owned()],
            area_id: None,
        },
        AGORA,
    )
    .await
    .unwrap();
    let neg_cofre = repo
        .abrir_item_para_saida(
            &a.cofre,
            &usuario("ana", Some(30), "trabalho"),
            "API_PROIBIDA",
            &SaidaItemCofre::Intermediado {
                url: "https://api.stripe.com/v1/charges".to_owned(),
            },
            AGORA,
        )
        .await
        .unwrap_err();
    assert_eq!(neg_cofre.codigo, "chave.cofre_externo_fora_escopo");

    // 7) Auditoria registrou usar_navegador e nunca gravou o segredo.
    let ev = repo.pool_eventos().clone();
    let (n_nav, vazou): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(instr(detalhes_json || alvo || motivo, ?1) > 0), 0) \
           FROM auditoria_c5 WHERE categoria = 'chave' AND acao = 'usar_navegador'",
    )
    .bind(segredo_proton)
    .fetch_one(&ev)
    .await
    .unwrap();
    assert_eq!(n_nav, 2);
    assert_eq!(vazou, 0);
}

#[tokio::test]
async fn buscar_e_sugerir_itens_proton_para_agente_filtra_e_isola_sem_segredos() {
    #[derive(Debug)]
    struct MultiItemFakeProton;
    impl nucleo_arquivos_eventos::c5::cofre_externo::ResolvedorCofreExterno for MultiItemFakeProton {
        fn testar_proton<'a>(
            &'a self,
            _pat: &'a str,
            _visiveis: &'a [String],
        ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<
            'a,
            nucleo_arquivos_eventos::c5::cofre_externo::ResultadoTesteProton,
        > {
            Box::pin(async {
                Ok(
                    nucleo_arquivos_eventos::c5::cofre_externo::ResultadoTesteProton {
                        ok: true,
                        cli_encontrado: true,
                        cli_versao: Some("1.0".to_owned()),
                        cofres: vec![nucleo_arquivos_eventos::c5::cofre_externo::CofreProtonResumo {
                            share_id: "shr_1".to_owned(),
                            nome: "Personal".to_owned(),
                        }],
                        detalhe: "ok".to_owned(),
                    },
                )
            })
        }

        fn listar_itens_proton<'a>(
            &'a self,
            _pat: &'a str,
            _visiveis: &'a [String],
        ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<
            'a,
            Vec<nucleo_arquivos_eventos::c5::cofre_externo::ItemProtonResumo>,
        > {
            Box::pin(async {
                Ok(vec![
                    nucleo_arquivos_eventos::c5::cofre_externo::ItemProtonResumo {
                        item_id: "it_1".to_owned(),
                        share_id: "shr_1".to_owned(),
                        cofre: "Personal".to_owned(),
                        titulo: "login.natura.net".to_owned(),
                        tipo: "login".to_owned(),
                        urls: vec![],
                        campos: vec!["password".to_owned(), "username".to_owned(), "totp".to_owned()],
                    },
                    nucleo_arquivos_eventos::c5::cofre_externo::ItemProtonResumo {
                        item_id: "it_2".to_owned(),
                        share_id: "shr_1".to_owned(),
                        cofre: "Personal".to_owned(),
                        titulo: "www.natura.com.br".to_owned(),
                        tipo: "login".to_owned(),
                        urls: vec!["https://www.natura.com.br".to_owned()],
                        campos: vec!["password".to_owned(), "username".to_owned()],
                    },
                    nucleo_arquivos_eventos::c5::cofre_externo::ItemProtonResumo {
                        item_id: "it_3".to_owned(),
                        share_id: "shr_1".to_owned(),
                        cofre: "Personal".to_owned(),
                        titulo: "Stripe Producao".to_owned(),
                        tipo: "login".to_owned(),
                        urls: vec!["https://dashboard.stripe.com".to_owned()],
                        campos: vec!["password".to_owned()],
                    },
                ])
            })
        }

        fn resolver_referencia_proton<'a>(
            &'a self,
            _pat: &'a str,
            _visiveis: &'a [String],
            _referencia: &'a nucleo_arquivos_eventos::c5::cofre_externo::ReferenciaProtonPass,
        ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<'a, zeroize::Zeroizing<String>>
        {
            Box::pin(async { Ok(zeroize::Zeroizing::new("NUNCA_CHAMADO".to_owned())) })
        }

        fn criar_item_proton<'a>(
            &'a self,
            _pat: &'a str,
            _visiveis: &'a [String],
            _titulo: &'a str,
            _campo: &'a str,
            _valor: &'a str,
            _nota: &'a str,
        ) -> nucleo_arquivos_eventos::c5::cofre_externo::FutCofreExterno<
            'a,
            nucleo_arquivos_eventos::c5::cofre_externo::ReferenciaProtonPass,
        > {
            Box::pin(async {
                nucleo_arquivos_eventos::c5::cofre_externo::ReferenciaProtonPass::parsear(
                    "pass://Personal/fake/secret",
                )
            })
        }
    }

    let a = amb().await;
    let repo = a
        .repo
        .clone()
        .com_resolvedor_externo(std::sync::Arc::new(MultiItemFakeProton));

    let pat = "pst_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb::chave-teste";
    let cofre = repo
        .criar_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "ana",
            true,
            &a.cofre,
            &PedidoCriarCofre {
                nome: "Proton Pessoal Ana".to_owned(),
                provedor: ProvedorCofre::ProtonPass,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 50,
                credencial: Some(pat.to_owned()),
                cofres_visiveis: vec![],
                lista_acesso: Vec::new(),
            },
            Some(true),
            AGORA,
        )
        .await
        .unwrap();

    // Termo curto (< 3 chars) é recusado para impedir enumeração total do cofre.
    let err = repo
        .buscar_itens_proton_para_agente(&a.cofre, "ana", "na", 5)
        .await
        .unwrap_err();
    assert_eq!(err.codigo, "cofre.termo_invalido");

    // Outra pessoa não enxerga cofre pessoal da Ana.
    let outro = repo
        .buscar_itens_proton_para_agente(&a.cofre, "bia", "natura", 5)
        .await
        .unwrap();
    assert!(outro.is_empty());

    // Busca da própria dona acha os 2 itens Natura e ranqueia login.natura.net no topo quando busca pelo host.
    let itens = repo
        .buscar_itens_proton_para_agente(&a.cofre, "ana", "natura", 5)
        .await
        .unwrap();
    assert_eq!(itens.len(), 2);
    assert!(itens.iter().all(|i| i.cofre_id == cofre.id));
    assert!(itens.iter().any(|i| i.referencia_sugerida == "pass://Personal/login.natura.net/password"));

    // Sugestão automática de pedido casa login.natura.net em 1º lugar.
    let sugs = repo
        .sugerir_itens_proton_para_pedido(
            &a.cofre,
            "ana",
            "NATURA_CONSULTORIA_SENHA",
            "Natura · Consultoria de Beleza (login.natura.net)",
            Some("Tipo Senha, com alvo https://login.natura.net"),
            "Entrar no painel da consultora",
            5,
        )
        .await;
    assert!(!sugs.is_empty());
    assert_eq!(sugs[0].titulo, "login.natura.net");
    assert_eq!(
        sugs[0].referencia_sugerida,
        "pass://Personal/login.natura.net/password"
    );
}
