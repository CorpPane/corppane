#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Item do cofre para uso por agente e concessões (migração 084, `cofre_itens.rs`), sobre as
//! migrações oficiais. A chave é gravada pelo repositório (o valor sai cifrado de verdade); o valor
//! de teste não tem relação com credencial alguma.

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
use nucleo_arquivos_eventos::c5::repositorio::{
    AQuemConcessao, EscopoChaveC5, ModeloItemCofre, PedidoConcessaoCofre, PedidoSalvarChave,
    RepositorioC5, SaidaItemCofre, TipoItemCofre, UsoItemCofre, UsuarioItemCofre,
    normalizar_alvo_cofre, origem_de_url_cofre,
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
