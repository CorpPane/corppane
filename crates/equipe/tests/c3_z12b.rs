#![forbid(unsafe_code)]

//! Fatia Z12b (C3), sobre as migrações oficiais (`abrir_conjunto_bancos`) e o construtor de
//! produção `RepositorioC3::abrir_sobre_esquema_oficial`:
//!
//! - item 4: `trocar_senha_titular` grava a senha, sobe `versao_seguranca`, derruba as outras
//!   sessões e mantém a preservada (promovida à versão nova), grava o diário `A5` e audita
//!   `desafio_id`/`acao_hash` sem o hash da senha; recusa conta de login externo e suspensa;
//! - item 5 (M21 / C3-40.2): `consumir_convite_e_ativar_conta` cria a linha de `pessoas`
//!   (datas em milissegundos) na mesma transação; linha antiga com o e-mail em outra caixa é
//!   reaproveitada, sem duplicar, mantendo nome e ganhando `usuario` só se vazio.

use std::error::Error;

use nucleo_equipe::c3::autenticacao_2fa::SegredoTexto;
use nucleo_equipe::c3::backup_r2::ChaveDiarioA5;
use nucleo_equipe::c3::pessoas_e_areas::EntradaCriarConvite;
use nucleo_equipe::c3::repositorio::{
    EntradaTrocaSenhaTitular, NovoConvitePersistir, RepositorioC3, TipoConvite,
};
use nucleo_equipe::c3::{EscopoAcesso, PapelContaS4};
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use sqlx::SqlitePool;
use tempfile::TempDir;

type Res<T = ()> = Result<T, Box<dyn Error>>;

const AGORA: i64 = 1_800_000_000;
const HASH_SENHA_1: &str = "$argon2id$v=19$m=19456,t=2,p=1$MTIzNDU2Nzg5MDEyMzQ1Ng$MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI";
const HASH_SENHA_2: &str = "$argon2id$v=19$m=19456,t=2,p=1$QUJDREVGR0hJSktMTU5PUA$QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU";
const HASH_N3: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ACAO_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct Ambiente {
    _dir: TempDir,
    repo: RepositorioC3,
    eventos: SqlitePool,
}

async fn ambiente() -> Res<Ambiente> {
    let dir = TempDir::new()?;
    let conj = abrir_conjunto_bancos(dir.path()).await?;
    let repo = RepositorioC3::abrir_sobre_esquema_oficial(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    )
    .await?;
    repo.garantir_estado_instalacao("base", AGORA).await?;
    inserir_conta(
        repo.pool_nucleo(),
        "admin",
        "administrador",
        "local",
        "ativa",
    )
    .await?;
    Ok(Ambiente {
        _dir: dir,
        repo,
        eventos: conj.eventos.pool.clone(),
    })
}

async fn inserir_conta(
    pool: &SqlitePool,
    pessoa: &str,
    papel: &str,
    origem: &str,
    estado: &str,
) -> Res {
    let senha = (origem == "local").then_some(HASH_SENHA_1);
    sqlx::query(
        "INSERT INTO auth_contas ( \
             pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
             versao_seguranca, epoca_aparelhos, criado_em, atualizado_em, desativado_em \
         ) VALUES (?1, ?1 || '@exemplo.invalid', ?1, ?2, 'completo', ?3, ?4, ?5, 1, 1, ?6, ?6, \
                   CASE WHEN ?3 = 'suspensa' THEN ?6 END)",
    )
    .bind(pessoa)
    .bind(papel)
    .bind(estado)
    .bind(origem)
    .bind(senha)
    .bind(AGORA)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_sessao(pool: &SqlitePool, pessoa: &str, n: u32) -> Res<String> {
    let hash = format!("{n:064}");
    sqlx::query(
        "INSERT INTO sessoes_web ( \
             sessao_hash, pessoa, versao_seguranca, criado_em, ultimo_uso_em, expira_em \
         ) VALUES (?1, ?2, 1, ?3, ?3, ?4)",
    )
    .bind(&hash)
    .bind(pessoa)
    .bind(AGORA)
    .bind(AGORA + 3_600)
    .execute(pool)
    .await?;
    Ok(hash)
}

fn troca(pessoa: &str, preservar: Option<&str>, agora: i64) -> EntradaTrocaSenhaTitular {
    EntradaTrocaSenhaTitular {
        pessoa: pessoa.to_owned(),
        novo_senha_hash: HASH_SENHA_2.to_owned(),
        preservar_sessao_hash: preservar.map(str::to_owned),
        desafio_id: "desafio-titular-z12b-0001".to_owned(),
        acao_hash: ACAO_HASH.to_owned(),
        via: "web".to_owned(),
        agora_s: agora,
    }
}

fn convite(id: &str, email: &str, usuario_so: Option<&str>, token: &str) -> NovoConvitePersistir {
    NovoConvitePersistir {
        id: id.to_owned(),
        tipo: TipoConvite::ConvitePessoa,
        entrada: EntradaCriarConvite {
            email: email.to_owned(),
            nome_sugerido: "Pessoa Convidada".to_owned(),
            papel: PapelContaS4::Usuario,
            escopo_acesso: EscopoAcesso::Completo,
            usuario_so_sugerido: usuario_so.map(str::to_owned),
            areas: vec![],
            apps: vec![],
            validade_horas: Some(24),
            desafio_n3_hash: HASH_N3.to_owned(),
        },
        token_opaco: SegredoTexto::novo(token),
        desafio_n3_id: None,
        criado_por: "admin".to_owned(),
        agora_s: AGORA,
    }
}

// ── item 4 ───────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn z12b_4_troca_de_senha_do_titular_derruba_as_outras_sessoes() -> Res {
    let amb = ambiente().await?;
    let n = amb.repo.pool_nucleo().clone();
    inserir_conta(&n, "bia", "usuario", "local", "ativa").await?;
    let atual = inserir_sessao(&n, "bia", 1).await?;
    let outra = inserir_sessao(&n, "bia", 2).await?;
    let chave = ChaveDiarioA5::nova(vec![0x5au8; 32])?;

    let ef = amb
        .repo
        .trocar_senha_titular(&troca("bia", Some(&atual), AGORA + 10), Some(&chave))
        .await?;
    assert_eq!(ef.pessoa, "bia");
    assert_eq!(ef.nova_versao_seguranca, 2);
    assert_eq!(ef.sessoes_web_revogadas, 1);
    assert_eq!(ef.namespace_derrubar, "pessoa:bia");
    assert!(ef.diario_a5_gravado);
    assert!(ef.auditoria_id.is_some());

    let (senha, versao): (Option<String>, i64) =
        sqlx::query_as("SELECT senha_hash, versao_seguranca FROM auth_contas WHERE pessoa = 'bia'")
            .fetch_one(&n)
            .await?;
    assert_eq!(senha.as_deref(), Some(HASH_SENHA_2));
    assert_eq!(versao, 2);

    // A sessão de onde veio o pedido fica viva e na versão nova; a outra cai.
    let (v_atual, rev_atual): (i64, Option<i64>) = sqlx::query_as(
        "SELECT versao_seguranca, revogada_em FROM sessoes_web WHERE sessao_hash = ?1",
    )
    .bind(&atual)
    .fetch_one(&n)
    .await?;
    assert_eq!((v_atual, rev_atual), (2, None));
    let rev_outra: Option<i64> =
        sqlx::query_scalar("SELECT revogada_em FROM sessoes_web WHERE sessao_hash = ?1")
            .bind(&outra)
            .fetch_one(&n)
            .await?;
    assert_eq!(rev_outra, Some(AGORA + 10));

    // Diário A5 e auditoria: prova registrada, hash da senha nunca na trilha.
    let a5: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM diario_seguranca_a5 WHERE evento_tipo = 'trocar_senha' AND pessoa = 'bia'",
    )
    .fetch_one(&n)
    .await?;
    assert_eq!(a5, 1);
    let (acao, alvo, detalhe): (String, String, String) =
        sqlx::query_as("SELECT acao, alvo, detalhe FROM registro WHERE id = ?1")
            .bind(ef.auditoria_id)
            .fetch_one(&amb.eventos)
            .await?;
    assert_eq!(acao, "conta.senha.trocar");
    assert_eq!(alvo, "bia");
    assert!(detalhe.contains("desafio-titular-z12b-0001"));
    assert!(detalhe.contains(ACAO_HASH));
    assert!(!detalhe.contains("argon2"));

    // Sem sessão preservada: derruba todas.
    let ef2 = amb
        .repo
        .trocar_senha_titular(&troca("bia", None, AGORA + 20), None)
        .await?;
    assert_eq!(ef2.nova_versao_seguranca, 3);
    assert!(!ef2.diario_a5_gravado);
    let vivas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessoes_web WHERE pessoa = 'bia' AND revogada_em IS NULL",
    )
    .fetch_one(&n)
    .await?;
    assert_eq!(vivas, 0);
    Ok(())
}

#[tokio::test]
async fn z12b_4_troca_de_senha_recusa_conta_externa_suspensa_e_entrada_ruim() -> Res {
    let amb = ambiente().await?;
    let n = amb.repo.pool_nucleo().clone();
    inserir_conta(&n, "oidc", "usuario", "oidc", "ativa").await?;
    inserir_conta(&n, "susp", "usuario", "local", "suspensa").await?;

    let e = amb
        .repo
        .trocar_senha_titular(&troca("oidc", None, AGORA + 1), None)
        .await
        .err()
        .ok_or("conta oidc devia recusar")?;
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (409, "conta.senha_nao_local")
    );

    let e = amb
        .repo
        .trocar_senha_titular(&troca("susp", None, AGORA + 1), None)
        .await
        .err()
        .ok_or("conta suspensa devia recusar")?;
    assert_eq!((e.status, e.codigo.as_str()), (409, "conta.nao_ativa"));

    let e = amb
        .repo
        .trocar_senha_titular(&troca("ninguem", None, AGORA + 1), None)
        .await
        .err()
        .ok_or("conta inexistente devia recusar")?;
    assert_eq!(e.status, 404);

    let mut ruim = troca("admin", None, AGORA + 1);
    ruim.acao_hash = "curto".to_owned();
    let e = amb
        .repo
        .trocar_senha_titular(&ruim, None)
        .await
        .err()
        .ok_or("acao_hash ruim devia recusar")?;
    assert_eq!(e.status, 400);

    let mut ruim = troca("admin", None, AGORA + 1);
    ruim.novo_senha_hash = "senha-em-claro".to_owned();
    assert!(amb.repo.trocar_senha_titular(&ruim, None).await.is_err());

    // Nada mudou na conta do admin.
    let versao: i64 =
        sqlx::query_scalar("SELECT versao_seguranca FROM auth_contas WHERE pessoa = 'admin'")
            .fetch_one(&n)
            .await?;
    assert_eq!(versao, 1);
    Ok(())
}

// ── item 5 ───────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn z12b_5_aceite_de_convite_cria_pessoas_em_milissegundos() -> Res {
    let amb = ambiente().await?;
    let n = amb.repo.pool_nucleo().clone();
    let token = "tok_convite_z12b_novo_com_mais_de_32_bytes_0123456789abcdef";
    amb.repo
        .criar_convite(&convite(
            "conv_z12b_1",
            "nova@exemplo.invalid",
            Some("novaso"),
            token,
        ))
        .await?;
    let r = amb
        .repo
        .consumir_convite_e_ativar_conta(token, "nova", HASH_SENHA_1, AGORA + 5)
        .await?;
    assert_eq!(r.conta.email, "nova@exemplo.invalid");

    let (nome, usuario, criado, visto): (String, Option<String>, i64, i64) = sqlx::query_as(
        "SELECT nome, usuario, criado_em, visto_em FROM pessoas WHERE email = 'nova@exemplo.invalid'",
    )
    .fetch_one(&n)
    .await?;
    assert_eq!(nome, "Pessoa Convidada");
    assert_eq!(usuario.as_deref(), Some("novaso"));
    assert_eq!(
        criado,
        (AGORA + 5) * 1000,
        "pessoas.criado_em é em ms (046)"
    );
    assert_eq!(visto, (AGORA + 5) * 1000);
    Ok(())
}

#[tokio::test]
async fn z12b_5_aceite_reaproveita_pessoas_com_outra_caixa_sem_duplicar() -> Res {
    let amb = ambiente().await?;
    let n = amb.repo.pool_nucleo().clone();
    // Linha antiga de `pessoas` (forma da 046, datas em ms) com o e-mail em outra caixa.
    sqlx::query(
        "INSERT INTO pessoas (email, nome, usuario, criado_em, visto_em) \
         VALUES ('Antiga@Exemplo.invalid', 'Nome Antigo', NULL, 1000, 2000)",
    )
    .execute(&n)
    .await?;
    let token = "tok_convite_z12b_antiga_com_mais_de_32_bytes_0123456789abcd";
    amb.repo
        .criar_convite(&convite(
            "conv_z12b_2",
            "antiga@exemplo.invalid",
            Some("antigaso"),
            token,
        ))
        .await?;
    amb.repo
        .consumir_convite_e_ativar_conta(token, "antiga", HASH_SENHA_1, AGORA + 5)
        .await?;

    let linhas: Vec<(String, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT email, nome, usuario, criado_em FROM pessoas \
          WHERE lower(email) = 'antiga@exemplo.invalid'",
    )
    .fetch_all(&n)
    .await?;
    assert_eq!(linhas.len(), 1, "não pode duplicar a pessoa");
    let (email, nome, usuario, criado) = &linhas[0];
    assert_eq!(email, "Antiga@Exemplo.invalid");
    assert_eq!(nome, "Nome Antigo", "preferências da linha antiga ficam");
    assert_eq!(
        usuario.as_deref(),
        Some("antigaso"),
        "usuario vazio é preenchido"
    );
    assert_eq!(*criado, 1000);
    Ok(())
}
