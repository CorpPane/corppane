#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Fatia B1 (onda das ações): `RepositorioC5::rotacionar_valor_chave` e `mover_chave_cofre`
//! (com as conferências `conferir_troca_valor_chave` e `conferir_mover_chave`) sobre as migrações
//! oficiais (`abrir_conjunto_bancos`). Cofres semeados por SQL direto; chaves pelo
//! `salvar_chave_cofre` (o valor sai cifrado de verdade). Escrito sem rodar (regra das fatias).
//!
//! Não coberto aqui: a recusa de troca de chave usada por servidor SSH (`servidores_ssh` pede
//! hospedeiro, host key e gatilhos da 055 inteiros para uma linha).

use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
use nucleo_arquivos_eventos::c5::repositorio::{
    CasChave, ChaveMetadados, EscopoChaveC5, PedidoMoverChave, PedidoSalvarChave, RepositorioC5,
};
use nucleo_arquivos_eventos::c5::{ErroC5, PapelConta};
use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use sqlx::SqlitePool;
use tempfile::TempDir;

const AGORA: i64 = 1_780_000_000;
const MESTRA: &str = "chave-mestra-b1-trocar-mover-32-bytes-no-minimo-2026";
const VALOR_VELHO: &str = "sk-VELHO-b1-0123456789abcdef";
const VALOR_NOVO: &str = "sk-NOVO-b1-fedcba9876543210";
const HASH_SENHA_TESTE: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHRlc3RlMTIzNA$aGFzaHRlc3RlMTIzNDU2Nzg5MDEyMzQ1Ng";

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

fn ctx_n3() -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5::admin_valido(true)
}

/// Administrador sem Nível 3: o que o handler tem na conferência barata (antes da prova).
fn ctx_admin() -> ContextoAutorizacaoC5 {
    ContextoAutorizacaoC5::admin_valido(false)
}

fn mover<'a>(destino: &'a str, chave: &'a ChaveMetadados) -> PedidoMoverChave<'a> {
    PedidoMoverChave {
        cas: CasChave {
            chave_id: &chave.id,
            etag_base: &chave.etag,
            agora_s: AGORA + 1,
        },
        cofre_destino_id: destino,
        ampliar_acesso: true,
    }
}

/// Erro da conferência do mover feita por um administrador sem Nível 3.
async fn erro_conferir(a: &Amb, pessoa: &str, p: &PedidoMoverChave<'_>) -> ErroC5 {
    a.repo
        .conferir_mover_chave(&ctx_admin(), pessoa, p)
        .await
        .unwrap_err()
}

async fn semear_cofre(pool: &SqlitePool, id: &str, escopo: &str, dono: Option<&str>) {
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
    .execute(pool)
    .await
    .unwrap();
}

async fn semear_cofre_externo(pool: &SqlitePool, id: &str) {
    sqlx::query(
        "INSERT INTO cofres_externos \
            (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
             cofres_visiveis_json, criado_por, criado_em, atualizado_em, etag) \
         VALUES (?1, ?1, 'onepassword', 'time', NULL, 100, 'v2:cifrado-de-teste', 'ativo', \
                 '[]', 'adm', ?2, ?2, '\"etag-fixo\"')",
    )
    .bind(id)
    .bind(AGORA)
    .execute(pool)
    .await
    .unwrap();
}

async fn dar_acesso(pool: &SqlitePool, cofre: &str, pessoa: &str) {
    sqlx::query(
        "INSERT INTO cofres_acessos (cofre_id, pessoa, adicionado_por, adicionado_em) \
         VALUES (?1, ?2, 'adm', ?3)",
    )
    .bind(cofre)
    .bind(pessoa)
    .bind(AGORA)
    .execute(pool)
    .await
    .unwrap();
}

/// Chave gravada pelo repositório. `pessoal` com o titular reautenticado; as demais com Nível 3.
async fn semear_chave(
    a: &Amb,
    nome: &str,
    escopo: EscopoChaveC5,
    dono: Option<&str>,
    cofre_id: &str,
) -> ChaveMetadados {
    let pessoal = escopo == EscopoChaveC5::Pessoal;
    let (ctx, pessoa) = if pessoal {
        (ctx_membro(), dono.unwrap_or("bob"))
    } else {
        (ctx_n3(), "adm")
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
                dono_ou_app_id: dono.map(str::to_owned),
                cofre_id: cofre_id.to_owned(),
                valor: VALOR_VELHO.to_owned(),
                servico: "teste".to_owned(),
                finalidade: "b1".to_owned(),
                expira_em: None,
            },
            AGORA,
        )
        .await
        .unwrap()
}

/// `(escopo, dono_ou_app_id, cofre_id, valor_enc, sufixo, rotacionado_em, etag)` como está no banco.
async fn linha(
    pool: &SqlitePool,
    id: &str,
) -> (String, String, String, String, String, i64, String) {
    sqlx::query_as(
        "SELECT escopo, dono_ou_app_id, cofre_id, valor_enc, sufixo_mascarado, rotacionado_em, \
                etag \
           FROM chaves_cofre WHERE id = ?1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn cas<'a>(chave: &'a ChaveMetadados, etag: &'a str, t: i64) -> CasChave<'a> {
    CasChave {
        chave_id: &chave.id,
        etag_base: etag,
        agora_s: t,
    }
}

async fn inserir_admin_auth(pool: &SqlitePool) {
    sqlx::query(
        "INSERT INTO auth_contas ( \
            pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
            usuario_so, uid_so, criado_em, atualizado_em \
         ) VALUES ('adm', 'adm@exemplo.local', 'adm', 'administrador', 'completo', 'ativa', \
                   'local', ?1, NULL, NULL, ?2, ?2)",
    )
    .bind(HASH_SENHA_TESTE)
    .bind(AGORA)
    .execute(pool)
    .await
    .unwrap();
}

/// Conta de agente do time, de chave de API, apontando para `chave_id`.
async fn inserir_conta_agente_time(pool: &SqlitePool, conta_id: &str, chave_id: &str) {
    sqlx::query(
        "INSERT INTO agentes_contas ( \
            conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
            estado_tecnico, estado_conta, ciclo, conectada_em, chave_cofre_id, \
            cobranca_confirmada_por, cobranca_confirmada_em, cobranca_aviso_versao, criada_por, \
            desafio_tipo, desafio_hash, etag, criada_em, atualizada_em \
         ) VALUES (?1, 'time', NULL, 'claude', 'chave_api', 'API do time', 'lista', 'ativa', \
                   'ativa', 'vigente', ?2, ?3, 'adm', ?2, 'v1', 'adm', 'admin_nivel3', ?4, \
                   'etag-teste-0001', ?2, ?2)",
    )
    .bind(conta_id)
    .bind(AGORA)
    .bind(chave_id)
    .bind("0".repeat(64))
    .execute(pool)
    .await
    .unwrap();
}

async fn auditoria(a: &Amb, acao: &str) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT alvo, resultado, detalhes_json FROM auditoria_c5 \
          WHERE categoria = 'chave' AND acao = ?1 ORDER BY id",
    )
    .bind(acao)
    .fetch_all(a.repo.pool_eventos())
    .await
    .unwrap()
}

// ------------------------------------------------------------ trocar o valor

#[tokio::test]
async fn b1_trocar_valor_cas_cifra_no_escopo_e_audita_sem_valor() {
    let a = amb().await;
    semear_cofre(&a.n, "cfr-time", "time", None).await;
    let chave = semear_chave(&a, "OPENAI_KEY", EscopoChaveC5::Time, None, "cfr-time").await;
    let (_, _, _, enc_velho, suf_velho, _, etag_velho) = linha(&a.n, &chave.id).await;

    // Conferência barata: passa com o etag certo; etag velho dá 409 sem mudar nada.
    a.repo
        .conferir_troca_valor_chave(&ctx_membro(), "adm", &cas(&chave, &etag_velho, AGORA))
        .await
        .unwrap();
    let e = a
        .repo
        .conferir_troca_valor_chave(&ctx_membro(), "adm", &cas(&chave, "\"outro\"", AGORA))
        .await
        .unwrap_err();
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (409, "chave.conflito_versao")
    );

    // Sem Nível 3: 403 e nada muda.
    let e = a
        .repo
        .rotacionar_valor_chave(
            &ctx_membro(),
            "adm",
            false,
            &a.cofre,
            VALOR_NOVO,
            &cas(&chave, &etag_velho, AGORA + 1),
        )
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);
    assert_eq!(linha(&a.n, &chave.id).await.3, enc_velho);

    // Valor inválido: 400 sem eco.
    let e = a
        .repo
        .rotacionar_valor_chave(
            &ctx_n3(),
            "adm",
            false,
            &a.cofre,
            "linha\nquebrada",
            &cas(&chave, &etag_velho, AGORA + 1),
        )
        .await
        .unwrap_err();
    assert_eq!(e.codigo, "chave.valor_invalido");
    assert!(!e.mensagem.contains("quebrada"));

    // Caminho feliz: mesmo id, cifra nova no escopo `time`, sufixo, data e etag novos.
    let nova = a
        .repo
        .rotacionar_valor_chave(
            &ctx_n3(),
            "adm",
            false,
            &a.cofre,
            VALOR_NOVO,
            &cas(&chave, &etag_velho, AGORA + 1),
        )
        .await
        .unwrap();
    assert_eq!(nova.id, chave.id);
    let (escopo, dono, cofre_id, enc, suf, rot, etag) = linha(&a.n, &chave.id).await;
    assert_eq!(
        (escopo.as_str(), dono.as_str(), cofre_id.as_str()),
        ("time", "_", "cfr-time")
    );
    assert_ne!(enc, enc_velho);
    assert_eq!(
        a.cofre
            .abrir_no_escopo(&EscopoCofre::Time("_".to_owned()), &enc)
            .as_deref(),
        Some(VALOR_NOVO)
    );
    assert_ne!(suf, suf_velho);
    assert_eq!(suf, nova.sufixo_mascarado);
    assert_eq!(rot, AGORA + 1);
    assert_ne!(etag, etag_velho);
    assert_eq!(etag, nova.etag);

    // O etag velho já não vale: 409 e o valor fica o novo.
    let e = a
        .repo
        .rotacionar_valor_chave(
            &ctx_n3(),
            "adm",
            false,
            &a.cofre,
            VALOR_VELHO,
            &cas(&chave, &etag_velho, AGORA + 2),
        )
        .await
        .unwrap_err();
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (409, "chave.conflito_versao")
    );
    assert_eq!(linha(&a.n, &chave.id).await.3, enc);

    // Inexistente: 404.
    let fantasma = ChaveMetadados {
        id: "chv_nao_existe".to_owned(),
        ..chave.clone()
    };
    let e = a
        .repo
        .rotacionar_valor_chave(
            &ctx_n3(),
            "adm",
            false,
            &a.cofre,
            VALOR_NOVO,
            &cas(&fantasma, &etag, AGORA + 3),
        )
        .await
        .unwrap_err();
    assert_eq!(e.status, 404);

    // Auditoria: uma rotação, sem valor nem cifra.
    let aud = auditoria(&a, "rotacionar").await;
    assert_eq!(aud.len(), 1);
    assert_eq!(aud[0].0, "OPENAI_KEY");
    assert_eq!(aud[0].1, "rotacionada");
    let tudo = format!("{aud:?}");
    for s in [VALOR_VELHO, VALOR_NOVO, enc.as_str(), enc_velho.as_str()] {
        assert!(!tudo.contains(s), "auditoria levou segredo: {tudo}");
    }
}

#[tokio::test]
async fn b1_trocar_valor_pessoal_so_titular_reautenticado() {
    let a = amb().await;
    semear_cofre(&a.n, "cfr-bob", "pessoal", Some("bob")).await;
    let chave = semear_chave(
        &a,
        "MINHA_KEY",
        EscopoChaveC5::Pessoal,
        Some("bob"),
        "cfr-bob",
    )
    .await;
    let etag = chave.etag.clone();

    // Sem reautenticação: 403. Outra pessoa (mesmo reautenticada): 403.
    for (pessoa, reauth) in [("bob", false), ("ana", true)] {
        let e = a
            .repo
            .rotacionar_valor_chave(
                &ctx_membro(),
                pessoa,
                reauth,
                &a.cofre,
                VALOR_NOVO,
                &cas(&chave, &etag, AGORA + 1),
            )
            .await
            .unwrap_err();
        assert_eq!(e.status, 403, "{pessoa}");
    }

    let nova = a
        .repo
        .rotacionar_valor_chave(
            &ctx_membro(),
            "bob",
            true,
            &a.cofre,
            VALOR_NOVO,
            &cas(&chave, &etag, AGORA + 1),
        )
        .await
        .unwrap();
    let enc = linha(&a.n, &nova.id).await.3;
    assert_eq!(
        a.cofre
            .abrir_no_escopo(&EscopoCofre::Pessoa("bob".to_owned()), &enc)
            .as_deref(),
        Some(VALOR_NOVO)
    );
}

#[tokio::test]
async fn b1_chave_de_conta_de_agente_nao_troca_nem_move() {
    let a = amb().await;
    inserir_admin_auth(&a.n).await;
    semear_cofre(&a.n, "cfr-time", "time", None).await;
    semear_cofre(&a.n, "cfr-rest", "restrito", None).await;
    let chave = semear_chave(&a, "ANTHROPIC_KEY", EscopoChaveC5::Time, None, "cfr-time").await;
    inserir_conta_agente_time(&a.n, "conta-time-b1-0001", &chave.id).await;
    let antes = linha(&a.n, &chave.id).await;

    let e = a
        .repo
        .rotacionar_valor_chave(
            &ctx_n3(),
            "adm",
            false,
            &a.cofre,
            VALOR_NOVO,
            &cas(&chave, &chave.etag, AGORA + 1),
        )
        .await
        .unwrap_err();
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (409, "chave.referenciada_por_conta_agente")
    );
    // Administrador vê a conta dependente.
    let d = e.detalhes.as_deref().unwrap();
    assert_eq!(d["conta_id"], "conta-time-b1-0001");
    assert_eq!(d["apelido"], "API do time");

    let pedido = PedidoMoverChave {
        cas: cas(&chave, &chave.etag, AGORA + 1),
        cofre_destino_id: "cfr-rest",
        ampliar_acesso: false,
    };
    let e = a
        .repo
        .mover_chave_cofre(&ctx_n3(), "adm", false, &a.cofre, &pedido)
        .await
        .unwrap_err();
    assert_eq!(e.codigo, "chave.referenciada_por_conta_agente");
    assert_eq!(linha(&a.n, &chave.id).await, antes, "nada mudou");
}

// ------------------------------------------------------------ mover

#[tokio::test]
async fn b1_mover_restrito_confere_lista_do_destino_e_cifra_de_novo() {
    let a = amb().await;
    semear_cofre(&a.n, "cfr-ra", "restrito", None).await;
    semear_cofre(&a.n, "cfr-rb", "restrito", None).await;
    dar_acesso(&a.n, "cfr-ra", "ana").await;
    dar_acesso(&a.n, "cfr-rb", "ana").await;
    dar_acesso(&a.n, "cfr-rb", "bia").await;
    let chave = semear_chave(
        &a,
        "STRIPE_KEY",
        EscopoChaveC5::Restrito,
        Some("cfr-ra"),
        "cfr-ra",
    )
    .await;
    let (_, _, _, enc_velho, suf_velho, rot_velho, etag_velho) = linha(&a.n, &chave.id).await;
    let mut pedido = PedidoMoverChave {
        cas: cas(&chave, &etag_velho, AGORA + 1),
        cofre_destino_id: "cfr-rb",
        ampliar_acesso: false,
    };

    // `bia` só está no destino: ampliar sem querer dá 409, na conferência e na gravação.
    let e = a
        .repo
        .conferir_mover_chave(&ctx_admin(), "adm", &pedido)
        .await
        .unwrap_err();
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (409, "chave.mover_amplia_acesso")
    );
    let e = a
        .repo
        .mover_chave_cofre(&ctx_n3(), "adm", false, &a.cofre, &pedido)
        .await
        .unwrap_err();
    assert_eq!(e.codigo, "chave.mover_amplia_acesso");
    assert_eq!(linha(&a.n, &chave.id).await.3, enc_velho);

    // Sem Nível 3: 403 antes do plano.
    pedido.ampliar_acesso = true;
    let e = a
        .repo
        .mover_chave_cofre(&ctx_membro(), "adm", false, &a.cofre, &pedido)
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);

    // Com o aceite: dono e cofre viram o destino, cifra no escopo do destino, etag gira, valor
    // e data de rotação ficam.
    let plano = a
        .repo
        .conferir_mover_chave(&ctx_admin(), "adm", &pedido)
        .await
        .unwrap();
    assert!(plano.amplia_acesso);
    assert_eq!(plano.escopo_destino, EscopoChaveC5::Restrito);
    assert_eq!(plano.dono_destino, "cfr-rb");
    let movida = a
        .repo
        .mover_chave_cofre(&ctx_n3(), "adm", false, &a.cofre, &pedido)
        .await
        .unwrap();
    assert_eq!(movida.id, chave.id);
    let (escopo, dono, cofre_id, enc, suf, rot, etag) = linha(&a.n, &chave.id).await;
    assert_eq!(
        (escopo.as_str(), dono.as_str(), cofre_id.as_str()),
        ("restrito", "cfr-rb", "cfr-rb")
    );
    assert_eq!((suf, rot), (suf_velho, rot_velho));
    assert_ne!(etag, etag_velho);
    assert_eq!(etag, movida.etag);
    let restrito = |id: &str| EscopoCofre::Personalizado {
        escopo: "restrito".to_owned(),
        id: id.to_owned(),
    };
    assert_eq!(
        a.cofre
            .abrir_no_escopo(&restrito("cfr-rb"), &enc)
            .as_deref(),
        Some(VALOR_VELHO)
    );
    assert!(
        a.cofre.abrir_no_escopo(&restrito("cfr-ra"), &enc).is_none(),
        "a cifra nova não abre no escopo da origem"
    );

    // Voltar para `cfr-ra` (só `ana`, que já lia) não amplia: vai sem aceite.
    let volta = PedidoMoverChave {
        cas: CasChave {
            chave_id: &chave.id,
            etag_base: &etag,
            agora_s: AGORA + 2,
        },
        cofre_destino_id: "cfr-ra",
        ampliar_acesso: false,
    };
    let plano = a
        .repo
        .conferir_mover_chave(&ctx_admin(), "adm", &volta)
        .await
        .unwrap();
    assert!(!plano.amplia_acesso);

    // Auditoria: origem e destino, nunca o valor.
    let aud = auditoria(&a, "mover").await;
    assert_eq!(aud.len(), 1);
    assert_eq!(aud[0].1, "movida");
    assert!(aud[0].2.contains("cfr-ra") && aud[0].2.contains("cfr-rb"));
    let tudo = format!("{aud:?}");
    assert!(!tudo.contains(VALOR_VELHO) && !tudo.contains(&enc) && !tudo.contains(&enc_velho));
}

#[tokio::test]
async fn b1_mover_recusas_baratas_e_pessoal_com_titular() {
    let a = amb().await;
    semear_cofre(&a.n, "cfr-time", "time", None).await;
    semear_cofre(&a.n, "cfr-time2", "time", None).await;
    semear_cofre(&a.n, "cfr-rest", "restrito", None).await;
    semear_cofre(&a.n, "cfr-bob", "pessoal", Some("bob")).await;
    semear_cofre(&a.n, "cfr-bob2", "pessoal", Some("bob")).await;
    semear_cofre(&a.n, "cfr-ana", "pessoal", Some("ana")).await;
    semear_cofre_externo(&a.n, "cfr-1p").await;
    let app = semear_chave(
        &a,
        "APP_TOKEN",
        EscopoChaveC5::App,
        Some("meuapp"),
        "cfr-time",
    )
    .await;
    let time = semear_chave(&a, "TIME_KEY", EscopoChaveC5::Time, None, "cfr-time").await;
    let bob = semear_chave(
        &a,
        "BOB_KEY",
        EscopoChaveC5::Pessoal,
        Some("bob"),
        "cfr-bob",
    )
    .await;

    // Chave de app só vai para cofre do time: restrito dá 422.
    let e = erro_conferir(&a, "adm", &mover("cfr-rest", &app)).await;
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (422, "chave.cofre_incompativel")
    );
    // Mesmo cofre: 422.
    let e = erro_conferir(&a, "adm", &mover("cfr-time", &time)).await;
    assert_eq!(
        (e.status, e.codigo.as_str()),
        (422, "chave.mover_mesmo_cofre")
    );
    // Cofre externo: 501.
    let e = erro_conferir(&a, "adm", &mover("cfr-1p", &time)).await;
    assert_eq!(e.status, 501);
    // Pessoal de outra pessoa e inexistente: o mesmo 404.
    let e1 = erro_conferir(&a, "bob", &mover("cfr-ana", &bob)).await;
    let e2 = erro_conferir(&a, "bob", &mover("cfr-nao-existe", &bob)).await;
    assert_eq!(
        (e1.status, e1.codigo.as_str()),
        (404, "cofre.nao_encontrado")
    );
    assert_eq!((e1.codigo, e1.mensagem), (e2.codigo, e2.mensagem));
    // Restrito sem acesso, para quem não é administrador: 404.
    let e = a
        .repo
        .conferir_mover_chave(&ctx_membro(), "bob", &mover("cfr-rest", &bob))
        .await
        .unwrap_err();
    assert_eq!(e.status, 404);

    // App entre cofres do time: segue `app`, sem ampliar.
    let p = mover("cfr-time2", &app);
    let plano = a
        .repo
        .conferir_mover_chave(&ctx_admin(), "adm", &p)
        .await
        .unwrap();
    assert_eq!(plano.escopo_destino, EscopoChaveC5::App);
    assert_eq!(plano.dono_destino, "meuapp");
    assert!(!plano.amplia_acesso);

    // Pessoal → pessoal do mesmo titular: reautenticação do titular basta (sem Nível 3).
    let p = PedidoMoverChave {
        ampliar_acesso: false,
        ..mover("cfr-bob2", &bob)
    };
    let e = a
        .repo
        .mover_chave_cofre(&ctx_membro(), "bob", false, &a.cofre, &p)
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);
    let movida = a
        .repo
        .mover_chave_cofre(&ctx_membro(), "bob", true, &a.cofre, &p)
        .await
        .unwrap();
    assert_eq!(movida.cofre_id, "cfr-bob2");
    let enc = linha(&a.n, &bob.id).await.3;
    assert_eq!(
        a.cofre
            .abrir_no_escopo(&EscopoCofre::Pessoa("bob".to_owned()), &enc)
            .as_deref(),
        Some(VALOR_VELHO)
    );

    // Pessoal → time amplia: sem aceite 409; com aceite pede Nível 3 (o titular sozinho, 403).
    let bob2 = ChaveMetadados {
        etag: movida.etag.clone(),
        ..movida.clone()
    };
    let p = PedidoMoverChave {
        ampliar_acesso: false,
        ..mover("cfr-time", &bob2)
    };
    let e = erro_conferir(&a, "bob", &p).await;
    assert_eq!(e.codigo, "chave.mover_amplia_acesso");
    let p = mover("cfr-time", &bob2);
    let e = a
        .repo
        .mover_chave_cofre(&ctx_membro(), "bob", true, &a.cofre, &p)
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);

    // Time → time com nome já existente no destino: os nomes `time` são globais, então move sem
    // colisão; restrito com o mesmo nome dá 409 `chave.ja_existe`.
    semear_chave(
        &a,
        "TIME_KEY",
        EscopoChaveC5::Restrito,
        Some("cfr-rest"),
        "cfr-rest",
    )
    .await;
    let e = a
        .repo
        .mover_chave_cofre(&ctx_n3(), "adm", false, &a.cofre, &mover("cfr-rest", &time))
        .await
        .unwrap_err();
    assert_eq!((e.status, e.codigo.as_str()), (409, "chave.ja_existe"));
    assert_eq!(linha(&a.n, &time.id).await.2, "cfr-time");
}
