#![forbid(unsafe_code)]

//! Fatia Z4 (PLANO-Z): repositório C4 sobre o esquema oficial da fundação
//! (`abrir_conjunto_bancos`, migrações `046..052` / eventos) e o construtor de produção
//! `RepositorioC4::abrir_sobre_esquema_oficial`, sem DDL embutido.
//!
//! - R6: slugs reservados novos (`atalhos`, `manifestos`, `fixados`, `telas`) recusados;
//! - K3: `podar_nonces_avisos_expirados` apaga só os vencidos, em lote;
//! - R7: `obter_segredo_hmac_app` devolve o segredo cifrado e `no_ar`;
//! - R8: assinatura com app fora do ar (ou segredo curto) dá o mesmo erro que HMAC errado;
//! - R9: `remover_publicado` com cascata de sessões, bilhetes e tentativas, outbox e auditoria.

use std::error::Error;

use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_subir::c4::ciclo_vida_e_ponte::{
    ERRO_APP_AVISO_ASSINATURA_INVALIDA, assinar_aviso_app, verificar_assinatura_aviso_app,
};
use nucleo_subir::c4::publicados::validar_slug_publicado;
use nucleo_subir::c4::repositorio::{PODA_NONCES_LOTE_MAX, RepositorioC4};
use nucleo_subir::c4::{ERRO_PUBLICADO_SLUG_INVALIDO, ErroC4, SLUGS_RESERVADOS};
use sqlx::SqlitePool;
use tempfile::TempDir;

type Res<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const AGORA: i64 = 1_764_600_000;
const ADMIN: &str = "admin@exemplo.invalid";
const AREA: &str = "z4-vendas";
const HASH_SENHA_TESTE: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHRlc3RlMTIzNDU2$aGFzaHRlc3RlMTIzNDU2Nzg5MDEyMzQ1Njc4OTA";
const SEGREDO_APP_ENC: &str = "v2:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU=";
const SEGREDO_HMAC: &[u8] = b"segredo-hmac-aviso-app-32-bytes-ok!!";
const NONCE: &str = "nonce-aviso-0123456789";

struct Ambiente {
    _tmp: TempDir,
    repo: RepositorioC4,
}

async fn ambiente() -> Res<Ambiente> {
    let tmp = TempDir::new()?;
    let conj = abrir_conjunto_bancos(tmp.path()).await?;
    let repo = RepositorioC4::abrir_sobre_esquema_oficial(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
    )
    .await?;
    inserir_base(repo.nucleo()).await?;
    Ok(Ambiente { _tmp: tmp, repo })
}

async fn inserir_base(pool: &SqlitePool) -> Res {
    sqlx::query(
        "INSERT INTO auth_contas ( \
             pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
             versao_seguranca, epoca_aparelhos, criado_em, atualizado_em \
         ) VALUES (?1, ?1, 'Admin', 'administrador', 'completo', 'ativa', 'local', ?2, 1, 1, ?3, ?3)",
    )
    .bind(ADMIN)
    .bind(HASH_SENHA_TESTE)
    .bind(AGORA)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO areas ( \
             id, nome, raiz_rel, arquivada, criado_em, atualizado_em, politica_acesso, dono_pessoa \
         ) VALUES (?1, 'Vendas Z4', 'areas/z4-vendas', 0, ?2, ?2, 'lista', ?3)",
    )
    .bind(AREA)
    .bind(AGORA)
    .bind(ADMIN)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_app(pool: &SqlitePool, slug: &str, estado: &str, porta: i64) -> Res {
    sqlx::query(
        "INSERT INTO apps_hospedados ( \
             slug, titulo, area_id, pasta_rel, segredo_hmac_enc, estado, porta_local, \
             criado_em, atualizado_em \
         ) VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
    )
    .bind(slug)
    .bind(AREA)
    .bind(format!("apps/{slug}"))
    .bind(SEGREDO_APP_ENC)
    .bind(estado)
    .bind(porta)
    .bind(AGORA)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_nonce(pool: &SqlitePool, slug: &str, n: u32, criado: i64, expira: i64) -> Res {
    sqlx::query(
        "INSERT INTO apps_avisos_nonces (app_slug, nonce_hash, assunto_id, criado_em, expira_em) \
         VALUES (?1, ?2, NULL, ?3, ?4)",
    )
    .bind(slug)
    .bind(format!("{n:064}"))
    .bind(criado)
    .bind(expira)
    .execute(pool)
    .await?;
    Ok(())
}

/// Publicado `foto` inserido direto (o CHECK da 051 aceita slugs que o Rust hoje reserva).
async fn inserir_publicado(pool: &SqlitePool, slug: &str, n: u32) -> Res {
    sqlx::query(
        "INSERT INTO publicados ( \
             slug, titulo, modo, area_id, origem_rel, visibilidade, senha_hash, \
             config_hash_sha256, criado_por, criado_em, atualizado_em \
         ) VALUES (?1, ?1, 'foto', ?2, ?3, 'senha', ?4, ?5, ?6, ?7, ?7)",
    )
    .bind(slug)
    .bind(AREA)
    .bind(format!("pub/{slug}.html"))
    .bind(HASH_SENHA_TESTE)
    .bind(format!("{n:064}"))
    .bind(ADMIN)
    .bind(AGORA)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_sessao_pub(pool: &SqlitePool, slug: &str, n: u32) -> Res {
    sqlx::query(
        "INSERT INTO apps_sessoes ( \
             sessao_hash, tipo_alvo, alvo_slug, host_exato, origem_tipo, versao_senha_pub, \
             criado_em, ultimo_uso_em, expira_em \
         ) VALUES (?1, 'publicado', ?2, ?3, 'senha_pub', 1, ?4, ?4, ?5)",
    )
    .bind(format!("{n:064}"))
    .bind(slug)
    .bind(format!("{slug}.pub.exemplo.invalid"))
    .bind(AGORA)
    .bind(AGORA + 3_600)
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_bilhete_pub(pool: &SqlitePool, slug: &str, n: u32, consumido: bool) -> Res {
    sqlx::query(
        "INSERT INTO bilhetes_app ( \
             bilhete_hash, tipo_alvo, alvo_slug, host_exato_destino, pessoa, origem_tipo, \
             sessao_origem_ref, versao_seguranca, criado_em, expira_em, consumido_em \
         ) VALUES (?1, 'publicado', ?2, ?3, ?4, 'web', 'sessao-ref-0123456789', 1, ?5, ?6, ?7)",
    )
    .bind(format!("{n:064}"))
    .bind(slug)
    .bind(format!("{slug}.pub.exemplo.invalid"))
    .bind(ADMIN)
    .bind(AGORA)
    .bind(AGORA + 30)
    .bind(consumido.then_some(AGORA + 1))
    .execute(pool)
    .await?;
    Ok(())
}

async fn inserir_tentativa(pool: &SqlitePool, slug: &str) -> Res {
    sqlx::query(
        "INSERT INTO publicados_tentativas_senha ( \
             pub_slug, ip_prefixo, janela_inicio_em, falhas, atualizado_em \
         ) VALUES (?1, '203.0.113.7/32', ?2, 2, ?2)",
    )
    .bind(slug)
    .bind(AGORA)
    .execute(pool)
    .await?;
    Ok(())
}

async fn contar(pool: &SqlitePool, sql: &str, slug: &str) -> Res<i64> {
    Ok(sqlx::query_scalar(sql).bind(slug).fetch_one(pool).await?)
}

fn esperar_erro<T>(res: Result<T, ErroC4>) -> Res<ErroC4> {
    match res {
        Ok(_) => Err("esperava erro e veio Ok".into()),
        Err(e) => Ok(e),
    }
}

// ── R6 ─────────────────────────────────────────────────────────────────────────────────────

#[test]
fn z4_r6_slugs_reservados_novos_recusados() -> Res {
    for slug in ["atalhos", "manifestos", "fixados", "telas"] {
        assert!(
            SLUGS_RESERVADOS.contains(&slug),
            "{slug} deveria estar reservado"
        );
        let erro = esperar_erro(validar_slug_publicado(slug, &[], &[]))?;
        assert_eq!(erro.codigo, ERRO_PUBLICADO_SLUG_INVALIDO, "{slug}");
    }
    // Os antigos continuam, e um slug comum parecido passa.
    for slug in ["portal", "api", "auth", "www", "previas"] {
        assert!(SLUGS_RESERVADOS.contains(&slug));
    }
    validar_slug_publicado("atalhos-do-time", &[], &[])?;
    validar_slug_publicado("telas2", &[], &[])?;
    Ok(())
}

// ── K3 ─────────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn z4_k3_poda_apaga_so_os_vencidos_em_lote() -> Res {
    let amb = ambiente().await?;
    let pool = amb.repo.nucleo();
    inserir_app(pool, "achados", "no_ar", 41_000).await?;
    // 3 vencidos (expira_em < AGORA) e 2 válidos (um exatamente em AGORA: não vence).
    inserir_nonce(pool, "achados", 1, AGORA - 7_200, AGORA - 3_600).await?;
    inserir_nonce(pool, "achados", 2, AGORA - 7_000, AGORA - 3_400).await?;
    inserir_nonce(pool, "achados", 3, AGORA - 6_000, AGORA - 1).await?;
    inserir_nonce(pool, "achados", 4, AGORA - 3_600, AGORA).await?;
    inserir_nonce(pool, "achados", 5, AGORA, AGORA + 3_600).await?;

    assert_eq!(amb.repo.podar_nonces_avisos_expirados(AGORA, 0).await?, 0);
    assert_eq!(amb.repo.podar_nonces_avisos_expirados(AGORA, 2).await?, 2);
    // Os que vencem primeiro saem primeiro.
    let vencidos: Vec<i64> = sqlx::query_scalar(
        "SELECT expira_em FROM apps_avisos_nonces WHERE expira_em < ?1 ORDER BY expira_em",
    )
    .bind(AGORA)
    .fetch_all(pool)
    .await?;
    assert_eq!(vencidos, vec![AGORA - 1]);
    assert_eq!(
        amb.repo
            .podar_nonces_avisos_expirados(AGORA, PODA_NONCES_LOTE_MAX)
            .await?,
        1
    );
    assert_eq!(amb.repo.podar_nonces_avisos_expirados(AGORA, 10).await?, 0);

    let restam: Vec<i64> =
        sqlx::query_scalar("SELECT expira_em FROM apps_avisos_nonces ORDER BY expira_em ASC")
            .fetch_all(pool)
            .await?;
    assert_eq!(restam, vec![AGORA, AGORA + 3_600]);
    // Lote acima do teto não estoura (só não acha nada).
    assert_eq!(
        amb.repo
            .podar_nonces_avisos_expirados(AGORA, u32::MAX)
            .await?,
        0
    );
    Ok(())
}

// ── R7 ─────────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn z4_r7_leitor_tipado_do_segredo_hmac() -> Res {
    let amb = ambiente().await?;
    let pool = amb.repo.nucleo();
    inserir_app(pool, "achados", "no_ar", 41_000).await?;
    inserir_app(pool, "parado1", "parado", 41_001).await?;

    let (enc, no_ar) = amb
        .repo
        .obter_segredo_hmac_app("achados")
        .await?
        .ok_or("achados deveria existir")?;
    assert_eq!(enc, SEGREDO_APP_ENC);
    assert!(enc.starts_with("v2:"));
    assert!(no_ar);

    let (_, no_ar_parado) = amb
        .repo
        .obter_segredo_hmac_app("parado1")
        .await?
        .ok_or("parado1 deveria existir")?;
    assert!(!no_ar_parado);

    assert!(
        amb.repo
            .obter_segredo_hmac_app("naoexiste")
            .await?
            .is_none()
    );
    for ruim in ["", "-x", "Achados", "a/b", "x'; --"] {
        assert!(
            amb.repo.obter_segredo_hmac_app(ruim).await?.is_none(),
            "{ruim}"
        );
    }
    Ok(())
}

// ── R8 ─────────────────────────────────────────────────────────────────────────────────────

#[test]
fn z4_r8_fora_do_ar_mesmo_erro_que_hmac_errado() -> Res {
    let corpo = r#"{"titulo":"oi"}"#;
    let cab = assinar_aviso_app(SEGREDO_HMAC, AGORA, NONCE, corpo)?;

    // Caminho feliz.
    let ok = verificar_assinatura_aviso_app(&cab, SEGREDO_HMAC, corpo, true, AGORA)?;
    assert_eq!(ok.timestamp_s, AGORA);

    // HMAC errado (outro segredo), app no ar.
    let errado = esperar_erro(verificar_assinatura_aviso_app(
        &cab,
        b"outro-segredo-hmac-com-32-bytes-ok!!",
        corpo,
        true,
        AGORA,
    ))?;
    // HMAC certo, app fora do ar.
    let fora_certo = esperar_erro(verificar_assinatura_aviso_app(
        &cab,
        SEGREDO_HMAC,
        corpo,
        false,
        AGORA,
    ))?;
    // HMAC errado e app fora do ar.
    let fora_errado = esperar_erro(verificar_assinatura_aviso_app(
        &cab,
        b"outro-segredo-hmac-com-32-bytes-ok!!",
        corpo,
        false,
        AGORA,
    ))?;
    // Segredo curto (mas a assinatura foi feita com ele: o HMAC bate).
    let curto: &[u8] = b"curto";
    let mensagem = format!("{AGORA}\n{NONCE}\n{corpo}");
    let sig =
        nucleo_subir::c4::codificar_hex(&nucleo_subir::c4::hmac_sha256(curto, mensagem.as_bytes()));
    let cab_curto = format!("t={AGORA},n={NONCE},sig={sig}");
    let curto_erro = esperar_erro(verificar_assinatura_aviso_app(
        &cab_curto, curto, corpo, true, AGORA,
    ))?;

    for e in [&fora_certo, &fora_errado, &curto_erro] {
        assert_eq!(e.status, errado.status);
        assert_eq!(e.codigo, errado.codigo);
        assert_eq!(e.mensagem, errado.mensagem);
        assert_eq!(e.regra, errado.regra);
    }
    assert_eq!(errado.status, 401);
    assert_eq!(errado.codigo, ERRO_APP_AVISO_ASSINATURA_INVALIDA);
    // A mensagem não revela estado do app.
    assert!(!errado.mensagem.to_lowercase().contains("fora do ar"));
    Ok(())
}

// ── R9 ─────────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn z4_r9_remover_publicado_com_cascata_outbox_e_auditoria() -> Res {
    let amb = ambiente().await?;
    let pool = amb.repo.nucleo();
    inserir_publicado(pool, "relatorio", 1).await?;
    inserir_publicado(pool, "outro", 2).await?;
    inserir_sessao_pub(pool, "relatorio", 11).await?;
    inserir_sessao_pub(pool, "outro", 12).await?;
    inserir_bilhete_pub(pool, "relatorio", 21, false).await?;
    inserir_bilhete_pub(pool, "relatorio", 22, true).await?;
    inserir_tentativa(pool, "relatorio").await?;
    inserir_tentativa(pool, "outro").await?;
    let outbox_antes = contar(
        pool,
        "SELECT COUNT(*) FROM eventos_outbox WHERE nome = ?1",
        "publicado.estado",
    )
    .await?;

    assert!(
        amb.repo
            .remover_publicado("relatorio", ADMIN, AGORA + 10)
            .await?
    );

    assert!(amb.repo.obter_publicado("relatorio").await?.is_none());
    assert!(amb.repo.obter_publicado("outro").await?.is_some());
    // Sessões do publicado revogadas; as do vizinho intactas.
    assert_eq!(
        contar(
            pool,
            "SELECT COUNT(*) FROM apps_sessoes WHERE alvo_slug = ?1 AND revogada_em IS NULL",
            "relatorio",
        )
        .await?,
        0
    );
    assert_eq!(
        contar(
            pool,
            "SELECT COUNT(*) FROM apps_sessoes WHERE alvo_slug = ?1 AND revogada_em IS NULL",
            "outro",
        )
        .await?,
        1
    );
    // Bilhete não usado revogado; o consumido fica como estava (CHECK: não os dois).
    assert_eq!(
        contar(
            pool,
            "SELECT COUNT(*) FROM bilhetes_app WHERE alvo_slug = ?1 \
             AND consumido_em IS NULL AND revogado_em IS NULL",
            "relatorio",
        )
        .await?,
        0
    );
    assert_eq!(
        contar(
            pool,
            "SELECT COUNT(*) FROM bilhetes_app WHERE alvo_slug = ?1 \
             AND consumido_em IS NOT NULL AND revogado_em IS NULL",
            "relatorio",
        )
        .await?,
        1
    );
    // Tentativas de senha só do removido.
    assert_eq!(
        contar(
            pool,
            "SELECT COUNT(*) FROM publicados_tentativas_senha WHERE pub_slug = ?1",
            "relatorio",
        )
        .await?,
        0
    );
    assert_eq!(
        contar(
            pool,
            "SELECT COUNT(*) FROM publicados_tentativas_senha WHERE pub_slug = ?1",
            "outro",
        )
        .await?,
        1
    );
    // Evento no outbox com o envelope dos irmãos e estado "removido".
    let eventos: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT area_id, pessoa, envelope_json FROM eventos_outbox \
         WHERE nome = 'publicado.estado' ORDER BY seq_global DESC",
    )
    .fetch_all(pool)
    .await?;
    assert_eq!(eventos.len(), usize::try_from(outbox_antes)? + 1);
    let (area, pessoa, envelope) = &eventos[0];
    assert_eq!(area, AREA);
    assert_eq!(pessoa, ADMIN);
    let env: serde_json::Value = serde_json::from_str(envelope)?;
    assert_eq!(env["slug"], "relatorio");
    assert_eq!(env["estado"], "removido");
    assert_eq!(env["modo"], "foto");
    // Auditoria depois do commit.
    let aud = amb.repo.listar_auditoria(20).await?;
    assert!(
        aud.iter()
            .any(|r| r.acao == "publicado.remover" && r.alvo == "relatorio" && r.email == ADMIN)
    );

    // Segunda remoção: não existe mais.
    assert!(
        !amb.repo
            .remover_publicado("relatorio", ADMIN, AGORA + 20)
            .await?
    );
    assert!(!amb.repo.remover_publicado("nunca", ADMIN, AGORA).await?);
    // Slug malformado: entrada inválida, sem tocar no banco.
    let erro = esperar_erro(amb.repo.remover_publicado("../x", ADMIN, AGORA).await)?;
    assert_eq!(erro.codigo, ERRO_PUBLICADO_SLUG_INVALIDO);
    assert_eq!(erro.status, 400);
    Ok(())
}

#[tokio::test]
async fn z4_r9_publicado_legado_com_slug_hoje_reservado_ainda_sai() -> Res {
    let amb = ambiente().await?;
    // O CHECK da 051 aceita `atalhos`; o R6 só barra criação nova.
    inserir_publicado(amb.repo.nucleo(), "atalhos", 3).await?;
    assert!(amb.repo.remover_publicado("atalhos", ADMIN, AGORA).await?);
    assert!(amb.repo.obter_publicado("atalhos").await?.is_none());
    Ok(())
}
