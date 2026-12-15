#![forbid(unsafe_code)]

//! Fatia Z12b (C4), sobre o esquema oficial da fundação (`abrir_conjunto_bancos`) e o construtor
//! de produção `RepositorioC4::abrir_sobre_esquema_oficial`:
//!
//! - item 1a: `atualizar_publicado` com o mesmo domínio próprio não revalida DNS (lista de IPs
//!   vazia passa); domínio novo com a mesma lista vazia é recusado;
//! - item 1b: configuração igual à liberada mantém `(aprovacao_hash, liberado_por, liberado_em)`;
//!   configuração diferente sem Nível 3 derruba a liberação;
//! - item 2: bilhete de publicado externo exige liberação `PUB-15` na emissão e no consumo;
//!   publicado só do time não exige;
//! - item 3: `estornar_tentativa_senha_publicado` tira só a tentativa reservada.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr};

use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_subir::c4::dominios_e_proxy::TipoAlvoBilhete;
use nucleo_subir::c4::publicados::{ItemSnapshotFoto, ModoPublicado, VisibilidadePublicado};
use nucleo_subir::c4::repositorio::{
    AlteracaoPublicado, EntradaConsumirBilhete, EntradaCriarPublicado, EntradaEmitirBilhete,
    EntradaHospedagemConfig, OrigemBilhete, PublicadoLinha, RepositorioC4,
};
use nucleo_subir::c4::{ErroC4, sha256_hex};
use sqlx::SqlitePool;
use tempfile::TempDir;

type Res<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const AGORA: i64 = 1_764_600_000;
const ADMIN: &str = "admin@exemplo.invalid";
const AREA: &str = "z12b-vendas";
const DOMINIO_PUB: &str = "pub.exemplo-pub.invalid";
const DOMINIO_CLIENTE: &str = "site.cliente-z12b.com.br";
const HASH_SENHA_TESTE: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHRlc3RlMTIzNDU2$aGFzaHRlc3RlMTIzNDU2Nzg5MDEyMzQ1Njc4OTA";
const SEGREDO_APP_ENC: &str = "v2:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU=";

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
    repo.salvar_hospedagem_config(
        &EntradaHospedagemConfig {
            dominio_portal: "portal.exemplo.invalid".to_owned(),
            dominio_apps: "apps.exemplo-apps.invalid".to_owned(),
            dominio_publicados: Some(DOMINIO_PUB.to_owned()),
            modo_dev_loopback: false,
            bilhete_ttl_s: 45,
            previa_isolada_habilitada: false,
            previa_estado_habilitado: false,
            previa_segredo_enc: Some(SEGREDO_APP_ENC.to_owned()),
            etag: "cfg-z12b".to_owned(),
            ator_pessoa: ADMIN.to_owned(),
            mesmo_site_aceito: false,
            host_hospedagem: None,
        },
        AGORA,
    )
    .await?;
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
         ) VALUES (?1, 'Vendas Z12b', 'areas/z12b-vendas', 0, ?2, ?2, 'lista', ?3)",
    )
    .bind(AREA)
    .bind(AGORA)
    .bind(ADMIN)
    .execute(pool)
    .await?;
    Ok(())
}

fn ip_publico() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
}

fn entrada_publicado(
    slug: &str,
    visibilidade: VisibilidadePublicado,
    dominio: Option<&str>,
    aprovado: bool,
) -> EntradaCriarPublicado {
    let origem = format!("docs/{slug}.html");
    EntradaCriarPublicado {
        slug: slug.to_owned(),
        titulo: slug.to_owned(),
        descricao: String::new(),
        modo: ModoPublicado::Foto,
        area_id: AREA.to_owned(),
        origem_rel: origem.clone(),
        arquivos_permitidos: vec![origem.clone()],
        itens_snapshot_foto: vec![ItemSnapshotFoto {
            caminho_rel: origem,
            tamanho_bytes: 128,
            eh_symlink: false,
        }],
        visibilidade,
        senha_hash: (visibilidade == VisibilidadePublicado::Senha)
            .then(|| HASH_SENHA_TESTE.to_owned()),
        dominio_proprio: dominio.map(str::to_owned),
        ips_resolvidos_dominio: if dominio.is_some() {
            vec![ip_publico()]
        } else {
            vec![]
        },
        porta_local: None,
        container_nome: None,
        memoria_max_mb: None,
        cpu_quota_pct: None,
        hibernar_inativo: None,
        confirmar_servico_proprio_ou_publico: None,
        portas_nucleo_reservadas: vec![],
        permitir_indexacao: false,
        permitir_embed_midia: false,
        criado_por: ADMIN.to_owned(),
        aprovado_por_admin_nivel3: aprovado,
        origem_sha256: sha256_hex(slug.as_bytes()),
        etag: format!("{slug}-1"),
    }
}

/// Alteração que repete a configuração do publicado `p` (sem Nível 3, sem lista de IPs).
fn alteracao_igual(p: &PublicadoLinha, dominio: Option<&str>, etag: &str) -> AlteracaoPublicado {
    let visibilidade = match p.visibilidade.as_str() {
        "senha" => VisibilidadePublicado::Senha,
        "publico" => VisibilidadePublicado::Publico,
        _ => VisibilidadePublicado::Time,
    };
    AlteracaoPublicado {
        visibilidade,
        senha_hash_nova: None,
        dominio_proprio: dominio.map(str::to_owned),
        ips_resolvidos_dominio: vec![],
        arquivos_permitidos: vec![p.origem_rel.clone()],
        permitir_indexacao: false,
        permitir_embed_midia: false,
        confirmar_servico_proprio_ou_publico: None,
        ator_pessoa: ADMIN.to_owned(),
        aprovado_por_admin_nivel3: false,
        etag_base: p.etag.clone(),
        etag: etag.to_owned(),
    }
}

fn entrada_bilhete(slug: &str, ref_sessao: &str) -> EntradaEmitirBilhete {
    EntradaEmitirBilhete {
        tipo_alvo: TipoAlvoBilhete::Publicado,
        alvo_slug: slug.to_owned(),
        host_exato_destino: format!("{slug}.{DOMINIO_PUB}"),
        caminho_relativo: Some("/".to_owned()),
        pessoa: ADMIN.to_owned(),
        origem_tipo: OrigemBilhete::Web,
        sessao_origem_ref: ref_sessao.to_owned(),
        modo_embutido: false,
        origem_fragmento: false,
        area_previa_id: None,
        pasta_previa_rel: None,
        epoca_seguranca_global: 1,
        ttl_s: Some(45),
    }
}

fn entrada_consumo(slug: &str, bilhete: &str) -> EntradaConsumirBilhete {
    EntradaConsumirBilhete {
        bilhete_claro: bilhete.to_owned(),
        host_requisicao: format!("{slug}.{DOMINIO_PUB}"),
        modo_embutido_esperado: false,
        epoca_seguranca_global_atual: 1,
        ttl_sessao_s: None,
    }
}

fn esperar_erro<T>(res: Result<T, ErroC4>) -> Res<ErroC4> {
    match res {
        Ok(_) => Err("esperava erro do C4".into()),
        Err(e) => Ok(e),
    }
}

async fn falhas_em(pool: &SqlitePool, slug: &str) -> Res<Option<Vec<i64>>> {
    let json: Option<String> = sqlx::query_scalar(
        "SELECT falhas_em_json FROM publicados_tentativas_senha WHERE pub_slug = ?1",
    )
    .bind(slug)
    .fetch_optional(pool)
    .await?;
    Ok(match json {
        None => None,
        Some(j) => Some(serde_json::from_str(&j)?),
    })
}

// ── item 1a + 1b ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn z12b_1_dominio_igual_nao_revalida_e_config_igual_mantem_liberacao() -> Res {
    let amb = ambiente().await?;
    let p = amb
        .repo
        .criar_publicado(
            &entrada_publicado(
                "dom-z12b",
                VisibilidadePublicado::Publico,
                Some(DOMINIO_CLIENTE),
                true,
            ),
            AGORA,
        )
        .await?;
    assert_eq!(
        p.aprovacao_hash_sha256.as_deref(),
        Some(p.config_hash_sha256.as_str())
    );
    assert_eq!(p.liberado_por.as_deref(), Some(ADMIN));
    assert_eq!(p.liberado_em, Some(AGORA));

    // (1a) Mesmo domínio (em maiúsculas, normaliza igual) e SEM lista de IPs: não revalida DNS.
    // (1b) Configuração igual, sem Nível 3: a liberação fica como estava.
    let dom_maiusculo = DOMINIO_CLIENTE.to_ascii_uppercase();
    let p2 = amb
        .repo
        .atualizar_publicado(
            "dom-z12b",
            &alteracao_igual(&p, Some(&dom_maiusculo), "dom-z12b-2"),
            AGORA + 10,
        )
        .await?;
    assert_eq!(p2.dominio_proprio.as_deref(), Some(DOMINIO_CLIENTE));
    assert_eq!(p2.config_hash_sha256, p.config_hash_sha256);
    assert_eq!(p2.aprovacao_hash_sha256, p.aprovacao_hash_sha256);
    assert_eq!(p2.liberado_por.as_deref(), Some(ADMIN));
    assert_eq!(p2.liberado_em, Some(AGORA), "liberado_em não pode andar");
    assert_eq!(p2.dominio_tls_estado, p.dominio_tls_estado);

    // Domínio novo com a mesma lista vazia: aí revalida, e a guarda anti-SSRF recusa.
    let err = esperar_erro(
        amb.repo
            .atualizar_publicado(
                "dom-z12b",
                &alteracao_igual(&p2, Some("outro.cliente-z12b.com.br"), "dom-z12b-x"),
                AGORA + 11,
            )
            .await,
    )?;
    assert_eq!(err.codigo, "publicado.dominio_ssrf_recusado");

    // Configuração diferente (indexação ligada) sem Nível 3: a liberação cai.
    let mut mudou = alteracao_igual(&p2, Some(DOMINIO_CLIENTE), "dom-z12b-3");
    mudou.permitir_indexacao = true;
    let p3 = amb
        .repo
        .atualizar_publicado("dom-z12b", &mudou, AGORA + 12)
        .await?;
    assert_ne!(p3.config_hash_sha256, p2.config_hash_sha256);
    assert_eq!(p3.aprovacao_hash_sha256, None);
    assert_eq!(p3.liberado_por, None);
    assert_eq!(p3.liberado_em, None);

    // Voltar à configuração antiga não ressuscita a liberação que já caiu.
    let p4 = amb
        .repo
        .atualizar_publicado(
            "dom-z12b",
            &alteracao_igual(&p3, Some(DOMINIO_CLIENTE), "dom-z12b-4"),
            AGORA + 13,
        )
        .await?;
    assert_eq!(p4.config_hash_sha256, p.config_hash_sha256);
    assert_eq!(p4.aprovacao_hash_sha256, None);
    Ok(())
}

// ── item 2 ───────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn z12b_2_bilhete_de_publicado_externo_exige_liberacao_e_do_time_nao() -> Res {
    let amb = ambiente().await?;

    // Só do time, sem liberação nenhuma: emite e consome.
    amb.repo
        .criar_publicado(
            &entrada_publicado("time-z12b", VisibilidadePublicado::Time, None, false),
            AGORA,
        )
        .await?;
    let b_time = amb
        .repo
        .emitir_bilhete(
            &entrada_bilhete("time-z12b", "sessao_web_ref_z12b_time_01"),
            AGORA + 1,
        )
        .await?;
    amb.repo
        .consumir_bilhete_e_emitir_sessao(
            &entrada_consumo("time-z12b", b_time.bilhete_claro.expor()),
            AGORA + 2,
        )
        .await?;

    // Senha, ainda não liberado: a emissão recusa (404 PUB-15, mesmo código de inexistente).
    let p = amb
        .repo
        .criar_publicado(
            &entrada_publicado("senha-z12b", VisibilidadePublicado::Senha, None, false),
            AGORA,
        )
        .await?;
    assert_eq!(p.aprovacao_hash_sha256, None);
    let err = esperar_erro(
        amb.repo
            .emitir_bilhete(
                &entrada_bilhete("senha-z12b", "sessao_web_ref_z12b_senha_01"),
                AGORA + 1,
            )
            .await,
    )?;
    assert_eq!(err.status, 404);
    assert_eq!(err.codigo, "publicado.nao_encontrado");
    assert_eq!(err.regra.as_deref(), Some("PUB-15"));

    // Liberado: emite. Perde a liberação entre a emissão e a troca: o consumo dá 401.
    amb.repo
        .liberar_publicado_pub15("senha-z12b", &p.config_hash_sha256, ADMIN, AGORA + 2)
        .await?;
    let b1 = amb
        .repo
        .emitir_bilhete(
            &entrada_bilhete("senha-z12b", "sessao_web_ref_z12b_senha_02"),
            AGORA + 3,
        )
        .await?;
    let b2 = amb
        .repo
        .emitir_bilhete(
            &entrada_bilhete("senha-z12b", "sessao_web_ref_z12b_senha_03"),
            AGORA + 3,
        )
        .await?;
    amb.repo
        .consumir_bilhete_e_emitir_sessao(
            &entrada_consumo("senha-z12b", b1.bilhete_claro.expor()),
            AGORA + 4,
        )
        .await?;
    sqlx::query(
        "UPDATE publicados SET aprovacao_hash_sha256 = NULL, liberado_por = NULL, \
                liberado_em = NULL WHERE slug = 'senha-z12b'",
    )
    .execute(amb.repo.nucleo())
    .await?;
    let err = esperar_erro(
        amb.repo
            .consumir_bilhete_e_emitir_sessao(
                &entrada_consumo("senha-z12b", b2.bilhete_claro.expor()),
                AGORA + 5,
            )
            .await,
    )?;
    assert_eq!(err.status, 401);

    // Público com domínio próprio não liberado: também recusa.
    amb.repo
        .criar_publicado(
            &entrada_publicado(
                "dom2-z12b",
                VisibilidadePublicado::Publico,
                Some("outro.cliente-z12b.com.br"),
                false,
            ),
            AGORA,
        )
        .await?;
    let err = esperar_erro(
        amb.repo
            .emitir_bilhete(
                &entrada_bilhete("dom2-z12b", "sessao_web_ref_z12b_dom2_01"),
                AGORA + 1,
            )
            .await,
    )?;
    assert_eq!(err.regra.as_deref(), Some("PUB-15"));
    Ok(())
}

// ── item 3 ───────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn z12b_3_estorno_tira_so_a_tentativa_reservada() -> Res {
    let amb = ambiente().await?;
    amb.repo
        .criar_publicado(
            &entrada_publicado("est-z12b", VisibilidadePublicado::Senha, None, true),
            AGORA,
        )
        .await?;
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

    // Nada reservado: não estorna.
    assert!(
        !amb.repo
            .estornar_tentativa_senha_publicado("est-z12b", ip, AGORA + 1)
            .await?
    );

    // Três reservas, duas no mesmo segundo.
    for ts in [AGORA + 1, AGORA + 1, AGORA + 2] {
        amb.repo
            .reservar_tentativa_senha_publicado("est-z12b", ip, ts)
            .await
            .map_err(|b| b.erro)?;
    }
    assert_eq!(
        falhas_em(amb.repo.nucleo(), "est-z12b").await?,
        Some(vec![AGORA + 1, AGORA + 1, AGORA + 2])
    );

    // Estorna uma das duas do mesmo segundo: a outra e a seguinte ficam.
    assert!(
        amb.repo
            .estornar_tentativa_senha_publicado("est-z12b", ip, AGORA + 1)
            .await?
    );
    assert_eq!(
        falhas_em(amb.repo.nucleo(), "est-z12b").await?,
        Some(vec![AGORA + 1, AGORA + 2])
    );
    let falhas: i64 = sqlx::query_scalar(
        "SELECT falhas FROM publicados_tentativas_senha WHERE pub_slug = 'est-z12b'",
    )
    .fetch_one(amb.repo.nucleo())
    .await?;
    assert_eq!(falhas, 2);

    // Instante que não foi reservado: nada muda.
    assert!(
        !amb.repo
            .estornar_tentativa_senha_publicado("est-z12b", ip, AGORA + 9)
            .await?
    );
    // Outro IP: nada muda.
    let outro = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
    assert!(
        !amb.repo
            .estornar_tentativa_senha_publicado("est-z12b", outro, AGORA + 2)
            .await?
    );

    // Estorna as duas restantes: a linha some.
    assert!(
        amb.repo
            .estornar_tentativa_senha_publicado("est-z12b", ip, AGORA + 2)
            .await?
    );
    assert!(
        amb.repo
            .estornar_tentativa_senha_publicado("est-z12b", ip, AGORA + 1)
            .await?
    );
    assert_eq!(falhas_em(amb.repo.nucleo(), "est-z12b").await?, None);
    Ok(())
}
