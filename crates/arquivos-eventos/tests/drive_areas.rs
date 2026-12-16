//! A-3a: área no domínio do Drive. Membro da área A não lê, não lista, não busca e não grava o que
//! é da área B; conta sem área é recusada; somente_leitura não grava; área arquivada não aceita
//! escrita; admin passa; linha sem área (dado de banco sem área nenhuma) só admin vê, até ser
//! adotada pela área padrão.

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::drive::{
    ChamadorArea, OpcoesDrive, QuemDrive, SQL_AREA_PADRAO, ServicoDrive, ViaDrive,
    adotar_dados_sem_area, area_padrao_pool,
};
use nucleo_fundacao::esquema::{SQL_NUCLEO_AREAS_DOMINIO, abrir_conjunto_bancos};
use nucleo_fundacao::recusa::Recusa;
use sqlx::SqlitePool;
use tempfile::TempDir;

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SENHA: &str = "$argon2id$v=19$m=19456,t=2,p=1$salteste12345678$hashteste1234567890";
const AGORA: i64 = 1_796_000_000_000;

/// Contas `adm` (admin), `ana` (operadora de `fin`), `bia` (operadora de `trabalho`), `rui`
/// (somente leitura em `fin`) e `visitante` (conta ativa sem área nenhuma).
async fn semear_areas(n: &SqlitePool) -> Res {
    for (pessoa, papel) in [
        ("adm", "administrador"),
        ("ana", "usuario"),
        ("bia", "usuario"),
        ("rui", "usuario"),
        ("visitante", "usuario"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, \
             senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?1 || '@exemplo.invalid', ?1, ?2, 'completo', 'ativa', 'local', ?3, 1000, 1000)",
        )
        .bind(pessoa)
        .bind(papel)
        .bind(SENHA)
        .execute(n)
        .await?;
    }
    for (id, nome, criado) in [("trabalho", "Trabalho", 1000), ("fin", "Financeiro", 2000)] {
        sqlx::query(
            "INSERT INTO areas (id, nome, raiz_rel, criado_em, atualizado_em) VALUES (?1, ?2, ?3, ?4, ?4)",
        )
        .bind(id)
        .bind(nome)
        .bind(format!("areas/{id}"))
        .bind(criado)
        .execute(n)
        .await?;
    }
    for (area, pessoa, papel) in [
        ("trabalho", "bia", "operador"),
        ("fin", "ana", "operador"),
        ("fin", "rui", "somente_leitura"),
    ] {
        sqlx::query(
            "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
             VALUES (?1, ?2, ?3, 'adm', 1000)",
        )
        .bind(area)
        .bind(pessoa)
        .bind(papel)
        .execute(n)
        .await?;
    }
    Ok(())
}

fn conta(pessoa: &str) -> ChamadorArea {
    let papel = if pessoa == "adm" {
        PapelConta::Administrador
    } else {
        PapelConta::Usuario
    };
    ChamadorArea::conta(pessoa, papel)
}

fn quem(pessoa: &str) -> QuemDrive {
    QuemDrive {
        email: format!("{pessoa}@exemplo.invalid"),
        via: ViaDrive::Tela,
        funcionario_id: None,
        conversa_id: None,
    }
}

fn status<T>(r: Result<T, Recusa>, rotulo: &str) -> Res<u16> {
    match r {
        Ok(_) => Err(format!("{rotulo}: deveria recusar").into()),
        Err(e) => Ok(e.status),
    }
}

struct Cenario {
    _dir: TempDir,
    nucleo: SqlitePool,
    drive: ServicoDrive,
    id_fin: i64,
    id_trab: i64,
}

async fn cenario() -> Res<Cenario> {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(&dir.path().join("bancos")).await?;
    semear_areas(&bancos.nucleo.pool).await?;
    let drive = ServicoDrive::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        None,
        OpcoesDrive::default(),
    )?;
    let fin = drive
        .salvar_bytes_na_area(
            &conta("ana"),
            "fin",
            &quem("ana"),
            "fin/relatorio.txt",
            b"SEGREDO-DRIVE-FIN v1\n",
            "",
            None,
            AGORA,
        )
        .await?;
    drive
        .salvar_bytes_na_area(
            &conta("ana"),
            "fin",
            &quem("ana"),
            "fin/relatorio.txt",
            b"SEGREDO-DRIVE-FIN v2\n",
            "",
            Some(1),
            AGORA + 10,
        )
        .await?;
    let trab = drive
        .salvar_bytes_na_area(
            &conta("bia"),
            "trabalho",
            &quem("bia"),
            "trabalho/plano.txt",
            b"plano do trabalho\n",
            "",
            None,
            AGORA + 20,
        )
        .await?;
    Ok(Cenario {
        _dir: dir,
        nucleo: bancos.nucleo.pool.clone(),
        drive,
        id_fin: fin.id,
        id_trab: trab.id,
    })
}

#[tokio::test]
async fn arquivo_nasce_na_area_pedida() -> Res {
    let c = cenario().await?;
    let areas: Vec<(i64, Option<String>)> =
        sqlx::query_as("SELECT id, area_id FROM drive_arquivos ORDER BY id")
            .fetch_all(&c.nucleo)
            .await?;
    assert_eq!(
        areas,
        vec![
            (c.id_fin, Some("fin".to_owned())),
            (c.id_trab, Some("trabalho".to_owned()))
        ]
    );
    Ok(())
}

#[tokio::test]
async fn membro_de_uma_area_nao_le_nao_lista_nem_busca_a_outra() -> Res {
    let c = cenario().await?;
    let bia = conta("bia");

    // Lista da raiz: a pasta `fin` (só com arquivo de `fin`) some; `trabalho` aparece.
    let raiz = c.drive.listar_na_area(&bia, "", "", false).await?;
    let pastas: Vec<&str> = raiz.pastas.iter().map(|p| p.nome.as_str()).collect();
    assert_eq!(pastas, vec!["trabalho"]);
    assert_eq!(raiz.uso.arquivos, 1);

    // Pasta de outra área: como se não existisse.
    assert_eq!(
        status(
            c.drive.listar_na_area(&bia, "fin", "", false).await,
            "listar fin"
        )?,
        404
    );
    // Busca pelo nome não acha.
    let busca = c.drive.listar_na_area(&bia, "", "relatorio", false).await?;
    assert!(busca.arquivos.is_empty() && busca.total == 0);
    // Por id: detalhe (de onde sai o conteúdo), texto e diff respondem "não encontrado".
    assert_eq!(
        status(
            c.drive
                .detalhe_na_area(&bia, "bia@exemplo.invalid", c.id_fin)
                .await,
            "detalhe"
        )?,
        404
    );
    assert_eq!(
        status(
            c.drive.ler_texto_na_area(&bia, c.id_fin, None).await,
            "texto"
        )?,
        404
    );
    assert_eq!(
        status(
            c.drive.diff_na_area(&bia, c.id_fin, 1, Some(2)).await,
            "diff"
        )?,
        404
    );
    // ZIP da raiz sem o arquivo de `fin`.
    let zip = c.drive.compactar_pasta_zip_na_area(&bia, "").await?;
    let zip_txt = String::from_utf8_lossy(&zip);
    assert!(!zip_txt.contains("SEGREDO-DRIVE-FIN") && !zip_txt.contains("relatorio"));
    assert!(zip_txt.contains("plano.txt"));
    // Resumo só conta o que ela lê.
    assert_eq!(c.drive.resumo_na_area(&bia).await?.arquivos, 1);

    // Lixeira: o apagado de `fin` não aparece pra quem não lê `fin`.
    c.drive
        .apagar_na_area(&conta("ana"), &quem("ana"), c.id_fin, AGORA + 30)
        .await?;
    let lix = c.drive.listar_na_area(&bia, "", "", true).await?;
    assert!(lix.arquivos.is_empty() && lix.lixeira == 0);
    let lix_ana = c.drive.listar_na_area(&conta("ana"), "", "", true).await?;
    assert_eq!(lix_ana.arquivos.len(), 1);
    Ok(())
}

#[tokio::test]
async fn membro_de_uma_area_nao_grava_na_outra() -> Res {
    let c = cenario().await?;
    let bia = conta("bia");
    let q = quem("bia");
    assert_eq!(
        status(
            c.drive
                .salvar_bytes_na_area(&bia, "fin", &q, "fin/novo.txt", b"x", "", None, AGORA)
                .await,
            "salvar em fin"
        )?,
        403
    );
    // Caminho já ocupado por arquivo de outra área: recusa sem sobrescrever.
    assert_eq!(
        status(
            c.drive
                .salvar_bytes_na_area(
                    &bia,
                    "trabalho",
                    &q,
                    "fin/relatorio.txt",
                    b"sobrescrita",
                    "",
                    None,
                    AGORA
                )
                .await,
            "sobrescrever"
        )?,
        409
    );
    let texto = c.drive.ler_texto(c.id_fin, None).await?;
    assert!(texto.texto.contains("SEGREDO-DRIVE-FIN v2"));
    assert_eq!(
        status(
            c.drive
                .registrar_na_area(&bia, "fin", &q, "fin/relatorio.txt", "", AGORA)
                .await,
            "registrar"
        )?,
        403
    );
    assert_eq!(
        status(
            c.drive.apagar_na_area(&bia, &q, c.id_fin, AGORA).await,
            "apagar"
        )?,
        404
    );
    assert_eq!(
        status(
            c.drive
                .mover_na_area(&bia, &q, c.id_fin, "trabalho/roubado.txt", AGORA)
                .await,
            "mover"
        )?,
        404
    );
    assert_eq!(
        status(
            c.drive
                .restaurar_na_area(&bia, &q, c.id_fin, 1, "", AGORA)
                .await,
            "restaurar"
        )?,
        404
    );
    assert_eq!(
        status(
            c.drive
                .criar_pasta_na_area(&bia, "fin", &q, "fin/sub", AGORA)
                .await,
            "criar pasta"
        )?,
        403
    );
    // O arquivo de `fin` continua lá, intacto e no lugar.
    let det = c
        .drive
        .detalhe_na_area(&conta("ana"), "ana@exemplo.invalid", c.id_fin)
        .await?;
    assert_eq!(det.arquivo.caminho, "fin/relatorio.txt");
    assert_eq!(det.arquivo.versao, 2);
    Ok(())
}

#[tokio::test]
async fn conta_sem_area_e_recusada_em_tudo() -> Res {
    let c = cenario().await?;
    let v = conta("visitante");
    let q = quem("visitante");
    assert_eq!(
        status(c.drive.listar_na_area(&v, "", "", false).await, "listar")?,
        403
    );
    assert_eq!(
        status(
            c.drive.listar_na_area(&v, "", "plano", false).await,
            "busca"
        )?,
        403
    );
    assert_eq!(status(c.drive.resumo_na_area(&v).await, "resumo")?, 403);
    assert_eq!(
        status(c.drive.compactar_pasta_zip_na_area(&v, "").await, "zip")?,
        403
    );
    for id in [c.id_fin, c.id_trab] {
        assert_eq!(
            status(
                c.drive
                    .detalhe_na_area(&v, "visitante@exemplo.invalid", id)
                    .await,
                "detalhe"
            )?,
            404
        );
    }
    for area in ["fin", "trabalho"] {
        assert_eq!(
            status(
                c.drive
                    .salvar_bytes_na_area(&v, area, &q, "x/y.txt", b"x", "", None, AGORA)
                    .await,
                "salvar"
            )?,
            403
        );
    }
    // Conta suspensa de quem é membro também perde tudo.
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = 5000 WHERE pessoa = 'bia'",
    )
    .execute(&c.nucleo)
    .await?;
    assert_eq!(
        status(
            c.drive.listar_na_area(&conta("bia"), "", "", false).await,
            "suspensa"
        )?,
        403
    );
    Ok(())
}

#[tokio::test]
async fn admin_passa_em_todas_as_areas() -> Res {
    let c = cenario().await?;
    let adm = conta("adm");
    let raiz = c.drive.listar_na_area(&adm, "", "", false).await?;
    let mut pastas: Vec<&str> = raiz.pastas.iter().map(|p| p.nome.as_str()).collect();
    pastas.sort_unstable();
    assert_eq!(pastas, vec!["fin", "trabalho"]);
    let det = c
        .drive
        .detalhe_na_area(&adm, "adm@exemplo.invalid", c.id_fin)
        .await?;
    assert_eq!(det.arquivo.versao, 2);
    let t = c.drive.ler_texto_na_area(&adm, c.id_fin, Some(1)).await?;
    assert!(t.texto.contains("v1"));
    c.drive
        .salvar_bytes_na_area(
            &adm,
            "fin",
            &quem("adm"),
            "fin/relatorio.txt",
            b"SEGREDO-DRIVE-FIN v3\n",
            "",
            Some(2),
            AGORA + 40,
        )
        .await?;
    // Área inexistente: admin recebe 404, os outros 403 (não vaza existência).
    assert_eq!(
        status(
            c.drive
                .salvar_bytes_na_area(
                    &adm,
                    "nao-existe",
                    &quem("adm"),
                    "a.txt",
                    b"x",
                    "",
                    None,
                    AGORA
                )
                .await,
            "área inexistente admin"
        )?,
        404
    );
    assert_eq!(
        status(
            c.drive
                .salvar_bytes_na_area(
                    &conta("ana"),
                    "nao-existe",
                    &quem("ana"),
                    "a.txt",
                    b"x",
                    "",
                    None,
                    AGORA
                )
                .await,
            "área inexistente membro"
        )?,
        403
    );
    Ok(())
}

#[tokio::test]
async fn somente_leitura_le_mas_nao_grava_e_area_arquivada_so_le() -> Res {
    let c = cenario().await?;
    let rui = conta("rui");
    let det = c
        .drive
        .detalhe_na_area(&rui, "rui@exemplo.invalid", c.id_fin)
        .await?;
    assert_eq!(det.arquivo.caminho, "fin/relatorio.txt");
    assert_eq!(
        status(
            c.drive
                .salvar_bytes_na_area(
                    &rui,
                    "fin",
                    &quem("rui"),
                    "fin/b.txt",
                    b"x",
                    "",
                    None,
                    AGORA
                )
                .await,
            "salvar somente_leitura"
        )?,
        403
    );
    assert_eq!(
        status(
            c.drive
                .apagar_na_area(&rui, &quem("rui"), c.id_fin, AGORA)
                .await,
            "apagar somente_leitura"
        )?,
        403
    );

    sqlx::query("UPDATE areas SET arquivada = 1, arquivada_em = 9000 WHERE id = 'fin'")
        .execute(&c.nucleo)
        .await?;
    let ana = conta("ana");
    assert!(
        c.drive
            .ler_texto_na_area(&ana, c.id_fin, None)
            .await?
            .texto
            .contains("v2")
    );
    assert_eq!(
        status(
            c.drive
                .salvar_bytes_na_area(
                    &ana,
                    "fin",
                    &quem("ana"),
                    "fin/c.txt",
                    b"x",
                    "",
                    None,
                    AGORA
                )
                .await,
            "salvar em arquivada"
        )?,
        403
    );
    assert_eq!(
        status(
            c.drive
                .apagar_na_area(&conta("adm"), &quem("adm"), c.id_fin, AGORA)
                .await,
            "admin apagar em arquivada"
        )?,
        403
    );
    Ok(())
}

#[tokio::test]
async fn involucro_sem_area_grava_na_area_padrao_e_linha_sem_area_so_admin_ve_ate_adotar() -> Res {
    let c = cenario().await?;
    // A expressão da área padrão do domínio é a mesma da migração de áreas (054).
    assert_eq!(SQL_NUCLEO_AREAS_DOMINIO.matches(SQL_AREA_PADRAO).count(), 3);
    assert_eq!(
        area_padrao_pool(&c.nucleo).await?.as_deref(),
        Some("trabalho")
    );

    // Invólucro antigo (PONTO DE LIGAÇÃO A-3b): arquivo novo vai para a área padrão.
    let r = c
        .drive
        .salvar_bytes(&quem("adm"), "geral/aviso.txt", b"aviso", "", None, AGORA)
        .await?;
    let area: Option<String> =
        sqlx::query_scalar("SELECT area_id FROM drive_arquivos WHERE id = ?")
            .bind(r.id)
            .fetch_one(&c.nucleo)
            .await?;
    assert_eq!(area.as_deref(), Some("trabalho"));

    // Linha sem área (como no banco que migrou antes de ter área): só admin vê.
    sqlx::query("UPDATE drive_arquivos SET area_id = NULL WHERE id = ?")
        .bind(c.id_trab)
        .execute(&c.nucleo)
        .await?;
    let bia = conta("bia");
    assert_eq!(
        status(
            c.drive
                .detalhe_na_area(&bia, "bia@exemplo.invalid", c.id_trab)
                .await,
            "sem área"
        )?,
        404
    );
    c.drive
        .detalhe_na_area(&conta("adm"), "adm@exemplo.invalid", c.id_trab)
        .await?;
    // Adotada pela área padrão, volta a aparecer para quem é de `trabalho`.
    assert_eq!(adotar_dados_sem_area(&c.nucleo).await?, 1);
    c.drive
        .detalhe_na_area(&bia, "bia@exemplo.invalid", c.id_trab)
        .await?;
    assert_eq!(adotar_dados_sem_area(&c.nucleo).await?, 0);
    Ok(())
}

#[tokio::test]
async fn compactar_pasta_alheia_e_recuperar_da_lixeira_de_outra_area_recusam_404() -> Res {
    let c = cenario().await?;
    let bia = conta("bia");

    // Pasta que só tem arquivo da área `fin` não vaza via ZIP para quem só lê `trabalho`.
    assert_eq!(
        status(
            c.drive.compactar_pasta_zip_na_area(&bia, "fin").await,
            "zip pasta fin"
        )?,
        404
    );

    // Arquivo de `fin` na lixeira não pode ser recuperado por membro de `trabalho`.
    c.drive
        .apagar_na_area(&conta("ana"), &quem("ana"), c.id_fin, AGORA + 30)
        .await?;
    assert_eq!(
        status(
            c.drive
                .recuperar_na_area(&bia, &quem("bia"), c.id_fin, AGORA + 40)
                .await,
            "recuperar arquivo fin"
        )?,
        404
    );
    Ok(())
}

#[tokio::test]
async fn agente_de_conversa_fica_preso_a_area_dela_mesmo_com_dono_admin() -> Res {
    let c = cenario().await?;
    let adm_em_trab = ChamadorArea::Conversa {
        pessoa: "adm".to_owned(),
        papel_conta: PapelConta::Administrador,
        area_id: "trabalho".to_owned(),
    };
    let q_adm = quem("adm");

    // Lista apenas `trabalho` e não enxerga `fin`.
    let raiz = c.drive.listar_na_area(&adm_em_trab, "", "", false).await?;
    let pastas: Vec<&str> = raiz.pastas.iter().map(|p| p.nome.as_str()).collect();
    assert_eq!(pastas, vec!["trabalho"]);
    assert_eq!(
        status(
            c.drive.listar_na_area(&adm_em_trab, "fin", "", false).await,
            "conversa admin listar fin"
        )?,
        404
    );
    assert_eq!(
        status(
            c.drive
                .detalhe_na_area(&adm_em_trab, "adm@exemplo.invalid", c.id_fin)
                .await,
            "conversa admin detalhe fin"
        )?,
        404
    );
    assert_eq!(
        status(
            c.drive
                .salvar_bytes_na_area(
                    &adm_em_trab,
                    "fin",
                    &q_adm,
                    "fin/x.txt",
                    b"x",
                    "",
                    None,
                    AGORA
                )
                .await,
            "conversa admin salvar fin"
        )?,
        403
    );
    assert_eq!(
        status(
            c.drive
                .apagar_na_area(&adm_em_trab, &q_adm, c.id_fin, AGORA)
                .await,
            "conversa admin apagar fin"
        )?,
        404
    );
    // Na própria área da conversa (`trabalho`), opera normalmente.
    let salvo = c
        .drive
        .salvar_bytes_na_area(
            &adm_em_trab,
            "trabalho",
            &q_adm,
            "trabalho/ata.txt",
            b"ata",
            "",
            None,
            AGORA + 50,
        )
        .await?;
    let det = c
        .drive
        .detalhe_na_area(&adm_em_trab, "adm@exemplo.invalid", salvo.id)
        .await?;
    assert_eq!(det.arquivo.caminho, "trabalho/ata.txt");
    Ok(())
}
