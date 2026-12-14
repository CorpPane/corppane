//! Suíte de segurança, anti-DoS, anti-IDOR (`W-80`), permissões Unix e UTF-8 multibyte
//! para todos os 5 módulos da Onda 1 (`escopo`, `eventos`, `tarefas`, `anexos`, `drive`).

use std::fs::{self, File};
use std::io::Cursor;
use std::sync::Arc;

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

use nucleo_arquivos_eventos::anexos::{
    EntradaAnexoDuvida, MAX_ANEXO_DUVIDA, TitularAnexo, achar_anexos, gravar_anexo_stream,
    limpar_anexos, nome_anexo, pasta_anexos, remover_anexo_titular, resolver_anexos_para_duvida,
    validar_acesso_anexo_titular, validar_anexo_no_disco, validar_lote_anexos_para_sessao,
};
use nucleo_arquivos_eventos::drive::{OpcoesDrive, QuemDrive, ServicoDrive, ViaDrive};
use nucleo_arquivos_eventos::escopo::{OndeEscopo, normalizar_padrao};
use nucleo_arquivos_eventos::eventos::{ServicoEventos, achatar};
use nucleo_arquivos_eventos::tarefas::{
    AreaTarefa, GerenciadorTarefas, MAX_ARQUIVO_TAREFAS, OndeTarefa, PessoaTarefa, RetratoTarefas,
};
use nucleo_arquivos_eventos::texto::{
    cortar_chars, garantir_dir_seguro, garantir_dir_sob_raiz, ler_arquivo_limitado, usuario_seguro,
};
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use serde_json::json;
use tempfile::TempDir;

type Res = Result<(), Box<dyn std::error::Error>>;

fn criar_arquivo_esparso(caminho: &std::path::Path, tamanho: u64) -> Res {
    let f = File::create(caminho)?;
    f.set_len(tamanho)?;
    Ok(())
}

// ── 1. Anti-IDOR explícito (`W-80`) em anexos ───────────────────────────────────────────────

#[test]
fn anexos_anti_idor_403_leitura_remocao_e_lote_sessao() -> Res {
    let dir = TempDir::new()?;
    let alice = TitularAnexo {
        email: "alice@empresa.local".to_owned(),
        usuario: Some("alice".to_owned()),
    };
    let bob = TitularAnexo {
        email: "bob@empresa.local".to_owned(),
        usuario: Some("bob".to_owned()),
    };
    let agora = 1_764_300_000_000i64;

    let pasta_alice = pasta_anexos(dir.path(), &alice);
    let grav = gravar_anexo_stream(
        Cursor::new(b"segredo da alice".to_vec()),
        &pasta_alice,
        "privado.txt",
        agora,
        1024,
    )?;

    // Titular consegue validar normalmente
    let ok = validar_acesso_anexo_titular(dir.path(), &alice, &alice, &grav.id)?;
    assert_eq!(ok.nome, "privado.txt");

    // Outro usuário tentando ler anexo da Alice -> 403
    let err_ler = validar_acesso_anexo_titular(dir.path(), &alice, &bob, &grav.id);
    assert_eq!(err_ler.err().map(|e| e.status), Some(403));

    // Outro usuário tentando remover anexo da Alice -> 403 (e arquivo intacto)
    let err_rm = remover_anexo_titular(dir.path(), &alice, &bob, &grav.id);
    assert_eq!(err_rm.err().map(|e| e.status), Some(403));
    assert!(ok.caminho.exists());

    // Bob tentando anexar o id da Alice na própria sessão -> 403 (anti-IDOR explícito)
    let err_lote_roubado =
        validar_lote_anexos_para_sessao(dir.path(), &bob, &bob, std::slice::from_ref(&grav.id));
    assert_eq!(err_lote_roubado.err().map(|e| e.status), Some(403));

    // Bob tentando agir na sessão da Alice -> 403
    let err_lote_sessao =
        validar_lote_anexos_para_sessao(dir.path(), &alice, &bob, std::slice::from_ref(&grav.id));
    assert_eq!(err_lote_sessao.err().map(|e| e.status), Some(403));

    // Alice na própria sessão passa e depois remove com sucesso
    let lote_ok = validar_lote_anexos_para_sessao(
        dir.path(),
        &alice,
        &alice,
        std::slice::from_ref(&grav.id),
    )?;
    assert_eq!(lote_ok.len(), 1);
    remover_anexo_titular(dir.path(), &alice, &alice, &grav.id)?;
    assert!(!ok.caminho.exists());
    Ok(())
}

// ── 2. Path traversal e symlinks (arquivo, diretório e symlink quebrado) ────────────────────

#[tokio::test]
async fn path_traversal_e_symlinks_rejeitados_em_todos_os_modulos() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let drive = ServicoDrive::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        None,
        OpcoesDrive::default(),
    )?;
    let quem = QuemDrive {
        email: "ana@empresa.local".to_owned(),
        via: ViaDrive::Tela,
        funcionario_id: None,
        conversa_id: None,
    };
    let agora = 1_764_300_000_000i64;

    // Caminhos maliciosos no Drive
    for ruim in [
        "../etc/passwd",
        "a/../../fora.txt",
        ".env",
        "pasta/.segredo",
        "a\0b.txt",
        "C:\\Windows\\win.ini",
        "arq:col.txt",
        "a|b.txt",
        "",
    ] {
        assert!(
            drive.caminho_do_drive(ruim).is_err(),
            "Drive deveria recusar: {ruim:?}"
        );
        assert!(
            drive
                .salvar_bytes(&quem, ruim, b"x", "", None, agora)
                .await
                .is_err()
        );
    }

    // Caminhos maliciosos no Escopo (traversal, raiz nua, NUL, vazios)
    for ruim in [
        "../fora.ts",
        "/",
        "",
        "   ",
        "apps/a/../../fora.ts",
        "a\0b.ts",
        "/srv/area/trabalho",
    ] {
        assert!(
            normalizar_padrao(
                ruim,
                OndeEscopo {
                    raiz: Some("/srv/area/trabalho"),
                    cwd: None,
                }
            )
            .is_none(),
            "Escopo deveria recusar: {ruim:?}"
        );
    }

    // Traversal em área de tarefas
    let ger = GerenciadorTarefas::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        OndeTarefa::Vps,
    )?;
    let p = PessoaTarefa {
        email: "ana@empresa.local".to_owned(),
        nome: "Ana".to_owned(),
        usuario: Some("ana".to_owned()),
        via: "tela".to_owned(),
    };
    let area_ruim = AreaTarefa {
        id: "../etc".to_owned(),
        caminho: "/etc".to_owned(),
    };
    assert!(ger.lista(&p, &area_ruim, agora).await.is_err());

    // Symlinks em anexos e Drive (somente Unix)
    #[cfg(unix)]
    {
        let segredo = dir.path().join("segredo-fora.txt");
        fs::write(&segredo, b"CONFIDENCIAL")?;

        // Symlink como arquivo e como pasta dentro de drive/atual
        let pasta_link = drive.raiz().join("atalho");
        symlink(dir.path(), &pasta_link)?;
        assert!(
            drive
                .salvar_bytes(&quem, "atalho/novo.txt", b"oi", "", None, agora)
                .await
                .is_err()
        );
        let arq_link = drive.raiz().join("link.txt");
        symlink(&segredo, &arq_link)?;
        assert!(
            drive
                .salvar_bytes(&quem, "link.txt", b"oi", "", None, agora)
                .await
                .is_err()
        );
        // Symlink quebrado também é rejeitado
        let link_quebrado = drive.raiz().join("quebrado.txt");
        symlink(dir.path().join("nao-existe"), &link_quebrado)?;
        assert!(
            drive
                .salvar_bytes(&quem, "quebrado.txt", b"oi", "", None, agora)
                .await
                .is_err()
        );
        // ZIP ignora todos os symlinks
        drive
            .salvar_bytes(&quem, "ok.txt", b"seguro", "", None, agora)
            .await?;
        let zip = drive.compactar_pasta_zip("")?;
        assert!(!zip.windows(12).any(|w| w == b"CONFIDENCIAL"));

        // Symlink em anexos é recusado tanto em achar_anexos quanto em validar_anexo_no_disco
        let titular = TitularAnexo {
            email: "ana@empresa.local".to_owned(),
            usuario: Some("ana".to_owned()),
        };
        let pasta_a = pasta_anexos(dir.path(), &titular);
        let dia_a = pasta_a.join("2026-11-28");
        fs::create_dir_all(&dia_a)?;
        let link_anexo = dia_a.join("a1b2c3d4-link.txt");
        symlink(&segredo, &link_anexo)?;
        assert!(achar_anexos(&pasta_a, &["2026-11-28/a1b2c3d4-link.txt".to_owned()]).is_err());
        assert!(validar_anexo_no_disco(dir.path(), &link_anexo).is_err());

        // Symlink em retrato de tarefas é rejeitado em ler_arquivo_limitado
        let link_ret = dir.path().join("tarefas").join("area-trabalho.json");
        symlink(&segredo, &link_ret)?;
        assert!(ler_arquivo_limitado(&link_ret, "retrato", MAX_ARQUIVO_TAREFAS).is_err());
    }

    bancos.fechar().await;
    Ok(())
}

// ── 3. Anti-DoS streaming com `Read::take` (arquivo esparso 64 MiB sem carregar em RAM) ─────

#[tokio::test]
async fn anti_dos_streaming_arquivo_esparso_64mb_rejeitado_sem_oom() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let eventos = Arc::new(ServicoEventos::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
    ));
    let opc = OpcoesDrive {
        limite_bytes: 5 * 1024 * 1024,
        max_arquivo: 1024 * 1024, // 1 MiB
        max_versoes: 5,
    };
    let drive = ServicoDrive::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        Some(eventos),
        opc,
    )?;
    let agora = 1_764_300_000_000i64;
    let quem = QuemDrive {
        email: "ana@empresa.local".to_owned(),
        via: ViaDrive::Tela,
        funcionario_id: None,
        conversa_id: None,
    };

    // 1) Arquivo esparso de 64 MiB no disco (0 bytes reais de RAM alocados)
    let gigante = dir.path().join("esparso-64mb.bin");
    criar_arquivo_esparso(&gigante, 64 * 1024 * 1024)?;

    // a) Drive salvar_stream recusa com 413 e limpa .tmp
    let f_drive = File::open(&gigante)?;
    let err_drive = drive
        .salvar_stream(&quem, "grande.bin", f_drive, "", None, false, agora)
        .await;
    assert_eq!(err_drive.err().map(|e| e.status), Some(413));
    assert!(fs::read_dir(drive.pasta_tmp())?.next().is_none());

    // b) Drive registrar() sobre arquivo esparso em atual/ devolve 413 sem ler 64 MiB em RAM
    let gigante_drive = drive.raiz().join("enorme.bin");
    criar_arquivo_esparso(&gigante_drive, 64 * 1024 * 1024)?;
    let err_reg = drive.registrar(&quem, "enorme.bin", "teste", agora).await;
    assert_eq!(err_reg.err().map(|e| e.status), Some(413));

    // c) Drive compactar_pasta_zip() recusa pasta com arquivo > teto com 413
    assert_eq!(
        drive.compactar_pasta_zip("").err().map(|e| e.status),
        Some(413)
    );

    // d) Anexos gravar_anexo_stream recusa arquivo esparso com 413 e limpa .parcial-*
    let titular = TitularAnexo {
        email: "ana@empresa.local".to_owned(),
        usuario: Some("ana".to_owned()),
    };
    let pasta_a = pasta_anexos(dir.path(), &titular);
    let f_anexo = File::open(&gigante)?;
    let err_anexo = gravar_anexo_stream(f_anexo, &pasta_a, "enorme.bin", agora, 512 * 1024);
    assert_eq!(err_anexo.err().map(|e| e.status), Some(413));

    // e) Anexos resolver_anexos_para_duvida recusa arquivo do Drive > MAX_ANEXO_DUVIDA (25 MiB)
    let err_duv = resolver_anexos_para_duvida(
        dir.path(),
        &titular,
        &[EntradaAnexoDuvida {
            id: None,
            caminho: Some(gigante_drive.to_string_lossy().into_owned()),
            nome: None,
            legenda: None,
        }],
        false,
        agora,
    );
    assert_eq!(err_duv.err().map(|e| e.status), Some(413));
    assert_eq!(MAX_ANEXO_DUVIDA, 25 * 1024 * 1024);

    // f) Tarefas ler_arquivo_limitado recusa arquivo > 4 MiB com 413
    let err_tar = ler_arquivo_limitado(&gigante, "retrato", MAX_ARQUIVO_TAREFAS);
    assert_eq!(err_tar.err().map(|e| e.status), Some(413));

    bancos.fechar().await;
    Ok(())
}

// ── 4. Permissões Unix (`0o600` / `0o750` / `0o444`) e truncamento UTF-8 multibyte ──────────

#[tokio::test]
async fn permissoes_unix_e_utf8_multibyte_sem_panic() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let drive = ServicoDrive::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        None,
        OpcoesDrive::default(),
    )?;
    let quem = QuemDrive {
        email: "ana@empresa.local".to_owned(),
        via: ViaDrive::Tela,
        funcionario_id: None,
        conversa_id: None,
    };
    let agora = 1_764_300_000_000i64;

    // Salva arquivo com emojis/acentos de 4 bytes para verificar corte UTF-8 seguro e modo 0o444 na versão
    let payload_utf8 = "🚀✨áéíóúç—".repeat(45_000); // > MAX_TEXTO (400 KiB)
    let salvo = drive
        .salvar_bytes(
            &quem,
            "utf8/emojis.txt",
            payload_utf8.as_bytes(),
            "utf8",
            None,
            agora,
        )
        .await?;
    let lido = drive.ler_texto(salvo.id, None).await?;
    assert!(lido.cortado);
    assert!(!lido.texto.is_empty());
    // Nenhum caractere U+FFFD de corte no meio de sequência UTF-8
    assert!(!lido.texto.contains('\u{FFFD}'));

    // Permissões Unix
    #[cfg(unix)]
    {
        let pasta_v = drive.pasta_versoes().join(salvo.id.to_string());
        let versao_arq = fs::read_dir(&pasta_v)?
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("1-"))
            })
            .ok_or("arquivo da versão 1 não encontrado")?;
        let modo_v = fs::metadata(&versao_arq)?.permissions().mode() & 0o777;
        assert_eq!(
            modo_v, 0o444,
            "versão histórica deve ser somente leitura 0o444"
        );

        let titular = TitularAnexo {
            email: "ana@empresa.local".to_owned(),
            usuario: Some("ana".to_owned()),
        };
        let pasta_a = pasta_anexos(dir.path(), &titular);
        let g = gravar_anexo_stream(Cursor::new(b"abc".to_vec()), &pasta_a, "x.txt", agora, 1024)?;
        let modo_a = fs::metadata(pasta_a.join(&g.id))?.permissions().mode() & 0o777;
        assert_eq!(modo_a, 0o600, "anexo gravado deve ser 0o600");
        let modo_dir = fs::metadata(&pasta_a)?.permissions().mode() & 0o777;
        assert_eq!(modo_dir, 0o750, "pasta de anexos deve ser 0o750");
    }

    // Truncamentos UTF-8 multibyte em texto, eventos e anexos
    let emojis = "🧪".repeat(350);
    assert_eq!(cortar_chars(&emojis, 10, true).chars().count(), 10);
    assert!(cortar_chars(&emojis, 10, true).ends_with('…'));
    assert_eq!(cortar_chars(&emojis, 10, false).chars().count(), 10);
    assert_eq!(nome_anexo(&emojis).chars().count(), 120);

    let ach = achatar(&json!({ "msg": emojis }));
    let msg = ach.get("msg").and_then(|v| v.as_str()).ok_or("msg")?;
    assert_eq!(msg.chars().count(), 300);

    bancos.fechar().await;
    Ok(())
}

// ── 5. Validação estrita de `usuario` contra path traversal (`anexos` e `tarefas`) ──────────

#[tokio::test]
async fn usuario_path_traversal_rejeitado_em_anexos_e_tarefas() -> Res {
    let dir = TempDir::new()?;
    let bancos = abrir_conjunto_bancos(dir.path()).await?;
    let ger = GerenciadorTarefas::novo(
        dir.path(),
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        OndeTarefa::Vps,
    )?;
    let area = AreaTarefa {
        id: "trabalho".to_owned(),
        caminho: "/srv/area/trabalho".to_owned(),
    };
    let agora = 1_764_300_000_000i64;

    assert!(usuario_seguro("ana"));
    assert!(usuario_seguro("dev_01.ok-a"));

    for malicioso in [
        "../bob",
        "/etc",
        ".cache-mp3",
        "..",
        ".",
        "a/b",
        "a\\b",
        "a\0b",
        "",
    ] {
        assert!(
            !usuario_seguro(malicioso),
            "usuario_seguro deveria recusar {malicioso:?}"
        );

        // Em anexos::pasta_anexos, qualquer usuário fora do formato cai para p-<sha12> dentro de $DADOS/anexos/
        let tit = TitularAnexo {
            email: "atacante@empresa.local".to_owned(),
            usuario: Some(malicioso.to_owned()),
        };
        let pasta = pasta_anexos(dir.path(), &tit);
        assert_eq!(pasta.parent(), Some(dir.path().join("anexos").as_path()));
        let sub = pasta
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("sub ausente")?;
        assert!(
            sub.starts_with("p-") && sub.len() == 14,
            "usuario {malicioso:?} deveria cair para p-<sha12>, obteve {sub:?}"
        );

        // Em tarefas, operações rejeitam com 400 (entrada_invalida) ou 409 (se vazio) e resumo não lê disco
        let p = PessoaTarefa {
            email: "atacante@empresa.local".to_owned(),
            nome: "Atacante".to_owned(),
            usuario: Some(malicioso.to_owned()),
            via: "tela".to_owned(),
        };
        let err_lista = ger.lista(&p, &area, agora).await;
        let st_esperado = if malicioso.is_empty() { 409 } else { 400 };
        assert_eq!(
            err_lista.err().map(|e| e.status),
            Some(st_esperado),
            "lista deveria recusar usuario {malicioso:?}"
        );

        let ret = RetratoTarefas {
            tipo: "tarefas".to_owned(),
            em: agora,
            area: None,
            erro: None,
            tarefas: Vec::new(),
            concluidas: Vec::new(),
            concluidas_total: 0,
            ilegiveis: 0,
            recebido: agora,
            de: None,
        };
        assert_eq!(
            ger.importar_retrato(ret, None, malicioso, agora)
                .err()
                .map(|e| e.status),
            Some(400),
            "importar_retrato deveria recusar usuario {malicioso:?}"
        );

        let res = ger.resumo(&p, &area.id);
        assert!(!res.ligada);
    }

    bancos.fechar().await;
    Ok(())
}

// ── 6. Symlink intermediário em `garantir_dir_seguro` e `limpar_anexos` ─────────────────────

#[test]
fn symlink_intermediario_garantir_dir_e_limpar_anexos_intacto() -> Res {
    #[cfg(unix)]
    {
        let dir = TempDir::new()?;
        let alvo_fora = TempDir::new()?;

        // a) Symlink intermediário em garantir_dir_seguro e garantir_dir_sob_raiz
        let link_inter = dir.path().join("link_inter");
        symlink(alvo_fora.path(), &link_inter)?;

        assert!(garantir_dir_seguro(&link_inter.join("sub/profundo"), 0o750).is_err());
        assert!(
            garantir_dir_sob_raiz(dir.path(), std::path::Path::new("link_inter/sub"), 0o750)
                .is_err()
        );
        assert!(!alvo_fora.path().join("sub").exists());

        // Criação normal componente a componente aplica 0o750 em cada pasta criada
        let nova = dir.path().join("a/b/c");
        garantir_dir_seguro(&nova, 0o750)?;
        for sub in [dir.path().join("a"), dir.path().join("a/b"), nova] {
            let modo = fs::metadata(&sub)?.permissions().mode() & 0o777;
            assert_eq!(modo, 0o750, "modo esperado 0o750 em {}", sub.display());
        }

        // b) limpar_anexos não segue nem apaga symlinks em $DADOS/anexos/<x> nem em dias/.parcial-*
        let dados = TempDir::new()?;
        let raiz_anexos = dados.path().join("anexos");
        fs::create_dir_all(&raiz_anexos)?;

        // Alvo externo contendo pasta de data antiga (2020-01-01)
        let externo_pessoa = TempDir::new()?;
        let externo_dia_velho = externo_pessoa.path().join("2020-01-01");
        fs::create_dir_all(&externo_dia_velho)?;
        let externo_arq = externo_dia_velho.join("a1b2c3d4-precioso.txt");
        fs::write(&externo_arq, b"NAO-APAGAR")?;

        // Symlink no nível de pessoa: $DADOS/anexos/link_pessoa -> externo_pessoa
        let link_pessoa = raiz_anexos.join("link_pessoa");
        symlink(externo_pessoa.path(), &link_pessoa)?;

        // Symlink no nível de dia: $DADOS/anexos/ana/2020-01-01 -> externo_dia_velho
        let pasta_ana = raiz_anexos.join("ana");
        fs::create_dir_all(&pasta_ana)?;
        let link_dia = pasta_ana.join("2020-01-01");
        symlink(&externo_dia_velho, &link_dia)?;

        // Symlink .parcial-* em dia recente apontando para arquivo externo
        let dia_hoje = pasta_ana.join("2025-11-28");
        fs::create_dir_all(&dia_hoje)?;
        let link_parcial = dia_hoje.join(".parcial-a1b2c3d4-link.txt");
        symlink(&externo_arq, &link_parcial)?;

        let agora = 1_764_300_000_000i64;
        limpar_anexos(dados.path(), agora);

        // Todos os symlinks e o alvo externo devem permanecer 100% intactos
        assert!(fs::symlink_metadata(&link_pessoa)?.file_type().is_symlink());
        assert!(fs::symlink_metadata(&link_dia)?.file_type().is_symlink());
        assert!(
            fs::symlink_metadata(&link_parcial)?
                .file_type()
                .is_symlink()
        );
        assert!(externo_arq.exists());
        assert_eq!(fs::read(&externo_arq)?, b"NAO-APAGAR");
    }
    Ok(())
}

// ── 7. `resolver_anexos_para_duvida`: sem oráculo de existência/tamanho e 403 anti-IDOR ─────

#[test]
fn resolver_anexos_duvida_sem_oraculo_e_403_outro_titular() -> Res {
    let dir = TempDir::new()?;
    let fora = TempDir::new()?;
    let alice = TitularAnexo {
        email: "alice@empresa.local".to_owned(),
        usuario: Some("alice".to_owned()),
    };
    let bob = TitularAnexo {
        email: "bob@empresa.local".to_owned(),
        usuario: Some("bob".to_owned()),
    };
    let agora = 1_764_300_000_000i64;

    // Cria arquivos fora da raiz: gigante (64 MiB), vazio (0 B) e inexistente
    let fora_gigante = fora.path().join("gigante.bin");
    criar_arquivo_esparso(&fora_gigante, 64 * 1024 * 1024)?;
    let fora_vazio = fora.path().join("vazio.txt");
    fs::write(&fora_vazio, b"")?;
    let fora_nao_existe = fora.path().join("fantasma.txt");

    // Todos fora da raiz devem devolver 403 (nunca 413, 400 "vazio" ou 404!)
    for (rotulo, caminho) in [
        ("fora_gigante", &fora_gigante),
        ("fora_vazio", &fora_vazio),
        ("fora_nao_existe", &fora_nao_existe),
    ] {
        let err = resolver_anexos_para_duvida(
            dir.path(),
            &bob,
            &[EntradaAnexoDuvida {
                id: None,
                caminho: Some(caminho.to_string_lossy().into_owned()),
                nome: None,
                legenda: None,
            }],
            false,
            agora,
        );
        assert_eq!(
            err.err().map(|e| e.status),
            Some(403),
            "{rotulo} não pode vazar 413/400/404; deve devolver 403"
        );
    }

    // Cria anexos na pasta da Alice (normal + gigante 64 MiB + vazio)
    let pasta_alice = pasta_anexos(dir.path(), &alice);
    let grav_alice = gravar_anexo_stream(
        Cursor::new(b"secreto".to_vec()),
        &pasta_alice,
        "alice.txt",
        agora,
        1024,
    )?;
    let alice_arq = pasta_alice.join(&grav_alice.id);
    let alice_gigante = pasta_alice.join("2025-11-28/12345678-gigante.bin");
    criar_arquivo_esparso(&alice_gigante, 64 * 1024 * 1024)?;
    let alice_vazio = pasta_alice.join("2025-11-28/12345678-vazio.txt");
    fs::write(&alice_vazio, b"")?;

    // Bob tentando referenciar qualquer arquivo da Alice via caminho absoluto -> sempre 403
    for (rotulo, caminho) in [
        ("alice_normal", &alice_arq),
        ("alice_gigante", &alice_gigante),
        ("alice_vazio", &alice_vazio),
    ] {
        let err = resolver_anexos_para_duvida(
            dir.path(),
            &bob,
            &[EntradaAnexoDuvida {
                id: None,
                caminho: Some(caminho.to_string_lossy().into_owned()),
                nome: None,
                legenda: None,
            }],
            false,
            agora,
        );
        assert_eq!(
            err.err().map(|e| e.status),
            Some(403),
            "{rotulo} de outro titular deve devolver 403 sem oráculo"
        );
    }

    // Traversal relativo via drive:.. e NUL também são bloqueados
    for ruim in ["drive:../anexos/alice/x.txt", "../fora.txt", "a\0b.txt"] {
        assert!(
            resolver_anexos_para_duvida(
                dir.path(),
                &bob,
                &[EntradaAnexoDuvida {
                    id: None,
                    caminho: Some(ruim.to_owned()),
                    nome: None,
                    legenda: None,
                }],
                false,
                agora,
            )
            .is_err(),
            "deveria recusar caminho {ruim:?}"
        );
    }
    Ok(())
}
