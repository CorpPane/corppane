//! SFTP completo e abuso (`TC13-18`): listagem paginada, tetos, binário, FIFO pelo
//! `SSH_FXP_FSTAT`, caminhos sensíveis e symlinks, `SSH_FXF_EXCL` no temporário,
//! `SSH_FXP_RENAME` na corrida e `posix-rename@openssh.com` na sobrescrita.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::Ordering;

use nucleo_servidores::pool::LimitesPool;
use nucleo_servidores::sftp::{
    ClienteSftp, MAX_ARQUIVO_FAIXA_BYTES, MAX_FAIXA_BYTES, PREFIXO_TIPO_BYTES, TipoEntrada,
    limitar_fim_da_faixa,
};
use tokio::io::AsyncReadExt;

use super::comum::{Cenario, Res, falha};

fn caminho(base: &str, rel: &str) -> String {
    format!("{base}/{rel}")
}

fn sem_temporarios(dir: &Path) -> Result<bool, std::io::Error> {
    for e in std::fs::read_dir(dir)? {
        if e?.file_name().to_string_lossy().starts_with(".orq-tmp-") {
            return Ok(false);
        }
    }
    Ok(true)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_18_listar_ler_tetos_binario_fifo_e_caminhos_sensiveis() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    let emp = pool.emprestar(&c.rota("srv_sftp1801")).await?;
    let raiz = c.home()?;
    let dados = caminho(&raiz, "dados");
    std::fs::create_dir(&dados)?;
    for i in 0..7 {
        std::fs::write(
            caminho(&dados, &format!("a{i}.txt")),
            format!("arquivo {i}\n"),
        )?;
    }
    let sftp = ClienteSftp::abrir(emp, vec![raiz.clone()]).await?;

    let p1 = sftp.listar(&dados, 0, 3).await?;
    assert_eq!(
        p1.itens.iter().map(|i| i.nome.as_str()).collect::<Vec<_>>(),
        ["a0.txt", "a1.txt", "a2.txt"]
    );
    assert_eq!(p1.proximo_cursor, Some(3));
    assert!(p1.itens.iter().all(|i| i.tipo == TipoEntrada::Arquivo));
    let p3 = sftp.listar(&dados, 6, 3).await?;
    assert_eq!((p3.itens.len(), p3.proximo_cursor), (1, None));

    // `<= 2 MiB` passa; `3 MiB` → 413; binário → 415.
    let dois = "x".repeat(2 * 1024 * 1024 - 1) + "\n";
    std::fs::write(caminho(&raiz, "dois.txt"), &dois)?;
    let lido = sftp.ler(&caminho(&raiz, "dois.txt"), &[]).await?;
    assert_eq!(lido.tamanho, 2 * 1024 * 1024);
    std::fs::write(caminho(&raiz, "tres.txt"), "y".repeat(3 * 1024 * 1024))?;
    let e = falha(sftp.ler(&caminho(&raiz, "tres.txt"), &[]).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (413, "servidor.sftp_muito_grande")
    );
    std::fs::write(caminho(&raiz, "bin.dat"), [0x7f, b'E', b'L', b'F', 0, 1, 2])?;
    let e = falha(sftp.ler(&caminho(&raiz, "bin.dat"), &[]).await)?;
    assert_eq!((e.status(), e.codigo()), (415, "servidor.sftp_binario"));
    let segredo = sftp
        .ler(&caminho(&dados, "a1.txt"), &[("X", "arquivo 1")])
        .await?;
    assert!(!segredo.conteudo.texto.contains("arquivo 1") && segredo.conteudo.mascarado);

    // FIFO: recusado pelo `lstat` e, com o `lstat` mentindo, pelo `SSH_FXP_FSTAT` do handle.
    let fifo = caminho(&raiz, "fila");
    let st = std::process::Command::new("mkfifo").arg(&fifo).status()?;
    assert!(st.success());
    let e = falha(sftp.ler(&fifo, &[]).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (403, "servidor.sftp_tipo_invalido")
    );
    c.mock
        .estado
        .sftp_mentir_lstat
        .lock()
        .map_err(|_| "envenenado")?
        .insert(fifo.clone().into());
    let e = falha(sftp.ler(&fifo, &[]).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (403, "servidor.sftp_tipo_invalido")
    );
    let e = falha(sftp.baixar(&fifo, &mut tokio::io::sink()).await)?;
    assert_eq!(e.status(), 403);

    // Symlink para fora (ou para `/dev`) escapa → 403; symlink para dentro funciona.
    std::os::unix::fs::symlink("/etc/hostname", caminho(&raiz, "fuga"))?;
    std::os::unix::fs::symlink("/dev/zero", caminho(&raiz, "zero"))?;
    std::os::unix::fs::symlink(caminho(&dados, "a0.txt"), caminho(&raiz, "dentro"))?;
    for link in ["fuga", "zero"] {
        let e = falha(sftp.ler(&caminho(&raiz, link), &[]).await)?;
        assert_eq!(
            (e.status(), e.codigo()),
            (403, "servidor.sftp_symlink_escape"),
            "{link}"
        );
    }
    assert_eq!(
        sftp.ler(&caminho(&raiz, "dentro"), &[])
            .await?
            .conteudo
            .texto,
        "arquivo 0\n"
    );

    // Fora das pastas, sensíveis e travessia.
    for proibido in [
        "/etc/hostname",
        "/etc/passwd",
        caminho(&raiz, ".ssh/id_ed25519").as_str(),
    ] {
        let e = falha(sftp.ler(proibido, &[]).await)?;
        assert_eq!(e.status(), 403, "{proibido}");
    }
    let livre =
        ClienteSftp::abrir(pool.emprestar(&c.rota("srv_sftp1801")).await?, Vec::new()).await?;
    for sensivel in [
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/sudoers",
        "/etc/shadow",
        "/proc/1/root",
        "/proc/self/environ",
        "/home/alguem/.aws/credentials",
        "/root/.ssh/authorized_keys",
    ] {
        let e = falha(livre.ler(sensivel, &[]).await)?;
        assert_eq!(
            (e.status(), e.codigo()),
            (403, "servidor.sftp_caminho_proibido"),
            "{sensivel}"
        );
    }
    for travessia in [
        "../../etc/passwd",
        "/srv/../etc/passwd",
        "relativo.txt",
        "/a\0b",
    ] {
        let e = falha(livre.ler(travessia, &[]).await)?;
        assert_eq!(e.status(), 400, "{travessia:?}");
    }
    livre.fechar(std::time::Duration::from_secs(1)).await;

    // `baixar` em streaming e o teto de `100 MiB` decidido pelo tamanho do handle.
    let oito = caminho(&raiz, "oito.bin");
    std::fs::write(&oito, vec![b'z'; 8 * 1024 * 1024])?;
    assert_eq!(
        sftp.baixar(&oito, &mut tokio::io::sink()).await?,
        8 * 1024 * 1024
    );
    let grande = std::fs::File::create(caminho(&raiz, "grande.bin"))?;
    grande.set_len(100 * 1024 * 1024 + 1)?;
    let e = falha(
        sftp.baixar(&caminho(&raiz, "grande.bin"), &mut tokio::io::sink())
            .await,
    )?;
    assert_eq!(e.status(), 413);
    sftp.fechar(std::time::Duration::from_secs(1)).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_18_enviar_excl_rename_posix_rename_corrida_e_tetos() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    let emp = pool.emprestar(&c.rota("srv_sftp1802")).await?;
    let raiz = c.home()?;
    let dir = Path::new(&raiz);
    let mut sftp = ClienteSftp::abrir(emp, vec![raiz.clone()]).await?;

    let alvo = caminho(&raiz, "novo.txt");
    assert_eq!(sftp.escrever(&alvo, "primeiro\n", false).await?, 9);
    assert_eq!(std::fs::read_to_string(&alvo)?, "primeiro\n");
    assert_eq!(
        std::fs::metadata(&alvo)?.permissions().mode() & 0o777,
        0o600
    );
    let temporarios = c
        .mock
        .estado
        .sftp_temporarios
        .lock()
        .map(|t| t.clone())
        .unwrap_or_default();
    let nome = temporarios
        .first()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or("sem temporário")?;
    assert_eq!(nome.len(), ".orq-tmp-".len() + 32, "{nome}");
    assert!(nome[9..].bytes().all(|b| b.is_ascii_hexdigit()));

    let e = falha(sftp.escrever(&alvo, "segundo\n", false).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (409, "servidor.arquivo_ja_existe")
    );
    sftp.escrever(&alvo, "terceiro\n", true).await?;
    assert_eq!(std::fs::read_to_string(&alvo)?, "terceiro\n");
    assert!(sem_temporarios(dir)?);

    // Corrida: o alvo aparece depois da checagem → `SSH_FXP_RENAME` falha → 409, nada perdido.
    let corrida = caminho(&raiz, "corrida.txt");
    *c.mock
        .estado
        .sftp_criar_no_tmp
        .lock()
        .map_err(|_| "envenenado")? = Some(corrida.clone().into());
    let e = falha(sftp.escrever(&corrida, "meu\n", false).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (409, "servidor.arquivo_ja_existe")
    );
    assert_eq!(std::fs::read_to_string(&corrida)?, "de outra pessoa\n");
    *c.mock
        .estado
        .sftp_criar_no_tmp
        .lock()
        .map_err(|_| "envenenado")? = None;
    assert!(sem_temporarios(dir)?);

    // Symlink pré-plantado no nome do temporário: `SSH_FXF_EXCL` recusa e a vítima fica intacta.
    let vitima = caminho(&raiz, "vitima.txt");
    std::fs::write(&vitima, "original\n")?;
    *c.mock
        .estado
        .sftp_plantar_symlink
        .lock()
        .map_err(|_| "envenenado")? = Some(vitima.clone().into());
    let e = falha(
        sftp.escrever(&caminho(&raiz, "outro.txt"), "ataque\n", false)
            .await,
    )?;
    assert_eq!(e.status(), 409, "{e}");
    assert_eq!(std::fs::read_to_string(&vitima)?, "original\n");
    *c.mock
        .estado
        .sftp_plantar_symlink
        .lock()
        .map_err(|_| "envenenado")? = None;
    assert!(sem_temporarios(dir)?);

    // Alvo que é symlink, caminho sensível sem/com Nível 3 e `M-73` no caminho.
    std::os::unix::fs::symlink(&vitima, caminho(&raiz, "link-alvo"))?;
    let e = falha(sftp.escrever(&caminho(&raiz, "link-alvo"), "x", true).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (403, "servidor.sftp_symlink_proibido")
    );
    std::fs::create_dir(caminho(&raiz, ".ssh"))?;
    let chaves = caminho(&raiz, ".ssh/authorized_keys");
    let e = falha(
        sftp.escrever(&chaves, "ssh-ed25519 AAAA teste\n", false)
            .await,
    )?;
    assert_eq!(e.status(), 403);
    sftp.autorizacao_nivel3_ssh_config = true;
    sftp.escrever(&chaves, "ssh-ed25519 AAAA teste\n", false)
        .await?;
    sftp.autorizacao_nivel3_ssh_config = false;
    let e = falha(
        sftp.escrever(&caminho(&raiz, "a\u{202E}b.txt"), "x", false)
            .await,
    )?;
    assert_eq!(e.status(), 400);

    // Tetos: `escrever` 2 MiB; `enviar` 50 MiB (o byte a mais aborta e apaga o temporário).
    let e = falha(
        sftp.escrever(
            &caminho(&raiz, "muito.txt"),
            &"m".repeat(2 * 1024 * 1024 + 1),
            false,
        )
        .await,
    )?;
    assert_eq!(e.status(), 413);
    let mut grande = tokio::io::repeat(b'g').take(50 * 1024 * 1024 + 1);
    let e = falha(
        sftp.enviar(&caminho(&raiz, "grande.bin"), &mut grande, false)
            .await,
    )?;
    assert_eq!(
        (e.status(), e.codigo()),
        (413, "servidor.sftp_muito_grande")
    );
    assert!(!dir.join("grande.bin").exists());
    assert!(sem_temporarios(dir)?);
    let mut oito = tokio::io::repeat(b'o').take(8 * 1024 * 1024);
    assert_eq!(
        sftp.enviar(&caminho(&raiz, "oito.bin"), &mut oito, false)
            .await?,
        8 * 1024 * 1024
    );
    assert_eq!(
        std::fs::metadata(dir.join("oito.bin"))?.len(),
        8 * 1024 * 1024
    );
    sftp.fechar(std::time::Duration::from_secs(1)).await;

    // Servidor sem `posix-rename@openssh.com`: sobrescrita → 501, alvo intacto, sem temporário.
    c.mock
        .estado
        .sftp_posix_rename
        .store(false, Ordering::SeqCst);
    let sem_ext = ClienteSftp::abrir(
        pool.emprestar(&c.rota("srv_sftp1802")).await?,
        vec![raiz.clone()],
    )
    .await?;
    let e = falha(sem_ext.escrever(&alvo, "quarto\n", true).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (501, "servidor.sftp_extensao_ausente")
    );
    assert_eq!(std::fs::read_to_string(&alvo)?, "terceiro\n");
    assert!(sem_temporarios(dir)?);
    // Sem sobrescrever, o `SSH_FXP_RENAME` comum segue funcionando.
    sem_ext
        .escrever(&caminho(&raiz, "comum.txt"), "ok\n", false)
        .await?;
    Ok(())
}

/// R2 (`A8`/`A9`): sobrescrever mantém o modo do alvo (sem `setuid`); `listar` para no teto.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_sobrescrever_mantem_modo_e_listar_respeita_teto() -> Res {
    let c = Cenario::novo().await?;
    c.mock
        .estado
        .sftp_posix_rename
        .store(true, Ordering::SeqCst);
    let pool = c.pool(LimitesPool::default());
    let raiz = c.home()?;
    let mut sftp = ClienteSftp::abrir(
        pool.emprestar(&c.rota("srv_sftp2r01")).await?,
        vec![raiz.clone()],
    )
    .await?;

    let script = caminho(&raiz, "roda.sh");
    std::fs::write(&script, "echo velho\n")?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o4755))?;
    let setstats = c.mock.estado.sftp_setstats.load(Ordering::SeqCst);
    let fsetstats = c.mock.estado.sftp_fsetstats.load(Ordering::SeqCst);
    assert_eq!(sftp.escrever(&script, "echo novo\n", true).await?, 10);
    // R3 `N3`: o modo vai pelo handle aberto (`FSETSTAT`), nunca por caminho (`SETSTAT`).
    assert_eq!(c.mock.estado.sftp_setstats.load(Ordering::SeqCst), setstats);
    assert!(c.mock.estado.sftp_fsetstats.load(Ordering::SeqCst) > fsetstats);
    assert_eq!(std::fs::read_to_string(&script)?, "echo novo\n");
    assert_eq!(
        std::fs::metadata(&script)?.permissions().mode() & 0o7777,
        0o755,
        "mantém +x e descarta setuid"
    );

    let pasta = Path::new(&raiz).join("muitos");
    std::fs::create_dir(&pasta)?;
    for i in 0..9 {
        std::fs::write(pasta.join(format!("a{i}")), "x")?;
    }
    let pasta = pasta.to_string_lossy().into_owned();
    assert_eq!(sftp.listar(&pasta, 0, 500).await?.itens.len(), 9);
    sftp.teto_listar = 5;
    let e = falha(sftp.listar(&pasta, 0, 3).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (413, "servidor.diretorio_grande_demais")
    );
    assert!(sftp.emprestimo().conexao_id > 0);
    Ok(())
}

/// R3 `N4`: o canal auxiliar do `listar` ocupa uma vaga do teto de canais da conexão.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_n4_listar_respeita_o_teto_de_canais_da_conexao() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool {
        canais_por_conexao: 2,
        ..Default::default()
    });
    let raiz = c.home()?;
    let rota = c.rota("srv_sftp3n04");
    let sftp = ClienteSftp::abrir(pool.emprestar(&rota).await?, vec![raiz.clone()]).await?;
    let outro = pool.emprestar(&rota).await?;
    assert_eq!(
        outro.conexao_id,
        sftp.emprestimo().conexao_id,
        "mesma conexão"
    );
    let e = falha(sftp.listar(&raiz, 0, 10).await)?;
    assert_eq!((e.status(), e.codigo()), (429, "servidor.limite_canais"));
    drop(outro);
    assert!(sftp.listar(&raiz, 0, 10).await.is_ok());
    Ok(())
}

/// Byte esperado na posição `i` do arquivo de prova (padrão que não se repete a cada bloco).
fn byte_de_prova(i: u64) -> u8 {
    u8::try_from((i ^ (i >> 16)) % 251).unwrap_or(0)
}

#[test]
fn vis_faixa_remota_corta_no_teto_por_pedido() {
    // Pedido aberto (`bytes=0-`) num arquivo de 2 GiB: serve só os primeiros 8 MiB.
    assert_eq!(
        limitar_fim_da_faixa(0, MAX_ARQUIVO_FAIXA_BYTES - 1),
        MAX_FAIXA_BYTES - 1
    );
    // Faixa curta fica como veio; a do meio do arquivo é cortada a partir do início dela.
    assert_eq!(limitar_fim_da_faixa(100, 199), 199);
    let meio = 1024 * 1024 * 1024;
    assert_eq!(
        limitar_fim_da_faixa(meio, u64::MAX),
        meio + MAX_FAIXA_BYTES - 1
    );
    assert_eq!(limitar_fim_da_faixa(u64::MAX - 3, u64::MAX), u64::MAX);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vis_faixa_remota_le_o_meio_sem_o_comeco_e_respeita_os_tetos() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    let emp = pool.emprestar(&c.rota("srv_sftpfaixa1")).await?;
    let raiz = c.home()?;
    let sftp = ClienteSftp::abrir(emp, vec![raiz.clone()]).await?;

    // 20 MiB com padrão conhecido: dá para conferir qualquer faixa byte a byte.
    let total: u64 = 20 * 1024 * 1024;
    let video = caminho(&raiz, "video.mp4");
    let bytes: Vec<u8> = (0..total).map(byte_de_prova).collect();
    std::fs::write(&video, &bytes)?;

    // Abrir lê só o começo (assinatura do tipo), nunca o arquivo.
    c.mock
        .estado
        .sftp_leituras
        .lock()
        .map_err(|_| "trava")?
        .clear();
    let aberto = sftp.abrir_para_faixa(&video).await?;
    assert_eq!(aberto.tamanho, total);
    assert!(aberto.modificado_em.is_some(), "fstat informa a data");
    assert_eq!(aberto.prefixo.len(), PREFIXO_TIPO_BYTES);
    assert_eq!(aberto.prefixo[..], bytes[..PREFIXO_TIPO_BYTES]);

    // Faixa do meio: 300 KiB a partir de 15 MiB. Nenhuma leitura entre o prefixo e o início.
    let inicio: u64 = 15 * 1024 * 1024 + 7;
    let tamanho: u64 = 300 * 1024;
    let mut saida = Vec::new();
    let n = aberto
        .copiar(inicio, tamanho, MAX_FAIXA_BYTES, &mut saida)
        .await?;
    assert_eq!(n, tamanho);
    let (a, b) = (usize::try_from(inicio)?, usize::try_from(inicio + tamanho)?);
    assert_eq!(saida[..], bytes[a..b]);
    let leituras = c
        .mock
        .estado
        .sftp_leituras
        .lock()
        .map_err(|_| "trava")?
        .clone();
    assert!(
        leituras
            .iter()
            .all(|(desl, _)| *desl < 64 * 1024 || *desl >= inicio),
        "o meio do arquivo não pode custar o começo: {leituras:?}"
    );
    let lido_no_remoto: u64 = leituras
        .iter()
        .filter(|(desl, _)| *desl >= inicio)
        .map(|(_, t)| u64::from(*t))
        .sum();
    assert!(
        lido_no_remoto <= tamanho + 512 * 1024,
        "leu {lido_no_remoto} bytes do remoto para servir {tamanho}"
    );

    // Teto por pedido: quem pede o arquivo inteiro leva no máximo o teto, nunca mais.
    let aberto = sftp.abrir_para_faixa(&video).await?;
    let mut saida = Vec::new();
    let n = aberto.copiar(0, total, MAX_FAIXA_BYTES, &mut saida).await?;
    assert_eq!(n, MAX_FAIXA_BYTES);
    assert_eq!(u64::try_from(saida.len())?, MAX_FAIXA_BYTES);
    assert_eq!(saida[..], bytes[..saida.len()]);

    // Faixa que passa do fim termina no fim; início além do fim não devolve nada.
    let aberto = sftp.abrir_para_faixa(&video).await?;
    let mut saida = Vec::new();
    let n = aberto
        .copiar(total - 10, 4096, MAX_FAIXA_BYTES, &mut saida)
        .await?;
    assert_eq!(n, 10);
    assert_eq!(saida[..], bytes[bytes.len() - 10..]);
    let aberto = sftp.abrir_para_faixa(&video).await?;
    assert_eq!(
        aberto
            .copiar(total + 5, 10, MAX_FAIXA_BYTES, &mut tokio::io::sink())
            .await?,
        0
    );

    // Arquivo curto e vazio: o prefixo é o que existe.
    let curto = caminho(&raiz, "curto.txt");
    std::fs::write(&curto, b"abc")?;
    let aberto = sftp.abrir_para_faixa(&curto).await?;
    assert_eq!(
        (aberto.tamanho, aberto.prefixo.as_slice()),
        (3, &b"abc"[..])
    );
    aberto.fechar().await;
    let vazio = caminho(&raiz, "vazio.bin");
    std::fs::write(&vazio, b"")?;
    let aberto = sftp.abrir_para_faixa(&vazio).await?;
    assert_eq!((aberto.tamanho, aberto.prefixo.len()), (0, 0));
    aberto.fechar().await;

    // As conferências do download inteiro valem aqui: fora da régua, pasta, fuga por symlink.
    std::fs::create_dir(caminho(&raiz, "pasta-faixa"))?;
    let e = falha(sftp.abrir_para_faixa(&caminho(&raiz, "pasta-faixa")).await)?;
    assert_eq!(e.status(), 403);
    std::os::unix::fs::symlink("/etc/hostname", caminho(&raiz, "fuga-faixa"))?;
    let e = falha(sftp.abrir_para_faixa(&caminho(&raiz, "fuga-faixa")).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (403, "servidor.sftp_symlink_escape")
    );
    let e = falha(sftp.abrir_para_faixa("/etc/hostname").await)?;
    assert!(matches!(e.status(), 403 | 404), "{}", e.status());

    // Teto do arquivo por faixa: 2 GiB passa (arquivo esparso), um byte a mais é 413.
    let no_teto = std::fs::File::create(caminho(&raiz, "no-teto.bin"))?;
    no_teto.set_len(MAX_ARQUIVO_FAIXA_BYTES)?;
    let aberto = sftp
        .abrir_para_faixa(&caminho(&raiz, "no-teto.bin"))
        .await?;
    let mut saida = Vec::new();
    let n = aberto
        .copiar(
            MAX_ARQUIVO_FAIXA_BYTES - 4096,
            u64::MAX,
            MAX_FAIXA_BYTES,
            &mut saida,
        )
        .await?;
    assert_eq!((n, saida.len()), (4096, 4096));
    let acima = std::fs::File::create(caminho(&raiz, "acima.bin"))?;
    acima.set_len(MAX_ARQUIVO_FAIXA_BYTES + 1)?;
    let e = falha(sftp.abrir_para_faixa(&caminho(&raiz, "acima.bin")).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (413, "servidor.sftp_muito_grande")
    );

    sftp.fechar(std::time::Duration::from_secs(1)).await;
    Ok(())
}
