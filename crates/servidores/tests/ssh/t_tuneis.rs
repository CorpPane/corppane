//! Túneis locais (`TC13-20`): `uds` `0600` com `SO_PEERCRED` em `base`, `tcp_loopback` só em
//! `sozinho`, anti-pivô `host:porta`, TTL, fechamento e teto de `32` fluxos.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::{Duration, Instant};

use nucleo_servidores::dominio::modelo::{EstadoTunel, ModoInstalacao};
use nucleo_servidores::pool::LimitesPool;
use nucleo_servidores::tuneis::{
    BindTunel, MAX_CONEXOES_POR_TUNEL, PedidoTunel, abrir_diretorio_privado, abrir_tunel,
    entregar_soquete_ao_dono,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::comum::{Cenario, R, Res, falha, falha_recusa};
use super::mock::eco;

fn pedido(id: &str, modo: ModoInstalacao, bind: BindTunel, porta_eco: u16) -> PedidoTunel {
    PedidoTunel {
        tunel_id: id.to_owned(),
        modo,
        bind,
        host_remoto: "127.0.0.1".to_owned(),
        porta_remota: porta_eco,
        allowlist: vec![format!("127.0.0.1:{porta_eco}")],
        ttl_s: 600,
        eh_agente: true,
        ociosidade_fluxo: Duration::from_secs(120),
    }
}

async fn eco_ok<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, texto: &[u8]) -> R<bool> {
    s.write_all(texto).await?;
    let mut buf = vec![0u8; texto.len()];
    match tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut buf)).await {
        Ok(Ok(_)) => Ok(buf == texto),
        _ => Ok(false),
    }
}

/// `true` se o outro lado fechou (EOF ou erro) em até `prazo`.
async fn fechado<S: AsyncRead + Unpin>(s: &mut S, prazo: Duration) -> bool {
    let mut b = [0u8; 1];
    matches!(
        tokio::time::timeout(prazo, s.read(&mut b)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_20_uds_peercred_tcp_so_em_sozinho_antipivo_ttl_fechamento_e_teto() -> Res {
    let c = Cenario::novo().await?;
    let (porta_eco, _eco) = eco().await?;
    let pool = c.pool(LimitesPool::default());
    let rota = c.rota("srv_tun2001");
    let privado = tempfile::tempdir()?;
    std::fs::set_permissions(privado.path(), std::fs::Permissions::from_mode(0o700))?;
    let uid = std::fs::metadata(privado.path())?.uid();

    // (a) `base`: `uds` `0600` no diretório do dono; só o UID do dono entra.
    let uds = BindTunel::Uds {
        diretorio_privado: privado.path().to_path_buf(),
        uid_dono: uid,
    };
    let tunel = abrir_tunel(
        pool.emprestar(&rota).await?,
        pedido(
            "tnl_teste2001a",
            ModoInstalacao::Base,
            uds.clone(),
            porta_eco,
        ),
    )
    .await?;
    let sock = tunel.caminho_soquete.clone().ok_or("sem soquete")?;
    assert_eq!(
        std::fs::metadata(&sock)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&sock)?.uid(),
        uid,
        "`.sock` do `uid_dono`"
    );
    let mut s = tokio::net::UnixStream::connect(&sock).await?;
    assert!(eco_ok(&mut s, b"pelo-uds").await?);
    let pedidos = c
        .mock
        .estado
        .tcpip
        .lock()
        .map(|t| t.clone())
        .unwrap_or_default();
    assert_eq!(
        pedidos.last(),
        Some(&("127.0.0.1".to_owned(), u32::from(porta_eco)))
    );
    // (d) fechar: ouvinte, fluxos e `.sock` em `<= 2 s`.
    let t0 = Instant::now();
    assert_eq!(tunel.fechar().await, EstadoTunel::Encerrado);
    assert!(t0.elapsed() <= Duration::from_secs(2));
    assert!(!sock.exists(), "unlink do .sock");
    assert!(fechado(&mut s, Duration::from_secs(2)).await);

    // O diretório privado precisa ser do `uid_dono` (o `SO_PEERCRED` confere o mesmo UID em
    // cada `accept`; um segundo UID real não existe neste harness sem root).
    let e = falha(
        abrir_tunel(
            pool.emprestar(&rota).await?,
            pedido(
                "tnl_teste2001b",
                ModoInstalacao::Base,
                BindTunel::Uds {
                    diretorio_privado: privado.path().to_path_buf(),
                    uid_dono: uid.wrapping_add(1),
                },
                porta_eco,
            ),
        )
        .await,
    )?;
    assert_eq!(
        (e.status(), e.codigo()),
        (403, "servidor.tunel_diretorio_invalido")
    );

    // Diretório que não é `0700` do dono → 403; `tcp_loopback` em `base` → 403.
    let aberto = tempfile::tempdir()?;
    std::fs::set_permissions(aberto.path(), std::fs::Permissions::from_mode(0o755))?;
    let e = falha(
        abrir_tunel(
            pool.emprestar(&rota).await?,
            pedido(
                "tnl_teste2001c",
                ModoInstalacao::Base,
                BindTunel::Uds {
                    diretorio_privado: aberto.path().to_path_buf(),
                    uid_dono: uid,
                },
                porta_eco,
            ),
        )
        .await,
    )?;
    assert_eq!(
        (e.status(), e.codigo()),
        (403, "servidor.tunel_diretorio_invalido")
    );
    let e = falha(
        abrir_tunel(
            pool.emprestar(&rota).await?,
            pedido(
                "tnl_teste2001d",
                ModoInstalacao::Base,
                BindTunel::TcpLoopback { porta: 0 },
                porta_eco,
            ),
        )
        .await,
    )?;
    assert_eq!(
        (e.status(), e.codigo()),
        (403, "servidor.tunel_tcp_proibido_multiusuario")
    );

    // (b) `sozinho`: `127.0.0.1:0`; agente não escolhe porta fixa.
    let e = falha(
        abrir_tunel(
            pool.emprestar(&rota).await?,
            pedido(
                "tnl_teste2001e",
                ModoInstalacao::Sozinho,
                BindTunel::TcpLoopback { porta: 45_123 },
                porta_eco,
            ),
        )
        .await,
    )?;
    assert_eq!(e.status(), 400);

    // (c) anti-pivô: nome, metadados, ULA de IMDS, porta fora da lista, IPv4 não canônico.
    for (host, porta) in [
        ("localhost", porta_eco),
        ("169.254.169.254", 80),
        ("fd00:ec2::254", 80),
        ("127.0.0.1", porta_eco.wrapping_add(1).max(1)),
        ("127.1", porta_eco),
        ("0.0.0.0", porta_eco),
    ] {
        let mut p = pedido(
            "tnl_teste2001f",
            ModoInstalacao::Sozinho,
            BindTunel::TcpLoopback { porta: 0 },
            porta_eco,
        );
        p.host_remoto = host.to_owned();
        p.porta_remota = porta;
        let e = falha(abrir_tunel(pool.emprestar(&rota).await?, p).await)?;
        assert_eq!(
            (e.status(), e.codigo()),
            (403, "servidor.tunel_destino_proibido"),
            "{host}:{porta}"
        );
    }
    // (e) TTL fora de `60..=3600` → 400.
    for ttl in [59, 3601] {
        let mut p = pedido(
            "tnl_teste2001g",
            ModoInstalacao::Sozinho,
            BindTunel::TcpLoopback { porta: 0 },
            porta_eco,
        );
        p.ttl_s = ttl;
        let e = falha(abrir_tunel(pool.emprestar(&rota).await?, p).await)?;
        assert_eq!(e.status(), 400, "ttl {ttl}");
    }

    // Teto de `32` fluxos por túnel e ociosidade por fluxo.
    let mut p = pedido(
        "tnl_teste2001h",
        ModoInstalacao::Sozinho,
        BindTunel::TcpLoopback { porta: 0 },
        porta_eco,
    );
    p.ociosidade_fluxo = Duration::from_secs(30);
    let tunel = abrir_tunel(pool.emprestar(&rota).await?, p).await?;
    let porta = tunel.porta_local.ok_or("sem porta")?;
    assert_eq!(tunel.endereco_local, format!("127.0.0.1:{porta}"));
    let mut fluxos = Vec::new();
    for i in 0..MAX_CONEXOES_POR_TUNEL {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", porta)).await?;
        assert!(
            eco_ok(&mut s, format!("f{i}").as_bytes()).await?,
            "fluxo {i}"
        );
        fluxos.push(s);
    }
    let mut excedente = tokio::net::TcpStream::connect(("127.0.0.1", porta)).await?;
    let _ = excedente.write_all(b"33").await;
    assert!(
        fechado(&mut excedente, Duration::from_secs(3)).await,
        "33º fluxo recusado"
    );
    drop(fluxos);
    tunel.fechar().await;

    let mut p = pedido(
        "tnl_teste2001i",
        ModoInstalacao::Sozinho,
        BindTunel::TcpLoopback { porta: 0 },
        porta_eco,
    );
    p.ociosidade_fluxo = Duration::from_millis(300);
    let tunel = abrir_tunel(pool.emprestar(&rota).await?, p).await?;
    let mut s =
        tokio::net::TcpStream::connect(("127.0.0.1", tunel.porta_local.ok_or("sem porta")?))
            .await?;
    assert!(eco_ok(&mut s, b"vivo").await?);
    assert!(
        fechado(&mut s, Duration::from_secs(3)).await,
        "fluxo ocioso fecha"
    );
    tunel.fechar().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_20_ttl_minimo_expira_e_limpa_o_soquete() -> Res {
    let c = Cenario::novo().await?;
    let (porta_eco, _eco) = eco().await?;
    let pool = c.pool(LimitesPool::default());
    let privado = tempfile::tempdir()?;
    std::fs::set_permissions(privado.path(), std::fs::Permissions::from_mode(0o700))?;
    let uid = std::fs::metadata(privado.path())?.uid();
    let mut p = pedido(
        "tnl_teste2002a",
        ModoInstalacao::Base,
        BindTunel::Uds {
            diretorio_privado: privado.path().to_path_buf(),
            uid_dono: uid,
        },
        porta_eco,
    );
    p.ttl_s = 60;
    let mut tunel = abrir_tunel(pool.emprestar(&c.rota("srv_tun2002")).await?, p).await?;
    let sock = tunel.caminho_soquete.clone().ok_or("sem soquete")?;
    let t0 = Instant::now();
    assert_eq!(
        tunel.aguardar_fim(Duration::from_secs(63)).await,
        EstadoTunel::Expirado
    );
    assert!(
        t0.elapsed() <= Duration::from_secs(62),
        "{:?}",
        t0.elapsed()
    );
    assert!(!sock.exists());
    Ok(())
}

fn ctime(caminho: &std::path::Path) -> R<(i64, i64)> {
    let m = std::fs::metadata(caminho)?;
    Ok((m.ctime(), m.ctime_nsec()))
}

/// R3 `N1`: o `.sock` trocado por um link (ou por um arquivo) antes da etapa de dono não muda
/// o alvo: `fchownat` sem seguir link, conferência por `fstatat` sem seguir link, `unlinkat`
/// da entrada. Com `root` real e um segundo UID a negação completa fica para o `S2-WIRE`.
#[test]
fn r3_n1_soquete_trocado_por_link_nao_toca_o_alvo() -> Res {
    let privado = tempfile::tempdir()?;
    std::fs::set_permissions(privado.path(), std::fs::Permissions::from_mode(0o700))?;
    let uid = std::fs::metadata(privado.path())?.uid();
    let fora = tempfile::tempdir()?;
    let alvo = fora.path().join("alvo-sensivel");
    std::fs::write(&alvo, "intocado\n")?;
    std::fs::set_permissions(&alvo, std::fs::Permissions::from_mode(0o644))?;
    let modo_antes = std::fs::metadata(&alvo)?.permissions().mode();

    let dir = abrir_diretorio_privado(privado.path(), uid).map_err(|e| format!("{e:?}"))?;
    // (a) link no nome do `.sock`. Sem `root`, o `chown` para o mesmo UID não muda dono nem
    // modo, mas **muda o `ctime`** do inode que ele toca: se a etapa de dono seguir o link (sem
    // `SYMLINK_NOFOLLOW`), o `ctime` do alvo anda. A pausa separa os dois carimbos.
    std::os::unix::fs::symlink(&alvo, privado.path().join("tnl_n1link.sock"))?;
    let ctime_antes = ctime(&alvo)?;
    std::thread::sleep(Duration::from_millis(20));
    let e = falha_recusa(entregar_soquete_ao_dono(&dir, "tnl_n1link.sock", uid))?;
    assert_eq!(
        (e.status, e.mensagem.as_str()),
        (500, "servidor.tunel_permissao_falhou")
    );
    assert_eq!(ctime(&alvo)?, ctime_antes, "o alvo do link não foi tocado");
    assert_eq!(std::fs::metadata(&alvo)?.permissions().mode(), modo_antes);
    assert_eq!(std::fs::metadata(&alvo)?.uid(), uid);
    assert_eq!(std::fs::read_to_string(&alvo)?, "intocado\n");
    assert!(
        std::fs::symlink_metadata(privado.path().join("tnl_n1link.sock")).is_err(),
        "a entrada trocada sai (unlinkat remove o link, não o alvo)"
    );
    assert!(alvo.exists());

    // (b) arquivo comum no nome do `.sock`: não é soquete, sai, nada mais muda.
    let comum = privado.path().join("tnl_n1arq.sock");
    std::fs::write(&comum, "x")?;
    std::fs::set_permissions(&comum, std::fs::Permissions::from_mode(0o644))?;
    let e = falha_recusa(entregar_soquete_ao_dono(&dir, "tnl_n1arq.sock", uid))?;
    assert_eq!(e.status, 500);
    assert!(std::fs::symlink_metadata(&comum).is_err());

    // (c) o diretório privado não pode ser um link (`O_NOFOLLOW`), nem estar aberto a outros.
    let link_dir = fora.path().join("link-para-privado");
    std::os::unix::fs::symlink(privado.path(), &link_dir)?;
    let e = falha_recusa(abrir_diretorio_privado(&link_dir, uid))?;
    assert_eq!(
        (e.status, e.mensagem.as_str()),
        (403, "servidor.tunel_diretorio_invalido")
    );
    std::fs::set_permissions(fora.path(), std::fs::Permissions::from_mode(0o750))?;
    let e = falha_recusa(abrir_diretorio_privado(fora.path(), uid))?;
    assert_eq!(e.status, 403);
    Ok(())
}

/// R3 `N1`: um link já plantado no nome do `.sock` antes de abrir o túnel → `409`, alvo intocado.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_n1_link_plantado_antes_do_bind() -> Res {
    let c = Cenario::novo().await?;
    let (porta_eco, _eco) = eco().await?;
    let pool = c.pool(LimitesPool::default());
    let privado = tempfile::tempdir()?;
    std::fs::set_permissions(privado.path(), std::fs::Permissions::from_mode(0o700))?;
    let uid = std::fs::metadata(privado.path())?.uid();
    let fora = tempfile::tempdir()?;
    let alvo = fora.path().join("alvo");
    std::fs::write(&alvo, "intocado")?;
    std::fs::set_permissions(&alvo, std::fs::Permissions::from_mode(0o644))?;
    std::os::unix::fs::symlink(&alvo, privado.path().join("tnl_teste3n01.sock"))?;
    let ctime_antes = ctime(&alvo)?;
    let uid_antes = std::fs::metadata(&alvo)?.uid();
    std::thread::sleep(Duration::from_millis(20));
    let e = falha(
        abrir_tunel(
            pool.emprestar(&c.rota("srv_tun3n01")).await?,
            pedido(
                "tnl_teste3n01",
                ModoInstalacao::Base,
                BindTunel::Uds {
                    diretorio_privado: privado.path().to_path_buf(),
                    uid_dono: uid,
                },
                porta_eco,
            ),
        )
        .await,
    )?;
    assert_eq!(
        (e.status(), e.codigo()),
        (409, "servidor.porta_local_em_uso")
    );
    assert_eq!(
        std::fs::metadata(&alvo)?.permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(std::fs::read_to_string(&alvo)?, "intocado");
    assert_eq!(ctime(&alvo)?, ctime_antes, "o alvo do link não foi tocado");
    assert_eq!(std::fs::metadata(&alvo)?.uid(), uid_antes);
    Ok(())
}
