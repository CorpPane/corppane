//! Pool: troca de host key com teardown transitivo (`TC13-04`), bloqueio que não se contorna
//! (`TC13-05`), rotação e custódia da chave (`TC13-06`), túnel derrubado por revogação
//! (`TC13-10`), limites de conexão e backoff de reconexão (`C13-08`).

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use nucleo_servidores::cripto;
use nucleo_servidores::dominio::modelo::{EstadoServidor, EstadoTunel, ModoInstalacao};
use nucleo_servidores::execucao::{self, OpcoesExec};
use nucleo_servidores::pool::{EventoPool, LimitesPool};
use nucleo_servidores::terminal::TerminalSsh;
use nucleo_servidores::transporte::Rota;
use nucleo_servidores::tuneis::{BindTunel, PedidoTunel, abrir_tunel};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::comum::{Cenario, R, Res, atras_de, destino, falha, falha_recusa, outro_mock, pin_de};
use super::mock::eco;

fn pedido_tcp(id: &str, porta_eco: u16) -> PedidoTunel {
    PedidoTunel {
        tunel_id: id.to_owned(),
        modo: ModoInstalacao::Sozinho,
        bind: BindTunel::TcpLoopback { porta: 0 },
        host_remoto: "127.0.0.1".to_owned(),
        porta_remota: porta_eco,
        allowlist: vec![format!("127.0.0.1:{porta_eco}")],
        ttl_s: 600,
        eh_agente: true,
        ociosidade_fluxo: Duration::from_secs(120),
    }
}

async fn ida_e_volta(porta: u16, texto: &[u8]) -> R<Vec<u8>> {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", porta)).await?;
    s.write_all(texto).await?;
    let mut buf = vec![0u8; texto.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf)).await??;
    Ok(buf)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_04_e_05_host_key_do_bastion_muda_derruba_tudo_e_bloqueio_persiste() -> Res {
    let c = Cenario::novo().await?;
    let meio = outro_mock(&c).await?;
    let fim = outro_mock(&c).await?;
    let (porta_eco, _eco) = eco().await?;
    let pool = c.pool(LimitesPool {
        canais_por_conexao: 1,
        ..Default::default()
    });
    let mut eventos = pool.assinar();

    let bastion = c.destino("srv_bastion");
    let meio_d = atras_de(
        destino(
            "srv_meio",
            "127.0.0.1",
            meio.porta,
            Some(pin_de(&meio.host_key_publica()?)),
        ),
        "srv_bastion",
    );
    let fim_d = atras_de(
        destino(
            "srv_fim",
            "127.0.0.1",
            fim.porta,
            Some(pin_de(&fim.host_key_publica()?)),
        ),
        "srv_meio",
    );

    // Terminal no bastion, túnel no meio (1 salto) e exec longo no fim (2 saltos).
    let term = TerminalSsh::abrir(
        pool.emprestar(&Rota::direta(bastion.clone())).await?,
        "trm_teste0401",
        80,
        24,
        None,
        Duration::from_secs(600),
    )
    .await?;
    let mut tunel = abrir_tunel(
        pool.emprestar(&Rota {
            destino: meio_d.clone(),
            saltos: vec![bastion.clone()],
        })
        .await?,
        pedido_tcp("tnl_teste0401", porta_eco),
    )
    .await?;
    let porta_tunel = tunel.porta_local.ok_or("túnel tcp sem porta")?;
    assert_eq!(ida_e_volta(porta_tunel, b"antes").await?, b"antes");
    let emp_fim = pool
        .emprestar(&Rota {
            destino: fim_d.clone(),
            saltos: vec![meio_d.clone(), bastion.clone()],
        })
        .await?;
    let longo = tokio::spawn(async move {
        execucao::executar(&emp_fim, "sleep 8; echo nunca", &OpcoesExec::default()).await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(pool.conexoes_abertas(None).await, 3);

    // O bastion troca a host key; a próxima conexão a ele aborta antes do `ssh-userauth`.
    let auth_antes = c.mock.estado.tentativas_auth.load(Ordering::SeqCst);
    c.mock.trocar_host_key()?;
    let nova = c.mock.host_key_publica()?;
    let e = falha(pool.emprestar(&Rota::direta(bastion.clone())).await)?;
    let t0 = Instant::now();
    assert_eq!((e.status(), e.codigo()), (409, "servidor.chave_alterada"));
    let div = e.divergencia.as_ref().ok_or("sem divergência")?;
    assert_eq!(div.anterior, c.pin);
    assert_eq!(div.observada.impressao_sha256, pin_de(&nova).sha256);
    assert_eq!(
        c.mock.estado.tentativas_auth.load(Ordering::SeqCst),
        auth_antes
    );

    // Teardown transitivo em `<= 2 s`: terminal, túnel e exec dos dependentes caem.
    let r = tokio::time::timeout(Duration::from_secs(2), longo).await??;
    let e_longo = falha(r)?;
    assert_eq!(e_longo.codigo(), "servidor.conexao_derrubada");
    assert_eq!(
        tunel.aguardar_fim(Duration::from_secs(2)).await,
        EstadoTunel::Encerrado
    );
    let _ = term
        .esperar_novidade(u64::MAX, Duration::from_secs(2))
        .await;
    let fim_term = term.encerramento().ok_or("terminal não encerrou")?;
    assert_eq!(fim_term.motivo, "conexao_derrubada");
    assert_eq!(pool.conexoes_abertas(None).await, 0);
    assert!(
        t0.elapsed() <= Duration::from_secs(3),
        "teardown: {:?}",
        t0.elapsed()
    );
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", porta_tunel))
            .await
            .is_err()
    );

    let mut viu_chave = false;
    let mut viu_derrubada = false;
    while let Ok(ev) = eventos.try_recv() {
        match ev {
            EventoPool::ChaveAlterada {
                servidor_id,
                anterior_sha256,
                nova: obs,
                ..
            } => {
                assert_eq!(servidor_id, "srv_bastion");
                assert_eq!(anterior_sha256, c.pin.sha256);
                assert_eq!(obs.impressao_sha256, pin_de(&nova).sha256);
                viu_chave = true;
            }
            EventoPool::Derrubado { servidor_id, .. } if servidor_id == "srv_bastion" => {
                viu_derrubada = true;
            }
            _ => {}
        }
    }
    assert!(viu_chave && viu_derrubada);

    // `TC13-05`: o bloqueio não some sozinho (nem com outra rota pelo bastion) e não abre TCP.
    let conexoes = c.mock.estado.conexoes.load(Ordering::SeqCst);
    let e = falha(pool.emprestar(&Rota::direta(bastion.clone())).await)?;
    assert_eq!(e.codigo(), "servidor.chave_alterada");
    assert_eq!(c.mock.estado.conexoes.load(Ordering::SeqCst), conexoes);
    assert_eq!(
        pool.saude("srv_bastion").await.map(|(_, f)| f),
        Some(0),
        "chave alterada não vira contagem de falha de rede"
    );
    // Reconfirmação (feita pelo `servico` com admin + Nível 3): libera e pina a chave nova.
    pool.liberar_bloqueio("srv_bastion").await;
    let mut repinado = bastion;
    repinado.host_key = Some(pin_de(&nova));
    let emp = pool.emprestar(&Rota::direta(repinado)).await?;
    let r = execucao::executar(&emp, "echo de-volta", &OpcoesExec::default()).await?;
    assert_eq!(r.stdout.texto.trim(), "de-volta");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_06_rotacao_separa_o_pool_derrubada_rapida_e_custodia_so_no_cofre() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    let d = c.destino("srv_rot0601");
    let antiga = pool.emprestar(&Rota::direta(d.clone())).await?;
    let mut rotacionado = d.clone();
    rotacionado.chave_rotacionado_em = 1_700_000_000;
    let nova = pool.emprestar(&Rota::direta(rotacionado)).await?;
    assert_ne!(
        antiga.conexao_id, nova.conexao_id,
        "chave rotacionada nunca reaproveita"
    );
    drop(nova);
    let t0 = Instant::now();
    assert_eq!(pool.derrubar("srv_rot0601").await, 2);
    assert!(t0.elapsed() <= Duration::from_secs(2));
    assert!(antiga.foi_encerrada());

    // Chave ausente no Cofre: falha sem tocar disco.
    let mut sem_chave = d;
    sem_chave.chave_cofre_id = "chv_inexistente".to_owned();
    let e = falha(pool.emprestar(&Rota::direta(sem_chave)).await)?;
    assert_eq!(e.status(), 404);

    // Nenhum PEM privado em disco no `HOME` remoto nem no diretório de trabalho do teste.
    for entrada in std::fs::read_dir(c.home.path())? {
        let p = entrada?.path();
        if p.is_file() {
            let conteudo = std::fs::read(&p)?;
            assert!(
                !conteudo.windows(11).any(|w| w == b"PRIVATE KEY"),
                "{}",
                p.display()
            );
        }
    }

    // Importação: teto, lixo, passphrase, algoritmo.
    let e = falha_recusa(cripto::ler_chave_privada(&vec![b'a'; 17 * 1024], None))?;
    assert_eq!(e.status, 413);
    let e = falha_recusa(cripto::ler_chave_privada(b"nao e chave", None))?;
    assert_eq!(
        (e.status, e.mensagem.as_str()),
        (422, "servidor.chave_invalida")
    );
    let par = cripto::gerar_par_ed25519("importada")?;
    let lida = cripto::ler_chave_privada(par.privada_openssh.as_bytes(), None)?;
    assert_eq!(
        cripto::publica_de(&lida)?,
        par.publica_openssh
            .split(' ')
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    );
    assert!(par.publica_openssh.ends_with(" nucleo:importada"));

    let tmp = tempfile::tempdir()?;
    let gerar = |tipo: &str, nome: &str, senha: &str| -> R<Option<Vec<u8>>> {
        let caminho = tmp.path().join(nome);
        let st = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", tipo, "-N", senha, "-C", "teste", "-f"])
            .arg(&caminho)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match st {
            Ok(s) if s.success() => Ok(Some(std::fs::read(&caminho)?)),
            _ => Ok(None),
        }
    };
    if let Some(protegida) = gerar("ed25519", "ed", "senha-teste")? {
        let e = falha_recusa(cripto::ler_chave_privada(&protegida, None))?;
        assert_eq!(e.mensagem, "servidor.chave_protegida_sem_passphrase");
        let e = falha_recusa(cripto::ler_chave_privada(&protegida, Some(b"errada")))?;
        assert_eq!(e.mensagem, "servidor.passphrase_incorreta");
        cripto::ler_chave_privada(&protegida, Some(b"senha-teste"))?;
    } else {
        eprintln!("ssh-keygen ausente: passphrase não exercitada");
    }
    if let Some(ecdsa) = gerar("ecdsa", "ec", "")? {
        cripto::ler_chave_privada(&ecdsa, None)?;
    }
    if let Some(rsa) = gerar("rsa", "rsa", "")? {
        let e = falha_recusa(cripto::ler_chave_privada(&rsa, None))?;
        assert_eq!(e.status, 422, "RSA fora da tabela: {e}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_10_revogacao_fecha_tunel_e_canais_em_ate_2s() -> Res {
    let c = Cenario::novo().await?;
    let (porta_eco, _eco) = eco().await?;
    let pool = c.pool(LimitesPool::default());
    let d = c.destino("srv_rev1001");
    let mut tunel = abrir_tunel(
        pool.emprestar(&Rota::direta(d.clone())).await?,
        pedido_tcp("tnl_teste1001", porta_eco),
    )
    .await?;
    let porta = tunel.porta_local.ok_or("sem porta")?;
    assert_eq!(ida_e_volta(porta, b"oi").await?, b"oi");
    let t0 = Instant::now();
    pool.derrubar("srv_rev1001").await;
    assert_eq!(
        tunel.aguardar_fim(Duration::from_secs(2)).await,
        EstadoTunel::Encerrado
    );
    assert!(t0.elapsed() <= Duration::from_secs(2), "{:?}", t0.elapsed());
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", porta))
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c13_08_limites_de_conexao_e_backoff_de_reconexao() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool {
        canais_por_conexao: 1,
        conexoes_por_servidor: 1,
        espera_vaga: Duration::from_millis(300),
        ..Default::default()
    });
    let d = c.destino("srv_lim0801");
    let segurada = pool.emprestar(&Rota::direta(d.clone())).await?;
    let t0 = Instant::now();
    let e = falha(pool.emprestar(&Rota::direta(d.clone())).await)?;
    assert_eq!((e.status(), e.codigo()), (429, "servidor.limite_conexoes"));
    assert!(t0.elapsed() >= Duration::from_millis(250));
    drop(segurada);
    let de_novo = pool.emprestar(&Rota::direta(d)).await?;
    drop(de_novo);

    // Porta sem servidor: 502, degradado e backoff (503) na tentativa imediata.
    let livre = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let porta_morta = livre.local_addr()?.port();
    drop(livre);
    let mut eventos = pool.assinar();
    let morto = destino(
        "srv_morto0801",
        "127.0.0.1",
        porta_morta,
        Some(c.pin.clone()),
    );
    let e = falha(pool.emprestar(&Rota::direta(morto.clone())).await)?;
    assert_eq!(e.status(), 502, "{e}");
    let e = falha(pool.emprestar(&Rota::direta(morto)).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (503, "servidor.aguardando_reconexao")
    );
    assert_eq!(
        pool.saude("srv_morto0801").await,
        Some((EstadoServidor::Degradado, 1))
    );
    assert!(matches!(
        eventos.try_recv(),
        Ok(EventoPool::Estado {
            falhas_consecutivas: 1,
            ..
        })
    ));
    Ok(())
}

/// Encaminhador TCP que atrasa cada conexão (conexão "em voo" por `atraso`).
async fn encaminhador_lento(alvo: u16, atraso: Duration) -> R<(u16, tokio::task::JoinHandle<()>)> {
    let l = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let porta = l.local_addr()?.port();
    let h = tokio::spawn(async move {
        while let Ok((mut entrada, _)) = l.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(atraso).await;
                if let Ok(mut saida) = tokio::net::TcpStream::connect(("127.0.0.1", alvo)).await {
                    let _ = tokio::io::copy_bidirectional(&mut entrada, &mut saida).await;
                }
            });
        }
    });
    Ok((porta, h))
}

/// R2 `A1`: `emprestar` cancelado (cliente que cai, `timeout`) devolve a vaga de "conectando".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_a1_emprestar_cancelado_devolve_a_vaga() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    // Porta muda: aceita no `backlog` e nunca fala SSH.
    let muda = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let porta_muda = muda.local_addr()?.port();
    let rota_muda = Rota::direta(destino(
        "srv_vaga0101",
        "127.0.0.1",
        porta_muda,
        Some(c.pin.clone()),
    ));
    for i in 0..4 {
        let r = tokio::time::timeout(Duration::from_millis(200), pool.emprestar(&rota_muda)).await;
        assert!(r.is_err(), "tentativa {i} devia ser cancelada pelo timeout");
    }
    assert_eq!(pool.conectando("srv_vaga0101"), 0, "nenhuma vaga vazou");
    // A 5ª, no mesmo servidor e já respondendo, entra (antes: `429` para sempre).
    let t0 = Instant::now();
    let emp = pool.emprestar(&c.rota("srv_vaga0101")).await?;
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
    drop(emp);
    drop(muda);
    Ok(())
}

/// R2 `A3`: `auth_rejeitada` no salto bloqueia a rota inteira, sem voltar à rede nem ao Cofre.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_a3_falha_no_salto_segura_a_rota_sem_rede_nem_cofre() -> Res {
    let c = Cenario::novo().await?;
    // Bastion que não conhece a chave do cliente.
    let bastion = super::mock::MockSsh::subir(std::fs::canonicalize(c.home.path())?).await?;
    let bastion_d = destino(
        "srv_bast0301",
        "127.0.0.1",
        bastion.porta,
        Some(pin_de(&bastion.host_key_publica()?)),
    );
    let rota = Rota {
        destino: atras_de(c.destino("srv_fim0301"), "srv_bast0301"),
        saltos: vec![bastion_d],
    };
    let pool = c.pool(LimitesPool::default());
    let e = falha(pool.emprestar(&rota).await)?;
    assert_eq!(e.codigo(), "servidor.auth_rejeitada");
    assert_eq!(e.servidor_id.as_deref(), Some("srv_bast0301"));
    let tentativas = bastion.estado.tentativas_auth.load(Ordering::SeqCst);
    let aberturas = c.cofre.aberturas();
    let conexoes = bastion.estado.conexoes.load(Ordering::SeqCst);
    for _ in 0..3 {
        let e = falha(pool.emprestar(&rota).await)?;
        assert_eq!(
            (e.codigo(), e.servidor_id.as_deref()),
            ("servidor.auth_rejeitada", Some("srv_bast0301"))
        );
    }
    assert_eq!(
        bastion.estado.tentativas_auth.load(Ordering::SeqCst),
        tentativas
    );
    assert_eq!(bastion.estado.conexoes.load(Ordering::SeqCst), conexoes);
    assert_eq!(c.cofre.aberturas(), aberturas, "Cofre não reabre");
    assert_eq!(c.mock.estado.tentativas_auth.load(Ordering::SeqCst), 0);
    Ok(())
}

/// R2 `A4`: derrubar um salto enquanto a conexão está em voo → `409`, nada entra no pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_a4_conexao_em_voo_nao_sobrevive_a_derrubada_do_salto() -> Res {
    let c = Cenario::novo().await?;
    let bastion = outro_mock(&c).await?;
    let (porta_lenta, _enc) = encaminhador_lento(bastion.porta, Duration::from_millis(800)).await?;
    let bastion_d = destino(
        "srv_bast0401",
        "127.0.0.1",
        porta_lenta,
        Some(pin_de(&bastion.host_key_publica()?)),
    );
    let rota = Rota {
        destino: atras_de(c.destino("srv_fim0401"), "srv_bast0401"),
        saltos: vec![bastion_d],
    };
    let pool = c.pool(LimitesPool::default());
    let p = std::sync::Arc::clone(&pool);
    let r2 = rota.clone();
    let voo = tokio::spawn(async move { p.emprestar(&r2).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    pool.derrubar("srv_bast0401").await;
    let e = falha(voo.await?)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (409, "servidor.conexao_derrubada")
    );
    assert_eq!(pool.conexoes_abertas(None).await, 0);
    assert_eq!(pool.conectando("srv_fim0401"), 0);
    // A geração estabiliza: a próxima conexão entra normalmente.
    let emp = pool.emprestar(&rota).await?;
    assert_eq!(pool.conexoes_abertas(Some("srv_fim0401")).await, 1);
    drop(emp);
    Ok(())
}
