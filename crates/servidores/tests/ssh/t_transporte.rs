//! Transporte: ciclo completo (`TC13-01`), suíte fechada e Terrapin (`TC13-02`), pin antes de
//! operar (`TC13-03`), transportes fechados e `proxy_jump` (`TC13-07`), anti-SSRF e DNS na
//! reconexão (`TC13-08`) e `no_ponte` fail-closed (`TC13-26`).

use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use nucleo_servidores::cripto;
use nucleo_servidores::dominio::modelo::{EstadoServidor, ModoTransporte};
use nucleo_servidores::execucao::{self, OpcoesExec};
use nucleo_servidores::pool::LimitesPool;
use nucleo_servidores::sonda;
use nucleo_servidores::ssrf_ssh::{
    PoliticaDestino, ResolvedorDns, resolver_destino_direto, resolver_destino_salto,
};
use nucleo_servidores::transporte::{CloudflaredPinado, Conector, ErroSsh, Rota};
use tokio::task::JoinSet;

use super::comum::{Cenario, R, Res, atras_de, config_teste, destino, falha, falha_recusa};
use super::mock::{MockSsh, OfertaCrua, servidor_cru};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_01_ciclo_completo_sonda_exec_8_canais_e_ociosidade() -> Res {
    let c = Cenario::novo().await?;
    // `testar-chave`: só o aperto de mão, sem nenhum `ssh-userauth` no destino.
    let mut d = c.destino("srv_ciclo01");
    d.host_key = None;
    d.estado = EstadoServidor::AguardandoHostKey;
    let sonda_hk = c.conector.sondar_host_key(&Rota::direta(d.clone())).await?;
    assert_eq!(c.mock.estado.tentativas_auth.load(Ordering::SeqCst), 0);
    assert_eq!(c.cofre.aberturas(), 0, "nenhuma credencial sai na sonda");
    assert_eq!(sonda_hk.chave.impressao_sha256, c.pin.sha256);
    assert_eq!(sonda_hk.chave.algoritmo, "ssh-ed25519");

    // `confirmar-chave` com a impressão exata grava o pin de 50 caracteres.
    let pin = cripto::confirmar_impressao(&sonda_hk.chave, &c.pin.sha256, Some("ssh-ed25519"))?;
    assert_eq!(pin.sha256.len(), 50);
    d.host_key = Some(pin);
    d.estado = EstadoServidor::Online;
    let rota = Rota::direta(d);
    let pool = c.pool(LimitesPool {
        ociosidade: Duration::from_millis(500),
        varredura: Duration::from_millis(100),
        ..Default::default()
    });

    let conexoes_antes = c.mock.estado.conexoes.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let emp = pool.emprestar(&rota).await?;
    let r = execucao::executar(&emp, "echo ola", &OpcoesExec::default()).await?;
    let aperto_exec = t0.elapsed();
    eprintln!("TC13-01 aperto de mão + exec: {aperto_exec:?}");
    assert_eq!(r.stdout.texto.trim(), "ola");
    assert_eq!(r.codigo_saida, Some(0));
    assert!(
        aperto_exec < Duration::from_secs(5),
        "aperto+exec lento: {aperto_exec:?}"
    );
    assert_eq!(c.cofre.aberturas(), 1);

    let tel = sonda::sondar(&emp).await?;
    assert!(tel.sistema.is_some() && tel.cpus.is_some() && tel.memoria_total_kib.is_some());
    assert!(tel.disco_total_kib.is_some() && tel.uptime_s.is_some());
    let id = emp.conexao_id;
    drop(emp);

    // 8 canais simultâneos multiplexados na mesma conexão.
    let mut tarefas = JoinSet::new();
    for i in 0..8 {
        let (pool, rota) = (Arc::clone(&pool), rota.clone());
        tarefas.spawn(async move {
            let emp = pool.emprestar(&rota).await?;
            let r = execucao::executar(
                &emp,
                &format!("sleep 0.4; echo c{i}"),
                &OpcoesExec::default(),
            )
            .await?;
            Ok::<_, ErroSsh>((emp.conexao_id, r.stdout.texto))
        });
    }
    let mut vistos = Vec::new();
    while let Some(r) = tarefas.join_next().await {
        let (conexao, saida) = r??;
        assert_eq!(conexao, id, "todos os canais na mesma conexão");
        vistos.push(saida.trim().to_owned());
    }
    vistos.sort();
    assert_eq!(vistos.len(), 8);
    assert_eq!(
        c.mock.estado.conexoes.load(Ordering::SeqCst),
        conexoes_antes + 1
    );
    assert!(c.mock.estado.canais_simultaneos_max.load(Ordering::SeqCst) >= 8);
    assert_eq!(pool.conexoes_abertas(None).await, 1);

    // Ociosidade: a conexão fecha sozinha e o servidor vê a sessão cair.
    let fim = Instant::now() + Duration::from_secs(5);
    while pool.conexoes_abertas(None).await > 0 && Instant::now() < fim {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(pool.conexoes_abertas(None).await, 0);
    assert!(super::comum::ate(Duration::from_secs(5), || c.mock.ativas() == 0).await);
    Ok(())
}

fn oferta(
    kex: &'static str,
    chaves: &'static str,
    cifras: &'static str,
    macs: &'static str,
) -> OfertaCrua {
    OfertaCrua {
        kex,
        chaves,
        cifras,
        macs,
        ignorar_antes_de_newkeys: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_02_suite_insegura_e_terrapin_recusadas_antes_da_autenticacao() -> Res {
    let c = Cenario::novo().await?;
    const KEX: &str = "curve25519-sha256";
    const ED: &str = "ssh-ed25519";
    const GCM: &str = "aes256-gcm@openssh.com";
    const H256: &str = "hmac-sha2-256";
    let casos = [
        ("a) ssh-rsa (SHA-1)", oferta(KEX, "ssh-rsa", GCM, H256)),
        (
            "e) RSA de qualquer tamanho",
            oferta(KEX, "rsa-sha2-512,rsa-sha2-256", GCM, H256),
        ),
        ("b) ssh-dss", oferta(KEX, "ssh-dss", GCM, H256)),
        (
            "c) aes-cbc/3des",
            oferta(KEX, ED, "aes128-cbc,aes256-cbc,3des-cbc", H256),
        ),
        (
            "c) arcfour",
            oferta(KEX, ED, "arcfour256,arcfour128,arcfour", H256),
        ),
        (
            "d) hmac-sha1/md5",
            oferta(KEX, ED, "aes128-ctr", "hmac-sha1,hmac-md5"),
        ),
        (
            "kex sha1",
            oferta(
                "diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
                ED,
                GCM,
                H256,
            ),
        ),
        (
            "f) chacha20 sem kex-strict",
            oferta(KEX, ED, "chacha20-poly1305@openssh.com", H256),
        ),
        (
            "f) *-etm sem kex-strict",
            oferta(
                KEX,
                ED,
                "aes128-ctr",
                "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com",
            ),
        ),
        (
            "f) kex-strict-s + SSH_MSG_IGNORE antes do NEWKEYS",
            OfertaCrua {
                ignorar_antes_de_newkeys: true,
                ..oferta(
                    "curve25519-sha256,kex-strict-s-v00@openssh.com",
                    ED,
                    GCM,
                    H256,
                )
            },
        ),
    ];
    for (nome, o) in casos {
        let (porta, recebido) = servidor_cru(o).await?;
        let d = destino("srv_cru0201", "127.0.0.1", porta, Some(c.pin.clone()));
        let e = falha(c.conector.conectar(&Rota::direta(d)).await)?;
        assert_eq!(e.status(), 422, "{nome}: {e}");
        assert_eq!(e.codigo(), "servidor.algoritmo_inseguro", "{nome}");
        let bytes = recebido.await?;
        assert!(
            !bytes.windows(12).any(|w| w == b"ssh-userauth"),
            "{nome}: nada de ssh-userauth"
        );
    }
    assert_eq!(c.cofre.aberturas(), 0, "zero credencial lida do Cofre");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_03_sem_pin_nada_opera_e_confirmar_chave_confere_a_impressao() -> Res {
    let c = Cenario::novo().await?;
    let pool = c.pool(LimitesPool::default());
    let antes = c.mock.estado.conexoes.load(Ordering::SeqCst);

    let mut sem_pin = c.destino("srv_pin0301");
    sem_pin.host_key = None;
    let e = falha(pool.emprestar(&Rota::direta(sem_pin.clone())).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (409, "servidor.aguardando_host_key")
    );
    let mut aguardando = c.destino("srv_pin0302");
    aguardando.estado = EstadoServidor::AguardandoHostKey;
    let e = falha(pool.emprestar(&Rota::direta(aguardando)).await)?;
    assert_eq!(e.codigo(), "servidor.aguardando_host_key");
    let e = falha(c.conector.conectar(&Rota::direta(sem_pin.clone())).await)?;
    assert_eq!(e.codigo(), "servidor.aguardando_host_key");
    assert_eq!(
        c.mock.estado.conexoes.load(Ordering::SeqCst),
        antes,
        "nem abriu TCP"
    );

    let observada = c
        .conector
        .sondar_host_key(&Rota::direta(sem_pin))
        .await?
        .chave;
    // Impressão de outra chave (formato válido) → 409; formato inválido → 400.
    let outra = super::comum::pin_de(&super::mock::chave_ed25519()?.public_key().clone());
    let e = falha_recusa(cripto::confirmar_impressao(&observada, &outra.sha256, None))?;
    assert_eq!(
        (e.status, e.mensagem.as_str()),
        (409, "servidor.chave_divergente")
    );
    let e = falha_recusa(cripto::confirmar_impressao(
        &observada,
        &c.pin.sha256,
        Some("ecdsa-sha2-nistp256"),
    ))?;
    assert_eq!(e.status, 409);
    let e = falha_recusa(cripto::confirmar_impressao(
        &observada,
        "SHA256:curta",
        None,
    ))?;
    assert_eq!(e.status, 400);
    let pin = cripto::confirmar_impressao(&observada, &c.pin.sha256, None)?;
    assert_eq!(pin, c.pin);
    Ok(())
}

async fn tres_mocks(c: &Cenario) -> R<(MockSsh, MockSsh)> {
    Ok((
        super::comum::outro_mock(c).await?,
        super::comum::outro_mock(c).await?,
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_07_e_08_proxy_jump_um_e_dois_saltos_ip_literal_ciclo_e_profundidade() -> Res {
    let c = Cenario::novo().await?;
    let (meio, fim) = tres_mocks(&c).await?;
    let pin_meio = super::comum::pin_de(&meio.host_key_publica()?);
    let pin_fim = super::comum::pin_de(&fim.host_key_publica()?);
    c.resolvedor.responder(
        "meio.exemplo.com",
        vec![vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]],
    );

    // 1 salto: bastion (c.mock) → meio, com o nome resolvido aqui e IP literal ao bastion.
    let bastion = c.destino("srv_bastion");
    let meio_d = atras_de(
        destino(
            "srv_meio",
            "meio.exemplo.com",
            meio.porta,
            Some(pin_meio.clone()),
        ),
        "srv_bastion",
    );
    let rota1 = Rota {
        destino: meio_d.clone(),
        saltos: vec![bastion.clone()],
    };
    let pool = c.pool(LimitesPool::default());
    let emp = pool.emprestar(&rota1).await?;
    let r = execucao::executar(&emp, "echo um-salto", &OpcoesExec::default()).await?;
    assert_eq!(r.stdout.texto.trim(), "um-salto");
    let pedidos = c
        .mock
        .estado
        .tcpip
        .lock()
        .map(|t| t.clone())
        .unwrap_or_default();
    assert_eq!(
        pedidos,
        vec![("127.0.0.1".to_owned(), u32::from(meio.porta))]
    );
    assert_eq!(c.mock.execs(), 0, "o bastion não executa nada");
    assert_eq!(meio.execs(), 1);
    drop(emp);

    // 2 saltos: bastion → meio → fim.
    let fim_d = atras_de(
        destino("srv_fim", "127.0.0.1", fim.porta, Some(pin_fim)),
        "srv_meio",
    );
    let rota2 = Rota {
        destino: fim_d.clone(),
        saltos: vec![meio_d.clone(), bastion.clone()],
    };
    let emp = pool.emprestar(&rota2).await?;
    let r = execucao::executar(&emp, "echo dois-saltos", &OpcoesExec::default()).await?;
    assert_eq!(r.stdout.texto.trim(), "dois-saltos");
    assert_eq!(fim.execs(), 1);
    drop(emp);

    // Estado conferido em todos os saltos: bastion pausado barra a rota inteira.
    let mut pausado = bastion.clone();
    pausado.estado = EstadoServidor::Pausado;
    let e = falha(
        pool.emprestar(&Rota {
            destino: fim_d.clone(),
            saltos: vec![meio_d.clone(), pausado],
        })
        .await,
    )?;
    assert_eq!((e.status(), e.codigo()), (409, "servidor.pausado"));

    // Ciclo A→B→A e profundidade 3: recusados antes de abrir qualquer TCP.
    let antes = c.mock.estado.conexoes.load(Ordering::SeqCst);
    let b_via_a = atras_de(
        destino("srv_b", "127.0.0.1", meio.porta, Some(pin_meio.clone())),
        "srv_a",
    );
    let a_direto = destino("srv_a", "127.0.0.1", c.mock.porta, Some(c.pin.clone()));
    let a_via_b = atras_de(a_direto.clone(), "srv_b");
    let e = falha(
        pool.emprestar(&Rota {
            destino: a_via_b,
            saltos: vec![b_via_a.clone(), a_direto.clone()],
        })
        .await,
    )?;
    assert_eq!(e.status(), 409, "ciclo: {e}");
    let c_via_b = atras_de(destino("srv_c", "127.0.0.1", fim.porta, None), "srv_b");
    let mut c_pin = c_via_b.clone();
    c_pin.host_key = Some(c.pin.clone());
    let d_via_c = atras_de(
        destino("srv_d", "127.0.0.1", fim.porta, Some(c.pin.clone())),
        "srv_c",
    );
    let e = falha(
        pool.emprestar(&Rota {
            destino: d_via_c,
            saltos: vec![c_pin, b_via_a, a_direto],
        })
        .await,
    )?;
    assert_eq!(e.status(), 409, "profundidade 3: {e}");
    assert_eq!(c.mock.estado.conexoes.load(Ordering::SeqCst), antes);
    Ok(())
}

/// Diretório privado em `$HOME` (ancestrais sem escrita de grupo/outros) para o `cloudflared`
/// falso: o validador real recusa `/tmp` (`1777`).
fn dir_cloudflared() -> R<tempfile::TempDir> {
    let home = std::env::var("HOME").map_err(|_| "HOME ausente")?;
    Ok(tempfile::Builder::new()
        .prefix(".orq-teste-cf-")
        .tempdir_in(home)?)
}

fn escrever_cloudflared(dir: &std::path::Path, porta: u16) -> R<std::path::PathBuf> {
    let registro = dir.join("argv");
    let ambiente = dir.join("env");
    let script = format!(
        "#!/bin/bash\nprintf '%s\\n' \"$@\" > '{}'\nenv > '{}'\nexec 3<>/dev/tcp/127.0.0.1/{porta}\ncat <&3 &\ncat >&3\n",
        registro.display(),
        ambiente.display()
    );
    let caminho = dir.join("cloudflared");
    std::fs::write(&caminho, script)?;
    std::fs::set_permissions(&caminho, std::fs::Permissions::from_mode(0o700))?;
    Ok(caminho)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_07_cloudflared_pinado_argv_fixo_ambiente_limpo_e_abusos() -> Res {
    let base = Cenario::novo().await?;
    let dir = dir_cloudflared()?;
    let binario = escrever_cloudflared(dir.path(), base.mock.porta)?;
    let mut config = config_teste();
    config.cloudflared = CloudflaredPinado {
        caminho: binario.clone(),
        exigir_dono_root: false,
    };
    let conector = Conector::novo(
        config,
        Arc::clone(&base.resolvedor) as Arc<dyn ResolvedorDns>,
        Arc::clone(&base.cofre) as Arc<dyn nucleo_servidores::transporte::CofreChaves>,
    );
    let mut d = base.destino("srv_cf0701");
    d.transporte = ModoTransporte::CloudflaredAccess;
    d.host = "acesso.exemplo.com".to_owned();
    d.hostname_access = Some("acesso.exemplo.com".to_owned());

    // Abusos de hostname: recusados antes de qualquer processo.
    for ruim in [
        "192.0.2.10",
        "169.254.169.254",
        "host.123",
        "; id",
        "--flag",
        "a b.exemplo.com",
    ] {
        let mut x = d.clone();
        x.hostname_access = Some(ruim.to_owned());
        let e = falha(conector.conectar(&Rota::direta(x)).await)?;
        assert!(matches!(e.status(), 400 | 403), "{ruim}: {e}");
        assert!(
            !dir.path().join("argv").exists(),
            "{ruim}: cloudflared não pode rodar"
        );
    }

    // Caminho válido: 4 argumentos fixos, sem shell e com ambiente limpo.
    let sessao = conector.conectar(&Rota::direta(d.clone())).await?;
    let mut canal = sessao.canal_sessao().await?;
    canal.exec(true, "echo via-cloudflared").await?;
    let mut saida = Vec::new();
    while let Some(m) = canal.wait().await {
        match m {
            russh::ChannelMsg::Data { data } => saida.extend_from_slice(&data),
            russh::ChannelMsg::Close => break,
            _ => {}
        }
    }
    assert_eq!(String::from_utf8_lossy(&saida).trim(), "via-cloudflared");
    let argv = std::fs::read_to_string(dir.path().join("argv"))?;
    assert_eq!(
        argv.lines().collect::<Vec<_>>(),
        ["access", "ssh", "--hostname", "acesso.exemplo.com"]
    );
    let env = std::fs::read_to_string(dir.path().join("env"))?;
    assert!(env.lines().any(|l| l == "HOME=/nonexistent"), "{env}");
    assert!(
        !env.contains("CARGO") && !env.contains("SSH_AUTH_SOCK"),
        "{env}"
    );
    sessao.encerrar(Duration::from_secs(2)).await;

    // Binário em diretório gravável por grupo/outros, em `/tmp` ou por symlink: 403.
    let grupo = dir.path().join("grupo");
    std::fs::create_dir(&grupo)?;
    std::fs::set_permissions(&grupo, std::fs::Permissions::from_mode(0o775))?;
    let bin_grupo = escrever_cloudflared(&grupo, base.mock.porta)?;
    let tmp = tempfile::tempdir()?;
    let bin_tmp = escrever_cloudflared(tmp.path(), base.mock.porta)?;
    let link = dir.path().join("cf-link");
    std::os::unix::fs::symlink(&binario, &link)?;
    for caminho in [
        bin_grupo,
        bin_tmp,
        link,
        std::path::PathBuf::from("cloudflared"),
    ] {
        let mut cfg = config_teste();
        cfg.cloudflared = CloudflaredPinado {
            caminho: caminho.clone(),
            exigir_dono_root: false,
        };
        let con = Conector::novo(
            cfg,
            Arc::clone(&base.resolvedor) as Arc<dyn ResolvedorDns>,
            Arc::clone(&base.cofre) as Arc<dyn nucleo_servidores::transporte::CofreChaves>,
        );
        let e = falha(con.conectar(&Rota::direta(d.clone())).await)?;
        assert_eq!(e.status(), 403, "{}: {e}", caminho.display());
    }
    // Em produção o binário e os ancestrais precisam ser de `root`.
    let mut cfg = config_teste();
    cfg.cloudflared = CloudflaredPinado {
        caminho: binario,
        exigir_dono_root: true,
    };
    let con = Conector::novo(
        cfg,
        Arc::clone(&base.resolvedor) as Arc<dyn ResolvedorDns>,
        Arc::clone(&base.cofre) as Arc<dyn nucleo_servidores::transporte::CofreChaves>,
    );
    let e = falha(con.conectar(&Rota::direta(d)).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (403, "servidor.cloudflared_permissao_insegura")
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_08_blocklist_absoluta_dns_rebinding_e_ip_literal_no_salto() -> Res {
    let c = Cenario::novo().await?;
    let liberada = PoliticaDestino {
        permitir_destino_privado: true,
        permitir_loopback: true,
    };
    for alvo in [
        "169.254.169.254",
        "fe80::1",
        "fd00:ec2::254",
        "100.100.100.200",
        "2002:a9fe:a9fe::",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "::ffff:0:0:0:1",
        "240.0.0.1",
        "metadata.google.internal",
        "metadata.azure.com",
        "fe80::1%eth0",
        "0177.0.0.1",
    ] {
        let consultas = c.resolvedor.consultas.load(Ordering::SeqCst);
        let e =
            falha_recusa(resolver_destino_direto(c.resolvedor.as_ref(), alvo, 22, liberada).await)?;
        assert!(matches!(e.status, 400 | 403), "{alvo}: {e}");
        assert_eq!(
            c.resolvedor.consultas.load(Ordering::SeqCst),
            consultas,
            "{alvo}: sem DNS"
        );
        let e = falha_recusa(resolver_destino_salto(c.resolvedor.as_ref(), alvo, liberada).await)?;
        assert!(matches!(e.status, 400 | 403), "salto {alvo}: {e}");
    }

    // Nome que resolve para metadados é barrado mesmo com destino privado liberado.
    c.resolvedor.responder(
        "imds.exemplo.com",
        vec![vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]],
    );
    let e = falha_recusa(
        resolver_destino_direto(c.resolvedor.as_ref(), "imds.exemplo.com", 22, liberada).await,
    )?;
    assert_eq!(e.status, 403);

    // `proxy_jump` sem destino privado: o bastion recebe o IP literal validado aqui.
    let fechada = PoliticaDestino::default();
    c.resolvedor.responder(
        "publico.exemplo.com",
        vec![vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]],
    );
    assert_eq!(
        resolver_destino_salto(c.resolvedor.as_ref(), "publico.exemplo.com", fechada).await?,
        "8.8.8.8"
    );
    c.resolvedor.responder(
        "privado.exemplo.com",
        vec![vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]],
    );
    let e = falha_recusa(
        resolver_destino_salto(c.resolvedor.as_ref(), "privado.exemplo.com", fechada).await,
    )?;
    assert_eq!(e.status, 403);

    // DNS rebinding na reconexão do pool: a 2ª resolução aponta para o IMDS → 403.
    c.resolvedor.responder(
        "vps.exemplo.com",
        vec![
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        ],
    );
    let d = destino(
        "srv_dns0801",
        "vps.exemplo.com",
        c.mock.porta,
        Some(c.pin.clone()),
    );
    let pool = c.pool(LimitesPool::default());
    let emp = pool.emprestar(&Rota::direta(d.clone())).await?;
    drop(emp);
    assert_eq!(pool.derrubar("srv_dns0801").await, 1);
    let e = falha(pool.emprestar(&Rota::direta(d)).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (403, "servidor.destino_bloqueado_ssrf")
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_26_no_ponte_fail_closed_501() -> Res {
    let c = Cenario::novo().await?;
    let antes = c.mock.estado.conexoes.load(Ordering::SeqCst);
    let mut d = c.destino("srv_ponte2601");
    d.transporte = ModoTransporte::NoPonte;
    d.no_ponte_id = Some("no_teste".to_owned());
    let pool = c.pool(LimitesPool::default());
    let e = falha(pool.emprestar(&Rota::direta(d.clone())).await)?;
    assert_eq!(
        (e.status(), e.codigo()),
        (501, "servidor.transporte_indisponivel_no_contrato")
    );
    let e = falha(c.conector.sondar_host_key(&Rota::direta(d.clone())).await)?;
    assert_eq!(e.status(), 501);
    // Também como salto de uma cadeia.
    let destino_final = atras_de(c.destino("srv_alvo2601"), "srv_ponte2601");
    let e = falha(
        pool.emprestar(&Rota {
            destino: destino_final,
            saltos: vec![d],
        })
        .await,
    )?;
    assert_eq!(e.status(), 501);
    assert_eq!(c.mock.estado.conexoes.load(Ordering::SeqCst), antes);
    // O 501 não conta como falha de rede (o servidor segue sem backoff).
    assert_eq!(pool.saude("srv_ponte2601").await, None);
    Ok(())
}

fn escrever_cloudflared_com_access(
    dir: &std::path::Path,
    porta: u16,
    id_esperado: &str,
    secret_esperado: &str,
) -> R<std::path::PathBuf> {
    let registro = dir.join("argv");
    let ambiente = dir.join("env");
    let script = format!(
        "#!/bin/bash\n\
         printf '%s\\n' \"$@\" > '{}'\n\
         env > '{}'\n\
         if [ \"$TUNNEL_SERVICE_TOKEN_ID\" != '{id_esperado}' ] || [ \"$TUNNEL_SERVICE_TOKEN_SECRET\" != '{secret_esperado}' ]; then\n\
           echo \"websocket: bad handshake (403) token_recebido=$TUNNEL_SERVICE_TOKEN_SECRET\" >&2\n\
           exit 1\n\
         fi\n\
         exec 3<>/dev/tcp/127.0.0.1/{porta}\n\
         cat <&3 &\n\
         cat >&3\n",
        registro.display(),
        ambiente.display()
    );
    let caminho = dir.join("cloudflared");
    std::fs::write(&caminho, script)?;
    std::fs::set_permissions(&caminho, std::fs::Permissions::from_mode(0o700))?;
    Ok(caminho)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc13_07b_cloudflared_service_token_via_env_sem_argv_e_sem_vazamento() -> Res {
    let base = Cenario::novo().await?;
    let dir = dir_cloudflared()?;
    let cf_id = "0123456789abcdef0123456789abcdef.access";
    let cf_secret = "segredoUltraCfAccessTeste20261223aabbccddeeff00112233";
    let binario = escrever_cloudflared_com_access(dir.path(), base.mock.porta, cf_id, cf_secret)?;

    let mut config = config_teste();
    config.cloudflared = CloudflaredPinado {
        caminho: binario,
        exigir_dono_root: false,
    };

    let tok_json = format!(r#"{{"client_id":"{cf_id}","client_secret":"{cf_secret}"}}"#);
    base.cofre.guardar("chv_cf_ok", tok_json.as_bytes());
    let tok_errado = format!(r#"{{"client_id":"{cf_id}","client_secret":"segredoErradoCanario999999999"}}"#);
    base.cofre.guardar("chv_cf_errado", tok_errado.as_bytes());
    base.cofre
        .guardar("chv_cf_invalido", b"nao-eh-token-segredoVazamentoCanario7777");

    let conector = Arc::new(Conector::novo(
        config,
        Arc::clone(&base.resolvedor) as Arc<dyn ResolvedorDns>,
        Arc::clone(&base.cofre) as Arc<dyn nucleo_servidores::transporte::CofreChaves>,
    ));

    let mut d = base.destino("srv_cfst01");
    d.transporte = ModoTransporte::CloudflaredAccess;
    d.host = "acesso-privado.exemplo.com".to_owned();
    d.hostname_access = Some("acesso-privado.exemplo.com".to_owned());

    // 1. Sem Service Token: cloudflared retorna 403/bad handshake; erro sanitizado sem vazar stderr
    let e_sem = falha(conector.conectar(&Rota::direta(d.clone())).await)?;
    assert_eq!(e_sem.status(), 502);
    assert!(!format!("{e_sem}").contains("bad handshake"));
    assert!(!format!("{e_sem:?}").contains(cf_secret));

    // 2. Com token malformado no cofre: 422 antes de disparar cloudflared, sem vazar canário
    let _ = std::fs::remove_file(dir.path().join("argv"));
    let mut d_inv = d.clone();
    d_inv.cf_access_token_cofre_id = Some("chv_cf_invalido".to_owned());
    let e_inv = falha(conector.conectar(&Rota::direta(d_inv)).await)?;
    assert_eq!((e_inv.status(), e_inv.codigo()), (422, "servidor.cf_access_token_invalido"));
    assert!(!format!("{e_inv}").contains("Canario7777"));
    assert!(!format!("{e_inv:?}").contains("Canario7777"));
    assert!(
        !dir.path().join("argv").exists(),
        "token inválido não deve disparar cloudflared"
    );

    // 3. Com token errado: cloudflared rejeita (simula 403) e erro NUNCA vaza secret nem stderr
    let mut d_err = d.clone();
    d_err.cf_access_token_cofre_id = Some("chv_cf_errado".to_owned());
    let e_err = falha(conector.conectar(&Rota::direta(d_err)).await)?;
    assert_eq!(e_err.status(), 502);
    assert!(!format!("{e_err}").contains("Canario999999999"));
    assert!(!format!("{e_err:?}").contains("Canario999999999"));

    // 4. Com Service Token válido: conecta, executa comando, argv fixo (zero segredo), env isolado
    let mut d_ok = d.clone();
    d_ok.cf_access_token_cofre_id = Some("chv_cf_ok".to_owned());
    d_ok.cf_access_token_rotacionado_em = 1_700_000_100;
    let sessao = conector.conectar(&Rota::direta(d_ok.clone())).await?;
    let mut canal = sessao.canal_sessao().await?;
    canal.exec(true, "echo via-cf-service-token").await?;
    let mut saida = Vec::new();
    while let Some(m) = canal.wait().await {
        match m {
            russh::ChannelMsg::Data { data } => saida.extend_from_slice(&data),
            russh::ChannelMsg::Close => break,
            _ => {}
        }
    }
    assert_eq!(
        String::from_utf8_lossy(&saida).trim(),
        "via-cf-service-token"
    );

    let argv = std::fs::read_to_string(dir.path().join("argv"))?;
    assert_eq!(
        argv.lines().collect::<Vec<_>>(),
        ["access", "ssh", "--hostname", "acesso-privado.exemplo.com"]
    );
    assert!(
        !argv.contains(cf_id) && !argv.contains(cf_secret),
        "argv jamais pode conter id/secret: {argv}"
    );

    let env = std::fs::read_to_string(dir.path().join("env"))?;
    assert!(env.lines().any(|l| l == "HOME=/nonexistent"), "{env}");
    assert!(
        env.lines()
            .any(|l| l == format!("TUNNEL_SERVICE_TOKEN_ID={cf_id}")),
        "{env}"
    );
    assert!(
        env.lines()
            .any(|l| l == format!("TUNNEL_SERVICE_TOKEN_SECRET={cf_secret}")),
        "{env}"
    );
    assert!(
        !env.contains("CARGO") && !env.contains("SSH_AUTH_SOCK"),
        "{env}"
    );
    sessao.encerrar(Duration::from_secs(2)).await;

    // 5. Transporte direto com cf_access_token_cofre_id é barrado na validação da rota (400)
    let mut d_dir = base.destino("srv_cfdir02");
    d_dir.cf_access_token_cofre_id = Some("chv_cf_ok".to_owned());
    let e_dir = falha(conector.conectar(&Rota::direta(d_dir)).await)?;
    assert_eq!(
        (e_dir.status(), e_dir.codigo()),
        (400, "servidor.cf_access_token_so_cloudflared")
    );

    // 6. Rotação de cf_access_token_rotacionado_em muda a chave do pool (abre nova conexão)
    let pool = nucleo_servidores::pool::Pool::novo(Arc::clone(&conector), LimitesPool::default());
    let e1 = pool.emprestar(&Rota::direta(d_ok.clone())).await?;
    let id1 = e1.conexao_id;
    drop(e1);
    let e2 = pool.emprestar(&Rota::direta(d_ok.clone())).await?;
    assert_eq!(e2.conexao_id, id1, "mesma rotação reaproveita conexão");
    drop(e2);
    let mut d_rot = d_ok;
    d_rot.cf_access_token_rotacionado_em = 1_700_000_200;
    let e3 = pool.emprestar(&Rota::direta(d_rot)).await?;
    assert_ne!(
        e3.conexao_id, id1,
        "rotação do Service Token deve abrir conexão nova"
    );
    drop(e3);
    pool.encerrar_tudo().await;

    Ok(())
}
