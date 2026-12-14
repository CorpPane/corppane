//! Servidor UDS do `ajudante` de ponta a ponta, sem root: soquete numa pasta temporária, o
//! processo de teste no papel do `servico` (`uid_servico_autorizado = getuid()`).
//!
//! Cobre: consulta de estado, `rede_ler` `exposicao` (lê `/proc/net`, sem comando), quadro
//! inválido, campo desconhecido, operação fora da lista, grande demais, sobra depois do `\n`,
//! par errado (fecha sem ler nem responder), origem incompatível, operação das `15` não ligada,
//! prazo de leitura, teto de conexões, `isolamento_conferir` com `/proc` e `/etc` falsos e as
//! recusas de subida (pasta aberta, caminho ocupado, configuração com modo aberto).
//!
//! Se rodar como root, `uid_servico_autorizado` vira `0` e o protocolo recusa: rode como usuário.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nucleo_ajudante::config::{self, ConfigAjudante, ErroConfig};
use nucleo_ajudante::registro::{Ambiente, Falha};
use nucleo_ajudante::servidor::{
    ErroSubida, MAX_CONEXOES_SIMULTANEAS, PRAZO_LEITURA, Servidor, processar_quadro,
};
use nucleo_ajudante_fio::fio::{
    DadosOperacao, EstadoHidepid, RespostaAjudante, ler_resposta_ajudante,
};
use nucleo_ajudante_fio::protocolo::MAX_QUADRO_AJUDANTE_BYTES;

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn gid() -> u32 {
    rustix::process::getgid().as_raw()
}

fn cfg(pasta: &Path, uid_servico: u32) -> ConfigAjudante {
    ConfigAjudante {
        uid_servico_autorizado: uid_servico,
        gid_servico: gid(),
        soquete: pasta.join("a.sock"),
        allowlist_pacotes: vec![],
        apps_autorizados_pasta: vec![],
        apps_n3: nucleo_ajudante::apps_n3::ConfigAppsN3::default(),
    }
}

struct Rodando {
    _tmp: tempfile::TempDir,
    soquete: PathBuf,
}

fn subir_com(uid_servico: u32) -> Rodando {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let c = cfg(tmp.path(), uid_servico);
    let soquete = c.soquete.clone();
    let amb = Ambiente::novo(Arc::new(c), tmp.path().join("ajudante.toml"));
    let srv = Servidor::preparar(amb).unwrap();
    std::thread::spawn(move || srv.servir());
    Rodando { _tmp: tmp, soquete }
}

fn subir() -> Rodando {
    subir_com(uid())
}

/// Manda bytes crus e lê tudo até o servidor fechar.
fn trocar(soquete: &Path, bytes: &[u8]) -> Vec<u8> {
    let mut s = UnixStream::connect(soquete).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(bytes);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

fn resposta(soquete: &Path, quadro: &str) -> RespostaAjudante {
    let mut b = quadro.as_bytes().to_vec();
    b.push(b'\n');
    let out = trocar(soquete, &b);
    assert_eq!(out.last(), Some(&b'\n'), "resposta termina em \\n");
    ler_resposta_ajudante(&out[..out.len() - 1]).unwrap()
}

fn codigo(r: &RespostaAjudante) -> String {
    match r {
        RespostaAjudante::Recusada { codigo, .. } | RespostaAjudante::Falhou { codigo, .. } => {
            codigo.como_str().to_owned()
        }
        outro => panic!("esperava recusa ou falha, veio {outro:?}"),
    }
}

fn pedido(origem: &str, cabecalho: &str, acao: &str) -> String {
    format!(
        r#"{{"v":1,"id_operacao":"op_teste_0123456789","origem_autorizacao":"{origem}"{cabecalho},"acao":{acao}}}"#
    )
}

fn admin() -> String {
    r#","solicitante_pessoa":"adm""#.to_owned()
}

fn n3() -> String {
    format!(r#","solicitante_pessoa":"adm","desafio_n3_hash":"{HASH}""#)
}

// ------------------------------------------------------------ caminho feliz

#[test]
fn consulta_de_estado() {
    let r = subir();
    match resposta(&r.soquete, r#"{"v":1,"consulta":"estado"}"#) {
        RespostaAjudante::Estado {
            versao, operacoes, ..
        } => {
            assert!(!versao.is_empty());
            let verbos: Vec<&str> = operacoes.iter().map(|o| o.verbo.as_str()).collect();
            assert_eq!(verbos, ["rede_ler", "isolamento_conferir"]);
            assert_eq!(operacoes[1].modos, ["verificar"]);
        }
        outro => panic!("{outro:?}"),
    }
}

#[test]
fn rede_ler_exposicao_le_proc_net() {
    let r = subir();
    let q = pedido(
        "admin_sessao",
        &admin(),
        r#"{"tipo":"rede_ler","escopo":"exposicao"}"#,
    );
    match resposta(&r.soquete, &q) {
        RespostaAjudante::Concluida {
            id_operacao, dados, ..
        } => {
            assert_eq!(id_operacao, "op_teste_0123456789");
            assert!(matches!(dados, DadosOperacao::RedeExposicao(_)));
        }
        outro => panic!("{outro:?}"),
    }
}

#[test]
fn rede_ler_estado_sem_nft_e_falha_tipada_ou_concluida() {
    // Sem `nft` (ou sem CAP_NET_ADMIN) a falha é só o código; com ele, estrutura.
    let r = subir();
    let q = pedido(
        "admin_sessao",
        &admin(),
        r#"{"tipo":"rede_ler","escopo":"estado"}"#,
    );
    match resposta(&r.soquete, &q) {
        RespostaAjudante::Concluida { dados, .. } => {
            assert!(matches!(dados, DadosOperacao::RedeEstado(_)));
        }
        RespostaAjudante::Falhou { codigo, .. } => {
            assert!(codigo.como_str().starts_with("rede.nft_"), "{codigo:?}");
        }
        outro => panic!("{outro:?}"),
    }
}

// ------------------------------------------------------------ recusas do quadro

#[test]
fn quadro_invalido_e_campo_desconhecido() {
    let r = subir();
    let lixo = resposta(&r.soquete, "isto não é json");
    assert_eq!(codigo(&lixo), "ajudante.esquema_invalido");
    assert!(lixo.id_operacao().is_none());

    let extra = pedido(
        "admin_sessao",
        &format!("{},\"comando\":\"rm -rf /\"", admin()),
        r#"{"tipo":"rede_ler","escopo":"estado"}"#,
    );
    assert_eq!(
        codigo(&resposta(&r.soquete, &extra)),
        "ajudante.esquema_invalido"
    );

    let utf8 = trocar(&r.soquete, b"\xff\xfe\n");
    let utf8 = ler_resposta_ajudante(&utf8[..utf8.len() - 1]).unwrap();
    assert_eq!(codigo(&utf8), "ajudante.quadro_utf8_invalido");
}

#[test]
fn operacao_fora_da_lista() {
    let r = subir();
    let q = pedido(
        "nivel3_direto",
        &n3(),
        r#"{"tipo":"executar_comando","argv":["/bin/sh","-c","id"]}"#,
    );
    let resp = resposta(&r.soquete, &q);
    assert_eq!(codigo(&resp), "ajudante.esquema_invalido");
    // A mensagem do validador (que repete o pedido) nunca sai.
    let texto = format!("{resp:?}");
    assert!(!texto.contains("/bin/sh"));
}

#[test]
fn grande_demais() {
    let r = subir();
    let grande = vec![b'a'; MAX_QUADRO_AJUDANTE_BYTES + 1];
    let out = trocar(&r.soquete, &grande);
    let resp = ler_resposta_ajudante(&out[..out.len() - 1]).unwrap();
    assert_eq!(codigo(&resp), "ajudante.quadro_grande_demais");
}

#[test]
fn sobra_depois_do_fim() {
    let r = subir();
    let out = trocar(&r.soquete, b"{\"v\":1,\"consulta\":\"estado\"}\nmais\n");
    let resp = ler_resposta_ajudante(&out[..out.len() - 1]).unwrap();
    assert_eq!(codigo(&resp), "ajudante.quadro_com_sobra");
}

#[test]
fn prazo_de_leitura() {
    let r = subir();
    let t0 = Instant::now();
    // Meio quadro e silêncio: o prazo é total, não por leitura.
    let out = trocar(&r.soquete, b"{\"v\":1,");
    assert!(t0.elapsed() >= PRAZO_LEITURA);
    assert!(t0.elapsed() < PRAZO_LEITURA + Duration::from_secs(3));
    let resp = ler_resposta_ajudante(&out[..out.len() - 1]).unwrap();
    assert_eq!(codigo(&resp), "ajudante.prazo_leitura");
}

// ------------------------------------------------------------ par, origem, registro

#[test]
fn par_errado_fecha_sem_ler_nem_responder() {
    let r = subir_com(uid().saturating_add(1));
    let out = trocar(&r.soquete, b"{\"v\":1,\"consulta\":\"estado\"}\n");
    assert!(out.is_empty(), "nenhum byte de resposta para par errado");
}

#[test]
fn origem_incompativel_recusada_antes_do_registro() {
    let r = subir();
    // `isolamento_conferir` só com Nível 3 (`C3-31.1`).
    let q = pedido(
        "admin_sessao",
        &admin(),
        r#"{"tipo":"isolamento_conferir","modo":"verificar"}"#,
    );
    assert_eq!(
        codigo(&resposta(&r.soquete, &q)),
        "ajudante.origem_incompativel_acao"
    );
    // `coleta_rede` não lê conexões.
    let q = pedido(
        "coleta_rede",
        "",
        r#"{"tipo":"rede_ler","escopo":"conexoes"}"#,
    );
    assert_eq!(
        codigo(&resposta(&r.soquete, &q)),
        "ajudante.origem_incompativel_acao"
    );
}

#[test]
fn operacao_das_15_nao_ligada_responde_nao_implementada() {
    let r = subir();
    for (acao, verbo) in [
        (
            r#"{"tipo":"isolamento_conferir","modo":"aplicar_hidepid"}"#,
            "isolamento_conferir",
        ),
        (
            r#"{"tipo":"usuario_suspender","usuario_so":"joana","modo":"suspender"}"#,
            "usuario_suspender",
        ),
    ] {
        match resposta(&r.soquete, &pedido("nivel3_direto", &n3(), acao)) {
            RespostaAjudante::NaoImplementada { verbo: v, .. } => assert_eq!(v, verbo),
            outro => panic!("{outro:?}"),
        }
    }
    // Parâmetro ruim é recusado antes (a validação não depende do que está ligado).
    let q = pedido(
        "nivel3_direto",
        &n3(),
        r#"{"tipo":"usuario_suspender","usuario_so":"root","modo":"suspender"}"#,
    );
    assert!(matches!(
        resposta(&r.soquete, &q),
        RespostaAjudante::Recusada { .. }
    ));
}

#[test]
fn teto_de_conexoes() {
    let r = subir();
    let ociosas: Vec<UnixStream> = (0..MAX_CONEXOES_SIMULTANEAS)
        .map(|_| UnixStream::connect(&r.soquete).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    let t0 = Instant::now();
    let out = trocar(&r.soquete, b"{\"v\":1,\"consulta\":\"estado\"}\n");
    assert!(out.is_empty(), "acima do teto fecha sem responder");
    assert!(t0.elapsed() < PRAZO_LEITURA);
    drop(ociosas);
}

#[test]
fn cinco_simultaneas_a_quinta_fecha_e_as_quatro_terminam() {
    assert_eq!(MAX_CONEXOES_SIMULTANEAS, 4);
    let r = subir();
    // Quatro do uid certo, abertas e ainda sem mandar nada: ocupam as quatro vagas.
    let mut quatro: Vec<UnixStream> = (0..4)
        .map(|_| {
            let s = UnixStream::connect(&r.soquete).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            s
        })
        .collect();
    std::thread::sleep(Duration::from_millis(150));
    // A quinta, também do uid certo e com quadro inteiro: fecha sem nenhum byte de resposta.
    let t0 = Instant::now();
    let out = trocar(&r.soquete, b"{\"v\":1,\"consulta\":\"estado\"}\n");
    assert!(out.is_empty(), "a quinta fecha sem responder");
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "fecha logo, sem esperar vaga"
    );
    // As quatro mandam agora (dentro do prazo de leitura) e cada uma recebe a resposta inteira.
    for s in &mut quatro {
        s.write_all(b"{\"v\":1,\"consulta\":\"estado\"}\n").unwrap();
    }
    for s in &mut quatro {
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        assert_eq!(out.last(), Some(&b'\n'));
        assert!(matches!(
            ler_resposta_ajudante(&out[..out.len() - 1]),
            Ok(RespostaAjudante::Estado { .. })
        ));
    }
}

#[test]
fn ociosa_cai_em_ate_dois_segundos() {
    assert_eq!(PRAZO_LEITURA, Duration::from_secs(2));
    let r = subir();
    let mut s = UnixStream::connect(&r.soquete).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    // Nenhum byte mandado: o servidor fecha sozinho no prazo de leitura.
    let _ = s.read_to_end(&mut out);
    let dt = t0.elapsed();
    assert!(dt >= PRAZO_LEITURA - Duration::from_millis(100), "{dt:?}");
    assert!(dt <= PRAZO_LEITURA + Duration::from_millis(500), "{dt:?}");
    // E a vaga volta: depois disso um pedido completo é atendido.
    assert!(matches!(
        resposta(&r.soquete, r#"{"v":1,"consulta":"estado"}"#),
        RespostaAjudante::Estado { .. }
    ));
}

// ------------------------------------------------------------ isolamento com raízes falsas

/// Pasta criada e posta em `0700` por `chmod` explícito. O `Servidor::preparar` de outro teste
/// (mesmo processo, outra thread) troca a umask para `0177` em volta do `bind`; um `mkdir` nessa
/// janela nasce `0600`, sem o bit de busca, e o `mkdir` seguinte dentro dela dá `EACCES`. O
/// `chmod` não passa pela umask.
fn pasta_0700(caminho: &Path) {
    std::fs::create_dir(caminho).unwrap();
    std::fs::set_permissions(caminho, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// `/proc/self/mountinfo`, `/etc/passwd` e `/etc/group` falsos numa pasta temporária, sem
/// privilégio nenhum e sem depender da umask do momento.
fn raizes_falsas(grupos: &str) -> (tempfile::TempDir, Ambiente) {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let proc_ = tmp.path().join("proc");
    let etc = tmp.path().join("etc");
    pasta_0700(&proc_);
    pasta_0700(&proc_.join("self"));
    pasta_0700(&etc);
    std::fs::write(
        proc_.join("self/mountinfo"),
        "23 1 0:22 / /proc rw - proc proc rw,hidepid=invisible\n",
    )
    .unwrap();
    std::fs::write(
        etc.join("passwd"),
        format!("svc:x:{}:{}::/x:/usr/sbin/nologin\n", uid(), gid()),
    )
    .unwrap();
    std::fs::write(etc.join("group"), grupos).unwrap();
    let mut amb = Ambiente::novo(
        Arc::new(cfg(tmp.path(), uid())),
        tmp.path().join("ajudante.toml"),
    );
    amb.raiz_proc = proc_;
    amb.raiz_etc = etc;
    (tmp, amb)
}

#[test]
fn isolamento_verificar_com_proc_e_etc_falsos() {
    let (_tmp, amb) = raizes_falsas("sudo:x:27:svc\nusers:x:100:svc\n");
    let q = pedido(
        "nivel3_direto",
        &n3(),
        r#"{"tipo":"isolamento_conferir","modo":"verificar"}"#,
    );
    match processar_quadro(q.as_bytes(), &amb) {
        RespostaAjudante::Concluida {
            dados: DadosOperacao::Isolamento(i),
            ..
        } => {
            assert_eq!(i.hidepid, EstadoHidepid::Ativo);
            assert!(i.servico_conta_encontrada);
            assert_eq!(i.servico_grupos_privilegiados, ["sudo"]);
            assert!(!i.config_conforme, "configuração não existe");
            assert!(!i.soquete_conforme, "soquete não existe");
        }
        outro => panic!("{outro:?}"),
    }
}

#[test]
fn isolamento_com_arquivo_alem_do_teto_falha_tipado() {
    // `group` com a linha que reprova (`sudo`) depois do teto de 4 MiB: cortar daria "conforme".
    let mut grupos = "x".repeat(4 * 1024 * 1024);
    grupos.push_str("\nsudo:x:27:svc\n");
    let (_tmp, amb) = raizes_falsas(&grupos);
    let q = pedido(
        "nivel3_direto",
        &n3(),
        r#"{"tipo":"isolamento_conferir","modo":"verificar"}"#,
    );
    match processar_quadro(q.as_bytes(), &amb) {
        RespostaAjudante::Falhou { codigo, .. } => {
            assert_eq!(codigo.como_str(), "isolamento.arquivo_grande_demais");
        }
        outro => panic!("{outro:?}"),
    }
    // No teto exato ainda lê; um byte acima, falha (a leitura pede `max + 1`).
    let mountinfo = amb.raiz_proc.join("self/mountinfo");
    let n = std::fs::metadata(&mountinfo).unwrap().len();
    assert!(nucleo_ajudante::isolamento::ler(&mountinfo, n, Falha::ProcIlegivel).is_ok());
    assert_eq!(
        nucleo_ajudante::isolamento::ler(&mountinfo, n - 1, Falha::ProcIlegivel),
        Err(Falha::IsolamentoArquivoGrandeDemais)
    );
}

// ------------------------------------------------------------ subida

#[test]
fn subida_recusa_pasta_aberta_e_caminho_ocupado() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let amb = Ambiente::novo(Arc::new(cfg(tmp.path(), uid())), PathBuf::from("/x"));
    assert_eq!(
        Servidor::preparar(amb).err(),
        Some(ErroSubida::PastaInsegura)
    );

    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(tmp.path().join("a.sock"), b"arquivo comum").unwrap();
    let amb = Ambiente::novo(Arc::new(cfg(tmp.path(), uid())), PathBuf::from("/x"));
    assert_eq!(
        Servidor::preparar(amb).err(),
        Some(ErroSubida::CaminhoOcupado)
    );
}

#[test]
fn soquete_nasce_0660_e_soquete_velho_e_trocado() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let c = cfg(tmp.path(), uid());
    let sock = c.soquete.clone();
    let primeiro = Servidor::preparar(Ambiente::novo(Arc::new(c.clone()), PathBuf::from("/x")));
    assert!(primeiro.is_ok());
    drop(primeiro);
    let segundo = Servidor::preparar(Ambiente::novo(Arc::new(c), PathBuf::from("/x")));
    assert!(segundo.is_ok(), "soquete velho apagado");
    let m = std::fs::symlink_metadata(&sock).unwrap();
    assert_eq!(m.mode() & 0o777, 0o660);
}

#[test]
fn configuracao_dono_e_modo() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let p = tmp.path().join("ajudante.toml");
    std::fs::write(
        &p,
        format!(
            "uid_servico_autorizado = {}\ngid_servico = {}\nsoquete = \"/run/orquestrador-ajudante/ajudante.sock\"\n",
            uid(),
            gid()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(config::carregar(&p).err(), Some(ErroConfig::ModoAberto));
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(config::carregar(&p).is_ok());

    std::fs::write(
        &p,
        "uid_servico_autorizado = 1000\ngid_servico = 1000\nextra = 1\n",
    )
    .unwrap();
    assert_eq!(config::carregar(&p).err(), Some(ErroConfig::Esquema));

    let link = tmp.path().join("link.toml");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert_eq!(config::carregar(&link).err(), Some(ErroConfig::Abrir));

    assert_eq!(
        config::carregar(Path::new("relativo.toml")).err(),
        Some(ErroConfig::CaminhoNaoAbsoluto)
    );
}
