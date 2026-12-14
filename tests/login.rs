//! Login feito pela pessoa no próprio agente (nona entrega, resposta da
//! P-26 (a); M-40 a M-45, M-47), pelo agente falso.
//!
//! - recusa sem a política local liberar (`permitir_login_no_agente`);
//! - com a política liberando, o login é o fluxo do próprio agente
//!   (`motor perfil login`), e a sessão sobe apontada para a pasta do perfil,
//!   sem variável de credencial no ambiente do agente;
//! - sem login feito, a sessão não abre, e o `conta.estado` diz que falta;
//! - o motor nunca abre os arquivos da pasta do perfil: um arquivo-isca na
//!   pasta, vigiado por inotify, com o agente falso sem tocar em nada;
//! - M-47: a reserva não tem dois perfis de login do mesmo fornecedor.

mod banco;

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use banco::*;
use serde_json::{Value, json};

/// Uma segunda entrada do agente falso na tabela local, que aceita login no
/// próprio agente, como a do Claude: tipos, comando de login e as variáveis
/// de credencial na lista do que sai do ambiente.
fn tabela_com_login(a: &Ambiente) {
    let arq = a.config.join("motor/agentes.toml");
    let t = std::fs::read_to_string(&arq).unwrap();
    let (cabeca, entrada) = t.split_once("[[agente]]").unwrap();
    let exe = entrada
        .lines()
        .find(|l| l.starts_with("executavel = "))
        .unwrap()
        .trim_start_matches("executavel = ")
        .to_owned();
    let login = entrada
        .replace("id = \"falso\"", "id = \"falso-login\"")
        .replace("fornecedor = \"testes\"", "fornecedor = \"falsos\"")
        .replace(
            "tipos = [\"chave_api\"]\nlogin_no_agente_permitido = false",
            &format!("tipos = [\"chave_api\", \"login_no_agente\"]\nlogin_no_agente_permitido = true\nlogin = {{ executavel = {exe}, argumentos = [\"login\"] }}"),
        )
        .replace(
            "remover = [\"CHAVE_FALSA\"]",
            "remover = [\"CHAVE_FALSA\", \"ANTHROPIC_API_KEY\", \"ANTHROPIC_AUTH_TOKEN\", \"CLAUDE_CODE_OAUTH_TOKEN\", \"CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR\", \"FALSO_CONFIG_DIR\"]",
        );
    assert!(
        login.contains("falso-login")
            && login.contains("login_no_agente_permitido = true")
            && login.contains("ANTHROPIC_API_KEY")
    );
    let novo = format!("{cabeca}[[agente]]{entrada}\n[[agente]]{login}");
    let _ = std::fs::remove_file(&arq);
    std::fs::write(&arq, novo).unwrap();
    std::fs::set_permissions(&arq, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

fn politica(a: &Ambiente, liberar: bool) {
    a.politica(&format!(
        "pastas_permitidas = [{:?}]\n{}\npermitir_login_no_agente = {liberar}\n",
        a.projeto.display().to_string(),
        POLITICA_PADRAO.replace(
            "agentes_permitidos = [\"falso\"]",
            "agentes_permitidos = [\"falso\", \"falso-login\"]"
        )
    ));
}

fn pasta_do_perfil(a: &Ambiente, nome: &str) -> PathBuf {
    a.dados.join("motor/perfis").join(nome).join("config")
}

fn texto(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Cria o perfil de login com a política liberando e volta a política ao
/// valor pedido.
fn criar_perfil_login(a: &Ambiente, nome: &str) {
    politica(a, true);
    let r = a.rodar(
        &[
            "perfil",
            "criar",
            nome,
            "--agente",
            "falso-login",
            "--tipo",
            "login_no_agente",
        ],
        None,
    );
    assert!(r.status.success(), "perfil criar: {}", texto(&r));
}

/// Vigia inotify (libc, sem dependência nova) de tudo o que acontece num
/// arquivo ou pasta.
struct Vigia {
    fd: i32,
}

impl Vigia {
    fn novo() -> Vigia {
        // SAFETY: chamada de sistema sem ponteiros.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "inotify_init1");
        Vigia { fd }
    }

    fn vigiar(&self, p: &Path) {
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` vive até o fim da chamada.
        let w = unsafe { libc::inotify_add_watch(self.fd, c.as_ptr(), libc::IN_ALL_EVENTS) };
        assert!(w >= 0, "inotify_add_watch {}", p.display());
    }

    /// Os eventos que chegaram até aqui: `(máscara, nome)`.
    fn eventos(&self) -> Vec<(u32, String)> {
        let mut v = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: `buf` tem o tamanho passado.
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                return v;
            }
            let mut i = 0usize;
            while i < n as usize {
                // SAFETY: o núcleo escreve `inotify_event` alinhado no buffer.
                let ev = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(i).cast::<libc::inotify_event>())
                };
                let ini = i + std::mem::size_of::<libc::inotify_event>();
                let nome = String::from_utf8_lossy(&buf[ini..ini + ev.len as usize])
                    .trim_end_matches('\0')
                    .to_owned();
                v.push((ev.mask, nome));
                i = ini + ev.len as usize;
            }
        }
    }
}

impl Drop for Vigia {
    fn drop(&mut self) {
        // SAFETY: fd aberto por nós.
        unsafe { libc::close(self.fd) };
    }
}

const ROTEIRO_LOGIN: &str = r#"
exige_login = true
[[passo]]
quando = "oi"
acoes = [ { tipo = "texto", texto = "olá" } ]
"#;

fn inicios(a: &Ambiente) -> Vec<Value> {
    a.registro_agente()
        .into_iter()
        .filter(|r| r["tipo"] == "inicio")
        .collect()
}

/// Sem `permitir_login_no_agente` na política local: não cria perfil, não
/// abre o login do agente e não abre sessão (nada sobe).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_no_agente_recusado_sem_a_politica() {
    let mut a = Ambiente::novo("login-recusa").await;
    tabela_com_login(&a);
    a.roteiro(ROTEIRO_LOGIN);
    politica(&a, false);
    let r = a.rodar(
        &[
            "perfil",
            "criar",
            "l1",
            "--agente",
            "falso-login",
            "--tipo",
            "login_no_agente",
        ],
        None,
    );
    assert!(
        !r.status.success(),
        "criou perfil de login sem a política: {}",
        texto(&r)
    );
    assert!(
        texto(&r).contains("permitir_login_no_agente"),
        "{}",
        texto(&r)
    );
    // O agente "falso" (como a tabela padrão faz com quem não marca) não aceita o tipo.
    criar_perfil_login(&a, "l1");
    politica(&a, true);
    let r = a.rodar(
        &[
            "perfil",
            "criar",
            "l2",
            "--agente",
            "falso",
            "--tipo",
            "login_no_agente",
        ],
        None,
    );
    assert!(
        !r.status.success(),
        "agente sem login na tabela aceitou o tipo: {}",
        texto(&r)
    );
    politica(&a, false);
    let r = a.rodar(&["perfil", "login", "l1"], None);
    assert!(
        !r.status.success(),
        "abriu o login sem a política: {}",
        texto(&r)
    );
    assert!(
        !a.registro_agente().iter().any(|r| r["tipo"] == "login"),
        "o fluxo de login subiu"
    );
    a.subir().await;
    let r = a.cmd("sessao.abrir", json!({"agente": "falso-login", "perfil": "l1", "pasta": a.projeto, "modo": {"classe": "pergunta_sempre"}})).await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "perfil.tipo_nao_aceito", "{r}");
    assert_eq!(
        r["erro"]["detalhes"]["regra"], "permitir_login_no_agente",
        "{r}"
    );
    assert!(
        inicios(&a).is_empty(),
        "o agente subiu sem a política liberar"
    );
    // Chave de API continua sendo o padrão e abre normalmente.
    a.roteiro("");
    let s = a.abrir(json!({})).await;
    assert!(!s.is_empty());
}

/// Com a política liberando e sem login feito: a sessão não abre, e o
/// evento `conta.estado` diz que falta login. Quem diz é o agente
/// (`auth_required`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_no_agente_sem_login_nao_abre() {
    let mut a = Ambiente::novo("login-falta").await;
    tabela_com_login(&a);
    a.roteiro(ROTEIRO_LOGIN);
    criar_perfil_login(&a, "l1");
    a.subir().await;
    let r = a.cmd("sessao.abrir", json!({"agente": "falso-login", "perfil": "l1", "pasta": a.projeto, "modo": {"classe": "pergunta_sempre"}})).await;
    assert_eq!(r["ok"], false, "abriu sem login: {r}");
    assert_eq!(r["erro"]["codigo"], "perfil.sem_login", "{r}");
    let e = a
        .evento(Duration::from_secs(10), "conta.estado", |e| {
            e["nome"] == "conta.estado"
        })
        .await;
    assert_eq!(e["dados"]["perfil"], "l1");
    assert_eq!(e["dados"]["autenticado"], false);
    assert_eq!(e["dados"]["falta_login"], true);
    assert!(
        a.registro_agente().iter().any(|r| r["tipo"] == "sem_login"),
        "o agente não foi perguntado"
    );
    // Nenhuma sessão ficou aberta.
    let l = a.ler("sessao.listar", json!({})).await;
    assert_eq!(
        l["resultado"]["sessoes"].as_array().map(Vec::len),
        Some(0),
        "{l}"
    );
}

/// Com a política liberando: o login é o fluxo do agente (`motor perfil
/// login`), com o ambiente limpo e o terminal herdado; a sessão sobe
/// apontada para a pasta do perfil e sem variável de credencial; e o motor
/// não abre nada na pasta do perfil (isca vigiada por inotify).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_no_agente_sobe_na_pasta_do_perfil_sem_credencial() {
    let mut a = Ambiente::novo("login-sobe").await;
    tabela_com_login(&a);
    a.roteiro(ROTEIRO_LOGIN);
    criar_perfil_login(&a, "l1");
    let pasta = pasta_do_perfil(&a, "l1");
    assert!(pasta.is_dir());
    // Credenciais "do Claude" e do agente falso no ambiente do motor: nenhuma
    // pode chegar ao agente nem ao fluxo de login.
    a.env_extra = vec![
        (
            "ANTHROPIC_API_KEY".into(),
            "sk-ant-api03-isca-do-ambiente".into(),
        ),
        ("ANTHROPIC_AUTH_TOKEN".into(), "isca-auth-token".into()),
        ("CLAUDE_CODE_OAUTH_TOKEN".into(), "sk-ant-oat01-isca".into()),
        ("CHAVE_FALSA".into(), "sk-falsa-isca-do-ambiente".into()),
        ("FALSO_CONFIG_DIR".into(), "/outra/pasta".into()),
    ];
    // Uma chave esquecida no guarda do perfil: com login no agente, o motor
    // não a lê nem a entrega.
    let chave_esquecida = a.dados.join("motor/segredos/perfil-l1.chave");
    std::fs::write(&chave_esquecida, "sk-falsa-esquecida").unwrap();
    std::fs::set_permissions(
        &chave_esquecida,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();

    // O fluxo de login do próprio agente.
    let r = a.rodar(&["perfil", "login", "l1"], None);
    assert!(r.status.success(), "perfil login: {}", texto(&r));
    assert!(
        String::from_utf8_lossy(&r.stdout).contains("agente falso: login feito"),
        "a saída do agente não veio direto: {}",
        texto(&r)
    );
    let l = a
        .registro_agente()
        .into_iter()
        .find(|r| r["tipo"] == "login")
        .expect("o fluxo de login não subiu");
    assert_eq!(l["dados"]["pasta_config"], pasta.display().to_string());
    assert_eq!(
        l["dados"]["args"].as_array().unwrap()[1..],
        [json!("login")]
    );
    let amb: Vec<String> = serde_json::from_value(l["dados"]["ambiente"].clone()).unwrap();
    for v in [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CHAVE_FALSA",
        "XDG_CONFIG_HOME",
        "SSL_CERT_FILE",
    ] {
        assert!(
            !amb.iter().any(|n| n == v),
            "{v} chegou ao fluxo de login: {amb:?}"
        );
    }
    assert!(!amb.iter().any(|n| n.starts_with("MOTOR_")), "{amb:?}");
    // Entrada, saída e erro herdados: os canos são os deste teste, nenhum do motor.
    let fds: Vec<String> = serde_json::from_value(l["dados"]["fds"].clone()).unwrap();
    assert_eq!(fds.len(), 3);
    assert!(
        pasta.join("login-falso").exists(),
        "o agente não gravou o login dele"
    );

    // A isca e a vigia, depois do login e antes de o motor subir.
    std::fs::write(pasta.join("isca"), "isca\n").unwrap();
    let vigia = Vigia::novo();
    vigia.vigiar(&pasta);
    vigia.vigiar(&pasta.join("isca"));
    vigia.vigiar(&pasta.join("login-falso"));
    vigia.vigiar(&chave_esquecida);
    assert!(vigia.eventos().is_empty());

    politica(&a, true);
    a.subir().await;
    let s = a
        .abrir(json!({"agente": "falso-login", "perfil": "l1"}))
        .await;
    let t = a.enviar(&s, "oi").await["turno"]
        .as_str()
        .unwrap()
        .to_owned();
    a.fim_de_turno(&s, &t).await;
    let r = a.cmd("sessao.fechar", json!({"sessao": s})).await;
    assert_eq!(r["ok"], true, "{r}");
    // Um sinal de vida (lista os perfis) antes de olhar a vigia.
    let r = a.ler("no.estado", json!({})).await;
    assert_eq!(r["ok"], true, "{r}");
    let p: Vec<&Value> = r["resultado"]["perfis"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["nome"] == "l1")
        .collect();
    assert_eq!(p[0]["tipo"], "login_no_agente");
    assert_eq!(
        p[0]["estado"], "desconhecido",
        "o motor não olha a pasta para saber do login"
    );
    a.matar_motor().await;
    let ev = vigia.eventos();
    assert!(
        ev.is_empty(),
        "o motor mexeu na pasta do perfil ou na chave esquecida: {ev:?}"
    );

    let ini = inicios(&a);
    assert_eq!(ini.len(), 1, "{ini:?}");
    assert_eq!(
        ini[0]["dados"]["pasta_config"],
        pasta.display().to_string(),
        "o agente não foi apontado para a pasta do perfil"
    );
    assert_eq!(
        ini[0]["dados"]["sha256_credencial"],
        Value::Null,
        "o agente recebeu credencial"
    );
    let amb: Vec<String> = serde_json::from_value(ini[0]["dados"]["ambiente"].clone()).unwrap();
    for v in [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "CHAVE_FALSA",
    ] {
        assert!(!amb.iter().any(|n| n == v), "{v} chegou ao agente: {amb:?}");
    }
    // Nada das iscas nos eventos.
    let tudo = serde_json::to_string(&a.eventos()).unwrap();
    for isca in [
        "isca-do-ambiente",
        "sk-ant-oat01-isca",
        "isca-auth-token",
        "esquecida",
    ] {
        assert!(!tudo.contains(isca), "{isca} apareceu nos eventos");
    }
}

/// M-47: a lista de reserva não pode ter mais de um perfil de login de
/// assinatura do mesmo fornecedor (contando o da sessão). O mesmo perfil
/// com outro modelo, ou um perfil de chave de API, pode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserva_com_dois_logins_do_mesmo_fornecedor_e_recusada() {
    let mut a = Ambiente::novo("login-reserva").await;
    tabela_com_login(&a);
    criar_perfil_login(&a, "l1");
    criar_perfil_login(&a, "l2");
    let r = a.rodar(
        &["perfil", "criar", "k1", "--agente", "falso-login"],
        Some("sk-falsa-k1"),
    );
    assert!(r.status.success(), "{}", texto(&r));
    std::fs::write(pasta_do_perfil(&a, "l1").join("login-falso"), "x").unwrap();
    a.subir().await;
    let base = json!({"agente": "falso-login", "perfil": "l1", "pasta": a.projeto, "modo": {"classe": "pergunta_sempre"}});
    let com = |reserva: Value| {
        let mut d = base.clone();
        d["reserva"] = reserva;
        d
    };
    for reserva in [
        json!([{"perfil": "l2"}]),
        json!([{"perfil": "k1"}, {"perfil": "l2", "modelo": "outro"}]),
    ] {
        let r = a.cmd("sessao.abrir", com(reserva.clone())).await;
        assert_eq!(r["ok"], false, "aceitou {reserva}: {r}");
        assert_eq!(r["erro"]["codigo"], "sessao.reserva_invalida", "{r}");
        assert_eq!(r["erro"]["detalhes"]["fornecedor"], "falsos", "{r}");
    }
    assert!(
        inicios(&a).is_empty(),
        "o agente subiu com a reserva inválida"
    );
    for reserva in [
        json!([{"perfil": "l1", "modelo": "outro"}]),
        json!([{"perfil": "k1"}]),
    ] {
        let r = a.cmd("sessao.abrir", com(reserva.clone())).await;
        assert_eq!(r["ok"], true, "recusou {reserva}: {r}");
    }
}
