//! `orq-chave NOME -- comando`: roda um comando com um item do cofre no ambiente (F12).
//!
//! O agente roda `"$ORQ_MOTOR" orq-chave NOME -- comando args...`. Esse processo só manda o
//! pedido (nome, comando, pasta e o ambiente do próprio agente) pelo soquete `0600` da sessão,
//! numa pasta `0700`; o motor, do outro lado, confere o usuário de quem conecta
//! (`SO_PEERCRED`), pede o valor ao servidor (`chave.resolver`), que só entrega item com
//! `uso = processo`, liberado para a conversa e com a conversa sem leitura externa recente, e
//! audita a abertura. O motor roda o filho com `NOME=valor` só no ambiente dele, entrada fechada,
//! junta a saída e devolve redigida (valor exato, base64, URL e hex, mais as formas da máscara).
//! O valor passa a ser mascarado em tudo o que o motor grava ou manda.
//!
//! Limite conhecido: o filho roda com o mesmo usuário do agente, então um agente que quisesse
//! muito poderia ler o ambiente do filho enquanto ele roda. Por isso o item só vai a processo
//! quando o dono escolhe `uso = processo`, com o aviso na tela.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

use crate::caminhos::{self, Pastas};
use crate::mascara::Mascara;
use crate::nucleo::Motor;
use crate::sistema::ponte::{Atual as Local, PonteLocal};

/// Arquivo do soquete na pasta da sessão. Nome de servidor de ferramentas não tem `_`, então
/// não colide com as pontes MCP.
pub const ARQUIVO_SOQUETE: &str = "_orq-chave.sock";
/// Variável com o caminho do soquete, posta no ambiente do agente.
pub const VAR_SOQUETE: &str = "ORQ_CHAVE_SOQUETE";
/// Variável com o caminho do executável do motor, posta no ambiente do agente.
pub const VAR_MOTOR: &str = "ORQ_MOTOR";
/// Marca de runtime que o executor de scripts fixa por último no ambiente (`ORQ_RUNTIME=nucleo`).
pub const VAR_RUNTIME: &str = "ORQ_RUNTIME";
/// As variáveis `ORQ_*` que são do próprio núcleo. Um item do cofre com um destes nomes
/// trocaria, no filho, o executável que ele chama como motor, o soquete para onde ele manda o
/// pedido (que leva o ambiente inteiro) ou o modo em que os scripts rodam. São só estas três:
/// as outras `ORQ_*` são itens comuns do cofre (acesso do desktop, do gatilho, do backup).
pub const INTERNAS: [&str; 3] = [VAR_MOTOR, VAR_SOQUETE, VAR_RUNTIME];
/// Nomes exatos recusados, além das [`INTERNAS`]. Os seis primeiros são os que o motor fixa
/// no filho ou que o shell usa para achar comando e pasta. Os demais mudam o interpretador ou a
/// identidade do processo e são a lista que o executor de scripts recusa em `chaves_refs`
/// (`ENV_NAO_SECRETO_PROIBIDAS`, em `crates/agenda/src/c6/execucao.rs`): o que não entra no
/// ambiente de um script agendado também não entra por aqui. O motor não depende daquela crate
/// (M-60), então a lista é repetida; mudou lá, muda aqui.
const PROIBIDAS: [&str; 21] = [
    "PATH",
    "HOME",
    "IFS",
    "SHELL",
    "PWD",
    "MOTOR_SESSAO",
    "USER",
    "LOGNAME",
    "BASH_ENV",
    "ENV",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONHOME",
    "RUSTFLAGS",
    "GCONV_PATH",
    "SHELLOPTS",
    "PS4",
    "PERL5OPT",
    "RUBYOPT",
    "JAVA_TOOL_OPTIONS",
    "GIT_SSH_COMMAND",
];
/// Prefixos recusados: o carregador dinâmico (`LD_*`, `DYLD_*`) e o ambiente que o núcleo
/// entrega aos scripts (`NUCLEO_*`: endereço, arquivo do token, pasta de dados, cerca da
/// execução), os mesmos de `ENV_NAO_SECRETO_PREFIXOS_PROIBIDOS`.
const PREFIXOS_PROIBIDOS: [&str; 3] = ["LD_", "DYLD_", "NUCLEO_"];
/// Teto do pedido (o ambiente do agente vai junto).
pub const MAX_PEDIDO: usize = 512 * 1024;
/// Teto de cada saída do filho (o resto é cortado com aviso).
pub const MAX_SAIDA: usize = 1024 * 1024;
/// Prazo do filho.
pub const PRAZO_FILHO: Duration = Duration::from_secs(600);
/// Código de saída quando o motor recusa ou não consegue rodar.
pub const CODIGO_RECUSA: i32 = 125;

/// O que o cliente manda.
#[derive(Debug, Serialize, Deserialize)]
pub struct Pedido {
    pub nome: String,
    pub argv: Vec<String>,
    pub cwd: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// O que o motor devolve (uma linha JSON).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Resposta {
    #[serde(default)]
    pub codigo: i32,
    #[serde(default)]
    pub saida: String,
    #[serde(default)]
    pub erro: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recusa: Option<String>,
}

impl Resposta {
    fn recusa(msg: impl Into<String>) -> Self {
        Resposta {
            codigo: CODIGO_RECUSA,
            recusa: Some(msg.into()),
            ..Resposta::default()
        }
    }
}

/// Nome de variável aceito: `[A-Z_][A-Z0-9_]*`, até 64, e fora das que mudam o carregador, o
/// caminho de busca ou o interpretador ([`PROIBIDAS`], [`PREFIXOS_PROIBIDOS`]) e das três do
/// próprio núcleo ([`INTERNAS`]). `ORQ_*` não é recusado por prefixo: só as internas, pelo nome
/// exato, para as chaves `ORQ_*` do cofre chegarem ao processo.
pub fn nome_valido(nome: &str) -> bool {
    let mut b = nome.bytes();
    (1..=64).contains(&nome.len())
        && b.next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == b'_')
        && b.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        && !PROIBIDAS.contains(&nome)
        && !INTERNAS.contains(&nome)
        && !PREFIXOS_PROIBIDOS.iter().any(|p| nome.starts_with(p))
}

/// Texto da recusa de nome, igual nos dois lados (motor e cliente).
pub const RECUSA_NOME: &str = "nome inválido: use letras maiúsculas, dígitos e _ (sem PATH, HOME, \
     LD_*, DYLD_*, NUCLEO_* e sem as internas ORQ_MOTOR, ORQ_CHAVE_SOQUETE e ORQ_RUNTIME)";

/// Nome do executável (sem pasta), para a auditoria e a regra do item.
pub fn nome_do_executavel(argv0: &str) -> Option<String> {
    let base = Path::new(argv0).file_name()?.to_str()?.to_owned();
    (!base.is_empty() && base.len() <= 80 && !base.contains([' ', '\\']) && base.is_ascii())
        .then_some(base)
}

pub fn caminho_soquete(pastas: &Pastas, sessao: &str) -> PathBuf {
    pastas.soquetes(sessao).join(ARQUIVO_SOQUETE)
}

/// Variantes do valor que a saída redige: exato, base64 (com e sem `=`, e a de URL), URL e hex.
pub fn variantes(valor: &str) -> Vec<String> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    let mut v = vec![valor.to_owned()];
    let b64 = STANDARD.encode(valor.as_bytes());
    v.push(b64.trim_end_matches('=').to_owned());
    v.push(b64);
    v.push(URL_SAFE_NO_PAD.encode(valor.as_bytes()));
    let url: String = valor
        .bytes()
        .map(|c| {
            if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
                (c as char).to_string()
            } else {
                format!("%{c:02X}")
            }
        })
        .collect();
    v.push(url);
    v.push(valor.bytes().map(|c| format!("{c:02x}")).collect());
    v.sort();
    v.dedup();
    v
}

/// Redige a saída do filho: as variantes do valor e o que a máscara do motor já conhece.
pub fn redigir(mascara: &Mascara, texto: &str) -> String {
    mascara.texto(texto).unwrap_or_else(|| texto.to_owned())
}

/// Liga o soquete da sessão. As tarefas caem com `ponte::parar`.
pub fn iniciar(m: Arc<Motor>, sessao: &str) -> std::io::Result<()> {
    caminhos::criar_pasta_privada(&m.pastas.execucao)?;
    caminhos::criar_pasta_privada(&m.pastas.execucao.join("s"))?;
    caminhos::criar_pasta_privada(&m.pastas.soquetes(sessao))?;
    let ouvinte = Local::ouvir(&caminho_soquete(&m.pastas, sessao))?;
    let sessao_s = sessao.to_owned();
    let aceitar = tokio::spawn(async move {
        loop {
            let Ok(s) = Local::aceitar(&ouvinte).await else {
                break;
            };
            if Local::conferir_par(&s).is_err() {
                continue;
            }
            tokio::spawn(atender(m.clone(), sessao_s.clone(), s));
        }
    });
    crate::ponte::guardar_tarefa(sessao, aceitar.abort_handle());
    Ok(())
}

async fn atender(m: Arc<Motor>, sessao: String, s: <Local as PonteLocal>::Fluxo) {
    let (r, mut w) = tokio::io::split(s);
    let mut linha = String::new();
    let lido = BufReader::new(r.take(MAX_PEDIDO as u64))
        .read_line(&mut linha)
        .await;
    let resposta = match lido {
        Ok(n) if n > 0 && linha.ends_with('\n') => match serde_json::from_str::<Pedido>(&linha) {
            Ok(p) => rodar(&m, &sessao, p).await,
            Err(_) => Resposta::recusa("pedido mal formado"),
        },
        _ => Resposta::recusa("pedido grande demais ou incompleto"),
    };
    if let Ok(t) = serde_json::to_string(&resposta) {
        let _ = w.write_all(format!("{t}\n").as_bytes()).await;
    }
}

/// O que o motor confere antes de pedir o valor ao servidor: o nome da variável, o executável e
/// a pasta. É a trava que vale: o cliente confere o nome também, mas qualquer processo do dono
/// escreve no soquete sem passar por ele.
fn conferir_pedido(p: &Pedido) -> Result<(String, PathBuf), Resposta> {
    if !nome_valido(&p.nome) {
        return Err(Resposta::recusa(RECUSA_NOME));
    }
    let Some(exe) = p.argv.first().and_then(|a| nome_do_executavel(a)) else {
        return Err(Resposta::recusa("comando ausente ou inválido depois de --"));
    };
    let cwd = PathBuf::from(&p.cwd);
    if !cwd.is_absolute() || !cwd.is_dir() {
        return Err(Resposta::recusa("pasta de trabalho inválida"));
    }
    Ok((exe, cwd))
}

async fn rodar(m: &Arc<Motor>, sessao: &str, p: Pedido) -> Resposta {
    let (exe, cwd) = match conferir_pedido(&p) {
        Ok(conferido) => conferido,
        Err(recusa) => return recusa,
    };
    let r = m
        .pedir_ao_servidor(
            "chave.resolver",
            json!({"sessao": sessao, "nome": p.nome, "executavel": exe}),
            Duration::from_secs(15),
        )
        .await;
    let valor = match r {
        Ok(v) => match v["valor"].as_str() {
            Some(s) => Zeroizing::new(s.to_owned()),
            None => return Resposta::recusa("resposta do servidor sem valor"),
        },
        Err(e) => return Resposta::recusa(redigir(&m.mascara, &e.mensagem)),
    };
    for v in variantes(&valor) {
        m.mascara.registrar(&v);
    }

    let Some((programa, argumentos)) = p.argv.split_first() else {
        return Resposta::recusa("comando ausente depois de --");
    };
    let mut cmd = tokio::process::Command::new(programa);
    cmd.args(argumentos)
        .current_dir(&cwd)
        .env_clear()
        .envs(p.env.iter().filter(|(k, _)| {
            k.as_str() != p.nome && k.as_str() != VAR_SOQUETE && !k.starts_with("LD_")
        }))
        .env("MOTOR_SESSAO", sessao)
        .env(&p.nome, valor.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    drop(valor);
    // É comando da conversa, mas quem abre é o motor.
    #[cfg(target_os = "linux")]
    crate::sistema::processos::linux::ceder_cpu(cmd.as_std_mut());
    let mut filho = match cmd.spawn() {
        Ok(f) => f,
        Err(e) => return Resposta::recusa(format!("não deu para rodar {exe}: {e}")),
    };
    let (Some(out), Some(err)) = (filho.stdout.take(), filho.stderr.take()) else {
        return Resposta::recusa("sem as saídas do filho");
    };
    let juntar = async {
        let (a, b) = tokio::join!(ler_ate(out), ler_ate(err));
        let st = filho.wait().await;
        (a, b, st)
    };
    match tokio::time::timeout(PRAZO_FILHO, juntar).await {
        Ok((saida, erro, st)) => Resposta {
            codigo: st.ok().and_then(|s| s.code()).unwrap_or(CODIGO_RECUSA),
            saida: redigir(&m.mascara, &saida),
            erro: redigir(&m.mascara, &erro),
            recusa: None,
        },
        Err(_) => Resposta::recusa(format!(
            "{exe} passou de {} s e foi encerrado",
            PRAZO_FILHO.as_secs()
        )),
    }
}

async fn ler_ate(mut r: impl tokio::io::AsyncRead + Unpin) -> String {
    let mut buf = Vec::new();
    let mut pedaco = [0u8; 16 * 1024];
    let mut cortou = false;
    loop {
        match r.read(&mut pedaco).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let cabe = MAX_SAIDA.saturating_sub(buf.len()).min(n);
                buf.extend_from_slice(&pedaco[..cabe]);
                cortou |= cabe < n;
            }
        }
    }
    let mut s = String::from_utf8_lossy(&buf).into_owned();
    if cortou {
        s.push_str("\n[orq-chave: saída cortada em 1 MiB]\n");
    }
    s
}

/// Lado do agente: `motor orq-chave NOME -- comando args...`. Devolve o código de saída.
pub fn rodar_cliente(args: &[String]) -> Result<i32, String> {
    use std::io::Write;
    let uso = "uso: orq-chave NOME -- comando [args...]";
    let (nome, resto) = match args {
        [nome, sep, resto @ ..] if sep == "--" && !resto.is_empty() => (nome, resto),
        _ => return Err(uso.to_owned()),
    };
    if !nome_valido(nome) {
        return Err(format!("{RECUSA_NOME}; recebido: {nome}"));
    }
    let soquete = match std::env::var_os(VAR_SOQUETE) {
        Some(p) => PathBuf::from(p),
        None => {
            let sessao = std::env::var("MOTOR_SESSAO")
                .map_err(|_| "fora de uma sessão do motor (sem ORQ_CHAVE_SOQUETE)".to_owned())?;
            caminho_soquete(&Pastas::do_ambiente()?, &sessao)
        }
    };
    let pedido = Pedido {
        nome: nome.clone(),
        argv: resto.to_vec(),
        cwd: std::env::current_dir()
            .map_err(|e| format!("sem a pasta atual: {e}"))?
            .to_string_lossy()
            .into_owned(),
        env: std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect(),
    };
    let texto = serde_json::to_string(&pedido).map_err(|e| e.to_string())?;
    // Pela mesma abstração das pontes (soquete Unix no Linux, pipe nomeado no Windows).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let linha = rt.block_on(async {
        let mut s = Local::conectar(&soquete)
            .await
            .map_err(|e| format!("sem o soquete do cofre: {e}"))?;
        s.write_all(format!("{texto}\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut linha = String::new();
        BufReader::new(s)
            .read_line(&mut linha)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<String, String>(linha)
    })?;
    let r: Resposta =
        serde_json::from_str(&linha).map_err(|_| "resposta do motor ilegível".to_owned())?;
    if let Some(msg) = r.recusa {
        return Err(msg);
    }
    let _ = std::io::stdout().write_all(r.saida.as_bytes());
    let _ = std::io::stderr().write_all(r.erro.as_bytes());
    Ok(r.codigo)
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn nomes() {
        for ok in ["API_KEY", "_X", "TOKEN2"] {
            assert!(nome_valido(ok), "{ok}");
        }
        for ruim in [
            "",
            "api_key",
            "1X",
            "PATH",
            "LD_PRELOAD",
            "ORQ_MOTOR",
            "A-B",
            "MOTOR_SESSAO",
        ] {
            assert!(!nome_valido(ruim), "{ruim}");
        }
        assert_eq!(nome_do_executavel("/usr/bin/gh").as_deref(), Some("gh"));
        assert_eq!(nome_do_executavel("npx").as_deref(), Some("npx"));
        assert!(nome_do_executavel("/").is_none());
    }

    /// As chaves `ORQ_*` do cofre passam; só as três do núcleo são recusadas, pelo nome exato.
    #[test]
    fn orq_so_recusa_as_internas() {
        for ok in [
            "ORQ_DESKTOP_ACCESS_ID",
            "ORQ_DESKTOP_ACCESS_SECRET",
            "ORQ_GATILHO_ACCESS_ID",
            "ORQ_GATILHO_ACCESS_SECRET",
            "ORQ_BACKUP_CHAVE",
            "ORQ_BACKUP_R2_BUCKET",
            "ORQ_BACKUP_R2_ENDPOINT",
            "ORQ_BACKUP_R2_KEY_ID",
            "ORQ_BACKUP_R2_SECRET",
            // Vizinhas das internas: o nome exato é que conta.
            "ORQ_",
            "ORQ_MOTOR_2",
            "ORQ_MOTORES",
            "ORQ_CHAVE_SOQUETE_X",
            "ORQ_CHAVE",
            "ORQ_RUNTIME_ALVO",
            "X_ORQ_MOTOR",
        ] {
            assert!(nome_valido(ok), "{ok}");
        }
        assert_eq!(INTERNAS, ["ORQ_MOTOR", "ORQ_CHAVE_SOQUETE", "ORQ_RUNTIME"]);
        for interna in INTERNAS {
            assert!(!nome_valido(interna), "{interna}");
        }
        // Caixa e separador não dão a volta: fora do formato, o nome nem chega às listas.
        for ruim in [
            "orq_motor",
            "Orq_Motor",
            "ORQ_MOTOR ",
            " ORQ_MOTOR",
            "ORQ_MOTOR\n",
            "ORQ-MOTOR",
        ] {
            assert!(!nome_valido(ruim), "{ruim:?}");
        }
    }

    /// O que o executor de scripts recusa em `chaves_refs` também não entra por aqui: carregador,
    /// interpretador, identidade do processo e o ambiente `NUCLEO_*` dos scripts.
    #[test]
    fn carregador_interprete_e_ambiente_do_nucleo_recusados() {
        for ruim in [
            "PATH",
            "HOME",
            "IFS",
            "SHELL",
            "PWD",
            "MOTOR_SESSAO",
            "USER",
            "LOGNAME",
            "BASH_ENV",
            "ENV",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "PYTHONHOME",
            "RUSTFLAGS",
            "GCONV_PATH",
            "SHELLOPTS",
            "PS4",
            "PERL5OPT",
            "RUBYOPT",
            "JAVA_TOOL_OPTIONS",
            "GIT_SSH_COMMAND",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "LD_AUDIT",
            "LD_",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "DYLD_",
            "NUCLEO_URL",
            "NUCLEO_TOKEN_ARQUIVO",
            "NUCLEO_DADOS_DIR",
            "NUCLEO_AREA",
            "NUCLEO_FENCING_TOKEN",
            "NUCLEO_",
        ] {
            assert!(!nome_valido(ruim), "{ruim}");
        }
        // O prefixo é do começo do nome, e sem o `_` não é prefixo.
        for ok in [
            "MEU_LD_PRELOAD",
            "LD",
            "DYLD",
            "NUCLEO",
            "NUCLEOS_URL",
            "X_NUCLEO_URL",
            "GIT_TOKEN",
            "NODE_ENV",
            "PATH_EXTRA",
            "HOMEPAGE",
        ] {
            assert!(nome_valido(ok), "{ok}");
        }
        // A recusa diz o que não vale, sem repetir a regra antiga do prefixo `ORQ_*`.
        assert!(RECUSA_NOME.contains("ORQ_MOTOR"));
        assert!(RECUSA_NOME.contains("NUCLEO_*"));
        assert!(!RECUSA_NOME.contains("ORQ_*"));
    }

    /// A trava do motor (antes de pedir o valor ao servidor): `ORQ_*` do cofre passa, as internas
    /// e as demais proibidas saem com a recusa de nome, mesmo que o pedido venha direto no soquete.
    #[test]
    fn motor_confere_o_nome_antes_de_pedir_o_valor() {
        let pedido = |nome: &str| Pedido {
            nome: nome.to_owned(),
            argv: vec!["/usr/bin/true".to_owned()],
            cwd: "/".to_owned(),
            env: BTreeMap::new(),
        };
        for ok in ["ORQ_DESKTOP_ACCESS_ID", "ORQ_BACKUP_R2_SECRET", "API_KEY"] {
            let (exe, cwd) = conferir_pedido(&pedido(ok)).unwrap();
            assert_eq!(exe, "true", "{ok}");
            assert_eq!(cwd, PathBuf::from("/"), "{ok}");
        }
        for ruim in [
            "ORQ_MOTOR",
            "ORQ_CHAVE_SOQUETE",
            "ORQ_RUNTIME",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "NUCLEO_URL",
            "NODE_OPTIONS",
            "PATH",
        ] {
            let r = conferir_pedido(&pedido(ruim)).unwrap_err();
            assert_eq!(r.codigo, CODIGO_RECUSA, "{ruim}");
            assert_eq!(r.recusa.as_deref(), Some(RECUSA_NOME), "{ruim}");
            assert!(r.saida.is_empty() && r.erro.is_empty(), "{ruim}");
        }
        // Nome bom com comando ou pasta ruins continua recusado, pelo motivo certo.
        let mut sem_comando = pedido("ORQ_DESKTOP_ACCESS_ID");
        sem_comando.argv.clear();
        let r = conferir_pedido(&sem_comando).unwrap_err();
        assert_eq!(
            r.recusa.as_deref(),
            Some("comando ausente ou inválido depois de --")
        );
        let mut pasta_relativa = pedido("ORQ_DESKTOP_ACCESS_ID");
        pasta_relativa.cwd = "relativa".to_owned();
        let r = conferir_pedido(&pasta_relativa).unwrap_err();
        assert_eq!(r.recusa.as_deref(), Some("pasta de trabalho inválida"));
    }

    /// O cliente recusa o nome antes de procurar soquete ou sessão, com o texto que diz o que
    /// não vale e o nome recebido. O caminho que aceita, com o motor de verdade, está em
    /// `tests/orq_chave_nomes.rs`.
    #[test]
    fn cliente_recusa_interna_antes_do_soquete() {
        for interna in INTERNAS {
            let e = rodar_cliente(&[interna.to_owned(), "--".into(), "true".into()]).unwrap_err();
            assert!(e.starts_with("nome inválido"), "{interna}: {e}");
            assert!(e.ends_with(&format!("recebido: {interna}")), "{e}");
        }
        for ruim in ["NUCLEO_URL", "LD_PRELOAD", "NODE_OPTIONS"] {
            let e = rodar_cliente(&[ruim.to_owned(), "--".into(), "true".into()]).unwrap_err();
            assert!(e.starts_with("nome inválido"), "{ruim}: {e}");
        }
    }

    #[test]
    fn variantes_e_redacao() {
        let valor = "valor-de-teste-123/+";
        let m = Mascara::nova();
        for v in variantes(valor) {
            m.registrar(&v);
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(valor);
        let hex: String = valor.bytes().map(|c| format!("{c:02x}")).collect();
        let t = format!("a {valor} b {b64} c valor-de-teste-123%2F%2B d {hex}");
        let r = redigir(&m, &t);
        assert!(!r.contains("valor-de-teste"), "{r}");
        assert!(!r.contains(&b64), "{r}");
        assert!(!r.contains(&hex), "{r}");
    }

    /// O filho recebe o valor no ambiente; a saída volta redigida; sem `--` é recusado.
    #[tokio::test]
    async fn filho_imprime_o_valor_e_a_saida_volta_redigida() {
        let m = Mascara::nova();
        let valor = "segredo-falso-de-teste-0001";
        for v in variantes(valor) {
            m.registrar(&v);
        }
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args([
            "-c",
            "printf '%s\\n' \"$CHAVE_T\"; printf '%s' \"$CHAVE_T\" >&2",
        ])
        .env_clear()
        .env("CHAVE_T", valor)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut f = cmd.spawn().unwrap();
        let (a, b) = tokio::join!(
            ler_ate(f.stdout.take().unwrap()),
            ler_ate(f.stderr.take().unwrap())
        );
        assert!(f.wait().await.unwrap().success());
        assert!(a.contains(valor) && b.contains(valor));
        let (a, b) = (redigir(&m, &a), redigir(&m, &b));
        assert!(!a.contains(valor) && !b.contains(valor));
        assert!(a.contains(crate::mascara::MARCA_CREDENCIAL));

        assert!(rodar_cliente(&["API_KEY".into(), "gh".into()]).is_err());
        assert!(rodar_cliente(&["API_KEY".into(), "--".into()]).is_err());
    }
}
