//! Tarefas remotas persistentes e desanexadas (`C13-21`).
//!
//! 1. Um comando fixo cria `${XDG_RUNTIME_DIR}/orq-tarefas/<id>` ou
//!    `${HOME}/.cache/orq-tarefas/<id>` em `0700` (sem nome previsível em `/tmp`; `mktemp -d`
//!    só se o `HOME` não aceitar escrita).
//! 2. Por SFTP vão o comando (`cmd`, `0600`), a pasta (`cwd`, opcional) e o wrapper fixo
//!    (`run.sh`, `0700`). O texto do agente nunca entra em `sh -c "..."`: fica num arquivo.
//! 3. `setsid -f` solta o wrapper, que segura `flock` em `lock` a vida toda, grava
//!    `pgid` + `starttime` (campo 22 de `/proc/self/stat`) em `meta`, drena `stdout`/`stderr`
//!    por FIFOs em coletores que guardam até `16 MiB` e continuam lendo o resto sem guardar
//!    (o processo nunca recebe `SIGPIPE`; `stdbuf -o0` quando existe, para a cauda aparecer
//!    com a tarefa viva) e grava o código de saída em `rc` (`rc.tmp` → `rc`).
//! 4. `ver` reconcilia (`rc` → `concluida`/`erro`; `flock` ocupado + mesmo `starttime` →
//!    `rodando`; sem `meta` só vale `rodando` (iniciando) até `15 s` depois do `run.sh`, depois
//!    `desconhecida`) e lê no máximo `64 KiB` da cauda dos logs, redigida; quando o log é maior que
//!    a cauda, o começo cortado é descartado ([`aparar_inicio_cortado`]) antes do redator.
//! 0. Sem `flock` ou `setsid` no servidor a tarefa não nasce: `501 servidor.tarefa_sem_suporte`.
//!    Saída antecipada do wrapper (`70`) grava `rc`; `75` (outro wrapper já segura o `flock`)
//!    não grava, para não pisar no estado da instância viva.
//! 5. `parar` só sinaliza o grupo se `rc` não existe, o `flock` está ocupado e o `starttime` do
//!    `pgid` (`> 1`) bate (imune a reuso de PGID): `TERM`, até `3 s`, `KILL`. Sempre
//!    `kill -SINAL -<pgid>`, sem `--`: o `kill` embutido do `dash` e do `busybox` recusa `--` e
//!    falharia calado.

use std::time::Duration;

use nucleo_fundacao::recusa::Recusa;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use tokio::io::AsyncWriteExt;

use crate::dominio::modelo::{EstadoTarefa, sha256_hex};
use crate::dominio::politica_comandos::planejar_comando_somente_leitura;
use crate::dominio::redator::{
    ResultadoRedacao, TETO_SAIDA_AGENTE_CHARS, TETO_SAIDA_BRUTA_BYTES, aparar_inicio_cortado,
    redigir_e_truncar, redigir_segredos,
};
use crate::dominio::sftp_e_tuneis::validar_caminho_leitura_comando;
use crate::execucao::validar_caminhos_sftp_somente_leitura;
use crate::pool::Emprestimo;
use crate::terminal::citar_posix;
use crate::transporte::{ErroSsh, SessaoSsh, exec_fixo};

/// Teto de cada log remoto (`16 MiB`).
pub const TETO_LOG_REMOTO: u64 = 16 * 1024 * 1024;
/// Cauda lida de cada log em `ver`.
pub const CAUDA_LOG_BYTES: usize = 64 * 1024;
/// Teto do texto do comando.
pub const MAX_COMANDO_TAREFA_BYTES: usize = 64 * 1024;

/// Wrapper POSIX fixo (nenhum texto de agente aqui dentro).
pub const WRAPPER: &str = r#"#!/bin/sh
d=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P) || exit 70
umask 077
falhou() { printf '%s\n' "$1" > "$d/rc.tmp" && mv -f "$d/rc.tmp" "$d/rc"; exit "$1"; }
exec 9>"$d/lock" || falhou 70
flock -n 9 || exit 75
st=$(sed -e 's/^.*) //' "/proc/$$/stat" 2>/dev/null | cut -d' ' -f20)
[ -n "$st" ] || st=$(ps -o lstart= -p "$$" 2>/dev/null | tr -s ' ' '_')
printf '%s %s\n' "$$" "$st" > "$d/meta.tmp" && mv -f "$d/meta.tmp" "$d/meta"
rm -f "$d/o.fifo" "$d/e.fifo"
mkfifo -m 600 "$d/o.fifo" "$d/e.fifo" || falhou 70
if command -v stdbuf >/dev/null 2>&1; then sb="stdbuf -o0"; else sb=; fi
{ $sb head -c 16777216 > "$d/out.log"; cat > /dev/null; } < "$d/o.fifo" 9>&- &
{ $sb head -c 16777216 > "$d/err.log"; cat > /dev/null; } < "$d/e.fifo" 9>&- &
rc=
if [ -s "$d/cwd" ]; then
  alvo=$(cat "$d/cwd")
  cd -- "$alvo" 2>/dev/null || rc=71
fi
if [ -z "$rc" ]; then
  sh "$d/cmd" > "$d/o.fifo" 2> "$d/e.fifo" < /dev/null 9>&-
  rc=$?
else
  printf 'cwd inacessivel\n' > "$d/e.fifo"
  : > "$d/o.fifo"
fi
wait
printf '%s\n' "$rc" > "$d/rc.tmp" && mv -f "$d/rc.tmp" "$d/rc"
rm -f "$d/o.fifo" "$d/e.fifo"
"#;

/// O `rc` é conferido de novo no fim: o wrapper grava `rc` antes de sair e soltar o `flock`, então
/// uma tarefa que termina entre a primeira conferência e a do `flock` não vira `desconhecida`.
const ESTADO_SH: &str = r#"if [ -f "$d/rc" ]; then printf 'rc %s\n' "$(cat "$d/rc")"; exit 0; fi
if ! read pg st < "$d/meta" 2>/dev/null; then
  m=$(stat -c %Y "$d/run.sh" 2>/dev/null || stat -f %m "$d/run.sh" 2>/dev/null)
  case "$m" in
    ''|*[!0-9]*) if [ -n "$(find "$d/run.sh" -mmin -1 2>/dev/null)" ]; then echo iniciando; else echo desconhecida; fi;;
    *) if [ $(( $(date +%s) - m )) -le 15 ]; then echo iniciando; else echo desconhecida; fi;;
  esac
  exit 0
fi
case "$pg" in ''|*[!0-9]*) echo desconhecida; exit 0;; esac
[ "$pg" -gt 1 ] || { echo desconhecida; exit 0; }
atual=$(sed -e 's/^.*) //' "/proc/$pg/stat" 2>/dev/null | cut -d' ' -f20)
[ -n "$atual" ] || atual=$(ps -o lstart= -p "$pg" 2>/dev/null | tr -s ' ' '_')
if [ -n "$st" ] && [ "$atual" = "$st" ] && ! flock -n "$d/lock" true 2>/dev/null; then
  vivo=1
else
  vivo=0
fi
if [ "$vivo" != 1 ] && [ -f "$d/rc" ]; then printf 'rc %s\n' "$(cat "$d/rc")"; exit 0; fi
"#;

/// Identificador `stf_<8..=40 [a-z0-9]>`.
pub fn validar_id_tarefa(id: &str) -> Result<(), Recusa> {
    let ok = id.strip_prefix("stf_").is_some_and(|r| {
        (8..=40).contains(&r.len())
            && r.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    });
    if ok {
        Ok(())
    } else {
        Err(Recusa::entrada_invalida("servidor.tarefa_id_invalido"))
    }
}

/// Diretório remoto devolvido pelo passo 1: absoluto, só `[A-Za-z0-9._/-]`, sem `..`.
pub fn validar_diretorio_remoto(dir: &str) -> Result<(), Recusa> {
    let ok = dir.starts_with('/')
        && dir.len() <= 1024
        && !dir.split('/').any(|s| s == "..")
        && dir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(Recusa::nova(502, "servidor.tarefa_diretorio_invalido"))
    }
}

/// Comando como vai para `servidores_ssh_tarefas.comando` (já redigido) e o `sha256` do
/// comando real executado (`C13-21.2`).
pub fn comando_para_registro(comando: &str, segredos: &[(&str, &str)]) -> (String, String) {
    let (redigido, _) = redigir_segredos(comando, segredos);
    (redigido, sha256_hex(comando.as_bytes()))
}

/// Tarefa iniciada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarefaIniciada {
    pub tarefa_id: String,
    pub diretorio_remoto: String,
}

/// Estado reconciliado de uma tarefa.
#[derive(Debug, Clone)]
pub struct VisaoTarefa {
    pub estado: EstadoTarefa,
    pub codigo_saida: Option<i32>,
    pub stdout: ResultadoRedacao,
    pub stderr: ResultadoRedacao,
}

async fn sftp_de(sessao: &SessaoSsh) -> Result<SftpSession, ErroSsh> {
    let canal = sessao.canal_sessao().await?;
    canal
        .request_subsystem(true, "sftp")
        .await
        .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.sftp_indisponivel")))?;
    SftpSession::new(canal.into_stream())
        .await
        .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.sftp_indisponivel")))
}

async fn gravar_novo(
    sftp: &SftpSession,
    caminho: &str,
    modo: u32,
    conteudo: &[u8],
) -> Result<(), ErroSsh> {
    let attrs = FileAttributes {
        permissions: Some(modo),
        ..Default::default()
    };
    let mut f = sftp
        .open_with_flags_and_attributes(
            caminho,
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
            attrs,
        )
        .await
        .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.tarefa_preparo_falhou")))?;
    f.write_all(conteudo)
        .await
        .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.tarefa_preparo_falhou")))?;
    f.shutdown()
        .await
        .map_err(|_| ErroSsh::from(Recusa::nova(502, "servidor.tarefa_preparo_falhou")))?;
    // Alguns servidores aplicam o `umask` no `open`: o modo vale de novo pelo `setstat`.
    let attrs = FileAttributes {
        permissions: Some(modo),
        ..Default::default()
    };
    let _ = sftp.set_metadata(caminho, attrs).await;
    Ok(())
}

fn prazo_exec() -> Duration {
    Duration::from_secs(20)
}

/// Inicia a tarefa. `cwd` chega já conferido por `realpath` contra `pastas_permitidas`.
pub async fn iniciar(
    emprestimo: &Emprestimo,
    tarefa_id: &str,
    comando: &str,
    cwd: Option<&str>,
) -> Result<TarefaIniciada, ErroSsh> {
    validar_id_tarefa(tarefa_id)?;
    if comando.trim().is_empty()
        || comando.len() > MAX_COMANDO_TAREFA_BYTES
        || comando.contains('\0')
    {
        return Err(ErroSsh::from(Recusa::entrada_invalida(
            "servidor.comando_invalido",
        )));
    }
    if let Some(c) = cwd
        && (!c.starts_with('/')
            || c.split('/').any(|s| s == "..")
            || c.chars().any(char::is_control))
    {
        return Err(ErroSsh::from(Recusa::entrada_invalida(
            "servidor.cwd_invalido",
        )));
    }
    let sessao = emprestimo.sessao();
    let preparo = format!(
        "command -v flock >/dev/null 2>&1 && command -v setsid >/dev/null 2>&1 || exit 69; \
         umask 077; b=\"${{XDG_RUNTIME_DIR:-}}\"; \
         if [ -n \"$b\" ] && [ -d \"$b\" ] && [ -w \"$b\" ]; then b=\"$b/orq-tarefas\"; \
         else b=\"$HOME/.cache/orq-tarefas\"; fi; \
         if mkdir -p \"$b\" 2>/dev/null && chmod 700 \"$b\" && mkdir -m 700 \"$b/{id}\" 2>/dev/null; then d=\"$b/{id}\"; \
         else d=$(mktemp -d) || exit 70; fi; printf '%s' \"$d\"",
        id = tarefa_id
    );
    let (codigo, saida) = exec_fixo(sessao, &preparo, 4096, prazo_exec()).await?;
    let dir = String::from_utf8_lossy(&saida).trim().to_owned();
    if codigo == Some(69) {
        return Err(ErroSsh::from(Recusa::nova(
            501,
            "servidor.tarefa_sem_suporte",
        )));
    }
    if codigo != Some(0) {
        return Err(ErroSsh::from(Recusa::nova(
            502,
            "servidor.tarefa_preparo_falhou",
        )));
    }
    validar_diretorio_remoto(&dir)?;

    let sftp = sftp_de(sessao).await?;
    gravar_novo(&sftp, &format!("{dir}/cmd"), 0o600, comando.as_bytes()).await?;
    if let Some(c) = cwd {
        gravar_novo(&sftp, &format!("{dir}/cwd"), 0o600, c.as_bytes()).await?;
    }
    gravar_novo(&sftp, &format!("{dir}/run.sh"), 0o700, WRAPPER.as_bytes()).await?;
    let _ = sftp.close().await;

    let run = citar_posix(&format!("{dir}/run.sh"));
    let disparo = format!(
        "command -v setsid >/dev/null 2>&1 || exit 69; \
         if setsid -f true 2>/dev/null; then setsid -f /bin/sh {run} </dev/null >/dev/null 2>&1; \
         else (setsid /bin/sh {run} </dev/null >/dev/null 2>&1 &); fi; echo ok"
    );
    let (codigo, _) = exec_fixo(sessao, &disparo, 64, prazo_exec()).await?;
    if codigo == Some(69) {
        return Err(ErroSsh::from(Recusa::nova(
            501,
            "servidor.tarefa_sem_suporte",
        )));
    }
    if codigo != Some(0) {
        return Err(ErroSsh::from(Recusa::nova(
            502,
            "servidor.tarefa_disparo_falhou",
        )));
    }
    Ok(TarefaIniciada {
        tarefa_id: tarefa_id.to_owned(),
        diretorio_remoto: dir,
    })
}

/// `somente_leitura` (`C13-25`) para tarefas, simétrico a
/// [`crate::execucao::executar_somente_leitura`]: o parser léxico, a reescrita canônica e a
/// resolução SFTP decidem antes de criar a tarefa (`403 servidor.somente_leitura`).
pub async fn iniciar_somente_leitura(
    emprestimo: &Emprestimo,
    tarefa_id: &str,
    comando: &str,
    cwd: Option<&str>,
    pastas_permitidas: &[String],
) -> Result<TarefaIniciada, ErroSsh> {
    validar_id_tarefa(tarefa_id)?;
    let plano = planejar_comando_somente_leitura(comando, pastas_permitidas)?;
    if let Some(d) = cwd {
        validar_caminho_leitura_comando(d, pastas_permitidas)?;
    }
    validar_caminhos_sftp_somente_leitura(
        emprestimo,
        &plano.caminhos,
        cwd,
        pastas_permitidas,
        Duration::from_secs(15),
    )
    .await?;
    iniciar(emprestimo, tarefa_id, &plano.comando_canonico, cwd).await
}

fn interpretar_estado(linha: &str) -> (EstadoTarefa, Option<i32>) {
    let linha = linha.trim();
    if let Some(rc) = linha.strip_prefix("rc ") {
        return match rc.trim().parse::<i32>() {
            Ok(0) => (EstadoTarefa::Concluida, Some(0)),
            Ok(n) => (EstadoTarefa::Erro, Some(n)),
            Err(_) => (EstadoTarefa::Erro, None),
        };
    }
    match linha {
        "rodando" | "iniciando" => (EstadoTarefa::Rodando, None),
        "parada" => (EstadoTarefa::Parada, None),
        _ => (EstadoTarefa::Desconhecida, None),
    }
}

async fn cauda(
    sessao: &SessaoSsh,
    dir: &str,
    arquivo: &str,
    segredos: &[(&str, &str)],
) -> Result<ResultadoRedacao, ErroSsh> {
    let caminho = citar_posix(&format!("{dir}/{arquivo}"));
    // Um byte a mais diz se o log é maior que a cauda (começo cortado em byte arbitrário).
    let pedir = CAUDA_LOG_BYTES + 1;
    let cmd = format!("tail -c {pedir} {caminho} 2>/dev/null; true");
    let (_, mut bytes) = exec_fixo(sessao, &cmd, pedir, prazo_exec()).await?;
    // Aparo e redação fora do worker do tokio (decisão do `S2-WIRE` sobre o limite da R6).
    let segredos_donos: Vec<(String, String)> = segredos
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect();
    crate::execucao::redigir_fora_do_runtime(move || {
        let segredos: Vec<(&str, &str)> = segredos_donos
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        if bytes.len() > CAUDA_LOG_BYTES {
            aparar_inicio_cortado(&mut bytes, &segredos);
        }
        let texto = String::from_utf8_lossy(&bytes);
        redigir_e_truncar(
            &texto,
            &segredos,
            TETO_SAIDA_BRUTA_BYTES,
            TETO_SAIDA_AGENTE_CHARS,
        )
    })
    .await
}

/// Reconcilia o estado e lê a cauda dos logs (redigida antes do corte).
pub async fn ver(
    emprestimo: &Emprestimo,
    dir: &str,
    segredos: &[(&str, &str)],
) -> Result<VisaoTarefa, ErroSsh> {
    validar_diretorio_remoto(dir)?;
    let sessao = emprestimo.sessao();
    let script = format!(
        "d={}; {ESTADO_SH}if [ \"$vivo\" = 1 ]; then echo rodando; else echo desconhecida; fi",
        citar_posix(dir)
    );
    let (_, saida) = exec_fixo(sessao, &script, 256, prazo_exec()).await?;
    let (estado, codigo_saida) = interpretar_estado(&String::from_utf8_lossy(&saida));
    Ok(VisaoTarefa {
        estado,
        codigo_saida,
        stdout: cauda(sessao, dir, "out.log", segredos).await?,
        stderr: cauda(sessao, dir, "err.log", segredos).await?,
    })
}

/// Para a tarefa (só o mesmo processo: `flock` ocupado + `starttime` igual).
pub async fn parar(
    emprestimo: &Emprestimo,
    dir: &str,
) -> Result<(EstadoTarefa, Option<i32>), ErroSsh> {
    validar_diretorio_remoto(dir)?;
    let script = format!(
        "d={}; {ESTADO_SH}if [ \"$vivo\" != 1 ]; then echo desconhecida; exit 0; fi\n\
         kill -TERM \"-$pg\" 2>/dev/null\n\
         i=0; while [ $i -lt 30 ] && kill -0 \"-$pg\" 2>/dev/null; do sleep 0.1; i=$((i+1)); done\n\
         if kill -0 \"-$pg\" 2>/dev/null; then kill -KILL \"-$pg\" 2>/dev/null; sleep 0.2; fi\n\
         if kill -0 \"-$pg\" 2>/dev/null; then echo viva; else echo parada; fi",
        citar_posix(dir)
    );
    let (_, saida) = exec_fixo(emprestimo.sessao(), &script, 256, Duration::from_secs(10)).await?;
    let texto = String::from_utf8_lossy(&saida);
    if texto.trim() == "viva" {
        return Err(ErroSsh::from(Recusa::nova(
            502,
            "servidor.tarefa_nao_parou",
        )));
    }
    Ok(interpretar_estado(&texto))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use super::ESTADO_SH;

    /// A tarefa termina entre a primeira conferência do `rc` e a do `flock` (o `flock` falso grava
    /// `rc` e acha o lock livre, como o wrapper que acabou de sair): o estado é o `rc`, não
    /// `desconhecida`.
    #[test]
    fn estado_reconfere_rc_quando_a_tarefa_termina_no_meio() {
        let raiz = tempfile::tempdir().expect("tempdir");
        let d = raiz.path().join("d");
        let bin = raiz.path().join("bin");
        std::fs::create_dir_all(&d).expect("d");
        std::fs::create_dir_all(&bin).expect("bin");
        let mut vivo = Command::new("sleep").arg("30").spawn().expect("sleep");
        let pid = vivo.id();
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("stat");
        let depois = stat.rsplit_once(") ").map(|(_, r)| r).expect("comm");
        let st = depois.split(' ').nth(19).expect("starttime");
        std::fs::write(d.join("meta"), format!("{pid} {st}\n")).expect("meta");
        std::fs::write(d.join("run.sh"), "").expect("run.sh");
        let falso = bin.join("flock");
        std::fs::write(
            &falso,
            format!("#!/bin/sh\necho 0 > '{}/rc'\nexit 0\n", d.display()),
        )
        .expect("flock falso");
        std::fs::set_permissions(&falso, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let caminho = format!("{}:/usr/local/bin:/usr/bin:/bin", bin.display());
        let saida = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "{ESTADO_SH}if [ \"$vivo\" = 1 ]; then echo rodando; else echo desconhecida; fi"
            ))
            .env("d", &d)
            .env("PATH", caminho)
            .output()
            .expect("sh");
        let _ = vivo.kill();
        let _ = vivo.wait();
        assert_eq!(String::from_utf8_lossy(&saida.stdout).trim(), "rc 0");
    }
}
