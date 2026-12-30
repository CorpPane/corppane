//! Validador seguro de tarefas remotas recebidas pelo nó desktop (`no_ponte`).
//!
//! Garante que a casca desktop nunca execute tarefas legadas protegidas (`id <= 864`),
//! tarefas sem diretório de trabalho (`cwd`) explícito, caminhos com travessia (`..`),
//! nem diretórios fora da lista de `pastas_permitidas` configurada na máquina.

use std::path::{Component, Path, PathBuf};

use nucleo_desktop_core::{ResultadoBlindagemDocker, TetosDockerNo, blindar_comando_docker_run};

/// Tarefas antigas até este identificador nunca são executadas nem removidas automaticamente.
pub const ID_MINIMO_TAREFA_SEGURA: i64 = 865;

/// Configuração local mínima de confinamento do executor do nó.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPonteNo {
    pub pastas_permitidas: Vec<PathBuf>,
}

/// Resumo de tarefa pendente entregue pelo heartbeat do servidor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarefaPendenteNo {
    pub id: i64,
    pub cwd: String,
    pub comando: String,
}

/// Motivo explícito para ignorar com segurança uma tarefa pendente sem executá-la.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotivoIgnorarTarefa {
    LegadoProtegido,
    CwdVazio,
    CwdInvalido,
    ForaDasPastasPermitidas,
    DockerRunBloqueado,
}

fn contem_travessia(caminho: &Path) -> bool {
    caminho
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

fn normalizar_comparacao(caminho: &Path) -> String {
    let bruto = caminho.to_string_lossy().replace('/', "\\");
    let aparado = bruto.trim_end_matches('\\');
    if cfg!(windows) || bruto.contains(':') || bruto.contains('\\') {
        aparado.to_ascii_lowercase()
    } else {
        aparado.to_owned()
    }
}

fn caminho_absoluto_valido(bruto: &str) -> bool {
    if bruto.is_empty() || bruto.starts_with("\\\\") {
        return false;
    }
    let bytes = bruto.as_bytes();
    let windows_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    windows_drive || Path::new(bruto).is_absolute()
}

fn dentro_de_raiz(candidato: &Path, raiz: &Path) -> bool {
    let c = normalizar_comparacao(candidato);
    let r = normalizar_comparacao(raiz);
    if r.is_empty() {
        return false;
    }
    if c == r {
        return true;
    }
    let sep = if c.contains('\\') || r.contains('\\') {
        '\\'
    } else {
        '/'
    };
    c.starts_with(&format!("{r}{sep}"))
}

/// Prefixo de comandos de controle visual/mouse/teclado executados sem `cwd` shell.
pub const PREFIXO_COMANDO_TELA: &str = "pc_tela:";

const OPERACOES_TELA_PERMITIDAS: &[&str] = &[
    "estado",
    "capturar",
    "print",
    "janelas",
    "focar",
    "abrir_app",
    "mover",
    "clicar",
    "arrastar",
    "rolar",
    "digitar",
    "tecla",
    "area_transferencia",
];

const SHELLS_LOLBINS_BLOQUEADOS: &[&str] = &[
    "cmd",
    "powershell",
    "pwsh",
    "mshta",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
];

fn validar_caminho_em_pastas(
    cfg: &ConfigPonteNo,
    bruto: &str,
) -> Result<PathBuf, MotivoIgnorarTarefa> {
    let caminho = Path::new(bruto);
    if !caminho_absoluto_valido(bruto) || contem_travessia(caminho) || bruto.contains("//") {
        return Err(MotivoIgnorarTarefa::CwdInvalido);
    }
    let permitida = cfg
        .pastas_permitidas
        .iter()
        .any(|raiz| dentro_de_raiz(caminho, raiz));
    if !permitida {
        return Err(MotivoIgnorarTarefa::ForaDasPastasPermitidas);
    }
    Ok(caminho.to_path_buf())
}

fn eh_esquema_url(bruto: &str) -> bool {
    if bruto.contains("://") {
        return true;
    }
    if let Some((antes, _)) = bruto.split_once(':') {
        return antes.len() >= 2 && antes.chars().all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c));
    }
    false
}

fn validar_app_pc_tela(cfg: &ConfigPonteNo, app_bruto: &str) -> Result<(), MotivoIgnorarTarefa> {
    let app = app_bruto.trim();
    if app.is_empty() || app.len() > 500 || app.contains('\0') {
        return Err(MotivoIgnorarTarefa::CwdInvalido);
    }
    if eh_esquema_url(app)
        || app.starts_with("\\\\")
        || app.starts_with("//")
        || app.contains("//")
        || app.split(['\\', '/']).any(|seg| seg == "..")
    {
        return Err(MotivoIgnorarTarefa::CwdInvalido);
    }
    let ultimo = app
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let sem_ext = ultimo
        .rsplit_once('.')
        .map(|(base, ext)| {
            if matches!(
                ext,
                "exe" | "com" | "bat" | "cmd" | "ps1" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" | "hta" | "lnk" | "pif" | "scr" | "msi"
            ) {
                base
            } else {
                ultimo.as_str()
            }
        })
        .unwrap_or(ultimo.as_str());
    if ultimo.is_empty()
        || SHELLS_LOLBINS_BLOQUEADOS.contains(&ultimo.as_str())
        || SHELLS_LOLBINS_BLOQUEADOS.contains(&sem_ext)
    {
        return Err(MotivoIgnorarTarefa::CwdInvalido);
    }
    if !app.contains('\\') && !app.contains('/') && !app.contains(':') {
        if app
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        {
            return Ok(());
        }
        return Err(MotivoIgnorarTarefa::CwdInvalido);
    }
    validar_caminho_em_pastas(cfg, app).map(|_| ())
}

fn validar_payload_pc_tela(cfg: &ConfigPonteNo, comando: &str) -> Result<(), MotivoIgnorarTarefa> {
    let resto = comando
        .trim_start()
        .strip_prefix(PREFIXO_COMANDO_TELA)
        .ok_or(MotivoIgnorarTarefa::CwdInvalido)?
        .trim();
    if resto.is_empty() {
        return Err(MotivoIgnorarTarefa::CwdInvalido);
    }
    let val: serde_json::Value =
        serde_json::from_str(resto).map_err(|_| MotivoIgnorarTarefa::CwdInvalido)?;
    let obj = val.as_object().ok_or(MotivoIgnorarTarefa::CwdInvalido)?;
    let op = obj
        .get("operacao")
        .and_then(|v| v.as_str())
        .unwrap_or("estado")
        .trim()
        .to_ascii_lowercase();
    if !OPERACOES_TELA_PERMITIDAS.contains(&op.as_str()) {
        return Err(MotivoIgnorarTarefa::CwdInvalido);
    }
    if let Some(cwd_val) = obj.get("cwd").and_then(|v| v.as_str()) {
        let cwd_trim = cwd_val.trim();
        if !cwd_trim.is_empty() {
            validar_caminho_em_pastas(cfg, cwd_trim)?;
        }
    }
    if let Some(saida_val) = obj.get("arquivo_saida").and_then(|v| v.as_str()) {
        let saida_trim = saida_val.trim();
        if !saida_trim.is_empty() {
            let lower = saida_trim.to_ascii_lowercase();
            if !(lower.ends_with(".jpg") || lower.ends_with(".jpeg")) {
                return Err(MotivoIgnorarTarefa::CwdInvalido);
            }
            validar_caminho_em_pastas(cfg, saida_trim)?;
        }
    }
    if op == "abrir_app" {
        let app = obj
            .get("app")
            .and_then(|v| v.as_str())
            .ok_or(MotivoIgnorarTarefa::CwdInvalido)?;
        validar_app_pc_tela(cfg, app)?;
    }
    Ok(())
}

/// Valida uma tarefa remota contra o piso de id legado e a política `pastas_permitidas`.
pub fn validar_tarefa_local(
    cfg: &ConfigPonteNo,
    tarefa: &TarefaPendenteNo,
) -> Result<PathBuf, MotivoIgnorarTarefa> {
    if tarefa.id < ID_MINIMO_TAREFA_SEGURA {
        return Err(MotivoIgnorarTarefa::LegadoProtegido);
    }
    let eh_pc_tela = tarefa
        .comando
        .trim_start()
        .starts_with(PREFIXO_COMANDO_TELA);
    if eh_pc_tela {
        if cfg.pastas_permitidas.is_empty() {
            return Err(MotivoIgnorarTarefa::CwdVazio);
        }
        validar_payload_pc_tela(cfg, &tarefa.comando)?;
    }
    let cwd_bruto = tarefa.cwd.trim();
    if cwd_bruto.is_empty() {
        if eh_pc_tela {
            return cfg
                .pastas_permitidas
                .first()
                .cloned()
                .ok_or(MotivoIgnorarTarefa::CwdVazio);
        }
        return Err(MotivoIgnorarTarefa::CwdVazio);
    }
    if !eh_pc_tela {
        blindar_comando_docker_run(&tarefa.comando, TetosDockerNo::default())
            .map_err(|_| MotivoIgnorarTarefa::DockerRunBloqueado)?;
    }
    validar_caminho_em_pastas(cfg, cwd_bruto)
}

/// Valida a tarefa remota e devolve `(cwd_validado, comando_blindado)` aplicando a política
/// portável de `docker run` (`--cpus=8`, `--memory=9g`, `CARGO_BUILD_JOBS<=8`).
pub fn validar_e_blindar_tarefa_local(
    cfg: &ConfigPonteNo,
    tarefa: &TarefaPendenteNo,
    tetos: TetosDockerNo,
) -> Result<(PathBuf, ResultadoBlindagemDocker), MotivoIgnorarTarefa> {
    let cwd = validar_tarefa_local(cfg, tarefa)?;
    let blind = blindar_comando_docker_run(&tarefa.comando, tetos)
        .map_err(|_| MotivoIgnorarTarefa::DockerRunBloqueado)?;
    Ok((cwd, blind))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_padrao() -> ConfigPonteNo {
        ConfigPonteNo {
            pastas_permitidas: vec![
                PathBuf::from("C:\\Projetos\\workspace"),
                PathBuf::from("C:\\wt"),
                PathBuf::from("D:\\Repos"),
            ],
        }
    }

    #[test]
    fn ignora_tarefa_legada_864_e_anteriores() {
        let cfg = cfg_padrao();
        let tarefa = TarefaPendenteNo {
            id: 864,
            cwd: "C:\\wt\\corppane-integracao-main-20261216".to_owned(),
            comando: "echo ok".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &tarefa),
            Err(MotivoIgnorarTarefa::LegadoProtegido)
        );
    }

    #[test]
    fn recusa_cwd_vazio_travessia_e_fora_das_pastas() {
        let cfg = cfg_padrao();
        let vazio = TarefaPendenteNo {
            id: 900,
            cwd: "   ".to_owned(),
            comando: "echo ok".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &vazio),
            Err(MotivoIgnorarTarefa::CwdVazio)
        );

        let travessia = TarefaPendenteNo {
            id: 901,
            cwd: "C:\\wt\\..\\Windows".to_owned(),
            comando: "echo ok".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &travessia),
            Err(MotivoIgnorarTarefa::CwdInvalido)
        );

        let fora = TarefaPendenteNo {
            id: 902,
            cwd: "C:\\Users\\usuario\\Desktop".to_owned(),
            comando: "echo ok".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &fora),
            Err(MotivoIgnorarTarefa::ForaDasPastasPermitidas)
        );
    }

    #[test]
    fn aceita_pasta_permitida_acima_do_id_legado() {
        let cfg = cfg_padrao();
        let tarefa = TarefaPendenteNo {
            id: 865,
            cwd: "c:\\wt\\corppane-integracao-main-20261216".to_owned(),
            comando: "cargo --version".to_owned(),
        };
        assert!(validar_tarefa_local(&cfg, &tarefa).is_ok());
    }

    #[test]
    fn aceita_pc_tela_com_cwd_vazio_e_mantem_bloqueio_legado() {
        let cfg = cfg_padrao();
        let ok_tela = TarefaPendenteNo {
            id: 950,
            cwd: String::new(),
            comando: "pc_tela:{\"operacao\":\"capturar\"}".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &ok_tela),
            Ok(PathBuf::from("C:\\Projetos\\workspace"))
        );

        let legado_tela = TarefaPendenteNo {
            id: 864,
            cwd: String::new(),
            comando: "pc_tela:{\"operacao\":\"capturar\"}".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &legado_tela),
            Err(MotivoIgnorarTarefa::LegadoProtegido)
        );
    }

    #[test]
    fn valida_cwd_e_bloqueia_binario_arbitrario_em_pc_tela() {
        let cfg = cfg_padrao();
        let cwd_fora = TarefaPendenteNo {
            id: 951,
            cwd: "C:\\Users\\usuario\\Desktop".to_owned(),
            comando: "pc_tela:{\"operacao\":\"estado\"}".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &cwd_fora),
            Err(MotivoIgnorarTarefa::ForaDasPastasPermitidas)
        );

        let shell_lolbin = TarefaPendenteNo {
            id: 952,
            cwd: String::new(),
            comando: "pc_tela:{\"operacao\":\"abrir_app\",\"app\":\"cmd.exe\"}".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &shell_lolbin),
            Err(MotivoIgnorarTarefa::CwdInvalido)
        );

        let injecao_shell = TarefaPendenteNo {
            id: 953,
            cwd: String::new(),
            comando: "pc_tela:{\"operacao\":\"estado\"} && calc.exe".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &injecao_shell),
            Err(MotivoIgnorarTarefa::CwdInvalido)
        );

        let binario_fora = TarefaPendenteNo {
            id: 954,
            cwd: String::new(),
            comando: "pc_tela:{\"operacao\":\"abrir_app\",\"app\":\"C:\\\\Windows\\\\System32\\\\calc.exe\"}".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &binario_fora),
            Err(MotivoIgnorarTarefa::ForaDasPastasPermitidas)
        );
    }

    #[test]
    fn blinda_docker_run_e_recusa_ofuscacao_em_no_ponte() {
        let cfg = cfg_padrao();
        let tarefa_sem_teto = TarefaPendenteNo {
            id: 960,
            cwd: "C:\\wt\\quill".to_owned(),
            comando: "docker run --rm quill-ci-linux:1.101 cargo clippy".to_owned(),
        };
        let (cwd, blind) =
            validar_e_blindar_tarefa_local(&cfg, &tarefa_sem_teto, TetosDockerNo::default())
                .ok()
                .unwrap_or_else(|| {
                    (
                        PathBuf::new(),
                        ResultadoBlindagemDocker {
                            comando: String::new(),
                            usa_docker_run: false,
                            alterado: false,
                            gerencia_trava_externa: false,
                            docker_cpus: None,
                            docker_memory: None,
                            env: None,
                        },
                    )
                });
        assert_eq!(cwd, PathBuf::from("C:\\wt\\quill"));
        assert!(blind.usa_docker_run);
        assert!(blind.comando.contains("--cpus=8"));
        assert!(blind.comando.contains("--memory=9g"));
        assert!(blind.comando.contains("-e CARGO_BUILD_JOBS=8"));

        let dinamico = TarefaPendenteNo {
            id: 961,
            cwd: "C:\\wt\\quill".to_owned(),
            comando: "docker run --cpus $N --memory 9g alpine true".to_owned(),
        };
        assert_eq!(
            validar_tarefa_local(&cfg, &dinamico),
            Err(MotivoIgnorarTarefa::DockerRunBloqueado)
        );

        let leitura = TarefaPendenteNo {
            id: 962,
            cwd: "C:\\wt".to_owned(),
            comando: "docker ps --format {{.ID}}".to_owned(),
        };
        assert!(validar_tarefa_local(&cfg, &leitura).is_ok());
    }
}
