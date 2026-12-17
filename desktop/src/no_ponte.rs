//! Validador seguro de tarefas remotas recebidas pelo nó desktop (`no_ponte`).
//!
//! Garante que a casca desktop nunca execute tarefas legadas protegidas (`id <= 864`),
//! tarefas sem diretório de trabalho (`cwd`) explícito, caminhos com travessia (`..`),
//! nem diretórios fora da lista de `pastas_permitidas` configurada na máquina.

use std::path::{Component, Path, PathBuf};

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

/// Valida uma tarefa remota contra o piso de id legado e a política `pastas_permitidas`.
pub fn validar_tarefa_local(
    cfg: &ConfigPonteNo,
    tarefa: &TarefaPendenteNo,
) -> Result<PathBuf, MotivoIgnorarTarefa> {
    if tarefa.id < ID_MINIMO_TAREFA_SEGURA {
        return Err(MotivoIgnorarTarefa::LegadoProtegido);
    }
    let cwd_bruto = tarefa.cwd.trim();
    if cwd_bruto.is_empty() {
        if tarefa
            .comando
            .trim_start()
            .starts_with(PREFIXO_COMANDO_TELA)
        {
            return cfg
                .pastas_permitidas
                .first()
                .cloned()
                .ok_or(MotivoIgnorarTarefa::CwdVazio);
        }
        return Err(MotivoIgnorarTarefa::CwdVazio);
    }
    let caminho = Path::new(cwd_bruto);
    if !caminho_absoluto_valido(cwd_bruto) || contem_travessia(caminho) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_padrao() -> ConfigPonteNo {
        ConfigPonteNo {
            pastas_permitidas: vec![
                PathBuf::from("E:\\Nerd-ofertas-SO"),
                PathBuf::from("C:\\wt"),
                PathBuf::from("E:\\Obliterado"),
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
            cwd: "C:\\Users\\leonardo\\Desktop".to_owned(),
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
            Ok(PathBuf::from("E:\\Nerd-ofertas-SO"))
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
}
