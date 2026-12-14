#![forbid(unsafe_code)]
//! Importação de perfil já logado a partir de uma pasta (`EP10-04`, `C10-17.4`,
//! `C10-17.6`, `TC10-09`, `TC10-28`).
//!
//! - Confere a origem componente por componente: caminho absoluto, pasta real
//!   do mesmo usuário de sistema do motor, sem link simbólico em nenhum
//!   componente, fora da pasta de dados do próprio motor e (quando acionada
//!   pelo servidor) dentro de `pastas_importacao`;
//! - Copia recursivamente para um perfil novo (`0700` pastas, `0600` arquivos),
//!   sem seguir link simbólico, recusando arquivo especial (FIFO, soquete,
//!   dispositivo) e ligação dura para fora da origem;
//! - Respeita tetos de bytes (`1 GiB`, máx. `8 GiB`) e arquivos (`100.000`,
//!   máx. `1.000.000`);
//! - Nunca interpreta, lista em registro, calcula resumo nem devolve nome ou
//!   conteúdo de arquivo: devolve só `{ arquivos, bytes }`;
//! - Em qualquer recusa, apaga a cópia parcial e deixa a origem intacta.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use serde_json::json;

use crate::agentes::TipoCredencial;
use crate::caminhos::{self, Pastas};
use crate::contrato::{self, Erro};
use crate::politica::{Config, Politica};
use crate::segredos::{self, Perfil, Segredos};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoImportacao {
    pub arquivos: u64,
    pub bytes: u64,
}

fn erro_recusada(motivo: &str, frase: &str) -> Erro {
    let mut e = Erro::novo(contrato::PERFIL_IMPORTACAO_RECUSADA, frase);
    e.detalhes = Some(json!({ "motivo": motivo }));
    e
}

/// Valida e copia `origem` para um perfil novo (`perfil`) do agente `agente`.
/// Com `pol: Some(p)` (comando `perfil.importar`), exige política válida,
/// `permitir_importar_perfil = true` e `origem` dentro de `pastas_importacao`.
/// Com `pol: None` (`motor perfil importar`), aplica todas as demais travas de
/// `C10-17.4`.
#[allow(clippy::too_many_arguments)]
pub fn importar_pasta(
    segredos: &Segredos,
    pastas_motor: &Pastas,
    pol: Option<&Politica>,
    cfg: &Config,
    perfil: &str,
    agente: &str,
    origem: &Path,
    gerido: bool,
) -> Result<ResultadoImportacao, Erro> {
    if let Some(p) = pol {
        p.exigir_valida()?;
        p.exigir_importar_perfil()?;
    }
    if !segredos::nome_perfil_valido(perfil) {
        let mut e = Erro::novo(contrato::CAMPO_INVALIDO, "Nome de perfil inválido.");
        e.detalhes = Some(json!({ "campo": "/perfil" }));
        return Err(e);
    }
    let pasta_dest = segredos.pasta_do_perfil(perfil);
    if fs::symlink_metadata(&pasta_dest).is_ok() {
        return Err(Erro::novo(
            contrato::PERFIL_JA_EXISTE,
            "Já existe um perfil com este nome neste nó.",
        ));
    }

    // 1. Valida o caminho de origem componente por componente sem seguir symlink.
    if !origem.is_absolute() {
        return Err(erro_recusada(
            "fora_das_pastas_permitidas",
            "O caminho de origem da importação deve ser absoluto.",
        ));
    }
    if origem
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(erro_recusada(
            "fora_das_pastas_permitidas",
            "O caminho de origem não pode conter segmentos relativos.",
        ));
    }

    let mut prefixo = PathBuf::new();
    for comp in origem.components() {
        prefixo.push(comp);
        if prefixo == Path::new("/") {
            continue;
        }
        let meta = match fs::symlink_metadata(&prefixo) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(erro_recusada(
                    "origem_inexistente",
                    "A pasta de origem da importação não existe.",
                ));
            }
            Err(_) => {
                return Err(erro_recusada(
                    "origem_inexistente",
                    "Não foi possível inspecionar o caminho de origem.",
                ));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(erro_recusada(
                "link_simbolico",
                "O caminho de origem contém um link simbólico.",
            ));
        }
    }

    let meta_origem = fs::symlink_metadata(origem).map_err(|_| {
        erro_recusada(
            "origem_inexistente",
            "A pasta de origem da importação não existe.",
        )
    })?;
    if !meta_origem.is_dir() {
        return Err(erro_recusada(
            "arquivo_especial",
            "A origem da importação não é uma pasta comum.",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta_origem.uid() != caminhos::uid() {
            return Err(erro_recusada(
                "dono_diferente",
                "A pasta de origem pertence a outro usuário de sistema operacional.",
            ));
        }
    }

    let real_origem = fs::canonicalize(origem).map_err(|_| {
        erro_recusada(
            "origem_inexistente",
            "Não foi possível resolver o caminho real da origem.",
        )
    })?;
    // Fora da pasta de dados do próprio motor.
    if let Ok(real_dados) = fs::canonicalize(&pastas_motor.dados)
        && caminhos::dentro_de(&real_dados, &real_origem)
    {
        return Err(erro_recusada(
            "origem_e_perfil_do_motor",
            "Não é permitido importar a partir da pasta de dados do próprio motor.",
        ));
    }
    if let Some(p) = pol
        && !p.dentro_das_pastas_importacao(&real_origem)
    {
        return Err(erro_recusada(
            "fora_das_pastas_permitidas",
            "A pasta de origem está fora de pastas_importacao na política local.",
        ));
    }

    // 2. Varredura prévia sem seguir links: valida tipo, dono, hardlinks externos e tetos.
    let mut contagem_inodes: HashMap<(u64, u64), (u64, u64)> = HashMap::new();
    let mut entradas: Vec<EntradaArvore> = Vec::new();
    let mut total_arquivos: u64 = 0;
    let mut total_bytes: u64 = 0;
    varrer_origem(
        &real_origem,
        Path::new(""),
        cfg,
        &mut entradas,
        &mut contagem_inodes,
        &mut total_arquivos,
        &mut total_bytes,
    )?;

    // Confere se algum arquivo regular possui ligação dura fora da árvore de origem.
    for (nlink_fs, internos) in contagem_inodes.values() {
        if *nlink_fs > *internos {
            return Err(erro_recusada(
                "arquivo_especial",
                "A pasta de origem contém ligação dura para fora da origem.",
            ));
        }
    }

    // 3. Cria o perfil novo e copia tudo em modo privado (0700/0600); qualquer erro limpa tudo.
    let resultado = criar_e_copiar(&pasta_dest, &real_origem, agente, gerido, cfg, &entradas);
    match resultado {
        Ok(res) => Ok(res),
        Err(e) => {
            let _ = segredos.remover_perfil(perfil);
            Err(e)
        }
    }
}

enum EntradaArvore {
    Pasta(PathBuf),
    Arquivo(PathBuf),
}

fn varrer_origem(
    raiz: &Path,
    rel: &Path,
    cfg: &Config,
    entradas: &mut Vec<EntradaArvore>,
    inodes: &mut HashMap<(u64, u64), (u64, u64)>,
    total_arquivos: &mut u64,
    total_bytes: &mut u64,
) -> Result<(), Erro> {
    let dir_atual = if rel.as_os_str().is_empty() {
        raiz.to_path_buf()
    } else {
        raiz.join(rel)
    };
    let iter = fs::read_dir(&dir_atual).map_err(|_| {
        erro_recusada(
            "origem_inexistente",
            "Não foi possível ler a pasta de origem durante a importação.",
        )
    })?;

    for item in iter {
        let item = item.map_err(|_| {
            erro_recusada(
                "origem_inexistente",
                "Falha ao listar entrada da pasta de origem.",
            )
        })?;
        let nome = item.file_name();
        let caminho = item.path();
        let sub_rel = rel.join(&nome);
        let meta = fs::symlink_metadata(&caminho).map_err(|_| {
            erro_recusada(
                "origem_inexistente",
                "Falha ao inspecionar entrada da pasta de origem.",
            )
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(erro_recusada(
                "link_simbolico",
                "A pasta de origem contém um link simbólico.",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != caminhos::uid() {
                return Err(erro_recusada(
                    "dono_diferente",
                    "Há arquivo ou subpasta de outro usuário na origem.",
                ));
            }
        }
        if ft.is_dir() {
            entradas.push(EntradaArvore::Pasta(sub_rel.clone()));
            varrer_origem(
                raiz,
                &sub_rel,
                cfg,
                entradas,
                inodes,
                total_arquivos,
                total_bytes,
            )?;
        } else if ft.is_file() {
            *total_arquivos = total_arquivos.saturating_add(1);
            if *total_arquivos > cfg.teto_importacao_arquivos {
                return Err(erro_recusada(
                    "teto_arquivos",
                    "A pasta de origem ultrapassa o teto de arquivos da importação.",
                ));
            }
            *total_bytes = total_bytes.saturating_add(meta.len());
            if *total_bytes > cfg.teto_importacao_bytes {
                return Err(erro_recusada(
                    "teto_bytes",
                    "A pasta de origem ultrapassa o teto de bytes da importação.",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let chave = (meta.dev(), meta.ino());
                let ent = inodes.entry(chave).or_insert((meta.nlink(), 0));
                ent.1 = ent.1.saturating_add(1);
            }
            entradas.push(EntradaArvore::Arquivo(sub_rel));
        } else {
            return Err(erro_recusada(
                "arquivo_especial",
                "A pasta de origem contém arquivo especial (soquete, FIFO ou dispositivo).",
            ));
        }
    }
    Ok(())
}

fn criar_e_copiar(
    pasta_dest: &Path,
    real_origem: &Path,
    agente: &str,
    gerido: bool,
    cfg: &Config,
    entradas: &[EntradaArvore],
) -> Result<ResultadoImportacao, Erro> {
    caminhos::criar_pasta_privada(pasta_dest)
        .map_err(|_| erro_recusada("origem_inexistente", "Falha ao criar pasta do perfil."))?;
    let cfg_dest = pasta_dest.join("config");
    caminhos::criar_pasta_privada(&cfg_dest).map_err(|_| {
        erro_recusada(
            "origem_inexistente",
            "Falha ao criar pasta de configuração do perfil.",
        )
    })?;

    let mut arquivos: u64 = 0;
    let mut bytes: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];

    for ent in entradas {
        match ent {
            EntradaArvore::Pasta(rel) => {
                caminhos::criar_pasta_privada(&cfg_dest.join(rel)).map_err(|_| {
                    erro_recusada(
                        "origem_inexistente",
                        "Falha ao criar subpasta no perfil de destino.",
                    )
                })?;
            }
            EntradaArvore::Arquivo(rel) => {
                let src = real_origem.join(rel);
                let meta = fs::symlink_metadata(&src).map_err(|_| {
                    erro_recusada(
                        "origem_inexistente",
                        "Arquivo de origem desapareceu durante a importação.",
                    )
                })?;
                if meta.file_type().is_symlink() {
                    return Err(erro_recusada(
                        "link_simbolico",
                        "Link simbólico encontrado durante a cópia.",
                    ));
                }
                if !meta.file_type().is_file() {
                    return Err(erro_recusada(
                        "arquivo_especial",
                        "Arquivo especial encontrado durante a cópia.",
                    ));
                }
                let mut fin = fs::File::open(&src).map_err(|_| {
                    erro_recusada(
                        "origem_inexistente",
                        "Falha ao ler arquivo da origem durante a importação.",
                    )
                })?;
                let dst = cfg_dest.join(rel);
                if let Some(pai) = dst.parent() {
                    caminhos::criar_pasta_privada(pai).map_err(|_| {
                        erro_recusada(
                            "origem_inexistente",
                            "Falha ao preparar subpasta de destino.",
                        )
                    })?;
                }
                let mut fout = caminhos::abrir_privado(&dst).map_err(|_| {
                    erro_recusada(
                        "origem_inexistente",
                        "Falha ao gravar arquivo no perfil de destino.",
                    )
                })?;
                loop {
                    let n = fin.read(&mut buf).map_err(|_| {
                        erro_recusada("origem_inexistente", "Falha de leitura na importação.")
                    })?;
                    if n == 0 {
                        break;
                    }
                    bytes = bytes.saturating_add(n as u64);
                    if bytes > cfg.teto_importacao_bytes {
                        return Err(erro_recusada(
                            "teto_bytes",
                            "A pasta de origem ultrapassou o teto de bytes durante a cópia.",
                        ));
                    }
                    fout.write_all(&buf[..n]).map_err(|_| {
                        erro_recusada("origem_inexistente", "Falha de escrita na importação.")
                    })?;
                }
                arquivos = arquivos.saturating_add(1);
                if arquivos > cfg.teto_importacao_arquivos {
                    return Err(erro_recusada(
                        "teto_arquivos",
                        "A pasta de origem ultrapassou o teto de arquivos durante a cópia.",
                    ));
                }
            }
        }
    }

    let manifesto = Perfil {
        agente: agente.to_owned(),
        tipo: TipoCredencial::LoginNoAgente,
        gerido,
        repasse: false,
    };
    let txt = toml::to_string(&manifesto)
        .map_err(|_| erro_recusada("origem_inexistente", "Falha ao serializar perfil."))?;
    caminhos::gravar_privado(&pasta_dest.join("perfil.toml"), txt.as_bytes())
        .map_err(|_| erro_recusada("origem_inexistente", "Falha ao gravar manifesto do perfil."))?;

    Ok(ResultadoImportacao { arquivos, bytes })
}
