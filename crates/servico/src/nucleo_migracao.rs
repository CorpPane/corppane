//! Subcomando CLI `servico migrar-legado`: importa snapshot isolado de um banco
//! legado `orquestrador.db` (v46) via `VACUUM INTO` para o split N2 (`nucleo.db` v49,
//! `eventos.db` v3, `busca.db` v1), sem nunca modificar o arquivo de origem.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nucleo_fundacao::esquema::{VERSAO_ESQUEMA_NUCLEO, migrar_legado_para_split};
use serde_json::{Value, json};
use sqlx::SqlitePool;

use crate::nucleo::estado::agora_ms;

pub const USO_MIGRAR: &str = "uso:
  servico migrar-legado --origem <orquestrador.db> --destino <pasta> [--copiar-midia <dir>] [--mapear-pessoa <casca>=<email>]...";

#[derive(Debug, Clone)]
pub struct OpcoesMigracaoLegado {
    pub origem: PathBuf,
    pub destino: PathBuf,
    pub copiar_midia: Option<PathBuf>,
    pub mapeamentos_pessoa: Vec<(String, String)>,
}

#[derive(Debug, Default)]
struct ContagemCopia {
    arquivos: u64,
    bytes: u64,
    symlinks_ignorados: u64,
}

fn garantir_dir_0700(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "destino {} não é um diretório regular",
                dir.display()
            ));
        }
        // C-B8 (G M-03.1): pasta que já existia também fica 0700 (uma criada antes com
        // 0755 deixaria a cópia legível pelos outros usuários); sem conseguir, recusa.
        #[cfg(unix)]
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("ajustar {} para 0700: {e}", dir.display()))?;
        return Ok(());
    }
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("criar {}: {e}", dir.display()))?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| format!("criar {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Copia apenas diretórios e arquivos regulares, recusando symlinks em qualquer nível.
fn copiar_arvore_segura(
    orig: &Path,
    dest: &Path,
    cont: &mut ContagemCopia,
    profundidade: usize,
) -> Result<(), String> {
    if profundidade > 32 {
        return Err(format!(
            "profundidade excessiva ao copiar {}",
            orig.display()
        ));
    }
    let meta =
        fs::symlink_metadata(orig).map_err(|e| format!("inspecionar {}: {e}", orig.display()))?;
    if meta.file_type().is_symlink() {
        cont.symlinks_ignorados += 1;
        return Ok(());
    }
    if !meta.is_dir() {
        return Ok(());
    }
    garantir_dir_0700(dest)?;
    let entradas = fs::read_dir(orig).map_err(|e| format!("ler {}: {e}", orig.display()))?;
    for ent in entradas {
        let ent = ent.map_err(|e| format!("entrada em {}: {e}", orig.display()))?;
        let p_orig = ent.path();
        let p_dest = dest.join(ent.file_name());
        let m = fs::symlink_metadata(&p_orig)
            .map_err(|e| format!("metadata {}: {e}", p_orig.display()))?;
        if m.file_type().is_symlink() {
            cont.symlinks_ignorados += 1;
            continue;
        }
        if m.is_dir() {
            copiar_arvore_segura(&p_orig, &p_dest, cont, profundidade + 1)?;
        } else if m.is_file() {
            let n = copiar_arquivo_seguro(&p_orig, &p_dest)?;
            cont.arquivos += 1;
            cont.bytes = cont.bytes.saturating_add(n);
        }
    }
    Ok(())
}

/// C-B8 (R B-3, G M-03.2): copia um arquivo sem a janela entre conferir e usar. A origem
/// abre com `O_NOFOLLOW` (trocada por link no meio da cópia, falha) e o `fstat` do próprio
/// descritor confere que é arquivo regular; o destino nasce com `create_new` (`O_EXCL`),
/// modo 0600: destino que já existe, inclusive link plantado, é recusado.
fn copiar_arquivo_seguro(orig: &Path, dest: &Path) -> Result<u64, String> {
    let mut opcoes_orig = fs::OpenOptions::new();
    opcoes_orig.read(true);
    #[cfg(unix)]
    opcoes_orig.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut origem = opcoes_orig
        .open(orig)
        .map_err(|e| format!("abrir {} sem seguir link: {e}", orig.display()))?;
    let meta = origem
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", orig.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "origem {} deixou de ser arquivo regular durante a cópia",
            orig.display()
        ));
    }
    let mut opcoes_dest = fs::OpenOptions::new();
    opcoes_dest.write(true).create_new(true);
    #[cfg(unix)]
    opcoes_dest.mode(0o600);
    let mut destino = opcoes_dest.open(dest).map_err(|e| {
        format!(
            "destino de mídia {} já existe ou não pôde ser criado: {e}",
            dest.display()
        )
    })?;
    std::io::copy(&mut origem, &mut destino)
        .map_err(|e| format!("copiar {} -> {}: {e}", orig.display(), dest.display()))
}

async fn contar_tabela(pool: &SqlitePool, tabela: &str) -> i64 {
    let sql = match tabela {
        "startups" => "SELECT COUNT(*) FROM startups",
        "setores" => "SELECT COUNT(*) FROM setores",
        "funcionarios" => "SELECT COUNT(*) FROM funcionarios",
        "memorias" => "SELECT COUNT(*) FROM memorias",
        "conversas" => "SELECT COUNT(*) FROM conversas",
        "entregas" => "SELECT COUNT(*) FROM entregas",
        "rotinas_so" => "SELECT COUNT(*) FROM rotinas_so",
        "drive_arquivos" => "SELECT COUNT(*) FROM drive_arquivos",
        "wiki_paginas" => "SELECT COUNT(*) FROM wiki_paginas",
        "trocas" => "SELECT COUNT(*) FROM trocas",
        "pessoas" => "SELECT COUNT(*) FROM pessoas",
        "auth_contas" => "SELECT COUNT(*) FROM auth_contas",
        _ => return 0,
    };
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap_or(0)
}

pub async fn executar_migracao_legado(op: &OpcoesMigracaoLegado) -> Result<Value, String> {
    let meta_orig = fs::symlink_metadata(&op.origem)
        .map_err(|e| format!("origem {}: {e}", op.origem.display()))?;
    if meta_orig.file_type().is_symlink() || !meta_orig.is_file() {
        return Err(format!(
            "origem {} deve ser um arquivo SQLite regular (não symlink)",
            op.origem.display()
        ));
    }

    garantir_dir_0700(&op.destino)?;
    let dir_bancos = op.destino.join("bancos");
    let (bancos, resumo_split) = migrar_legado_para_split(&op.origem, &dir_bancos)
        .await
        .map_err(|r| format!("migração split: {}", r.mensagem))?;

    let agora = agora_ms();
    let agora_s = agora / 1000;
    let mut mapeadas = 0usize;
    for (casca_raw, email_raw) in &op.mapeamentos_pessoa {
        let casca = casca_raw.trim().to_ascii_lowercase();
        let email = email_raw.trim().to_ascii_lowercase();
        if casca.is_empty() || email.is_empty() {
            return Err("par --mapear-pessoa inválido (use <casca>=<email>)".to_owned());
        }
        if email.len() < 3 || email.len() > 254 || !email.find('@').is_some_and(|i| i > 0) {
            return Err(format!(
                "e-mail inválido em --mapear-pessoa ({casca}={email})"
            ));
        }
        // O `usuario` é a própria conta da casca sem `@` (nunca a parte do e-mail antes do `@`, C-B1).
        let usuario = crate::areas::usuario_da_conta(&casca);
        // C-B1 (G M-03.3): `INSERT` puro em `auth_contas` (`convite_pendente`, sem senha).
        // A mesma conta ou o mesmo e-mail duas vezes é erro (`PRIMARY KEY` e `UNIQUE(email)`).
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
              versao_seguranca, epoca_aparelhos, criado_em, atualizado_em, desativado_em) \
             VALUES (?1, ?2, ?1, 'usuario', 'completo', 'convite_pendente', 'local', NULL, 1, 1, ?3, ?3, NULL)",
        )
        .bind(&casca)
        .bind(&email)
        .bind(agora_s)
        .execute(&bancos.nucleo.pool)
        .await
        .map_err(|e| format!("gravar auth_contas ({casca}={email}): {e}"))?;
        if !usuario.is_empty() {
            sqlx::query(
                "INSERT INTO pessoas (email, nome, usuario, modelo, criado_em, visto_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5) \
                 ON CONFLICT(email) DO UPDATE SET usuario = CASE \
                     WHEN pessoas.usuario IS NULL OR trim(pessoas.usuario) = '' THEN excluded.usuario \
                     ELSE pessoas.usuario END",
            )
            .bind(&email)
            .bind(&casca)
            .bind(&usuario)
            .bind(nucleo_regras::fluxo::MODELO_ROTEADOR_PADRAO)
            .bind(agora)
            .execute(&bancos.nucleo.pool)
            .await
            .map_err(|e| format!("gravar pessoas.usuario ({casca}={email}): {e}"))?;
        }
        mapeadas += 1;
    }

    let mut midia_drive = ContagemCopia::default();
    let mut midia_wiki = ContagemCopia::default();
    if let Some(ref dir_midia) = op.copiar_midia {
        let orig_drive = dir_midia.join("drive");
        if orig_drive.is_dir() {
            copiar_arvore_segura(&orig_drive, &op.destino.join("drive"), &mut midia_drive, 0)?;
        }
        let orig_wiki = dir_midia.join("wiki");
        if orig_wiki.is_dir() {
            copiar_arvore_segura(&orig_wiki, &op.destino.join("wiki"), &mut midia_wiki, 0)?;
        }
    }

    let versao_final: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&bancos.nucleo.pool)
        .await
        .unwrap_or(i64::from(VERSAO_ESQUEMA_NUCLEO));

    let contagens = json!({
        "pessoas": contar_tabela(&bancos.nucleo.pool, "pessoas").await,
        "auth_contas": contar_tabela(&bancos.nucleo.pool, "auth_contas").await,
        "startups": contar_tabela(&bancos.nucleo.pool, "startups").await,
        "setores": contar_tabela(&bancos.nucleo.pool, "setores").await,
        "funcionarios": contar_tabela(&bancos.nucleo.pool, "funcionarios").await,
        "memorias": contar_tabela(&bancos.nucleo.pool, "memorias").await,
        "conversas": contar_tabela(&bancos.nucleo.pool, "conversas").await,
        "entregas": contar_tabela(&bancos.nucleo.pool, "entregas").await,
        "rotinas_so": contar_tabela(&bancos.nucleo.pool, "rotinas_so").await,
        "drive_arquivos": contar_tabela(&bancos.nucleo.pool, "drive_arquivos").await,
        "wiki_paginas": contar_tabela(&bancos.nucleo.pool, "wiki_paginas").await,
        "trocas": contar_tabela(&bancos.nucleo.pool, "trocas").await,
    });

    bancos.fechar().await;

    Ok(json!({
        "ok": true,
        "origem": op.origem.display().to_string(),
        "destino": op.destino.display().to_string(),
        "versao_origem": resumo_split.versao_origem,
        "versao_nucleo": versao_final,
        "eventos_copiados": resumo_split.eventos_copiados,
        "registros_copiados": resumo_split.registros_copiados,
        "busca": {
            "memorias": resumo_split.busca.memorias,
            "wiki_paginas": resumo_split.busca.wiki_paginas,
            "conversas": resumo_split.busca.conversas,
        },
        "pessoas_mapeadas": mapeadas,
        "contagens": contagens,
        "midia": {
            "drive_arquivos": midia_drive.arquivos,
            "drive_bytes": midia_drive.bytes,
            "wiki_arquivos": midia_wiki.arquivos,
            "wiki_bytes": midia_wiki.bytes,
            "symlinks_ignorados": midia_drive.symlinks_ignorados + midia_wiki.symlinks_ignorados,
        }
    }))
}

pub fn parsear_args_migrar(args: &[String]) -> Result<OpcoesMigracaoLegado, String> {
    let mut origem: Option<PathBuf> = None;
    let mut destino: Option<PathBuf> = None;
    let mut copiar_midia: Option<PathBuf> = None;
    let mut mapeamentos_pessoa: Vec<(String, String)> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--origem" => {
                let v = args.get(i + 1).ok_or_else(|| USO_MIGRAR.to_owned())?;
                origem = Some(PathBuf::from(v));
                i += 2;
            }
            "--destino" => {
                let v = args.get(i + 1).ok_or_else(|| USO_MIGRAR.to_owned())?;
                destino = Some(PathBuf::from(v));
                i += 2;
            }
            "--copiar-midia" => {
                let v = args.get(i + 1).ok_or_else(|| USO_MIGRAR.to_owned())?;
                copiar_midia = Some(PathBuf::from(v));
                i += 2;
            }
            "--mapear-pessoa" => {
                let v = args.get(i + 1).ok_or_else(|| USO_MIGRAR.to_owned())?;
                let (casca, email) = v.split_once('=').ok_or_else(|| {
                    "formato inválido para --mapear-pessoa (esperado <casca>=<email>)".to_owned()
                })?;
                if casca.trim().is_empty() || email.trim().is_empty() {
                    return Err(
                        "formato inválido para --mapear-pessoa (esperado <casca>=<email>)"
                            .to_owned(),
                    );
                }
                let par = (
                    casca.trim().to_ascii_lowercase(),
                    email.trim().to_ascii_lowercase(),
                );
                if mapeamentos_pessoa
                    .iter()
                    .any(|(c, e)| *c == par.0 || *e == par.1)
                {
                    return Err(format!(
                        "--mapear-pessoa repetido ou conflitante: {}={} (cada conta e cada e-mail uma vez só)",
                        par.0, par.1
                    ));
                }
                mapeamentos_pessoa.push(par);
                i += 2;
            }
            outro => {
                return Err(format!("opção desconhecida: {outro}\n{USO_MIGRAR}"));
            }
        }
    }

    let origem = origem.ok_or_else(|| format!("falta --origem\n{USO_MIGRAR}"))?;
    let destino = destino.ok_or_else(|| format!("falta --destino\n{USO_MIGRAR}"))?;
    Ok(OpcoesMigracaoLegado {
        origem,
        destino,
        copiar_midia,
        mapeamentos_pessoa,
    })
}

pub fn cli_migrar_legado(args: &[String]) -> Result<String, String> {
    let op = parsear_args_migrar(args)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime migração: {e}"))?;
    let resumo = rt.block_on(executar_migracao_legado(&op))?;
    serde_json::to_string_pretty(&resumo).map_err(|e| format!("serializar resumo: {e}"))
}
