//! Importação em lote de chaves para o cofre do núcleo (`servico chaves importar`).
//!
//! Recebe nomes e valores sem jamais aceitar segredo por argumento de linha de comando, sem
//! imprimir ou gravar valores em log/auditoria e sem criar arquivos temporários. Suporta os
//! escopos `pessoal`, `time`, `restrito` e `app` (cifra HKDF-SHA256 v2 no escopo da chave,
//! garantindo `cofres_externos` `local_hkdf` coerente com `trg_chaves_coerencia_ins`).
//!
//! É idempotente por comparação em tempo constante contra o valor decifrado já gravado:
//! - `novo`: cria o registro cifrado;
//! - `igual`: não altera `valor_enc`, `etag` nem `rotacionado_em`;
//! - `diferente`: atualiza o valor cifrado (ou ignora com `--so-novas`).
//!
//! Com `--ensaio`, não grava nada em disco nem no banco e imprime apenas os nomes e a ação
//! planejada (`criar`, `manter`, `atualizar`, `ignorar`), nunca valores.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use nucleo_arquivos_eventos::c5::repositorio::{
    EntradaAuditoriaC5, EscopoChaveC5, MAX_BYTES_VALOR_SEGREDO, RepositorioC5,
    calcular_sufixo_mascarado, validar_nome_chave,
};
use nucleo_arquivos_eventos::c5::{gerar_token_csprng_hex, igualdade_tempo_constante};
use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use nucleo_fundacao::esquema::abrir_conjunto_bancos_com_raiz;
use nucleo_subir::c4::ciclo_vida_e_ponte::{mascarar_sufixo_chave, validar_nome_chave_app};
use nucleo_subir::c4::manifesto_e_acesso::ChaveDeclaradaApp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tokio::io::AsyncReadExt;
use zeroize::Zeroizing;

use crate::banco;
use crate::config::Config;
use crate::util;

/// Teto de bytes aceito ao ler um arquivo de chaves ou a entrada padrão (4 MiB).
pub const MAX_ENTRADA_BYTES: usize = 4 * 1024 * 1024;
/// Teto de bytes aceito ao ler uma lista de nomes (1 MiB).
pub const MAX_LISTA_NOMES_BYTES: usize = 1024 * 1024;
/// Teto de chaves por lote.
pub const MAX_CHAVES_LOTE: usize = 2_048;
/// Prazo máximo por invocação do comando leitor externo.
const PRAZO_LEITOR_SEG: u64 = 15;
/// Teto de leitura descartada do `stderr` do leitor externo.
const MAX_STDERR_DESCARTADO: usize = 64 * 1024;

pub const USO_CHAVES_IMPORTAR: &str = "uso:
  servico chaves importar --config <arquivo.toml> --escopo <pessoal|time|restrito|app>
      [--pessoa <id>] [--app <slug>] [--cofre <cofre_id>] [--ator <id>]
      (--arquivo <arquivo 0600> | --stdin | --stdin-nulo | --leitor-comando <executavel>)
      [--nome <NOME>]... [--nomes-arquivo <arquivo>] [--nomes-stdin]
      [--conferir-app] [--so-novas] [--preservar-fim-linha] [--ensaio]";

const ERRO_VALOR_EM_ARGV: &str = "valor de chave nunca vai em argumento de linha de comando: \
    use --arquivo (0600), --stdin, --stdin-nulo ou --leitor-comando";

/// Fonte de onde vêm os valores do lote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FonteValores {
    /// Arquivo `.env` (`NOME=VALOR`) regular com permissão restrita (`0600`/`0400`).
    ArquivoEnv(PathBuf),
    /// Entrada padrão no formato `.env` (`NOME=VALOR`).
    StdinEnv,
    /// Entrada padrão em registros separados por byte NUL (`NOME=VALOR\0`).
    StdinNulo,
    /// Executável chamado diretamente (sem shell) como `<executavel> <NOME>`, devolvendo o valor
    /// em `stdout`.
    LeitorComando(PathBuf),
}

/// Origem opcional da lista fechada de nomes a importar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FiltroNomes {
    pub nomes_cli: Vec<String>,
    pub nomes_arquivo: Option<PathBuf>,
    pub nomes_stdin: bool,
}

/// Opções validadas de uma execução de `servico chaves importar`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcoesImportar {
    pub config: PathBuf,
    pub escopo: EscopoChaveC5,
    pub pessoa: Option<String>,
    pub app: Option<String>,
    pub cofre_id: Option<String>,
    pub ator: String,
    pub fonte: FonteValores,
    pub filtro_nomes: FiltroNomes,
    pub conferir_app: bool,
    pub so_novas: bool,
    pub preservar_fim_linha: bool,
    pub ensaio: bool,
}

/// Destino normalizado de um lote dentro de `chaves_cofre`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinoLote {
    pub escopo: EscopoChaveC5,
    pub dono_ou_app_id: String,
    pub cofre_explicito: Option<String>,
    pub ator: String,
    pub conferir_app: bool,
    pub so_novas: bool,
    pub ensaio: bool,
}

/// Classificação de cada chave em relação ao estado atual do cofre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SituacaoChave {
    Novo,
    Igual,
    Diferente,
}

/// Ação executada (ou planejada no `--ensaio`) para cada chave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoChave {
    Criar,
    Manter,
    Atualizar,
    Ignorar,
}

/// Item do relatório final — traz apenas nome, situação e ação, jamais valor ou sufixo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRelatorioImportacao {
    pub nome: String,
    pub situacao: SituacaoChave,
    pub acao: AcaoChave,
}

/// Contadores agregados do lote.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoContagens {
    pub total: usize,
    pub novas: usize,
    pub iguais: usize,
    pub diferentes: usize,
    pub gravadas: usize,
}

/// Saída JSON estruturada de `servico chaves importar` (zero segredos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioImportacao {
    pub ensaio: bool,
    pub escopo: String,
    pub dono_ou_app_id: String,
    pub cofre_id: Option<String>,
    pub cofre_criaria: bool,
    pub resumo: ResumoContagens,
    pub itens: Vec<ItemRelatorioImportacao>,
}

/// Valida slug de aplicativo no mesmo contrato de `c4_apps.rs` e `apps_hospedados`: `1..=32`,
/// `[a-z0-9-]`, sem `-` nas pontas e fora dos slugs reservados.
pub fn slug_app_valido(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && !matches!(s, "portal" | "api" | "auth" | "www" | "previas")
        && !s.starts_with("pv")
}

/// Valida nome de chave respeitando o escopo alvo: `^[A-Z0-9_]{2,64}$` sempre e, no escopo `app`,
/// também a regra `C4-17.3` (recusa prefixo reservado `NUCLEO_`).
pub fn validar_nome_para_escopo(escopo: EscopoChaveC5, nome: &str) -> Result<(), String> {
    validar_nome_chave(nome).map_err(|_| format!("nome de chave inválido: {nome}"))?;
    if escopo == EscopoChaveC5::App {
        validar_nome_chave_app(nome).map_err(|_| {
            format!("nome de chave inválido ou reservado (NUCLEO_*) para app: {nome}")
        })?;
    }
    Ok(())
}

/// Valida valor de segredo importado em lote (`1..=8.192` bytes, sem byte NUL nem `\r` solto).
/// No escopo `app` (`C4-17.3`) exige estritamente linha única (recusa `\r` e `\n` para evitar
/// injeção de variáveis de ambiente). Nos escopos `pessoal`/`time`/`restrito` aceita `\n` para
/// suportar segredos multilinha (ex.: PEM) na importação em lote, gravando sufixo mascarado cheio.
/// A mensagem nunca ecoa o valor.
pub fn validar_valor_para_escopo(
    escopo: EscopoChaveC5,
    nome: &str,
    valor: &str,
) -> Result<(), String> {
    validar_valor_importacao(nome, valor)?;
    if escopo == EscopoChaveC5::App && (valor.contains('\n') || valor.contains('\r')) {
        return Err(format!(
            "valor de chave de app deve ser linha única (sem quebra de linha) para a chave {nome}"
        ));
    }
    Ok(())
}

/// Valida valor de segredo importado em lote (`1..=8.192` bytes, sem byte NUL nem `\r` solto;
/// aceita `\n` e aspas para escopos não-app). A mensagem nunca ecoa o valor.
pub fn validar_valor_importacao(nome: &str, valor: &str) -> Result<(), String> {
    if valor.is_empty() {
        return Err(format!("valor vazio para a chave {nome}"));
    }
    if valor.len() > MAX_BYTES_VALOR_SEGREDO {
        return Err(format!(
            "valor excede o teto de {MAX_BYTES_VALOR_SEGREDO} bytes para a chave {nome}"
        ));
    }
    if valor.contains('\0') {
        return Err(format!(
            "valor contém byte NUL proibido para a chave {nome}"
        ));
    }
    if valor.contains('\r') {
        return Err(format!(
            "valor contém retorno de carro (\\r) proibido para a chave {nome}"
        ));
    }
    Ok(())
}

/// Sufixo mascarado seguro para gravação em `chaves_cofre`: no escopo `app` segue `C4-17.2`
/// (`****` + 4 finais com `>= 8` chars); nos demais escopos usa a máscara C5 e, se houver qualquer
/// caractere de controle (como `\n`), retorna `"••••••••"` sem expor fragmento.
fn sufixo_mascarado_para_escopo(escopo: EscopoChaveC5, valor: &str) -> String {
    if escopo == EscopoChaveC5::App {
        return mascarar_sufixo_chave(valor);
    }
    sufixo_mascarado_seguro(valor)
}

/// Sufixo mascarado seguro para gravação em `chaves_cofre`: se houver qualquer caractere de
/// controle (como quebra de linha), retorna a máscara cheia `"••••••••"` sem expor fragmento.
fn sufixo_mascarado_seguro(valor: &str) -> String {
    if valor.chars().any(char::is_control) {
        return "••••••••".to_owned();
    }
    calcular_sufixo_mascarado(valor)
}

fn escopo_hkdf_chave(escopo: EscopoChaveC5, dono_ou_app_id: &str) -> EscopoCofre {
    match escopo {
        EscopoChaveC5::Pessoal => EscopoCofre::Pessoa(dono_ou_app_id.to_owned()),
        EscopoChaveC5::Time => EscopoCofre::Time("_".to_owned()),
        EscopoChaveC5::Restrito => EscopoCofre::Personalizado {
            escopo: "restrito".to_owned(),
            id: dono_ou_app_id.to_owned(),
        },
        EscopoChaveC5::App => EscopoCofre::Personalizado {
            escopo: "app".to_owned(),
            id: dono_ou_app_id.to_owned(),
        },
    }
}

fn validar_cofre_id(s: &str) -> Result<String, String> {
    let t = s.trim();
    if t.is_empty() || t.len() > 128 || !util::id_valido(t) {
        return Err("--cofre: identificador inválido".to_owned());
    }
    Ok(t.to_owned())
}

fn validar_pessoa_arg(s: &str, flag: &str) -> Result<String, String> {
    let t = s.trim();
    if t == "_" || !util::pessoa_valida(t) {
        return Err(format!("{flag}: identificador de pessoa inválido"));
    }
    Ok(t.to_owned())
}

/// Analisa argumentos CLI garantindo falha fechada caso alguém tente passar valor na linha de
/// comando. Nenhuma mensagem de erro ecoa valores.
pub fn parsear_args(args: &[String]) -> Result<OpcoesImportar, String> {
    // Guarda antecipada: recusa qualquer tentativa de passar valor em argumento antes mesmo de
    // interpretar as demais opções, sem jamais ecoar o conteúdo do argumento.
    for a in args {
        if matches!(
            a.as_str(),
            "--valor" | "-v" | "--segredo" | "--senha" | "--env"
        ) || a.starts_with("--valor=")
            || a.starts_with("--segredo=")
            || a.starts_with("--senha=")
            || a.starts_with("--env=")
        {
            return Err(ERRO_VALOR_EM_ARGV.to_owned());
        }
    }

    let mut config: Option<PathBuf> = None;
    let mut escopo: Option<EscopoChaveC5> = None;
    let mut pessoa: Option<String> = None;
    let mut app: Option<String> = None;
    let mut cofre_id: Option<String> = None;
    let mut ator: Option<String> = None;
    let mut fonte: Option<FonteValores> = None;
    let mut nomes_cli: Vec<String> = Vec::new();
    let mut nomes_arquivo: Option<PathBuf> = None;
    let mut nomes_stdin = false;
    let mut conferir_app = false;
    let mut so_novas = false;
    let mut preservar_fim_linha = false;
    let mut ensaio = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let proximo = |idx: &mut usize, flag: &str| -> Result<&str, String> {
            *idx += 1;
            args.get(*idx)
                .map(String::as_str)
                .ok_or_else(|| format!("falta valor para {flag}"))
        };
        let definir_fonte = |destino: &mut Option<FonteValores>, nova: FonteValores| {
            if destino.is_some() {
                return Err(
                    "informe apenas uma fonte de valores (--arquivo, --stdin, --stdin-nulo ou --leitor-comando)"
                        .to_owned(),
                );
            }
            *destino = Some(nova);
            Ok(())
        };

        match a {
            "--config" => {
                let v = proximo(&mut i, "--config")?;
                config = Some(PathBuf::from(v));
            }
            "--escopo" => {
                let v = proximo(&mut i, "--escopo")?;
                escopo = Some(match v.trim() {
                    "pessoal" => EscopoChaveC5::Pessoal,
                    "time" => EscopoChaveC5::Time,
                    "restrito" => EscopoChaveC5::Restrito,
                    "app" => EscopoChaveC5::App,
                    _ => return Err("--escopo: use pessoal, time, restrito ou app".to_owned()),
                });
            }
            "--pessoa" => {
                let v = proximo(&mut i, "--pessoa")?;
                pessoa = Some(validar_pessoa_arg(v, "--pessoa")?);
            }
            "--app" => {
                let v = proximo(&mut i, "--app")?;
                let slug = v.trim().to_ascii_lowercase();
                if !slug_app_valido(&slug) {
                    return Err(
                        "--app: slug inválido (1..=32, [a-z0-9-], sem hífen nas pontas)".to_owned(),
                    );
                }
                app = Some(slug);
            }
            "--cofre" => {
                let v = proximo(&mut i, "--cofre")?;
                cofre_id = Some(validar_cofre_id(v)?);
            }
            "--ator" => {
                let v = proximo(&mut i, "--ator")?;
                ator = Some(validar_pessoa_arg(v, "--ator")?);
            }
            "--arquivo" => {
                let v = proximo(&mut i, "--arquivo")?;
                definir_fonte(&mut fonte, FonteValores::ArquivoEnv(PathBuf::from(v)))?;
            }
            "--stdin" => {
                definir_fonte(&mut fonte, FonteValores::StdinEnv)?;
            }
            "--stdin-nulo" => {
                definir_fonte(&mut fonte, FonteValores::StdinNulo)?;
            }
            "--leitor-comando" => {
                let v = proximo(&mut i, "--leitor-comando")?;
                if v.is_empty() || v.chars().any(char::is_control) {
                    return Err("--leitor-comando: caminho de executável inválido".to_owned());
                }
                definir_fonte(&mut fonte, FonteValores::LeitorComando(PathBuf::from(v)))?;
            }
            "--nome" => {
                let v = proximo(&mut i, "--nome")?;
                if v.contains('=') {
                    return Err("--nome recebe apenas o nome da chave, nunca nome=valor".to_owned());
                }
                let nome_ok = validar_nome_chave(v.trim()).map_err(|_| {
                    "--nome inválido: use apenas [A-Z0-9_] com 2 a 64 caracteres".to_owned()
                })?;
                nomes_cli.push(nome_ok);
            }
            "--nomes-arquivo" => {
                let v = proximo(&mut i, "--nomes-arquivo")?;
                if nomes_arquivo.is_some() {
                    return Err("informe --nomes-arquivo no máximo uma vez".to_owned());
                }
                nomes_arquivo = Some(PathBuf::from(v));
            }
            "--nomes-stdin" => {
                nomes_stdin = true;
            }
            "--conferir-app" => {
                conferir_app = true;
            }
            "--so-novas" => {
                so_novas = true;
            }
            "--preservar-fim-linha" => {
                preservar_fim_linha = true;
            }
            "--ensaio" => {
                ensaio = true;
            }
            "-h" | "--help" => {
                return Err(USO_CHAVES_IMPORTAR.to_owned());
            }
            desconhecida => {
                // Nunca ecoa o trecho após '=' caso alguém tenha tentado passar um valor.
                let rotulo = desconhecida.split('=').next().unwrap_or(desconhecida);
                if rotulo.starts_with('-') {
                    return Err(format!(
                        "opção desconhecida: {rotulo}\n{USO_CHAVES_IMPORTAR}"
                    ));
                }
                return Err(format!(
                    "argumento posicional inesperado (valores nunca vão em argumento)\n{USO_CHAVES_IMPORTAR}"
                ));
            }
        }
        i += 1;
    }

    let Some(config) = config else {
        return Err(format!("falta --config\n{USO_CHAVES_IMPORTAR}"));
    };
    let Some(escopo) = escopo else {
        return Err(format!("falta --escopo\n{USO_CHAVES_IMPORTAR}"));
    };
    let Some(fonte) = fonte else {
        return Err(format!(
            "falta fonte de valores (--arquivo, --stdin, --stdin-nulo ou --leitor-comando)\n{USO_CHAVES_IMPORTAR}"
        ));
    };

    if nomes_stdin && matches!(fonte, FonteValores::StdinEnv | FonteValores::StdinNulo) {
        return Err("--nomes-stdin não pode ser combinado com --stdin ou --stdin-nulo".to_owned());
    }
    if matches!(fonte, FonteValores::LeitorComando(_))
        && nomes_cli.is_empty()
        && nomes_arquivo.is_none()
        && !nomes_stdin
    {
        return Err(
            "--leitor-comando exige lista de nomes (--nome, --nomes-arquivo ou --nomes-stdin)"
                .to_owned(),
        );
    }

    match escopo {
        EscopoChaveC5::Pessoal => {
            if pessoa.is_none() {
                return Err("--escopo pessoal exige --pessoa <id>".to_owned());
            }
            if app.is_some() || conferir_app {
                return Err("--app e --conferir-app só valem com --escopo app".to_owned());
            }
        }
        EscopoChaveC5::Time => {
            if app.is_some() || conferir_app {
                return Err("--app e --conferir-app só valem com --escopo app".to_owned());
            }
            if pessoa.is_some() {
                return Err(
                    "--pessoa não se usa com --escopo time (use --ator para auditoria)".to_owned(),
                );
            }
        }
        EscopoChaveC5::Restrito => {
            if cofre_id.is_none() {
                return Err("--escopo restrito exige --cofre <cofre_id>".to_owned());
            }
            if app.is_some() || conferir_app {
                return Err("--app e --conferir-app só valem com --escopo app".to_owned());
            }
            if pessoa.is_some() {
                return Err(
                    "--pessoa não se usa com --escopo restrito (use --ator para auditoria)"
                        .to_owned(),
                );
            }
        }
        EscopoChaveC5::App => {
            if app.is_none() {
                return Err("--escopo app exige --app <slug>".to_owned());
            }
            if pessoa.is_some() {
                return Err(
                    "--pessoa não se usa com --escopo app (use --ator para auditoria)".to_owned(),
                );
            }
        }
    }

    let ator_final = ator.unwrap_or_else(|| {
        if escopo == EscopoChaveC5::Pessoal {
            pessoa.clone().unwrap_or_else(|| "_cli".to_owned())
        } else {
            "_cli".to_owned()
        }
    });

    Ok(OpcoesImportar {
        config,
        escopo,
        pessoa,
        app,
        cofre_id,
        ator: ator_final,
        fonte,
        filtro_nomes: FiltroNomes {
            nomes_cli,
            nomes_arquivo,
            nomes_stdin,
        },
        conferir_app,
        so_novas,
        preservar_fim_linha,
        ensaio,
    })
}

/// Abre arquivo regular sem seguir symlink e lê até `teto_bytes`. Se `exigir_privado`, recusa
/// permissões abertas para grupo ou outros (`mode & 0o077 != 0`).
fn ler_arquivo_seguro(
    caminho: &Path,
    exigir_privado: bool,
    teto_bytes: usize,
    rotulo: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let arquivo = opts
        .open(caminho)
        .map_err(|e| format!("{rotulo}: não foi possível abrir (sem symlink): {e}"))?;
    let meta = arquivo
        .metadata()
        .map_err(|e| format!("{rotulo}: falha ao ler metadados: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{rotulo}: caminho não é um arquivo regular"));
    }
    #[cfg(unix)]
    if exigir_privado && meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{rotulo}: permissão aberta recusada (exige 0600 ou 0400)"
        ));
    }
    if meta.len() > teto_bytes as u64 {
        return Err(format!("{rotulo}: excede o teto de {teto_bytes} bytes"));
    }
    let cap = usize::try_from(meta.len())
        .unwrap_or(teto_bytes)
        .min(teto_bytes)
        .saturating_add(1);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    let mut limitado = arquivo.take((teto_bytes as u64).saturating_add(1));
    limitado
        .read_to_end(&mut buf)
        .map_err(|e| format!("{rotulo}: falha de leitura: {e}"))?;
    if buf.len() > teto_bytes {
        return Err(format!("{rotulo}: excede o teto de {teto_bytes} bytes"));
    }
    Ok(buf)
}

fn ler_stdin_limitado(teto_bytes: usize, rotulo: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(Vec::with_capacity(teto_bytes.saturating_add(1)));
    let mut limitado = std::io::stdin().take((teto_bytes as u64).saturating_add(1));
    limitado
        .read_to_end(&mut buf)
        .map_err(|e| format!("{rotulo}: falha ao ler entrada padrão: {e}"))?;
    if buf.len() > teto_bytes {
        return Err(format!(
            "{rotulo}: entrada padrão excede o teto de {teto_bytes} bytes"
        ));
    }
    Ok(buf)
}

/// Analisa uma lista de nomes (um por linha, aceita LF/CRLF, ignora linhas vazias e `#`).
/// Recusa nomes inválidos ou repetidos, sem jamais ecoar entradas não validadas.
pub fn parsear_lista_nomes(texto: &str) -> Result<Vec<String>, String> {
    let sem_bom = texto.strip_prefix('\u{feff}').unwrap_or(texto);
    let mut vistos = BTreeSet::new();
    let mut lista = Vec::new();
    for (idx, linha_crua) in sem_bom.split('\n').enumerate() {
        let num_linha = idx + 1;
        let linha = linha_crua.strip_suffix('\r').unwrap_or(linha_crua).trim();
        if linha.is_empty() || linha.starts_with('#') {
            continue;
        }
        if linha.contains('=') {
            return Err(format!(
                "lista de nomes (linha {num_linha}): informe apenas nomes, nunca nome=valor"
            ));
        }
        let nome = validar_nome_chave(linha).map_err(|_| {
            format!(
                "lista de nomes (linha {num_linha}): nome inválido (esperado ^[A-Z0-9_]{{2,64}}$)"
            )
        })?;
        if !vistos.insert(nome.clone()) {
            return Err(format!("nome repetido na lista: {nome}"));
        }
        if lista.len() >= MAX_CHAVES_LOTE {
            return Err(format!("lista excede o teto de {MAX_CHAVES_LOTE} chaves"));
        }
        lista.push(nome);
    }
    Ok(lista)
}

/// Junta e valida todas as fontes de nomes (`--nome`, `--nomes-arquivo`, `--nomes-stdin`),
/// recusando repetições entre elas.
fn resolver_filtro_nomes(filtro: &FiltroNomes) -> Result<Option<Vec<String>>, String> {
    if filtro.nomes_cli.is_empty() && filtro.nomes_arquivo.is_none() && !filtro.nomes_stdin {
        return Ok(None);
    }
    let mut vistos = BTreeSet::new();
    let mut nomes = Vec::new();
    let mut adicionar = |nome: String| -> Result<(), String> {
        if !vistos.insert(nome.clone()) {
            return Err(format!("nome repetido na lista: {nome}"));
        }
        if nomes.len() >= MAX_CHAVES_LOTE {
            return Err(format!("lista excede o teto de {MAX_CHAVES_LOTE} chaves"));
        }
        nomes.push(nome);
        Ok(())
    };

    for n in &filtro.nomes_cli {
        adicionar(n.clone())?;
    }
    if let Some(ref arq) = filtro.nomes_arquivo {
        let bytes = ler_arquivo_seguro(arq, false, MAX_LISTA_NOMES_BYTES, "--nomes-arquivo")?;
        let txt = String::from_utf8(bytes.to_vec())
            .map_err(|_| "--nomes-arquivo: UTF-8 inválido".to_owned())?;
        for n in parsear_lista_nomes(&txt)? {
            adicionar(n)?;
        }
    }
    if filtro.nomes_stdin {
        let bytes = ler_stdin_limitado(MAX_LISTA_NOMES_BYTES, "--nomes-stdin")?;
        let txt = String::from_utf8(bytes.to_vec())
            .map_err(|_| "--nomes-stdin: UTF-8 inválido".to_owned())?;
        for n in parsear_lista_nomes(&txt)? {
            adicionar(n)?;
        }
    }
    if nomes.is_empty() {
        return Err("lista de nomes vazia".to_owned());
    }
    Ok(Some(nomes))
}

/// Analisa formato `.env` (`NOME=VALOR`) com suporte completo a:
/// - BOM UTF-8 opcional;
/// - quebras de linha `LF` e `CRLF`;
/// - comentários `#` em linha própria e prefixo opcional `export `;
/// - valores crus, com aspas simples `'...'` (literais, inclusive multilinha) e aspas duplas
///   `"..."` (com escapes `\"`, `\\`, `\n`, `\r`, `\t`, `\$` e multilinha real);
/// - detecção estrita de nome repetido (falha fechada antes de gravar).
///
/// Nenhuma mensagem de erro ecoa o valor ou texto não validado da linha.
pub fn parsear_env(conteudo: &str) -> Result<BTreeMap<String, Zeroizing<String>>, String> {
    let sem_bom = conteudo.strip_prefix('\u{feff}').unwrap_or(conteudo);
    let bytes = sem_bom.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut linha = 1usize;
    let mut saida: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();

    while pos < len {
        // Pula espaços horizontais no início da linha.
        while pos < len && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        // Linha vazia (LF ou CRLF).
        if bytes[pos] == b'\r' {
            pos += 1;
            if pos < len && bytes[pos] == b'\n' {
                pos += 1;
            }
            linha += 1;
            continue;
        }
        if bytes[pos] == b'\n' {
            pos += 1;
            linha += 1;
            continue;
        }
        // Linha de comentário.
        if bytes[pos] == b'#' {
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
            if pos < len && bytes[pos] == b'\n' {
                pos += 1;
                linha += 1;
            }
            continue;
        }

        let linha_inicio = linha;
        // Prefixo opcional `export ` / `export\t`.
        if bytes[pos..].starts_with(b"export ") || bytes[pos..].starts_with(b"export\t") {
            pos += 7;
            while pos < len && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
        }

        // Lê até '=' ou fim da linha (UTF-8 garantido: ASCII '=', '\n', '\r' nunca aparecem em
        // bytes de continuação UTF-8).
        let inicio_nome = pos;
        let mut achou_igual = false;
        while pos < len && bytes[pos] != b'\n' && bytes[pos] != b'\r' {
            if bytes[pos] == b'=' {
                achou_igual = true;
                break;
            }
            pos += 1;
        }
        if !achou_igual {
            return Err(format!(
                "linha {linha_inicio} inválida na entrada: esperado NOME=VALOR"
            ));
        }

        let nome_bruto = &sem_bom[inicio_nome..pos];
        let nome = validar_nome_chave(nome_bruto.trim()).map_err(|_| {
            format!("nome de chave inválido na linha {linha_inicio} (esperado ^[A-Z0-9_]{{2,64}}$)")
        })?;
        // Pula '=' e espaços horizontais opcionais antes do valor (ex.: `NOME = valor`, `NOME = "x"`).
        pos += 1;
        while pos < len && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }

        if saida.contains_key(&nome) {
            return Err(format!("nome repetido na entrada: {nome}"));
        }
        if saida.len() >= MAX_CHAVES_LOTE {
            return Err(format!("entrada excede o teto de {MAX_CHAVES_LOTE} chaves"));
        }

        let valor = if pos < len && bytes[pos] == b'"' {
            pos += 1;
            let cap = (len.saturating_sub(pos)).min(MAX_BYTES_VALOR_SEGREDO);
            let mut v = Zeroizing::new(String::with_capacity(cap));
            let mut fechou = false;
            while pos < len {
                match bytes[pos] {
                    b'"' => {
                        pos += 1;
                        fechou = true;
                        break;
                    }
                    b'\\' => {
                        pos += 1;
                        if pos >= len {
                            return Err(format!(
                                "escape incompleto no valor de {nome} (linha {linha_inicio})"
                            ));
                        }
                        match bytes[pos] {
                            b'n' => {
                                v.push('\n');
                                pos += 1;
                            }
                            b'r' => {
                                v.push('\r');
                                pos += 1;
                            }
                            b't' => {
                                v.push('\t');
                                pos += 1;
                            }
                            b'"' => {
                                v.push('"');
                                pos += 1;
                            }
                            b'\\' => {
                                v.push('\\');
                                pos += 1;
                            }
                            b'$' => {
                                v.push('$');
                                pos += 1;
                            }
                            b'\r' => {
                                pos += 1;
                                if pos < len && bytes[pos] == b'\n' {
                                    pos += 1;
                                }
                                linha += 1;
                            }
                            b'\n' => {
                                pos += 1;
                                linha += 1;
                            }
                            _ => {
                                if let Some(ch) = sem_bom[pos..].chars().next() {
                                    v.push('\\');
                                    v.push(ch);
                                    pos += ch.len_utf8();
                                } else {
                                    pos = len;
                                }
                            }
                        }
                    }
                    b'\r' => {
                        if pos + 1 < len && bytes[pos + 1] == b'\n' {
                            pos += 2;
                            v.push('\n');
                            linha += 1;
                        } else {
                            pos += 1;
                            v.push('\r');
                        }
                    }
                    b'\n' => {
                        pos += 1;
                        v.push('\n');
                        linha += 1;
                    }
                    _ => {
                        if let Some(ch) = sem_bom[pos..].chars().next() {
                            v.push(ch);
                            pos += ch.len_utf8();
                        } else {
                            pos = len;
                        }
                    }
                }
            }
            if !fechou {
                return Err(format!(
                    "aspas duplas não fechadas no valor de {nome} (linha {linha_inicio})"
                ));
            }
            consumir_resto_linha_apos_aspas(bytes, &mut pos, &mut linha, &nome, linha_inicio)?;
            v
        } else if pos < len && bytes[pos] == b'\'' {
            pos += 1;
            let cap = (len.saturating_sub(pos)).min(MAX_BYTES_VALOR_SEGREDO);
            let mut v = Zeroizing::new(String::with_capacity(cap));
            let mut fechou = false;
            while pos < len {
                match bytes[pos] {
                    b'\'' => {
                        pos += 1;
                        fechou = true;
                        break;
                    }
                    b'\r' => {
                        if pos + 1 < len && bytes[pos + 1] == b'\n' {
                            pos += 2;
                            v.push('\n');
                            linha += 1;
                        } else {
                            pos += 1;
                            v.push('\r');
                        }
                    }
                    b'\n' => {
                        pos += 1;
                        v.push('\n');
                        linha += 1;
                    }
                    _ => {
                        if let Some(ch) = sem_bom[pos..].chars().next() {
                            v.push(ch);
                            pos += ch.len_utf8();
                        } else {
                            pos = len;
                        }
                    }
                }
            }
            if !fechou {
                return Err(format!(
                    "aspas simples não fechadas no valor de {nome} (linha {linha_inicio})"
                ));
            }
            consumir_resto_linha_apos_aspas(bytes, &mut pos, &mut linha, &nome, linha_inicio)?;
            v
        } else {
            let inicio_val = pos;
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
            let mut fim_val = if pos > inicio_val && bytes[pos - 1] == b'\r' {
                pos - 1
            } else {
                pos
            };
            // Em valor sem aspas, ` #...` ou `\t#...` inicia comentário de fim de linha; `#` colado
            // ao texto (ex.: `base64==#comhash`) é preservado literalmente.
            let mut idx_com = inicio_val;
            while idx_com < fim_val {
                if bytes[idx_com] == b'#'
                    && idx_com > inicio_val
                    && matches!(bytes[idx_com - 1], b' ' | b'\t')
                {
                    fim_val = idx_com;
                    break;
                }
                idx_com += 1;
            }
            while fim_val > inicio_val && matches!(bytes[fim_val - 1], b' ' | b'\t') {
                fim_val -= 1;
            }
            let v = Zeroizing::new(sem_bom[inicio_val..fim_val].to_owned());
            if pos < len && bytes[pos] == b'\n' {
                pos += 1;
                linha += 1;
            }
            v
        };

        validar_valor_importacao(&nome, &valor)?;
        saida.insert(nome, valor);
    }

    Ok(saida)
}

fn consumir_resto_linha_apos_aspas(
    bytes: &[u8],
    pos: &mut usize,
    linha: &mut usize,
    nome: &str,
    linha_inicio: usize,
) -> Result<(), String> {
    let len = bytes.len();
    while *pos < len && matches!(bytes[*pos], b' ' | b'\t') {
        *pos += 1;
    }
    if *pos < len && bytes[*pos] == b'#' {
        while *pos < len && bytes[*pos] != b'\n' {
            *pos += 1;
        }
    }
    if *pos >= len {
        return Ok(());
    }
    if bytes[*pos] == b'\r' {
        *pos += 1;
        if *pos < len && bytes[*pos] == b'\n' {
            *pos += 1;
        }
        *linha += 1;
        return Ok(());
    }
    if bytes[*pos] == b'\n' {
        *pos += 1;
        *linha += 1;
        return Ok(());
    }
    Err(format!(
        "erro de sintaxe após aspas de fechamento no valor de {nome} (linha {linha_inicio})"
    ))
}

/// Analisa registros `NOME=VALOR\0` vindos de `--stdin-nulo`. Preserva quebras de linha, aspas e
/// espaços literalmente sem ambiguidade.
pub fn parsear_nulo(bytes: &[u8]) -> Result<BTreeMap<String, Zeroizing<String>>, String> {
    let mut saida: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    let mut indice = 0usize;
    for registro in bytes.split(|&b| b == 0) {
        if registro.is_empty() {
            continue;
        }
        indice += 1;
        let Some(pos_eq) = registro.iter().position(|&b| b == b'=') else {
            return Err(format!(
                "registro {indice} inválido na entrada NUL: esperado NOME=VALOR"
            ));
        };
        let nome_str = std::str::from_utf8(&registro[..pos_eq]).map_err(|_| {
            format!("registro {indice} inválido na entrada NUL: nome não é UTF-8 válido")
        })?;
        let nome = validar_nome_chave(nome_str.trim()).map_err(|_| {
            format!("nome de chave inválido no registro {indice} (esperado ^[A-Z0-9_]{{2,64}}$)")
        })?;
        if saida.contains_key(&nome) {
            return Err(format!("nome repetido na entrada: {nome}"));
        }
        if saida.len() >= MAX_CHAVES_LOTE {
            return Err(format!("entrada excede o teto de {MAX_CHAVES_LOTE} chaves"));
        }
        let valor_str = std::str::from_utf8(&registro[pos_eq + 1..])
            .map_err(|_| format!("valor com UTF-8 inválido para a chave {nome}"))?;
        let valor = Zeroizing::new(valor_str.to_owned());
        validar_valor_importacao(&nome, &valor)?;
        saida.insert(nome, valor);
    }
    Ok(saida)
}

/// Invoca `<executavel> <NOME>` diretamente (sem shell), lê `stdout` em `Zeroizing<Vec<u8>>` com
/// teto de tamanho e prazo, descarta `stderr` e nunca ecoa nenhum byte de saída em erro.
async fn ler_valor_por_comando(
    executavel: &Path,
    nome: &str,
    preservar_fim_linha: bool,
) -> Result<Zeroizing<String>, String> {
    let mut cmd = tokio::process::Command::new(executavel);
    cmd.arg(nome)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut filho = cmd
        .spawn()
        .map_err(|e| format!("falha ao iniciar leitor para a chave {nome}: {e}"))?;
    let Some(out) = filho.stdout.take() else {
        return Err(format!("leitor sem stdout para a chave {nome}"));
    };
    let Some(err) = filho.stderr.take() else {
        return Err(format!("leitor sem stderr para a chave {nome}"));
    };

    let limite_stdout = MAX_BYTES_VALOR_SEGREDO + 16;
    let tarefa = async {
        let ler_out = async move {
            let mut out = out;
            let mut buf = Zeroizing::new(Vec::with_capacity(limite_stdout));
            let mut pedaco = Zeroizing::new([0u8; 4096]);
            let mut estourou = false;
            loop {
                let n = out
                    .read(&mut *pedaco)
                    .await
                    .map_err(|e| format!("falha ao ler stdout do leitor para {nome}: {e}"))?;
                if n == 0 {
                    break;
                }
                if buf.len().saturating_add(n) > limite_stdout {
                    estourou = true;
                    break;
                }
                buf.extend_from_slice(&pedaco[..n]);
            }
            drop(out);
            Ok::<(Zeroizing<Vec<u8>>, bool), String>((buf, estourou))
        };
        let drenar_err = async move {
            let mut err = err;
            let mut descarte = Zeroizing::new([0u8; 4096]);
            let mut total = 0usize;
            loop {
                match err.read(&mut *descarte).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        total = total.saturating_add(n);
                        if total >= MAX_STDERR_DESCARTADO {
                            break;
                        }
                    }
                }
            }
            drop(err);
        };
        let (res_out, ()) = tokio::join!(ler_out, drenar_err);
        let (buf, estourou) = res_out?;
        if estourou {
            let _ = filho.kill().await;
            let _ = filho.wait().await;
            return Err(format!(
                "leitor excedeu o teto de {MAX_BYTES_VALOR_SEGREDO} bytes para a chave {nome}"
            ));
        }
        let st = filho
            .wait()
            .await
            .map_err(|e| format!("falha ao aguardar leitor para a chave {nome}: {e}"))?;
        if !st.success() {
            let cod = st.code().unwrap_or(-1);
            return Err(format!("leitor falhou para a chave {nome} (código {cod})"));
        }
        Ok(buf)
    };

    let bruto = tokio::time::timeout(Duration::from_secs(PRAZO_LEITOR_SEG), tarefa)
        .await
        .map_err(|_| {
            format!("leitor excedeu o prazo de {PRAZO_LEITOR_SEG} s para a chave {nome}")
        })??;

    let texto = std::str::from_utf8(bruto.as_slice())
        .map_err(|_| format!("leitor devolveu UTF-8 inválido para a chave {nome}"))?;
    let mut valor = Zeroizing::new(texto.to_owned());
    if !preservar_fim_linha {
        if valor.ends_with("\r\n") {
            let novo_len = valor.len().saturating_sub(2);
            valor.truncate(novo_len);
        } else if valor.ends_with('\n') {
            valor.pop();
        }
    }
    validar_valor_importacao(nome, &valor)?;
    Ok(valor)
}

/// Carrega os pares `(nome, valor)` a partir da fonte configurada e aplica eventual filtro de
/// nomes, falhando fechado se qualquer nome pedido estiver ausente.
async fn carregar_lote_da_fonte(
    fonte: &FonteValores,
    filtro_nomes: Option<&[String]>,
    preservar_fim_linha: bool,
) -> Result<BTreeMap<String, Zeroizing<String>>, String> {
    let mut mapa = match fonte {
        FonteValores::ArquivoEnv(caminho) => {
            let bytes = ler_arquivo_seguro(caminho, true, MAX_ENTRADA_BYTES, "--arquivo")?;
            let txt = std::str::from_utf8(bytes.as_slice())
                .map_err(|_| "--arquivo: conteúdo não é UTF-8 válido".to_owned())?;
            parsear_env(txt)?
        }
        FonteValores::StdinEnv => {
            let bytes = ler_stdin_limitado(MAX_ENTRADA_BYTES, "--stdin")?;
            let txt = std::str::from_utf8(bytes.as_slice())
                .map_err(|_| "--stdin: conteúdo não é UTF-8 válido".to_owned())?;
            parsear_env(txt)?
        }
        FonteValores::StdinNulo => {
            let bytes = ler_stdin_limitado(MAX_ENTRADA_BYTES, "--stdin-nulo")?;
            parsear_nulo(&bytes)?
        }
        FonteValores::LeitorComando(executavel) => {
            let Some(nomes) = filtro_nomes else {
                return Err("--leitor-comando exige lista de nomes".to_owned());
            };
            let mut lidos = BTreeMap::new();
            for nome in nomes {
                let valor = ler_valor_por_comando(executavel, nome, preservar_fim_linha).await?;
                lidos.insert(nome.clone(), valor);
            }
            lidos
        }
    };

    if let Some(pedidos) = filtro_nomes
        && !matches!(fonte, FonteValores::LeitorComando(_))
    {
        let mut faltantes = Vec::new();
        let mut filtrado = BTreeMap::new();
        for nome in pedidos {
            if let Some(v) = mapa.remove(nome) {
                filtrado.insert(nome.clone(), v);
            } else {
                faltantes.push(nome.as_str());
            }
        }
        if !faltantes.is_empty() {
            faltantes.sort_unstable();
            return Err(format!(
                "chave(s) pedida(s) ausente(s) na fonte: {}",
                faltantes.join(", ")
            ));
        }
        mapa = filtrado;
    }

    if mapa.is_empty() {
        return Err("nenhuma chave encontrada para importar".to_owned());
    }
    Ok(mapa)
}

fn destino_das_opcoes(op: &OpcoesImportar) -> Result<DestinoLote, String> {
    let dono_ou_app_id = match op.escopo {
        EscopoChaveC5::Pessoal => op
            .pessoa
            .clone()
            .ok_or_else(|| "--escopo pessoal exige --pessoa".to_owned())?,
        EscopoChaveC5::Time => "_".to_owned(),
        EscopoChaveC5::Restrito => op
            .cofre_id
            .clone()
            .ok_or_else(|| "--escopo restrito exige --cofre".to_owned())?,
        EscopoChaveC5::App => op
            .app
            .clone()
            .ok_or_else(|| "--escopo app exige --app".to_owned())?,
    };
    Ok(DestinoLote {
        escopo: op.escopo,
        dono_ou_app_id,
        cofre_explicito: op.cofre_id.clone(),
        ator: op.ator.clone(),
        // C4-17.3: no escopo `app`, conferência do manifesto em `apps_hospedados` é obrigatória.
        conferir_app: op.escopo == EscopoChaveC5::App || op.conferir_app,
        so_novas: op.so_novas,
        ensaio: op.ensaio,
    })
}

async fn conferir_chaves_declaradas_app(
    conn: &mut sqlx::SqliteConnection,
    slug: &str,
    chaves: &BTreeMap<String, Zeroizing<String>>,
) -> Result<(), String> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT chaves_declaradas_json FROM apps_hospedados WHERE slug = ?1")
            .bind(slug)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| format!("falha ao consultar app {slug}: {e}"))?;
    let Some((json_str,)) = row else {
        return Err(format!("app {slug} não encontrado em apps_hospedados"));
    };
    let declaradas: Vec<ChaveDeclaradaApp> = serde_json::from_str(&json_str)
        .map_err(|_| format!("manifesto de chaves do app {slug} ilegível"))?;
    let conjunto: BTreeSet<&str> = declaradas.iter().map(|d| d.nome.as_str()).collect();
    let nao_declaradas: Vec<&str> = chaves
        .keys()
        .filter(|k| !conjunto.contains(k.as_str()))
        .map(String::as_str)
        .collect();
    if !nao_declaradas.is_empty() {
        return Err(format!(
            "chave(s) não declarada(s) no manifesto do app {slug}: {}",
            nao_declaradas.join(", ")
        ));
    }
    Ok(())
}

/// Busca cofre `local_hkdf` compatível com `trg_chaves_coerencia_ins`.
async fn buscar_cofre_compativel(
    conn: &mut sqlx::SqliteConnection,
    destino: &DestinoLote,
) -> Result<Option<String>, String> {
    let escopo_cofre_esperado = match destino.escopo {
        EscopoChaveC5::Pessoal => "pessoal",
        EscopoChaveC5::Restrito => "restrito",
        EscopoChaveC5::Time | EscopoChaveC5::App => "time",
    };

    if let Some(ref cid) = destino.cofre_explicito {
        let row: Option<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT provedor, escopo, dono_pessoa FROM cofres_externos WHERE id = ?1",
        )
        .bind(cid)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| format!("falha ao consultar cofre {cid}: {e}"))?;
        let Some((provedor, escopo_c, dono_c)) = row else {
            return Err(format!("cofre destino não encontrado: {cid}"));
        };
        if provedor != "local_hkdf" {
            return Err(format!(
                "cofre {cid} usa provedor {provedor}; importação em lote exige local_hkdf"
            ));
        }
        if escopo_c != escopo_cofre_esperado {
            return Err(format!(
                "cofre {cid} tem escopo {escopo_c}, incompatível com chave de escopo {}",
                destino.escopo.as_str()
            ));
        }
        if destino.escopo == EscopoChaveC5::Pessoal
            && dono_c.as_deref() != Some(destino.dono_ou_app_id.as_str())
        {
            return Err(format!(
                "cofre {cid} pertence a outro titular, incompatível com --pessoa {}",
                destino.dono_ou_app_id
            ));
        }
        return Ok(Some(cid.clone()));
    }

    let existente: Option<String> = match destino.escopo {
        EscopoChaveC5::Pessoal => sqlx::query_scalar(
            "SELECT id FROM cofres_externos \
              WHERE provedor = 'local_hkdf' AND escopo = 'pessoal' AND dono_pessoa = ?1 \
              ORDER BY prioridade ASC, criado_em ASC, id ASC LIMIT 1",
        )
        .bind(&destino.dono_ou_app_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| format!("falha ao procurar cofre pessoal local: {e}"))?,
        EscopoChaveC5::Time | EscopoChaveC5::App => sqlx::query_scalar(
            "SELECT id FROM cofres_externos \
              WHERE provedor = 'local_hkdf' AND escopo = 'time' AND dono_pessoa IS NULL \
              ORDER BY prioridade ASC, criado_em ASC, id ASC LIMIT 1",
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| format!("falha ao procurar cofre local do time: {e}"))?,
        EscopoChaveC5::Restrito => {
            return Err("--escopo restrito exige --cofre <cofre_id>".to_owned());
        }
    };

    Ok(existente)
}

async fn criar_cofre_local_padrao(
    conn: &mut sqlx::SqliteConnection,
    destino: &DestinoLote,
    agora_s: i64,
) -> Result<String, String> {
    let (escopo_cofre, dono_pessoa, nome_cofre) = match destino.escopo {
        EscopoChaveC5::Pessoal => (
            "pessoal",
            Some(destino.dono_ou_app_id.as_str()),
            "Cofre local",
        ),
        EscopoChaveC5::Time | EscopoChaveC5::App => ("time", None, "Cofre do time"),
        EscopoChaveC5::Restrito => {
            return Err("cofre restrito nunca é criado automaticamente".to_owned());
        }
    };
    let cid = format!(
        "cfr_{}",
        gerar_token_csprng_hex(16).map_err(|e| e.mensagem)?
    );
    let etag = format!(
        "\"cfr-{}\"",
        gerar_token_csprng_hex(16).map_err(|e| e.mensagem)?
    );
    sqlx::query(
        "INSERT INTO cofres_externos \
             (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
              cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, criado_por, \
              criado_em, atualizado_em, etag) \
         VALUES (?1, ?2, 'local_hkdf', ?3, ?4, 100, NULL, 'ativo', '[]', ?5, NULL, ?6, ?5, ?5, ?7)",
    )
    .bind(&cid)
    .bind(nome_cofre)
    .bind(escopo_cofre)
    .bind(dono_pessoa)
    .bind(agora_s)
    .bind(&destino.ator)
    .bind(&etag)
    .execute(&mut *conn)
    .await
    .map_err(|e| format!("falha ao criar cofre local padrão: {e}"))?;
    Ok(cid)
}

/// Executa o plano de importação em modo somente leitura (ensaio) contra um banco existente, ou
/// aplica atomicamente em `BEGIN IMMEDIATE` quando `destino.ensaio == false`.
///
/// Em modo `ensaio`, `cofre` pode ser `None` apenas quando não há nenhuma chave existente no escopo
/// alvo (banco vazio ou sem colisão); havendo chave existente para comparar, `cofre` pronto é
/// obrigatório.
pub async fn executar_lote_no_banco(
    pool_nucleo: &SqlitePool,
    pool_eventos: Option<&SqlitePool>,
    cofre: Option<&Cofre>,
    destino: &DestinoLote,
    chaves: &BTreeMap<String, Zeroizing<String>>,
    agora_s: i64,
) -> Result<RelatorioImportacao, String> {
    if chaves.is_empty() {
        return Err("nenhuma chave para importar".to_owned());
    }
    for (nome, valor) in chaves {
        validar_nome_para_escopo(destino.escopo, nome)?;
        validar_valor_para_escopo(destino.escopo, nome, valor)?;
    }

    let escopo_cifra = escopo_hkdf_chave(destino.escopo, &destino.dono_ou_app_id);

    if destino.ensaio {
        let mut conn = pool_nucleo
            .acquire()
            .await
            .map_err(|e| format!("falha ao abrir conexão somente leitura: {e}"))?;
        if destino.escopo == EscopoChaveC5::App || destino.conferir_app {
            conferir_chaves_declaradas_app(&mut conn, &destino.dono_ou_app_id, chaves).await?;
        }
        let cofre_id_opt = buscar_cofre_compativel(&mut conn, destino).await?;
        let mut resumo = ResumoContagens::default();
        let mut itens = Vec::with_capacity(chaves.len());

        for (nome, valor_novo) in chaves {
            let existente: Option<(String, String, String)> = sqlx::query_as(
                "SELECT cofre_id, tipo_valor, valor_enc FROM chaves_cofre \
                  WHERE nome = ?1 AND escopo = ?2 AND dono_ou_app_id = ?3",
            )
            .bind(nome)
            .bind(destino.escopo.as_str())
            .bind(&destino.dono_ou_app_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| format!("falha ao consultar chave {nome}: {e}"))?;

            let (situacao, acao) = match existente {
                None => {
                    resumo.novas += 1;
                    (SituacaoChave::Novo, AcaoChave::Criar)
                }
                Some((cid_existente, tipo_valor, valor_enc)) => {
                    if let Some(ref cid_exp) = destino.cofre_explicito
                        && cid_exp != &cid_existente
                    {
                        return Err(format!(
                            "chave {nome} já existe em outro cofre ({cid_existente})"
                        ));
                    }
                    if tipo_valor != "secreto_local" {
                        return Err(format!(
                            "chave {nome} usa tipo_valor {tipo_valor}; não sobrescrevo em lote"
                        ));
                    }
                    let Some(c) = cofre.filter(|c| c.pronto()) else {
                        return Err(format!(
                            "chave-mestra do cofre ausente para comparar a chave existente {nome}"
                        ));
                    };
                    let atual = Zeroizing::new(
                        c.abrir_no_escopo(&escopo_cifra, &valor_enc)
                            .ok_or_else(|| {
                                format!(
                                    "chave {nome} existente não pôde ser decifrada no escopo atual"
                                )
                            })?,
                    );
                    if igualdade_tempo_constante(atual.as_bytes(), valor_novo.as_bytes()) {
                        resumo.iguais += 1;
                        (SituacaoChave::Igual, AcaoChave::Manter)
                    } else {
                        resumo.diferentes += 1;
                        let acao = if destino.so_novas {
                            AcaoChave::Ignorar
                        } else {
                            AcaoChave::Atualizar
                        };
                        (SituacaoChave::Diferente, acao)
                    }
                }
            };
            resumo.total += 1;
            itens.push(ItemRelatorioImportacao {
                nome: nome.clone(),
                situacao,
                acao,
            });
        }

        return Ok(RelatorioImportacao {
            ensaio: true,
            escopo: destino.escopo.as_str().to_owned(),
            dono_ou_app_id: destino.dono_ou_app_id.clone(),
            cofre_criaria: cofre_id_opt.is_none(),
            cofre_id: cofre_id_opt,
            resumo,
            itens,
        });
    }

    // Modo gravação: exige cofre pronto e transação atômica BEGIN IMMEDIATE.
    let Some(cofre_hkdf) = cofre.filter(|c| c.pronto()) else {
        return Err("chave-mestra do cofre indisponível ou menor que 32 caracteres".to_owned());
    };

    let mut conn = pool_nucleo
        .acquire()
        .await
        .map_err(|e| format!("falha ao abrir conexão de escrita: {e}"))?;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("falha ao iniciar transação: {e}"))?;

    let resultado_tx = aplicar_em_transacao(
        &mut conn,
        cofre_hkdf,
        &escopo_cifra,
        destino,
        chaves,
        agora_s,
    )
    .await;

    let relatorio = match resultado_tx {
        Ok(rel) => {
            sqlx::query("COMMIT")
                .execute(&mut *conn)
                .await
                .map_err(|e| format!("falha ao confirmar transação: {e}"))?;
            rel
        }
        Err(e) => {
            let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            return Err(e);
        }
    };
    drop(conn);

    // Auditoria append-only em eventos.db sem jamais registrar valores ou sufixos.
    if let Some(ev_pool) = pool_eventos {
        let repo_c5 =
            RepositorioC5::abrir_sobre_esquema_oficial(pool_nucleo.clone(), ev_pool.clone())
                .await
                .map_err(|e| format!("esquema C5 para auditoria: {}", e.mensagem))?;
        let nomes_novas: Vec<&str> = relatorio
            .itens
            .iter()
            .filter(|i| i.acao == AcaoChave::Criar)
            .map(|i| i.nome.as_str())
            .collect();
        let nomes_atualizadas: Vec<&str> = relatorio
            .itens
            .iter()
            .filter(|i| i.acao == AcaoChave::Atualizar)
            .map(|i| i.nome.as_str())
            .collect();
        repo_c5
            .registrar_auditoria_c5(&EntradaAuditoriaC5 {
                categoria: "chave".to_owned(),
                acao: "importar_lote".to_owned(),
                pessoa: destino.ator.clone(),
                area_id: String::new(),
                alvo: format!("{}:{}", destino.escopo.as_str(), destino.dono_ou_app_id),
                motivo: String::new(),
                resultado: "ok".to_owned(),
                detalhes: json!({
                    "cofre_id": relatorio.cofre_id,
                    "escopo": relatorio.escopo,
                    "dono_ou_app_id": relatorio.dono_ou_app_id,
                    "total": relatorio.resumo.total,
                    "novas": relatorio.resumo.novas,
                    "iguais": relatorio.resumo.iguais,
                    "diferentes": relatorio.resumo.diferentes,
                    "gravadas": relatorio.resumo.gravadas,
                    "nomes_novas": nomes_novas,
                    "nomes_atualizadas": nomes_atualizadas,
                }),
                criado_em: agora_s,
            })
            .await
            .map_err(|e| {
                format!(
                    "chaves gravadas no banco, mas o registro de auditoria falhou: {}",
                    e.mensagem
                )
            })?;
    }

    Ok(relatorio)
}

async fn aplicar_em_transacao(
    conn: &mut sqlx::SqliteConnection,
    cofre_hkdf: &Cofre,
    escopo_cifra: &EscopoCofre,
    destino: &DestinoLote,
    chaves: &BTreeMap<String, Zeroizing<String>>,
    agora_s: i64,
) -> Result<RelatorioImportacao, String> {
    if destino.escopo == EscopoChaveC5::App || destino.conferir_app {
        conferir_chaves_declaradas_app(conn, &destino.dono_ou_app_id, chaves).await?;
    }

    let (cofre_id, criou_cofre) = match buscar_cofre_compativel(conn, destino).await? {
        Some(id) => (id, false),
        None => (
            criar_cofre_local_padrao(conn, destino, agora_s).await?,
            true,
        ),
    };

    let mut resumo = ResumoContagens::default();
    let mut itens = Vec::with_capacity(chaves.len());

    for (nome, valor_novo) in chaves {
        let existente: Option<(String, String, String, String)> = sqlx::query_as(
            "SELECT id, cofre_id, tipo_valor, valor_enc FROM chaves_cofre \
              WHERE nome = ?1 AND escopo = ?2 AND dono_ou_app_id = ?3",
        )
        .bind(nome)
        .bind(destino.escopo.as_str())
        .bind(&destino.dono_ou_app_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| format!("falha ao consultar chave {nome}: {e}"))?;

        let (situacao, acao) = match existente {
            None => {
                let valor_enc = cofre_hkdf
                    .cifrar_no_escopo(escopo_cifra, valor_novo.as_str())
                    .map_err(|_| format!("falha ao cifrar chave {nome}"))?;
                let sufixo = sufixo_mascarado_para_escopo(destino.escopo, valor_novo.as_str());
                let chave_id = format!(
                    "chv_{}",
                    gerar_token_csprng_hex(16).map_err(|e| e.mensagem)?
                );
                let etag = format!(
                    "\"chv-{}\"",
                    gerar_token_csprng_hex(16).map_err(|e| e.mensagem)?
                );

                sqlx::query(
                    "INSERT INTO chaves_cofre \
                         (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, \
                          sufixo_mascarado, servico, finalidade, expira_em, criado_por, \
                          criado_em, rotacionado_em, etag) \
                     VALUES (?1, ?2, ?3, ?4, ?5, 'secreto_local', ?6, ?7, '', '', NULL, ?8, ?9, ?9, ?10)",
                )
                .bind(&chave_id)
                .bind(nome)
                .bind(destino.escopo.as_str())
                .bind(&destino.dono_ou_app_id)
                .bind(&cofre_id)
                .bind(&valor_enc)
                .bind(&sufixo)
                .bind(&destino.ator)
                .bind(agora_s)
                .bind(&etag)
                .execute(&mut *conn)
                .await
                .map_err(|e| format!("falha ao inserir chave {nome}: {e}"))?;

                resumo.novas += 1;
                resumo.gravadas += 1;
                (SituacaoChave::Novo, AcaoChave::Criar)
            }
            Some((id_existente, cid_existente, tipo_valor, valor_enc)) => {
                if let Some(ref cid_exp) = destino.cofre_explicito
                    && cid_exp != &cid_existente
                {
                    return Err(format!(
                        "chave {nome} já existe em outro cofre ({cid_existente})"
                    ));
                }
                if tipo_valor != "secreto_local" {
                    return Err(format!(
                        "chave {nome} usa tipo_valor {tipo_valor}; não sobrescrevo em lote"
                    ));
                }
                let atual = Zeroizing::new(
                    cofre_hkdf
                        .abrir_no_escopo(escopo_cifra, &valor_enc)
                        .ok_or_else(|| {
                            format!("chave {nome} existente não pôde ser decifrada no escopo atual")
                        })?,
                );
                if igualdade_tempo_constante(atual.as_bytes(), valor_novo.as_bytes()) {
                    resumo.iguais += 1;
                    (SituacaoChave::Igual, AcaoChave::Manter)
                } else if destino.so_novas {
                    resumo.diferentes += 1;
                    (SituacaoChave::Diferente, AcaoChave::Ignorar)
                } else {
                    conferir_chave_sem_dependentes_em_tx(conn, &id_existente, nome).await?;
                    let novo_enc = cofre_hkdf
                        .cifrar_no_escopo(escopo_cifra, valor_novo.as_str())
                        .map_err(|_| format!("falha ao cifrar atualização da chave {nome}"))?;
                    let sufixo = sufixo_mascarado_para_escopo(destino.escopo, valor_novo.as_str());
                    let novo_etag = format!(
                        "\"chv-{}\"",
                        gerar_token_csprng_hex(16).map_err(|e| e.mensagem)?
                    );
                    sqlx::query(
                        "UPDATE chaves_cofre \
                            SET valor_enc = ?1, sufixo_mascarado = ?2, rotacionado_em = ?3, \
                                etag = ?4 \
                          WHERE id = ?5",
                    )
                    .bind(&novo_enc)
                    .bind(&sufixo)
                    .bind(agora_s)
                    .bind(&novo_etag)
                    .bind(&id_existente)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| format!("falha ao atualizar chave {nome}: {e}"))?;

                    resumo.diferentes += 1;
                    resumo.gravadas += 1;
                    (SituacaoChave::Diferente, AcaoChave::Atualizar)
                }
            }
        };

        resumo.total += 1;
        itens.push(ItemRelatorioImportacao {
            nome: nome.clone(),
            situacao,
            acao,
        });
    }

    Ok(RelatorioImportacao {
        ensaio: false,
        escopo: destino.escopo.as_str().to_owned(),
        dono_ou_app_id: destino.dono_ou_app_id.clone(),
        cofre_id: Some(cofre_id),
        cofre_criaria: criou_cofre,
        resumo,
        itens,
    })
}

/// BF-22: dentro da mesma transação `BEGIN IMMEDIATE`, impede sobrescrever chave referenciada por
/// conta de agente (`agentes_contas.chave_cofre_id`) ou servidor SSH (`servidores_ssh.chave_cofre_id`).
async fn conferir_chave_sem_dependentes_em_tx(
    conn: &mut sqlx::SqliteConnection,
    chave_id: &str,
    nome_chave: &str,
) -> Result<(), String> {
    let tem_agentes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'agentes_contas'",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| format!("verificar tabela agentes_contas: {e}"))?;
    if tem_agentes > 0 {
        let qtd_agentes: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas WHERE chave_cofre_id = ?1")
                .bind(chave_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| format!("consultar dependentes de agente para {nome_chave}: {e}"))?;
        if qtd_agentes > 0 {
            return Err(format!(
                "chave {nome_chave} está referenciada por {qtd_agentes} conta(s) de agente dependente(s); atualize pela API de chaves"
            ));
        }
    }

    let tem_ssh: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'servidores_ssh'",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| format!("verificar tabela servidores_ssh: {e}"))?;
    if tem_ssh > 0 {
        let qtd_ssh: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM servidores_ssh WHERE chave_cofre_id = ?1")
                .bind(chave_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| format!("consultar dependentes SSH para {nome_chave}: {e}"))?;
        if qtd_ssh > 0 {
            return Err(format!(
                "chave {nome_chave} está referenciada por {qtd_ssh} servidor(es) SSH dependente(s); atualize pela API de chaves"
            ));
        }
    }
    Ok(())
}

/// Ponto de entrada síncrono da CLI `servico chaves importar ...`.
pub fn cli_importar(args: &[String]) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        let _ =
            rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    }

    let op = parsear_args(args)?;
    let cfg = Config::ler(&op.config)?;
    let filtro_nomes = resolver_filtro_nomes(&op.filtro_nomes)?;
    let destino = destino_das_opcoes(&op)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;

    let relatorio = rt.block_on(async move {
        let chaves =
            carregar_lote_da_fonte(&op.fonte, filtro_nomes.as_deref(), op.preservar_fim_linha)
                .await?;
        for (nome, valor) in &chaves {
            validar_nome_para_escopo(destino.escopo, nome)?;
            validar_valor_para_escopo(destino.escopo, nome, valor)?;
        }
        let pasta_bancos = cfg.pasta_dados.join("bancos");
        let agora_s = util::agora_unix();

        if destino.ensaio {
            let arq_nucleo = pasta_bancos.join("nucleo.db");
            match fs::symlink_metadata(&arq_nucleo) {
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    // Banco ainda não inicializado: ensaio puro sem criar nada no disco.
                    if let Some(ref cid) = destino.cofre_explicito {
                        return Err(format!("cofre destino não encontrado: {cid}"));
                    }
                    if destino.escopo == EscopoChaveC5::App || destino.conferir_app {
                        return Err(format!(
                            "app {} não encontrado em apps_hospedados",
                            destino.dono_ou_app_id
                        ));
                    }
                    let itens: Vec<ItemRelatorioImportacao> = chaves
                        .keys()
                        .map(|nome| ItemRelatorioImportacao {
                            nome: nome.clone(),
                            situacao: SituacaoChave::Novo,
                            acao: AcaoChave::Criar,
                        })
                        .collect();
                    let total = itens.len();
                    return Ok(RelatorioImportacao {
                        ensaio: true,
                        escopo: destino.escopo.as_str().to_owned(),
                        dono_ou_app_id: destino.dono_ou_app_id.clone(),
                        cofre_id: None,
                        cofre_criaria: true,
                        resumo: ResumoContagens {
                            total,
                            novas: total,
                            iguais: 0,
                            diferentes: 0,
                            gravadas: 0,
                        },
                        itens,
                    });
                }
                Err(e) => return Err(format!("falha ao inspecionar nucleo.db: {e}")),
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err("nucleo.db inválido ou symlink detectado".to_owned());
                    }
                }
            }

            let opts = SqliteConnectOptions::new()
                .filename(&arq_nucleo)
                .read_only(true)
                .busy_timeout(Duration::from_secs(5));
            let pool_ro = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(opts)
                .await
                .map_err(|e| format!("falha ao abrir nucleo.db em somente leitura: {e}"))?;
            let versao: i64 = sqlx::query_scalar("PRAGMA user_version")
                .fetch_one(&pool_ro)
                .await
                .map_err(|e| format!("falha ao consultar versão do esquema: {e}"))?;
            if versao < 50 {
                return Err(format!(
                    "nucleo.db na versão {versao}; esquema de cofres exige versão >= 50"
                ));
            }
            let cofre_opt = crate::agentes_contas::montar_cofre_n2_somente_leitura(
                &cfg.pasta_dados,
                cfg.cadernos.c5_cofres.versao_ativa_efetiva(),
                &cfg.cadernos.c5_cofres.versoes_anteriores,
                None,
            )?;
            return executar_lote_no_banco(
                &pool_ro,
                None,
                cofre_opt.as_ref(),
                &destino,
                &chaves,
                agora_s,
            )
            .await;
        }

        // Gravação real: garante pasta privada, abre bancos oficiais e carrega/gera cofre.key no
        // mesmo caminho usado por `NucleoDominio` (`<pasta_dados>/nucleo-n2/cofre.key`).
        banco::pasta_privada(&cfg.pasta_dados)?;
        let raiz_areas = cfg
            .raiz_areas
            .clone()
            .unwrap_or_else(|| cfg.pasta_dados.join("areas"));
        let bancos = abrir_conjunto_bancos_com_raiz(&pasta_bancos, Some(&raiz_areas))
            .await
            .map_err(|e| format!("bancos do núcleo: {}", e.mensagem))?;
        let versao: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&bancos.nucleo.pool)
            .await
            .map_err(|e| format!("falha ao consultar versão do esquema: {e}"))?;
        if versao < 50 {
            return Err(format!(
                "nucleo.db na versão {versao}; esquema de cofres exige versão >= 50"
            ));
        }
        let banco_ja_tem_dados: i64 = sqlx::query_scalar(
            "SELECT CASE WHEN EXISTS(SELECT 1 FROM chaves_cofre) \
                          OR EXISTS(SELECT 1 FROM cofres_externos WHERE credencial_enc IS NOT NULL) \
                         THEN 1 ELSE 0 END",
        )
        .fetch_one(&bancos.nucleo.pool)
        .await
        .map_err(|e| format!("falha ao verificar estado do cofre: {e}"))?;
        let cofre = crate::agentes_contas::montar_cofre_da_config(&cfg, banco_ja_tem_dados == 0)
            .map_err(|e| {
                if banco_ja_tem_dados != 0 {
                    format!(
                        "{e} (nucleo.db já possui cofres ou chaves; recuso gerar nova chave-mestra)"
                    )
                } else {
                    e
                }
            })?;
        executar_lote_no_banco(
            &bancos.nucleo.pool,
            Some(&bancos.eventos.pool),
            Some(&cofre),
            &destino,
            &chaves,
            agora_s,
        )
        .await
    })?;

    serde_json::to_string_pretty(&relatorio)
        .map_err(|e| format!("falha ao serializar relatório: {e}"))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn recusa_valor_em_argumento_sem_eco() {
        let segredo = "SEGREDO_FALSO_NAO_PODE_VAZAR_9981";
        for caso in [
            vec!["--valor".to_owned(), segredo.to_owned()],
            vec![format!("--valor={segredo}")],
            vec![format!("--segredo={segredo}")],
            vec![format!("--senha={segredo}")],
            vec![format!("--env={segredo}")],
            vec!["-v".to_owned(), segredo.to_owned()],
            vec![
                "--config".to_owned(),
                "a.toml".to_owned(),
                "--escopo".to_owned(),
                "time".to_owned(),
                "--stdin".to_owned(),
                "--nome".to_owned(),
                format!("CHAVE_X={segredo}"),
            ],
            vec![format!("--desconhecida={segredo}")],
        ] {
            let err = parsear_args(&caso).err();
            assert!(err.is_some(), "esperava erro para {caso:?}");
            if let Some(msg) = err {
                assert!(!msg.contains(segredo), "erro vazou valor secreto: {msg}");
            }
        }
    }

    #[test]
    fn parsear_env_crlf_aspas_multilinha_e_comentarios() {
        let entrada = "\u{feff}# comentário inicial\r\n\
            \r\n\
            CHAVE_CRLF=valor_falso_crlf\r\n\
            export CHAVE_ASPAS=\"com \\\"aspas\\\" e 'simples' e \\\\ barra\" # comentário\r\n\
            CHAVE_MULTI=\"linha 1 com \\\"aspas\\\"\r\n\
            linha 2 com 'simples'\"\r\n\
            CHAVE_SIMPLES='linha A \"duplas\"\r\n\
            linha B \\literal'\r\n\
            CHAVE_ESCAPE=\"parte1\\nparte2\\t\\\"fim\\\"\"\r\n\
            CHAVE_IGUAL=base64_falso==#comhash\r\n\
            CHAVE_ESPACO = valor_falso_com_espaco # comentario de fim de linha\r\n\
            CHAVE_ESPACO_ASPAS = \"x\"\r\n";

        let mapa = parsear_env(entrada).ok();
        assert!(mapa.is_some());
        if let Some(m) = mapa {
            assert_eq!(m.len(), 8);
            assert_eq!(m["CHAVE_CRLF"].as_str(), "valor_falso_crlf");
            assert_eq!(
                m["CHAVE_ASPAS"].as_str(),
                "com \"aspas\" e 'simples' e \\ barra"
            );
            assert_eq!(
                m["CHAVE_MULTI"].as_str(),
                "linha 1 com \"aspas\"\nlinha 2 com 'simples'"
            );
            assert_eq!(
                m["CHAVE_SIMPLES"].as_str(),
                "linha A \"duplas\"\nlinha B \\literal"
            );
            assert_eq!(m["CHAVE_ESCAPE"].as_str(), "parte1\nparte2\t\"fim\"");
            assert_eq!(m["CHAVE_IGUAL"].as_str(), "base64_falso==#comhash");
            assert_eq!(m["CHAVE_ESPACO"].as_str(), "valor_falso_com_espaco");
            assert_eq!(m["CHAVE_ESPACO_ASPAS"].as_str(), "x");
        }
    }

    #[test]
    fn validacao_escopo_app_recusa_nucleo_e_multilinha_sem_eco() {
        assert!(validar_nome_para_escopo(EscopoChaveC5::App, "NUCLEO_SEGREDO").is_err());
        assert!(validar_nome_para_escopo(EscopoChaveC5::App, "API_KEY").is_ok());
        assert!(validar_nome_para_escopo(EscopoChaveC5::Pessoal, "NUCLEO_SEGREDO").is_ok());

        let seg_multi = "SEGREDO_FALSO_APP_L1\nSEGREDO_FALSO_APP_L2";
        let err = validar_valor_para_escopo(EscopoChaveC5::App, "API_KEY", seg_multi).err();
        assert!(err.is_some());
        if let Some(msg) = err {
            assert!(msg.contains("API_KEY"));
            assert!(!msg.contains("SEGREDO_FALSO_APP_L1"));
            assert!(!msg.contains("SEGREDO_FALSO_APP_L2"));
        }
        assert!(validar_valor_para_escopo(EscopoChaveC5::Pessoal, "API_KEY", seg_multi).is_ok());
        assert!(validar_valor_para_escopo(EscopoChaveC5::App, "API_KEY", "linha_unica").is_ok());
        assert_eq!(
            sufixo_mascarado_para_escopo(EscopoChaveC5::App, "valor_falso_9876"),
            "****9876"
        );
    }

    #[test]
    fn parsear_env_recusa_nome_repetido_e_erro_sem_eco() {
        let seg1 = "SEGREDO_FALSO_DUP_UM_7711";
        let seg2 = "SEGREDO_FALSO_DUP_DOIS_8822";
        let dup = format!("MESMA_CHAVE={seg1}\r\nMESMA_CHAVE={seg2}\r\n");
        let err = parsear_env(&dup).err();
        assert!(err.is_some());
        if let Some(msg) = err {
            assert!(msg.contains("MESMA_CHAVE"));
            assert!(!msg.contains(seg1));
            assert!(!msg.contains(seg2));
        }

        let mal = format!("CHAVE_ABERTA=\"{seg1}\nsem fechar");
        let err2 = parsear_env(&mal).err();
        assert!(err2.is_some());
        if let Some(msg) = err2 {
            assert!(msg.contains("CHAVE_ABERTA"));
            assert!(!msg.contains(seg1));
        }

        let nome_invalido = format!("chave-invalida-{seg1}=1\n");
        let err3 = parsear_env(&nome_invalido).err();
        assert!(err3.is_some());
        if let Some(msg) = err3 {
            assert!(!msg.contains(seg1));
        }

        let sem_igual = format!("linha sem igual {seg1}\n");
        let err4 = parsear_env(&sem_igual).err();
        assert!(err4.is_some());
        if let Some(msg) = err4 {
            assert!(!msg.contains(seg1));
        }
    }

    #[test]
    fn parsear_nulo_preserva_multilinha_aspas_e_recusa_duplicado() {
        let seg = "linha 1 \"aspas\"\nlinha 2 'simples'  ";
        let mut dados = Vec::new();
        dados.extend_from_slice(b"CHAVE_NULA=");
        dados.extend_from_slice(seg.as_bytes());
        dados.push(0);
        dados.extend_from_slice(b"OUTRA_CHAVE=v_falso_2\0");

        let mapa = parsear_nulo(&dados).ok();
        assert!(mapa.is_some());
        if let Some(m) = mapa {
            assert_eq!(m["CHAVE_NULA"].as_str(), seg);
            assert_eq!(m["OUTRA_CHAVE"].as_str(), "v_falso_2");
        }

        let mut dup = Vec::new();
        dup.extend_from_slice(b"CHAVE_NULA=segredo_a\0CHAVE_NULA=segredo_b\0");
        let err = parsear_nulo(&dup).err();
        assert!(err.is_some());
        if let Some(msg) = err {
            assert!(msg.contains("CHAVE_NULA"));
            assert!(!msg.contains("segredo_a"));
            assert!(!msg.contains("segredo_b"));
        }
    }

    #[test]
    fn sufixo_mascarado_nunca_expoe_controle_em_multilinha() {
        assert_eq!(sufixo_mascarado_seguro("valor_falso_123456"), "••••3456");
        assert_eq!(sufixo_mascarado_seguro("curto"), "••••••••");
        assert_eq!(
            sufixo_mascarado_seguro("linha1_segredo_falso\nlinha2_fim"),
            "••••••••"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn bf22_conferir_dependentes_agente_e_ssh_na_mesma_tx() {
        use nucleo_arquivos_eventos::c5::repositorio::{
            abrir_pool_sqlite_c5, aplicar_esquema_nucleo_c5,
        };
        let dir = tempfile::tempdir().unwrap();
        let pool = abrir_pool_sqlite_c5(&dir.path().join("bf22.db"), 2)
            .await
            .unwrap();
        aplicar_esquema_nucleo_c5(&pool).await.unwrap();
        sqlx::query("CREATE TABLE agentes_contas (conta_id TEXT PRIMARY KEY, chave_cofre_id TEXT)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE servidores_ssh (id TEXT PRIMARY KEY, chave_cofre_id TEXT)")
            .execute(&pool)
            .await
            .unwrap();

        let mut conn = pool.acquire().await.unwrap();
        assert!(
            conferir_chave_sem_dependentes_em_tx(&mut conn, "chv-livre", "CHAVE_LIVRE")
                .await
                .is_ok()
        );

        sqlx::query(
            "INSERT INTO agentes_contas (conta_id, chave_cofre_id) VALUES ('ag-1', 'chv-ag')",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        let err_ag = conferir_chave_sem_dependentes_em_tx(&mut conn, "chv-ag", "CHAVE_AG")
            .await
            .unwrap_err();
        assert!(err_ag.contains("agente"));

        sqlx::query("INSERT INTO servidores_ssh (id, chave_cofre_id) VALUES ('srv-1', 'chv-ssh')")
            .execute(&mut *conn)
            .await
            .unwrap();
        let err_ssh = conferir_chave_sem_dependentes_em_tx(&mut conn, "chv-ssh", "CHAVE_SSH")
            .await
            .unwrap_err();
        assert!(err_ssh.contains("SSH"));
    }
}
