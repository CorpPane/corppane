//! Subcomando CLI `servico agenda importar` (`C6-25`, `N4b`/`N6`):
//!
//! Importa de forma estritamente idempotente (`2x` → `0` duplicatas) rotinas `rotinas_so` de
//! banco legado (aberto somente leitura), arquivos de agendamento estilo `crontab`, rotinas
//! `.md`, agendamentos `agendados` e manifestos JSON `LoteImportacaoAgenda` para `agenda_itens`
//! com `dono_motor = 'antigo'` e `agenda_scripts` em `estado_aprovacao = 'pendente_n3'`, sem
//! disparar nada.
//!
//! - `--ensaiar`: abre o banco de destino em modo somente leitura (`SQLITE_OPEN_READONLY`) e
//!   devolve o plano estruturado sem gravar nenhum byte em disco.
//! - `--lotes <lotes.json>` e `--lote <0..3>`: respeitam a partição da virada gradual (`C6-27`),
//!   ignorando destinos fora de migração (`absorvido`, `aposentar`, `decidir`, `pausada`, `fora`).
//! - Zero valores secretos em `stdout`, `stderr` ou relatórios (`RedatorSegredos`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use nucleo_agenda::c6::esperas_e_virada::{
    ChaveDedupImportacao, ColisaoImportacao, EntradaImportacaoAgendado, EntradaImportacaoRotinaMd,
    EntradaImportacaoRotinaSo, EntradaImportacaoScript, ErroEntradaImportacao,
    EstadoImportadorAgenda, LoteImportacaoAgenda, MAX_JSON_IMPORTACAO_BYTES, OrigemImportacao,
    RelatorioImportacao,
};
use nucleo_agenda::c6::execucao::{ModoExecScript, validar_cwd_rel};
use nucleo_agenda::c6::fontes_e_bastidores::{
    INTERVALO_MAX_AGENDADO, INTERVALO_MIN_AGENDADO, MAX_ARQUIVO_MD_BYTES, MAX_NOME_AGENDA_CHARS,
    QuandoAgenda, validar_padrao_evento_agenda, validar_slug_agenda,
};
use nucleo_agenda::c6::redacao::{RedatorSegredos, remover_controles_e_ansi, truncar_utf8_chars};
use nucleo_agenda::c6::repositorio::RepositorioC6;
use nucleo_fundacao::cron::cron_valido;
use nucleo_fundacao::esquema::{abrir_conjunto_bancos, conferir_esquema_oficial};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteRow};
use sqlx::{FromRow, Row, SqlitePool};

use crate::config::Config;
use crate::util::agora_unix;

const MAX_CRONTAB_BYTES: usize = 1024 * 1024;
const MAX_LOTES_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_DESCRICAO_IMPORT_CHARS: usize = 500;

pub const USO_AGENDA_IMPORTAR: &str = "uso:
  servico agenda importar (--config <arquivo.toml> | --destino <pasta>) \\
    [--origem <manifesto.json|banco.db|pasta>] \\
    [--db <banco.db>] [--crontab <arquivo>] [--rotinas-dir <dir>] \\
    [--lotes <lotes.json>] [--lote <0..3>] \\
    [--pessoa <id>] [--area <area_id>] [--mapear-pessoa <origem>=<pessoa>]... \\
    [--ensaiar] [--json]";

/// Opções tipadas do subcomando `servico agenda importar`.
#[derive(Debug, Clone, Default)]
pub struct OpcoesAgendaImportar {
    pub config: Option<PathBuf>,
    pub destino: Option<PathBuf>,
    pub origem: Option<PathBuf>,
    pub db_origem: Option<PathBuf>,
    pub crontab: Option<PathBuf>,
    pub rotinas_dir: Option<PathBuf>,
    pub lotes_arquivo: Option<PathBuf>,
    pub filtro_lote: Option<u8>,
    pub pessoa_padrao: Option<String>,
    pub area_padrao: Option<String>,
    pub mapeamentos_pessoa: Vec<(String, String)>,
    pub ensaiar: bool,
    pub saida_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaminhoParaReescrever {
    pub origem_tipo: String,
    pub origem_chave: String,
    pub campo: String,
    pub valor_original: String,
    pub motivo: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContagensPorTipo {
    pub rotinas_so: usize,
    pub rotinas_md: usize,
    pub scripts_crontab: usize,
    pub agendados: usize,
}

/// Relatório estruturado emitido pelo subcomando `servico agenda importar` (`C6-25.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioCliImportar {
    pub ok: bool,
    pub ensaio: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lote_filtro: Option<u8>,
    pub contagens_por_tipo: ContagensPorTipo,
    pub total_analisados: usize,
    pub importados: usize,
    pub atualizados: usize,
    pub inalterados: usize,
    pub scripts_pendentes_n3: usize,
    pub chaves_refs_delegadas: usize,
    pub ignorados_por_destino: BTreeMap<String, usize>,
    pub caminhos_para_reescrever: Vec<CaminhoParaReescrever>,
    pub colisoes: Vec<ColisaoImportacao>,
    pub erros: Vec<ErroEntradaImportacao>,
}

/// Entrada da CLI chamada por `main.rs` para `servico agenda importar ...`.
pub fn cli_agenda_importar(args: &[String]) -> Result<String, String> {
    let opcoes = parsear_args(args)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("criar runtime: {e}"))?;
    let relatorio = rt.block_on(executar_agenda_importar(&opcoes))?;
    serde_json::to_string_pretty(&relatorio)
        .map_err(|e| format!("serializar relatório de importação: {e}"))
}

fn parsear_args(args: &[String]) -> Result<OpcoesAgendaImportar, String> {
    let mut op = OpcoesAgendaImportar::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let proximo = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("{flag} exige um valor.\n{USO_AGENDA_IMPORTAR}"))
        };
        match arg {
            "-h" | "--help" => return Err(USO_AGENDA_IMPORTAR.to_owned()),
            "--config" => op.config = Some(PathBuf::from(proximo(&mut i, "--config")?)),
            "--destino" => op.destino = Some(PathBuf::from(proximo(&mut i, "--destino")?)),
            "--origem" => op.origem = Some(PathBuf::from(proximo(&mut i, "--origem")?)),
            "--db" => op.db_origem = Some(PathBuf::from(proximo(&mut i, "--db")?)),
            "--crontab" => op.crontab = Some(PathBuf::from(proximo(&mut i, "--crontab")?)),
            "--rotinas-dir" => {
                op.rotinas_dir = Some(PathBuf::from(proximo(&mut i, "--rotinas-dir")?))
            }
            "--lotes" => op.lotes_arquivo = Some(PathBuf::from(proximo(&mut i, "--lotes")?)),
            "--lote" => {
                let raw = proximo(&mut i, "--lote")?;
                let n = raw.trim().parse::<u8>().map_err(|_| {
                    format!("--lote deve ser um inteiro de 0 a 3, recebido '{raw}'")
                })?;
                if n > 3 {
                    return Err(format!("--lote deve estar entre 0 e 3, recebido {n}"));
                }
                op.filtro_lote = Some(n);
            }
            "--pessoa" => op.pessoa_padrao = Some(proximo(&mut i, "--pessoa")?),
            "--area" => op.area_padrao = Some(proximo(&mut i, "--area")?),
            "--mapear-pessoa" => {
                let par = proximo(&mut i, "--mapear-pessoa")?;
                let Some((orig, dest)) = par.split_once('=') else {
                    return Err(format!(
                        "--mapear-pessoa exige o formato <origem>=<pessoa>, recebido '{par}'"
                    ));
                };
                let orig = orig.trim().to_ascii_lowercase();
                let dest = dest.trim().to_owned();
                if orig.is_empty() || dest.is_empty() {
                    return Err("--mapear-pessoa não aceita origem ou destino vazios.".to_owned());
                }
                op.mapeamentos_pessoa.push((orig, dest));
            }
            "--ensaiar" => op.ensaiar = true,
            "--json" => op.saida_json = true,
            desconhecida => {
                return Err(format!(
                    "opção desconhecida '{desconhecida}'.\n{USO_AGENDA_IMPORTAR}"
                ));
            }
        }
        i += 1;
    }

    if op.config.is_none() && op.destino.is_none() {
        return Err(format!(
            "informe --config <arquivo.toml> ou --destino <pasta>.\n{USO_AGENDA_IMPORTAR}"
        ));
    }
    if op.config.is_some() && op.destino.is_some() {
        return Err("informe apenas um entre --config e --destino.".to_owned());
    }
    if op.origem.is_none()
        && op.db_origem.is_none()
        && op.crontab.is_none()
        && op.rotinas_dir.is_none()
    {
        return Err(format!(
            "informe ao menos uma fonte (--origem, --db, --crontab ou --rotinas-dir).\n{USO_AGENDA_IMPORTAR}"
        ));
    }
    Ok(op)
}

#[derive(Debug, Default)]
struct ContextoDestino {
    contas_validas: Vec<String>,
    mapa_identidades: HashMap<String, String>,
    /// `area_id -> (raiz_rel, caminho_absoluto_opcional)`
    areas_info: HashMap<String, (String, Option<String>)>,
    area_padrao: Option<String>,
    pessoa_fallback: Option<String>,
}

impl ContextoDestino {
    fn resolver_pessoa(
        &self,
        bruto: &str,
        mapeamentos: &[(String, String)],
        padrao_cli: Option<&str>,
    ) -> Result<String, String> {
        let norm = bruto.trim().to_ascii_lowercase();
        for (orig, dest) in mapeamentos {
            if orig == &norm {
                return Ok(dest.clone());
            }
        }
        if let Some(p) = self.mapa_identidades.get(&norm) {
            return Ok(p.clone());
        }
        if let Some(p) = self
            .contas_validas
            .iter()
            .find(|c| c.to_ascii_lowercase() == norm)
        {
            return Ok(p.clone());
        }
        if let Some(cli_p) = padrao_cli.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(cli_p.to_owned());
        }
        if let Some(ref fb) = self.pessoa_fallback {
            return Ok(fb.clone());
        }
        Err(format!(
            "Não foi possível mapear o titular '{bruto}' para uma conta em auth_contas; informe --pessoa ou --mapear-pessoa."
        ))
    }

    fn resolver_area(&self, pedida: &str, padrao_cli: Option<&str>) -> Option<String> {
        let p = pedida.trim();
        if !p.is_empty() && self.areas_info.contains_key(p) {
            return Some(p.to_owned());
        }
        if let Some(cli_a) = padrao_cli.map(str::trim).filter(|s| !s.is_empty())
            && self.areas_info.contains_key(cli_a)
        {
            return Some(cli_a.to_owned());
        }
        self.area_padrao.clone()
    }

    fn info_area(&self, area_id: Option<&str>) -> Option<(&str, Option<&str>)> {
        let aid = area_id?;
        self.areas_info
            .get(aid)
            .map(|(rel, abs)| (rel.as_str(), abs.as_deref()))
    }
}

#[derive(Debug, Default, Deserialize)]
struct ArquivoLotes {
    #[serde(default)]
    atribuicao: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    padroes: Vec<PadraoLote>,
}

#[derive(Debug, Deserialize)]
struct PadraoLote {
    fonte: String,
    #[serde(default)]
    ligada: Option<bool>,
    #[serde(default)]
    zumbi: Option<bool>,
    grupo: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DestinoLote {
    Lote(u8),
    Ignorar(String),
}

struct ClassificadorLotes {
    por_chave: HashMap<String, String>,
    padroes: Vec<PadraoLote>,
}

impl ClassificadorLotes {
    fn carregar(caminho: &Path) -> Result<Self, String> {
        let bytes = ler_arquivo_regular_limitado(caminho, MAX_LOTES_JSON_BYTES)?;
        let arq: ArquivoLotes = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parsear {}: {e}", caminho.display()))?;
        let mut por_chave = HashMap::new();
        for (grupo, chaves) in arq.atribuicao {
            for ch in chaves {
                por_chave.insert(ch.trim().to_owned(), grupo.clone());
            }
        }
        Ok(Self {
            por_chave,
            padroes: arq.padroes,
        })
    }

    fn classificar(&self, fonte: &str, chave_curta: &str, ligada: bool) -> Option<DestinoLote> {
        let composta = format!("{fonte}:{chave_curta}");
        let grupo = self.por_chave.get(&composta).cloned().or_else(|| {
            if fonte == "rotina_md"
                && let Some(stem) = chave_curta.strip_suffix(".md")
            {
                let alt = format!("rotina_md:{stem}");
                if let Some(g) = self.por_chave.get(&alt) {
                    return Some(g.clone());
                }
            }
            for p in &self.padroes {
                if p.fonte != fonte {
                    continue;
                }
                if p.zumbi == Some(true) {
                    continue;
                }
                if let Some(espera_ligada) = p.ligada
                    && espera_ligada != ligada
                {
                    continue;
                }
                return Some(p.grupo.clone());
            }
            None
        })?;

        match grupo.trim().parse::<u8>() {
            Ok(n) if n <= 3 => Some(DestinoLote::Lote(n)),
            _ => Some(DestinoLote::Ignorar(grupo)),
        }
    }
}

/// Metadados auxiliares de `rotinas_so` carregados do banco legado para espelhar `prompt`,
/// `modelo`, `esforco` e `funcionario_id` quando a tabela `rotinas_so` do destino ainda não tem a
/// linha (instalação nova sem `migrar-legado` prévio).
struct EspelhoRotinaSo {
    slug: String,
    email: String,
    nome: String,
    descricao: String,
    modo: String,
    cron: String,
    fuso: String,
    teto_min: i64,
    cwd: String,
    comando: String,
    gate_cmd: String,
    prompt: String,
    modelo: String,
    esforco: String,
    area_trabalho: String,
    func_slug: Option<String>,
}

/// Executa o importador idempotente da agenda (exposto para testes e CLI).
pub async fn executar_agenda_importar(
    opcoes: &OpcoesAgendaImportar,
) -> Result<RelatorioCliImportar, String> {
    let redator = RedatorSegredos::novo();
    let (bancos_dir, cfg_opt) = resolver_dir_bancos(opcoes)?;
    let nucleo_db = bancos_dir.join("nucleo.db");

    if opcoes.ensaiar && !nucleo_db.exists() {
        return Err(format!(
            "Banco de destino '{}' não existe (--ensaiar não cria arquivos).",
            nucleo_db.display()
        ));
    }

    // Em `--ensaiar`, abre estritamente read-only no SQLite (0 bytes gravados).
    let (pool_nucleo, repo) = if opcoes.ensaiar {
        let pool_ro = abrir_sqlite_somente_leitura(&nucleo_db).await?;
        conferir_esquema_oficial(&pool_ro, None)
            .await
            .map_err(|e| format!("esquema de destino incompatível: {e}"))?;
        let repo = RepositorioC6::somente_nucleo(pool_ro.clone());
        (pool_ro, repo)
    } else {
        let bancos = abrir_conjunto_bancos(&bancos_dir)
            .await
            .map_err(|e| format!("abrir bancos de destino: {}", e.mensagem))?;
        let repo = RepositorioC6::abrir_sobre_esquema_oficial(
            bancos.nucleo.pool.clone(),
            bancos.eventos.pool.clone(),
        )
        .await
        .map_err(|e| format!("abrir repositório C6: {}", e.mensagem))?;
        (bancos.nucleo.pool, repo)
    };

    let ctx = carregar_contexto_destino(&pool_nucleo, cfg_opt.as_ref()).await?;
    let fontes = resolver_fontes(opcoes)?;
    let classificador = match fontes.lotes_arquivo {
        Some(ref p) => Some(ClassificadorLotes::carregar(p)?),
        None => None,
    };

    let mut lote = LoteImportacaoAgenda::default();
    let mut espelhos_rotinas_so: HashMap<String, EspelhoRotinaSo> = HashMap::new();
    let mut ignorados_por_destino: BTreeMap<String, usize> = BTreeMap::new();
    let mut caminhos_para_reescrever: Vec<CaminhoParaReescrever> = Vec::new();
    let mut erros_coleta: Vec<ErroEntradaImportacao> = Vec::new();
    let mut ancoras_agendados: BTreeMap<String, i64> = BTreeMap::new();

    // 1. Manifesto JSON opcional (`LoteImportacaoAgenda` direto).
    if let Some(ref man_path) = fontes.manifesto_json {
        let bytes = ler_arquivo_regular_limitado(man_path, MAX_JSON_IMPORTACAO_BYTES)?;
        let mut parsed: LoteImportacaoAgenda = serde_json::from_slice(&bytes)
            .map_err(|e| format!("manifesto {}: {e}", man_path.display()))?;
        filtrar_manifesto_por_lotes(
            &mut parsed,
            classificador.as_ref(),
            opcoes.filtro_lote,
            &mut ignorados_por_destino,
        );
        lote.rotinas_so.extend(parsed.rotinas_so);
        lote.rotinas_md.extend(parsed.rotinas_md);
        lote.scripts_crontab.extend(parsed.scripts_crontab);
        lote.agendados.extend(parsed.agendados);
        lote.chaves_refs.extend(parsed.chaves_refs);
    }

    // 2. Banco SQLite legado (`rotinas_so` e `agendados`), sempre somente leitura.
    let agora_s = agora_unix();
    if let Some(ref db_path) = fontes.db_origem {
        coletar_de_banco_legado(
            db_path,
            &ctx,
            opcoes,
            classificador.as_ref(),
            &mut lote,
            &mut espelhos_rotinas_so,
            &mut ignorados_por_destino,
            &mut caminhos_para_reescrever,
            &mut erros_coleta,
            &mut ancoras_agendados,
            agora_s,
            &redator,
        )
        .await?;
    }

    // 3. Arquivo estilo `crontab`.
    if let Some(ref cron_path) = fontes.crontab {
        coletar_de_crontab(
            cron_path,
            &ctx,
            opcoes,
            classificador.as_ref(),
            &mut lote,
            &mut ignorados_por_destino,
            &mut caminhos_para_reescrever,
            &mut erros_coleta,
            &redator,
        )?;
    }

    // 4. Pasta de rotinas `.md`.
    if let Some(ref rot_dir) = fontes.rotinas_dir {
        coletar_de_rotinas_md(
            rot_dir,
            &ctx,
            opcoes,
            classificador.as_ref(),
            &mut lote,
            &mut ignorados_por_destino,
            &mut caminhos_para_reescrever,
            &mut erros_coleta,
            &redator,
        )?;
    }

    // 5. Quando NÃO for ensaio, pré-valida o lote em memória para só espelhar/vincular
    //    `rotinas_so` de entradas aceitas (sem segredos em claro, erros ou colisões).
    if !opcoes.ensaiar {
        let contas_so_apps: BTreeSet<String> = sqlx::query_scalar::<_, String>(
            "SELECT pessoa FROM auth_contas WHERE escopo_acesso = 'so_apps'",
        )
        .fetch_all(&pool_nucleo)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
        let mut validador = EstadoImportadorAgenda::novo();
        let _ = validador.importar_lote(&lote, false, &contas_so_apps, &redator);
        let chaves_validas: BTreeSet<ChaveDedupImportacao> =
            validador.registros().keys().cloned().collect();
        vincular_referencias_legadas(
            &pool_nucleo,
            &mut lote,
            &espelhos_rotinas_so,
            &chaves_validas,
            agora_s,
        )
        .await?;
    }

    let contagens_por_tipo = ContagensPorTipo {
        rotinas_so: lote.rotinas_so.len(),
        rotinas_md: lote.rotinas_md.len(),
        scripts_crontab: lote.scripts_crontab.len(),
        agendados: lote.agendados.len(),
    };

    let rel: RelatorioImportacao = repo
        .importar_lote_agenda(&lote, opcoes.ensaiar, agora_s, &redator)
        .await
        .map_err(|e| format!("importar agenda: {}", e.mensagem))?;

    if !opcoes.ensaiar && !ancoras_agendados.is_empty() {
        for (origem_chave, proxima_em) in &ancoras_agendados {
            sqlx::query(
                "UPDATE agenda_itens \
                    SET proxima_em = ?1 \
                  WHERE id IN ( \
                      SELECT me.item_id FROM agenda_migracao_estado me \
                       WHERE me.origem_tipo = 'agendado' AND me.origem_chave = ?2 \
                  ) \
                    AND dono_motor = 'antigo' \
                    AND ligada = 1 \
                    AND atualizado_em = ?3",
            )
            .bind(*proxima_em)
            .bind(origem_chave)
            .bind(agora_s)
            .execute(&pool_nucleo)
            .await
            .map_err(|e| format!("preservar âncora de agendado {origem_chave}: {e}"))?;
        }
    }

    let mut erros_finais = erros_coleta;
    erros_finais.extend(rel.erros);

    Ok(RelatorioCliImportar {
        ok: erros_finais.is_empty(),
        ensaio: rel.ensaio,
        lote_filtro: opcoes.filtro_lote,
        contagens_por_tipo,
        total_analisados: rel.total_analisados,
        importados: rel.importados,
        atualizados: rel.atualizados,
        inalterados: rel.inalterados,
        scripts_pendentes_n3: rel.scripts_pendentes_n3,
        chaves_refs_delegadas: rel.chaves_refs_delegadas,
        ignorados_por_destino,
        caminhos_para_reescrever,
        colisoes: rel.colisoes,
        erros: erros_finais,
    })
}

struct FontesResolvidas {
    manifesto_json: Option<PathBuf>,
    db_origem: Option<PathBuf>,
    crontab: Option<PathBuf>,
    rotinas_dir: Option<PathBuf>,
    lotes_arquivo: Option<PathBuf>,
}

fn resolver_dir_bancos(opcoes: &OpcoesAgendaImportar) -> Result<(PathBuf, Option<Config>), String> {
    if let Some(ref cfg_path) = opcoes.config {
        let cfg = Config::ler(cfg_path).map_err(|e| format!("ler config: {e}"))?;
        let dir = cfg.pasta_dados.join("bancos");
        return Ok((dir, Some(cfg)));
    }
    let Some(ref dest) = opcoes.destino else {
        return Err("destino não informado.".to_owned());
    };
    if dest.join("nucleo.db").exists() {
        return Ok((dest.clone(), None));
    }
    let sub_bancos = dest.join("bancos");
    if sub_bancos.join("nucleo.db").exists() {
        return Ok((sub_bancos, None));
    }
    Ok((dest.clone(), None))
}

fn resolver_fontes(opcoes: &OpcoesAgendaImportar) -> Result<FontesResolvidas, String> {
    let mut f = FontesResolvidas {
        manifesto_json: None,
        db_origem: opcoes.db_origem.clone(),
        crontab: opcoes.crontab.clone(),
        rotinas_dir: opcoes.rotinas_dir.clone(),
        lotes_arquivo: opcoes.lotes_arquivo.clone(),
    };

    if let Some(ref orig) = opcoes.origem {
        let meta = fs::symlink_metadata(orig)
            .map_err(|e| format!("inspecionar origem '{}': {e}", orig.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "origem '{}' não pode ser link simbólico.",
                orig.display()
            ));
        }
        if meta.is_file() {
            let ext = orig
                .extension()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if ext == "json" {
                f.manifesto_json = Some(orig.clone());
            } else if matches!(ext.as_str(), "db" | "sqlite" | "sqlite3")
                || arquivo_comeca_com_sqlite(orig)
            {
                if f.db_origem.is_none() {
                    f.db_origem = Some(orig.clone());
                }
            } else {
                // Arquivo de texto plano: trata como crontab se `--crontab` não foi passado.
                if f.crontab.is_none() {
                    f.crontab = Some(orig.clone());
                }
            }
        } else if meta.is_dir() {
            for cand_man in ["manifesto.json", "agenda.json"] {
                let p = orig.join(cand_man);
                if p.is_file() && f.manifesto_json.is_none() {
                    f.manifesto_json = Some(p);
                }
            }
            let cand_db = orig.join("orquestrador.db");
            if cand_db.is_file() && f.db_origem.is_none() {
                f.db_origem = Some(cand_db);
            }
            let cand_cron = orig.join("crontab");
            if cand_cron.is_file() && f.crontab.is_none() {
                f.crontab = Some(cand_cron);
            }
            let cand_rot = orig.join("rotinas");
            if cand_rot.is_dir() && f.rotinas_dir.is_none() {
                f.rotinas_dir = Some(cand_rot);
            }
            let cand_lotes = orig.join("lotes.json");
            if cand_lotes.is_file() && f.lotes_arquivo.is_none() {
                f.lotes_arquivo = Some(cand_lotes);
            }
        } else {
            return Err(format!(
                "origem '{}' não é arquivo regular nem diretório.",
                orig.display()
            ));
        }
    }

    Ok(f)
}

fn arquivo_comeca_com_sqlite(caminho: &Path) -> bool {
    use std::io::Read as _;
    let Ok(mut arq) = fs::File::open(caminho) else {
        return false;
    };
    let mut cab = [0u8; 16];
    arq.read_exact(&mut cab).is_ok() && &cab == b"SQLite format 3\0"
}

fn ler_arquivo_regular_limitado(caminho: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let meta = fs::symlink_metadata(caminho)
        .map_err(|e| format!("inspecionar '{}': {e}", caminho.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "'{}' deve ser um arquivo regular (links simbólicos são recusados).",
            caminho.display()
        ));
    }
    let arq = fs::File::open(caminho).map_err(|e| format!("abrir '{}': {e}", caminho.display()))?;
    let mut buf = Vec::new();
    let lim = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    arq.take(lim)
        .read_to_end(&mut buf)
        .map_err(|e| format!("ler '{}': {e}", caminho.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "'{}' excede o limite de {max_bytes} bytes.",
            caminho.display()
        ));
    }
    Ok(buf)
}

async fn abrir_sqlite_somente_leitura(caminho: &Path) -> Result<SqlitePool, String> {
    let meta = fs::symlink_metadata(caminho)
        .map_err(|e| format!("inspecionar banco '{}': {e}", caminho.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "banco '{}' deve ser arquivo regular (sem symlink).",
            caminho.display()
        ));
    }
    let opts = SqliteConnectOptions::new()
        .filename(caminho)
        .read_only(true)
        .create_if_missing(false);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .map_err(|e| format!("abrir banco somente leitura '{}': {e}", caminho.display()))
}

async fn carregar_contexto_destino(
    pool: &SqlitePool,
    cfg: Option<&Config>,
) -> Result<ContextoDestino, String> {
    let mut ctx = ContextoDestino::default();

    let contas: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT pessoa, email, papel, escopo_acesso \
           FROM auth_contas \
          WHERE estado = 'ativa' \
          ORDER BY CASE WHEN papel = 'administrador' THEN 0 ELSE 1 END, pessoa ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| format!("ler auth_contas do destino: {e}"))?;

    for (pessoa, email, _papel, escopo) in contas {
        if escopo == "so_apps" {
            continue;
        }
        ctx.mapa_identidades
            .insert(pessoa.to_ascii_lowercase(), pessoa.clone());
        let email_norm = email.trim().to_ascii_lowercase();
        if !email_norm.is_empty() && !email_norm.ends_with(".invalid") {
            ctx.mapa_identidades
                .entry(email_norm)
                .or_insert_with(|| pessoa.clone());
        }
        if ctx.pessoa_fallback.is_none() {
            ctx.pessoa_fallback = Some(pessoa.clone());
        }
        ctx.contas_validas.push(pessoa);
    }

    let tem_identidades: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'pessoa_identidades'",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(0);
    if tem_identidades > 0 {
        let idents: Vec<(String, String)> =
            sqlx::query_as("SELECT pessoa_casca, email FROM pessoa_identidades")
                .fetch_all(pool)
                .await
                .unwrap_or_default();
        for (casca, email) in idents {
            let e_norm = email.trim().to_ascii_lowercase();
            if !e_norm.is_empty() {
                ctx.mapa_identidades.insert(e_norm, casca);
            }
        }
    }

    let mut caminhos_cfg: HashMap<String, String> = HashMap::new();
    let raiz_areas_cfg = cfg.map(|c| {
        c.raiz_areas
            .clone()
            .unwrap_or_else(|| c.pasta_dados.join("areas"))
    });
    if let Some(c) = cfg {
        for a in &c.area {
            if !a.arquivada {
                caminhos_cfg.insert(a.id.clone(), a.caminho.to_string_lossy().into_owned());
            }
        }
    }

    let areas: Vec<(String, String)> =
        sqlx::query_as("SELECT id, raiz_rel FROM areas WHERE arquivada = 0 ORDER BY id ASC")
            .fetch_all(pool)
            .await
            .map_err(|e| format!("ler areas do destino: {e}"))?;

    for (id, raiz_rel) in areas {
        if ctx.area_padrao.is_none() || id == "trabalho" {
            ctx.area_padrao = Some(id.clone());
        }
        let abs = caminhos_cfg.get(&id).cloned().or_else(|| {
            raiz_areas_cfg
                .as_ref()
                .map(|r| r.join(&raiz_rel).to_string_lossy().into_owned())
        });
        ctx.areas_info.insert(id, (raiz_rel, abs));
    }

    Ok(ctx)
}

fn filtrar_manifesto_por_lotes(
    lote: &mut LoteImportacaoAgenda,
    classificador: Option<&ClassificadorLotes>,
    filtro_lote: Option<u8>,
    ignorados: &mut BTreeMap<String, usize>,
) {
    lote.rotinas_so.retain_mut(|ent| {
        decidir_inclusao_lote(
            classificador,
            filtro_lote,
            "rotina_so",
            &ent.origem_chave,
            ent.ligada,
            &mut ent.lote_virada,
            ignorados,
        )
    });
    lote.rotinas_md.retain_mut(|ent| {
        decidir_inclusao_lote(
            classificador,
            filtro_lote,
            "rotina_md",
            &ent.origem_chave,
            true,
            &mut ent.lote_virada,
            ignorados,
        )
    });
    lote.scripts_crontab.retain_mut(|ent| {
        decidir_inclusao_lote(
            classificador,
            filtro_lote,
            "crontab",
            &ent.origem_chave,
            ent.ligada,
            &mut ent.lote_virada,
            ignorados,
        )
    });
    lote.agendados.retain_mut(|ent| {
        decidir_inclusao_lote(
            classificador,
            filtro_lote,
            "agendado",
            &ent.origem_chave,
            ent.ligada,
            &mut ent.lote_virada,
            ignorados,
        )
    });
}

fn decidir_inclusao_lote(
    classificador: Option<&ClassificadorLotes>,
    filtro_lote: Option<u8>,
    fonte: &str,
    chave_curta: &str,
    ligada: bool,
    lote_virada: &mut Option<u8>,
    ignorados: &mut BTreeMap<String, usize>,
) -> bool {
    let destino = if let Some(cls) = classificador {
        match cls.classificar(fonte, chave_curta, ligada) {
            Some(d) => d,
            None => {
                // Fail-closed: quando `--lotes` está ativo, itens ausentes de `lotes.json`
                // jamais caem por acidente no Lote 0.
                *ignorados.entry("sem_lote".to_owned()).or_insert(0) += 1;
                return false;
            }
        }
    } else {
        DestinoLote::Lote(lote_virada.unwrap_or_else(|| filtro_lote.unwrap_or(0)))
    };

    match destino {
        DestinoLote::Ignorar(grupo) => {
            *ignorados.entry(grupo).or_insert(0) += 1;
            false
        }
        DestinoLote::Lote(n) => {
            if let Some(esperado) = filtro_lote
                && n != esperado
            {
                *ignorados.entry("outro_lote".to_owned()).or_insert(0) += 1;
                return false;
            }
            *lote_virada = Some(n);
            true
        }
    }
}

struct RotinaSoOrigemRow {
    email: String,
    slug: String,
    nome: String,
    descricao: String,
    modo: String,
    cron: String,
    fuso: String,
    ligada: i64,
    teto_min: i64,
    cwd: String,
    comando: String,
    gate_cmd: String,
    prompt: String,
    modelo: String,
    esforco: String,
    area_trabalho: String,
    func_slug: Option<String>,
}

impl<'r> FromRow<'r, SqliteRow> for RotinaSoOrigemRow {
    fn from_row(row: &'r SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            email: row.try_get("email")?,
            slug: row.try_get("slug")?,
            nome: row.try_get("nome")?,
            descricao: row.try_get("descricao")?,
            modo: row.try_get("modo")?,
            cron: row.try_get("cron")?,
            fuso: row.try_get("fuso")?,
            ligada: row.try_get("ligada")?,
            teto_min: row.try_get("teto_min")?,
            cwd: row.try_get("cwd")?,
            comando: row.try_get("comando")?,
            gate_cmd: row.try_get("gate_cmd")?,
            prompt: row.try_get("prompt")?,
            modelo: row.try_get("modelo")?,
            esforco: row.try_get("esforco")?,
            area_trabalho: row.try_get("area_trabalho")?,
            func_slug: row.try_get("func_slug")?,
        })
    }
}

struct LinhaAgendadoOrigem {
    id: i64,
    email: String,
    texto: String,
    quando: i64,
    repetir: i64,
    origem: String,
    area_bruta: String,
    evento: String,
    dias_semana: String,
    evento_filtro: String,
}

impl<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow> for LinhaAgendadoOrigem {
    fn from_row(row: &'r sqlx::sqlite::SqliteRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            email: row.try_get("email")?,
            texto: row.try_get("texto")?,
            quando: row.try_get("quando")?,
            repetir: row.try_get("repetir")?,
            origem: row.try_get("origem")?,
            area_bruta: row.try_get("area_bruta")?,
            evento: row.try_get("evento")?,
            dias_semana: row.try_get("dias_semana")?,
            evento_filtro: row.try_get("evento_filtro")?,
        })
    }
}

async fn colunas_tabela(pool: &SqlitePool, tabela: &str) -> Result<BTreeSet<String>, String> {
    if !matches!(tabela, "rotinas_so" | "agendados") {
        return Err(format!(
            "tabela não permitida para introspecção: '{tabela}'"
        ));
    }
    let sql = format!("PRAGMA table_info({tabela})");
    let linhas = sqlx::query(&sql)
        .fetch_all(pool)
        .await
        .map_err(|e| format!("inspecionar colunas de {tabela}: {e}"))?;
    let mut nomes = BTreeSet::new();
    for l in linhas {
        if let Ok(nome) = l.try_get::<String, _>("name")
            && !nome.is_empty()
            && nome.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            nomes.insert(nome);
        }
    }
    Ok(nomes)
}

/// Descobre dinamicamente qual coluna de área existe na tabela de origem (`rotinas_so` ou
/// `agendados`) sem acoplar a nomes de plataforma legada (`P14`).
async fn descobrir_coluna_area(pool: &SqlitePool, tabela: &str) -> Result<Option<String>, String> {
    let nomes = colunas_tabela(pool, tabela).await?;
    if nomes.contains("area_trabalho") {
        return Ok(Some("area_trabalho".to_owned()));
    }
    if nomes.contains("area_id") {
        return Ok(Some("area_id".to_owned()));
    }
    Ok(nomes.into_iter().find(|n| n.starts_with("area_")))
}

#[allow(clippy::too_many_arguments)]
async fn coletar_de_banco_legado(
    db_path: &Path,
    ctx: &ContextoDestino,
    opcoes: &OpcoesAgendaImportar,
    classificador: Option<&ClassificadorLotes>,
    lote: &mut LoteImportacaoAgenda,
    espelhos: &mut HashMap<String, EspelhoRotinaSo>,
    ignorados: &mut BTreeMap<String, usize>,
    caminhos_reescrever: &mut Vec<CaminhoParaReescrever>,
    erros: &mut Vec<ErroEntradaImportacao>,
    ancoras_agendados: &mut BTreeMap<String, i64>,
    agora_s: i64,
    redator: &RedatorSegredos,
) -> Result<(), String> {
    let pool_orig = abrir_sqlite_somente_leitura(db_path).await?;

    let tem_rotinas: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'rotinas_so'",
    )
    .fetch_one(&pool_orig)
    .await
    .map_err(|e| format!("inspecionar rotinas_so em origem: {e}"))?;

    let tem_funcionarios: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'funcionarios'",
    )
    .fetch_one(&pool_orig)
    .await
    .unwrap_or(0);

    if tem_rotinas > 0 {
        let col_area_rot = descobrir_coluna_area(&pool_orig, "rotinas_so").await?;
        let expr_area_rot = match col_area_rot.as_deref() {
            Some(c) => format!("COALESCE(r.{c}, '') AS area_trabalho"),
            None => "'' AS area_trabalho".to_owned(),
        };
        let sql = if tem_funcionarios > 0 {
            format!(
                "SELECT r.email, r.slug, r.nome, r.descricao, r.modo, r.cron, r.fuso, \
                        r.ligada, r.teto_min, r.cwd, r.comando, r.gate_cmd, r.prompt, \
                        r.modelo, r.esforco, {expr_area_rot}, f.slug AS func_slug \
                   FROM rotinas_so r \
                   LEFT JOIN funcionarios f ON f.id = r.funcionario_id \
                  ORDER BY r.slug ASC"
            )
        } else {
            format!(
                "SELECT r.email, r.slug, r.nome, r.descricao, r.modo, r.cron, r.fuso, \
                        r.ligada, r.teto_min, r.cwd, r.comando, r.gate_cmd, r.prompt, \
                        r.modelo, r.esforco, {expr_area_rot}, NULL AS func_slug \
                   FROM rotinas_so r \
                  ORDER BY r.slug ASC"
            )
        };

        let linhas: Vec<RotinaSoOrigemRow> = sqlx::query_as(&sql)
            .fetch_all(&pool_orig)
            .await
            .map_err(|e| format!("ler rotinas_so da origem: {e}"))?;

        for row in linhas {
            let RotinaSoOrigemRow {
                email,
                slug: slug_bruto,
                nome: nome_bruto,
                descricao: desc_bruta,
                modo: modo_bruto,
                cron: cron_bruto,
                fuso: fuso_bruto,
                ligada: ligada_i64,
                teto_min: teto_i64,
                cwd: cwd_bruto,
                comando: comando_bruto,
                gate_cmd: gate_bruto,
                prompt: prompt_bruto,
                modelo: modelo_bruto,
                esforco: esforco_bruto,
                area_trabalho: area_bruta,
                func_slug,
            } = row;
            let origem_chave = slug_bruto.trim().to_owned();
            let ligada = ligada_i64 != 0;
            let mut lote_virada: Option<u8> = None;
            if !decidir_inclusao_lote(
                classificador,
                opcoes.filtro_lote,
                "rotina_so",
                &origem_chave,
                ligada,
                &mut lote_virada,
                ignorados,
            ) {
                continue;
            }

            let pessoa = match ctx.resolver_pessoa(
                &email,
                &opcoes.mapeamentos_pessoa,
                opcoes.pessoa_padrao.as_deref(),
            ) {
                Ok(p) => p,
                Err(msg) => {
                    erros.push(ErroEntradaImportacao {
                        origem_tipo: OrigemImportacao::RotinaSo,
                        origem_chave,
                        codigo: "importacao.pessoa_nao_mapeada".to_owned(),
                        mensagem_redigida: redator.redigir(&msg).texto,
                    });
                    continue;
                }
            };

            let area_id = ctx.resolver_area(&area_bruta, opcoes.area_padrao.as_deref());
            let slug = normalizar_slug(&origem_chave, "rotina");
            let nome = sanitizar_nome(&nome_bruto, &slug);
            let descricao = sanitizar_descricao(&desc_bruta);
            let modo = modo_bruto.trim().to_ascii_lowercase();
            let cron_expr = normalizar_cron(&cron_bruto);
            let fuso = if fuso_bruto.trim().is_empty() {
                "UTC".to_owned()
            } else {
                fuso_bruto.trim().to_owned()
            };
            let teto_min = u16::try_from(teto_i64.clamp(1, 240)).unwrap_or(30);

            let cwd_rel = normalizar_cwd_contra_area(
                &cwd_bruto,
                ctx.info_area(area_id.as_deref()),
                "rotina_so",
                &origem_chave,
                caminhos_reescrever,
                redator,
            );

            let (comando_shell, codigo_vazia) = if modo == "script" {
                sinalizar_caminhos_comando(
                    "rotina_so",
                    &origem_chave,
                    "comando",
                    &comando_bruto,
                    caminhos_reescrever,
                    redator,
                );
                (comando_bruto.trim().to_owned(), None)
            } else {
                let gate = gate_bruto.trim().to_owned();
                if !gate.is_empty() {
                    sinalizar_caminhos_comando(
                        "rotina_so",
                        &origem_chave,
                        "gate_cmd",
                        &gate,
                        caminhos_reescrever,
                        redator,
                    );
                }
                // Gates importados de rotinas_so usam convenção 0 = trabalho, 1 = vazio, 2 = erro.
                let cod_vazia = (!gate.is_empty()).then_some(1u8);
                (gate, cod_vazia)
            };

            espelhos.insert(
                origem_chave.clone(),
                EspelhoRotinaSo {
                    slug: slug.clone(),
                    email: email.clone(),
                    nome: nome.clone(),
                    descricao: descricao.clone(),
                    modo: modo.clone(),
                    cron: cron_expr.clone(),
                    fuso: fuso.clone(),
                    teto_min: i64::from(teto_min),
                    cwd: cwd_rel.clone(),
                    comando: if modo == "script" {
                        comando_shell.clone()
                    } else {
                        String::new()
                    },
                    gate_cmd: if modo == "agente" {
                        comando_shell.clone()
                    } else {
                        String::new()
                    },
                    prompt: prompt_bruto,
                    modelo: modelo_bruto,
                    esforco: esforco_bruto,
                    area_trabalho: area_id.clone().unwrap_or_default(),
                    func_slug,
                },
            );

            lote.rotinas_so.push(EntradaImportacaoRotinaSo {
                origem_chave,
                pessoa,
                area_id,
                slug,
                nome,
                descricao,
                modo,
                cron_expr,
                fuso,
                ligada,
                teto_min: Some(teto_min),
                rotina_so_id: None,
                modo_exec: ModoExecScript::Shell,
                executavel: String::new(),
                args: Vec::new(),
                comando_shell,
                cwd_rel,
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia,
                lote_virada,
            });
        }
    }

    let tem_agendados: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'agendados'",
    )
    .fetch_one(&pool_orig)
    .await
    .unwrap_or(0);

    if tem_agendados > 0 {
        let zumbis: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM agendados WHERE estado = 'mandando'")
                .fetch_one(&pool_orig)
                .await
                .unwrap_or(0);
        if zumbis > 0 {
            *ignorados.entry("agendado_zumbi".to_owned()).or_insert(0) +=
                usize::try_from(zumbis).unwrap_or(0);
        }

        let cols_ag = colunas_tabela(&pool_orig, "agendados").await?;
        let col_area_ag = if cols_ag.contains("area_trabalho") {
            Some("area_trabalho")
        } else if cols_ag.contains("area_id") {
            Some("area_id")
        } else {
            cols_ag
                .iter()
                .find(|n| n.starts_with("area_"))
                .map(String::as_str)
        };
        let expr_area_ag = match col_area_ag {
            Some(c) => format!("COALESCE({c}, '')"),
            None => "''".to_owned(),
        };
        let expr_dias_semana = if cols_ag.contains("dias_semana") {
            "COALESCE(dias_semana, '')"
        } else {
            "''"
        };
        let expr_evento_filtro = if cols_ag.contains("evento_filtro") {
            "COALESCE(evento_filtro, '{}')"
        } else {
            "'{}'"
        };
        let sql_ag = format!(
            "SELECT id, email, texto, quando, repetir, origem, {expr_area_ag} AS area_bruta, \
                    evento, {expr_dias_semana} AS dias_semana, {expr_evento_filtro} AS evento_filtro \
               FROM agendados \
              WHERE estado IN ('agendado', 'armado') \
              ORDER BY id ASC"
        );
        let linhas_ag: Vec<LinhaAgendadoOrigem> = sqlx::query_as(&sql_ag)
            .fetch_all(&pool_orig)
            .await
            .map_err(|e| format!("ler agendados da origem: {e}"))?;

        for row in linhas_ag {
            let id_ag = row.id;
            let email = row.email;
            let texto = row.texto;
            let quando_raw = row.quando;
            let repetir = row.repetir;
            let origem = row.origem;
            let area_bruta = row.area_bruta;
            let evento = row.evento;
            let dias_semana = row.dias_semana;
            let evento_filtro = row.evento_filtro;

            let origem_chave = id_ag.to_string();
            let mut lote_virada: Option<u8> = None;
            if !decidir_inclusao_lote(
                classificador,
                opcoes.filtro_lote,
                "agendado",
                &origem_chave,
                true,
                &mut lote_virada,
                ignorados,
            ) {
                continue;
            }

            let pessoa = match ctx.resolver_pessoa(
                &email,
                &opcoes.mapeamentos_pessoa,
                opcoes.pessoa_padrao.as_deref(),
            ) {
                Ok(p) => p,
                Err(msg) => {
                    erros.push(ErroEntradaImportacao {
                        origem_tipo: OrigemImportacao::Agendado,
                        origem_chave,
                        codigo: "importacao.pessoa_nao_mapeada".to_owned(),
                        mensagem_redigida: redator.redigir(&msg).texto,
                    });
                    continue;
                }
            };

            let (quando, ancora_proxima) = match converter_quando_agendado(
                quando_raw,
                repetir,
                &evento,
                &dias_semana,
                &evento_filtro,
                agora_s,
            ) {
                Ok(par) => par,
                Err(msg) => {
                    erros.push(ErroEntradaImportacao {
                        origem_tipo: OrigemImportacao::Agendado,
                        origem_chave,
                        codigo: "importacao.agendado_quando_invalido".to_owned(),
                        mensagem_redigida: redator.redigir(&msg).texto,
                    });
                    continue;
                }
            };
            if let Some(prox) = ancora_proxima {
                ancoras_agendados.insert(origem_chave.clone(), prox);
            }

            let area_id = ctx.resolver_area(&area_bruta, opcoes.area_padrao.as_deref());
            let slug = format!("agendado-{id_ag}");
            let primeira_linha = texto
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or(&slug);
            let nome = sanitizar_nome(primeira_linha, &slug);
            let de_agente = origem.trim() != "pessoa";

            lote.agendados.push(EntradaImportacaoAgendado {
                origem_chave,
                pessoa,
                area_id,
                conversa_id: None,
                agendado_id: Some(id_ag),
                slug,
                nome,
                quando,
                fuso: "America/Sao_Paulo".to_owned(),
                de_agente,
                ligada: true,
                lote_virada,
            });
        }
    }

    Ok(())
}

fn normalizar_epoch_s(raw: i64) -> i64 {
    if raw >= 100_000_000_000 {
        raw / 1000
    } else {
        raw
    }
}

fn calcular_ancora_recorrente_s(ancora_s: i64, repetir_min: u32, agora_s: i64) -> Option<i64> {
    if ancora_s <= 0 {
        return None;
    }
    if ancora_s > agora_s {
        return Some(ancora_s);
    }
    let passo = i64::from(repetir_min).checked_mul(60)?;
    if passo <= 0 {
        return None;
    }
    let saltos = (agora_s - ancora_s).div_euclid(passo).checked_add(1)?;
    ancora_s.checked_add(saltos.checked_mul(passo)?)
}

fn converter_dias_semana_cron(dias_semana: &str) -> Result<String, String> {
    let limpo = dias_semana.trim();
    let mut digitos: BTreeSet<u8> = BTreeSet::new();
    for b in limpo.bytes() {
        if !(b'0'..=b'6').contains(&b) {
            return Err(format!(
                "dias_semana inválido ('{dias_semana}'): esperado apenas dígitos de 0 a 6."
            ));
        }
        digitos.insert(b - b'0');
    }
    if digitos.is_empty() {
        return Err("dias_semana vazio.".to_owned());
    }
    Ok(digitos
        .into_iter()
        .map(|d| d.to_string())
        .collect::<Vec<_>>()
        .join(","))
}

fn evento_filtro_nao_vazio(evento_filtro: &str) -> Result<bool, String> {
    let t = evento_filtro.trim();
    if t.is_empty() || t == "{}" {
        return Ok(false);
    }
    match serde_json::from_str::<Value>(t) {
        Ok(Value::Object(m)) => Ok(!m.is_empty()),
        Ok(Value::Null) => Ok(false),
        _ => Ok(true),
    }
}

fn converter_quando_agendado(
    quando_raw: i64,
    repetir: i64,
    evento: &str,
    dias_semana: &str,
    evento_filtro: &str,
    agora_s: i64,
) -> Result<(QuandoAgenda, Option<i64>), String> {
    let dias_limpo = dias_semana.trim();
    if !evento.is_empty() {
        validar_padrao_evento_agenda(evento, "evento").map_err(|e| e.mensagem)?;
        if evento_filtro_nao_vazio(evento_filtro)? {
            return Err(format!(
                "agendado por evento com 'evento_filtro' ({evento_filtro}) não é suportado sem perda de filtro."
            ));
        }
        if !dias_limpo.is_empty() {
            return Err(format!(
                "agendado por evento com 'dias_semana' ('{dias_limpo}') não é suportado."
            ));
        }
        return Ok((
            QuandoAgenda::Evento {
                nome_evento: evento.to_owned(),
            },
            None,
        ));
    }

    let anchor_s = normalizar_epoch_s(quando_raw);
    if repetir > 0 {
        let Ok(min_u32) = u32::try_from(repetir) else {
            return Err(format!(
                "intervalo 'repetir' ({repetir}) excede o teto máximo de {INTERVALO_MAX_AGENDADO} minutos."
            ));
        };
        if min_u32 > INTERVALO_MAX_AGENDADO {
            return Err(format!(
                "intervalo 'repetir' ({min_u32} min) excede o teto máximo de {INTERVALO_MAX_AGENDADO} minutos."
            ));
        }
        let dow_campo = if dias_limpo.is_empty() {
            "*".to_owned()
        } else {
            converter_dias_semana_cron(dias_limpo)?
        };
        // Horário local de America/Sao_Paulo (-03:00 fixo no Brasil desde 2019).
        const BRT_OFFSET_S: i64 = -3 * 3600;
        let (local_hora, local_min) = if anchor_s > 0 {
            let local_s = anchor_s.saturating_add(BRT_OFFSET_S);
            let seg_dia = local_s.rem_euclid(86_400);
            let hora = u32::try_from(seg_dia / 3600).unwrap_or(0);
            let min = u32::try_from((seg_dia % 3600) / 60).unwrap_or(0);
            (hora, min)
        } else {
            (0, 0)
        };

        if min_u32 < INTERVALO_MIN_AGENDADO {
            if !60u32.is_multiple_of(min_u32) {
                return Err(format!(
                    "intervalo de {min_u32} min não divide 60 e fica abaixo do mínimo ({INTERVALO_MIN_AGENDADO} min) para IntervaloMin."
                ));
            }
            let phase = local_min % min_u32;
            let campo_min = if phase == 0 {
                format!("*/{min_u32}")
            } else {
                (phase..60)
                    .step_by(min_u32 as usize)
                    .map(|m| m.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            return Ok((
                QuandoAgenda::Cron {
                    expressao: format!("{campo_min} * * * {dow_campo}"),
                },
                None,
            ));
        }

        if !dias_limpo.is_empty() {
            if min_u32 == 1_440 && anchor_s > 0 {
                return Ok((
                    QuandoAgenda::Cron {
                        expressao: format!("{local_min} {local_hora} * * {dow_campo}"),
                    },
                    None,
                ));
            }
            if min_u32 == 60 {
                return Ok((
                    QuandoAgenda::Cron {
                        expressao: format!("{local_min} * * * {dow_campo}"),
                    },
                    None,
                ));
            }
            if min_u32.is_multiple_of(60) && 1_440u32.is_multiple_of(min_u32) && anchor_s > 0 {
                let passo_h = min_u32 / 60;
                let phase_h = local_hora % passo_h;
                let campo_hora = (phase_h..24)
                    .step_by(passo_h as usize)
                    .map(|h| h.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                return Ok((
                    QuandoAgenda::Cron {
                        expressao: format!("{local_min} {campo_hora} * * {dow_campo}"),
                    },
                    None,
                ));
            }
            return Err(format!(
                "agendado recorrente ({min_u32} min) com 'dias_semana' ('{dias_limpo}') não pode ser convertido em cron exato."
            ));
        }

        let ancora_prox = calcular_ancora_recorrente_s(anchor_s, min_u32, agora_s);
        return Ok((QuandoAgenda::IntervaloMin { minutos: min_u32 }, ancora_prox));
    }

    if !dias_limpo.is_empty() {
        return Err(format!(
            "agendado pontual com 'dias_semana' ('{dias_limpo}') não é suportado."
        ));
    }
    if anchor_s <= 0 {
        return Err(format!("timestamp 'quando' inválido ({quando_raw})."));
    }
    Ok((
        QuandoAgenda::Pontual {
            quando_epoch_s: anchor_s,
        },
        None,
    ))
}

#[allow(clippy::too_many_arguments)]
fn coletar_de_crontab(
    cron_path: &Path,
    ctx: &ContextoDestino,
    opcoes: &OpcoesAgendaImportar,
    classificador: Option<&ClassificadorLotes>,
    lote: &mut LoteImportacaoAgenda,
    ignorados: &mut BTreeMap<String, usize>,
    caminhos_reescrever: &mut Vec<CaminhoParaReescrever>,
    erros: &mut Vec<ErroEntradaImportacao>,
    redator: &RedatorSegredos,
) -> Result<(), String> {
    let bytes = ler_arquivo_regular_limitado(cron_path, MAX_CRONTAB_BYTES)?;
    let texto = std::str::from_utf8(&bytes)
        .map_err(|_| format!("crontab '{}' não é UTF-8 válido.", cron_path.display()))?;

    let pessoa = ctx.resolver_pessoa(
        opcoes.pessoa_padrao.as_deref().unwrap_or(""),
        &opcoes.mapeamentos_pessoa,
        opcoes.pessoa_padrao.as_deref(),
    )?;
    let area_id = ctx.resolver_area("", opcoes.area_padrao.as_deref());

    let mut comentario_anterior: Option<String> = None;

    for (idx, linha_bruta) in texto.lines().enumerate() {
        let num_linha = idx + 1;
        let t = linha_bruta.trim();
        if t.is_empty() {
            comentario_anterior = None;
            continue;
        }

        let (ligada, resto) = if let Some(apos) = t.strip_prefix("#desligado#") {
            (false, apos.trim())
        } else if let Some(coment) = t.strip_prefix('#') {
            let c = coment.trim();
            if !c.is_empty() {
                comentario_anterior = Some(c.to_owned());
            }
            continue;
        } else {
            (true, t)
        };

        // Ignora atribuições de ambiente do crontab (ex.: `SHELL=/bin/bash`).
        if let Some((esq, _)) = resto.split_once('=')
            && !esq.contains(char::is_whitespace)
            && esq.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            continue;
        }

        let Some((cron_expr, comando_parte)) = dividir_linha_crontab(resto) else {
            erros.push(ErroEntradaImportacao {
                origem_tipo: OrigemImportacao::ScriptCrontab,
                origem_chave: format!("linha-{num_linha}"),
                codigo: "importacao.crontab_linha_invalida".to_owned(),
                mensagem_redigida: format!(
                    "Linha {num_linha} do crontab não possui 5 campos cron + comando."
                ),
            });
            comentario_anterior = None;
            continue;
        };

        if !cron_valido(&cron_expr) {
            erros.push(ErroEntradaImportacao {
                origem_tipo: OrigemImportacao::ScriptCrontab,
                origem_chave: format!("linha-{num_linha}"),
                codigo: "importacao.crontab_cron_invalido".to_owned(),
                mensagem_redigida: format!(
                    "Linha {num_linha} possui expressão cron inválida '{cron_expr}'."
                ),
            });
            comentario_anterior = None;
            continue;
        }

        let (origem_chave, comando_shell) = extrair_nome_e_comando_crontab(
            comando_parte,
            comentario_anterior.as_deref(),
            num_linha,
        );
        let rotulo = comentario_anterior.take();

        let mut lote_virada: Option<u8> = None;
        if !decidir_inclusao_lote(
            classificador,
            opcoes.filtro_lote,
            "crontab",
            &origem_chave,
            ligada,
            &mut lote_virada,
            ignorados,
        ) {
            continue;
        }

        let slug = normalizar_slug(&origem_chave, &format!("cron-{num_linha}"));
        let nome_bruto = rotulo
            .as_deref()
            .and_then(|c| c.split('|').next())
            .map(|s| s.split(':').next_back().unwrap_or(s).trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(&origem_chave);
        let nome = sanitizar_nome(nome_bruto, &slug);

        sinalizar_caminhos_comando(
            "script_crontab",
            &origem_chave,
            "comando_shell",
            &comando_shell,
            caminhos_reescrever,
            redator,
        );

        lote.scripts_crontab.push(EntradaImportacaoScript {
            origem_chave,
            pessoa: pessoa.clone(),
            area_id: area_id.clone(),
            slug,
            nome,
            cron_expr,
            fuso: "UTC".to_owned(),
            modo_exec: ModoExecScript::Shell,
            executavel: String::new(),
            args: Vec::new(),
            comando_shell,
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: Vec::new(),
            teto_min: Some(30),
            ligada,
            lote_virada,
        });
    }

    Ok(())
}

fn dividir_linha_crontab(linha: &str) -> Option<(String, &str)> {
    let mut campos = Vec::with_capacity(5);
    let mut pos = 0usize;
    let bytes = linha.as_bytes();
    while campos.len() < 5 {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            return None;
        }
        let ini = pos;
        while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        campos.push(&linha[ini..pos]);
    }
    let comando = linha[pos..].trim();
    if comando.is_empty() {
        return None;
    }
    Some((campos.join(" "), comando))
}

/// Reconhece o formato `<wrapper> <nome> -- <comando>` sem acoplar a nomes de plataforma
/// legada (`P14`), caindo para o rótulo do comentário ou número da linha quando ausente.
fn extrair_nome_e_comando_crontab(
    comando_parte: &str,
    comentario: Option<&str>,
    num_linha: usize,
) -> (String, String) {
    if let Some((antes, depois)) = comando_parte.split_once(" -- ") {
        let tokens: Vec<&str> = antes.split_whitespace().collect();
        let cmd_real = depois.trim();
        if tokens.len() == 2
            && !tokens[0].starts_with('-')
            && !cmd_real.is_empty()
            && !tokens[1].starts_with('-')
            && tokens[1]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return (tokens[1].to_owned(), cmd_real.to_owned());
        }
    }

    if let Some(com) = comentario {
        let cab = com.split('|').next().unwrap_or(com);
        let limpo = cab.split(':').next_back().unwrap_or(cab).trim();
        if !limpo.is_empty() {
            let slug = normalizar_slug(limpo, &format!("cron-linha-{num_linha}"));
            return (slug, comando_parte.trim().to_owned());
        }
    }

    (
        format!("cron-linha-{num_linha}"),
        comando_parte.trim().to_owned(),
    )
}

#[allow(clippy::too_many_arguments)]
fn coletar_de_rotinas_md(
    rot_dir: &Path,
    ctx: &ContextoDestino,
    opcoes: &OpcoesAgendaImportar,
    classificador: Option<&ClassificadorLotes>,
    lote: &mut LoteImportacaoAgenda,
    ignorados: &mut BTreeMap<String, usize>,
    caminhos_reescrever: &mut Vec<CaminhoParaReescrever>,
    erros: &mut Vec<ErroEntradaImportacao>,
    redator: &RedatorSegredos,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(rot_dir)
        .map_err(|e| format!("inspecionar pasta de rotinas '{}': {e}", rot_dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "'{}' deve ser um diretório regular.",
            rot_dir.display()
        ));
    }

    let pessoa = ctx.resolver_pessoa(
        opcoes.pessoa_padrao.as_deref().unwrap_or(""),
        &opcoes.mapeamentos_pessoa,
        opcoes.pessoa_padrao.as_deref(),
    )?;
    let area_id = ctx.resolver_area("", opcoes.area_padrao.as_deref());

    let mut entradas: Vec<PathBuf> = fs::read_dir(rot_dir)
        .map_err(|e| format!("ler '{}': {e}", rot_dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entradas.sort();

    for caminho in entradas {
        let Ok(m) = fs::symlink_metadata(&caminho) else {
            continue;
        };
        if m.file_type().is_symlink() || !m.is_file() {
            continue;
        }
        let Some(nome_arq) = caminho.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !nome_arq.ends_with(".md") {
            continue;
        }

        let bytes = match ler_arquivo_regular_limitado(&caminho, MAX_ARQUIVO_MD_BYTES) {
            Ok(b) => b,
            Err(e) => {
                erros.push(ErroEntradaImportacao {
                    origem_tipo: OrigemImportacao::RotinaMd,
                    origem_chave: nome_arq.to_owned(),
                    codigo: "importacao.rotina_md_leitura".to_owned(),
                    mensagem_redigida: redator.redigir(&e).texto,
                });
                continue;
            }
        };
        let Ok(conteudo_md) = String::from_utf8(bytes) else {
            erros.push(ErroEntradaImportacao {
                origem_tipo: OrigemImportacao::RotinaMd,
                origem_chave: nome_arq.to_owned(),
                codigo: "importacao.rotina_md_utf8".to_owned(),
                mensagem_redigida: "Arquivo .md não é UTF-8 válido.".to_owned(),
            });
            continue;
        };

        let (conteudo_md, foi_normalizado) =
            if nucleo_agenda::c6::fontes_e_bastidores::parsear_rotina_md(conteudo_md.as_bytes())
                .is_ok()
            {
                (conteudo_md, false)
            } else {
                (
                    normalizar_frontmatter_md_legado(
                        &conteudo_md,
                        ctx.info_area(area_id.as_deref()),
                        area_id.as_deref().unwrap_or("trabalho"),
                    ),
                    true,
                )
            };

        let ligada =
            nucleo_agenda::c6::fontes_e_bastidores::parsear_rotina_md(conteudo_md.as_bytes())
                .map(|r| r.ligada)
                .unwrap_or(true);

        let mut lote_virada: Option<u8> = None;
        if !decidir_inclusao_lote(
            classificador,
            opcoes.filtro_lote,
            "rotina_md",
            nome_arq,
            ligada,
            &mut lote_virada,
            ignorados,
        ) {
            continue;
        }

        let stem = nome_arq.trim_end_matches(".md");
        let slug = normalizar_slug(stem, "rotina-md");
        let arquivo_md_rel = format!("rotinas/{nome_arq}");

        let dentro_da_area = ctx
            .info_area(area_id.as_deref())
            .and_then(|(_, abs)| abs)
            .is_some_and(|raiz| {
                let esperado = Path::new(raiz).join(&arquivo_md_rel);
                esperado == caminho
            });
        if !dentro_da_area || foi_normalizado {
            caminhos_reescrever.push(CaminhoParaReescrever {
                origem_tipo: "rotina_md".to_owned(),
                origem_chave: nome_arq.to_owned(),
                campo: "arquivo_md_rel".to_owned(),
                valor_original: redator.redigir(&caminho.display().to_string()).texto,
                motivo: if foi_normalizado {
                    format!(
                        "Rotina .md externa ou com frontmatter legado normalizado; posicionar versão C6 em '<area>/{arquivo_md_rel}' antes da virada."
                    )
                } else {
                    format!(
                        "Rotina .md fora de '<area>/rotinas/'; copiar para '<area>/{arquivo_md_rel}' antes da virada."
                    )
                },
            });
        }

        lote.rotinas_md.push(EntradaImportacaoRotinaMd {
            origem_chave: nome_arq.to_owned(),
            pessoa: pessoa.clone(),
            area_id: area_id.clone(),
            slug,
            arquivo_md_rel,
            conteudo_md,
            lote_virada,
        });
    }

    Ok(())
}

/// Adapta rotinas `.md` legadas para o frontmatter estrito do Caderno 6 sem alterar o corpo:
/// descarta a chave legada `conversa` e garante `pasta_rel` relativo válido (derivando de
/// `pasta` absoluta quando apontar dentro da área ou caindo para o identificador da área).
fn normalizar_frontmatter_md_legado(
    conteudo: &str,
    area_info: Option<(&str, Option<&str>)>,
    pasta_fallback: &str,
) -> String {
    let normalizado = conteudo.replace("\r\n", "\n");
    let Some(sem_ini) = normalizado.strip_prefix("---\n") else {
        return conteudo.to_owned();
    };
    let Some((fm, corpo)) = sem_ini.split_once("\n---\n") else {
        return conteudo.to_owned();
    };

    let fallback_rel =
        if nucleo_agenda::c6::fontes_e_bastidores::validar_pasta_relativa(pasta_fallback, false)
            .is_ok()
        {
            pasta_fallback
        } else {
            "trabalho"
        };

    let mut linhas_out: Vec<String> = Vec::new();
    let mut tem_pasta = false;
    let mut dummy_reescrever = Vec::new();
    let redator = RedatorSegredos::novo();

    for linha in fm.lines() {
        let trimmed = linha.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            linhas_out.push(linha.to_owned());
            continue;
        }
        if let Some((chave_bruta, valor_bruto)) = linha.split_once(':') {
            let chave = chave_bruta.trim();
            if chave == "conversa" {
                continue;
            }
            if chave == "pasta" || chave == "pasta_rel" {
                tem_pasta = true;
                let v = valor_bruto.trim().trim_matches('"').trim_matches('\'');
                let rel = normalizar_cwd_contra_area(
                    v,
                    area_info,
                    "rotina_md",
                    "frontmatter",
                    &mut dummy_reescrever,
                    &redator,
                );
                let final_rel = if !rel.is_empty()
                    && nucleo_agenda::c6::fontes_e_bastidores::validar_pasta_relativa(&rel, false)
                        .is_ok()
                {
                    rel
                } else {
                    fallback_rel.to_owned()
                };
                linhas_out.push(format!("pasta_rel: {final_rel}"));
                continue;
            }
        }
        linhas_out.push(linha.to_owned());
    }

    if !tem_pasta {
        linhas_out.push(format!("pasta_rel: {fallback_rel}"));
    }

    format!("---\n{}\n---\n{corpo}", linhas_out.join("\n"))
}

/// Garante que `rotina_so_id` e `agendado_id` referenciados no lote existem no `nucleo.db` de
/// destino (evitando quebra de chave estrangeira e preservando `prompt`/`modelo`/`esforco` para o
/// executor A6 quando a rotina virar para `dono_motor = 'novo'`).
async fn vincular_referencias_legadas(
    pool_destino: &SqlitePool,
    lote: &mut LoteImportacaoAgenda,
    espelhos: &HashMap<String, EspelhoRotinaSo>,
    chaves_validas: &BTreeSet<ChaveDedupImportacao>,
    agora_s: i64,
) -> Result<(), String> {
    let agora_ms = agora_s.saturating_mul(1000);

    for ent in &mut lote.rotinas_so {
        let chave = ChaveDedupImportacao {
            origem_tipo: OrigemImportacao::RotinaSo,
            origem_chave: ent.origem_chave.trim().to_owned(),
        };
        if !chaves_validas.contains(&chave) {
            continue;
        }
        let existente: Option<i64> =
            sqlx::query_scalar("SELECT id FROM rotinas_so WHERE slug = ?1 LIMIT 1")
                .bind(&ent.slug)
                .fetch_optional(pool_destino)
                .await
                .map_err(|e| format!("consultar rotinas_so '{}': {e}", ent.slug))?;

        if let Some(id_dest) = existente {
            ent.rotina_so_id = Some(id_dest);
            continue;
        }

        // Espelha metadados de rotinas de agente em modo inerte (`ligada = 0, proxima_em = NULL`)
        // para que o executor A6 tenha acesso ao prompt/funcionário/modelo mesmo sem `migrar-legado`.
        if ent.modo == "agente"
            && let Some(esp) = espelhos.get(&ent.origem_chave)
        {
            let func_id: Option<i64> = if let Some(ref fslug) = esp.func_slug {
                sqlx::query_scalar("SELECT id FROM funcionarios WHERE slug = ?1 LIMIT 1")
                    .bind(fslug)
                    .fetch_optional(pool_destino)
                    .await
                    .unwrap_or(None)
            } else {
                None
            };
            let inserido: Option<i64> = sqlx::query_scalar(
                "INSERT INTO rotinas_so ( \
                    email, slug, nome, descricao, grupo, modo, cron, fuso, \
                    ligada, teto_min, cwd, comando, gate_cmd, prompt, \
                    funcionario_id, area_trabalho, proxima_em, modelo, esforco, \
                    criado_em, atualizado_em \
                 ) VALUES ( \
                    ?1, ?2, ?3, ?4, '', ?5, ?6, ?7, \
                    0, ?8, ?9, ?10, ?11, ?12, \
                    ?13, ?14, NULL, ?15, ?16, \
                    ?17, ?17 \
                 ) RETURNING id",
            )
            .bind(&esp.email)
            .bind(&esp.slug)
            .bind(&esp.nome)
            .bind(&esp.descricao)
            .bind(&esp.modo)
            .bind(&esp.cron)
            .bind(&esp.fuso)
            .bind(esp.teto_min)
            .bind(&esp.cwd)
            .bind(&esp.comando)
            .bind(&esp.gate_cmd)
            .bind(&esp.prompt)
            .bind(func_id)
            .bind(&esp.area_trabalho)
            .bind(&esp.modelo)
            .bind(&esp.esforco)
            .bind(agora_ms)
            .fetch_optional(pool_destino)
            .await
            .map_err(|e| format!("espelhar rotinas_so '{}': {e}", esp.slug))?;
            ent.rotina_so_id = inserido;
        }
    }

    for ent in &mut lote.agendados {
        if let Some(ag_id) = ent.agendado_id {
            let existe: Option<i64> = sqlx::query_scalar("SELECT id FROM agendados WHERE id = ?1")
                .bind(ag_id)
                .fetch_optional(pool_destino)
                .await
                .unwrap_or(None);
            if existe.is_none() {
                ent.agendado_id = None;
            }
        }
    }

    Ok(())
}

fn normalizar_cwd_contra_area(
    cwd_bruto: &str,
    area_info: Option<(&str, Option<&str>)>,
    origem_tipo: &str,
    origem_chave: &str,
    caminhos_reescrever: &mut Vec<CaminhoParaReescrever>,
    redator: &RedatorSegredos,
) -> String {
    let t = cwd_bruto.trim();
    if t.is_empty() {
        return String::new();
    }
    if !t.starts_with('/') {
        let limpo = t.trim_start_matches("./").trim_end_matches('/');
        if validar_cwd_rel(limpo).is_ok() {
            return limpo.to_owned();
        }
    } else if let Some((raiz_rel, abs_opt)) = area_info {
        let t_sem_barra = t.trim_end_matches('/');
        if let Some(raiz) = abs_opt
            .map(|r| r.trim_end_matches('/'))
            .filter(|r| !r.is_empty())
        {
            if t_sem_barra == raiz {
                return String::new();
            }
            if let Some(sub) = t_sem_barra.strip_prefix(&format!("{raiz}/"))
                && validar_cwd_rel(sub).is_ok()
            {
                return sub.to_owned();
            }
        }
        let rel_limpa = raiz_rel.trim_matches('/');
        if !rel_limpa.is_empty() {
            let sufixo_exato = format!("/{rel_limpa}");
            if t_sem_barra.ends_with(&sufixo_exato) {
                return String::new();
            }
            let marcador = format!("/{rel_limpa}/");
            if let Some((_, sub)) = t_sem_barra.rsplit_once(&marcador)
                && validar_cwd_rel(sub).is_ok()
            {
                return sub.to_owned();
            }
        }
    }

    caminhos_reescrever.push(CaminhoParaReescrever {
        origem_tipo: origem_tipo.to_owned(),
        origem_chave: origem_chave.to_owned(),
        campo: "cwd".to_owned(),
        valor_original: redator.redigir(t).texto,
        motivo: "Caminho absoluto fora da raiz da área; importado com cwd_rel vazio para revisão."
            .to_owned(),
    });
    String::new()
}

fn sinalizar_caminhos_comando(
    origem_tipo: &str,
    origem_chave: &str,
    campo: &str,
    comando: &str,
    caminhos_reescrever: &mut Vec<CaminhoParaReescrever>,
    redator: &RedatorSegredos,
) {
    let c = comando.trim();
    if c.is_empty() {
        return;
    }
    for prefixo in ["/opt/", "/var/lib/"] {
        if c.contains(prefixo) {
            caminhos_reescrever.push(CaminhoParaReescrever {
                origem_tipo: origem_tipo.to_owned(),
                origem_chave: origem_chave.to_owned(),
                campo: campo.to_owned(),
                valor_original: redator.redigir(c).texto,
                motivo: format!(
                    "Comando referencia caminho absoluto '{prefixo}...'; revisar antes de promover ao motor novo."
                ),
            });
            break;
        }
    }
}

fn normalizar_cron(bruto: &str) -> String {
    bruto.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalizar_slug(bruto: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(bruto.len().min(64));
    let mut ultimo_hifen = false;
    for c in bruto.trim().chars() {
        let lc = c.to_ascii_lowercase();
        if lc.is_ascii_lowercase() || lc.is_ascii_digit() || matches!(lc, '-' | '_' | '.') {
            if lc == '.' && out.ends_with('.') {
                continue;
            }
            out.push(lc);
            ultimo_hifen = lc == '-';
        } else if !ultimo_hifen && !out.is_empty() {
            out.push('-');
            ultimo_hifen = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    let limpo = out
        .trim_matches(|c| matches!(c, '-' | '.' | '_'))
        .to_owned();
    if validar_slug_agenda(&limpo).is_ok() {
        limpo
    } else {
        fallback.to_owned()
    }
}

fn sanitizar_nome(bruto: &str, fallback: &str) -> String {
    let sem_ctrl = remover_controles_e_ansi(bruto);
    let compactado = sem_ctrl.split_whitespace().collect::<Vec<_>>().join(" ");
    let base = if compactado.is_empty() {
        fallback
    } else {
        compactado.as_str()
    };
    let (trunc, _) = truncar_utf8_chars(base, MAX_NOME_AGENDA_CHARS);
    trunc.trim().to_owned()
}

fn sanitizar_descricao(bruto: &str) -> String {
    let sem_ctrl = remover_controles_e_ansi(bruto);
    let limpo = sem_ctrl.trim();
    if limpo.is_empty() {
        return String::new();
    }
    let (trunc, _) = truncar_utf8_chars(limpo, MAX_DESCRICAO_IMPORT_CHARS);
    trunc.to_owned()
}

/// Utilitário para testes: extrai resumo JSON de um relatório.
pub fn relatorio_como_valor(rel: &RelatorioCliImportar) -> Result<Value, String> {
    serde_json::to_value(rel).map_err(|e| e.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod testes {
    use super::*;

    #[test]
    fn bf09_conversao_recorrente_preserva_ancora_rejeita_aproximacao_e_trata_extras() {
        let agora = 1_700_000_000i64;
        // 1. Não aproxima intervalo < 60 que não divide 60 (ex.: 7 min)
        assert!(converter_quando_agendado(agora + 300, 7, "", "", "{}", agora).is_err());

        // 2. Divisor exato de 60 (ex.: 15 min) com fase diferente de :00 preserva fase
        let (q_15, _) =
            converter_quando_agendado((agora + 300) * 1000, 15, "", "", "{}", agora).unwrap();
        assert!(matches!(q_15, QuandoAgenda::Cron { .. }));

        // 3. Não trunca acima do teto em silêncio
        assert!(
            converter_quando_agendado(
                agora + 300,
                i64::from(INTERVALO_MAX_AGENDADO) + 1,
                "",
                "",
                "{}",
                agora
            )
            .is_err()
        );
        assert!(converter_quando_agendado(agora + 300, i64::MAX, "", "", "{}", agora).is_err());

        // 4. Preserva âncora futura e fase passada de IntervaloMin
        let futuro = agora + 7_200;
        let (q_int, anc_fut) = converter_quando_agendado(futuro, 120, "", "", "{}", agora).unwrap();
        assert_eq!(q_int, QuandoAgenda::IntervaloMin { minutos: 120 });
        assert_eq!(anc_fut, Some(futuro));

        let passado = agora - 3_000;
        let (_, anc_pas) = converter_quando_agendado(passado, 120, "", "", "{}", agora).unwrap();
        assert_eq!(anc_pas, Some(passado + 7_200));

        // 5. evento_filtro não vazio é recusado explicitamente
        assert!(
            converter_quando_agendado(0, 0, "entrega.no_ar", "", r#"{"no_id":"n1"}"#, agora)
                .is_err()
        );
        assert!(converter_quando_agendado(0, 0, "entrega.no_ar", "", "{}", agora).is_ok());

        // 6. dias_semana em diário converte para cron; em intervalo não representável recusa
        let (q_dias, _) =
            converter_quando_agendado(agora + 3600, 1440, "", "12345", "{}", agora).unwrap();
        assert!(
            matches!(q_dias, QuandoAgenda::Cron { ref expressao } if expressao.ends_with("1,2,3,4,5"))
        );
        assert!(converter_quando_agendado(agora + 3600, 90, "", "12345", "{}", agora).is_err());
    }
}
