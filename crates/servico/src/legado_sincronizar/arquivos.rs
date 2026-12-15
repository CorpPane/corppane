//! Arquivos do Orquestrador antigo (fatia 2: `anexos/`, `ponte-arquivos/`, `drive/`, `wiki/`,
//! `chrome/`) e transcrições das conversas (fatia 3), copiados para a pasta de dados do núcleo e
//! registrados em `legado_anexos` (migração 107).
//!
//! - **Destino:** o mesmo caminho relativo dentro da pasta de dados do núcleo (é onde o drive, a
//!   wiki e os anexos do CorpPane já procuram), menos `drive/versoes/<id>/`, que segue o id novo
//!   de `drive_arquivos`. Transcrição vai para `legado/transcricoes/<conversa nova>/<caminho na
//!   origem>`: a conversa sai do componente do caminho que é a sessão dela (`<sessao>.jsonl` do
//!   Claude, `brain/<sessao>/…` do Antigravity, `sessions/…/<sessao>/…` do DeepSeek).
//! - **Fusão de três vias por arquivo** (base = `legado_anexos.sha256`): o antigo não mudou
//!   (mesmo tamanho e mtime da origem), nada; o antigo mudou e o CorpPane não, recopia; os dois
//!   mudaram, fica o do CorpPane (`conflitos`). Arquivo que já estava lá sem registro (cópia do
//!   10/12) é adotado se igual; se diferente, fica o do CorpPane. Arquivo registrado que sumiu do
//!   CorpPane não volta (`apagado_no_corppane`).
//! - **Segurança:** a origem só é lida; link simbólico (na origem ou no destino) não se segue;
//!   a cópia vai para um temporário `0640` na pasta de destino e entra por `rename`.
//! - `--ensaiar`: nada é copiado nem registrado; o relatório diz quantos bytes iriam.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::sqlite::SqliteConnection;

/// Subpastas da pasta de dados do antigo que vêm (e o tipo em `legado_anexos`).
const SUBPASTAS: &[&str] = &["anexos", "ponte-arquivos", "drive", "wiki", "chrome"];
/// Pastas que são cache ou temporário (não se copiam).
const PASTAS_IGNORADAS: &[&str] = &[".cache-mp3", ".tmp"];
/// Extensões de arquivo de transcrição.
const EXT_TRANSCRICAO: &[&str] = &[".jsonl", ".jsonl.zst", ".jsonl.zstd", ".json"];
const MAX_PROFUNDIDADE: usize = 32;
const MAX_EXEMPLOS: usize = 50;

/// Pasta das transcrições dentro da pasta de dados do núcleo.
pub(super) const PASTA_TRANSCRICOES: &str = "legado/transcricoes";

/// Nome de sessão que pode virar componente de caminho e casar com pasta ou arquivo.
pub(super) fn sessao_valida(s: &str) -> bool {
    (3..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// O que a rodada passa para o planejamento (roda em `spawn_blocking`).
pub(super) struct Entrada {
    pub midia: Option<PathBuf>,
    pub transcricoes: Option<PathBuf>,
    pub pasta_dados: PathBuf,
    /// `drive_arquivos`: id antigo → id novo.
    pub ids_drive: HashMap<i64, i64>,
    /// Sessão → (id antigo, id novo) da conversa.
    pub sessoes: HashMap<String, (i64, i64)>,
    pub gravados: HashMap<String, Gravado>,
    pub ensaiar: bool,
    pub agora_ms: i64,
}

/// Linha já gravada em `legado_anexos`.
pub(super) struct Gravado {
    origem_tamanho: i64,
    origem_mtime_ms: i64,
    sha256: String,
}

pub(super) async fn ler_gravados(
    conn: &mut SqliteConnection,
) -> Result<HashMap<String, Gravado>, String> {
    let linhas: Vec<(String, i64, i64, String)> = sqlx::query_as(
        "SELECT caminho, origem_tamanho, origem_mtime_ms, sha256 FROM legado_anexos",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| format!("ler legado_anexos: {e}"))?;
    Ok(linhas
        .into_iter()
        .map(|(c, t, m, s)| {
            (
                c,
                Gravado {
                    origem_tamanho: t,
                    origem_mtime_ms: m,
                    sha256: s,
                },
            )
        })
        .collect())
}

/// Uma linha de `legado_anexos` a gravar (nova ou atualizada).
pub(super) struct Registro {
    caminho: String,
    tipo: &'static str,
    origem: String,
    conversa_id: Option<i64>,
    sessao: String,
    tamanho: i64,
    origem_tamanho: i64,
    origem_mtime_ms: i64,
    sha256: String,
    como: &'static str,
    nova: bool,
    agora_ms: i64,
}

pub(super) async fn gravar_registro(
    conn: &mut SqliteConnection,
    r: &Registro,
) -> Result<(), String> {
    let q = if r.nova {
        sqlx::query(
            "INSERT INTO legado_anexos (caminho, tipo, origem, conversa_id, sessao, tamanho, \
             origem_tamanho, origem_mtime_ms, sha256, como, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
        )
        .bind(&r.caminho)
        .bind(r.tipo)
        .bind(&r.origem)
        .bind(r.conversa_id)
        .bind(&r.sessao)
        .bind(r.tamanho)
        .bind(r.origem_tamanho)
        .bind(r.origem_mtime_ms)
        .bind(&r.sha256)
        .bind(r.como)
        .bind(r.agora_ms)
    } else {
        sqlx::query(
            "UPDATE legado_anexos SET tamanho = ?2, origem_tamanho = ?3, origem_mtime_ms = ?4, \
             sha256 = ?5, atualizado_em = ?6 WHERE caminho = ?1",
        )
        .bind(&r.caminho)
        .bind(r.tamanho)
        .bind(r.origem_tamanho)
        .bind(r.origem_mtime_ms)
        .bind(&r.sha256)
        .bind(r.agora_ms)
    };
    q.execute(&mut *conn)
        .await
        .map_err(|e| format!("gravar legado_anexos {}: {e}", r.caminho))?;
    Ok(())
}

#[derive(Default)]
struct RelArq {
    antigo: u64,
    importada: u64,
    adotada: u64,
    atualizada: u64,
    sem_mudanca: u64,
    pulada: u64,
    motivos: BTreeMap<String, u64>,
    conflitos: u64,
    exemplos_conflito: Vec<String>,
    bytes_copiados: u64,
    bytes_a_copiar: u64,
}

impl RelArq {
    fn pular(&mut self, motivo: &str) {
        self.pulada += 1;
        *self.motivos.entry(motivo.to_owned()).or_default() += 1;
    }

    fn conflito(&mut self, caminho: &str) {
        self.conflitos += 1;
        if self.exemplos_conflito.len() < MAX_EXEMPLOS {
            self.exemplos_conflito.push(caminho.to_owned());
        }
    }

    fn confere(&self) -> bool {
        self.importada + self.adotada + self.atualizada + self.sem_mudanca + self.pulada
            == self.antigo
    }
}

/// O que a cópia fez (ou faria, no ensaio).
pub(super) struct Plano {
    pub registros: Vec<Registro>,
    rels: BTreeMap<&'static str, RelArq>,
    /// `drive_arquivos` (antigo, novo) cujos ids nomearam pastas de versão.
    pub ids_drive_usados: Vec<(i64, i64)>,
    /// Conversas (antiga, nova) que nomearam pastas de transcrição.
    pub conversas_usadas: Vec<(i64, i64)>,
    links_ignorados: u64,
    transcricoes_outra_extensao: u64,
}

impl Plano {
    pub fn confere(&self) -> bool {
        self.rels.values().all(RelArq::confere)
    }

    pub fn relatorio(&self) -> Value {
        let tipos: serde_json::Map<String, Value> = self
            .rels
            .iter()
            .map(|(t, r)| {
                (
                    (*t).to_owned(),
                    json!({
                        "antigo": r.antigo,
                        "importada": r.importada,
                        "adotada": r.adotada,
                        "atualizada": r.atualizada,
                        "sem_mudanca": r.sem_mudanca,
                        "pulada": r.pulada,
                        "confere": r.confere(),
                        "motivos": r.motivos,
                        "conflitos": r.conflitos,
                        "exemplos_conflito": r.exemplos_conflito,
                        "bytes_copiados": r.bytes_copiados,
                        "bytes_a_copiar": r.bytes_a_copiar,
                    }),
                )
            })
            .collect();
        json!({
            "incluidos": true,
            "registros": self.registros.len(),
            "links_ignorados": self.links_ignorados,
            "transcricoes_outra_extensao": self.transcricoes_outra_extensao,
            "tipos": tipos,
        })
    }
}

fn mtime_ms(m: &fs::Metadata) -> i64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn texto_rel(p: &Path) -> Option<String> {
    let mut partes = Vec::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => partes.push(s.to_str()?.to_owned()),
            _ => return None,
        }
    }
    if partes.is_empty() {
        None
    } else {
        Some(partes.join("/"))
    }
}

/// Arquivos regulares abaixo de `raiz` (caminho relativo e metadados), sem seguir link.
fn listar(raiz: &Path, saida: &mut Vec<(PathBuf, fs::Metadata)>, links: &mut u64) {
    fn andar(
        raiz: &Path,
        rel: &Path,
        prof: usize,
        saida: &mut Vec<(PathBuf, fs::Metadata)>,
        links: &mut u64,
    ) {
        if prof > MAX_PROFUNDIDADE {
            return;
        }
        let Ok(ents) = fs::read_dir(raiz.join(rel)) else {
            return;
        };
        let mut ents: Vec<_> = ents.flatten().collect();
        ents.sort_by_key(|e| e.file_name());
        for ent in ents {
            let nome = ent.file_name();
            let Some(n) = nome.to_str() else { continue };
            let Ok(meta) = fs::symlink_metadata(ent.path()) else {
                continue;
            };
            let filho = rel.join(n);
            if meta.file_type().is_symlink() {
                *links += 1;
            } else if meta.is_dir() {
                if !PASTAS_IGNORADAS.contains(&n) {
                    andar(raiz, &filho, prof + 1, saida, links);
                }
            } else if meta.is_file()
                && !n.starts_with(".parcial")
                && !n.starts_with(".legado-tmp")
                && !n.starts_with("tmp-")
            {
                saida.push((filho, meta));
            }
        }
    }
    andar(raiz, Path::new(""), 0, saida, links);
}

fn sha256_de(p: &Path) -> std::io::Result<String> {
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Copia para um temporário na pasta de destino e troca por `rename`. Devolve (sha256, bytes).
fn copiar(
    origem: &Path,
    destino: &Path,
    mtime: Option<SystemTime>,
) -> Result<(String, u64), String> {
    let pai = destino
        .parent()
        .ok_or_else(|| format!("destino sem pasta: {}", destino.display()))?;
    let mut db = fs::DirBuilder::new();
    db.recursive(true);
    #[cfg(unix)]
    db.mode(0o750);
    db.create(pai)
        .map_err(|e| format!("criar {}: {e}", pai.display()))?;
    let mut sufixo = [0u8; 8];
    getrandom::fill(&mut sufixo).map_err(|e| format!("aleatório: {e}"))?;
    let tmp = pai.join(format!(".legado-tmp-{}", hex(&sufixo)));
    let r = (|| -> std::io::Result<(String, u64)> {
        let mut ent = fs::File::open(origem)?;
        let mut oo = fs::OpenOptions::new();
        oo.write(true).create_new(true);
        #[cfg(unix)]
        oo.mode(0o640);
        let mut sai = oo.open(&tmp)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        let mut total = 0u64;
        loop {
            let n = ent.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            sai.write_all(&buf[..n])?;
            total += n as u64;
        }
        sai.sync_all()?;
        if let Some(t) = mtime {
            sai.set_modified(t)?;
        }
        drop(sai);
        fs::rename(&tmp, destino)?;
        Ok((hex(&h.finalize()), total))
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r.map_err(|e| format!("copiar {} → {}: {e}", origem.display(), destino.display()))
}

/// Um arquivo da origem com o seu destino.
struct Item {
    tipo: &'static str,
    origem_abs: PathBuf,
    origem_rel: String,
    destino_rel: String,
    conversa_id: Option<i64>,
    sessao: String,
    meta: fs::Metadata,
}

/// Decide e (fora do ensaio) copia. Roda fora da transação, em `spawn_blocking`.
pub(super) fn planejar_e_copiar(ent: Entrada) -> Result<Plano, String> {
    let mut plano = Plano {
        registros: Vec::new(),
        rels: BTreeMap::new(),
        ids_drive_usados: Vec::new(),
        conversas_usadas: Vec::new(),
        links_ignorados: 0,
        transcricoes_outra_extensao: 0,
    };
    let mut itens: Vec<Item> = Vec::new();
    let mut drive_usados: BTreeMap<i64, i64> = BTreeMap::new();
    let mut conv_usadas: BTreeMap<i64, i64> = BTreeMap::new();

    if let Some(midia) = &ent.midia {
        for sub in SUBPASTAS {
            let raiz = midia.join(sub);
            let mut lista = Vec::new();
            listar(&raiz, &mut lista, &mut plano.links_ignorados);
            for (rel, meta) in lista {
                let Some(rel_txt) = texto_rel(&rel) else {
                    continue;
                };
                let origem_rel = format!("{sub}/{rel_txt}");
                let rel_ref = plano.rels.entry(*sub).or_default();
                // drive/versoes/<id>/… segue o id novo do arquivo.
                let mut destino_rel = origem_rel.clone();
                if *sub == "drive"
                    && let Some(resto) = rel_txt.strip_prefix("versoes/")
                {
                    let (id_txt, cauda) = resto.split_once('/').unwrap_or((resto, ""));
                    let Some(velho) = id_txt.parse::<i64>().ok() else {
                        rel_ref.antigo += 1;
                        rel_ref.pular("versao_sem_id");
                        continue;
                    };
                    let Some(novo) = ent.ids_drive.get(&velho).copied() else {
                        rel_ref.antigo += 1;
                        rel_ref.pular("drive_arquivo_fora_do_mapa");
                        continue;
                    };
                    drive_usados.insert(velho, novo);
                    destino_rel = format!("drive/versoes/{novo}/{cauda}");
                }
                itens.push(Item {
                    tipo: sub,
                    origem_abs: raiz.join(&rel),
                    origem_rel,
                    destino_rel,
                    conversa_id: None,
                    sessao: String::new(),
                    meta,
                });
            }
        }
    }

    if let Some(raiz) = &ent.transcricoes {
        let mut lista = Vec::new();
        listar(raiz, &mut lista, &mut plano.links_ignorados);
        for (rel, meta) in lista {
            let Some(rel_txt) = texto_rel(&rel) else {
                continue;
            };
            if !EXT_TRANSCRICAO.iter().any(|x| rel_txt.ends_with(x)) {
                plano.transcricoes_outra_extensao += 1;
                continue;
            }
            let r = plano.rels.entry("transcricao").or_default();
            // A sessão: a pasta, ou o nome do arquivo sem a extensão.
            let achada = rel_txt.split('/').find_map(|c| {
                let base = EXT_TRANSCRICAO
                    .iter()
                    .find_map(|x| c.strip_suffix(x))
                    .unwrap_or(c);
                ent.sessoes.get(base).map(|ids| (base.to_owned(), *ids))
            });
            let Some((sessao, (velho, novo))) = achada else {
                r.antigo += 1;
                r.pular("sem_conversa_no_antigo");
                continue;
            };
            conv_usadas.insert(velho, novo);
            itens.push(Item {
                tipo: "transcricao",
                origem_abs: raiz.join(&rel),
                origem_rel: rel_txt.clone(),
                destino_rel: format!("{PASTA_TRANSCRICOES}/{novo}/{rel_txt}"),
                conversa_id: Some(novo),
                sessao,
                meta,
            });
        }
    }

    for it in itens {
        decidir(&ent, &mut plano, it)?;
    }
    plano.ids_drive_usados = drive_usados.into_iter().collect();
    plano.conversas_usadas = conv_usadas.into_iter().collect();
    Ok(plano)
}

fn decidir(ent: &Entrada, plano: &mut Plano, it: Item) -> Result<(), String> {
    let rel = plano.rels.entry(it.tipo).or_default();
    rel.antigo += 1;
    let tam = i64::try_from(it.meta.len()).unwrap_or(i64::MAX);
    let mt = mtime_ms(&it.meta);
    let destino = ent.pasta_dados.join(&it.destino_rel);
    let meta_dest = fs::symlink_metadata(&destino).ok();
    if meta_dest
        .as_ref()
        .is_some_and(|m| m.file_type().is_symlink() || !m.is_file())
    {
        rel.pular("destino_nao_e_arquivo");
        return Ok(());
    }
    // Arquivo que o serviço não consegue ler na cópia do antigo: fica de fora, contado.
    if fs::File::open(&it.origem_abs).is_err() {
        rel.pular("ilegivel_na_origem");
        return Ok(());
    }
    let registro = |sha: String, tamanho: i64, como: &'static str, nova: bool| Registro {
        caminho: it.destino_rel.clone(),
        tipo: it.tipo,
        origem: it.origem_rel.clone(),
        conversa_id: it.conversa_id,
        sessao: it.sessao.clone(),
        tamanho,
        origem_tamanho: tam,
        origem_mtime_ms: mt,
        sha256: sha,
        como,
        nova,
        agora_ms: ent.agora_ms,
    };
    let sha = |p: &Path| sha256_de(p).map_err(|e| format!("ler {}: {e}", p.display()));
    let mtime = it.meta.modified().ok();

    match ent.gravados.get(&it.destino_rel) {
        Some(g) if g.origem_tamanho == tam && g.origem_mtime_ms == mt => {
            rel.sem_mudanca += 1;
        }
        Some(g) => {
            let sha_origem = sha(&it.origem_abs)?;
            if sha_origem == g.sha256 {
                // Só o mtime da origem andou: a base anda, o arquivo fica.
                rel.sem_mudanca += 1;
                if !ent.ensaiar {
                    let t = meta_dest.as_ref().map_or(0, |m| m.len() as i64);
                    plano.registros.push(registro(sha_origem, t, "", false));
                }
                return Ok(());
            }
            let Some(md) = meta_dest else {
                rel.pular("apagado_no_corppane");
                return Ok(());
            };
            let sha_dest = sha(&destino)?;
            if sha_dest == g.sha256 {
                // O antigo mudou e o CorpPane não: recopia.
                rel.atualizada += 1;
                if ent.ensaiar {
                    rel.bytes_a_copiar += it.meta.len();
                } else {
                    let (s, n) = copiar(&it.origem_abs, &destino, mtime)?;
                    rel.bytes_copiados += n;
                    plano.registros.push(registro(s, n as i64, "", false));
                }
            } else {
                // Os dois mudaram (ou o CorpPane já tem o mesmo): fica o do CorpPane.
                if sha_dest != sha_origem {
                    rel.conflito(&it.destino_rel);
                }
                rel.sem_mudanca += 1;
                if !ent.ensaiar {
                    plano
                        .registros
                        .push(registro(sha_origem, md.len() as i64, "", false));
                }
            }
        }
        None => match meta_dest {
            Some(md) => {
                // Já está lá (cópia do 10/12, ou do CorpPane): adota; se diferente, fica o dele.
                let sha_origem = sha(&it.origem_abs)?;
                let sha_dest = sha(&destino)?;
                if sha_dest != sha_origem {
                    rel.conflito(&it.destino_rel);
                }
                rel.adotada += 1;
                if !ent.ensaiar {
                    plano
                        .registros
                        .push(registro(sha_origem, md.len() as i64, "adotada", true));
                }
            }
            None => {
                rel.importada += 1;
                if ent.ensaiar {
                    rel.bytes_a_copiar += it.meta.len();
                } else {
                    let (s, n) = copiar(&it.origem_abs, &destino, mtime)?;
                    rel.bytes_copiados += n;
                    plano
                        .registros
                        .push(registro(s, n as i64, "importada", true));
                }
            }
        },
    }
    Ok(())
}
