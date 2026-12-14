//! `app_unidade_gerir` das unidades de plugin de nível 3 (`orq-app@pl…`, F4 da frente de
//! plugins,; desenho em `docs/apps-nivel3-desenho.md`).
//!
//! **Duas travas.** O executor só é localizado ([`crate::registro::localizar_com`]) quando:
//!
//! 1. [`crate::servidor::ESTADO_SOBERANO_PERSISTIDO`] é `true` (a C1 entrou: idempotência e
//!    estado soberano antes da primeira escrita; hoje é `false`), **e**
//! 2. `[apps_n3] ligado = true` no `ajudante.toml` (padrão `false`).
//!
//! Fora disso, a unidade `pl…` nem entra em `apps_autorizados_pasta` (o pedido é recusado com
//! `ajudante.app_nao_autorizado`) ou, se entrar, responde `nao_implementada`. Nada executa.
//!
//! **O que confia em quê.** O fio não muda (`AppUnidadeGerir { app_slug: <unidade>, .. }`). O
//! resto vem de um leiaute fixo na pasta de plugins do `servico`, lido como **não confiável**:
//!
//! - `<raiz_plugins>/n3/<unidade>/pedido.json`: aberto sem seguir link, `<= 4 KiB`, conferido por
//!   [`conferir_pedido_n3`] (runtime da lista, entrada relativa, recursos podados pelos tetos
//!   deste `ajudante.toml` e pelos do próprio pedido de fio; o `uid` tem de ser o da unidade);
//! - `<raiz_plugins>/inst/<uid>/<resumo>/`: o pacote instalado. O ajudante recalcula o resumo
//!   (mesma fórmula do núcleo: SHA-256 das linhas `caminho\0sha256\n` em ordem), sem seguir link,
//!   com tetos de arquivos e bytes, e só então copia para `<raiz_codigo>/<unidade>/<resumo>/`
//!   (do root, `0755`/`0644`), que a unidade monta somente leitura.
//!
//! **Canal (A1).** Antes de escrever unidade, o executor confere que
//! `<pasta_run>/<unidade>` é pasta de verdade (não link) do `uid_servico_autorizado`, sem nada
//! para grupo e outros (`0700`), com a subpasta `canal` também pasta de verdade do `servico`. O
//! `app.sock` é criado pelo PID 1 nessa pasta (unidade `.socket`, dono o `servico`, `0600`); o app
//! só recebe o descritor.
//!
//! **systemd** só pelo trait [`GerirUnidade`]: a implementação real roda `systemctl` com verbo
//! de lista fechada e nome de unidade montado aqui (nunca texto do pedido), sem shell, ambiente
//! limpo e prazo; os testes usam um dublê.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nucleo_ajudante_fio::fio::{AppN3Gerido, DadosOperacao};
use nucleo_ajudante_fio::protocolo::{AcaoAjudante, ModoAppUnidade};
use nucleo_ajudante_fio::unidade_plugin_n3::{
    MAX_PEDIDO_N3_BYTES, NOME_PEDIDO_N3, PASTA_CANAL_N3, TETO_CPU_N3_PCT, TETO_MEMORIA_N3_MB,
    TETO_TAREFAS_N3, TetosN3, UnidadeN3Conferida, caminho_absoluto_seguro, conferir_pedido_n3,
    eh_unidade_n3, gerar_unidades_parada_n3, nome_soquete_n3, renderizar_unidades_n3,
};
use rustix::fs::{Mode, OFlags};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::comando::PATH_FIXO;
use crate::registro::{Ambiente, Falha};

/// Tetos da cópia do pacote (os mesmos da inspeção do núcleo).
const MAX_ARQUIVOS_PACOTE: usize = 200;
const MAX_BYTES_PACOTE: u64 = 10 * 1024 * 1024;
const MAX_PROFUNDIDADE: usize = 8;
/// Prazo de cada `systemctl`.
const PRAZO_SYSTEMCTL: Duration = Duration::from_secs(20);
/// Teto de unidades listadas no contexto de validação.
const MAX_UNIDADES_LISTADAS: usize = 256;

/// `[apps_n3]` do `ajudante.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigAppsN3 {
    /// Segunda trava (a primeira é a C1). Padrão `false`.
    pub ligado: bool,
    /// Pasta de plugins do `servico` (`<pasta_dados>/plugins`).
    pub raiz_plugins: PathBuf,
    /// Onde o `servico` cria a pasta de canal de cada unidade e os marcadores de parada.
    pub pasta_run: PathBuf,
    /// Onde o código conferido fica (do root).
    pub raiz_codigo: PathBuf,
    /// Onde as unidades são escritas.
    pub pasta_unidades: PathBuf,
    pub binario_node: PathBuf,
    pub binario_systemctl: PathBuf,
    pub teto_memoria_mb: u32,
    pub teto_cpu_pct: u16,
    pub teto_tarefas: u32,
}

impl Default for ConfigAppsN3 {
    fn default() -> Self {
        Self {
            ligado: false,
            raiz_plugins: PathBuf::from("/var/lib/orquestrador/plugins"),
            pasta_run: PathBuf::from("/run/orquestrador/apps-n3"),
            raiz_codigo: PathBuf::from(nucleo_ajudante_fio::unidade_plugin_n3::RAIZ_CODIGO_N3),
            pasta_unidades: PathBuf::from("/etc/systemd/system"),
            binario_node: PathBuf::from("/usr/bin/node"),
            binario_systemctl: PathBuf::from("/usr/bin/systemctl"),
            teto_memoria_mb: TETO_MEMORIA_N3_MB,
            teto_cpu_pct: TETO_CPU_N3_PCT,
            teto_tarefas: TETO_TAREFAS_N3,
        }
    }
}

impl ConfigAppsN3 {
    pub fn tetos(&self) -> TetosN3 {
        TetosN3 {
            memoria_mb: self.teto_memoria_mb,
            cpu_pct: self.teto_cpu_pct,
            tarefas: self.teto_tarefas,
        }
    }
}

/// Caminhos absolutos seguros (sem `..`, espaço, `%`, `:`) e tetos entre `1` e o fixo.
pub fn config_bem_formada(c: &ConfigAppsN3) -> bool {
    let caminhos = [
        &c.raiz_plugins,
        &c.pasta_run,
        &c.raiz_codigo,
        &c.pasta_unidades,
        &c.binario_node,
        &c.binario_systemctl,
    ];
    caminhos
        .iter()
        .all(|p| p.to_str().is_some_and(caminho_absoluto_seguro))
        && (1..=TETO_MEMORIA_N3_MB).contains(&c.teto_memoria_mb)
        && (1..=TETO_CPU_N3_PCT).contains(&c.teto_cpu_pct)
        && (1..=TETO_TAREFAS_N3).contains(&c.teto_tarefas)
}

/// O que o executor pede ao systemd (lista fechada).
pub trait GerirUnidade {
    /// `daemon-reload`.
    fn recarregar(&self) -> Result<(), Falha>;
    /// `enable --now` de uma unidade `.path` (marcador de parada).
    fn habilitar_agora(&self, unidade: &str) -> Result<(), Falha>;
    /// `restart` da unidade do app.
    fn reiniciar(&self, unidade: &str) -> Result<(), Falha>;
    /// `stop` da unidade do app.
    fn parar(&self, unidade: &str) -> Result<(), Falha>;
    /// `disable --now` de uma unidade `.path`.
    fn desabilitar_agora(&self, unidade: &str) -> Result<(), Falha>;
}

/// `systemctl` de verdade: verbo fixo, nome de unidade montado aqui e conferido, sem shell.
pub struct SystemctlReal<'a> {
    pub binario: &'a Path,
}

impl SystemctlReal<'_> {
    fn rodar(&self, args: &[&str]) -> Result<(), Falha> {
        let mut filho = Command::new(self.binario)
            .args(args)
            .env_clear()
            .env("PATH", PATH_FIXO)
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Falha::N3Systemd)?;
        let t0 = Instant::now();
        loop {
            match filho.try_wait() {
                Ok(Some(st)) if st.success() => return Ok(()),
                Ok(Some(_)) => return Err(Falha::N3Systemd),
                Ok(None) if t0.elapsed() < PRAZO_SYSTEMCTL => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => {
                    let _ = filho.kill();
                    let _ = filho.wait();
                    return Err(Falha::N3Systemd);
                }
            }
        }
    }
}

/// Só nomes montados por este módulo chegam ao `systemctl`: `orq-app@<u>.{service,socket}` e
/// `orq-app-parar@<u>.{path,service}`.
fn nome_unidade_ok(nome: &str) -> bool {
    if let Some(b) = nome.strip_prefix("orq-app@") {
        return b
            .strip_suffix(".service")
            .or_else(|| b.strip_suffix(".socket"))
            .is_some_and(eh_unidade_n3);
    }
    nome.strip_prefix("orq-app-parar@")
        .and_then(|b| {
            b.strip_suffix(".service")
                .or_else(|| b.strip_suffix(".path"))
        })
        .is_some_and(eh_unidade_n3)
}

/// `<pasta_run>/<unidade>` e `<pasta_run>/<unidade>/canal`: pastas de verdade (sem seguir link)
/// do `uid_servico`; a da unidade sem nada para grupo e outros. É onde o PID 1 cria o `app.sock`
/// (A1).
pub fn conferir_pasta_canal(
    pasta_run: &Path,
    unidade: &str,
    uid_servico: u32,
) -> Result<(), Falha> {
    let raiz = std::fs::symlink_metadata(pasta_run).map_err(|_| Falha::N3Canal)?;
    if !raiz.file_type().is_dir() {
        return Err(Falha::N3Canal);
    }
    let pasta = pasta_run.join(unidade);
    let m = std::fs::symlink_metadata(&pasta).map_err(|_| Falha::N3Canal)?;
    if !m.file_type().is_dir() || m.uid() != uid_servico || m.mode() & 0o077 != 0 {
        return Err(Falha::N3Canal);
    }
    let canal =
        std::fs::symlink_metadata(pasta.join(PASTA_CANAL_N3)).map_err(|_| Falha::N3Canal)?;
    if !canal.file_type().is_dir() || canal.uid() != uid_servico || canal.mode() & 0o022 != 0 {
        return Err(Falha::N3Canal);
    }
    Ok(())
}

impl GerirUnidade for SystemctlReal<'_> {
    fn recarregar(&self) -> Result<(), Falha> {
        self.rodar(&["daemon-reload"])
    }
    fn habilitar_agora(&self, unidade: &str) -> Result<(), Falha> {
        if !nome_unidade_ok(unidade) {
            return Err(Falha::Interna);
        }
        self.rodar(&["enable", "--now", unidade])
    }
    fn reiniciar(&self, unidade: &str) -> Result<(), Falha> {
        if !nome_unidade_ok(unidade) {
            return Err(Falha::Interna);
        }
        self.rodar(&["restart", unidade])
    }
    fn parar(&self, unidade: &str) -> Result<(), Falha> {
        if !nome_unidade_ok(unidade) {
            return Err(Falha::Interna);
        }
        self.rodar(&["stop", unidade])
    }
    fn desabilitar_agora(&self, unidade: &str) -> Result<(), Falha> {
        if !nome_unidade_ok(unidade) {
            return Err(Falha::Interna);
        }
        self.rodar(&["disable", "--now", unidade])
    }
}

/// Unidades `pl…` com `pedido.json` na pasta de plugins (entra em `apps_autorizados_pasta` só
/// com `[apps_n3] ligado`).
pub fn unidades_autorizadas(cfg: &ConfigAppsN3) -> Vec<String> {
    if !cfg.ligado {
        return Vec::new();
    }
    let Ok(ler) = std::fs::read_dir(cfg.raiz_plugins.join("n3")) else {
        return Vec::new();
    };
    //  M3: ordena antes de cortar, para o corte não depender da ordem do `read_dir`.
    let mut nomes: Vec<String> = ler
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| eh_unidade_n3(n))
        .collect();
    nomes.sort();
    nomes
        .into_iter()
        .filter(|n| {
            std::fs::symlink_metadata(cfg.raiz_plugins.join("n3").join(n).join(NOME_PEDIDO_N3))
                .is_ok_and(|m| m.file_type().is_file())
        })
        .take(MAX_UNIDADES_LISTADAS)
        .collect()
}

/// Lê arquivo regular sem seguir link, até `teto` bytes.
fn ler_sem_link(caminho: &Path, teto: u64) -> Result<Vec<u8>, Falha> {
    let fd = rustix::fs::open(
        caminho,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|_| Falha::N3PacoteIlegivel)?;
    let f = File::from(fd);
    let meta = f.metadata().map_err(|_| Falha::N3PacoteIlegivel)?;
    if !meta.file_type().is_file() || meta.len() > teto {
        return Err(Falha::N3PacoteIlegivel);
    }
    let mut b = Vec::new();
    f.take(teto + 1)
        .read_to_end(&mut b)
        .map_err(|_| Falha::N3PacoteIlegivel)?;
    if u64::try_from(b.len()).unwrap_or(u64::MAX) > teto {
        return Err(Falha::N3PacoteIlegivel);
    }
    Ok(b)
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Mesma fórmula de `resumo_pacote_plugin` do núcleo.
pub fn resumo_pacote(arquivos: &BTreeMap<String, Vec<u8>>) -> String {
    let mut buf = Vec::new();
    for (c, b) in arquivos {
        buf.extend_from_slice(c.as_bytes());
        buf.push(0);
        buf.extend_from_slice(sha256_hex(b).as_bytes());
        buf.push(b'\n');
    }
    sha256_hex(&buf)
}

/// Lê o pacote instalado inteiro (sem link, sem nada que não seja pasta ou arquivo regular).
fn ler_pacote(raiz: &Path) -> Result<BTreeMap<String, Vec<u8>>, Falha> {
    let meta = std::fs::symlink_metadata(raiz).map_err(|_| Falha::N3PacoteIlegivel)?;
    if !meta.file_type().is_dir() {
        return Err(Falha::N3PacoteIlegivel);
    }
    let mut saida = BTreeMap::new();
    let mut total = 0u64;
    let mut pilha = vec![(PathBuf::new(), 0usize)];
    while let Some((rel, prof)) = pilha.pop() {
        if prof > MAX_PROFUNDIDADE {
            return Err(Falha::N3PacoteIlegivel);
        }
        for ent in std::fs::read_dir(raiz.join(&rel)).map_err(|_| Falha::N3PacoteIlegivel)? {
            let ent = ent.map_err(|_| Falha::N3PacoteIlegivel)?;
            let tipo = ent.file_type().map_err(|_| Falha::N3PacoteIlegivel)?;
            let r = rel.join(ent.file_name());
            if tipo.is_dir() {
                pilha.push((r, prof + 1));
            } else if tipo.is_file() {
                let b = ler_sem_link(&raiz.join(&r), MAX_BYTES_PACOTE)?;
                total = total.saturating_add(u64::try_from(b.len()).unwrap_or(u64::MAX));
                let chave = r.to_str().ok_or(Falha::N3PacoteIlegivel)?.to_owned();
                saida.insert(chave, b);
                if saida.len() > MAX_ARQUIVOS_PACOTE || total > MAX_BYTES_PACOTE {
                    return Err(Falha::N3PacoteIlegivel);
                }
            } else {
                // Link, dispositivo, fifo: o pacote do núcleo nunca tem.
                return Err(Falha::N3PacoteIlegivel);
            }
        }
    }
    Ok(saida)
}

/// Copia o pacote conferido para `<raiz_codigo>/<unidade>/<resumo>` (troca atômica por
/// `rename`) e apaga versões antigas da mesma unidade.
fn instalar_codigo(
    cfg: &ConfigAppsN3,
    c: &UnidadeN3Conferida,
    arquivos: &BTreeMap<String, Vec<u8>>,
) -> Result<(), Falha> {
    let pasta_unidade = cfg.raiz_codigo.join(&c.unidade);
    let destino = pasta_unidade.join(&c.resumo_sha256);
    let mut db = std::fs::DirBuilder::new();
    db.recursive(true).mode(0o755);
    db.create(&pasta_unidade).map_err(|_| Falha::N3Copia)?;
    if !destino.exists() {
        let tmp = pasta_unidade.join(format!(".{}.novo", c.resumo_sha256));
        let _ = std::fs::remove_dir_all(&tmp);
        for (rel, b) in arquivos {
            let alvo = tmp.join(rel);
            if let Some(pai) = alvo.parent() {
                db.create(pai).map_err(|_| Falha::N3Copia)?;
            }
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&alvo)
                .map_err(|_| Falha::N3Copia)?;
            std::io::Write::write_all(&mut f, b).map_err(|_| Falha::N3Copia)?;
        }
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .map_err(|_| Falha::N3Copia)?;
        std::fs::rename(&tmp, &destino).map_err(|_| Falha::N3Copia)?;
    }
    // Versões antigas da unidade saem.
    if let Ok(ler) = std::fs::read_dir(&pasta_unidade) {
        for e in ler.filter_map(Result::ok) {
            if e.file_name() != c.resumo_sha256.as_str() {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    Ok(())
}

fn escrever_unidade(cfg: &ConfigAppsN3, nome: &str, texto: &str) -> Result<(), Falha> {
    let alvo = cfg.pasta_unidades.join(nome);
    let tmp = cfg.pasta_unidades.join(format!(".{nome}.novo"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|_| Falha::N3Unidade)?;
    std::io::Write::write_all(&mut f, texto.as_bytes()).map_err(|_| Falha::N3Unidade)?;
    std::fs::rename(&tmp, &alvo).map_err(|_| Falha::N3Unidade)
}

/// Lê `<raiz_plugins>/n3/<unidade>/pedido.json` sem seguir link e confere com os `tetos`.
fn ler_pedido(
    cfg: &ConfigAppsN3,
    unidade: &str,
    tetos: &TetosN3,
) -> Result<UnidadeN3Conferida, Falha> {
    let pedido = ler_sem_link(
        &cfg.raiz_plugins
            .join("n3")
            .join(unidade)
            .join(NOME_PEDIDO_N3),
        u64::try_from(MAX_PEDIDO_N3_BYTES).unwrap_or(4096),
    )?;
    conferir_pedido_n3(unidade, &pedido, tetos).map_err(|_| Falha::N3PedidoInvalido)
}

/// As unidades que o executor escreveria para `unidade` (mesmo pedido, mesmos tetos do
/// `ajudante.toml`, mesmo gerador), sem tocar em disco nem no systemd. É o que o
/// `nucleo-ajudante-unidades-n3` imprime para o roteiro de VM (B3).
pub fn unidades_para_prova(
    cfg: &crate::config::ConfigAjudante,
    unidade: &str,
) -> Result<Vec<(String, String)>, Falha> {
    let n3 = &cfg.apps_n3;
    if !eh_unidade_n3(unidade) || !config_bem_formada(n3) {
        return Err(Falha::N3PedidoInvalido);
    }
    let c = ler_pedido(n3, unidade, &n3.tetos())?;
    renderizar_unidades_n3(
        &c,
        n3.binario_node.to_str().ok_or(Falha::N3Unidade)?,
        n3.pasta_run.to_str().ok_or(Falha::N3Unidade)?,
        n3.binario_systemctl.to_str().ok_or(Falha::N3Unidade)?,
        cfg.uid_servico_autorizado,
        cfg.gid_servico,
    )
    .map_err(|_| Falha::N3Unidade)
}

/// Executor de `app_unidade_gerir` para unidade `pl…`, com o systemd do `gerir`.
pub fn executar_com(
    acao: &AcaoAjudante,
    amb: &Ambiente,
    gerir: &dyn GerirUnidade,
) -> Result<DadosOperacao, Falha> {
    let AcaoAjudante::AppUnidadeGerir {
        app_slug,
        modo,
        memoria_max_mb,
        cpu_quota_pct,
    } = acao
    else {
        return Err(Falha::Interna);
    };
    let cfg = &amb.cfg.apps_n3;
    if !cfg.ligado || !eh_unidade_n3(app_slug) {
        return Err(Falha::Interna);
    }
    let unidade = app_slug.as_str();
    let nome_app = format!("orq-app@{unidade}.service");
    let nome_sock = nome_soquete_n3(unidade);
    let pasta_run = cfg.pasta_run.to_str().ok_or(Falha::N3Unidade)?;
    let systemctl = cfg.binario_systemctl.to_str().ok_or(Falha::N3Unidade)?;
    let (nome_path, _, nome_parar, _) =
        gerar_unidades_parada_n3(unidade, pasta_run, systemctl).map_err(|_| Falha::N3Unidade)?;
    let mut feito = AppN3Gerido {
        unidade: unidade.to_owned(),
        modo: String::new(),
        resumo_sha256: None,
        memoria_mb: None,
        cpu_pct: None,
        tarefas: None,
    };
    match modo {
        ModoAppUnidade::Publicar | ModoAppUnidade::Reiniciar => {
            let mut tetos = cfg.tetos();
            if let Some(m) = memoria_max_mb {
                tetos.memoria_mb = tetos.memoria_mb.min(*m);
            }
            if let Some(p) = cpu_quota_pct {
                tetos.cpu_pct = tetos.cpu_pct.min(*p);
            }
            let c = ler_pedido(cfg, unidade, &tetos)?;
            let arquivos = ler_pacote(
                &cfg.raiz_plugins
                    .join("inst")
                    .join(&c.uid)
                    .join(&c.resumo_sha256),
            )?;
            if resumo_pacote(&arquivos) != c.resumo_sha256 || !arquivos.contains_key(&c.entrada) {
                return Err(Falha::N3ResumoDivergente);
            }
            conferir_pasta_canal(&cfg.pasta_run, unidade, amb.cfg.uid_servico_autorizado)?;
            instalar_codigo(cfg, &c, &arquivos)?;
            let node = cfg.binario_node.to_str().ok_or(Falha::N3Unidade)?;
            let unidades = renderizar_unidades_n3(
                &c,
                node,
                pasta_run,
                systemctl,
                amb.cfg.uid_servico_autorizado,
                amb.cfg.gid_servico,
            )
            .map_err(|_| Falha::N3Unidade)?;
            for (nome, texto) in &unidades {
                escrever_unidade(cfg, nome, texto)?;
            }
            gerir.recarregar()?;
            gerir.habilitar_agora(&nome_path)?;
            gerir.reiniciar(&nome_app)?;
            let rotulo = if *modo == ModoAppUnidade::Publicar {
                "publicar"
            } else {
                "reiniciar"
            };
            feito.modo = rotulo.to_owned();
            feito.resumo_sha256 = Some(c.resumo_sha256.clone());
            feito.memoria_mb = Some(c.memoria_mb);
            feito.cpu_pct = Some(c.cpu_pct);
            feito.tarefas = Some(c.tarefas);
        }
        ModoAppUnidade::Parar => {
            // O `.socket` primeiro: senão uma conexão no `app.sock` reativaria o app.
            gerir.parar(&nome_sock)?;
            gerir.parar(&nome_app)?;
            feito.modo = "parar".to_owned();
        }
        ModoAppUnidade::Remover => {
            gerir.parar(&nome_sock)?;
            gerir.parar(&nome_app)?;
            gerir.desabilitar_agora(&nome_path)?;
            for nome in [&nome_app, &nome_sock, &nome_path, &nome_parar] {
                let _ = std::fs::remove_file(cfg.pasta_unidades.join(nome));
            }
            let _ = std::fs::remove_dir_all(cfg.raiz_codigo.join(unidade));
            gerir.recarregar()?;
            feito.modo = "remover".to_owned();
        }
    }
    Ok(DadosOperacao::AppN3(feito))
}

/// Executor ligado no registro (systemd de verdade).
pub fn executar(acao: &AcaoAjudante, amb: &Ambiente) -> Result<DadosOperacao, Falha> {
    let real = SystemctlReal {
        binario: &amb.cfg.apps_n3.binario_systemctl,
    };
    executar_com(acao, amb, &real)
}

#[cfg(test)]
mod testes {
    use std::cell::RefCell;
    use std::sync::Arc;

    use super::*;
    use crate::config::ConfigAjudante;

    const U: &str = "pl0123456789abcdef0123456789abcd";

    /// systemd de mentira: só anota o que pediram.
    #[derive(Default)]
    struct Falso {
        chamadas: RefCell<Vec<String>>,
        falhar_reinicio: bool,
        /// `stop` de unidade com este sufixo falha (depois de anotado).
        falhar_parar: Option<&'static str>,
    }

    impl Falso {
        fn anotar(&self, s: String) {
            self.chamadas.borrow_mut().push(s);
        }
        fn lista(&self) -> Vec<String> {
            self.chamadas.borrow().clone()
        }
    }

    impl GerirUnidade for Falso {
        fn recarregar(&self) -> Result<(), Falha> {
            self.anotar("daemon-reload".to_owned());
            Ok(())
        }
        fn habilitar_agora(&self, u: &str) -> Result<(), Falha> {
            self.anotar(format!("enable --now {u}"));
            Ok(())
        }
        fn reiniciar(&self, u: &str) -> Result<(), Falha> {
            self.anotar(format!("restart {u}"));
            if self.falhar_reinicio {
                return Err(Falha::N3Systemd);
            }
            Ok(())
        }
        fn parar(&self, u: &str) -> Result<(), Falha> {
            self.anotar(format!("stop {u}"));
            if self.falhar_parar.is_some_and(|suf| u.ends_with(suf)) {
                return Err(Falha::N3Systemd);
            }
            Ok(())
        }
        fn desabilitar_agora(&self, u: &str) -> Result<(), Falha> {
            self.anotar(format!("disable --now {u}"));
            Ok(())
        }
    }

    struct Mundo {
        _tmp: tempfile::TempDir,
        amb: Ambiente,
        raiz: PathBuf,
        resumo: String,
    }

    fn uid() -> String {
        format!("{}ef", &U[2..])
    }

    fn arquivos() -> BTreeMap<String, Vec<u8>> {
        let mut a = BTreeMap::new();
        a.insert(
            "srv/servidor.mjs".to_owned(),
            b"console.log('oi')\n".to_vec(),
        );
        a.insert("nucleo-plugin.json".to_owned(), b"{}".to_vec());
        a
    }

    fn escrever(p: &Path, b: &[u8]) {
        if let Some(pai) = p.parent() {
            assert!(std::fs::create_dir_all(pai).is_ok());
        }
        assert!(std::fs::write(p, b).is_ok());
    }

    fn pedido(uid: &str, resumo: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "uid": uid,
            "resumo_sha256": resumo,
            "runtime": "node",
            "entrada": "srv/servidor.mjs",
            "recursos": { "memoria_mb": 256, "cpu_pct": 50, "tarefas": 32 }
        }))
        .unwrap_or_default()
    }

    fn mundo(ligado: bool) -> Option<Mundo> {
        let tmp = tempfile::Builder::new().prefix("n3").tempdir().ok()?;
        let raiz = tmp.path().to_path_buf();
        let resumo = resumo_pacote(&arquivos());
        let plugins = raiz.join("plugins");
        for (c, b) in arquivos() {
            escrever(&plugins.join("inst").join(uid()).join(&resumo).join(c), &b);
        }
        escrever(
            &plugins.join("n3").join(U).join(NOME_PEDIDO_N3),
            &pedido(&uid(), &resumo),
        );
        for p in ["codigo", "unidades", "run"] {
            assert!(std::fs::create_dir_all(raiz.join(p)).is_ok());
        }
        // Pasta da unidade como o `servico` cria: `0700` com a subpasta `canal` `0711`.
        assert!(std::fs::create_dir_all(raiz.join("run").join(U).join(PASTA_CANAL_N3)).is_ok());
        for (p, m) in [
            (raiz.join("run").join(U), 0o700),
            (raiz.join("run").join(U).join(PASTA_CANAL_N3), 0o711),
        ] {
            assert!(std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).is_ok());
        }
        let cfg = ConfigAjudante {
            // O dono da pasta de canal nos testes é quem roda o teste.
            uid_servico_autorizado: rustix::process::getuid().as_raw(),
            gid_servico: rustix::process::getgid().as_raw(),
            soquete: PathBuf::from(crate::config::SOQUETE_PADRAO),
            allowlist_pacotes: vec![],
            apps_autorizados_pasta: vec![],
            apps_n3: ConfigAppsN3 {
                ligado,
                raiz_plugins: plugins,
                pasta_run: raiz.join("run"),
                raiz_codigo: raiz.join("codigo"),
                pasta_unidades: raiz.join("unidades"),
                ..ConfigAppsN3::default()
            },
        };
        assert!(config_bem_formada(&cfg.apps_n3), "{:?}", cfg.apps_n3);
        let amb = Ambiente::novo(Arc::new(cfg), PathBuf::from(crate::config::CONFIG_PADRAO));
        Some(Mundo {
            _tmp: tmp,
            amb,
            raiz,
            resumo,
        })
    }

    fn gerir(modo: ModoAppUnidade, mem: Option<u32>) -> AcaoAjudante {
        AcaoAjudante::AppUnidadeGerir {
            app_slug: U.to_owned(),
            modo,
            memoria_max_mb: mem,
            cpu_quota_pct: None,
        }
    }

    #[test]
    fn publicar_confere_copia_escreve_e_sobe_pelo_trait() {
        let Some(m) = mundo(true) else {
            return;
        };
        let f = Falso::default();
        let r = executar_com(&gerir(ModoAppUnidade::Publicar, Some(128)), &m.amb, &f);
        assert!(r.is_ok(), "{r:?}");
        let Ok(DadosOperacao::AppN3(g)) = r else {
            return;
        };
        assert_eq!(g.unidade, U);
        assert_eq!(g.resumo_sha256.as_deref(), Some(m.resumo.as_str()));
        // Teto do fio (128) abaixo do pedido (256): vale o menor.
        assert_eq!(g.memoria_mb, Some(128));
        assert_eq!(
            f.lista(),
            vec![
                "daemon-reload".to_owned(),
                format!("enable --now orq-app-parar@{U}.path"),
                format!("restart orq-app@{U}.service"),
            ]
        );
        let codigo = m.raiz.join("codigo").join(U).join(&m.resumo);
        assert_eq!(
            std::fs::read(codigo.join("srv/servidor.mjs")).ok(),
            Some(b"console.log('oi')\n".to_vec())
        );
        let unidade =
            std::fs::read_to_string(m.raiz.join("unidades").join(format!("orq-app@{U}.service")))
                .unwrap_or_default();
        for linha in [
            "[Unit]",
            "[Service]",
            "DynamicUser=yes",
            "PrivateNetwork=yes",
            "MemoryMax=128M",
            "CPUQuota=50%",
            "TasksMax=32",
        ] {
            assert!(unidade.lines().any(|l| l == linha), "{linha}\n{unidade}");
        }
        let parar = std::fs::read_to_string(
            m.raiz
                .join("unidades")
                .join(format!("orq-app-parar@{U}.path")),
        )
        .unwrap_or_default();
        assert!(parar.contains(&format!("/run/parar/{U}")), "{parar}");
        //  A1: o `.socket` do `app.sock`, dono o `servico`, `0600`.
        let sock =
            std::fs::read_to_string(m.raiz.join("unidades").join(format!("orq-app@{U}.socket")))
                .unwrap_or_default();
        let uid = rustix::process::getuid().as_raw();
        for linha in [
            format!("ListenStream={}/run/{U}/app.sock", m.raiz.display()),
            format!("SocketUser={uid}"),
            "SocketMode=0600".to_owned(),
        ] {
            assert!(sock.lines().any(|l| l == linha), "{linha}\n{sock}");
        }
        assert!(
            unidade
                .lines()
                .any(|l| l == format!("Sockets=orq-app@{U}.socket")),
            "{unidade}"
        );
    }

    #[test]
    fn pasta_de_canal_fora_da_forma_para_antes_do_systemd() {
        // Aberta para outros, sem `canal`, ou trocada por link: nada é escrito nem pedido.
        type Estragar = fn(&Path);
        let casos: [(&str, Estragar); 3] = [
            ("0711", |p| {
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o711));
            }),
            ("sem canal", |p| {
                let _ = std::fs::remove_dir(p.join(PASTA_CANAL_N3));
            }),
            ("link", |p| {
                let _ = std::fs::remove_dir_all(p);
                let _ = std::os::unix::fs::symlink("/tmp", p);
            }),
        ];
        for (rotulo, mexer) in casos {
            let Some(m) = mundo(true) else {
                return;
            };
            mexer(&m.raiz.join("run").join(U));
            let f = Falso::default();
            assert_eq!(
                executar_com(&gerir(ModoAppUnidade::Publicar, None), &m.amb, &f).err(),
                Some(Falha::N3Canal),
                "{rotulo}"
            );
            assert!(f.lista().is_empty(), "{rotulo}");
            let escritas = std::fs::read_dir(m.raiz.join("unidades"))
                .map(|l| l.count())
                .unwrap_or(usize::MAX);
            assert_eq!(escritas, 0, "{rotulo}");
        }
    }

    #[test]
    fn mais_de_256_unidades_corta_sempre_as_mesmas() {
        //  M3: o corte vem depois de ordenar; a lista não depende do `read_dir`.
        let Some(m) = mundo(true) else {
            return;
        };
        let n3 = m.amb.cfg.apps_n3.raiz_plugins.join("n3");
        for i in 0..300u32 {
            let u = format!("pl{i:030x}");
            escrever(&n3.join(&u).join(NOME_PEDIDO_N3), b"{}");
        }
        let v = unidades_autorizadas(&m.amb.cfg.apps_n3);
        assert_eq!(v.len(), MAX_UNIDADES_LISTADAS);
        let mut ordenada = v.clone();
        ordenada.sort();
        assert_eq!(v, ordenada);
        assert_eq!(
            v.first().map(String::as_str),
            Some(format!("pl{:030x}", 0).as_str())
        );
        assert_eq!(v, unidades_autorizadas(&m.amb.cfg.apps_n3));
    }

    #[test]
    fn flag_desligada_ou_unidade_alheia_nao_toca_em_nada() {
        let Some(m) = mundo(false) else {
            return;
        };
        let f = Falso::default();
        let r = executar_com(&gerir(ModoAppUnidade::Publicar, None), &m.amb, &f);
        assert_eq!(r.err(), Some(Falha::Interna));
        assert!(f.lista().is_empty());
        assert!(unidades_autorizadas(&m.amb.cfg.apps_n3).is_empty());

        let Some(m) = mundo(true) else {
            return;
        };
        let alheio = AcaoAjudante::AppUnidadeGerir {
            app_slug: "meu-app".to_owned(),
            modo: ModoAppUnidade::Parar,
            memoria_max_mb: None,
            cpu_quota_pct: None,
        };
        assert_eq!(
            executar_com(&alheio, &m.amb, &f).err(),
            Some(Falha::Interna)
        );
        assert!(f.lista().is_empty());
        assert_eq!(unidades_autorizadas(&m.amb.cfg.apps_n3), vec![U.to_owned()]);
    }

    #[test]
    fn pacote_adulterado_ou_pedido_alheio_para_antes_do_systemd() {
        // Arquivo trocado depois da instalação: resumo não bate.
        let Some(m) = mundo(true) else {
            return;
        };
        let alvo = m
            .amb
            .cfg
            .apps_n3
            .raiz_plugins
            .join("inst")
            .join(uid())
            .join(&m.resumo)
            .join("srv/servidor.mjs");
        escrever(&alvo, b"require('child_process')");
        let f = Falso::default();
        assert_eq!(
            executar_com(&gerir(ModoAppUnidade::Publicar, None), &m.amb, &f).err(),
            Some(Falha::N3ResumoDivergente)
        );
        assert!(f.lista().is_empty());
        assert!(
            !m.raiz
                .join("unidades")
                .join(format!("orq-app@{U}.service"))
                .exists()
        );

        // Link dentro do pacote: ilegível.
        let Some(m) = mundo(true) else {
            return;
        };
        let pasta = m
            .amb
            .cfg
            .apps_n3
            .raiz_plugins
            .join("inst")
            .join(uid())
            .join(&m.resumo);
        assert!(std::os::unix::fs::symlink("/etc/shadow", pasta.join("x")).is_ok());
        assert_eq!(
            executar_com(&gerir(ModoAppUnidade::Publicar, None), &m.amb, &f).err(),
            Some(Falha::N3PacoteIlegivel)
        );

        // Pedido de outro plugin na pasta desta unidade.
        let Some(m) = mundo(true) else {
            return;
        };
        escrever(
            &m.amb
                .cfg
                .apps_n3
                .raiz_plugins
                .join("n3")
                .join(U)
                .join(NOME_PEDIDO_N3),
            &pedido(&"f".repeat(32), &m.resumo),
        );
        assert_eq!(
            executar_com(&gerir(ModoAppUnidade::Publicar, None), &m.amb, &f).err(),
            Some(Falha::N3PedidoInvalido)
        );
        // `pedido.json` como link: recusado sem seguir.
        let p = m
            .amb
            .cfg
            .apps_n3
            .raiz_plugins
            .join("n3")
            .join(U)
            .join(NOME_PEDIDO_N3);
        assert!(std::fs::remove_file(&p).is_ok());
        assert!(std::os::unix::fs::symlink("/etc/passwd", &p).is_ok());
        assert!(executar_com(&gerir(ModoAppUnidade::Publicar, None), &m.amb, &f).is_err());
        assert!(f.lista().is_empty());
    }

    #[test]
    fn parar_e_remover() {
        let Some(m) = mundo(true) else {
            return;
        };
        let f = Falso::default();
        assert!(executar_com(&gerir(ModoAppUnidade::Publicar, None), &m.amb, &f).is_ok());
        let f = Falso::default();
        assert!(executar_com(&gerir(ModoAppUnidade::Parar, None), &m.amb, &f).is_ok());
        assert_eq!(
            f.lista(),
            vec![
                format!("stop orq-app@{U}.socket"),
                format!("stop orq-app@{U}.service"),
            ]
        );
        let f = Falso::default();
        assert!(executar_com(&gerir(ModoAppUnidade::Remover, None), &m.amb, &f).is_ok());
        assert_eq!(
            f.lista(),
            vec![
                format!("stop orq-app@{U}.socket"),
                format!("stop orq-app@{U}.service"),
                format!("disable --now orq-app-parar@{U}.path"),
                "daemon-reload".to_owned(),
            ]
        );
        assert!(!m.raiz.join("codigo").join(U).exists());
        let sobrou = std::fs::read_dir(m.raiz.join("unidades"))
            .map(|l| l.count())
            .unwrap_or(usize::MAX);
        assert_eq!(sobrou, 0);
    }

    #[test]
    fn socket_para_antes_do_servico_em_todo_caminho() {
        //  B-R2-2: conectar no `app.sock` com o `.socket` de pé reativaria um app parado.
        // Em parar e remover, com ou sem falha no meio, o `.service` nunca é parado sem que o
        // `.socket` tenha sido parado antes e dado certo.
        let sock = format!("stop orq-app@{U}.socket");
        let serv = format!("stop orq-app@{U}.service");
        for falha in [None, Some(".socket"), Some(".service")] {
            for modo in [ModoAppUnidade::Parar, ModoAppUnidade::Remover] {
                let Some(m) = mundo(true) else {
                    return;
                };
                assert!(
                    executar_com(
                        &gerir(ModoAppUnidade::Publicar, None),
                        &m.amb,
                        &Falso::default()
                    )
                    .is_ok()
                );
                let f = Falso {
                    falhar_parar: falha,
                    ..Falso::default()
                };
                let r = executar_com(&gerir(modo, None), &m.amb, &f);
                assert_eq!(r.is_ok(), falha.is_none(), "{falha:?} {modo:?}");
                let l = f.lista();
                let i_sock = l.iter().position(|c| *c == sock);
                let i_serv = l.iter().position(|c| *c == serv);
                assert_eq!(
                    i_sock,
                    Some(0),
                    "{falha:?} {modo:?}: o .socket primeiro {l:?}"
                );
                match falha {
                    // O `.socket` não parou: o `.service` fica como estava (de pé), não parado
                    // com o soquete aberto.
                    Some(".socket") => assert_eq!(i_serv, None, "{modo:?} {l:?}"),
                    _ => assert_eq!(i_serv, Some(1), "{falha:?} {modo:?} {l:?}"),
                }
                if falha.is_some() && modo == ModoAppUnidade::Remover {
                    // Falha no meio da remoção: as unidades ficam no disco para a próxima volta.
                    assert!(
                        m.raiz
                            .join("unidades")
                            .join(format!("orq-app@{U}.socket"))
                            .exists(),
                        "{falha:?} {l:?}"
                    );
                }
            }
        }
        // O marcador para os dois num pedido só, o `.socket` primeiro; e o `.service` exige o
        // `.socket` (`Requires=`), então parar o `.socket` também derruba o `.service`.
        let Some(m) = mundo(true) else {
            return;
        };
        assert!(
            executar_com(
                &gerir(ModoAppUnidade::Publicar, None),
                &m.amb,
                &Falso::default()
            )
            .is_ok()
        );
        let ler = |n: String| {
            std::fs::read_to_string(m.raiz.join("unidades").join(n)).unwrap_or_default()
        };
        assert!(ler(format!("orq-app-parar@{U}.service")).contains(&format!(
            "stop --no-block orq-app@{U}.socket orq-app@{U}.service"
        )));
        assert!(
            ler(format!("orq-app@{U}.service"))
                .lines()
                .any(|l| l == format!("Requires=orq-app@{U}.socket"))
        );
        // Publicar que falha no meio não para nada por conta própria (quem para é o marcador do
        // servico, que pede os dois).
        let f = Falso {
            falhar_reinicio: true,
            ..Falso::default()
        };
        assert!(executar_com(&gerir(ModoAppUnidade::Publicar, None), &m.amb, &f).is_err());
        assert!(!f.lista().iter().any(|c| c.starts_with("stop ")));
    }

    #[test]
    fn falha_do_systemd_vira_codigo() {
        let Some(m) = mundo(true) else {
            return;
        };
        let f = Falso {
            falhar_reinicio: true,
            ..Falso::default()
        };
        assert_eq!(
            executar_com(&gerir(ModoAppUnidade::Publicar, None), &m.amb, &f).err(),
            Some(Falha::N3Systemd)
        );
        assert_eq!(Falha::N3Systemd.codigo(), "ajudante.n3_systemd");
    }

    #[test]
    fn systemctl_so_recebe_nome_montado_aqui() {
        for bom in [
            format!("orq-app@{U}.service"),
            format!("orq-app@{U}.socket"),
            format!("orq-app-parar@{U}.path"),
            format!("orq-app-parar@{U}.service"),
        ] {
            assert!(nome_unidade_ok(&bom), "{bom}");
        }
        let ruins = vec![
            "sshd.service".to_owned(),
            "orq-app@meu-app.service".to_owned(),
            "orq-app@pl0123.service".to_owned(),
            "orq-motor@x.service".to_owned(),
            format!("orq-app@{U}.path"),
            format!("orq-app-parar@{U}.socket"),
            format!("--now orq-app@{U}.service"),
        ];
        for ruim in &ruins {
            assert!(!nome_unidade_ok(ruim), "{ruim}");
        }
        let real = SystemctlReal {
            binario: Path::new("/nao/existe"),
        };
        assert_eq!(real.parar("sshd.service").err(), Some(Falha::Interna));
    }

    #[test]
    fn resumo_igual_ao_do_nucleo() {
        // Mesma fórmula de `resumo_pacote_plugin` (subir): linhas `caminho\0sha256\n`.
        let mut a = BTreeMap::new();
        a.insert("a.txt".to_owned(), b"x".to_vec());
        let linha = format!("a.txt\0{}\n", sha256_hex(b"x"));
        assert_eq!(resumo_pacote(&a), sha256_hex(linha.as_bytes()));
    }
}
