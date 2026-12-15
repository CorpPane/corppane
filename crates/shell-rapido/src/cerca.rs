//! Cerca estrita de caminhos dentro das raízes permitidas (`PoliticaShell`),
//! portável para Linux e Windows e sem `unsafe`.
//!
//! A checagem por nome (`resolver_caminho`) não basta sozinha: entre conferir e abrir, quem
//! escreve na área pode trocar uma pasta por um link. Por isso os built-ins abrem pelo
//! [`abrir_leitura`], [`ler_pasta`], [`metadados`] e [`gravar`], que no Linux usam `openat2`
//! com `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` a partir
//! da raiz: um link trocado no meio do caminho faz a abertura falhar, nunca sair da área.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::confinado::Lancador;

/// Modo de acesso solicitado sobre um caminho do workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModoAcesso {
    Leitura,
    Escrita,
    Remocao,
}

/// Política de confinamento e limites do motor `shell-rapido`.
#[derive(Debug, Clone)]
pub struct PoliticaShell {
    /// Raízes canônicas autorizadas (fail-closed quando vazia).
    pub raizes_permitidas: Vec<PathBuf>,
    /// Libera escrita/redirecionamento dentro das raízes permitidas.
    pub permitir_escrita: bool,
    /// Libera execução de binários externos fora dos built-ins em memória.
    pub permitir_comandos_externos: bool,
    /// Libera `fetch` HTTPS/HTTP externo sob guarda SSRF R12 (`nucleo_fundacao::ssrf`).
    pub permitir_rede: bool,
    /// Diretório privado (`0700` em Unix) para arquivos de trabalho do lote.
    pub pasta_spill: PathBuf,
    /// Diretório privado das saídas grandes guardadas (lidas com `slice spill:<nome>`). Numa
    /// política de sessão ([`PoliticaShell::para_sessao`]) é uma subpasta própria da área.
    pub pasta_saidas: PathBuf,
    /// Diretório privado (`0700` em Unix) para cache web de 1 hora.
    pub pasta_cache_web: PathBuf,
    /// Teto padrão de saída inline do comando simples (`run`).
    pub max_saida_run: usize,
    /// Teto padrão de saída inline do lote (`run_batch`).
    pub max_saida_batch: usize,
    /// Timeout padrão de execução de comando externo (ms).
    pub timeout_padrao_ms: u64,
    /// Janela de dreno dos pipes após término do processo principal (evita trava de pipe órfão).
    pub dreno_pipe_orfao_ms: u64,
    /// Teto máximo de sessões em segundo plano por titular.
    pub max_sessoes_por_titular: usize,
    /// Máximo de comandos em paralelo num lote.
    pub max_paralelismo_lote: usize,
    /// Quem sobe o executor confinado. `None` = comando externo recusado mesmo com
    /// `permitir_comandos_externos` (nunca há `/bin/sh` dentro do processo que chama).
    pub lancador: Option<Lancador>,
}

impl PoliticaShell {
    /// Cria uma política confinada a uma única raiz e pastas privadas sob `pasta_estado`.
    /// Fechada por padrão: sem escrita, sem comando externo e sem rede; abrir cada um é
    /// decisão explícita de quem monta a política.
    pub fn para_raiz(raiz: PathBuf, pasta_estado: PathBuf) -> Self {
        let raiz_canon = fs::canonicalize(&raiz).unwrap_or(raiz);
        Self {
            raizes_permitidas: vec![raiz_canon],
            permitir_escrita: false,
            permitir_comandos_externos: false,
            permitir_rede: false,
            pasta_spill: pasta_estado.join("spill"),
            pasta_saidas: pasta_estado.join("saidas"),
            pasta_cache_web: pasta_estado.join("cache-web"),
            max_saida_run: 16_384,
            max_saida_batch: 8_800,
            timeout_padrao_ms: 30_000,
            dreno_pipe_orfao_ms: 150,
            max_sessoes_por_titular: 8,
            max_paralelismo_lote: 8,
            lancador: None,
        }
    }

    /// Política fechada (nenhuma raiz, sem escrita, sem externos, sem rede).
    pub fn fechada(pasta_estado: PathBuf) -> Self {
        Self {
            raizes_permitidas: Vec::new(),
            permitir_escrita: false,
            permitir_comandos_externos: false,
            permitir_rede: false,
            pasta_spill: pasta_estado.join("spill"),
            pasta_saidas: pasta_estado.join("saidas"),
            pasta_cache_web: pasta_estado.join("cache-web"),
            max_saida_run: 16_384,
            max_saida_batch: 8_800,
            timeout_padrao_ms: 30_000,
            dreno_pipe_orfao_ms: 150,
            max_sessoes_por_titular: 8,
            max_paralelismo_lote: 8,
            lancador: None,
        }
    }

    /// A política de uma chamada: a desta (modelo do nó) com **uma** raiz só, a da área da
    /// sessão que chamou. A escrita vale só se o nó liberar **e** a sessão puder escrever na
    /// área. Raiz que não é pasta, ou é `/`, é recusada.
    pub fn para_sessao(&self, raiz: &Path, sessao_pode_escrever: bool) -> Result<Self, String> {
        let canon = fs::canonicalize(raiz)
            .map_err(|_| "A pasta da área desta conversa não existe.".to_owned())?;
        if !canon.is_dir() || canon.parent().is_none() {
            return Err("A pasta da área desta conversa não pode ser usada pelo shell.".to_owned());
        }
        let mut p = self.clone();
        p.pasta_saidas = self.pasta_saidas.join(pasta_da_area(&canon));
        p.raizes_permitidas = vec![canon];
        p.permitir_escrita = self.permitir_escrita && sessao_pode_escrever;
        Ok(p)
    }

    /// O comando externo pode rodar? Só com a permissão **e** o executor confinado.
    pub fn externos_liberados(&self) -> bool {
        self.permitir_comandos_externos && self.lancador.is_some()
    }

    /// Raiz padrão (primeira raiz permitida), se houver.
    pub fn raiz_padrao(&self) -> Option<&Path> {
        self.raizes_permitidas.first().map(PathBuf::as_path)
    }

    /// Raízes canônicas deduplicadas.
    pub fn raizes_canonicas(&self) -> Vec<PathBuf> {
        self.raizes_permitidas
            .iter()
            .map(|r| fs::canonicalize(r).unwrap_or_else(|_| normalizar_lexico(r)))
            .collect()
    }
}

/// Normaliza caminho bruto (incluindo barras invertidas estilo Windows em Linux/POSIX).
pub fn normalizar_entrada_caminho(bruto: &str) -> Result<PathBuf, String> {
    if bruto.bytes().any(|b| b == 0) {
        return Err("Caminho inválido: contém byte nulo.".to_owned());
    }
    let limpo = bruto.trim();
    if limpo.is_empty() {
        return Ok(PathBuf::from("."));
    }
    #[cfg(not(windows))]
    {
        if limpo.contains('\\') {
            return Ok(PathBuf::from(limpo.replace('\\', "/")));
        }
    }
    Ok(PathBuf::from(limpo))
}

/// Normalização léxica pura (resolve `.` e `..` sem tocar o sistema de arquivos).
pub fn normalizar_lexico(caminho: &Path) -> PathBuf {
    let mut pilha: Vec<Component<'_>> = Vec::new();
    for comp in caminho.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match pilha.last() {
                Some(Component::Normal(_)) => {
                    pilha.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => pilha.push(comp),
            },
            outro => pilha.push(outro),
        }
    }
    let mut out = PathBuf::new();
    for c in pilha {
        out.push(c.as_os_str());
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Resolve um caminho passo a passo e garante que ele permanece estritamente dentro de
/// `politica.raizes_permitidas`, bloqueando travessia `..`, symlinks para fora e escrita
/// quando `permitir_escrita == false`.
pub fn resolver_caminho(
    politica: &PoliticaShell,
    cwd: &Path,
    bruto: &str,
    modo: ModoAcesso,
) -> Result<PathBuf, String> {
    if let Some(nome) = bruto.trim().strip_prefix(PREFIXO_SPILL) {
        if !matches!(modo, ModoAcesso::Leitura) {
            return Err("Saída guardada (spill:) é só para leitura.".to_owned());
        }
        if !nome_saida_valido(nome) {
            return Err(format!("Saída guardada inválida: {bruto}"));
        }
        return Ok(politica.pasta_saidas.join(nome));
    }
    if matches!(modo, ModoAcesso::Escrita | ModoAcesso::Remocao) && !politica.permitir_escrita {
        return Err("Escrita bloqueada pela política do shell rápido nesta sessão.".to_owned());
    }
    let raizes = politica.raizes_canonicas();
    if raizes.is_empty() {
        return Err("Nenhuma pasta permitida configurada na política do shell rápido.".to_owned());
    }

    let entrada = normalizar_entrada_caminho(bruto)?;
    let combinado = if entrada.is_absolute() {
        entrada
    } else {
        cwd.join(entrada)
    };
    let lexico = normalizar_lexico(&combinado);

    // Tenta canonicalizar o caminho inteiro; se o alvo final ainda não existe (ex.: escrita),
    // canonicaliza o maior prefixo existente e anexa os segmentos restantes validando que nenhum
    // deles contém `..`.
    let resolvido = match fs::canonicalize(&lexico) {
        Ok(canon) => canon,
        Err(_) => {
            let mut prefixo = lexico.as_path();
            let mut resto: Vec<&std::ffi::OsStr> = Vec::new();
            loop {
                if prefixo.exists() {
                    break;
                }
                let Some(nome) = prefixo.file_name() else {
                    return Err(format!(
                        "Caminho fora das pastas permitidas ou inexistente: {}",
                        bruto
                    ));
                };
                resto.push(nome);
                let Some(pai) = prefixo.parent() else {
                    return Err(format!(
                        "Caminho fora das pastas permitidas ou inexistente: {}",
                        bruto
                    ));
                };
                prefixo = pai;
            }
            let mut base = fs::canonicalize(prefixo)
                .map_err(|e| format!("Falha ao resolver caminho base '{}': {e}", bruto))?;
            for seg in resto.into_iter().rev() {
                if seg == ".." || seg == "." {
                    return Err(format!("Segmento inválido no caminho: {}", bruto));
                }
                base.push(seg);
            }
            base
        }
    };

    // Verifica que o caminho final resolvido (com symlinks expandidos) pertence a uma raiz.
    let permitido = raizes.iter().any(|r| resolvido.starts_with(r));
    if !permitido {
        return Err(format!(
            "Acesso negado pela cerca de workspace: '{}' fica fora das pastas permitidas.",
            bruto
        ));
    }

    // Para escrita/remoção em symlink existente, garante que o próprio destino também está dentro.
    if matches!(modo, ModoAcesso::Escrita | ModoAcesso::Remocao)
        && let Ok(meta) = fs::symlink_metadata(&lexico)
        && meta.file_type().is_symlink()
        && let Ok(destino) = fs::canonicalize(&lexico)
        && !raizes.iter().any(|r| destino.starts_with(r))
    {
        return Err(format!(
            "Symlink '{}' aponta para fora das pastas permitidas.",
            bruto
        ));
    }

    Ok(resolvido)
}

/// Tipo de uma entrada de pasta, sem seguir link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipoEntrada {
    Arquivo,
    Pasta,
    Link,
    Outro,
}

/// Raiz (a mais longa) que contém `caminho` e o resto relativo a ela.
/// Prefixo do identificador de saída guardada (`spill:saida-<32 hex>.txt`).
pub const PREFIXO_SPILL: &str = "spill:";

/// Nome de arquivo de saída guardada: `saida-` + 32 dígitos hexadecimais + `.txt`.
pub fn nome_saida_valido(nome: &str) -> bool {
    nome.strip_prefix("saida-")
        .and_then(|r| r.strip_suffix(".txt"))
        .is_some_and(|h| h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Subpasta das saídas guardadas de uma área: `area-` + 16 hex do SHA-256 da raiz canônica.
fn pasta_da_area(raiz: &Path) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(raiz.to_string_lossy().as_bytes());
    let mut s = String::from("area-");
    for b in h.iter().take(8) {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Como [`raiz_e_relativo`], aceitando também uma saída guardada da própria área (só
/// leitura: quem grava não passa por aqui).
fn raiz_e_relativo_leitura(
    politica: &PoliticaShell,
    caminho: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    let bases = [
        Some(politica.pasta_saidas.clone()),
        fs::canonicalize(&politica.pasta_saidas).ok(),
    ];
    for base in bases.into_iter().flatten() {
        if let Ok(rel) = caminho.strip_prefix(&base)
            && rel.to_str().is_some_and(nome_saida_valido)
        {
            return Ok((base, rel.to_path_buf()));
        }
    }
    raiz_e_relativo(politica, caminho)
}

fn raiz_e_relativo(politica: &PoliticaShell, caminho: &Path) -> Result<(PathBuf, PathBuf), String> {
    let mut melhor: Option<(PathBuf, PathBuf)> = None;
    for r in politica.raizes_canonicas() {
        if let Ok(rel) = caminho.strip_prefix(&r) {
            let mais_longa = melhor
                .as_ref()
                .is_none_or(|(m, _)| r.as_os_str().len() > m.as_os_str().len());
            if mais_longa {
                melhor = Some((r.clone(), rel.to_path_buf()));
            }
        }
    }
    let (raiz, rel) = melhor.ok_or_else(|| {
        format!(
            "Acesso negado pela cerca de workspace: '{}' fica fora das pastas permitidas.",
            caminho.display()
        )
    })?;
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(format!(
            "Segmento inválido no caminho: {}",
            caminho.display()
        ));
    }
    Ok((raiz, rel))
}

#[cfg(target_os = "linux")]
mod beneath {
    use std::path::Path;

    use nucleo_fundacao::confinado::openat2_confinado;
    use rustix::fd::OwnedFd;
    use rustix::fs::{Mode, OFlags, ResolveFlags, open};

    pub(super) const RESOLVE_CONFINADO: ResolveFlags = ResolveFlags::BENEATH
        .union(ResolveFlags::NO_SYMLINKS)
        .union(ResolveFlags::NO_MAGICLINKS)
        .union(ResolveFlags::NO_XDEV);

    /// Abre `rel` debaixo de `raiz` sem atravessar link nenhum.
    pub(super) fn abrir(
        raiz: &Path,
        rel: &Path,
        flags: OFlags,
        modo: Mode,
    ) -> Result<OwnedFd, String> {
        let raiz_fd = open(
            raiz,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("Falha ao abrir a raiz da área: {e}"))?;
        let alvo: &Path = if rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            rel
        };
        openat2_confinado(
            &raiz_fd,
            alvo,
            flags | OFlags::CLOEXEC,
            modo,
            RESOLVE_CONFINADO,
        )
        .map_err(|e| {
            format!(
                "Acesso negado pela cerca de workspace ao abrir '{}': {e}",
                rel.display()
            )
        })
    }
}

/// Abre para leitura um caminho já resolvido por [`resolver_caminho`].
pub fn abrir_leitura(politica: &PoliticaShell, caminho: &Path) -> Result<fs::File, String> {
    let (raiz, rel) = raiz_e_relativo_leitura(politica, caminho)?;
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags};
        let fd = beneath::abrir(
            &raiz,
            &rel,
            OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK,
            Mode::empty(),
        )?;
        Ok(fs::File::from(fd))
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::File::open(raiz.join(rel))
            .map_err(|e| format!("Falha ao abrir '{}': {e}", caminho.display()))
    }
}

/// Metadados (sem seguir o último link) de um caminho já resolvido.
pub fn metadados(politica: &PoliticaShell, caminho: &Path) -> Result<fs::Metadata, String> {
    let (raiz, rel) = raiz_e_relativo_leitura(politica, caminho)?;
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags};
        let fd = beneath::abrir(&raiz, &rel, OFlags::PATH, Mode::empty())?;
        fs::File::from(fd)
            .metadata()
            .map_err(|e| format!("Falha ao ler metadados de '{}': {e}", caminho.display()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::symlink_metadata(raiz.join(rel))
            .map_err(|e| format!("Falha ao ler metadados de '{}': {e}", caminho.display()))
    }
}

/// Entradas de uma pasta já resolvida (nome e tipo, sem seguir link), em ordem de nome.
pub fn ler_pasta(
    politica: &PoliticaShell,
    pasta: &Path,
) -> Result<Vec<(std::ffi::OsString, TipoEntrada)>, String> {
    let (raiz, rel) = raiz_e_relativo(politica, pasta)?;
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;

        use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, statat};
        let fd = beneath::abrir(
            &raiz,
            &rel,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK,
            Mode::empty(),
        )?;
        let mut dir = Dir::read_from(&fd)
            .map_err(|e| format!("Falha ao listar '{}': {e}", pasta.display()))?;
        while let Some(ent) = dir.read() {
            let Ok(ent) = ent else { break };
            let nome = ent.file_name().to_bytes();
            if nome == b"." || nome == b".." {
                continue;
            }
            let tipo = match ent.file_type() {
                FileType::Unknown => statat(&fd, ent.file_name(), AtFlags::SYMLINK_NOFOLLOW)
                    .map(|st| FileType::from_raw_mode(st.st_mode))
                    .unwrap_or(FileType::Unknown),
                t => t,
            };
            let tipo = match tipo {
                FileType::RegularFile => TipoEntrada::Arquivo,
                FileType::Directory => TipoEntrada::Pasta,
                FileType::Symlink => TipoEntrada::Link,
                _ => TipoEntrada::Outro,
            };
            out.push((std::ffi::OsStr::from_bytes(nome).to_os_string(), tipo));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let leitura = fs::read_dir(raiz.join(&rel))
            .map_err(|e| format!("Falha ao listar '{}': {e}", pasta.display()))?;
        for ent in leitura.flatten() {
            let tipo = match ent.file_type() {
                Ok(t) if t.is_symlink() => TipoEntrada::Link,
                Ok(t) if t.is_dir() => TipoEntrada::Pasta,
                Ok(t) if t.is_file() => TipoEntrada::Arquivo,
                _ => TipoEntrada::Outro,
            };
            out.push((ent.file_name(), tipo));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Grava (ou anexa) num caminho já resolvido com [`ModoAcesso::Escrita`]. Recusa se a política
/// não libera escrita, mesmo que quem chamou tenha esquecido de conferir.
pub fn gravar(
    politica: &PoliticaShell,
    caminho: &Path,
    conteudo: &[u8],
    anexar: bool,
) -> Result<(), String> {
    use std::io::Write;
    if !politica.permitir_escrita {
        return Err("Escrita bloqueada pela política do shell rápido nesta sessão.".to_owned());
    }
    let (raiz, rel) = raiz_e_relativo(politica, caminho)?;
    #[cfg(target_os = "linux")]
    let mut arq = {
        use rustix::fs::{Mode, OFlags};
        let modo_abertura = if anexar {
            OFlags::APPEND
        } else {
            OFlags::TRUNC
        };
        let fd = beneath::abrir(
            &raiz,
            &rel,
            OFlags::WRONLY | OFlags::CREATE | OFlags::NOCTTY | OFlags::NONBLOCK | modo_abertura,
            Mode::from_raw_mode(0o644),
        )?;
        fs::File::from(fd)
    };
    #[cfg(not(target_os = "linux"))]
    let mut arq = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .append(anexar)
        .truncate(!anexar)
        .open(raiz.join(rel))
        .map_err(|e| format!("Falha ao abrir '{}': {e}", caminho.display()))?;
    arq.write_all(conteudo)
        .map_err(|e| format!("Falha ao gravar em '{}': {e}", caminho.display()))
}

/// Garante criação de diretório privado (`0700` em Unix).
pub fn garantir_pasta_privada(pasta: &Path) -> Result<(), String> {
    fs::create_dir_all(pasta)
        .map_err(|e| format!("Falha ao criar pasta privada '{}': {e}", pasta.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm = fs::Permissions::from_mode(0o700);
        fs::set_permissions(pasta, perm)
            .map_err(|e| format!("Falha ao proteger pasta '{}': {e}", pasta.display()))?;
    }
    Ok(())
}

/// Grava arquivo privado (`0600` em Unix) dentro de pasta já protegida.
pub fn gravar_arquivo_privado(caminho: &Path, conteudo: &[u8]) -> Result<(), String> {
    if let Some(pai) = caminho.parent() {
        garantir_pasta_privada(pai)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut arq = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(caminho)
            .map_err(|e| format!("Falha ao abrir arquivo privado: {e}"))?;
        arq.write_all(conteudo)
            .map_err(|e| format!("Falha ao gravar arquivo privado: {e}"))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(caminho, conteudo).map_err(|e| format!("Falha ao gravar arquivo privado: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloqueia_escape_fora_da_raiz_e_symlink_externo() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let raiz = dir.path().join("ws");
        let fora = dir.path().join("fora");
        let estado = dir.path().join("estado");
        assert!(fs::create_dir_all(&raiz).is_ok());
        assert!(fs::create_dir_all(&fora).is_ok());
        assert!(fs::write(raiz.join("ok.txt"), b"oi").is_ok());
        assert!(fs::write(fora.join("segredo.txt"), b"x").is_ok());

        let pol = PoliticaShell::para_raiz(raiz.clone(), estado);

        let dentro = resolver_caminho(&pol, &raiz, "ok.txt", ModoAcesso::Leitura);
        assert!(dentro.is_ok());

        let escape = resolver_caminho(&pol, &raiz, "../fora/segredo.txt", ModoAcesso::Leitura);
        assert!(escape.is_err());

        let nulo = resolver_caminho(&pol, &raiz, "ok\0.txt", ModoAcesso::Leitura);
        assert!(nulo.is_err());

        let escrita = resolver_caminho(&pol, &raiz, "novo.txt", ModoAcesso::Escrita);
        assert!(escrita.is_err());

        #[cfg(unix)]
        {
            let link = raiz.join("atalho");
            assert!(std::os::unix::fs::symlink(fora.join("segredo.txt"), &link).is_ok());
            let via_link = resolver_caminho(&pol, &raiz, "atalho", ModoAcesso::Leitura);
            assert!(via_link.is_err());
        }
    }

    /// Corrida de link: um caminho que a cerca já aprovou (está dentro da raiz pelo nome),
    /// mas cuja pasta do meio virou link para fora antes da abertura. A abertura debaixo da
    /// raiz recusa ler, listar, ver metadados e gravar.
    #[cfg(target_os = "linux")]
    #[test]
    fn abertura_debaixo_da_raiz_recusa_link_trocado_no_meio() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let Ok(base) = fs::canonicalize(dir.path()) else {
            return;
        };
        let raiz = base.join("ws");
        let fora = base.join("fora");
        assert!(fs::create_dir_all(&raiz).is_ok());
        assert!(fs::create_dir_all(&fora).is_ok());
        assert!(fs::write(raiz.join("ok.txt"), b"oi").is_ok());
        assert!(fs::write(fora.join("segredo.txt"), b"x").is_ok());
        assert!(std::os::unix::fs::symlink(&fora, raiz.join("d")).is_ok());

        let mut pol = PoliticaShell::para_raiz(raiz.clone(), base.join("estado"));
        pol.permitir_escrita = true;

        assert!(abrir_leitura(&pol, &raiz.join("ok.txt")).is_ok());
        assert!(abrir_leitura(&pol, &raiz.join("d/segredo.txt")).is_err());
        assert!(ler_pasta(&pol, &raiz.join("d")).is_err());
        assert!(metadados(&pol, &raiz.join("d/segredo.txt")).is_err());
        assert!(gravar(&pol, &raiz.join("d/novo.txt"), b"y", false).is_err());
        assert!(!fora.join("novo.txt").exists());
        assert!(abrir_leitura(&pol, &fora.join("segredo.txt")).is_err());

        // Com a escrita fechada, `gravar` recusa mesmo dentro da raiz.
        pol.permitir_escrita = false;
        assert!(gravar(&pol, &raiz.join("novo.txt"), b"y", false).is_err());
        assert!(!raiz.join("novo.txt").exists());
    }

    #[test]
    fn para_sessao_uma_raiz_e_escrita_so_com_as_duas_permissoes() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        assert!(fs::create_dir_all(&a).is_ok());
        assert!(fs::create_dir_all(&b).is_ok());
        let mut base = PoliticaShell::fechada(dir.path().join("estado"));
        base.raizes_permitidas = vec![a.clone(), b.clone()];
        base.permitir_escrita = true;

        let Ok(p) = base.para_sessao(&a, true) else {
            return;
        };
        assert_eq!(p.raizes_permitidas.len(), 1);
        assert!(p.permitir_escrita);
        assert!(resolver_caminho(&p, &a, "../b", ModoAcesso::Leitura).is_err());
        assert!(
            base.para_sessao(&a, false)
                .is_ok_and(|p| !p.permitir_escrita)
        );
        base.permitir_escrita = false;
        assert!(
            base.para_sessao(&a, true)
                .is_ok_and(|p| !p.permitir_escrita)
        );
        assert!(base.para_sessao(Path::new("/"), true).is_err());
        assert!(
            base.para_sessao(&dir.path().join("nao-existe"), true)
                .is_err()
        );
    }
}
