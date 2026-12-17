//! FFI Win32 isolado da casca desktop (`D2-B`, `D2-C` fatia 3).
//!
//! Único crate do núcleo que fala direto com a API do Windows. Todo `unsafe` mora no módulo
//! privado `ffi` (só compilado em `cfg(windows)`), um bloco por chamada e cada um com o seu
//! `// SAFETY:`; fora dele vale `unsafe_code = "deny"`. A API pública é segura e, fora do
//! Windows, devolve [`ErroWin32::SoNoWindows`], para quem chama compilar e testar no Linux.
//!
//! | Função | Para quê | Regra |
//! |---|---|---|
//! | [`excluir_da_captura`] | `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` em telas de QR, SAS e chaves | `D-19`, `Sec-W8` |
//! | [`copiar_texto_sensivel`], [`limpar_copia_se_intacta`] | Texto na área de transferência fora do histórico `Win+V`, da nuvem e dos monitores, com limpeza no prazo | `D-19`, `copiarSensivel` |
//! | [`selecionar_no_explorer`] | `SHOpenFolderAndSelectItems`: mostra o arquivo sem abri-lo | `D-13`, `R1-DSK-06` |
//! | [`abrir_pasta_no_explorer`] | `ShellExecuteW` com o verbo `explore` (só existe para pasta: arquivo falha, nunca executa) | `D-13`, `R1-DSK-06` |
//! | [`identidade_arquivo`] | Volume + índice NTFS, contra troca de arquivo entre checagem e abertura (TOCTOU) | `D-12` |
//! | [`argumentos_webview2_por_politica`] | Política `AdditionalBrowserArguments` da WebView2 (HKLM e HKCU) para a guarda de partida | `CM-44`, `D-24` |
//!
//! Nenhuma função chama interpretador de comandos.

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::path::{Component, Path, Prefix};

/// Formato que tira o conteúdo de leitores de área de transferência e do histórico.
pub const FORMATO_EXCLUIR_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";
/// Formato `DWORD 0`: fora do histórico `Win+V`.
pub const FORMATO_HISTORICO: &str = "CanIncludeInClipboardHistory";
/// Formato `DWORD 0`: fora da área de transferência na nuvem.
pub const FORMATO_NUVEM: &str = "CanUploadToCloudClipboard";
/// Chave de política da WebView2 com argumentos extras do navegador, por executável ou `*`.
pub const CHAVE_POLITICA_WEBVIEW2_ARGS: &str =
    r"SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments";
/// Teto de texto sensível copiado (em UTF-16): uma chave ou código, não um documento.
pub const MAX_TEXTO_SENSIVEL_UTF16: usize = 8 * 1024;

/// Erro das chamadas Win32, sem nunca carregar o conteúdo copiado nem o caminho.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErroWin32 {
    /// Chamado fora do Windows.
    SoNoWindows,
    /// Entrada recusada antes de chegar à API.
    EntradaInvalida(&'static str),
    /// Função Win32 falhou com `GetLastError`/`WIN32_ERROR`.
    Api { funcao: &'static str, codigo: u32 },
    /// Função COM/Shell falhou com `HRESULT`.
    Hresult { funcao: &'static str, hr: i32 },
    /// A thread auxiliar (COM) caiu.
    Thread,
}

impl fmt::Display for ErroWin32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SoNoWindows => f.write_str("disponível só no Windows"),
            Self::EntradaInvalida(m) => write!(f, "entrada inválida: {m}"),
            Self::Api { funcao, codigo } => write!(f, "{funcao} falhou (erro {codigo})"),
            Self::Hresult { funcao, hr } => write!(f, "{funcao} falhou (HRESULT 0x{hr:08X})"),
            Self::Thread => f.write_str("thread auxiliar caiu"),
        }
    }
}

impl std::error::Error for ErroWin32 {}

/// Identidade estável de um arquivo aberto: dois handles com a mesma identidade são o mesmo arquivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentidadeArquivo {
    pub volume: u32,
    pub indice: u64,
}

/// Recibo de uma cópia sensível: o número de sequência da área de transferência logo depois dela.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopiaSensivel {
    pub sequencia: u32,
}

// ---------------------------------------------------------------------------------------------
// Parte pura (testada no Linux)
// ---------------------------------------------------------------------------------------------

/// Texto em UTF-16 terminado em `NUL`, recusando `NUL` no meio (que cortaria o texto na API).
pub fn texto_utf16_terminado(texto: &str) -> Result<Vec<u16>, ErroWin32> {
    if texto.contains('\0') {
        return Err(ErroWin32::EntradaInvalida("NUL no meio do texto"));
    }
    Ok(texto.encode_utf16().chain(std::iter::once(0)).collect())
}

/// Bytes little-endian de um texto UTF-16 terminado (formato `CF_UNICODETEXT`).
pub fn bytes_cf_unicodetext(texto: &str) -> Result<Vec<u8>, ErroWin32> {
    if texto.is_empty() {
        return Err(ErroWin32::EntradaInvalida("texto vazio"));
    }
    let utf16 = texto_utf16_terminado(texto)?;
    if utf16.len() - 1 > MAX_TEXTO_SENSIVEL_UTF16 {
        return Err(ErroWin32::EntradaInvalida("texto sensível grande demais"));
    }
    Ok(utf16.iter().flat_map(|u| u.to_le_bytes()).collect())
}

/// Junta as metades do índice de arquivo NTFS.
pub const fn juntar_indice(alto: u32, baixo: u32) -> u64 {
    ((alto as u64) << 32) | baixo as u64
}

/// Caminho aceito para o Explorer: absoluto com letra de unidade (`C:\…`), sem UNC
/// (`\\servidor`, `\\?\`, `\\.\`), sem `..`, sem curingas, aspas, `NUL` nem controles.
/// Segunda barreira: quem chama já passou por `desktop_core::validar_caminho_abrir_explorer`.
pub fn caminho_explorer_aceito(caminho: &Path) -> Result<(), ErroWin32> {
    let texto = caminho.as_os_str().to_string_lossy();
    if texto.is_empty()
        || texto
            .chars()
            .any(|c| c.is_control() || "*?\"<>|".contains(c))
    {
        return Err(ErroWin32::EntradaInvalida("caractere proibido no caminho"));
    }
    if texto.starts_with(r"\\") || texto.starts_with("//") {
        return Err(ErroWin32::EntradaInvalida("caminho de rede (UNC) recusado"));
    }
    if texto.split(['\\', '/']).any(|parte| parte == "..") {
        return Err(ErroWin32::EntradaInvalida("`..` no caminho"));
    }
    if cfg!(windows) {
        match caminho.components().next() {
            Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)) => Ok(()),
            _ => Err(ErroWin32::EntradaInvalida("caminho sem letra de unidade")),
        }
    } else {
        let mut b = texto.bytes();
        match (b.next(), b.next(), b.next()) {
            (Some(l), Some(b':'), Some(b'\\' | b'/')) if l.is_ascii_alphabetic() => Ok(()),
            _ => Err(ErroWin32::EntradaInvalida("caminho sem letra de unidade")),
        }
    }
}

/// Botão do mouse para controle Win32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BotaoMouse {
    Esquerdo,
    Direito,
    Meio,
}

/// Normaliza coordenadas virtuais `(x, y)` (inclusive negativas em múltiplos monitores)
/// para o intervalo `0..=65535` usado por `SendInput` (`MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`).
pub fn normalizar_coordenada_virtual(
    x: i32,
    y: i32,
    orig_x: i32,
    orig_y: i32,
    larg: i32,
    alt: i32,
) -> Result<(i32, i32), ErroWin32> {
    if larg <= 0 || alt <= 0 {
        return Err(ErroWin32::EntradaInvalida("dimensões de tela inválidas"));
    }
    let den_x = f64::from((larg - 1).max(1));
    let den_y = f64::from((alt - 1).max(1));
    let nx = ((f64::from(x - orig_x) * 65_535.0) / den_x).round();
    let ny = ((f64::from(y - orig_y) * 65_535.0) / den_y).round();
    Ok(((nx as i32).clamp(0, 65_535), (ny as i32).clamp(0, 65_535)))
}

/// Resolve um nome legível de tecla (`Ctrl`, `Enter`, `F5`, `A`, `0`, setas) para código `VK_*`.
pub fn resolver_tecla_vk(nome: &str) -> Option<u16> {
    let limpa = nome.trim();
    if limpa.is_empty() {
        return None;
    }
    match limpa.to_ascii_lowercase().as_str() {
        "ctrl" | "control" => return Some(0x11),
        "alt" => return Some(0x12),
        "shift" => return Some(0x10),
        "win" | "meta" | "cmd" => return Some(0x5B),
        "enter" | "return" => return Some(0x0D),
        "tab" => return Some(0x09),
        "escape" | "esc" => return Some(0x1B),
        "backspace" => return Some(0x08),
        "delete" | "del" => return Some(0x2E),
        "space" | "espaco" => return Some(0x20),
        "insert" => return Some(0x2D),
        "home" => return Some(0x24),
        "end" => return Some(0x23),
        "pageup" => return Some(0x21),
        "pagedown" => return Some(0x22),
        "up" | "arrowup" => return Some(0x26),
        "down" | "arrowdown" => return Some(0x28),
        "left" | "arrowleft" => return Some(0x25),
        "right" | "arrowright" => return Some(0x27),
        _ => {}
    }
    if let Some(rest) = limpa.strip_prefix(['f', 'F'])
        && let Ok(n) = rest.parse::<u16>()
        && (1..=24).contains(&n)
    {
        return Some(0x6F + n);
    }
    let bytes = limpa.as_bytes();
    if bytes.len() == 1 {
        let up = bytes[0].to_ascii_uppercase();
        if up.is_ascii_uppercase() || up.is_ascii_digit() {
            return Some(u16::from(up));
        }
    }
    None
}

/// Faz parse de um atalho como `"Ctrl+Shift+T"` em códigos `VK_*` na ordem de pressionamento.
pub fn parsear_atalho_teclas(combo: &str) -> Result<Vec<u16>, ErroWin32> {
    let partes: Vec<&str> = combo
        .split('+')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if partes.is_empty() || partes.len() > 8 {
        return Err(ErroWin32::EntradaInvalida("atalho de teclas inválido"));
    }
    let mut out = Vec::with_capacity(partes.len());
    for p in partes {
        let vk = resolver_tecla_vk(p)
            .ok_or(ErroWin32::EntradaInvalida("tecla desconhecida no atalho"))?;
        out.push(vk);
    }
    Ok(out)
}

/// Nome de executável aceito como nome de valor de registro (`orquestrador-desktop.exe`).
pub fn nome_exe_aceito(nome: &OsStr) -> Option<String> {
    let nome = nome.to_str()?;
    let ok = !nome.is_empty()
        && nome.len() <= 128
        && nome
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    ok.then(|| nome.to_string())
}

// ---------------------------------------------------------------------------------------------
// API pública
// ---------------------------------------------------------------------------------------------

/// Liga ou desliga a exclusão da janela de capturas de tela e gravações (`WDA_EXCLUDEFROMCAPTURE`).
/// `hwnd` é o identificador da janela (`WebviewWindow::hwnd()` no Tauri) como inteiro.
pub fn excluir_da_captura(hwnd: isize, excluir: bool) -> Result<(), ErroWin32> {
    if hwnd == 0 {
        return Err(ErroWin32::EntradaInvalida("janela nula"));
    }
    #[cfg(windows)]
    {
        ffi::definir_afinidade(hwnd, excluir)
    }
    #[cfg(not(windows))]
    {
        let _ = excluir;
        Err(ErroWin32::SoNoWindows)
    }
}

/// Copia texto sensível marcado para ficar fora do histórico `Win+V`, da nuvem e dos monitores.
/// Guarde o recibo e chame [`limpar_copia_se_intacta`] no fim do prazo.
pub fn copiar_texto_sensivel(texto: &str) -> Result<CopiaSensivel, ErroWin32> {
    let mut bytes = bytes_cf_unicodetext(texto)?;
    #[cfg(windows)]
    let resultado = ffi::copiar_sensivel(&bytes);
    #[cfg(not(windows))]
    let resultado = Err(ErroWin32::SoNoWindows);
    bytes.fill(0);
    std::hint::black_box(&mut bytes);
    resultado
}

/// Esvazia a área de transferência só se ninguém copiou outra coisa depois (mesma sequência).
/// `Ok(true)` = limpou; `Ok(false)` = já tinha outra coisa, ficou intacta.
pub fn limpar_copia_se_intacta(copia: &CopiaSensivel) -> Result<bool, ErroWin32> {
    #[cfg(windows)]
    {
        ffi::limpar_se_sequencia(copia.sequencia)
    }
    #[cfg(not(windows))]
    {
        let _ = copia;
        Err(ErroWin32::SoNoWindows)
    }
}

/// Abre a pasta do arquivo no Explorer com ele selecionado, sem abrir nem executar o arquivo.
pub fn selecionar_no_explorer(caminho: &Path) -> Result<(), ErroWin32> {
    caminho_explorer_aceito(caminho)?;
    #[cfg(windows)]
    {
        let wide = ffi::caminho_utf16(caminho)?;
        em_thread_com(move || ffi::selecionar_item(&wide))
    }
    #[cfg(not(windows))]
    {
        Err(ErroWin32::SoNoWindows)
    }
}

/// Abre uma pasta no Explorer. Recusa o que não for pasta de verdade (nem link): o verbo
/// `explore` não existe para arquivo, então mesmo uma troca de última hora não executa nada.
pub fn abrir_pasta_no_explorer(caminho: &Path) -> Result<(), ErroWin32> {
    caminho_explorer_aceito(caminho)?;
    let meta = std::fs::symlink_metadata(caminho)
        .map_err(|_| ErroWin32::EntradaInvalida("pasta não encontrada"))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(ErroWin32::EntradaInvalida("não é pasta"));
    }
    #[cfg(windows)]
    {
        let wide = ffi::caminho_utf16(caminho)?;
        em_thread_com(move || ffi::explorar_pasta(&wide))
    }
    #[cfg(not(windows))]
    {
        Err(ErroWin32::SoNoWindows)
    }
}

/// Volume + índice do arquivo aberto (equivale a `dev` + `ino` do Unix).
pub fn identidade_arquivo(arquivo: &File) -> Result<IdentidadeArquivo, ErroWin32> {
    #[cfg(windows)]
    {
        ffi::identidade(arquivo)
    }
    #[cfg(not(windows))]
    {
        let _ = arquivo;
        Err(ErroWin32::SoNoWindows)
    }
}

/// Argumentos extras que a política da WebView2 injeta neste executável (`HKLM` e `HKCU`,
/// valor com o nome do exe e `*`). Lista vazia quando não há política.
pub fn argumentos_webview2_por_politica(nome_exe: &OsStr) -> Result<Vec<String>, ErroWin32> {
    let nome = nome_exe_aceito(nome_exe).ok_or(ErroWin32::EntradaInvalida("nome do exe"))?;
    #[cfg(windows)]
    {
        ffi::politica_webview2(&nome)
    }
    #[cfg(not(windows))]
    {
        let _ = nome;
        Err(ErroWin32::SoNoWindows)
    }
}

/// Roda `f` numa thread própria com COM inicializado (apartamento de thread única), como a
/// Shell pede, sem mexer no apartamento da thread de quem chama.
#[cfg(windows)]
fn em_thread_com<F>(f: F) -> Result<(), ErroWin32>
where
    F: FnOnce() -> Result<(), ErroWin32> + Send + 'static,
{
    std::thread::spawn(move || {
        let com = ffi::Com::iniciar()?;
        let resultado = f();
        drop(com);
        resultado
    })
    .join()
    .map_err(|_| ErroWin32::Thread)?
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi;

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn utf16_terminado_e_recusa_nul() {
        assert_eq!(texto_utf16_terminado("ab"), Ok(vec![0x61, 0x62, 0]));
        assert_eq!(texto_utf16_terminado(""), Ok(vec![0]));
        assert!(texto_utf16_terminado("a\0b").is_err());
        assert_eq!(texto_utf16_terminado("é😀").map(|v| v.len()), Ok(4));
    }

    #[test]
    fn cf_unicodetext_e_little_endian_com_teto() {
        assert_eq!(bytes_cf_unicodetext("A"), Ok(vec![0x41, 0, 0, 0]));
        assert!(bytes_cf_unicodetext("").is_err());
        assert!(bytes_cf_unicodetext(&"x".repeat(MAX_TEXTO_SENSIVEL_UTF16)).is_ok());
        assert!(bytes_cf_unicodetext(&"x".repeat(MAX_TEXTO_SENSIVEL_UTF16 + 1)).is_err());
    }

    #[test]
    fn indice_junta_alto_e_baixo() {
        assert_eq!(juntar_indice(0, 7), 7);
        assert_eq!(juntar_indice(1, 0), 1 << 32);
        assert_eq!(juntar_indice(u32::MAX, u32::MAX), u64::MAX);
    }

    #[test]
    fn explorer_so_aceita_unidade_local_limpa() {
        for ok in [r"C:\Users\ana\Downloads", r"d:\x\arquivo.pdf", "C:/a/b"] {
            assert_eq!(caminho_explorer_aceito(Path::new(ok)), Ok(()), "{ok}");
        }
        for ruim in [
            "",
            r"\\servidor\share\a",
            r"\\?\C:\a",
            r"\\.\PhysicalDrive0",
            "//servidor/a",
            r"C:\a\..\Windows",
            r"C:\a\*.exe",
            r"C:\a\b?.txt",
            "C:\\a\\\"b",
            "C:\\a\\b|c",
            "C:\\a\u{7}b",
            r"relativo\a",
            r"\sem\unidade",
            "1:\\a",
        ] {
            assert!(
                caminho_explorer_aceito(Path::new(ruim)).is_err(),
                "{ruim:?}"
            );
        }
    }

    #[test]
    fn nome_exe_so_ascii_simples() {
        assert_eq!(
            nome_exe_aceito(OsStr::new("orquestrador-desktop.exe")).as_deref(),
            Some("orquestrador-desktop.exe")
        );
        for ruim in ["", "a b.exe", r"..\x.exe", "a*.exe", &"a".repeat(129)] {
            assert_eq!(nome_exe_aceito(OsStr::new(ruim)), None, "{ruim:?}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn fora_do_windows_responde_so_no_windows() {
        assert_eq!(excluir_da_captura(1, true), Err(ErroWin32::SoNoWindows));
        assert_eq!(
            excluir_da_captura(0, true),
            Err(ErroWin32::EntradaInvalida("janela nula"))
        );
        assert_eq!(copiar_texto_sensivel("x"), Err(ErroWin32::SoNoWindows));
        assert_eq!(
            limpar_copia_se_intacta(&CopiaSensivel { sequencia: 1 }),
            Err(ErroWin32::SoNoWindows)
        );
        assert_eq!(
            selecionar_no_explorer(Path::new(r"C:\a")),
            Err(ErroWin32::SoNoWindows)
        );
        assert_eq!(
            argumentos_webview2_por_politica(OsStr::new("a.exe")),
            Err(ErroWin32::SoNoWindows)
        );
    }

    #[test]
    fn normaliza_coordenadas_em_multiplos_monitores_incluindo_negativos() {
        assert_eq!(
            normalizar_coordenada_virtual(-3840, -156, -3840, -156, 6400, 2160),
            Ok((0, 0))
        );
        assert_eq!(
            normalizar_coordenada_virtual(2559, 2003, -3840, -156, 6400, 2160),
            Ok((65_535, 65_535))
        );
        assert!(normalizar_coordenada_virtual(0, 0, 0, 0, 0, 1080).is_err());
    }

    #[test]
    fn parseia_atalhos_e_teclas_especiais() {
        assert_eq!(parsear_atalho_teclas("Enter"), Ok(vec![0x0D]));
        assert_eq!(
            parsear_atalho_teclas("Ctrl+Shift+T"),
            Ok(vec![0x11, 0x10, u16::from(b'T')])
        );
        assert_eq!(parsear_atalho_teclas("Alt+F4"), Ok(vec![0x12, 0x73]));
        assert!(parsear_atalho_teclas("").is_err());
        assert!(parsear_atalho_teclas("Ctrl+TeclaInexistente").is_err());
    }
}
