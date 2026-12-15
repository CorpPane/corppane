//! Chamadas cruas à API do Windows (`windows-sys` 0.61). Único lugar com `unsafe` no núcleo:
//! um bloco por chamada, cada um com o seu `// SAFETY:`. Nada daqui é público fora do crate.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, GetLastError, GlobalFree, HANDLE,
    HGLOBAL, HWND, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
};
use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW,
};
use windows_sys::Win32::UI::Shell::Common::ITEMIDLIST;
use windows_sys::Win32::UI::Shell::{
    ILFree, SHOpenFolderAndSelectItems, SHParseDisplayName, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SW_SHOWNORMAL, SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
};

use crate::{
    CHAVE_POLITICA_WEBVIEW2_ARGS, CopiaSensivel, ErroWin32, FORMATO_EXCLUIR_MONITOR,
    FORMATO_HISTORICO, FORMATO_NUVEM, IdentidadeArquivo, juntar_indice, texto_utf16_terminado,
};

fn ultimo_erro(funcao: &'static str) -> ErroWin32 {
    // SAFETY: `GetLastError` só lê o último erro da thread atual; não tem pré-condição.
    let codigo = unsafe { GetLastError() };
    ErroWin32::Api { funcao, codigo }
}

fn falhou(hr: i32) -> bool {
    hr < 0
}

/// Caminho em UTF-16 terminado em `NUL`, recusando `NUL` no meio.
pub(crate) fn caminho_utf16(caminho: &Path) -> Result<Vec<u16>, ErroWin32> {
    let mut wide: Vec<u16> = caminho.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(ErroWin32::EntradaInvalida("NUL no caminho"));
    }
    wide.push(0);
    Ok(wide)
}

// ── Captura de tela ─────────────────────────────────────────────────────────────────────────

pub(crate) fn definir_afinidade(hwnd: isize, excluir: bool) -> Result<(), ErroWin32> {
    let afinidade = if excluir {
        WDA_EXCLUDEFROMCAPTURE
    } else {
        WDA_NONE
    };
    let janela = hwnd as HWND;
    // SAFETY: `SetWindowDisplayAffinity` só lê o identificador; um HWND inválido ou de outro
    // processo faz a função devolver FALSE com erro, sem tocar memória nossa.
    let ok = unsafe { SetWindowDisplayAffinity(janela, afinidade) };
    if ok == 0 {
        return Err(ultimo_erro("SetWindowDisplayAffinity"));
    }
    Ok(())
}

// ── Área de transferência ───────────────────────────────────────────────────────────────────

/// Área de transferência aberta por esta thread; fecha ao sair do escopo.
struct AreaAberta;

impl AreaAberta {
    fn abrir() -> Result<Self, ErroWin32> {
        // Outro programa pode estar com ela aberta: tenta por até ~300 ms.
        for _ in 0..20 {
            // SAFETY: `OpenClipboard(NULL)` abre para a tarefa atual, sem ponteiro nosso.
            let ok = unsafe { OpenClipboard(null_mut()) };
            if ok != 0 {
                return Ok(Self);
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        Err(ultimo_erro("OpenClipboard"))
    }
}

impl Drop for AreaAberta {
    fn drop(&mut self) {
        // SAFETY: só existe `AreaAberta` depois de `OpenClipboard` ter dado certo nesta thread.
        let _ = unsafe { CloseClipboard() };
    }
}

fn registrar_formato(nome: &str) -> Result<u32, ErroWin32> {
    let wide = texto_utf16_terminado(nome)?;
    // SAFETY: `wide` é UTF-16 terminado em NUL e vive até o fim da chamada.
    let id = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
    if id == 0 {
        return Err(ultimo_erro("RegisterClipboardFormatW"));
    }
    Ok(id)
}

/// Memória global móvel com uma cópia de `bytes` (o dono passa a ser quem a receber).
fn memoria_global(bytes: &[u8]) -> Result<HGLOBAL, ErroWin32> {
    // SAFETY: `GlobalAlloc` só recebe flags e tamanho (nunca zero aqui).
    let h = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)) };
    if h.is_null() {
        return Err(ultimo_erro("GlobalAlloc"));
    }
    // SAFETY: `h` acabou de ser alocado por `GlobalAlloc` e ainda é nosso.
    let destino = unsafe { GlobalLock(h) };
    if destino.is_null() {
        let erro = ultimo_erro("GlobalLock");
        // SAFETY: `h` é nosso, não foi entregue a ninguém e não está travado.
        let _ = unsafe { GlobalFree(h) };
        return Err(erro);
    }
    // SAFETY: `destino` aponta para pelo menos `bytes.len()` bytes recém-alocados e travados,
    // que não se sobrepõem a `bytes`.
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), destino.cast::<u8>(), bytes.len()) };
    // SAFETY: `h` está travado por este `GlobalLock`; destravar não invalida o identificador.
    let _ = unsafe { GlobalUnlock(h) };
    Ok(h)
}

/// Põe `bytes` no formato dado. Com a área aberta e já esvaziada por nós.
fn por_na_area(formato: u32, bytes: &[u8], _aberta: &AreaAberta) -> Result<(), ErroWin32> {
    let h = memoria_global(bytes)?;
    // SAFETY: a área está aberta por esta thread (`_aberta`) e `h` é memória global móvel
    // destravada; se der certo, o sistema passa a ser o dono de `h`.
    let r = unsafe { SetClipboardData(formato, h as HANDLE) };
    if r.is_null() {
        let erro = ultimo_erro("SetClipboardData");
        // SAFETY: a chamada falhou, então `h` continua nosso e precisa ser liberado.
        let _ = unsafe { GlobalFree(h) };
        return Err(erro);
    }
    Ok(())
}

pub(crate) fn copiar_sensivel(texto_cf_unicode: &[u8]) -> Result<CopiaSensivel, ErroWin32> {
    let excluir = registrar_formato(FORMATO_EXCLUIR_MONITOR)?;
    let historico = registrar_formato(FORMATO_HISTORICO)?;
    let nuvem = registrar_formato(FORMATO_NUVEM)?;
    {
        let aberta = AreaAberta::abrir()?;
        // SAFETY: a área está aberta por esta thread.
        let ok = unsafe { EmptyClipboard() };
        if ok == 0 {
            return Err(ultimo_erro("EmptyClipboard"));
        }
        // As marcas primeiro: se o texto falhar, nada sensível fica na área.
        por_na_area(historico, &0u32.to_le_bytes(), &aberta)?;
        por_na_area(nuvem, &0u32.to_le_bytes(), &aberta)?;
        por_na_area(excluir, &[0u8], &aberta)?;
        por_na_area(u32::from(CF_UNICODETEXT), texto_cf_unicode, &aberta)?;
    }
    // SAFETY: `GetClipboardSequenceNumber` não tem pré-condição.
    let sequencia = unsafe { GetClipboardSequenceNumber() };
    Ok(CopiaSensivel { sequencia })
}

pub(crate) fn limpar_se_sequencia(sequencia: u32) -> Result<bool, ErroWin32> {
    // SAFETY: `GetClipboardSequenceNumber` não tem pré-condição.
    if unsafe { GetClipboardSequenceNumber() } != sequencia {
        return Ok(false);
    }
    let _aberta = AreaAberta::abrir()?;
    // SAFETY: `GetClipboardSequenceNumber` não tem pré-condição.
    if unsafe { GetClipboardSequenceNumber() } != sequencia {
        return Ok(false);
    }
    // SAFETY: a área está aberta por esta thread (`_aberta`).
    let ok = unsafe { EmptyClipboard() };
    if ok == 0 {
        return Err(ultimo_erro("EmptyClipboard"));
    }
    Ok(true)
}

// ── Explorer (COM numa thread própria) ──────────────────────────────────────────────────────

/// COM inicializado nesta thread; desfaz ao sair se fomos nós que inicializamos.
pub(crate) struct Com {
    desfazer: bool,
}

impl Com {
    pub(crate) fn iniciar() -> Result<Self, ErroWin32> {
        // SAFETY: reservado nulo e modo válido; chamado numa thread recém-criada por nós.
        let hr = unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) };
        if hr == S_OK || hr == S_FALSE {
            return Ok(Self { desfazer: true });
        }
        if hr == RPC_E_CHANGED_MODE {
            return Ok(Self { desfazer: false });
        }
        Err(ErroWin32::Hresult {
            funcao: "CoInitializeEx",
            hr,
        })
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.desfazer {
            // SAFETY: par do `CoInitializeEx` bem-sucedido desta mesma thread.
            unsafe { CoUninitialize() };
        }
    }
}

/// Lista de identificadores da Shell liberada ao sair do escopo.
struct Pidl(*mut ITEMIDLIST);

impl Drop for Pidl {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` veio de `SHParseDisplayName` e é liberado uma vez só.
            unsafe { ILFree(self.0) };
        }
    }
}

pub(crate) fn selecionar_item(caminho: &[u16]) -> Result<(), ErroWin32> {
    let mut bruto: *mut ITEMIDLIST = null_mut();
    // SAFETY: `caminho` é UTF-16 terminado em NUL; `bruto` é um ponteiro de saída válido;
    // contexto de ligação e atributos nulos são permitidos.
    let hr = unsafe { SHParseDisplayName(caminho.as_ptr(), null_mut(), &mut bruto, 0, null_mut()) };
    let pidl = Pidl(bruto);
    if falhou(hr) || pidl.0.is_null() {
        return Err(ErroWin32::Hresult {
            funcao: "SHParseDisplayName",
            hr,
        });
    }
    // SAFETY: com `cidl = 0`, `pidl` é o item completo: a Shell abre a pasta dele e o seleciona,
    // sem executar nada. `pidl` segue vivo até o fim do escopo.
    let hr = unsafe { SHOpenFolderAndSelectItems(pidl.0, 0, null(), 0) };
    if falhou(hr) {
        return Err(ErroWin32::Hresult {
            funcao: "SHOpenFolderAndSelectItems",
            hr,
        });
    }
    Ok(())
}

pub(crate) fn explorar_pasta(caminho: &[u16]) -> Result<(), ErroWin32> {
    let verbo = texto_utf16_terminado("explore")?;
    // SAFETY: verbo e caminho são UTF-16 terminados em NUL e vivem até o fim da chamada;
    // janela, parâmetros e diretório nulos são permitidos.
    let r = unsafe {
        ShellExecuteW(
            null_mut(),
            verbo.as_ptr(),
            caminho.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    // Documentado: valor maior que 32 é sucesso; o resto é código de erro.
    let codigo = r as isize;
    if codigo <= 32 {
        return Err(ErroWin32::Api {
            funcao: "ShellExecuteW(explore)",
            codigo: u32::try_from(codigo).unwrap_or(0),
        });
    }
    Ok(())
}

// ── Identidade de arquivo ───────────────────────────────────────────────────────────────────

pub(crate) fn identidade(arquivo: &File) -> Result<IdentidadeArquivo, ErroWin32> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let handle = arquivo.as_raw_handle() as HANDLE;
    // SAFETY: `handle` pertence a `arquivo`, que segue aberto durante a chamada; `info` é uma
    // estrutura de saída válida e do tamanho certo.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(ultimo_erro("GetFileInformationByHandle"));
    }
    Ok(IdentidadeArquivo {
        volume: info.dwVolumeSerialNumber,
        indice: juntar_indice(info.nFileIndexHigh, info.nFileIndexLow),
    })
}

// ── Política da WebView2 ────────────────────────────────────────────────────────────────────

/// Lê um `REG_SZ`; `Ok(None)` se a chave ou o valor não existem.
fn ler_texto_registro(
    raiz: HKEY,
    subchave: &[u16],
    valor: &[u16],
) -> Result<Option<String>, ErroWin32> {
    let mut tamanho: u32 = 0;
    for _ in 0..4 {
        // SAFETY: textos UTF-16 terminados em NUL; tipo e dados nulos pedem só o tamanho.
        let r = unsafe {
            RegGetValueW(
                raiz,
                subchave.as_ptr(),
                valor.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                null_mut(),
                &mut tamanho,
            )
        };
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if r != ERROR_SUCCESS {
            return Err(ErroWin32::Api {
                funcao: "RegGetValueW",
                codigo: r,
            });
        }
        let unidades = usize::try_from(tamanho).unwrap_or(0).div_ceil(2).max(1);
        let mut buf = vec![0u16; unidades];
        let mut cabe = u32::try_from(unidades * 2).unwrap_or(u32::MAX);
        // SAFETY: `buf` tem `cabe` bytes graváveis e vive até o fim da chamada.
        let r = unsafe {
            RegGetValueW(
                raiz,
                subchave.as_ptr(),
                valor.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast::<c_void>(),
                &mut cabe,
            )
        };
        if r == ERROR_MORE_DATA {
            tamanho = cabe;
            continue;
        }
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if r != ERROR_SUCCESS {
            return Err(ErroWin32::Api {
                funcao: "RegGetValueW",
                codigo: r,
            });
        }
        let usados = (usize::try_from(cabe).unwrap_or(0) / 2).min(buf.len());
        let texto = String::from_utf16_lossy(&buf[..usados]);
        return Ok(Some(texto.trim_end_matches('\0').to_string()));
    }
    Err(ErroWin32::Api {
        funcao: "RegGetValueW",
        codigo: ERROR_MORE_DATA,
    })
}

pub(crate) fn politica_webview2(nome_exe: &str) -> Result<Vec<String>, ErroWin32> {
    let subchave = texto_utf16_terminado(CHAVE_POLITICA_WEBVIEW2_ARGS)?;
    let mut achados = Vec::new();
    for raiz in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        for valor in [nome_exe, "*"] {
            let valor = texto_utf16_terminado(valor)?;
            if let Some(texto) = ler_texto_registro(raiz, &subchave, &valor)? {
                achados.push(texto);
            }
        }
    }
    Ok(achados)
}
