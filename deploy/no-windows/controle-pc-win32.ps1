param(
  [string]$AcaoJson = "",
  [string]$AcaoBase64 = ""
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

$codigoCs = @"
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace CorpPaneWin32 {
    [StructLayout(LayoutKind.Sequential)]
    public struct POINT {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MOUSEINPUT {
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KEYBDINPUT {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct HARDWAREINPUT {
        public uint uMsg;
        public ushort wParamL;
        public ushort wParamH;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct INPUTUNION {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
        [FieldOffset(0)] public HARDWAREINPUT hi;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct INPUT {
        public uint type;
        public INPUTUNION u;
    }

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    public static class Native {
        public const uint INPUT_MOUSE = 0;
        public const uint INPUT_KEYBOARD = 1;

        public const uint MOUSEEVENTF_MOVE = 0x0001;
        public const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
        public const uint MOUSEEVENTF_LEFTUP = 0x0004;
        public const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
        public const uint MOUSEEVENTF_RIGHTUP = 0x0010;
        public const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
        public const uint MOUSEEVENTF_MIDDLEUP = 0x0040;
        public const uint MOUSEEVENTF_WHEEL = 0x0800;
        public const uint MOUSEEVENTF_HWHEEL = 0x1000;
        public const uint MOUSEEVENTF_VIRTUALDESK = 0x4000;
        public const uint MOUSEEVENTF_ABSOLUTE = 0x8000;

        public const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
        public const uint KEYEVENTF_KEYUP = 0x0002;
        public const uint KEYEVENTF_UNICODE = 0x0004;

        public const int SM_XVIRTUALSCREEN = 76;
        public const int SM_YVIRTUALSCREEN = 77;
        public const int SM_CXVIRTUALSCREEN = 78;
        public const int SM_CYVIRTUALSCREEN = 79;

        public const int SW_RESTORE = 9;

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool SetProcessDpiAwarenessContext(IntPtr value);

        [DllImport("user32.dll")]
        public static extern bool SetProcessDPIAware();

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool GetCursorPos(out POINT lpPoint);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool SetCursorPos(int X, int Y);

        [DllImport("user32.dll")]
        public static extern int GetSystemMetrics(int nIndex);

        [DllImport("user32.dll")]
        public static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        public static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        public static extern bool IsIconic(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetWindowTextLengthW(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

        [DllImport("user32.dll")]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        public static void AtivarDpi() {
            try {
                if (!SetProcessDpiAwarenessContext(new IntPtr(-4))) {
                    SetProcessDPIAware();
                }
            } catch {
                try { SetProcessDPIAware(); } catch { }
            }
        }

        public static POINT LerCursor() {
            POINT pt;
            GetCursorPos(out pt);
            return pt;
        }

        public static RECT LimitesVirtuais() {
            RECT r;
            r.Left = GetSystemMetrics(SM_XVIRTUALSCREEN);
            r.Top = GetSystemMetrics(SM_YVIRTUALSCREEN);
            r.Right = r.Left + Math.Max(1, GetSystemMetrics(SM_CXVIRTUALSCREEN));
            r.Bottom = r.Top + Math.Max(1, GetSystemMetrics(SM_CYVIRTUALSCREEN));
            return r;
        }

        public static void MoverMouse(int x, int y) {
            RECT v = LimitesVirtuais();
            int w = Math.Max(1, v.Right - v.Left);
            int h = Math.Max(1, v.Bottom - v.Top);
            int nx = (int)Math.Round(((double)(x - v.Left) * 65535.0) / Math.Max(1, w - 1));
            int ny = (int)Math.Round(((double)(y - v.Top) * 65535.0) / Math.Max(1, h - 1));
            nx = Math.Max(0, Math.Min(65535, nx));
            ny = Math.Max(0, Math.Min(65535, ny));

            INPUT[] inp = new INPUT[1];
            inp[0].type = INPUT_MOUSE;
            inp[0].u.mi = new MOUSEINPUT {
                dx = nx,
                dy = ny,
                dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK
            };
            SendInput(1, inp, Marshal.SizeOf(typeof(INPUT)));
            POINT atual = LerCursor();
            if (Math.Abs(atual.X - x) > 1 || Math.Abs(atual.Y - y) > 1) {
                SetCursorPos(x, y);
            }
        }

        public static void BotaoMouse(string botao, bool baixo) {
            uint flag;
            string b = (botao ?? "esquerdo").Trim().ToLowerInvariant();
            if (b == "direito" || b == "right") {
                flag = baixo ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
            } else if (b == "meio" || b == "middle") {
                flag = baixo ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
            } else {
                flag = baixo ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
            }
            INPUT[] inp = new INPUT[1];
            inp[0].type = INPUT_MOUSE;
            inp[0].u.mi = new MOUSEINPUT { dwFlags = flag };
            if (SendInput(1, inp, Marshal.SizeOf(typeof(INPUT))) == 0) {
                throw new InvalidOperationException("SendInput mouse falhou: " + Marshal.GetLastWin32Error());
            }
        }

        public static void ClicarMouse(string botao, int cliques) {
            int n = Math.Max(1, Math.Min(3, cliques));
            for (int i = 0; i < n; i++) {
                BotaoMouse(botao, true);
                System.Threading.Thread.Sleep(25);
                BotaoMouse(botao, false);
                if (i + 1 < n) System.Threading.Thread.Sleep(55);
            }
        }

        public static void RolarMouse(int deltaY, int deltaX) {
            if (deltaY != 0) {
                INPUT[] inp = new INPUT[1];
                inp[0].type = INPUT_MOUSE;
                inp[0].u.mi = new MOUSEINPUT {
                    mouseData = unchecked((uint)deltaY),
                    dwFlags = MOUSEEVENTF_WHEEL
                };
                SendInput(1, inp, Marshal.SizeOf(typeof(INPUT)));
            }
            if (deltaX != 0) {
                INPUT[] inp = new INPUT[1];
                inp[0].type = INPUT_MOUSE;
                inp[0].u.mi = new MOUSEINPUT {
                    mouseData = unchecked((uint)deltaX),
                    dwFlags = MOUSEEVENTF_HWHEEL
                };
                SendInput(1, inp, Marshal.SizeOf(typeof(INPUT)));
            }
        }

        private static bool EhEstendida(ushort vk) {
            switch (vk) {
                case 0x21: case 0x22: case 0x23: case 0x24:
                case 0x25: case 0x26: case 0x27: case 0x28:
                case 0x2D: case 0x2E:
                case 0x5B: case 0x5C:
                    return true;
                default:
                    return false;
            }
        }

        public static void EnviarVk(ushort vk, bool soltar) {
            uint flags = EhEstendida(vk) ? KEYEVENTF_EXTENDEDKEY : 0;
            if (soltar) flags |= KEYEVENTF_KEYUP;
            INPUT[] inp = new INPUT[1];
            inp[0].type = INPUT_KEYBOARD;
            inp[0].u.ki = new KEYBDINPUT { wVk = vk, dwFlags = flags };
            if (SendInput(1, inp, Marshal.SizeOf(typeof(INPUT))) == 0) {
                throw new InvalidOperationException("SendInput teclado falhou: " + Marshal.GetLastWin32Error());
            }
        }

        public static void DigitarUnicode(string texto) {
            if (string.IsNullOrEmpty(texto)) return;
            var lista = new List<INPUT>(texto.Length * 2);
            for (int i = 0; i < texto.Length; i++) {
                char c = texto[i];
                if (c == '\r') continue;
                if (c == '\n') {
                    INPUT d = new INPUT { type = INPUT_KEYBOARD };
                    d.u.ki = new KEYBDINPUT { wVk = 0x0D };
                    INPUT u = new INPUT { type = INPUT_KEYBOARD };
                    u.u.ki = new KEYBDINPUT { wVk = 0x0D, dwFlags = KEYEVENTF_KEYUP };
                    lista.Add(d);
                    lista.Add(u);
                    continue;
                }
                INPUT down = new INPUT { type = INPUT_KEYBOARD };
                down.u.ki = new KEYBDINPUT { wScan = (ushort)c, dwFlags = KEYEVENTF_UNICODE };
                INPUT up = new INPUT { type = INPUT_KEYBOARD };
                up.u.ki = new KEYBDINPUT { wScan = (ushort)c, dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP };
                lista.Add(down);
                lista.Add(up);
            }
            if (lista.Count == 0) return;
            INPUT[] arr = lista.ToArray();
            if (SendInput((uint)arr.Length, arr, Marshal.SizeOf(typeof(INPUT))) == 0) {
                throw new InvalidOperationException("SendInput unicode falhou: " + Marshal.GetLastWin32Error());
            }
        }

        public static string LerTitulo(IntPtr hWnd) {
            int len = GetWindowTextLengthW(hWnd);
            if (len <= 0) return "";
            StringBuilder sb = new StringBuilder(len + 2);
            GetWindowTextW(hWnd, sb, sb.Capacity);
            return sb.ToString();
        }

        public static string NomeProcesso(uint pid) {
            if (pid == 0) return "";
            try {
                return Process.GetProcessById((int)pid).ProcessName;
            } catch {
                return "";
            }
        }

        public static List<Dictionary<string, object>> ListarJanelas(int limite) {
            var saida = new List<Dictionary<string, object>>();
            IntPtr ativa = GetForegroundWindow();
            EnumWindows((hWnd, lParam) => {
                if (saida.Count >= limite) return false;
                if (!IsWindowVisible(hWnd)) return true;
                string titulo = LerTitulo(hWnd);
                if (string.IsNullOrWhiteSpace(titulo)) return true;
                RECT rc;
                if (!GetWindowRect(hWnd, out rc)) return true;
                int w = rc.Right - rc.Left;
                int h = rc.Bottom - rc.Top;
                if (w <= 0 || h <= 0) return true;
                uint pid = 0;
                GetWindowThreadProcessId(hWnd, out pid);
                saida.Add(new Dictionary<string, object> {
                    { "hwnd", hWnd.ToInt64() },
                    { "titulo", titulo },
                    { "processo", NomeProcesso(pid) },
                    { "pid", (long)pid },
                    { "ativa", hWnd == ativa },
                    { "x", rc.Left },
                    { "y", rc.Top },
                    { "largura", w },
                    { "altura", h }
                });
                return true;
            }, IntPtr.Zero);
            return saida;
        }

        public static Dictionary<string, object> DescreverJanela(IntPtr hWnd) {
            if (hWnd == IntPtr.Zero) return null;
            RECT rc;
            GetWindowRect(hWnd, out rc);
            uint pid = 0;
            GetWindowThreadProcessId(hWnd, out pid);
            return new Dictionary<string, object> {
                { "hwnd", hWnd.ToInt64() },
                { "titulo", LerTitulo(hWnd) },
                { "processo", NomeProcesso(pid) },
                { "pid", (long)pid },
                { "x", rc.Left },
                { "y", rc.Top },
                { "largura", rc.Right - rc.Left },
                { "altura", rc.Bottom - rc.Top }
            };
        }

        private static ImageCodecInfo ObterCodecJpeg() {
            foreach (var c in ImageCodecInfo.GetImageEncoders()) {
                if (c.FormatID == ImageFormat.Jpeg.Guid) return c;
            }
            return null;
        }

        public static Dictionary<string, object> Capturar(int x, int y, int w, int h, int maxLargura, int qualidade, string arquivoSaida, int maxBytesB64) {
            if (!string.IsNullOrWhiteSpace(arquivoSaida)) {
                string saidaTrim = arquivoSaida.Trim();
                if (saidaTrim.StartsWith("\\\\") || saidaTrim.StartsWith("//") || saidaTrim.Contains("//")) {
                    throw new ArgumentException("arquivoSaida UNC ou com // não permitido.");
                }
                foreach (string seg in saidaTrim.Split(new[] { '\\', '/' })) {
                    if (seg == "..") {
                        throw new ArgumentException("arquivoSaida com travessia '..' não permitido.");
                    }
                }
                string ext = Path.GetExtension(saidaTrim).ToLowerInvariant();
                if (ext != ".jpg" && ext != ".jpeg") {
                    throw new ArgumentException("arquivoSaida deve terminar em .jpg ou .jpeg.");
                }
                arquivoSaida = saidaTrim;
            }
            RECT vs = LimitesVirtuais();
            int cx1 = Math.Max(vs.Left, Math.Min(vs.Right - 1, x));
            int cy1 = Math.Max(vs.Top, Math.Min(vs.Bottom - 1, y));
            int cx2 = Math.Max(cx1 + 1, Math.Min(vs.Right, x + Math.Max(1, w)));
            int cy2 = Math.Max(cy1 + 1, Math.Min(vs.Bottom, y + Math.Max(1, h)));
            x = cx1;
            y = cy1;
            w = Math.Max(1, Math.Min(7680, cx2 - cx1));
            h = Math.Max(1, Math.Min(4320, cy2 - cy1));
            if (maxLargura > 3840) maxLargura = 3840;

            using (var bmp = new Bitmap(w, h, PixelFormat.Format24bppRgb)) {
                using (var g = Graphics.FromImage(bmp)) {
                    g.CopyFromScreen(x, y, 0, 0, new Size(w, h), CopyPixelOperation.SourceCopy);
                }
                Bitmap alvo = bmp;
                bool alocouAlvo = false;
                if (maxLargura > 0 && bmp.Width > maxLargura) {
                    int novoH = Math.Min(4320, Math.Max(1, (int)Math.Round((double)bmp.Height * maxLargura / bmp.Width)));
                    alvo = new Bitmap(maxLargura, novoH, PixelFormat.Format24bppRgb);
                    alocouAlvo = true;
                    using (var g2 = Graphics.FromImage(alvo)) {
                        g2.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g2.DrawImage(bmp, 0, 0, maxLargura, novoH);
                    }
                }
                try {
                    byte[] bytesImg = null;
                    int qualAtual = Math.Max(30, Math.Min(95, qualidade));
                    var codec = ObterCodecJpeg();
                    if (codec != null) {
                        while (true) {
                            using (var ms = new MemoryStream()) {
                                using (var ep = new EncoderParameters(1)) {
                                    ep.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)qualAtual);
                                    alvo.Save(ms, codec, ep);
                                }
                                bytesImg = ms.ToArray();
                            }
                            if (bytesImg.Length <= maxBytesB64 || qualAtual <= 30) break;
                            qualAtual -= 15;
                        }
                    } else {
                        using (var ms = new MemoryStream()) {
                            alvo.Save(ms, ImageFormat.Png);
                            bytesImg = ms.ToArray();
                        }
                    }
                    string destino = arquivoSaida;
                    if (string.IsNullOrWhiteSpace(destino)) {
                        string dir = Path.Combine(Path.GetTempPath(), "corppane-prints");
                        Directory.CreateDirectory(dir);
                        destino = Path.Combine(dir, "tela-" + DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + ".jpg");
                    } else {
                        string pai = Path.GetDirectoryName(Path.GetFullPath(destino));
                        if (!string.IsNullOrEmpty(pai)) Directory.CreateDirectory(pai);
                    }
                    File.WriteAllBytes(destino, bytesImg);
                    string b64 = bytesImg.Length <= maxBytesB64
                        ? "data:image/jpeg;base64," + Convert.ToBase64String(bytesImg)
                        : null;
                    return new Dictionary<string, object> {
                        { "ok", true },
                        { "formato", "jpeg" },
                        { "largura", alvo.Width },
                        { "altura", alvo.Height },
                        { "bytes", bytesImg.Length },
                        { "qualidade", qualAtual },
                        { "caminho", destino },
                        { "imagem_base64", b64 }
                    };
                } finally {
                    if (alocouAlvo) alvo.Dispose();
                }
            }
        }
    }
}
"@

Add-Type -TypeDefinition $codigoCs -ReferencedAssemblies System.Drawing, System.Windows.Forms
[CorpPaneWin32.Native]::AtivarDpi()

function Resolver-Vk([string]$nome) {
  $n = ([string]$nome).Trim()
  if (-not $n) { throw "Tecla vazia." }
  switch ($n.ToLowerInvariant()) {
    "ctrl" { return [uint16]0x11 }
    "control" { return [uint16]0x11 }
    "alt" { return [uint16]0x12 }
    "shift" { return [uint16]0x10 }
    "win" { return [uint16]0x5B }
    "meta" { return [uint16]0x5B }
    "cmd" { return [uint16]0x5B }
    "enter" { return [uint16]0x0D }
    "return" { return [uint16]0x0D }
    "tab" { return [uint16]0x09 }
    "escape" { return [uint16]0x1B }
    "esc" { return [uint16]0x1B }
    "backspace" { return [uint16]0x08 }
    "delete" { return [uint16]0x2E }
    "del" { return [uint16]0x2E }
    "space" { return [uint16]0x20 }
    "espaco" { return [uint16]0x20 }
    "insert" { return [uint16]0x2D }
    "home" { return [uint16]0x24 }
    "end" { return [uint16]0x23 }
    "pageup" { return [uint16]0x21 }
    "pagedown" { return [uint16]0x22 }
    "up" { return [uint16]0x26 }
    "arrowup" { return [uint16]0x26 }
    "down" { return [uint16]0x28 }
    "arrowdown" { return [uint16]0x28 }
    "left" { return [uint16]0x25 }
    "arrowleft" { return [uint16]0x25 }
    "right" { return [uint16]0x27 }
    "arrowright" { return [uint16]0x27 }
    "capslock" { return [uint16]0x14 }
    "printscreen" { return [uint16]0x2C }
  }
  if ($n -match '^[Ff](\d{1,2})$') {
    $fnum = [int]$Matches[1]
    if ($fnum -ge 1 -and $fnum -le 24) { return [uint16](0x6F + $fnum) }
  }
  if ($n.Length -eq 1) {
    $ch = $n.ToUpperInvariant()[0]
    if (($ch -ge [char]'A' -and $ch -le [char]'Z') -or ($ch -ge [char]'0' -and $ch -le [char]'9')) {
      return [uint16][int]$ch
    }
  }
  throw "Tecla não mapeada para Win32 VK: '$n'"
}

function Obter-EstadoTela {
  $vs = [CorpPaneWin32.Native]::LimitesVirtuais()
  $pt = [CorpPaneWin32.Native]::LerCursor()
  $ativa = [CorpPaneWin32.Native]::GetForegroundWindow()
  $telas = @()
  $idx = 0
  foreach ($scr in [System.Windows.Forms.Screen]::AllScreens) {
    $telas += [ordered]@{
      indice = $idx
      nome = $scr.DeviceName
      primario = [bool]$scr.Primary
      x = $scr.Bounds.X
      y = $scr.Bounds.Y
      largura = $scr.Bounds.Width
      altura = $scr.Bounds.Height
    }
    $idx++
  }
  return [ordered]@{
    ok = $true
    tela_virtual = [ordered]@{
      x = $vs.Left
      y = $vs.Top
      largura = $vs.Right - $vs.Left
      altura = $vs.Bottom - $vs.Top
    }
    monitores = $telas
    cursor = [ordered]@{ x = $pt.X; y = $pt.Y }
    janela_ativa = [CorpPaneWin32.Native]::DescreverJanela($ativa)
  }
}

function Executar-Acao($req) {
  if ([Environment]::GetEnvironmentVariable("CORPPANE_TELA_DESATIVADA") -eq "1") {
    return [ordered]@{ ok = $false; erro = "Controle visual do PC desativado por CORPPANE_TELA_DESATIVADA=1." }
  }
  $op = ([string]$req.operacao).Trim().ToLowerInvariant()
  if (-not $op) { $op = "estado" }

  switch ($op) {
    "estado" {
      return Obter-EstadoTela
    }
    "janelas" {
      $limite = if ($req.limite) { [Math]::Min(100, [Math]::Max(1, [int]$req.limite)) } else { 40 }
      $lista = [CorpPaneWin32.Native]::ListarJanelas($limite)
      return [ordered]@{ ok = $true; total = $lista.Count; janelas = $lista }
    }
    "focar" {
      $alvoHwnd = [IntPtr]::Zero
      if ($req.hwnd) {
        $alvoHwnd = [IntPtr]([int64]$req.hwnd)
      } else {
        $lista = [CorpPaneWin32.Native]::ListarJanelas(80)
        $tituloBusca = if ($req.titulo) { ([string]$req.titulo).Trim().ToLowerInvariant() } else { "" }
        $procBusca = if ($req.processo) { ([string]$req.processo).Trim().ToLowerInvariant() -replace '\.exe$','' } else { "" }
        foreach ($j in $lista) {
          $matchTit = $tituloBusca -and ([string]$j["titulo"]).ToLowerInvariant().Contains($tituloBusca)
          $matchProc = $procBusca -and ([string]$j["processo"]).ToLowerInvariant() -eq $procBusca
          if ($matchTit -or $matchProc) {
            $alvoHwnd = [IntPtr]([int64]$j["hwnd"])
            break
          }
        }
      }
      if ($alvoHwnd -eq [IntPtr]::Zero) {
        return [ordered]@{ ok = $false; erro = "Janela alvo não encontrada para focar." }
      }
      if ([CorpPaneWin32.Native]::IsIconic($alvoHwnd)) {
        [void][CorpPaneWin32.Native]::ShowWindow($alvoHwnd, [CorpPaneWin32.Native]::SW_RESTORE)
      }
      [void][CorpPaneWin32.Native]::SetForegroundWindow($alvoHwnd)
      Start-Sleep -Milliseconds 60
      return [ordered]@{ ok = $true; focada = [CorpPaneWin32.Native]::DescreverJanela($alvoHwnd) }
    }
    "abrir_app" {
      $app = ([string]$req.app).Trim()
      if (-not $app -or $app.Length -gt 500) {
        return [ordered]@{ ok = $false; erro = "Informe app (1..500 chars) para abrir_app." }
      }
      if ($app -match '^[a-zA-Z][a-zA-Z0-9+.-]*://' -or $app -match '^[a-zA-Z]{2,}:') {
        return [ordered]@{ ok = $false; erro = "URLs e esquemas de URI são bloqueados em abrir_app." }
      }
      if ($app.StartsWith("\\") -or $app.StartsWith("//") -or $app.Contains("//") -or (($app -split '[\\/]+') -contains '..')) {
        return [ordered]@{ ok = $false; erro = "Caminho UNC ou travessia '..' bloqueado em abrir_app." }
      }
      $nomeArq = ([System.IO.Path]::GetFileName($app)).Trim().ToLowerInvariant()
      $baseNome = [System.IO.Path]::GetFileNameWithoutExtension($nomeArq)
      $bloqueados = @("cmd", "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32")
      if (($bloqueados -contains $nomeArq) -or ($bloqueados -contains $baseNome)) {
        return [ordered]@{ ok = $false; erro = "Shell ou utilitário bloqueado em abrir_app: $baseNome" }
      }
      if ($req.cwd) {
        $cwdStr = ([string]$req.cwd).Trim()
        if ($cwdStr.StartsWith("\\") -or $cwdStr.StartsWith("//") -or (($cwdStr -split '[\\/]+') -contains '..')) {
          return [ordered]@{ ok = $false; erro = "cwd inválido em abrir_app." }
        }
      }
      $psi = New-Object System.Diagnostics.ProcessStartInfo
      $psi.FileName = $app
      $psi.UseShellExecute = $false
      if ($req.argumentos) { $psi.Arguments = [string]$req.argumentos }
      if ($req.cwd) { $psi.WorkingDirectory = [string]$req.cwd }
      $proc = [System.Diagnostics.Process]::Start($psi)
      return [ordered]@{
        ok = $true
        app = $app
        pid = if ($proc) { $proc.Id } else { $null }
      }
    }
    { $_ -eq "capturar" -or $_ -eq "print" } {
      $rx = 0; $ry = 0; $rw = 0; $rh = 0
      if ($req.x -ne $null -and $req.y -ne $null -and $req.largura -and $req.altura) {
        $rx = [int]$req.x; $ry = [int]$req.y
        $rw = [Math]::Max(1, [int]$req.largura)
        $rh = [Math]::Max(1, [int]$req.altura)
      } elseif ($req.janela_ativa -eq $true) {
        $ativa = [CorpPaneWin32.Native]::GetForegroundWindow()
        $d = [CorpPaneWin32.Native]::DescreverJanela($ativa)
        if (-not $d -or $d["largura"] -le 0 -or $d["altura"] -le 0) {
          return [ordered]@{ ok = $false; erro = "Janela ativa sem área válida para captura." }
        }
        $rx = [int]$d["x"]; $ry = [int]$d["y"]; $rw = [int]$d["largura"]; $rh = [int]$d["altura"]
      } elseif ([string]$req.monitor -eq "todos") {
        $vs = [CorpPaneWin32.Native]::LimitesVirtuais()
        $rx = $vs.Left; $ry = $vs.Top; $rw = $vs.Right - $vs.Left; $rh = $vs.Bottom - $vs.Top
      } elseif ($req.monitor -ne $null -and $req.monitor -ne "") {
        $telas = [System.Windows.Forms.Screen]::AllScreens
        $mIdx = [int]$req.monitor
        if ($mIdx -lt 0 -or $mIdx -ge $telas.Length) {
          return [ordered]@{ ok = $false; erro = "Índice de monitor inválido: $mIdx" }
        }
        $b = $telas[$mIdx].Bounds
        $rx = $b.X; $ry = $b.Y; $rw = $b.Width; $rh = $b.Height
      } else {
        $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        $rx = $b.X; $ry = $b.Y; $rw = $b.Width; $rh = $b.Height
      }
      $maxLarg = if ($req.max_largura) { [Math]::Min(3840, [Math]::Max(160, [int]$req.max_largura)) } else { 1280 }
      $qual = if ($req.qualidade) { [int]$req.qualidade } else { 72 }
      $saida = if ($req.arquivo_saida) { [string]$req.arquivo_saida } else { "" }
      $maxBytes = if ($req.sem_base64 -eq $true) { 0 } else { 42000 }
      $res = [CorpPaneWin32.Native]::Capturar($rx, $ry, $rw, $rh, $maxLarg, $qual, $saida, $maxBytes)
      return $res
    }
    "mover" {
      if ($req.x -eq $null -or $req.y -eq $null) {
        return [ordered]@{ ok = $false; erro = "Informe x e y para mover o mouse." }
      }
      $x = [int]$req.x; $y = [int]$req.y
      [CorpPaneWin32.Native]::MoverMouse($x, $y)
      $pt = [CorpPaneWin32.Native]::LerCursor()
      return [ordered]@{ ok = $true; cursor = [ordered]@{ x = $pt.X; y = $pt.Y } }
    }
    "clicar" {
      if ($req.x -ne $null -and $req.y -ne $null) {
        [CorpPaneWin32.Native]::MoverMouse([int]$req.x, [int]$req.y)
        Start-Sleep -Milliseconds 15
      }
      $botao = if ($req.botao) { [string]$req.botao } else { "esquerdo" }
      $cliques = if ($req.duplo -eq $true) { 2 } elseif ($req.cliques) { [int]$req.cliques } else { 1 }
      [CorpPaneWin32.Native]::ClicarMouse($botao, $cliques)
      $pt = [CorpPaneWin32.Native]::LerCursor()
      return [ordered]@{ ok = $true; botao = $botao; cliques = $cliques; cursor = [ordered]@{ x = $pt.X; y = $pt.Y } }
    }
    "arrastar" {
      if ($req.x -eq $null -or $req.y -eq $null -or $req.para_x -eq $null -or $req.para_y -eq $null) {
        return [ordered]@{ ok = $false; erro = "Informe x, y, para_x e para_y para arrastar." }
      }
      $x1 = [int]$req.x; $y1 = [int]$req.y
      $x2 = [int]$req.para_x; $y2 = [int]$req.para_y
      $passos = if ($req.passos) { [Math]::Min(60, [Math]::Max(2, [int]$req.passos)) } else { 12 }
      $botao = if ($req.botao) { [string]$req.botao } else { "esquerdo" }
      [CorpPaneWin32.Native]::MoverMouse($x1, $y1)
      Start-Sleep -Milliseconds 20
      [CorpPaneWin32.Native]::BotaoMouse($botao, $true)
      for ($i = 1; $i -le $passos; $i++) {
        $px = [int][Math]::Round($x1 + (($x2 - $x1) * $i / $passos))
        $py = [int][Math]::Round($y1 + (($y2 - $y1) * $i / $passos))
        [CorpPaneWin32.Native]::MoverMouse($px, $py)
        Start-Sleep -Milliseconds 12
      }
      [CorpPaneWin32.Native]::BotaoMouse($botao, $false)
      $pt = [CorpPaneWin32.Native]::LerCursor()
      return [ordered]@{ ok = $true; de = [ordered]@{ x = $x1; y = $y1 }; para = [ordered]@{ x = $pt.X; y = $pt.Y } }
    }
    "rolar" {
      if ($req.x -ne $null -and $req.y -ne $null) {
        [CorpPaneWin32.Native]::MoverMouse([int]$req.x, [int]$req.y)
      }
      $dy = if ($req.dy -ne $null) { [int]$req.dy } else { -360 }
      $dx = if ($req.dx -ne $null) { [int]$req.dx } else { 0 }
      [CorpPaneWin32.Native]::RolarMouse($dy, $dx)
      return [ordered]@{ ok = $true; dy = $dy; dx = $dx }
    }
    "digitar" {
      $texto = [string]$req.texto
      if (-not $texto -or $texto.Length -gt 16000) {
        return [ordered]@{ ok = $false; erro = "Informe texto (1..16000 chars) para digitar." }
      }
      [CorpPaneWin32.Native]::DigitarUnicode($texto)
      if ($req.enviar -eq $true) {
        [CorpPaneWin32.Native]::EnviarVk(0x0D, $false)
        [CorpPaneWin32.Native]::EnviarVk(0x0D, $true)
      }
      return [ordered]@{ ok = $true; caracteres = $texto.Length; enviado = [bool]($req.enviar -eq $true) }
    }
    "tecla" {
      $combo = ([string]$req.tecla).Trim()
      if (-not $combo) {
        return [ordered]@{ ok = $false; erro = "Informe tecla (ex.: Enter, Ctrl+c, Alt+Tab)." }
      }
      $partes = @($combo -split '\+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
      $vks = @($partes | ForEach-Object { Resolver-Vk $_ })
      if ($vks.Count -eq 1) {
        [CorpPaneWin32.Native]::EnviarVk($vks[0], $false)
        Start-Sleep -Milliseconds 15
        [CorpPaneWin32.Native]::EnviarVk($vks[0], $true)
      } else {
        $mods = $vks[0..($vks.Count - 2)]
        $principal = $vks[$vks.Count - 1]
        foreach ($m in $mods) {
          [CorpPaneWin32.Native]::EnviarVk($m, $false)
          Start-Sleep -Milliseconds 12
        }
        [CorpPaneWin32.Native]::EnviarVk($principal, $false)
        Start-Sleep -Milliseconds 20
        [CorpPaneWin32.Native]::EnviarVk($principal, $true)
        for ($i = $mods.Count - 1; $i -ge 0; $i--) {
          Start-Sleep -Milliseconds 12
          [CorpPaneWin32.Native]::EnviarVk($mods[$i], $true)
        }
      }
      return [ordered]@{ ok = $true; tecla = $combo; codigos = $vks }
    }
    "area_transferencia" {
      $modo = if ($req.modo) { ([string]$req.modo).Trim().ToLowerInvariant() } else { "ler" }
      if ($modo -eq "escrever") {
        $txt = [string]$req.texto
        if ($txt.Length -gt 32768) {
          return [ordered]@{ ok = $false; erro = "Texto excede 32 KiB na área de transferência." }
        }
        [System.Windows.Forms.Clipboard]::SetText($txt)
        return [ordered]@{ ok = $true; modo = "escrever"; tamanho = $txt.Length }
      }
      $lido = if ([System.Windows.Forms.Clipboard]::ContainsText()) { [System.Windows.Forms.Clipboard]::GetText() } else { "" }
      if ($lido.Length -gt 16000) { $lido = $lido.Substring(0, 16000) }
      return [ordered]@{ ok = $true; modo = "ler"; texto = $lido }
    }
    default {
      return [ordered]@{ ok = $false; erro = "Operação desconhecida em controle-pc-win32: $op" }
    }
  }
}

function Responder($obj) {
  $json = $obj | ConvertTo-Json -Compress -Depth 8
  [Console]::Out.WriteLine($json)
  [Console]::Out.Flush()
}

if ($AcaoBase64) {
  try {
    $jsonDecodificado = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($AcaoBase64))
    $req = $jsonDecodificado | ConvertFrom-Json
    $res = Executar-Acao $req
    Responder $res
  } catch {
    Responder ([ordered]@{ ok = $false; erro = $_.Exception.Message })
    exit 1
  }
  exit 0
}

if ($AcaoJson) {
  try {
    $req = $AcaoJson | ConvertFrom-Json
    $res = Executar-Acao $req
    Responder $res
  } catch {
    Responder ([ordered]@{ ok = $false; erro = $_.Exception.Message })
    exit 1
  }
  exit 0
}

$leitorStdin = [System.IO.StreamReader]::new([Console]::OpenStandardInput(), [System.Text.UTF8Encoding]::new($false))
while ($true) {
  $linha = $leitorStdin.ReadLine()
  if ($null -eq $linha) { break }
  $aparada = $linha.Trim([char]0xFEFF, [char]' ', [char]"`t", [char]"`r", [char]"`n")
  if (-not $aparada) { continue }
  if ($aparada -eq "__SAIR__") {
    Responder ([ordered]@{ ok = $true; encerrado = $true })
    break
  }
  try {
    $req = $aparada | ConvertFrom-Json
    $res = Executar-Acao $req
    Responder $res
  } catch {
    Responder ([ordered]@{ ok = $false; erro = $_.Exception.Message })
  }
}
