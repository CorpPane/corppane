import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ID_MINIMO_SEGURO,
  montarCapacidadesHeartbeat,
  normalizarPayloadTela,
  resolverUrlBaseNo,
  validarTarefaLocal,
} from "../deploy/no-windows/no-conector.mjs";

const DIR_TESTES = path.dirname(fileURLToPath(import.meta.url));
const RAIZ_REPO = path.resolve(DIR_TESTES, "..");
const SCRIPT_TELA = path.join(RAIZ_REPO, "deploy", "no-windows", "controle-pc-win32.ps1");

function chamarWorkerWin32(acoes, timeoutMs = 20_000) {
  return new Promise((resolve, reject) => {
    const proc = spawn(
      "powershell.exe",
      ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", SCRIPT_TELA],
      { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] },
    );
    let out = "";
    let err = "";
    const timer = setTimeout(() => {
      try {
        proc.kill();
      } catch {}
      reject(new Error(`Timeout worker Win32 (${timeoutMs}ms). stderr=${err}`));
    }, timeoutMs);

    proc.stdout.on("data", (d) => {
      out += d.toString("utf8");
    });
    proc.stderr.on("data", (d) => {
      err += d.toString("utf8");
    });
    proc.on("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    proc.on("close", (code) => {
      clearTimeout(timer);
      if (code !== 0) {
        reject(new Error(`Worker Win32 saiu com código ${code}: ${err}`));
        return;
      }
      const linhas = out
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      try {
        resolve(linhas.map((l) => JSON.parse(l)));
      } catch (e) {
        reject(new Error(`JSON inválido do worker Win32: ${e.message} -> ${out}`));
      }
    });

    for (const acao of acoes) {
      proc.stdin.write(`${JSON.stringify(acao)}\n`, "utf8");
    }
    proc.stdin.write("__SAIR__\n", "utf8");
    proc.stdin.end();
  });
}

test("no-conector.mjs: validarTarefaLocal aceita __pc_processamento__, pc_tela e fallback cwd; bloqueia legado e travessia", () => {
  const pastas = ["C:\\Projetos", "C:\\wt"];
  const fakeFs = {
    existsSync: (p) => pastas.includes(p) || p === "C:\\wt\\sub",
    statSync: () => ({ isDirectory: () => true }),
  };

  // 1. Bloqueia id legado <= 864
  const legado = validarTarefaLocal(
    { id: ID_MINIMO_SEGURO - 1, modelo_local: "__pc_processamento__", cwd: "C:\\wt", pedido: "echo ok" },
    pastas,
    fakeFs,
  );
  assert.equal(legado.ok, false);
  assert.equal(legado.motivo, "legado_protegido_id_864");

  // 2. Aceita __pc_processamento__ com cwd vazio usando primeira pasta existente
  const semCwd = validarTarefaLocal(
    {
      id: 900,
      modelo_local: "__pc_processamento__",
      cwd: "",
      contexto_json: JSON.stringify({ comando: "echo ok", categoria: "leve", timeoutSeg: 60 }),
    },
    pastas,
    fakeFs,
  );
  assert.equal(semCwd.ok, true);
  assert.equal(semCwd.tipo, "comando");
  assert.equal(semCwd.cwd, path.resolve("C:\\Projetos"));
  assert.equal(semCwd.timeoutMs, 60_000);

  // 3. Bloqueia travessia e pasta fora da lista
  assert.equal(
    validarTarefaLocal(
      { id: 901, modelo_local: "__pc_processamento__", cwd: "C:\\wt\\..\\Windows", pedido: "dir" },
      pastas,
      fakeFs,
    ).motivo,
    "cwd_invalido",
  );
  assert.equal(
    validarTarefaLocal(
      { id: 902, modelo_local: "__pc_processamento__", cwd: "C:\\Windows", pedido: "dir" },
      pastas,
      fakeFs,
    ).motivo,
    "cwd_fora_pastas_permitidas",
  );

  // 4. Aceita pc_tela: com cwd vazio sem depender do filesystem
  const tela = validarTarefaLocal(
    {
      id: 903,
      modelo_local: "__pc_processamento__",
      cwd: "",
      contexto_json: JSON.stringify({
        comando: 'pc_tela:{"operacao":"clicar","x":120,"y":240,"botao":"esquerdo"}',
        categoria: "leve",
      }),
    },
    pastas,
    fakeFs,
  );
  assert.equal(tela.ok, true);
  assert.equal(tela.tipo, "tela");
  assert.deepEqual(tela.payloadTela, { operacao: "clicar", x: 120, y: 240, botao: "esquerdo" });
});

test("no-conector.mjs: normalizarPayloadTela e montarCapacidadesHeartbeat em camelCase", () => {
  assert.equal(normalizarPayloadTela('pc_tela:{"operacao":"apagar_tudo"}').ok, false);
  assert.equal(normalizarPayloadTela('pc_tela:{"operacao":"digitar"}').ok, false);
  assert.equal(normalizarPayloadTela('pc_tela:{"operacao":"tecla"}').ok, false);
  assert.equal(normalizarPayloadTela('pc_tela:{"operacao":"abrir_app"}').ok, false);

  const okDig = normalizarPayloadTela('pc_tela:{"operacao":"digitar","texto":"Olá áéíóú","enviar":true,"extra":1}');
  assert.equal(okDig.ok, true);
  assert.deepEqual(okDig.payload, { operacao: "digitar", texto: "Olá áéíóú", enviar: true });

  const caps = montarCapacidadesHeartbeat(["C:\\Projetos"], [{ categoria: "leve" }, { categoria: "pesado" }]);
  assert.equal(caps.ponte.ativa, true);
  assert.equal(caps.ponte.rodandoLeves, 1);
  assert.equal(caps.ponte.rodandoPesadas, 1);
  assert.ok(caps.cpusLogicos >= 1);
  assert.ok(caps.ramTotalMb > 0);
  assert.ok(caps.ferramentas.includes("tela"));
  assert.ok(caps.ferramentas.includes("mouse"));
  assert.ok(caps.ferramentas.includes("teclado"));

  assert.equal(
    resolverUrlBaseNo({ configJson: { url_base: "https://painel.exemplo.invalid/" } }),
    "https://painel.exemplo.invalid/api/orq/no",
  );
  assert.equal(
    resolverUrlBaseNo({ remotoUrlBanco: "https://painel.exemplo.invalid/app" }),
    "https://painel.exemplo.invalid/api/orq/no",
  );
});

test("controle-pc-win32.ps1 (ao vivo no Windows): estado, janelas, captura JPEG e movimento real do cursor", {
  skip: process.platform !== "win32",
}, async () => {
  const dirTmp = fs.mkdtempSync(path.join(os.tmpdir(), "corppane-win32-teste-"));
  const arqPrint = path.join(dirTmp, "tela-teste.jpg");
  try {
    const res1 = await chamarWorkerWin32([
      { operacao: "estado" },
      { operacao: "janelas", limite: 10 },
      { operacao: "capturar", max_largura: 640, qualidade: 70, arquivo_saida: arqPrint },
    ]);
    // Última linha é { ok: true, encerrado: true } do __SAIR__
    assert.equal(res1.length, 4);

    const estado = res1[0];
    assert.equal(estado.ok, true);
    assert.ok(estado.tela_virtual.largura > 0);
    assert.ok(estado.tela_virtual.altura > 0);
    assert.ok(Array.isArray(estado.monitores) && estado.monitores.length >= 1);
    assert.equal(typeof estado.cursor.x, "number");
    assert.equal(typeof estado.cursor.y, "number");

    const janelas = res1[1];
    assert.equal(janelas.ok, true);
    assert.ok(Array.isArray(janelas.janelas));

    const cap = res1[2];
    assert.equal(cap.ok, true);
    assert.equal(cap.formato, "jpeg");
    assert.ok(cap.largura > 0 && cap.largura <= 640);
    assert.ok(cap.altura > 0);
    assert.ok(cap.bytes > 0 && cap.bytes <= 42_000, `Captura grande demais: ${cap.bytes}`);
    assert.ok(typeof cap.imagem_base64 === "string" && cap.imagem_base64.startsWith("data:image/jpeg;base64,"));
    const buf = fs.readFileSync(arqPrint);
    assert.equal(buf[0], 0xff);
    assert.equal(buf[1], 0xd8);
    assert.equal(buf[2], 0xff);

    // Move o cursor 8 px e restaura exatamente à posição original
    const x0 = estado.cursor.x;
    const y0 = estado.cursor.y;
    const destinoX = x0 + 8 <= estado.tela_virtual.x + estado.tela_virtual.largura - 2 ? x0 + 8 : x0 - 8;
    const destinoY = y0 + 8 <= estado.tela_virtual.y + estado.tela_virtual.altura - 2 ? y0 + 8 : y0 - 8;

    const resMove = await chamarWorkerWin32([
      { operacao: "mover", x: destinoX, y: destinoY },
      { operacao: "mover", x: x0, y: y0 },
    ]);
    assert.equal(resMove[0].ok, true);
    assert.ok(Math.abs(resMove[0].cursor.x - destinoX) <= 1, `Esperado x≈${destinoX}, veio ${resMove[0].cursor.x}`);
    assert.ok(Math.abs(resMove[0].cursor.y - destinoY) <= 1, `Esperado y≈${destinoY}, veio ${resMove[0].cursor.y}`);
    assert.equal(resMove[1].ok, true);
  } finally {
    fs.rmSync(dirTmp, { recursive: true, force: true });
  }
});

test("controle-pc-win32.ps1 (ao vivo): clique e digitação Unicode em janela WinForms descartável", {
  skip: process.platform !== "win32",
}, async (t) => {
  // Sobe uma mini janela WinForms isolada só se a sessão não estiver na tela de bloqueio (LockApp)
  const [estadoInicial] = await chamarWorkerWin32([{ operacao: "estado" }]);
  if (String(estadoInicial?.janela_ativa?.processo || "").toLowerCase() === "lockapp") {
    t.skip("Sessão do Windows está na tela de bloqueio (LockApp)");
    return;
  }

  const dirTmp = fs.mkdtempSync(path.join(os.tmpdir(), "corppane-winforms-"));
  const arqResultado = path.join(dirTmp, "resultado.json");
  const scriptForm = path.join(dirTmp, "janela-teste.ps1");
  fs.writeFileSync(
    scriptForm,
    `
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$form = New-Object System.Windows.Forms.Form
$form.Text = "CorpPaneTesteGUI"
$form.Size = New-Object System.Drawing.Size(420, 180)
$form.StartPosition = "CenterScreen"
$form.TopMost = $true
$box = New-Object System.Windows.Forms.TextBox
$box.Location = New-Object System.Drawing.Point(20, 20)
$box.Size = New-Object System.Drawing.Size(360, 28)
$btn = New-Object System.Windows.Forms.Button
$btn.Text = "Confirmar"
$btn.Location = New-Object System.Drawing.Point(20, 65)
$btn.Size = New-Object System.Drawing.Size(140, 34)
$script:clicado = $false
$btn.Add_Click({
  $script:clicado = $true
  $obj = @{ clicado = $true; texto = $box.Text } | ConvertTo-Json -Compress
  [System.IO.File]::WriteAllText(${JSON.stringify(arqResultado)}, $obj, [System.Text.UTF8Encoding]::new($false))
  $form.Close()
})
$form.Controls.Add($box)
$form.Controls.Add($btn)
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 9000
$timer.Add_Tick({ $form.Close() })
$timer.Start()
[void]$form.ShowDialog()
`,
    "utf8",
  );

  const formProc = spawn(
    "powershell.exe",
    ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", scriptForm],
    { windowsHide: false, stdio: "ignore" },
  );

  try {
    let janela = null;
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 150));
      const [jRes] = await chamarWorkerWin32([{ operacao: "janelas", limite: 50 }]);
      janela = (jRes.janelas || []).find((j) => j.titulo === "CorpPaneTesteGUI");
      if (janela) break;
    }
    assert.ok(janela, "Janela WinForms de teste deveria aparecer");

    await chamarWorkerWin32([
      { operacao: "focar", hwnd: janela.hwnd },
      { operacao: "clicar", x: janela.x + 120, y: janela.y + 62 },
      { operacao: "digitar", texto: "Olá CorpPane áéíóú" },
      { operacao: "clicar", x: janela.x + 80, y: janela.y + 112 },
    ]);

    for (let i = 0; i < 20; i++) {
      if (fs.existsSync(arqResultado)) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(fs.existsSync(arqResultado), "Clique no botão Confirmar deve gravar o resultado");
    const salvo = JSON.parse(fs.readFileSync(arqResultado, "utf8").replace(/^\uFEFF/, ""));
    assert.equal(salvo.clicado, true);
    assert.equal(salvo.texto, "Olá CorpPane áéíóú");
  } finally {
    try {
      formProc.kill();
    } catch {}
    fs.rmSync(dirTmp, { recursive: true, force: true });
  }
});
