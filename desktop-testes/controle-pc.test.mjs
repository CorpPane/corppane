import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";

import {
  ID_MINIMO_SEGURO,
  matarArvoreProcessos,
  montarCapacidadesHeartbeat,
  normalizarPayloadTela,
  resolverUrlBaseNo,
  validarTarefaLocal,
  WorkerTelaWin32,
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
  assert.equal(semCwd.cwd, path.win32.resolve("C:\\Projetos"));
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

test("N-S06: resolverUrlBaseNo exige https, rejeita credenciais/query/hash e restringe http local a opt-in loopback", (t) => {
  const prevOptIn = process.env.CORPPANE_NO_PERMITIR_HTTP_LOCAL;
  delete process.env.CORPPANE_NO_PERMITIR_HTTP_LOCAL;
  t.after(() => {
    if (prevOptIn === undefined) delete process.env.CORPPANE_NO_PERMITIR_HTTP_LOCAL;
    else process.env.CORPPANE_NO_PERMITIR_HTTP_LOCAL = prevOptIn;
  });

  // Recusa http sem opt-in, mesmo loopback
  assert.equal(resolverUrlBaseNo({ envUrl: "http://127.0.0.1:8787" }), "");
  assert.equal(resolverUrlBaseNo({ configJson: { url_base: "http://[::1]:8787" } }), "");
  assert.equal(resolverUrlBaseNo({ remotoUrlBanco: "http://painel.exemplo.invalid/app" }), "");

  // Recusa username, password, search, hash e URL malformada
  assert.equal(resolverUrlBaseNo({ envUrl: "https://user" + ":pass@painel.exemplo.invalid" }), "");
  assert.equal(resolverUrlBaseNo({ envUrl: "https://painel.exemplo.invalid/?x=1" }), "");
  assert.equal(resolverUrlBaseNo({ envUrl: "https://painel.exemplo.invalid/#frag" }), "");
  assert.equal(resolverUrlBaseNo({ envUrl: "nao-e-url" }), "");

  // Com opt-in explícito, aceita apenas 127.0.0.1 e [::1], nunca host remoto ou localhost
  process.env.CORPPANE_NO_PERMITIR_HTTP_LOCAL = "1";
  assert.equal(
    resolverUrlBaseNo({ envUrl: "http://127.0.0.1:8787" }),
    "http://127.0.0.1:8787/api/orq/no",
  );
  assert.equal(
    resolverUrlBaseNo({ configJson: { url_base: "http://[::1]:8787/api/orq/no" } }),
    "http://[::1]:8787/api/orq/no",
  );
  assert.equal(resolverUrlBaseNo({ envUrl: "http://painel.exemplo.invalid" }), "");
  assert.equal(resolverUrlBaseNo({ envUrl: "http://localhost:8787" }), "");
});

test("N-S10: pc_tela valida pastasPermitidas, arquivo_saida, cwd e bloqueia LOLBins/URLs/UNC em abrir_app", () => {
  const pastas = ["C:\\Projetos", "C:\\wt"];

  // Não pula pastasPermitidas em pc_tela
  assert.equal(
    validarTarefaLocal(
      { id: 910, modelo_local: "__pc_processamento__", cwd: "", pedido: 'pc_tela:{"operacao":"estado"}' },
      [],
    ).ok,
    false,
  );
  assert.equal(
    validarTarefaLocal(
      { id: 911, modelo_local: "__pc_processamento__", cwd: "C:\\Windows", pedido: 'pc_tela:{"operacao":"estado"}' },
      pastas,
    ).motivo,
    "cwd_fora_pastas_permitidas",
  );
  assert.equal(
    validarTarefaLocal(
      {
        id: 912,
        modelo_local: "__pc_processamento__",
        cwd: "",
        pedido: 'pc_tela:{"operacao":"estado","cwd":"C:\\\\Users\\\\outro"}',
      },
      pastas,
    ).ok,
    false,
  );

  // arquivo_saida: aceita pasta permitida e tmpdir/corppane-prints .jpg/.jpeg; recusa fora, .., //, UNC e extensão inválida
  const printTmp = path.join(os.tmpdir(), "corppane-prints", "captura-1.jpeg");
  assert.equal(
    validarTarefaLocal(
      {
        id: 913,
        modelo_local: "__pc_processamento__",
        cwd: "",
        pedido: `pc_tela:${JSON.stringify({ operacao: "capturar", arquivo_saida: printTmp })}`,
      },
      pastas,
    ).ok,
    true,
  );
  assert.equal(
    validarTarefaLocal(
      {
        id: 914,
        modelo_local: "__pc_processamento__",
        cwd: "",
        pedido: `pc_tela:${JSON.stringify({ operacao: "capturar", arquivo_saida: "C:\\Projetos\\tela.jpg" })}`,
      },
      pastas,
    ).ok,
    true,
  );
  for (const saidaRuim of [
    "C:\\Windows\\tela.jpg",
    "C:\\Projetos\\..\\Windows\\tela.jpg",
    "\\\\srv\\share\\tela.jpg",
    "C:\\Projetos//tela.jpg",
    "C:\\Projetos\\tela.exe",
  ]) {
    assert.equal(
      validarTarefaLocal(
        {
          id: 915,
          modelo_local: "__pc_processamento__",
          cwd: "",
          pedido: `pc_tela:${JSON.stringify({ operacao: "capturar", arquivo_saida: saidaRuim })}`,
        },
        pastas,
      ).ok,
      false,
      `Deveria recusar arquivo_saida: ${saidaRuim}`,
    );
  }

  // abrir_app: bloqueia URLs, UNC, LOLBins e caminhos fora de pastasPermitidas
  for (const appRuim of [
    "https://exemplo.invalid/a.exe",
    "file:///C:/Windows/win.ini",
    "ms-msdt:algo",
    "\\\\srv\\share\\evil.exe",
    "cmd",
    "cmd.exe",
    "powershell.exe",
    "pwsh",
    "mshta",
    "wscript.exe",
    "cscript",
    "rundll32",
    "regsvr32",
    "C:\\Windows\\System32\\cmd.exe",
    "C:\\Windows\\System32\\calc.exe",
  ]) {
    assert.equal(
      validarTarefaLocal(
        {
          id: 916,
          modelo_local: "__pc_processamento__",
          cwd: "",
          pedido: `pc_tela:${JSON.stringify({ operacao: "abrir_app", app: appRuim })}`,
        },
        pastas,
      ).ok,
      false,
      `Deveria recusar abrir_app: ${appRuim}`,
    );
  }

  // Permite nome simples seguro e caminho dentro de pastasPermitidas + cwd permitido
  assert.equal(
    validarTarefaLocal(
      {
        id: 917,
        modelo_local: "__pc_processamento__",
        cwd: "",
        pedido: 'pc_tela:{"operacao":"abrir_app","app":"notepad.exe","cwd":"C:\\\\Projetos"}',
      },
      pastas,
    ).ok,
    true,
  );
  assert.equal(
    validarTarefaLocal(
      {
        id: 918,
        modelo_local: "__pc_processamento__",
        cwd: "",
        pedido: 'pc_tela:{"operacao":"abrir_app","app":"C:\\\\wt\\\\ferramenta.exe"}',
      },
      pastas,
    ).ok,
    true,
  );
});

test("N-S13: normalizarPayloadTela impõe tetos estritos de captura e entrada", () => {
  // Limites válidos exatos
  assert.equal(
    normalizarPayloadTela({ operacao: "capturar", largura: 7680, altura: 4320, max_largura: 3840, qualidade: 95 }).ok,
    true,
  );
  assert.equal(
    normalizarPayloadTela({ operacao: "arrastar", x: 0, y: 0, para_x: 100, para_y: 100, passos: 60 }).ok,
    true,
  );
  assert.equal(normalizarPayloadTela({ operacao: "clicar", cliques: 3 }).ok, true);
  assert.equal(normalizarPayloadTela({ operacao: "janelas", limite: 100 }).ok, true);

  // Violações
  const invalidos = [
    { operacao: "capturar", largura: 0, altura: 100 },
    { operacao: "capturar", largura: 7681, altura: 100 },
    { operacao: "capturar", largura: 100, altura: 4321 },
    { operacao: "capturar", largura: 7680, altura: 4321 },
    { operacao: "capturar", max_largura: 159 },
    { operacao: "capturar", max_largura: 3841 },
    { operacao: "capturar", qualidade: 29 },
    { operacao: "capturar", qualidade: 96 },
    { operacao: "arrastar", passos: 1 },
    { operacao: "arrastar", passos: 61 },
    { operacao: "clicar", cliques: 0 },
    { operacao: "clicar", cliques: 4 },
    { operacao: "janelas", limite: 0 },
    { operacao: "janelas", limite: 101 },
  ];
  for (const payload of invalidos) {
    assert.equal(normalizarPayloadTela(payload).ok, false, `Deveria recusar: ${JSON.stringify(payload)}`);
  }
});

test("N-F05: WorkerTelaWin32 suporta cancelamento em fila e ação ativa + matarArvoreProcessos", async () => {
  const procs = [];
  const spawnMock = () => {
    const proc = new EventEmitter();
    proc.pid = 0; // força caminho kill("SIGKILL") sem chamar taskkill real
    proc.killed = false;
    proc.exitCode = null;
    proc.stdin = new PassThrough();
    proc.stdout = new PassThrough();
    proc.stderr = new PassThrough();
    proc.kill = (sig) => {
      proc.killed = true;
      proc.exitCode = 1;
      proc._killedWith = sig;
      proc.emit("exit", 1);
      return true;
    };
    procs.push(proc);
    return proc;
  };

  const w = new WorkerTelaWin32("mock.ps1", spawnMock);

  // Enfileira 1 (ativa), 2 (na fila, será cancelada antes de rodar) e 3 (na fila, deve rodar depois)
  const p1 = w.executar({ operacao: "estado" }, 5000, 101);
  const p2 = w.executar({ operacao: "estado" }, 5000, 102);
  const p3 = w.executar({ operacao: "estado" }, 5000, 103);

  await new Promise((r) => setTimeout(r, 15));
  assert.equal(procs.length, 1);

  // Cancela p2 enquanto ainda está na fila
  assert.equal(w.cancelar(102, "Cancelada na fila"), true);
  await assert.rejects(p2, /Cancelada na fila/);

  // Cancela p1 enquanto está ativa -> mata o processo e desbloqueia p3
  assert.equal(w.cancelar(101, "Cancelada ativa"), true);
  await assert.rejects(p1, /Cancelada ativa/);
  assert.equal(procs[0].killed, true);
  assert.equal(procs[0]._killedWith, "SIGKILL");

  // p3 inicia em novo processo e responde normalmente
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(procs.length, 2);
  procs[1].stdout.write(`${JSON.stringify({ ok: true, etapa: 3 })}\n`);
  const res3 = await p3;
  assert.deepEqual(res3, { ok: true, etapa: 3 });

  // matarArvoreProcessos fallback direto quando pid ausente
  let sinal = null;
  matarArvoreProcessos({
    kill(s) {
      sinal = s;
    },
  });
  assert.equal(sinal, "SIGKILL");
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
