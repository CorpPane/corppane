import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { auditarDesktop, LIMITE_GZIP_PONTE_BYTES } from "../desktop/scripts/verificar-desktop.mjs";
import { REGRAS_HIGIENE } from "../scripts/gate-p10.mjs";

const ESTE_DIR = dirname(fileURLToPath(import.meta.url));
const RAIZ_REPO = resolve(ESTE_DIR, "..");
const DESKTOP_DIR = join(RAIZ_REPO, "desktop");
const TESTES_DIR = join(RAIZ_REPO, "desktop-testes");

function copiarDesktopParaTemp() {
  const base = mkdtempSync(join(tmpdir(), "orq-desktop-audit-"));
  const destino = join(base, "desktop");
  cpSync(DESKTOP_DIR, destino, { recursive: true });
  return {
    base,
    destino,
    limpar: () => rmSync(base, { recursive: true, force: true }),
  };
}

function listarTodosArquivos(dir) {
  const saida = [];
  const andar = (atual) => {
    for (const ent of readdirSync(atual, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const cheio = join(atual, ent.name);
      const st = lstatSync(cheio);
      assert.equal(st.isSymbolicLink(), false, `Link simbolico proibido encontrado: ${cheio}`);
      if (ent.isDirectory()) andar(cheio);
      else if (ent.isFile()) saida.push(cheio);
    }
  };
  andar(dir);
  return saida;
}

test("auditoria real de desktop/ passa 100% em API e CLI (--checar --json)", () => {
  const rel = auditarDesktop(DESKTOP_DIR);
  assert.equal(rel.ok, true, JSON.stringify(rel.violacoes, null, 2));
  assert.equal(rel.violacoes.length, 0);
  assert.ok(rel.metricas.ponte_gzip_bytes <= LIMITE_GZIP_PONTE_BYTES);
  assert.equal(rel.metricas.comandos_allowlist, 34);
  for (const [k, v] of Object.entries(rel.checagens)) {
    assert.equal(v, true, `Checagem falhou: ${k}`);
  }

  const cli = spawnSync(
    process.execPath,
    [join(DESKTOP_DIR, "scripts", "verificar-desktop.mjs"), "--checar", "--json"],
    { cwd: RAIZ_REPO, encoding: "utf8" },
  );
  assert.equal(cli.status, 0, cli.stderr || cli.stdout);
  const parsed = JSON.parse(cli.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.violacoes.length, 0);
});

test("capabilities e permissions TOML: rejeita chave windows, arquivo .toml em capabilities e .json em permissions (R1-DSK-01, D2C-01)", () => {
  const tmp = copiarDesktopParaTemp();
  try {
    const capPath = join(tmp.destino, "capabilities", "principal.json");
    const cap = JSON.parse(readFileSync(capPath, "utf8"));
    cap.windows = ["main"];
    writeFileSync(capPath, JSON.stringify(cap, null, 2));

    const rel = auditarDesktop(tmp.destino);
    assert.equal(rel.ok, false);
    assert.ok(rel.violacoes.some((v) => v.regra === "capability_chave_windows_proibida"));
  } finally {
    tmp.limpar();
  }

  const tmp2 = copiarDesktopParaTemp();
  try {
    writeFileSync(
      join(tmp2.destino, "capabilities", "filha.json"),
      JSON.stringify({ identifier: "filha", windows: ["principal"], webviews: ["principal"], permissions: ["core:event:allow-listen"] }),
    );
    const rel = auditarDesktop(tmp2.destino);
    assert.equal(rel.ok, false);
    assert.ok(rel.violacoes.some((v) => v.regra === "capability_chave_windows_proibida"));
  } finally {
    tmp2.limpar();
  }

  const tmp3 = copiarDesktopParaTemp();
  try {
    writeFileSync(join(tmp3.destino, "capabilities", "bypass.toml"), 'identifier = "x"\nwindows = ["main"]\n');
    const rel = auditarDesktop(tmp3.destino);
    assert.equal(rel.ok, false);
    assert.ok(rel.violacoes.some((v) => v.regra === "capability_formato_proibido"));
  } finally {
    tmp3.limpar();
  }

  // D2C-01: permissions/*.json deve falhar (Tauri v2 exige .toml com [[permission]])
  const tmp4 = copiarDesktopParaTemp();
  try {
    writeFileSync(join(tmp4.destino, "permissions", "extra.json"), '{"permission":[]}\n');
    const rel = auditarDesktop(tmp4.destino);
    assert.equal(rel.ok, false);
    assert.ok(rel.violacoes.some((v) => v.regra === "permissao_formato_toml_obrigatorio"));
  } finally {
    tmp4.limpar();
  }
});

test("capabilities: rejeita webview fora de principal e permissoes genericas fs/shell/http", () => {
  for (const permProibida of ["fs:allow-read-file", "shell:allow-execute", "http:default", "core:window:allow-close", "*"]) {
    const tmp = copiarDesktopParaTemp();
    try {
      const capPath = join(tmp.destino, "capabilities", "principal.json");
      const cap = JSON.parse(readFileSync(capPath, "utf8"));
      cap.permissions.push(permProibida);
      writeFileSync(capPath, JSON.stringify(cap, null, 2));

      const rel = auditarDesktop(tmp.destino);
      assert.equal(rel.ok, false, `Deveria falhar para ${permProibida}`);
      assert.ok(rel.violacoes.some((v) => v.regra === "capability_permissao_proibida"));
    } finally {
      tmp.limpar();
    }
  }

  const tmpWv = copiarDesktopParaTemp();
  try {
    const capPath = join(tmpWv.destino, "capabilities", "principal.json");
    const cap = JSON.parse(readFileSync(capPath, "utf8"));
    cap.webviews = ["principal", "app-filha"];
    writeFileSync(capPath, JSON.stringify(cap, null, 2));

    const rel = auditarDesktop(tmpWv.destino);
    assert.equal(rel.ok, false);
    assert.ok(rel.violacoes.some((v) => v.regra === "capability_webviews_principal"));
  } finally {
    tmpWv.limpar();
  }
});

test("tauri.conf.json: rejeita assetProtocol=true, withGlobalTauri=true, sem isolation, CSP sem ipc/orq-midia ou com unsafe/CDN, minHeight!=600, devUrl e MSIX", () => {
  const mutacoes = [
    {
      nome: "assetProtocol habilitado",
      mutar: (c) => { c.app.security.assetProtocol.enable = true; },
      regra: "asset_protocol_proibido",
    },
    {
      nome: "withGlobalTauri habilitado",
      mutar: (c) => { c.app.withGlobalTauri = true; },
      regra: "tauri_global_proibido",
    },
    {
      nome: "isolation desligado",
      mutar: (c) => { c.app.security.pattern = { use: "brownfield" }; },
      regra: "isolation_pattern_ausente",
    },
    {
      nome: "CSP script unsafe-eval",
      mutar: (c) => { c.app.security.csp = c.app.security.csp.replace("script-src 'self'", "script-src 'self' 'unsafe-eval'"); },
      regra: "csp_unsafe",
    },
    {
      nome: "CSP script unsafe-inline",
      mutar: (c) => { c.app.security.csp = c.app.security.csp.replace("script-src 'self'", "script-src 'self' 'unsafe-inline'"); },
      regra: "csp_unsafe",
    },
    {
      nome: "CSP connect-src sem ipc",
      mutar: (c) => { c.app.security.csp = c.app.security.csp.replace("connect-src 'self' ipc: http://ipc.localhost", "connect-src 'self'"); },
      regra: "csp_diretiva",
    },
    {
      nome: "CSP media-src sem orq-midia",
      mutar: (c) => { c.app.security.csp = c.app.security.csp.replace("media-src 'self' orq-midia: http://orq-midia.localhost", "media-src 'self'"); },
      regra: "csp_diretiva",
    },
    {
      nome: "CSP origem externa CDN",
      mutar: (c) => { c.app.security.csp = c.app.security.csp.replace("font-src 'self'", "font-src 'self' https://fonts.exemplo.invalid"); },
      regra: "csp_origem_externa",
    },
    {
      nome: "devUrl remota",
      mutar: (c) => { c.build.devUrl = "http://127.0.0.1:5173"; },
      regra: "tauri_dev_url_proibida",
    },
    {
      nome: "janela visivel na partida",
      mutar: (c) => { c.app.windows[0].visible = true; },
      regra: "janela_visivel_inicial",
    },
    {
      nome: "minHeight divergente de D2-A (600)",
      mutar: (c) => { c.app.windows[0].minHeight = 700; },
      regra: "janela_min_height",
    },
    {
      nome: "bundle MSIX proibido",
      mutar: (c) => { c.bundle.targets = ["nsis", "msix"]; },
      regra: "bundle_msix_proibido",
    },
  ];

  for (const m of mutacoes) {
    const tmp = copiarDesktopParaTemp();
    try {
      const confPath = join(tmp.destino, "tauri.conf.json");
      const conf = JSON.parse(readFileSync(confPath, "utf8"));
      m.mutar(conf);
      writeFileSync(confPath, JSON.stringify(conf, null, 2));

      const rel = auditarDesktop(tmp.destino);
      assert.equal(rel.ok, false, `Mutacao deveria falhar: ${m.nome}`);
      assert.ok(rel.violacoes.some((v) => v.regra === m.regra), `Regra esperada ${m.regra} para ${m.nome}, obtidas: ${rel.violacoes.map((v) => v.regra).join(",")}`);
    } finally {
      tmp.limpar();
    }
  }
});

test("desktop/Cargo.toml: rejeita feature devtools, ausencia de unsafe_code/clippy/compression/common-controls-v6, velopack aberto e crate copyleft (D2C-07)", () => {
  const mutacoes = [
    {
      nome: "feature devtools adicionada",
      mutar: (t) => t.replace("default = []", 'default = []\ndevtools = ["tauri/devtools"]'),
      regra: "cargo_devtools_proibido",
    },
    {
      nome: "unsafe_code removido",
      mutar: (t) => t.replace('unsafe_code = "forbid"', 'unsafe_code = "warn"'),
      regra: "cargo_unsafe_forbid",
    },
    {
      nome: "unwrap_used removido",
      mutar: (t) => t.replace('unwrap_used = "deny"', 'unwrap_used = "warn"'),
      regra: "cargo_clippy_unwrap_used",
    },
    {
      nome: "compression removida",
      mutar: (t) => t.replace(', "compression"', ""),
      regra: "cargo_tauri_compression",
    },
    {
      nome: "velopack faixa aberta 0.0",
      mutar: (t) => t.replace(/velopack\s*=\s*"[^"]+"/, 'velopack = "0.0"'),
      regra: "cargo_velopack_versao_fixa",
    },
    {
      nome: "crate proibida ece adicionada",
      mutar: (t) => t.replace('url = "2"', 'url = "2"\nece = "2"'),
      regra: "cargo_dep_copyleft_proibida",
    },
  ];

  for (const m of mutacoes) {
    const tmp = copiarDesktopParaTemp();
    try {
      const p = join(tmp.destino, "Cargo.toml");
      writeFileSync(p, m.mutar(readFileSync(p, "utf8")));
      const rel = auditarDesktop(tmp.destino);
      assert.equal(rel.ok, false, `Mutacao Cargo deveria falhar: ${m.nome}`);
      assert.ok(rel.violacoes.some((v) => v.regra === m.regra));
    } finally {
      tmp.limpar();
    }
  }
});

test("paridade isolation.js <-> permissions/*.toml, eventos fechados e regressoes CI D2C-05/D2C-07/D2C-09 falham em mutacao", () => {
  const tmpPar = copiarDesktopParaTemp();
  try {
    const permPath = join(tmpPar.destino, "permissions", "orquestrador-ponte-fechada.toml");
    const toml = readFileSync(permPath, "utf8").replace(
      '"nucleo_desktop_fechamento_m4",',
      '"nucleo_desktop_fechamento_m4",\n  "nucleo_comando_extra_sem_hook",',
    );
    writeFileSync(permPath, toml);
    const rel = auditarDesktop(tmpPar.destino);
    assert.equal(rel.ok, false);
    assert.ok(rel.violacoes.some((v) => v.regra === "isolamento_paridade_permissoes"));
  } finally {
    tmpPar.limpar();
  }

  // D2C-09: tamper em LISTA_COMANDOS_EVENTO_PERMITIDOS deve falhar
  const tmpEv = copiarDesktopParaTemp();
  try {
    const isoPath = join(tmpEv.destino, "isolation-dist", "isolation.js");
    writeFileSync(
      isoPath,
      readFileSync(isoPath, "utf8").replace('"plugin:event|unlisten",', '"plugin:event|unlisten",\n    "plugin:event|emit",'),
    );
    const rel = auditarDesktop(tmpEv.destino);
    assert.equal(rel.ok, false);
    assert.ok(rel.violacoes.some((v) => v.regra === "isolamento_comandos_evento"));
  } finally {
    tmpEv.limpar();
  }

  // D2C-05 / D2C-09: mutacoes de seguranca no CI Windows
  const mutacoesCi = [
    {
      nome: "CWE-78 inputs em run:",
      mutar: (y) => y.replace('NOVA_SEQ="${NOVA_SEQ:-}"', 'NOVA_SEQ="${{ inputs.versao_seq }}"').replace('printf \'%s\\n\' "${NOVA_SEQ:-}"', 'printf \'%s\\n\' "${{ inputs.versao_seq }}"'),
      regra: "ci_cwe78_input_em_run",
    },
    {
      nome: "fail-open MINISIGN_PUBKEY com main.rs",
      mutar: (y) => y.replace("if [ ! -f desktop/src/main.rs ]; then", 'if [ ! -f desktop/src/main.rs ] || [ -z "${MINISIGN_PUBKEY:-}" ]; then'),
      regra: "ci_minisign_fail_open",
    },
    {
      nome: "action sem SHA (tag @master)",
      mutar: (y) => y.replace(/dtolnay\/rust-toolchain@[0-9a-f]{40}/, "dtolnay/rust-toolchain@master"),
      regra: "ci_action_sem_sha",
    },
    {
      nome: "ordem invertida com comentario falso # minisign -Vm",
      mutar: (y) => y.replace("minisign -Vm dist-release/manifesto-desktop.json", "# minisign -Vm fake\n          vpk pack --packId x\n          minisign -Vm dist-release/manifesto-desktop.json"),
      regra: "ci_minisign_pre_velopack",
    },
  ];

  for (const m of mutacoesCi) {
    const tmpCi = copiarDesktopParaTemp();
    try {
      const ciPath = join(tmpCi.destino, "ci", "windows-release.yml");
      writeFileSync(ciPath, m.mutar(readFileSync(ciPath, "utf8")));
      const rel = auditarDesktop(tmpCi.destino);
      assert.equal(rel.ok, false, `Mutacao CI deveria falhar: ${m.nome}`);
      assert.ok(rel.violacoes.some((v) => v.regra === m.regra), `Regra esperada ${m.regra} para ${m.nome}, obtidas: ${rel.violacoes.map((v) => v.regra).join(",")}`);
    } finally {
      tmpCi.limpar();
    }
  }
});

test("higiene: zero violacoes P10/P14, zero symlinks, zero DOM/shell inseguro e desktop fora do Cargo.toml raiz", () => {
  const arquivos = [...listarTodosArquivos(DESKTOP_DIR), ...listarTodosArquivos(TESTES_DIR)];
  assert.ok(arquivos.length >= 11);

  for (const arq of arquivos) {
    const txt = readFileSync(arq, "utf8");
    for (const regra of REGRAS_HIGIENE) {
      assert.equal(regra.re.test(txt), false, `Violacao ${regra.id} em ${arq}`);
    }
  }

  const cargoRaiz = readFileSync(join(RAIZ_REPO, "Cargo.toml"), "utf8");
  assert.equal(/"desktop"/.test(cargoRaiz), false, "Cargo.toml raiz nao deve incluir desktop nesta fatia");
  assert.equal(existsSync(join(DESKTOP_DIR, "Cargo.toml")), true);

  const tmpHig = copiarDesktopParaTemp();
  try {
    writeFileSync(join(tmpHig.destino, "isolation-dist", "extra.js"), "el." + "inner" + "HTML = 'x';\n");
    const rel = auditarDesktop(tmpHig.destino);
    assert.equal(rel.ok, false);
    assert.ok(rel.violacoes.some((v) => v.regra === "dom_innerhtml"));
  } finally {
    tmpHig.limpar();
  }

  const tmpShell = copiarDesktopParaTemp();
  try {
    writeFileSync(join(tmpShell.destino, "ci", "extra.yml"), "run: " + "power" + "shell -c dir\n");
    const rel = auditarDesktop(tmpShell.destino);
    assert.equal(rel.ok, false);
    assert.ok(rel.violacoes.some((v) => v.regra === "shell_ps"));
  } finally {
    tmpShell.limpar();
  }
});

test("#3613: productName e título da janela do desktop são o PRODUTO da web (CorpPane); identifier intacto", () => {
  const web = readFileSync(join(RAIZ_REPO, "crates/servico/web/ativos/js/util.js"), "utf8").match(/export const PRODUTO = '([^']+)';/);
  assert.ok(web);
  const conf = JSON.parse(readFileSync(join(DESKTOP_DIR, "tauri.conf.json"), "utf8"));
  assert.equal(conf.productName, "CorpPane");
  assert.equal(conf.productName, web[1]);
  assert.equal(conf.app.windows[0].title, conf.productName);
  assert.equal(conf.identifier, "com.orquestrador.desktop");
});
