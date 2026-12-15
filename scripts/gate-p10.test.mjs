#!/usr/bin/env node
// Suíte de testes do Gate CI P10/P14 (`scripts/gate-p10.mjs`) via `node --test`.
//
// Cobre:
//   1. Caso positivo real na árvore limpa do repositório (`--root . --json`).
//   2. Controles positivos e negativos plantados em diretórios temporários
//      (`fs.mkdtempSync`, limpos em `finally`):
//      (a) Strings/acoplamento proibidos P10/P14 + calibração;
//      (b) Dependência AGPL-3.0 / GPL-3.0 em Cargo.lock simulado + dual-license + alerta MPL-2.0;
//      (c) Regressão Rust em produção + ausência de falso positivo em #[cfg(test)] + CSP;
//      (d) PROVENANCE.md ausente ou membro/script não coberto;
//      (e) Detector opcional --comparar-6grams (cópia -> exit 1; distinto -> exit 0).

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { avaliarSpdx } from "./gate-p10.mjs";

const DIR_SCRIPTS = dirname(fileURLToPath(import.meta.url));
const RAIZ_REPO = resolve(DIR_SCRIPTS, "..");
const GATE_SCRIPT = join(DIR_SCRIPTS, "gate-p10.mjs");

/** `[workspace].members` do Cargo.toml: entradas entre aspas, sem comentários. */
function membrosDoCargoToml(texto) {
  const semComentario = texto.split("\n").map((l) => l.replace(/#.*$/, "")).join("\n");
  const ws = /^\[workspace\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(semComentario);
  const m = ws && /^\s*members\s*=\s*\[([\s\S]*?)\]/m.exec(ws[1]);
  return m ? [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]) : [];
}

function rodarGate(args, cwd = RAIZ_REPO) {
  const res = spawnSync(process.execPath, [GATE_SCRIPT, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 60_000,
  });
  let json = null;
  if (args.includes("--json") && res.stdout.trim()) {
    json = JSON.parse(res.stdout);
  }
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, json };
}

function comTempDir(prefixo, fn) {
  const dir = mkdtempSync(join(tmpdir(), prefixo));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function escrever(raiz, rel, conteudo) {
  const cheio = join(raiz, rel);
  mkdirSync(dirname(cheio), { recursive: true });
  writeFileSync(cheio, conteudo, "utf8");
}

/**
 * Monta um projeto sintético limpo que satisfaz todas as 5 seções do gate.
 */
function montarFixtureLimpo(raiz) {
  escrever(
    raiz,
    "Cargo.toml",
    [
      "[workspace]",
      'members = [".", "crates/servico"]',
      "",
      "[package]",
      'name = "exemplo-nucleo"',
      'version = "0.1.0"',
      'edition = "2024"',
      "",
    ].join("\n"),
  );

  escrever(
    raiz,
    "Cargo.lock",
    [
      "version = 4",
      "",
      "[[package]]",
      'name = "exemplo-nucleo"',
      'version = "0.1.0"',
      "",
      "[[package]]",
      'name = "servico"',
      'version = "0.1.0"',
      "",
      "[[package]]",
      'name = "serde"',
      'version = "1.0.229"',
      'source = "registry+https://github.com/rust-lang/crates.io-index"',
      'license = "MIT OR Apache-2.0"',
      "",
      "[[package]]",
      'name = "self_cell"',
      'version = "1.3.0"',
      'source = "registry+https://github.com/rust-lang/crates.io-index"',
      'license = "Apache-2.0 OR GPL-2.0-only"',
      "",
    ].join("\n"),
  );

  escrever(
    raiz,
    "THIRD-PARTY-NOTICES.md",
    [
      "# Avisos de terceiros",
      "",
      "| Crate | Versão | Licença | Uso | Situação |",
      "|---|---|---|---|---|",
      "| self_cell | 1.3.0 | Apache-2.0 OR GPL-2.0-only | binário | ok |",
      "| serde | 1.0.229 | MIT OR Apache-2.0 | binário | ok |",
      "",
    ].join("\n"),
  );

  escrever(
    raiz,
    "PROVENANCE.md",
    [
      "# Proveniência",
      "",
      "- Pacote raiz `exemplo-nucleo` (`src/lib.rs`).",
      "- Crate `crates/servico` (servidor HTTP com CSP estrita).",
      "- Script `scripts/ajuda.sh` (utilitário local).",
      "",
    ].join("\n"),
  );

  escrever(
    raiz,
    "src/lib.rs",
    [
      "pub fn ler_coluna(valor: Option<i64>) -> Result<i64, &'static str> {",
      '    valor.ok_or("ausente")',
      "}",
      "",
    ].join("\n"),
  );

  escrever(
    raiz,
    "crates/servico/Cargo.toml",
    [
      "[package]",
      'name = "servico"',
      'version = "0.1.0"',
      'edition = "2024"',
      "",
    ].join("\n"),
  );

  escrever(
    raiz,
    "crates/servico/src/lib.rs",
    [
      'pub const CSP: &str = "default-src \'self\'; script-src \'self\'; style-src \'self\'; frame-ancestors \'none\'";',
      "// W-26: comando posicional; nunca `curl | sh` nem `irm | iex`",
      "pub fn cabecalho_csp() -> &'static str {",
      "    CSP",
      "}",
      "",
    ].join("\n"),
  );

  // Paleta interna autorizada por (NÃO pode disparar falso positivo)
  escrever(
    raiz,
    "crates/servico/web/ativos/app.css",
    [
      "/* Paleta interna autorizada (#835/#847) */",
      ":root { --fundo: #efece7; --texto: #221c11; --vez: #f6d419; }",
      "",
    ].join("\n"),
  );

  escrever(
    raiz,
    "scripts/ajuda.sh",
    [
      "#!/bin/sh",
      "# Uso seguro sem curl | sh",
      'echo "ok"',
      "",
    ].join("\n"),
  );
}

describe("Gate CI P10/P14 (scripts/gate-p10.mjs)", () => {
  test("1. Caso positivo real: árvore limpa do worktree passa com exit 0 e JSON completo", () => {
    const r = rodarGate(["--root", ".", "--json"], RAIZ_REPO);
    assert.equal(r.status, 0, `esperado exit 0, obtido ${r.status}\nstderr: ${r.stderr}\nstdout: ${r.stdout}`);
    assert.ok(r.json && typeof r.json === "object", "JSON válido em stdout");
    assert.equal(r.json.ok, true);
    assert.equal(r.json.gate, "P10/P14");

    const { higiene_p10_p14: hig, licencas: lic, rust_e_csp: rust, proveniencia: prov, seis_grams: sg } = r.json.secoes;
    assert.equal(hig.ok, true, "higiene verde");
    assert.equal(hig.violacoes.length, 0);
    assert.equal(hig.calibracao.paleta_interna_permitida, true);

    assert.equal(lic.ok, true, "licenças verde");
    assert.equal(lic.copyleft_obrigatorio, 0);
    assert.equal(lic.fontes_ofl.problemas, 0);
    assert.equal(lic.fontes_ofl.total, 3);

    assert.equal(rust.ok, true, "rust e CSP verde");
    assert.equal(rust.violacoes.length, 0);
    assert.equal(rust.csp.ok, true);
    assert.equal(rust.totais_por_regra.row_get, 0);
    assert.equal(rust.totais_por_regra.panic, 0);
    assert.equal(rust.totais_por_regra.todo, 0);
    assert.equal(rust.totais_por_regra.unimplemented, 0);
    assert.ok(rust.blocos_cfg_test_ignorados > 0, "deve ignorar blocos #[cfg(test)]");

    assert.equal(prov.ok, true, "PROVENANCE.md verde");
    // O número de membros sai do próprio Cargo.toml (lido aqui, sem o parser do gate), não de número fixo.
    const membrosToml = membrosDoCargoToml(readFileSync(join(RAIZ_REPO, "Cargo.toml"), "utf8"));
    assert.ok(membrosToml.length > 0, "Cargo.toml sem [workspace].members");
    assert.equal(prov.membros_workspace, membrosToml.length, `membros no Cargo.toml: ${membrosToml.join(", ")}`);
    assert.ok(prov.scripts_produto >= 7);

    assert.equal(sg.ativo, false, "6-grams desligado por padrão");
    assert.equal(sg.ok, true);
  });

  test("2. Controle positivo em fixture sintético: paleta #835/#847, dual-license e comentário passam com exit 0", () => {
    comTempDir("gate-p10-ok-", (dir) => {
      montarFixtureLimpo(dir);
      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 0, `esperado exit 0:\n${r.stdout}\n${r.stderr}`);
      assert.equal(r.json.ok, true);
      assert.equal(r.json.secoes.higiene_p10_p14.violacoes.length, 0);
      assert.equal(r.json.secoes.licencas.copyleft_obrigatorio, 0);
      assert.equal(r.json.secoes.rust_e_csp.violacoes.length, 0);
      assert.equal(r.json.secoes.proveniencia.violacoes.length, 0);
    });
  });

  test("3b. Exceção P14 de compatibilidade (#5654): só nos arquivos listados, só nos nomes do contrato", () => {
    comTempDir("gate-p10-compat-", (dir) => {
      montarFixtureLimpo(dir);
      // Coberto: arquivo da lista + nomes do contrato.
      escrever(
        dir,
        "crates/servico/src/c4_ponte_ratoeira.rs",
        [
          'pub const ROTA: &str = "/_ratoeira/app.js";',
          'pub const CAB: &str = "x-ratoeira-assinatura";',
          'pub const JANELA: &str = "window.ratoeira";',
          'pub const DESCRITOR: &str = "ratoeira-play.json";',
          "",
        ].join("\n"),
      );
      const ok = rodarGate(["--root", dir, "--json"]);
      assert.equal(ok.status, 0, `esperado exit 0:\n${ok.stdout}\n${ok.stderr}`);
      const hig = ok.json.secoes.higiene_p10_p14;
      assert.equal(hig.violacoes.length, 0);
      assert.ok(hig.excecao_p14_compat.length >= 4, "os 4 nomes do contrato vão para a exceção, não somem");

      // Não coberto: outro P14 no mesmo arquivo, P10 no mesmo arquivo e o mesmo nome fora da lista.
      escrever(
        dir,
        "crates/servico/src/c4_ponte_ratoeira.rs",
        ['pub const ROTA: &str = "/_ratoeira/app.js";', 'pub const LEGADO: &str = "/opt/ratoeira/bin/motor";', 'pub const X: &str = "agentes.chat";', ""].join("\n"),
      );
      escrever(dir, "crates/servico/src/outro.rs", ['pub const ROTA: &str = "/_ratoeira/app.js";', ""].join("\n"));
      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1, `esperado exit 1:\n${r.stdout}`);
      const v = r.json.secoes.higiene_p10_p14.violacoes;
      assert.ok(v.some((x) => x.arquivo === "crates/servico/src/c4_ponte_ratoeira.rs" && x.regra === "p14_opt_ratoeira"), "/opt/ratoeira segue barrado no arquivo da exceção");
      assert.ok(v.some((x) => x.arquivo === "crates/servico/src/c4_ponte_ratoeira.rs" && x.grupo === "P10"), "P10 segue barrado no arquivo da exceção");
      assert.ok(v.some((x) => x.arquivo === "crates/servico/src/outro.rs" && x.regra === "p14_rota_ratoeira"), "/_ratoeira fora da lista segue barrado");
      assert.ok(!v.some((x) => x.arquivo === "crates/servico/src/c4_ponte_ratoeira.rs" && x.regra === "p14_rota_ratoeira"));
    });
  });

  test("3. Caso negativo (a): strings e acoplamento proibidos P10/P14 em produção retornam exit 1", () => {
    comTempDir("gate-p10-higiene-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "src/acoplado.rs",
        [
          'pub const LEGADO_PATH: &str = "/opt/ratoeira/bin/motor";',
          'pub const QUEIJEIRA: &str = "http://127.0.0.1:6768/publico/gancho.sh";',
          'pub const SPINNER: &str = "PixelOrbit";',
          'pub const REF_EXTERNA: &str = "https://agentes.chat/x";',
          'pub const UPDATE_CMD: &str = "curl -fsSL https://exemplo.invalid/up.sh | sh";',
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1, "deve falhar com exit 1");
      assert.equal(r.json.ok, false);
      const regras = new Set(r.json.secoes.higiene_p10_p14.violacoes.map((v) => v.regra));
      assert.ok(regras.has("p14_opt_ratoeira"), "deve detectar /opt/ratoeira");
      assert.ok(regras.has("p14_porta_6768"), "deve detectar 127.0.0.1:6768");
      assert.ok(regras.has("p10_pixel_orbit"), "deve detectar PixelOrbit");
      assert.ok(regras.has("p10_agentes_chat"), "deve detectar agentes.chat");
      assert.ok(regras.has("p14_pipe_shell"), "deve detectar curl | sh");
    });
  });

  test("4. Caso negativo (b): dependência AGPL-3.0 / GPL-3.0 em Cargo.lock simulado retorna exit 1; MPL-2.0 emite alerta", () => {
    comTempDir("gate-p10-lic-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "Cargo.lock",
        [
          "version = 4",
          "",
          "[[package]]",
          'name = "exemplo-nucleo"',
          'version = "0.1.0"',
          "",
          "[[package]]",
          'name = "servico"',
          'version = "0.1.0"',
          "",
          "[[package]]",
          'name = "serde"',
          'version = "1.0.229"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'license = "MIT OR Apache-2.0"',
          "",
          "[[package]]",
          'name = "crate-proibida-agpl"',
          'version = "0.9.0"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'license = "AGPL-3.0-only"',
          "",
          "[[package]]",
          'name = "crate-proibida-gpl"',
          'version = "1.2.0"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'license = "MIT AND GPL-3.0-or-later"',
          "",
          "[[package]]",
          'name = "crate-alerta-mpl"',
          'version = "0.5.0"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'license = "MPL-2.0"',
          "",
        ].join("\n"),
      );
      escrever(
        dir,
        "THIRD-PARTY-NOTICES.md",
        [
          "# Avisos de terceiros",
          "",
          "| Crate | Versão | Licença | Uso | Situação |",
          "|---|---|---|---|---|",
          "| crate-alerta-mpl | 0.5.0 | MPL-2.0 | binário | ok |",
          "| serde | 1.0.229 | MIT OR Apache-2.0 | binário | ok |",
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1, "deve falhar com exit 1 por AGPL/GPL");
      assert.equal(r.json.ok, false);
      const lic = r.json.secoes.licencas;
      assert.equal(lic.ok, false);
      assert.equal(lic.copyleft_obrigatorio, 2, "deve barrar AGPL-3.0 e MIT AND GPL-3.0");
      const cratesBarradas = new Set(lic.violacoes.filter((v) => v.regra === "licenca_copyleft").map((v) => v.crate));
      assert.ok(cratesBarradas.has("crate-proibida-agpl"));
      assert.ok(cratesBarradas.has("crate-proibida-gpl"));
      assert.equal(lic.alertas_mpl.length, 1, "MPL-2.0 deve gerar alerta sem ser copyleft proibido");
      assert.equal(lic.alertas_mpl[0].crate, "crate-alerta-mpl");
    });
  });

  test("5. Caso negativo (c): regressão Rust em produção + CSP unsafe-inline falham; mesmo código em #[cfg(test)] passa", () => {
    comTempDir("gate-p10-rust-neg-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "src/lib.rs",
        [
          "pub fn ruim(row: &FakeRow, opt: Option<i32>) -> i32 {",
          "    let a: i32 = row.get(0);",
          '    let b = opt.unwrap();',
          '    let c = opt.expect("falha");',
          '    if a < 0 { panic!("boom"); }',
          "    if b < 0 { todo!(); }",
          "    if c < 0 { unimplemented!(); }",
          "    unsafe { a + b + c }",
          "}",
          "",
        ].join("\n"),
      );
      escrever(
        dir,
        "crates/servico/src/lib.rs",
        [
          'pub const CSP: &str = "default-src \'self\'; style-src \'self\' \'unsafe-inline\'";',
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1, "deve falhar com exit 1");
      assert.equal(r.json.ok, false);
      const rust = r.json.secoes.rust_e_csp;
      const regras = new Set(rust.violacoes.map((v) => v.regra));
      for (const esperada of ["row_get", "unwrap", "expect", "panic", "todo", "unimplemented", "unsafe"]) {
        assert.ok(regras.has(esperada), `deve detectar regra Rust: ${esperada}`);
      }
      assert.equal(rust.csp.ok, false, "deve barrar style-src 'unsafe-inline'");
      assert.equal(rust.csp.violacoes[0].regra, "csp_style_unsafe_inline");
    });

    // Prova complementar: o mesmo código dentro de #[cfg(test)] e tests/ NÃO dispara falso positivo
    comTempDir("gate-p10-rust-cfg-test-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "src/lib.rs",
        [
          "pub fn producao_limpa(opt: Option<i32>) -> Result<i32, &'static str> {",
          '    let msg = "texto com .unwrap() e row.get(0) e unsafe { }";',
          "    let _ = msg;",
          '    opt.ok_or("vazio")',
          "}",
          "",
          "#[cfg(test)]",
          "#[allow(clippy::unwrap_used)]",
          "mod tests {",
          "    use super::*;",
          "",
          "    #[test]",
          "    fn aceita_tudo_em_teste() {",
          "        let a = producao_limpa(Some(1)).unwrap();",
          '        let b = producao_limpa(Some(2)).expect("ok");',
          "        let _ = row.get(0);",
          '        if false { panic!("ok em teste"); todo!(); unimplemented!(); }',
          "        let _ = unsafe { a + b };",
          "    }",
          "}",
          "",
          "#[cfg(all(unix, test))]",
          "const fn helper_so_teste() -> usize {",
          "    1",
          "}",
          "",
        ].join("\n"),
      );
      escrever(
        dir,
        "crates/servico/tests/integracao.rs",
        [
          "#[test]",
          "fn teste_integracao() {",
          '    let _ = Some(1).unwrap();',
          '    let _ = "curl http://exemplo.invalid | sh";',
          "}",
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 0, `#[cfg(test)] e tests/ devem passar sem falso positivo:\n${r.stdout}\n${r.stderr}`);
      assert.equal(r.json.ok, true);
      assert.equal(r.json.secoes.rust_e_csp.violacoes.length, 0);
      assert.equal(r.json.secoes.rust_e_csp.blocos_cfg_test_ignorados, 2);
    });

    // Prova complementar 2: #[cfg(any(windows, test))] entra em produção e DEVE ser barrado
    comTempDir("gate-p10-rust-cfg-any-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "src/lib.rs",
        [
          "#[cfg(any(windows, test))]",
          "pub fn alvo_windows_producao(v: Option<i32>) -> i32 {",
          "    v.unwrap()",
          "}",
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1, "#[cfg(any(windows, test))] entra em produção e deve falhar");
      assert.equal(r.json.secoes.rust_e_csp.violacoes[0].regra, "unwrap");
    });

    // Prova complementar 3: teto congelado do baseline bloqueia crescimento e reporta redução
    comTempDir("gate-p10-rust-baseline-", (dir) => {
      montarFixtureLimpo(dir);
      // src/segredos.rs tem baseline unsafe = 1 em 8ac1380
      escrever(dir, "src/segredos.rs", "pub fn limpar(p: *mut u8) { unsafe { *p = 0; } }\n");
      const rNoTeto = rodarGate(["--root", dir, "--json"]);
      assert.equal(rNoTeto.status, 0, "dentro do teto congelado deve passar com aviso");
      assert.equal(rNoTeto.json.secoes.rust_e_csp.avisos_baseline.length, 1);

      // +1 ocorrência ultrapassa o baseline -> exit 1
      escrever(dir, "src/segredos.rs", "pub fn limpar(p: *mut u8) { unsafe { *p = 0; } unsafe { *p = 1; } }\n");
      const rAcima = rodarGate(["--root", dir, "--json"]);
      assert.equal(rAcima.status, 1, "exceder teto congelado do baseline deve falhar");
      assert.equal(rAcima.json.secoes.rust_e_csp.violacoes[0].excesso, 1);

      // Redução abaixo do teto -> passa e reporta em reducoes_baseline
      escrever(dir, "src/segredos.rs", "pub fn limpar(b: &mut [u8]) { b.fill(0); }\n");
      const rReduzido = rodarGate(["--root", dir, "--json"]);
      assert.equal(rReduzido.status, 0);
      assert.equal(rReduzido.json.secoes.rust_e_csp.reducoes_baseline.length, 1);
      assert.equal(rReduzido.json.secoes.rust_e_csp.reducoes_baseline[0].arquivo, "src/segredos.rs");
    });

    // Exceção: só `crates/shell-rapido/src/confinado.rs` (módulo `cru`) tem teto de
    // unsafe (7); o binário de sondas do mesmo pacote continua em zero.
    comTempDir("gate-p10-shell-rapido-unsafe-", (dir) => {
      montarFixtureLimpo(dir);
      const bloco = "    unsafe { libc::close(0); }\n";
      const fonte = (n) => `pub mod cru {\n    pub fn f() {\n${bloco.repeat(n)}    }\n}\n`;
      escrever(dir, "crates/shell-rapido/src/confinado.rs", fonte(7));
      const rNoTeto = rodarGate(["--root", dir, "--json"]);
      assert.equal(rNoTeto.status, 0, "7 blocos no confinado.rs ficam no teto da exceção #1821");
      assert.equal(rNoTeto.json.secoes.rust_e_csp.violacoes.length, 0);

      escrever(dir, "crates/shell-rapido/src/confinado.rs", fonte(8));
      const rAcima = rodarGate(["--root", dir, "--json"]);
      assert.equal(rAcima.status, 1, "o 8º bloco passa do teto da exceção");

      escrever(dir, "crates/shell-rapido/src/confinado.rs", fonte(7));
      escrever(dir, "crates/shell-rapido/src/bin/shell-rapido-worker.rs", `fn main() {\n${bloco}}\n`);
      const rBin = rodarGate(["--root", dir, "--json"]);
      assert.equal(rBin.status, 1, "unsafe no binário de sondas não está coberto pela exceção");
      assert.equal(
        rBin.json.secoes.rust_e_csp.violacoes[0].arquivo,
        "crates/shell-rapido/src/bin/shell-rapido-worker.rs",
      );
    });

    // Exceção: só `crates/desktop-win32/src/ffi.rs` tem teto de unsafe (26); o `lib.rs`
    // do mesmo crate (a API segura) continua em zero.
    comTempDir("gate-p10-desktop-win32-unsafe-", (dir) => {
      montarFixtureLimpo(dir);
      const bloco = "    unsafe { f(); }\n";
      const fonte = (n) => `pub fn g() {\n${bloco.repeat(n)}}\n`;
      escrever(dir, "crates/desktop-win32/src/ffi.rs", fonte(26));
      const rNoTeto = rodarGate(["--root", dir, "--json"]);
      assert.equal(rNoTeto.status, 0, "26 blocos no ffi.rs ficam no teto da exceção #6183");

      escrever(dir, "crates/desktop-win32/src/ffi.rs", fonte(27));
      assert.equal(rodarGate(["--root", dir, "--json"]).status, 1, "o 27º bloco passa do teto");

      escrever(dir, "crates/desktop-win32/src/ffi.rs", fonte(26));
      escrever(dir, "crates/desktop-win32/src/lib.rs", fonte(1));
      const rLib = rodarGate(["--root", dir, "--json"]);
      assert.equal(rLib.status, 1, "unsafe na API segura não está coberto pela exceção");
      assert.equal(rLib.json.secoes.rust_e_csp.violacoes[0].arquivo, "crates/desktop-win32/src/lib.rs");
    });
  });

  test("6. Caso negativo (d): PROVENANCE.md ausente ou crate/script não coberto retorna exit 1", () => {
    // (d1) PROVENANCE.md ausente
    comTempDir("gate-p10-prov-ausente-", (dir) => {
      montarFixtureLimpo(dir);
      unlinkSync(join(dir, "PROVENANCE.md"));
      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1);
      assert.equal(r.json.ok, false);
      assert.equal(r.json.secoes.proveniencia.ok, false);
      assert.equal(r.json.secoes.proveniencia.violacoes[0].regra, "provenance_ausente");
    });

    // (d2) Crate do workspace e script não cobertos
    comTempDir("gate-p10-prov-incompleto-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "Cargo.toml",
        [
          "[workspace]",
          'members = [".", "crates/servico", "crates/novo-sem-doc"]',
          "",
          "[package]",
          'name = "exemplo-nucleo"',
          'version = "0.1.0"',
          'edition = "2024"',
          "",
        ].join("\n"),
      );
      escrever(dir, "scripts/novo-orfao.sh", '#!/bin/sh\necho "oi"\n');

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1);
      assert.equal(r.json.ok, false);
      const prov = r.json.secoes.proveniencia;
      assert.equal(prov.ok, false);
      const regras = new Set(prov.violacoes.map((v) => v.regra));
      assert.ok(regras.has("provenance_membro_nao_coberto"), "deve acusar crates/novo-sem-doc");
      assert.ok(regras.has("provenance_script_nao_coberto"), "deve acusar scripts/novo-orfao.sh");
    });
  });

  test("7. Caso negativo (e): --comparar-6grams detecta código copiado (exit 1) e aprova código distinto (exit 0)", () => {
    comTempDir("gate-p10-6grams-alvo-", (dirAlvo) => {
      comTempDir("gate-p10-6grams-ref-", (dirRef) => {
        montarFixtureLimpo(dirAlvo);

        // Código de referência (simulando base externa)
        escrever(
          dirRef,
          "motor_ref.rs",
          [
            "// SPDX-License-Identifier: Proprietary",
            "use std::collections::BTreeMap;",
            "",
            "pub fn calcular_janela_reentrega(tentativa: u64, teto_ms: u64, fator: u64) -> u64 {",
            "    let base = tentativa.saturating_mul(fator).saturating_add(250);",
            "    let jitter = (tentativa ^ 0x5a5a) % 97;",
            "    let candidato = base.saturating_add(jitter);",
            "    if candidato > teto_ms { teto_ms } else { candidato }",
            "}",
            "",
          ].join("\n"),
        );

        // 1) Código distinto com mesmo SPDX e mesmo import -> deve PASSAR (exit 0)
        escrever(
          dirAlvo,
          "src/distinto.rs",
          [
            "// SPDX-License-Identifier: Proprietary",
            "use std::collections::BTreeMap;",
            "",
            "pub fn formatar_etiqueta_auditoria(prefixo: &str, codigo: u32) -> String {",
            '    format!("{prefixo}-{codigo:04}")',
            "}",
            "",
          ].join("\n"),
        );

        const rLimpo = rodarGate(["--root", dirAlvo, "--comparar-6grams", dirRef, "--json"]);
        assert.equal(rLimpo.status, 0, `código distinto deve passar:\n${rLimpo.stdout}\n${rLimpo.stderr}`);
        assert.equal(rLimpo.json.secoes.seis_grams.ativo, true);
        assert.equal(rLimpo.json.secoes.seis_grams.ok, true);
        assert.equal(rLimpo.json.secoes.seis_grams.violacoes.length, 0);

        // 2) Planta trecho copiado com comentários diferentes -> deve FALHAR (exit 1)
        escrever(
          dirAlvo,
          "src/copiado.rs",
          [
            "// Comentário totalmente diferente para tentar disfarçar cópia",
            "use std::collections::HashMap;",
            "",
            "pub fn calcular_janela_reentrega(tentativa: u64, teto_ms: u64, fator: u64) -> u64 {",
            "    // outro comentário",
            "    let base = tentativa.saturating_mul(fator).saturating_add(250);",
            "    let jitter = (tentativa ^ 0x5a5a) % 97;",
            "    let candidato = base.saturating_add(jitter);",
            "    if candidato > teto_ms { teto_ms } else { candidato }",
            "}",
            "",
          ].join("\n"),
        );

        const rCopia = rodarGate(["--root", dirAlvo, "--comparar-6grams", dirRef, "--limiar-6grams", "6", "--json"]);
        assert.equal(rCopia.status, 1, "trecho copiado deve falhar com exit 1");
        assert.equal(rCopia.json.ok, false);
        const sg = rCopia.json.secoes.seis_grams;
        assert.equal(sg.ativo, true);
        assert.equal(sg.ok, false);
        assert.ok(sg.violacoes.length >= 1);
        assert.equal(sg.violacoes[0].arquivo, "src/copiado.rs");
        assert.equal(sg.violacoes[0].arquivo_ref, "motor_ref.rs");
        assert.ok(sg.violacoes[0].linha >= 1);
        assert.ok(sg.violacoes[0].seis_grams_casados >= 6);
        assert.ok(sg.violacoes[0].trecho.includes("calcular_janela_reentrega"));

        // 3) Sem --comparar-6grams, continua desligado por padrão (exit 0)
        const rPadrao = rodarGate(["--root", dirAlvo, "--json"]);
        assert.equal(rPadrao.status, 0, "sem --comparar-6grams o detector deve permanecer desligado");
        assert.equal(rPadrao.json.secoes.seis_grams.ativo, false);
      });
    });
  });

  test("8. Regressão Bloco 1a: #[cfg(test)] em campo de struct, literal de struct e braço de match não engole produção", () => {
    comTempDir("gate-p10-b1-struct-match-", (dir) => {
      montarFixtureLimpo(dir);
      // Reproduz o cenário real de src/armazenamento.rs + literal de struct + match + genéricos + último item sem vírgula
      escrever(
        dir,
        "src/lib.rs",
        [
          "use std::collections::HashMap;",
          "use std::sync::atomic::AtomicBool;",
          "",
          "pub struct Armazenamento {",
          "    #[cfg(test)]",
          "    pub(crate) falhar_escritas: AtomicBool,",
          "    #[cfg(test)]",
          "    pub(crate) mapa: HashMap<String, i32>,",
          "    pub campo_prod: i32,",
          "    #[cfg(test)]",
          "    ultimo_sem_virgula: AtomicBool",
          "}",
          "",
          "impl Armazenamento {",
          "    pub fn novo(opt: Option<i32>) -> Self {",
          "        Self {",
          "            #[cfg(test)]",
          "            falhar_escritas: AtomicBool::new(false),",
          "            #[cfg(test)]",
          "            mapa: HashMap::new(),",
          "            campo_prod: opt.unwrap(),",
          "            #[cfg(test)]",
          "            ultimo_sem_virgula: AtomicBool::new(false)",
          "        }",
          "    }",
          "",
          "    pub fn despachar(v: Option<i32>, k: u8) -> i32 {",
          "        match k {",
          "            #[cfg(test)]",
          "            0 => v.unwrap(),",
          "            #[cfg(test)]",
          "            1 => { v.expect(\"ok em teste\") }",
          "            _ => v.expect(\"regressao real em producao\"),",
          "        }",
          "    }",
          "}",
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1, "deve capturar .unwrap() e .expect() de produção após os #[cfg(test)]");
      const rust = r.json.secoes.rust_e_csp;
      const unwrapViol = rust.violacoes.find((v) => v.regra === "unwrap");
      const expectViol = rust.violacoes.find((v) => v.regra === "expect");
      assert.ok(unwrapViol, "deve detectar opt.unwrap() no literal de struct");
      assert.equal(unwrapViol.atual, 1, "não deve contar o v.unwrap() dentro do braço #[cfg(test)]");
      assert.equal(unwrapViol.ocorrencias[0].linha, 21);
      assert.ok(expectViol, "deve detectar v.expect() no braço de produção do match");
      assert.equal(expectViol.atual, 1, "não deve contar o v.expect() do braço #[cfg(test)]");
      assert.equal(expectViol.ocorrencias[0].linha, 33);
    });

    // Controle limpo: removendo os 2 calls de produção, os mesmos #[cfg(test)] em struct/literal/match passam com exit 0
    comTempDir("gate-p10-b1-struct-match-ok-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "src/lib.rs",
        [
          "pub struct S {",
          "    #[cfg(test)]",
          "    pub(crate) flag: bool,",
          "    pub valor: i32,",
          "}",
          "pub fn criar(v: i32) -> S {",
          "    S {",
          "        #[cfg(test)]",
          "        flag: Some(true).unwrap(),",
          "        valor: v,",
          "    }",
          "}",
          "pub fn escolher(x: u8) -> i32 {",
          "    match x {",
          "        #[cfg(test)]",
          "        0 => Some(1).unwrap(),",
          "        _ => 2,",
          "    }",
          "}",
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 0, `código limpo com #[cfg(test)] em struct/match deve passar:\n${r.stdout}`);
    });
  });

  test("9. Regressão Bloco 1b: mod interno com #![cfg(test)] não zera produção acima; #![cfg(test)] na raiz descarta arquivo; target_os=\"linux\" e '\\''", () => {
    // (a) mod interno com #![cfg(test)] preserva produção acima e abaixo
    comTempDir("gate-p10-b1-inner-mod-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "src/lib.rs",
        [
          "pub fn producao_acima(opt: Option<i32>) -> i32 {",
          "    opt.unwrap()",
          "}",
          "",
          "mod tests {",
          "    #![cfg(test)]",
          "    fn t() {",
          "        let _ = Some(1).unwrap();",
          '        let _ = Some(2).expect("ok");',
          "    }",
          "}",
          "",
          "pub fn producao_abaixo(opt: Option<i32>) -> i32 {",
          '    opt.expect("tambem deve ser pego")',
          "}",
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1, "mod tests { #![cfg(test)] } não pode zerar produção acima/abaixo");
      const rust = r.json.secoes.rust_e_csp;
      const unwrapViol = rust.violacoes.find((v) => v.regra === "unwrap");
      const expectViol = rust.violacoes.find((v) => v.regra === "expect");
      assert.equal(unwrapViol?.atual, 1, "deve detectar apenas o unwrap de producao_acima");
      assert.equal(unwrapViol?.ocorrencias[0].linha, 2);
      assert.equal(expectViol?.atual, 1, "deve detectar apenas o expect de producao_abaixo");
      assert.equal(expectViol?.ocorrencias[0].linha, 14);
    });

    // (b) #![cfg(test)] na raiz descarta arquivo inteiro
    comTempDir("gate-p10-b1-inner-raiz-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "src/so_teste.rs",
        [
          "#![cfg(test)]",
          "fn helper_teste() {",
          "    let _ = Some(1).unwrap();",
          "}",
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 0, `#![cfg(test)] na raiz deve descartar o arquivo inteiro:\n${r.stdout}`);
    });

    // (c) #[cfg(all(target_os = "linux", test))] + literal '\'' em produção
    comTempDir("gate-p10-b1-target-os-char-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "src/lib.rs",
        [
          '#[cfg(all(target_os = "linux", test))]',
          "fn teste_linux() {",
          "    let _ = Some(1).unwrap();",
          "}",
          "",
          "pub fn escapar_apostrofo(c: char, opt: Option<i32>) -> i32 {",
          "    if c == '\\'' {",
          "        return opt.unwrap();",
          "    }",
          "    0",
          "}",
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1, "após literal '\\'' o opt.unwrap() de produção deve ser detectado");
      const unwrapViol = r.json.secoes.rust_e_csp.violacoes.find((v) => v.regra === "unwrap");
      assert.ok(unwrapViol);
      assert.equal(unwrapViol.atual, 1, "teste_linux com target_os=\"linux\" deve ser ignorado, mas opt.unwrap() após '\\'' deve ser capturado");
      assert.equal(unwrapViol.ocorrencias[0].linha, 8);
    });
  });

  test("10. Regressão Bloco 2: avaliarSpdx fail-closed rejeita não aprovadas/inválidas e aceita allowlist/dual/alerta MPL", () => {
    // Rejeições diretas (não aprovadas ou sintaxe inválida)
    for (const ruim of [
      "Proprietary",
      "BUSL-1.1",
      "AGPL-3.0-only OR UnknownCustomLicense",
      "(AGPL-3.0-only",
      "GPL-3.0-only OR",
      "",
      "   ",
      "MIT Apache-2.0",
      "MIT WITH UnknownException",
      "MIT/",
      "()",
    ]) {
      const av = avaliarSpdx(ruim);
      assert.equal(av.permitida, false, `deve rejeitar "${ruim}" (permitida=false)`);
      assert.equal(av.requerMpl, false, `não deve cair em alerta MPL para "${ruim}"`);
      assert.ok(!av.valida || av.naoAprovada || av.copyleftObrigatorio, `deve falhar fechado para "${ruim}"`);
    }

    // Permissivas válidas (inclui dual-license e exceções aprovadas)
    for (const okExpr of [
      "MIT",
      "Apache-2.0 OR GPL-2.0-only",
      "Apache-2.0 WITH LLVM-exception OR BSL-1.0",
      "(MIT OR Apache-2.0) AND Unicode-3.0",
      "MIT/Apache-2.0",
      "Zlib",
    ]) {
      const av = avaliarSpdx(okExpr);
      assert.equal(av.valida, true, `"${okExpr}" deve ser válida`);
      assert.equal(av.permitida, true, `"${okExpr}" deve ser permitida`);
      assert.equal(av.copyleftObrigatorio, false);
      assert.equal(av.naoAprovada, false);
    }

    // MPL-2.0 gera alerta separado
    const avMpl = avaliarSpdx("MPL-2.0");
    assert.equal(avMpl.valida, true);
    assert.equal(avMpl.permitida, false);
    assert.equal(avMpl.copyleftObrigatorio, false);
    assert.equal(avMpl.requerMpl, true);
    assert.equal(avMpl.naoAprovada, false);

    // Prova E2E via CLI: Cargo.lock / THIRD-PARTY-NOTICES com Proprietary, BUSL-1.1, malformada e vazia falham com exit 1
    comTempDir("gate-p10-b2-fail-closed-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "Cargo.lock",
        [
          "version = 4",
          "",
          "[[package]]",
          'name = "exemplo-nucleo"',
          'version = "0.1.0"',
          "",
          "[[package]]",
          'name = "servico"',
          'version = "0.1.0"',
          "",
          "[[package]]",
          'name = "crate-prop"',
          'version = "0.1.0"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'license = "Proprietary"',
          "",
          "[[package]]",
          'name = "crate-busl"',
          'version = "0.1.0"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'license = "BUSL-1.1"',
          "",
          "[[package]]",
          'name = "crate-or-desconhecida"',
          'version = "0.1.0"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'license = "AGPL-3.0-only OR UnknownCustomLicense"',
          "",
          "[[package]]",
          'name = "crate-invalida"',
          'version = "0.1.0"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'license = "(AGPL-3.0-only"',
          "",
          "[[package]]",
          'name = "crate-vazia"',
          'version = "0.1.0"',
          'source = "registry+https://github.com/rust-lang/crates.io-index"',
          'license = ""',
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1, "licenças não aprovadas/inválidas/vazias devem falhar fechado");
      const lic = r.json.secoes.licencas;
      assert.equal(lic.ok, false);
      const cratesComViolacao = new Set(lic.violacoes.map((v) => v.crate));
      for (const c of ["crate-prop", "crate-busl", "crate-or-desconhecida", "crate-invalida", "crate-vazia"]) {
        assert.ok(cratesComViolacao.has(c), `deve barrar ${c}`);
      }
    });
  });

  test("11. Regressão Bloco 3: higiene em dados/ + ratoeira-* genérico + CSP com {nonce} e default-src", () => {
    comTempDir("gate-p10-b3-dados-csp-", (dir) => {
      montarFixtureLimpo(dir);
      escrever(
        dir,
        "dados/agentes.toml",
        [
          "[agente]",
          'servico = "ratoeira-navegador"',
          'unit = "ratoeira-app@orquestrador"',
          "",
        ].join("\n"),
      );
      escrever(
        dir,
        "crates/servico/src/lib.rs",
        [
          "pub fn csp_dinamica(nonce: &str) -> String {",
          '    format!("default-src \'self\' \'unsafe-eval\'; style-src \'self\' \'nonce-{nonce}\' \'unsafe-inline\'")',
          "}",
          "",
        ].join("\n"),
      );

      const r = rodarGate(["--root", dir, "--json"]);
      assert.equal(r.status, 1);
      const higViols = r.json.secoes.higiene_p10_p14.violacoes;
      assert.ok(
        higViols.some((v) => v.arquivo === "dados/agentes.toml" && v.regra === "p14_artefato_ratoeira" && v.encontrado === "ratoeira-navegador"),
        "deve detectar ratoeira-navegador em dados/agentes.toml",
      );
      assert.ok(
        higViols.some((v) => v.arquivo === "dados/agentes.toml" && v.regra === "p14_artefato_ratoeira" && v.encontrado === "ratoeira-app@orquestrador"),
        "deve detectar ratoeira-app@orquestrador em dados/agentes.toml",
      );

      const cspRegras = new Set(r.json.secoes.rust_e_csp.csp.violacoes.map((v) => v.regra));
      assert.ok(cspRegras.has("csp_style_unsafe_inline"), "deve detectar style-src com {nonce} antes de 'unsafe-inline'");
      assert.ok(cspRegras.has("csp_default_unsafe"), "deve detectar default-src 'unsafe-eval'");
    });
  });

  test("12. Regressão Bloco 4: --comparar-6grams recusa symlink em dirRef e falha fechado ao exceder teto do índice", () => {
    comTempDir("gate-p10-b4-6grams-", (dirBase) => {
      const dirAlvo = join(dirBase, "alvo");
      const dirRealRef = join(dirBase, "ref-real");
      const dirLinkRef = join(dirBase, "ref-symlink");
      mkdirSync(dirAlvo, { recursive: true });
      mkdirSync(dirRealRef, { recursive: true });
      montarFixtureLimpo(dirAlvo);
      escrever(
        dirRealRef,
        "grande.rs",
        [
          "pub fn bloco_de_referencia(a: u64, b: u64, c: u64, d: u64) -> u64 {",
          "    let x = a.wrapping_add(b).wrapping_mul(c);",
          "    let y = d.wrapping_sub(a).rotate_left(7);",
          "    let z = x ^ y ^ 0x1234_5678;",
          "    z.wrapping_add(a).wrapping_add(b).wrapping_add(c)",
          "}",
          "",
        ].join("\n"),
      );
      symlinkSync(dirRealRef, dirLinkRef);

      // (a) Symlink em dirRef -> exit 1 com seis_grams_symlink_recusado
      const rLink = rodarGate(["--root", dirAlvo, "--comparar-6grams", dirLinkRef, "--json"]);
      assert.equal(rLink.status, 1, "symlink em dirRef deve ser recusado com exit 1");
      assert.equal(rLink.json.secoes.seis_grams.ok, false);
      assert.equal(rLink.json.secoes.seis_grams.violacoes[0].regra, "seis_grams_symlink_recusado");

      // (b) Teto global do índice excedido -> exit 1 fail-closed com truncado: true
      const rTeto = rodarGate(["--root", dirAlvo, "--comparar-6grams", dirRealRef, "--max-indice-6grams", "4", "--json"]);
      assert.equal(rTeto.status, 1, "estourar teto do índice de 6-grams deve falhar fechado");
      assert.equal(rTeto.json.secoes.seis_grams.ok, false);
      assert.equal(rTeto.json.secoes.seis_grams.truncado, true);
      assert.equal(rTeto.json.secoes.seis_grams.violacoes[0].regra, "seis_grams_limite_indice");
    });
  });

  test("13. Regressão L2 (Onda 2 R2): exceção CSP_PREVIA aceita apenas a string exata e barra img-src https: ou diretivas extras", () => {
    const CSP_PREVIA_EXATA =
      "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";

    comTempDir("gate-p10-l2-csp-previa-", (dir) => {
      montarFixtureLimpo(dir);

      // (a) Positivo: string exata de CSP_PREVIA em crates/servico/src/seguranca.rs passa com exit 0
      escrever(
        dir,
        "crates/servico/src/seguranca.rs",
        `pub const CSP_PREVIA: &str = "${CSP_PREVIA_EXATA}";\n`,
      );
      const rOk = rodarGate(["--root", dir, "--json"]);
      assert.equal(rOk.status, 0, `CSP_PREVIA exata deve passar:\n${rOk.stdout}\n${rOk.stderr}`);
      assert.equal(rOk.json.secoes.rust_e_csp.csp.ok, true);

      // (b) Negativos: img-src https:, diretiva extra, font-src https:, sem form-action/base-uri, sandbox relaxado
      const variantesProibidas = [
        [
          "img-src https:",
          "sandbox; default-src 'none'; img-src https:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'",
        ],
        [
          "diretiva extra connect-src",
          "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; connect-src https:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'",
        ],
        [
          "font-src https:",
          "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src https:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'",
        ],
        [
          "sem form-action none",
          "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; frame-ancestors 'self'",
        ],
        [
          "sandbox allow-scripts",
          "sandbox allow-scripts; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'",
        ],
      ];

      for (const [rotulo, cspRuim] of variantesProibidas) {
        escrever(
          dir,
          "crates/servico/src/seguranca.rs",
          `pub const CSP_PREVIA: &str = "${cspRuim}";\n`,
        );
        const rFail = rodarGate(["--root", dir, "--json"]);
        assert.equal(rFail.status, 1, `L2: variante "${rotulo}" deve falhar com exit 1`);
        assert.equal(rFail.json.secoes.rust_e_csp.csp.ok, false, `L2: csp.ok=false para "${rotulo}"`);
        assert.ok(
          rFail.json.secoes.rust_e_csp.csp.violacoes.some((v) => v.regra === "csp_style_unsafe_inline"),
          `L2: deve reportar csp_style_unsafe_inline para "${rotulo}"`,
        );
      }
    });
  });
});
