// D2-C fatia 1: paridade estatica dos 34 comandos IPC entre a permissao Tauri, o
// build.rs (AppManifest::commands) e o ipc_comandos.rs (fn + generate_handler!); "so a tela"
// : nenhuma URL remota no tauri.conf.json, endereco do portal configurado na 1a abertura.
// Sem Cargo: le o fonte Rust como texto.
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { auditarDesktop } from "../desktop/scripts/verificar-desktop.mjs";

const DESKTOP_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), ".."), "desktop");
const ler = (rel) => readFileSync(join(DESKTOP_DIR, rel), "utf8");

const doToml = () => {
  const m = /commands\.allow\s*=\s*\[([\s\S]*?)\]/.exec(ler("permissions/orquestrador-ponte-fechada.toml"));
  return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
};
const doBuild = () => {
  const m = /const COMANDOS_IPC: &\[&str\] = &\[([\s\S]*?)\];/.exec(ler("build.rs"));
  assert.ok(m, "build.rs sem COMANDOS_IPC");
  return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
};
const doIpc = () => {
  const fonte = ler("src/ipc_comandos.rs");
  const handler = /generate_handler!\[([\s\S]*?)\]/.exec(fonte);
  assert.ok(handler, "ipc_comandos.rs sem generate_handler!");
  const registrados = handler[1].split(",").map((s) => s.trim()).filter(Boolean);
  const comandos = [...fonte.matchAll(/#\[tauri::command\(rename_all = "snake_case"\)\]\s*pub async fn (\w+)\(/g)].map((x) => x[1]);
  return { registrados, comandos, todasAsFns: [...fonte.matchAll(/#\[tauri::command/g)].length };
};
const ordenado = (l) => [...l].sort();

test("34 comandos: permissao, build.rs e ipc_comandos.rs em paridade 1:1", () => {
  const toml = doToml();
  const build = doBuild();
  const { registrados, comandos, todasAsFns } = doIpc();
  assert.equal(toml.length, 34);
  assert.equal(new Set(toml).size, 34);
  assert.deepEqual(ordenado(build), ordenado(toml));
  assert.deepEqual(ordenado(registrados), ordenado(toml));
  assert.deepEqual(ordenado(comandos), ordenado(toml));
  assert.equal(todasAsFns, 34, "todo #[tauri::command] tem que estar na allowlist");
});

test("main.rs: sem console, guarda de partida e registro unico dos comandos", () => {
  const main = ler("src/main.rs");
  assert.match(main, /#!\[windows_subsystem = "windows"\]/);
  assert.match(main, /#!\[forbid\(unsafe_code\)\]/);
  assert.match(main, /verificar_guarda_partida_processo\(\)/);
  assert.match(main, /argumentos_webview2_por_politica\(/);
  assert.match(main, /WEBVIEW2_BROWSER_EXECUTABLE_FOLDER/);
  assert.match(ler("Cargo.toml"), /^nucleo-desktop-core = \{ path = "..\/crates\/desktop-core" \}/m);
  assert.match(main, /ipc_comandos::registrar\(/);
  assert.equal((main.match(/invoke_handler/g) || []).length, 0, "invoke_handler so em ipc_comandos.rs");
  assert.match(main, /RunEvent::ExitRequested \{\s*code: None, api, \.\.\s*\}/);
});

test("janela principal sob demanda e identificador num lugar so", () => {
  const conf = JSON.parse(ler("tauri.conf.json"));
  assert.equal(conf.app.windows[0].label, "principal");
  assert.equal(conf.app.windows[0].create, false);
  assert.equal(conf.app.windows[0].url, "configurar.html");
  for (const rel of ["src/main.rs", "src/janela.rs", "src/ipc_comandos.rs", "build.rs", "ci/windows-release.yml"]) {
    assert.equal(ler(rel).includes(conf.identifier), false, `${rel} repete o identifier; leia do tauri.conf.json`);
  }
  for (const rel of ["src/main.rs", "src/janela.rs", "src/ipc_comandos.rs"]) {
    const fonte = ler(rel).split("#[cfg(test)]")[0];
    assert.doesNotMatch(fonte, /"https:\/\/[a-z0-9.-]+/i, `${rel} embute endereco de portal; ele vem do portal.json`);
  }
});

function comConf(mutar, verificar) {
  const base = mkdtempSync(join(tmpdir(), "orq-desktop-d2c-"));
  const destino = join(base, "desktop");
  try {
    cpSync(DESKTOP_DIR, destino, { recursive: true });
    const p = join(destino, "tauri.conf.json");
    const conf = JSON.parse(readFileSync(p, "utf8"));
    mutar(conf);
    writeFileSync(p, JSON.stringify(conf, null, 2));
    verificar(auditarDesktop(destino));
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

test("sem URL remota no tauri.conf.json: nem na janela nem em outro campo", () => {
  const remota = (rel) => rel.violacoes.some((v) => v.regra === "tauri_url_remota");
  comConf(() => {}, (rel) => assert.equal(rel.ok, true));
  comConf((c) => (c.app.windows[0].url = "https://corppane.exemplo.com/"), (rel) => assert.ok(remota(rel)));
  comConf((c) => (c.app.windows[0].url = "http://mal.exemplo.com/"), (rel) => assert.ok(remota(rel)));
  comConf((c) => (c.app.windows[0].label = "outra"), (rel) => assert.equal(rel.ok, false));
  comConf((c) => (c.bundle.publisher = "https://mal.exemplo.com/"), (rel) => assert.ok(remota(rel)));
});

// So a tela: endereco na 1a abertura, guardado; upload e janela nova do portal dentro
// da WebView2; nada novo de IPC nem de unsafe.
test("so a tela: pagina local sem script, endereco guardado pelo nucleo, upload e janela nova", () => {
  const conf = JSON.parse(ler("tauri.conf.json"));
  const janela = conf.app.windows[0];
  assert.equal(conf.build.frontendDist, "tela-local");
  assert.equal(janela.dragDropEnabled, false, "arrastar arquivo tem que chegar ao upload do portal");
  assert.equal(conf.app.security.capabilities.length, 1);
  assert.equal(JSON.parse(ler("capabilities/principal.json")).remote, undefined, "portal remoto sem IPC");

  const core = readFileSync(join(DESKTOP_DIR, "..", "crates/desktop-core/src/endereco_portal.rs"), "utf8");
  const constante = (nome) => new RegExp(`pub const ${nome}: &str = "([^"]+)";`).exec(core)?.[1];
  assert.equal(constante("PAGINA_CONFIGURAR"), janela.url);
  for (const pagina of [constante("PAGINA_CONFIGURAR"), constante("PAGINA_CONFIGURAR_ERRO")]) {
    const html = ler(`tela-local/${pagina}`);
    assert.doesNotMatch(html, /<script|\son[a-z]+=|style=|javascript:/i, `${pagina} sem script nem estilo inline`);
    assert.match(html, new RegExp(`<form action="${constante("ROTA_SALVAR_ENDERECO")}" method="get"`));
    assert.match(html, new RegExp(`name="${constante("CAMPO_PORTAL")}"`));
    assert.match(html, /<link rel="stylesheet" href="tela\.css">/);
  }
  assert.match(ler("tela-local/tela.css"), /font: 13px\//, "fonte base 13 px");

  const fonte = ler("src/janela.rs").split("#[cfg(test)]")[0];
  assert.match(fonte, /static EM_CONFIGURACAO: AtomicBool/);
  assert.match(fonte, /decidir_navegacao_tela\(url, url_portal\(app\)\.as_ref\(\), em_configuracao\)/);
  assert.match(fonte, /decidir_janela_nova_tela\(&url, url_portal\(app\)\.as_ref\(\)\)/);
  assert.match(fonte, /salvar_endereco_portal\(&caminho, portal\)/);
  assert.match(fonte, /carregar_endereco_portal\(&c\)/);
  assert.equal((fonte.match(/NewWindowResponse::(\w+)/g) || []).join(","), "NewWindowResponse::Deny", "janela solta nunca");
  assert.match(fonte, /\.on_navigation\(move \|url\| ao_navegar\(&app_nav, url\)\)/);
  assert.match(fonte, /ITEM_ENDERECO => trocar_endereco\(app\)/);
  assert.match(fonte, /fn levar_para<R: Runtime>[\s\S]*?std::thread::spawn/);
  assert.match(ler("src/main.rs"), /janela::iniciar_portal\(app\.handle\(\)\);\s*janela::criar_bandeja/);
  assert.match(fonte, /fn salvar_geometria/);
  assert.match(fonte, /restaurar_geometria\(app, &janela\)/);
});

// D2-C item 3: o atualizador passa o pacote pela barreira antes do Velopack aplicar,
// fecha por padrão e não traz chave privada nem unsafe.
test("atualizador: Velopack primeiro, barreira antes de aplicar, fecha sem chave", () => {
  const main = ler("src/main.rs");
  const at = ler("src/atualizador.rs");
  const corpoMain = main.slice(main.indexOf("fn main() -> ExitCode {"));
  assert.ok(
    corpoMain.indexOf("velopack::VelopackApp::build().run();") < corpoMain.indexOf("guarda_de_partida()"),
    "VelopackApp tem de rodar antes de tudo no main",
  );
  assert.match(main, /mod atualizador;/);
  assert.match(main, /atualizador::iniciar\(app\.handle\(\)\)/);
  assert.match(ler("src/janela.rs"), /aplicar_pendente_ao_sair\(app\);\s*app\.exit\(0\)/);
  assert.match(ler("Cargo.toml"), /^nucleo-atualizacao = \{ path = "\.\.\/crates\/atualizacao" \}$/m);

  // A barreira roda antes de o pacote ficar pendente; recusa apaga o pacote.
  const iAprovar = at.indexOf("aprovar_pacote(");
  const iPendente = at.indexOf("*g = Some(info);");
  assert.ok(iAprovar > 0 && iPendente > iAprovar, "pendência só depois da barreira");
  assert.match(at, /VerificadorMinisign::novo\(\)/, "só o formato pré-hash ED");
  assert.match(at, /AllowVersionDowngrade: false/);
  assert.match(at, /if info\.IsDowngrade \{/);
  assert.match(at, /Err\(recusa\) => \{\s*\/\/[^\n]*\n\s*let _ = std::fs::remove_file\(&pacote_caminho\);/);
  // Aplicar só na saída, sem reinício forçado.
  assert.doesNotMatch(at, /apply_updates_and_restart|unsafe_apply_updates/);
  assert.match(at, /wait_exit_then_apply_updates\(&info, true, false,/);

  // Fecha por padrão: sem as 2 chaves, nada procura; nenhuma chave privada no fonte.
  assert.match(at, /const CHAVE_PRIMARIA: Option<&str> = None;/);
  assert.match(at, /const CHAVE_ROTACAO: Option<&str> = None;/);
  assert.match(at, /if chaves\(\)\.is_err\(\) \|\| versao_seq_de_build\(VERSAO_SEQ_BUILD\)\.is_err\(\) \{/);
  assert.doesNotMatch(at, /untrusted comment: minisign encrypted secret key|RWRTY0Iy/);
  for (const arq of ["src/main.rs", "src/janela.rs", "src/ipc_comandos.rs", "src/atualizador.rs"]) {
    assert.doesNotMatch(ler(arq), /\bunsafe\s*[{(]|\bunsafe\s+fn\b/, `${arq} sem unsafe`);
  }
});
