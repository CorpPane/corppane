#!/usr/bin/env node
// Testes da guarda estática da ponte nativa (a).
//
// Execução:
//   node --test scripts/guarda-ponte-nativa.test.mjs

import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import { conferirPonteNativa, diretivasFrameSrc, lerFontes } from "./guarda-ponte-nativa.mjs";

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), "..");
const real = () => lerFontes(RAIZ);

function falhaCom(fontes, trecho) {
  const f = conferirPonteNativa(fontes);
  assert.ok(
    f.some((x) => x.includes(trecho)),
    `esperava falha com "${trecho}", veio ${JSON.stringify(f)}`,
  );
}

describe("guarda da ponte nativa", () => {
  test("o repositório de hoje passa", () => {
    assert.deepEqual(conferirPonteNativa(real()), []);
  });

  test("acha frame-src em JSON, JS e HTML, só com fontes da lista", () => {
    const f = real();
    for (const chave of ["tauri", "empacotar", "offline"]) {
      const d = diretivasFrameSrc(f[chave]);
      assert.ok(d.length > 0, chave);
      assert.ok(d.every((x) => x.includes("'self'")), chave);
    }
  });

  test('principal.json sem "local": true falha', () => {
    const f = real();
    const cap = JSON.parse(f.capacidade);
    cap.local = false;
    f.capacidade = JSON.stringify(cap);
    falhaCom(f, '"local": true');
    delete cap.local;
    f.capacidade = JSON.stringify(cap);
    falhaCom(f, '"local": true');
  });

  test("principal.json com windows ou outra webview falha", () => {
    const f = real();
    const cap = JSON.parse(f.capacidade);
    f.capacidade = JSON.stringify({ ...cap, windows: ["*"] });
    falhaCom(f, "windows");
    f.capacidade = JSON.stringify({ ...cap, webviews: ["principal", "plugin"] });
    falhaCom(f, "webviews");
  });

  test("frame-src do desktop com a origem dos plugins falha", () => {
    const f = real();
    f.tauri = f.tauri.replaceAll("frame-src 'self'", "frame-src 'self' https://plugins.apps.exemplo.com");
    falhaCom(f, "tauri: frame-src aceita https://plugins.apps.exemplo.com");
  });

  test("frame-src do celular com curinga ou esquema aberto falha", () => {
    const f = real();
    f.empacotar = f.empacotar.replaceAll("frame-src 'self'", "frame-src 'self' https:");
    falhaCom(f, "empacotar: frame-src aceita https:");
    const g = real();
    g.offline = g.offline.replace("frame-src 'self'", "frame-src *");
    falhaCom(g, "offline: frame-src aceita *");
  });

  test("CSP sem frame-src (cai no default-src) falha", () => {
    const f = real();
    f.offline = f.offline.replace(/frame-src[^;]*;/, "");
    falhaCom(f, "offline: nenhuma diretiva frame-src");
  });

  test("Capacitor com allowNavigation falha", () => {
    const f = real();
    const c = JSON.parse(f.capacitor);
    c.server.allowNavigation = ["plugins.apps.exemplo.com"];
    f.capacitor = JSON.stringify(c);
    falhaCom(f, "allowNavigation");
  });

  test("Android sem isMainFrame falha", () => {
    const f = real();
    f.android = f.android.replace("!isMainFrame || ", "");
    falhaCom(f, "android: sumiu a recusa");
  });

  test("Android com a conferência só em comentário falha", () => {
    const f = real();
    const antes = f.android;
    f.android = f.android.replace(
      /if \(!isMainFrame \|\| sourceOrigin\.toString\(\) != ORIGEM_PACOTE_LOCAL\) \{\s*return@addWebMessageListener\s*\}/,
      "// if (!isMainFrame || sourceOrigin.toString() != ORIGEM_PACOTE_LOCAL) { return@addWebMessageListener }",
    );
    assert.notEqual(f.android, antes, "a mutação tem que pegar");
    falhaCom(f, "android: sumiu a recusa");
  });

  test("Android aceitando outra origem no listener falha", () => {
    const f = real();
    f.android = f.android.replace("setOf(ORIGEM_PACOTE_LOCAL)", 'setOf(ORIGEM_PACOTE_LOCAL, "*")');
    falhaCom(f, "ORIGENS_PERMITIDAS_PONTE");
  });

  test("iOS sem isMainFrame falha", () => {
    const f = real();
    f.ios = f.ios.replace("guard message.frameInfo.isMainFrame,", "guard");
    falhaCom(f, "ios: sumiu o guard");
  });

  test("iOS aceitando outro host falha", () => {
    const f = real();
    f.ios = f.ios.replace('origin.host == "localhost",', 'origin.host.hasSuffix("localhost"),');
    falhaCom(f, "ios: sumiu o guard");
  });
  test("#4327 A3: origem de casca nativa citada no servidor da vista falha", () => {
    const f = real();
    f.vistaServidor = f.vistaServidor.replace(
      "Some(propria) => csp_plugin(&propria),",
      'Some(propria) => csp_plugin(&format!("{propria} http://tauri.localhost")),',
    );
    assert.notEqual(f.vistaServidor, real().vistaServidor, "a mutação tem que pegar");
    falhaCom(f, "csp_da_vista deixou de ser só");
    falhaCom(f, "localhost");
  });

  test("#4420 N1: frame-ancestors de volta na CSP da vista falha", () => {
    const f = real();
    f.vistaDominio = f.vistaDominio.replace(
      'frame-src \'none\'; child-src \'none\'; webrtc \'block\'; sandbox allow-scripts"',
      'frame-src \'none\'; child-src \'none\'; webrtc \'block\'; sandbox allow-scripts; frame-ancestors {origem_portal}"',
    );
    assert.notEqual(f.vistaDominio, real().vistaDominio, "a mutação tem que pegar");
    falhaCom(f, "csp_plugin voltou a ter frame-ancestors");
  });

  test("#4420 N1: csp_da_vista montando frame-ancestors com o portal falha", () => {
    const f = real();
    f.vistaServidor = f.vistaServidor.replace(
      "Some(propria) => csp_plugin(&propria),",
      'Some(propria) => format!("{}; frame-ancestors {}", csp_plugin(&propria), origem_portal_da_vista(v).unwrap_or_default()),',
    );
    assert.notEqual(f.vistaServidor, real().vistaServidor, "a mutação tem que pegar");
    falhaCom(f, "csp_da_vista");
  });

  test("#4420 N1: entrada HTML sem exigir Sec-Fetch-Dest: iframe falha", () => {
    const f = real();
    f.vistaServidor = f.vistaServidor.replace('if e_html && destino != "iframe" {', "if false {");
    assert.notEqual(f.vistaServidor, real().vistaServidor, "a mutação tem que pegar");
    falhaCom(f, "Sec-Fetch-Dest: iframe");
  });

  test("#4327 A3: origem do portal montada de outro jeito falha", () => {
    const f = real();
    f.vistaServidor = f.vistaServidor.replace(
      'format!("https://{p}")',
      'format!("{p}")',
    );
    falhaCom(f, "só https://<portal>");
  });

  test("#4327 A3: frame-ancestors da casca com origem fixa falha", () => {
    const f = real();
    f.vistaDominio = f.vistaDominio.replace(
      'sandbox allow-scripts; frame-ancestors {origem_portal}"',
      'sandbox allow-scripts; frame-ancestors {origem_portal} capacitor://localhost"',
    );
    assert.notEqual(f.vistaDominio, real().vistaDominio, "a mutação tem que pegar");
    falhaCom(f, "só {origem_portal}");
  });

  test("#4327 A3: casca emoldurável por outra origem falha", () => {
    const f = real();
    f.vistaServidor = f.vistaServidor.replace("csp_casca_plugin(\n        &portal,", "csp_casca_plugin(\n        &outra,");
    f.vistaServidor = f.vistaServidor.replace("csp_casca_plugin(&portal,", "csp_casca_plugin(&outra,");
    falhaCom(f, "casca deixou de ser só o portal");
  });
});
