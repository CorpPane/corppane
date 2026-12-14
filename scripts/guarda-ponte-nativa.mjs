#!/usr/bin/env node
// Guarda estática da ponte nativa (ponto 2 da revisão adversarial dos plugins).
//
// Falha se:
//   - `desktop/capabilities/principal.json` perder `"local": true` (ou ganhar `windows`, que
//     estenderia a capacidade a webviews filhas, onde a vista de plugin poderia morar);
//   - algum `frame-src` do desktop ou do celular aceitar origem além da lista fechada (a origem
//     dos plugins, `https:`, `*`, ...), ou o Capacitor ganhar `allowNavigation`;
//   - a conferência de `isMainFrame` + origem exata sumir de um dos dois plugins nativos;
//   - (A3) o `frame-ancestors` da vista e da casca de plugin deixar de ser montado só de
//     `https://<portal>` (e, na vista, da própria origem de plugins, que é a casca), ou o código
//     dos plugins citar origem de casca nativa (`localhost`, `tauri`, `capacitor:`).
//
// Execução: `node scripts/guarda-ponte-nativa.mjs` (sai 1 com a lista de falhas).
// Testes:   `node --test scripts/guarda-ponte-nativa.test.mjs`.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const ARQUIVOS = {
  capacidade: "desktop/capabilities/principal.json",
  tauri: "desktop/tauri.conf.json",
  capacitor: "mobile/capacitor.config.json",
  empacotar: "mobile/scripts/empacotar-web.mjs",
  offline: "mobile/ponte/offline.html",
  android: "mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorBridgePlugin.kt",
  ios: "mobile/ios/App/App/OrquestradorBridgePlugin.swift",
  vistaServidor: "crates/servico/src/c4_plugins.rs",
  vistaDominio: "crates/subir/src/c4/plugins.rs",
};

/** Únicas fontes aceitas em `frame-src` nos clientes nativos. */
export const FRAME_SRC_PERMITIDO = new Set([
  "'self'",
  "'none'",
  "orq-midia:",
  "http://orq-midia.localhost",
]);

/** Tira comentários de linha (`//`, `///`) para que só código conte. */
function semComentarios(texto) {
  return texto
    .split("\n")
    .filter((l) => !/^\s*\/\//.test(l))
    .map((l) => l.replace(/\s\/\/.*$/, ""))
    .join("\n");
}

/** Todas as diretivas `frame-src` de um texto (CSP em JSON, JS ou HTML). */
export function diretivasFrameSrc(texto) {
  const achadas = [];
  for (const m of texto.matchAll(/frame-src((?:\s+[^\s;"`]+)*)/g)) {
    achadas.push(m[1].trim().split(/\s+/).filter(Boolean));
  }
  return achadas;
}

/**
 * Confere as fontes já lidas (`{chave: texto}`, chaves de `ARQUIVOS`). Devolve a lista de falhas
 * (vazia = ok). Pura, para o teste mutar o texto.
 */
export function conferirPonteNativa(fontes) {
  const falhas = [];

  // 1. Capacidade do desktop só na webview principal.
  let cap;
  try {
    cap = JSON.parse(fontes.capacidade);
  } catch {
    falhas.push("capacidade: principal.json não é JSON");
  }
  if (cap) {
    if (cap.local !== true) falhas.push('capacidade: principal.json perdeu "local": true');
    if ("windows" in cap) {
      falhas.push('capacidade: principal.json ganhou "windows" (vale para webviews filhas)');
    }
    if (!Array.isArray(cap.webviews) || cap.webviews.length !== 1 || cap.webviews[0] !== "principal") {
      falhas.push('capacidade: "webviews" tem que ser só ["principal"]');
    }
  }

  // 2. frame-src fechado no desktop e no celular.
  for (const chave of ["tauri", "empacotar", "offline"]) {
    const dirs = diretivasFrameSrc(fontes[chave] ?? "");
    if (dirs.length === 0) falhas.push(`${chave}: nenhuma diretiva frame-src achada`);
    for (const fontesDir of dirs) {
      for (const f of fontesDir) {
        if (!FRAME_SRC_PERMITIDO.has(f)) falhas.push(`${chave}: frame-src aceita ${f}`);
      }
    }
  }
  let capacitor;
  try {
    capacitor = JSON.parse(fontes.capacitor);
  } catch {
    falhas.push("capacitor: capacitor.config.json não é JSON");
  }
  if (capacitor) {
    const nav = capacitor.server?.allowNavigation;
    if (nav !== undefined && !(Array.isArray(nav) && nav.length === 0)) {
      falhas.push("capacitor: server.allowNavigation tem que ficar vazio");
    }
  }

  // 3. isMainFrame + origem exata nos dois plugins nativos.
  const kt = semComentarios(fontes.android ?? "");
  if (
    !/if\s*\(\s*!isMainFrame\s*\|\|\s*sourceOrigin\.toString\(\)\s*!=\s*ORIGEM_PACOTE_LOCAL\s*\)\s*\{\s*return@addWebMessageListener/.test(
      kt,
    )
  ) {
    falhas.push("android: sumiu a recusa por !isMainFrame || origem != ORIGEM_PACOTE_LOCAL");
  }
  if (!/ORIGENS_PERMITIDAS_PONTE\s*=\s*setOf\(\s*ORIGEM_PACOTE_LOCAL\s*\)/.test(kt)) {
    falhas.push("android: ORIGENS_PERMITIDAS_PONTE deixou de ser só a origem local");
  }
  if (!/ORIGEM_PACOTE_LOCAL\s*=\s*"https:\/\/localhost"/.test(kt)) {
    falhas.push("android: ORIGEM_PACOTE_LOCAL deixou de ser https://localhost");
  }
  const sw = semComentarios(fontes.ios ?? "");
  if (
    !/guard\s+message\.frameInfo\.isMainFrame\s*,\s*origin\.protocol\s*==\s*OrquestradorMidiaSchemeHandler\.esquemaLocal\s*,\s*origin\.host\s*==\s*"localhost"\s*,\s*origin\.port\s*==\s*0\s+else\s*\{\s*return\s*\(\s*nil\s*,\s*"origem_ou_quadro_proibido"\s*\)/.test(
      sw,
    )
  ) {
    falhas.push("ios: sumiu o guard de isMainFrame + origem exata capacitor://localhost");
  }

  // 4. A3: nesta entrega a vista de plugin só abre no navegador. Quem emoldura a vista é
  //    a casca dentro do portal; nenhuma origem de casca nativa entra. N1: a casca é
  //    opaca e não casa com fonte de `frame-ancestors`, então a CSP da vista **não** tem a
  //    diretiva (o bilhete e o `Sec-Fetch-Dest: iframe` seguram); só a casca tem, com o portal.
  const srv = semComentarios(fontes.vistaServidor ?? "");
  const dom = semComentarios(fontes.vistaDominio ?? "");
  if (
    !/fn origem_portal_da_vista\([^)]*\)\s*->\s*Option<String>\s*\{\s*v\.portal\s*\.map\(\|p\|\s*format!\("https:\/\/\{p\}"\)\)/.test(
      srv,
    )
  ) {
    falhas.push("vista: origem_portal_da_vista deixou de ser só https://<portal>");
  }
  const cspVista = srv.match(/fn csp_da_vista\([^)]*\)\s*->\s*String\s*\{([\s\S]*?)\n\}/);
  if (!cspVista || !/Some\(propria\)\s*=>\s*csp_plugin\(&propria\)/.test(cspVista[1])) {
    falhas.push("vista: csp_da_vista deixou de ser só csp_plugin(&propria)");
  } else if (/frame-ancestors|portal/.test(cspVista[1])) {
    falhas.push("vista: csp_da_vista voltou a citar frame-ancestors ou o portal (#4420 N1)");
  }
  const cspPlugin = dom.match(/pub fn csp_plugin\(([^)]*)\)\s*->\s*String\s*\{([\s\S]*?)\n\}/);
  if (!cspPlugin) {
    falhas.push("vista: sumiu csp_plugin do domínio");
  } else if (cspPlugin[1].includes(",") || cspPlugin[2].includes("frame-ancestors")) {
    falhas.push("vista: csp_plugin voltou a ter frame-ancestors (#4420 N1: a vista não teria como abrir)");
  }
  if (!/if e_html && destino != "iframe" \{\s*return vista_404\(v\);/.test(srv)) {
    falhas.push("vista: entrada HTML deixou de exigir Sec-Fetch-Dest: iframe (#4420 N1)");
  }
  if (!/csp_casca_plugin\(\s*&portal,/.test(srv)) {
    falhas.push("vista: frame-ancestors da casca deixou de ser só o portal");
  }
  const fa = [...dom.matchAll(/frame-ancestors ([^"\\]*)"/g)].map((m) => m[1].trim());
  if (fa.length !== 1 || fa.some((x) => x !== "{origem_portal}")) {
    falhas.push(`vista: frame-ancestors do domínio tem que ser só {origem_portal} (achei ${JSON.stringify(fa)})`);
  }
  for (const [nome, texto] of [["vistaServidor", srv], ["vistaDominio", dom]]) {
    for (const proibido of ["localhost", "tauri", "capacitor:"]) {
      if (texto.toLowerCase().includes(proibido)) {
        falhas.push(`${nome}: cita ${proibido} (origem de casca nativa fora desta entrega)`);
      }
    }
  }

  return falhas;
}

export function lerFontes(raiz) {
  const fontes = {};
  for (const [chave, rel] of Object.entries(ARQUIVOS)) {
    fontes[chave] = readFileSync(join(raiz, rel), "utf8");
  }
  return fontes;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const raiz = join(dirname(fileURLToPath(import.meta.url)), "..");
  const falhas = conferirPonteNativa(lerFontes(raiz));
  if (falhas.length) {
    for (const f of falhas) console.error(`guarda-ponte-nativa: ${f}`);
    process.exit(1);
  }
  console.log("guarda-ponte-nativa: ok");
}
