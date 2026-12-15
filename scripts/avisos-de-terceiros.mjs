#!/usr/bin/env node
// Gera THIRD-PARTY-NOTICES.md a partir do Cargo.lock e confere as licenças (M-62).
//
// Uso (na raiz do repositório):
//   node scripts/avisos-de-terceiros.mjs > THIRD-PARTY-NOTICES.md
//   node scripts/avisos-de-terceiros.mjs --conferir   # só confere; sai com 1 se houver licença fora da lista
//
// Lista permitida pelo M-62: Apache-2.0, MIT, BSD, ISC. Licença fora dela só
// entra com aprovação: aprovada, fica em APROVADAS com a data e a referência;
// enquanto a aprovação não vem, fica em PENDENTES, com a pergunta
// correspondente em /canal/saida/perguntas.md.
//
// Ferramenta de desenvolvimento: não entra no executável.

import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

const ALVO = "x86_64-unknown-linux-gnu";
const ALVO_WINDOWS = "x86_64-pc-windows-msvc";
const PERMITIDAS = new Set(["Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD"]);
// Licenças fora da lista com aprovação registrada (002-respostas-entrega-1.md, P-1;
// N2 Ondas 0-9 aprovadas @ 823c77c: Unicode-3.0 e Apache-2.0 WITH LLVM-exception / BSL-1.0,
// todas permissivas, 0 copyleft).
const APROVADAS = {
  foldhash: "aprovada em 25/11/2026 (P-1): Zlib, dependência obrigatória do serde_json",
  "unicode-ident": "aprovada em 25/11/2026 (P-1): Unicode-3.0, só em compilação (macros do serde)",
  dragonbox_ecma: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Apache-2.0 WITH LLVM-exception OR BSL-1.0, transitiva permissiva do oxc",
  "unicode-id-start": "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): (MIT OR Apache-2.0) AND Unicode-3.0, transitiva permissiva do oxc",
  icu_collections: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  icu_locale_core: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  icu_locale_fallback: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  icu_locale_fallback_data: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  icu_normalizer: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  icu_normalizer_data: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  icu_properties: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  icu_properties_data: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  icu_provider: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  icu_segmenter: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  icu_segmenter_data: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  litemap: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  potential_utf: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  tinystr: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  writeable: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  yoke: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  "yoke-derive": "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  zerofrom: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  "zerofrom-derive": "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  zerotrie: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  zerovec: "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  "zerovec-derive": "aprovada em 29/11/2026 (N2 Ondas 0-9 #1119): Unicode-3.0, transitiva permissiva do url/idna",
  "zlib-rs": "aprovada em 02/12/2026 (Onda 2, PS-A12): Zlib, transitiva permissiva de descompressão do hayro/png/flate2",
};
// Licenças fora da lista que ainda esperam aprovação.
const PENDENTES = {};

const cargo = (args) => execFileSync("cargo", args, { encoding: "utf8", maxBuffer: 64 << 20 });

// --- avaliador mínimo de expressão SPDX: OR < AND < (WITH) < parênteses ---
function tokens(s) {
  return s.replace(/\//g, " OR ").replace(/\(/g, " ( ").replace(/\)/g, " ) ").split(/\s+/).filter(Boolean);
}
function aceita(expr) {
  const t = tokens(expr);
  let i = 0;
  const ou = () => { let v = e(); while (t[i] === "OR") { i++; const w = e(); v = v || w; } return v; };
  const e = () => { let v = atomo(); while (t[i] === "AND") { i++; const w = atomo(); v = v && w; } return v; };
  const atomo = () => {
    if (t[i] === "(") { i++; const v = ou(); i++; return v; }
    const id = t[i++];
    if (t[i] === "WITH") { i += 2; return false; } // exceção: revisar à mão
    return PERMITIDAS.has(id);
  };
  const v = ou();
  return i === t.length && v;
}

function levantar(alvo) {
  const meta = JSON.parse(cargo(["metadata", "--format-version", "1", "--locked", "--filter-platform", alvo]));
  const doProjeto = new Set(meta.workspace_members);
  const pacotes = new Map(meta.packages.map((p) => [`${p.name} ${p.version}`, p]));

  const arvore = (arestas) =>
    new Set(
      cargo(["tree", "--locked", "--workspace", "-e", arestas, "--target", alvo, "--prefix", "none", "-f", "{p}"])
        .split("\n")
        .map((l) => l.replace(/ v(\d)/, " $1").replace(/ \(\*\)$/, "").replace(/ \(proc-macro\)$/, "").replace(/ \(\/.*\)$/, "").trim())
        .filter((l) => l && pacotes.has(l)),
    );
  const noBinario = arvore("normal,no-proc-macro");
  const todas = arvore("normal,build");

  const linhas = [];
  let problemas = 0;
  for (const chave of [...todas].sort()) {
    const p = pacotes.get(chave);
    if (doProjeto.has(p.id)) continue;
    const licenca = p.license ?? `arquivo: ${p.license_file ?? "?"}`;
    let situacao = "ok";
    if (!p.license || !aceita(p.license)) {
      if (APROVADAS[p.name]) situacao = APROVADAS[p.name];
      else if (PENDENTES[p.name]) situacao = `pendente: ${PENDENTES[p.name]}`;
      else { situacao = "FORA DA LISTA"; problemas++; }
    }
    const dir = dirname(p.manifest_path);
    const avisos = readdirSync(dir).filter((f) => /^notice/i.test(f));
    const aviso = avisos.length ? avisos.map((f) => readFileSync(join(dir, f), "utf8").trim()).join("\n\n") : null;
    linhas.push({ chave, nome: p.name, versao: p.version, licenca, uso: noBinario.has(chave) ? "binário" : "só compilação", situacao, aviso, repo: p.repository ?? "" });
  }
  return { linhas, problemas };
}

const linux = levantar(ALVO);
// Entrega 5: o que só entra na compilação para o Windows (esqueleto).
const doLinux = new Set(linux.linhas.map((l) => l.chave));
const win = levantar(ALVO_WINDOWS);
const soWindows = win.linhas.filter((l) => !doLinux.has(l.chave));
const linhas = linux.linhas;
const problemas = linux.problemas + soWindows.filter((l) => l.situacao === "FORA DA LISTA").length;

// Base-3, item 5 (C-34, M-62): as 3 fontes OFL-1.1 do portal embutido em
// `crates/servico/web/ativos/fontes/`. Versão do pacote e SHA-256 como
// registrados no portal (commit eabeb54, PROVENANCE.md); o SHA-256 é
// recalculado aqui e tem que bater.
const FONTES = [
  { pasta: "bricolage-grotesque", nome: "Bricolage Grotesque", pacote: "@fontsource-variable/bricolage-grotesque@5.3.0", sha256: "a97804dc9fbe5fc972a08018c5eda4dab7ef2346f64c57e61419d05e6de4ea1c" },
  { pasta: "geist", nome: "Geist", pacote: "@fontsource-variable/geist@5.3.0", sha256: "19f9c92546aa300c312235e3125af1b81394d8db9a4bc4a425cd5b641d2d54e1" },
  { pasta: "geist-mono", nome: "Geist Mono", pacote: "@fontsource-variable/geist-mono@5.3.0", sha256: "684ad5b531f81d43c1e8c7038262d5db7cdc1f68006e04d6c7769efa8d33c8cc" },
];
const DIR_FONTES = join(dirname(fileURLToPath(import.meta.url)), "..", "crates", "servico", "web", "ativos", "fontes");
function levantarFontes() {
  const achadas = readdirSync(DIR_FONTES).sort();
  const erros = [];
  const conhecidas = new Set(FONTES.map((f) => f.pasta));
  for (const p of achadas) if (!conhecidas.has(p)) erros.push(`fonte ${p}: fora da lista`);
  const fontes = FONTES.map((f) => {
    const d = join(DIR_FONTES, f.pasta);
    const woff = readdirSync(d).filter((n) => n.endsWith(".woff2"));
    const bytes = woff.length === 1 ? readFileSync(join(d, woff[0])) : null;
    const sha = bytes ? createHash("sha256").update(bytes).digest("hex") : null;
    const ofl = readdirSync(d).includes("OFL.txt") ? readFileSync(join(d, "OFL.txt"), "utf8") : null;
    if (woff.length !== 1) erros.push(`fonte ${f.pasta}: esperado 1 .woff2, há ${woff.length}`);
    if (sha !== f.sha256) erros.push(`fonte ${f.pasta}: SHA-256 ${sha} diferente do registrado ${f.sha256}`);
    if (!ofl || !/SIL OPEN FONT LICENSE Version 1\.1/i.test(ofl)) erros.push(`fonte ${f.pasta}: sem OFL.txt (OFL-1.1)`);
    return { ...f, arquivo: woff[0], bytes: bytes?.length ?? 0, sha, ofl };
  });
  return { fontes, erros };
}
const fontesWeb = levantarFontes();

if (process.argv.includes("--conferir")) {
  for (const l of [...linhas, ...soWindows]) if (l.situacao !== "ok" && !l.situacao.startsWith("aprovada")) console.error(`${l.nome} ${l.versao}: ${l.licenca} -> ${l.situacao}`);
  for (const e of fontesWeb.erros) console.error(e);
  console.error(`${linhas.length} dependências no Linux e ${soWindows.length} só no Windows; ${problemas} fora da lista sem pendência registrada`);
  console.error(`${fontesWeb.fontes.length} fontes do portal (OFL-1.1, aprovadas na Base-3, item 5); ${fontesWeb.erros.length} problemas`);
  process.exit(problemas || fontesWeb.erros.length ? 1 : 0);
}

const esc = (s) => s.replace(/\|/g, "\\|");
const out = [];
out.push("# Avisos de terceiros");
out.push("");
out.push("Gerado por `node scripts/avisos-de-terceiros.mjs` a partir do `Cargo.lock` (alvo `" + ALVO + "`). Não edite à mão.");
out.push("");
out.push("Inclui todas as dependências diretas e transitivas, exceto as de teste. \"binário\" = entra no executável `motor`; \"só compilação\" = macro ou script de compilação que roda na compilação e não é ligado ao executável.");
out.push("");
out.push(`Total: ${linhas.length} (${linhas.filter((l) => l.uso === "binário").length} no binário). Licença fora da lista do M-62: ${linhas.filter((l) => l.situacao.startsWith("aprovada")).length} aprovadas, ${linhas.filter((l) => l.situacao.startsWith("pendente")).length} pendentes.`);
out.push("");
out.push("Nenhuma dependência traz arquivo `NOTICE`. Quando trouxer, o texto aparece na seção \"Avisos (NOTICE)\" abaixo.");
out.push("");
out.push("Para distribuir o executável, as licenças MIT, BSD, ISC, Zlib e Apache-2.0 pedem que o aviso de direitos autorais e o texto da licença acompanhem a distribuição. O arquivo com esses textos está em aberto (ver entrega-2.md).");
out.push("");
out.push("| Crate | Versão | Licença | Uso | Situação |");
out.push("|---|---|---|---|---|");
for (const l of linhas) out.push(`| ${l.nome} | ${l.versao} | ${esc(l.licenca)} | ${l.uso} | ${esc(l.situacao)} |`);
const comAviso = [...linhas, ...soWindows].filter((l) => l.aviso);
out.push("");
out.push("## Só no alvo do Windows (`" + ALVO_WINDOWS + "`)");
out.push("");
out.push("Entrega 5: o motor compila para o Windows como esqueleto que recusa tudo. Estas dependências entram só nessa compilação, puxadas por dependências que já estão acima (nenhuma foi acrescentada pelo motor). As do Linux que o Windows também usa não se repetem.");
out.push("");
out.push("| Crate | Versão | Licença | Uso | Situação |");
out.push("|---|---|---|---|---|");
for (const l of soWindows) out.push(`| ${l.nome} | ${l.versao} | ${esc(l.licenca)} | ${l.uso} | ${esc(l.situacao)} |`);
out.push("");
out.push("## Fontes do portal web (SIL Open Font License, Version 1.1)");
out.push("");
out.push("Base-3 (C-34, M-62): o portal N1 embutido no executável `servico` (`crates/servico/web/`, vindo do commit `eabeb54` do portal) traz três famílias tipográficas sob a **SIL Open Font License, Version 1.1** (OFL-1.1). Os `.woff2` são os arquivos do subconjunto latino publicados nos pacotes npm indicados, sem modificação; cada pasta traz o `OFL.txt` do pacote, reproduzido abaixo tal como está no portal. A OFL permite embutir e redistribuir as fontes com software, inclusive proprietário, desde que não sejam vendidas sozinhas e a licença as acompanhe.");
out.push("");
out.push("| Família | Pacote (versão) | Arquivo | Bytes | SHA-256 do `.woff2` |");
out.push("|---|---|---|---|---|");
for (const f of fontesWeb.fontes) out.push(`| ${f.nome} | \`${f.pacote}\` | \`crates/servico/web/ativos/fontes/${f.pasta}/${f.arquivo}\` | ${f.bytes} | \`${f.sha}\` |`);
for (const f of fontesWeb.fontes) {
  out.push("", `### ${f.nome} (\`${f.pacote}\`, \`ativos/fontes/${f.pasta}/OFL.txt\`)`, "", "```text", (f.ofl ?? "").replace(/\s+$/, ""), "```");
}
// Leo: símbolos dos agentes no portal (SVG mono de @lobehub/icons-static-svg, MIT).
const SIMBOLOS_AGENTES = [
  {
    "id": "claude",
    "nome": "Claude",
    "sha": "365a70a7eb3956d9b9a96086058ebe04e1dbd8e291a756ad964e8a283fbd6d38"
  },
  {
    "id": "codex",
    "nome": "Codex",
    "sha": "d08b4e824cd6727e89617f59e4737273ff53e44c1da849d016dd64dfd08b33e1"
  },
  {
    "id": "grok",
    "nome": "Grok",
    "sha": "9175fc90c22655160231976c849f25a03b888d7cc0e04c5f1b987b659bb07c95"
  },
  {
    "id": "opencode",
    "nome": "opencode",
    "sha": "7cfa6e9d6726f7c9fa26c7d9aef0dfec52d20a137380454340f30f12ccbfd302"
  },
  {
    "id": "antigravity",
    "nome": "Antigravity",
    "sha": "43f551fd125c17fb54c8c74eb461924fb97f32bb64ac89f73bb73852753a6461"
  },
  {
    "id": "gemini",
    "nome": "Gemini",
    "sha": "87d5b3c4be75a66f54c1936482a263df68185545b741129badd1b7c2449c18d3"
  },
  {
    "id": "deepseek",
    "nome": "DeepSeek",
    "sha": "8f9443e351b6dacce71871790201b799d92e8bf96a45ef79aeb5e9bf4db423e2"
  }
];
const LICENCA_LOBEHUB = "MIT License\n\nCopyright (c) 2023 LobeHub\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software and associated documentation files (the \"Software\"), to deal\nin the Software without restriction, including without limitation the rights\nto use, copy, modify, merge, publish, distribute, sublicense, and/or sell\ncopies of the Software, and to permit persons to whom the Software is\nfurnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all\ncopies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\nIMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\nFITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\nAUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\nLIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\nOUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\nSOFTWARE.";
out.push("");
out.push("## Símbolos dos agentes no portal web (MIT)");
out.push("");
out.push("Leo #5827 (15/12/2026): o portal embutido no executável `servico` mostra o símbolo de cada agente ao lado do nome. O `d` de cada SVG mono de `@lobehub/icons-static-svg@1.107.0` (MIT, LobeHub; tarball conferido pelo `integrity` do registro npm) foi copiado sem modificação para `crates/servico/web/ativos/js/lazy/simbolos-agentes.js` (`OFICIAIS`). A licença MIT cobre os arquivos; as marcas continuam dos donos e só identificam qual agente roda.");
out.push("");
out.push("| Agente | Pacote (versão) | Arquivo de origem | SHA-256 do `.svg` |");
out.push("|---|---|---|---|");
for (const s of SIMBOLOS_AGENTES) out.push(`| ${s.nome} | \`@lobehub/icons-static-svg@1.107.0\` | \`icons/${s.id}.svg\` | \`${s.sha}\` |`);
out.push("", "### `@lobehub/icons-static-svg@1.107.0` (MIT, LobeHub)", "", "```text", LICENCA_LOBEHUB, "```");
out.push("");
out.push("## Avisos (NOTICE)");
out.push("");
if (!comAviso.length) out.push("Nenhum.");
for (const l of comAviso) { out.push(`### ${l.nome} ${l.versao}`, "", "```", l.aviso, "```", ""); }
console.log(out.join("\n"));
