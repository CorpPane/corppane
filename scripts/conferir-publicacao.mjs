#!/usr/bin/env node
// Conferência de publicação: falha se a ponta (arquivos versionados) tiver
// padrão de segredo, caminho de máquina, domínio interno ou e-mail pessoal
// fora da lista de exceções declarada em scripts/conferir-publicacao.excecoes.json.
//
// Uso:
//   node scripts/conferir-publicacao.mjs              # confere; sai 1 se houver achado novo
//   node scripts/conferir-publicacao.mjs --json       # mesma conferência, saída em JSON
//   node scripts/conferir-publicacao.mjs --listar     # imprime (regra, arquivo, quantidade) de tudo, com e sem exceção
//   node scripts/conferir-publicacao.mjs --raiz <dir> # outra raiz (padrão: a do repositório)
//   node scripts/conferir-publicacao.mjs --arvore     # lê a pasta como está, sem git (árvore exportada)
//   node scripts/conferir-publicacao.mjs --excecoes <arquivo.json>  # outra lista de exceções
//
// Regras do próprio script:
// - nunca imprime o valor achado: só os 4 primeiros caracteres e o tamanho;
// - uma exceção vale para um par (regra, arquivo) e traz o motivo; exceção que
//   não casa mais com nada também reprova (lista não acumula lixo);
// - os literais internos são montados por partes, para este arquivo não
//   reprovar a si mesmo nem ao gate de higiene.
//
// Zero dependências: Node.js 22 e git.

import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const AQUI = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const opcao = (nome) => {
  const i = args.indexOf(nome);
  return i >= 0 ? args[i + 1] : undefined;
};
const RAIZ = resolve(opcao("--raiz") ?? join(AQUI, ".."));
const COMO_JSON = args.includes("--json");
const LISTAR = args.includes("--listar");
const ARQ_EXCECOES = resolve(opcao("--excecoes") ?? join(AQUI, "conferir-publicacao.excecoes.json"));
const SEM_GIT = args.includes("--arvore");
const TETO_BYTES = 4 * 1024 * 1024;

const BINARIAS = new Set([
  ".woff", ".woff2", ".ttf", ".otf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns",
  ".pdf", ".zip", ".gz", ".wasm", ".mp4", ".webm", ".mp3",
]);

// Literais internos montados por partes.
const HOSPEDEIRA = "rato" + "eira";
const AFIL = "do" + "afiliado";
const DOMINIOS_INTERNOS = ["nerd" + "ofertas", "bot" + AFIL, "painel" + AFIL, "nota" + AFIL, "site" + AFIL, "piloto" + AFIL, "piloto" + "afiliado", "saas" + "mail"];
const PROVEDORES_PESSOAIS = [
  "gmail\\.com", "googlemail\\.com", "hotmail\\.com", "outlook\\.com", "live\\.com", "yahoo\\.com(?:\\.br)?", "icloud\\.com",
  "me\\.com", "proton\\.me", "protonmail\\.com", "uol\\.com\\.br", "bol\\.com\\.br", "terra\\.com\\.br", "ig\\.com\\.br",
];

const excecoes = JSON.parse(readFileSync(ARQ_EXCECOES, "utf8"));
const HOME_FICTICIOS = new Set(excecoes.usuarios_ficticios ?? []);
/** Endereços públicos de contato decididos pelo titular (exatos): saem da linha antes das regras. */
const ENDERECOS_PUBLICOS = (excecoes.enderecos_publicos ?? []).map((x) => String(x).toLowerCase());
const semPublicos = (l) => ENDERECOS_PUBLICOS.reduce((t, e) => t.split(e).join("").replace(new RegExp(e.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), ""), l);

/** Cada regra devolve os trechos achados numa linha. */
const REGRAS = [
  // --- segredos ---
  { id: "segredo_chave_privada", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { id: "segredo_anthropic", re: /sk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: "segredo_openai", re: /sk-(?:proj-)?[A-Za-z0-9]{32,}/g },
  { id: "segredo_github", re: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}/g },
  { id: "segredo_slack", re: /xox[abprs]-[A-Za-z0-9-]{20,}/g },
  { id: "segredo_aws", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { id: "segredo_gcp", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "segredo_telegram", re: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g },
  { id: "segredo_stripe", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|\bwhsec_[A-Za-z0-9]{20,}/g },
  { id: "segredo_npm", re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: "segredo_gitlab", re: /\bglpat-[A-Za-z0-9_-]{20}\b/g },
  { id: "segredo_jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  {
    id: "segredo_url_com_credencial",
    re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@'"`<>{}$]+:[^\s/@'"`<>{}$]+@[A-Za-z0-9.-]+/g,
  },
  // --- caminhos de máquina ---
  {
    id: "caminho_home",
    re: /\/home\/([a-z0-9_.-]+)/g,
    aceita: (m) => HOME_FICTICIOS.has(m[1]) || m[1].startsWith("."),
  },
  {
    id: "caminho_usuario_windows",
    re: /[A-Z]:\\{1,2}Users\\{1,2}([A-Za-z0-9_.-]+)/g,
    aceita: (m) => HOME_FICTICIOS.has(m[1].toLowerCase()),
  },
  { id: "caminho_hospedeira", re: new RegExp(`/(?:srv|opt|etc|var/lib)/${HOSPEDEIRA}\\b`, "gi") },
  // --- domínio interno ---
  { id: "dominio_interno", re: new RegExp(`\\b(?:${DOMINIOS_INTERNOS.join("|")})\\b`, "gi") },
  // --- e-mail pessoal ---
  {
    id: "email_pessoal",
    re: new RegExp(`[A-Za-z0-9._%+-]+@(?:${PROVEDORES_PESSOAIS.join("|")})\\b`, "gi"),
  },
];

function andar(dir, prefixo, saida) {
  for (const nome of readdirSync(dir).sort()) {
    if (nome === ".git" || nome === "target" || nome === "node_modules") continue;
    const cheio = join(dir, nome);
    const rel = prefixo ? `${prefixo}/${nome}` : nome;
    if (statSync(cheio).isDirectory()) andar(cheio, rel, saida);
    else saida.push(rel);
  }
  return saida;
}

function arquivosDaPonta() {
  if (SEM_GIT) return andar(RAIZ, "", []);
  const saida = execFileSync("git", ["-C", RAIZ, "ls-files", "-z"], { encoding: "utf8", maxBuffer: 64 << 20 });
  return saida.split("\0").filter(Boolean);
}

function ehTexto(rel) {
  if (BINARIAS.has(extname(rel).toLowerCase())) return false;
  try {
    return statSync(join(RAIZ, rel)).size <= TETO_BYTES;
  } catch {
    return false; // apagado na árvore de trabalho
  }
}

const mascarar = (v) => `${v.slice(0, 4)}…(${v.length})`;

/** achados[regra][arquivo] = [{linha, trecho}] */
const achados = new Map();
let lidos = 0;
for (const rel of arquivosDaPonta()) {
  if (!ehTexto(rel)) continue;
  lidos++;
  const linhas = readFileSync(join(RAIZ, rel), "utf8").split("\n");
  for (let i = 0; i < linhas.length; i++) {
    const linha = semPublicos(linhas[i]);
    if (linha.length > 20000) continue; // linha minificada/gerada
    for (const regra of REGRAS) {
      regra.re.lastIndex = 0;
      let m;
      while ((m = regra.re.exec(linha))) {
        if (m[0].length === 0) {
          regra.re.lastIndex++;
          continue;
        }
        if (regra.aceita?.(m)) continue;
        const chave = `${regra.id}\t${rel}`;
        if (!achados.has(chave)) achados.set(chave, []);
        achados.get(chave).push({ linha: i + 1, trecho: mascarar(m[0]) });
      }
    }
  }
}

const declaradas = new Map();
const problemasDaLista = [];
for (const e of excecoes.excecoes ?? []) {
  if (!e.regra || !e.arquivo || !e.motivo) {
    problemasDaLista.push(`exceção incompleta (precisa de regra, arquivo e motivo): ${JSON.stringify(e)}`);
    continue;
  }
  if (!REGRAS.some((r) => r.id === e.regra)) problemasDaLista.push(`regra desconhecida na lista: ${e.regra}`);
  declaradas.set(`${e.regra}\t${e.arquivo}`, e);
}

const novos = [];
const aceitos = [];
for (const [chave, itens] of achados) {
  const [regra, arquivo] = chave.split("\t");
  (declaradas.has(chave) ? aceitos : novos).push({ regra, arquivo, quantidade: itens.length, itens });
}
const sobrando = [...declaradas.keys()]
  .filter((c) => !achados.has(c))
  .map((c) => {
    const [regra, arquivo] = c.split("\t");
    return { regra, arquivo };
  });

const ok = novos.length === 0 && sobrando.length === 0 && problemasDaLista.length === 0;

if (LISTAR) {
  for (const x of [...novos, ...aceitos].sort((a, b) => (a.regra + a.arquivo).localeCompare(b.regra + b.arquivo))) {
    console.log(`${x.regra}\t${x.arquivo}\t${x.quantidade}\t${declaradas.has(`${x.regra}\t${x.arquivo}`) ? "exceção" : "NOVO"}`);
  }
  process.exit(0);
}

if (COMO_JSON) {
  console.log(JSON.stringify({ ok, arquivos_lidos: lidos, novos, excecoes_usadas: aceitos.length, excecoes_sobrando: sobrando, problemas_da_lista: problemasDaLista }, null, 2));
} else {
  console.log(`Conferência de publicação (${RAIZ}) -> ${ok ? "PASSOU" : "REPROVOU"}`);
  console.log(`  ${lidos} arquivos lidos, ${REGRAS.length} regras, ${aceitos.length} exceções usadas, ${novos.length} achados novos`);
  for (const n of novos) {
    const onde = n.itens.slice(0, 5).map((i) => `L${i.linha} ${i.trecho}`).join(", ");
    console.log(`  NOVO ${n.regra}: ${n.arquivo} (${n.quantidade}×) ${onde}${n.itens.length > 5 ? ", …" : ""}`);
  }
  for (const s of sobrando) console.log(`  EXCEÇÃO SOBRANDO ${s.regra}: ${s.arquivo} (não casa com mais nada: tire da lista)`);
  for (const p of problemasDaLista) console.log(`  LISTA ${p}`);
  if (!ok) console.log("  Corrija o arquivo ou declare a exceção, com motivo, em scripts/conferir-publicacao.excecoes.json.");
}
process.exit(ok ? 0 : 1);
