#!/usr/bin/env node
// Validador determinístico das 6 habilidades de fábrica limpas (CADERNO-5 C5-31..C5-34).
//
// Uso:
//   node scripts/validar-habilidades-fabrica.mjs
//   node scripts/validar-habilidades-fabrica.mjs --json
//   node scripts/validar-habilidades-fabrica.mjs --dir dados/habilidades-fabrica --json
//   node scripts/validar-habilidades-fabrica.mjs --root /caminho/repo --json
//
// Saída:
//   0 = todas as 6 habilidades de fábrica aprovadas sem violações
//   1 = ao menos uma violação ou erro de argumento/entrada
//
// Zero dependências externas (Node.js 22 padrão + REGRAS_HIGIENE de ./gate-p10.mjs).

import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { dirname, extname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { REGRAS_HIGIENE } from "./gate-p10.mjs";

const ESTE_ARQUIVO = fileURLToPath(import.meta.url);
const RAIZ_PADRAO = resolve(dirname(ESTE_ARQUIVO), "..");

/** Slugs normativos fechados das 6 habilidades de fábrica (CADERNO-5 C5-31.1). */
export const SLUGS_FABRICA = Object.freeze([
  "nucleo-navegador",
  "nucleo-video-pesado",
  "nucleo-buscar-web",
  "nucleo-publicar",
  "nucleo-playground",
  "nucleo-criar-app",
]);

/** Expressão canônica de slug de habilidade (CADERNO-5 C5-34.1). */
export const RE_SLUG_HABILIDADE = /^[a-z0-9][a-z0-9-]{0,62}$/;

/** Tetos normativos de tamanho e contagem alinhados a C5-33 / C5-34. */
export const LIMITES_PADRAO = Object.freeze({
  maxBytesPorHabilidade: 60 * 1024 * 1024, // 60 MiB (C5-33 / C5-34)
  maxArquivosPorHabilidade: 2000, // 2.000 arquivos (C5-33 / C5-34)
  maxBytesTotal: 60 * 1024 * 1024, // 60 MiB no pacote consolidado
  maxArquivosTotal: 2000, // 2.000 arquivos no pacote consolidado
  maxBytesSkillMd: 64 * 1024, // 64 KiB por SKILL.md (enxuto para contexto)
  maxDescriptionChars: 1024,
  minCorpoChars: 100,
});

/** Extensões de script ou binário proibidas nas habilidades de fábrica. */
const EXTENSOES_EXECUTAVEIS = new Set([
  ".sh",
  ".bash",
  ".zsh",
  ".ksh",
  ".fish",
  ".mjs",
  ".js",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".py",
  ".rb",
  ".pl",
  ".php",
  ".ps1",
  ".psm1",
  ".bat",
  ".cmd",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".bin",
  ".wasm",
  ".elf",
]);

const DECODER_UTF8_ESTRITO = new TextDecoder("utf-8", { fatal: true });

function normalizarRel(base, caminho) {
  return relative(base, caminho).split(sep).join("/");
}

// =====================================================================
// Detecção de anomalias Unicode M-73 (docs/contrato.md §10)
// =====================================================================

/**
 * Classifica um ponto de código conforme M-73:
 * - "direcao": U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069
 * - "largura_zero": U+200B–U+200D, U+2060, U+FEFF, U+E0000–U+E007F
 * - "controle": U+0000–U+001F (exceto \t e \n), U+007F, U+0080–U+009F
 */
export function classificarUnicodeM73(cp) {
  if (
    cp === 0x061c ||
    cp === 0x200e ||
    cp === 0x200f ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069)
  ) {
    return "direcao";
  }
  if (
    (cp >= 0x200b && cp <= 0x200d) ||
    cp === 0x2060 ||
    cp === 0xfeff ||
    (cp >= 0xe0000 && cp <= 0xe007f)
  ) {
    return "largura_zero";
  }
  if ((cp <= 0x1f && cp !== 0x09 && cp !== 0x0a) || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f)) {
    return "controle";
  }
  return null;
}

function formatarCodepoint(cp) {
  return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

/**
 * Varre uma string e devolve todas as ocorrências Unicode M-73 com linha/coluna.
 */
export function detectarAnomaliasM73(texto) {
  const achados = [];
  let linha = 1;
  let coluna = 1;

  for (const ch of texto) {
    const cp = ch.codePointAt(0);
    const tipo = classificarUnicodeM73(cp);
    if (tipo !== null) {
      achados.push({
        tipo,
        codepoint: formatarCodepoint(cp),
        linha,
        coluna,
      });
    }
    if (cp === 0x0a) {
      linha++;
      coluna = 1;
    } else {
      coluna++;
    }
  }
  return achados;
}

// =====================================================================
// Parser estrito de frontmatter YAML de SKILL.md
// =====================================================================

const RE_INICIO_RESERVADO_YAML = /^[@`!%&*[\]{},#?:|>'"~-]/;
const RE_ESCALAR_NAO_STRING_YAML = /^(?:null|Null|NULL|true|True|TRUE|false|False|FALSE|[+-]?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?)$/;

const ESCAPES_SIMPLES_YAML = Object.freeze({
  '"': '"',
  "\\": "\\",
  "/": "/",
  0: "\u0000",
  a: "\u0007",
  b: "\u0008",
  t: "\t",
  n: "\n",
  v: "\u000b",
  f: "\u000c",
  r: "\r",
  e: "\u001b",
  " ": " ",
  N: "\u0085",
  _: "\u00a0",
  L: "\u2028",
  P: "\u2029",
});

function decodificarStringAspasDuplas(bruto, numLinha) {
  let out = "";
  let i = 1; // pula abertura '"'
  let fechou = false;
  while (i < bruto.length) {
    const c = bruto[i];
    if (c === '"') {
      fechou = true;
      i++;
      break;
    }
    if (c === "\\") {
      if (i + 1 >= bruto.length) {
        return { ok: false, erro: `Escape incompleto em string YAML na linha ${numLinha}` };
      }
      const n = bruto[i + 1];
      if (Object.prototype.hasOwnProperty.call(ESCAPES_SIMPLES_YAML, n)) {
        out += ESCAPES_SIMPLES_YAML[n];
        i += 2;
      } else if (n === "x") {
        const hex = bruto.slice(i + 2, i + 4);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
          return { ok: false, erro: `Escape \\x inválido em string YAML na linha ${numLinha}` };
        }
        out += String.fromCodePoint(Number.parseInt(hex, 16));
        i += 4;
      } else if (n === "u") {
        const hex = bruto.slice(i + 2, i + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
          return { ok: false, erro: `Escape \\u inválido em string YAML na linha ${numLinha}` };
        }
        const cp = Number.parseInt(hex, 16);
        if (cp >= 0xd800 && cp <= 0xdfff) {
          return { ok: false, erro: `Surrogate isolado \\u${hex} proibido em string YAML na linha ${numLinha}` };
        }
        out += String.fromCodePoint(cp);
        i += 6;
      } else if (n === "U") {
        const hex = bruto.slice(i + 2, i + 10);
        if (!/^[0-9a-fA-F]{8}$/.test(hex)) {
          return { ok: false, erro: `Escape \\U inválido em string YAML na linha ${numLinha}` };
        }
        const cp = Number.parseInt(hex, 16);
        if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
          return { ok: false, erro: `Codepoint inválido \\U${hex} em string YAML na linha ${numLinha}` };
        }
        out += String.fromCodePoint(cp);
        i += 10;
      } else {
        return { ok: false, erro: `Escape desconhecido \\${n} em string YAML na linha ${numLinha}` };
      }
      continue;
    }
    out += c;
    i++;
  }
  if (!fechou) {
    return { ok: false, erro: `Aspas duplas não fechadas no frontmatter YAML (linha ${numLinha})` };
  }
  if (bruto.slice(i).trim() !== "") {
    return { ok: false, erro: `Conteúdo inesperado após fechamento de aspas na linha ${numLinha}` };
  }
  return { ok: true, valor: out };
}

function decodificarStringAspasSimples(bruto, numLinha) {
  let out = "";
  let i = 1; // pula abertura "'"
  let fechou = false;
  while (i < bruto.length) {
    const c = bruto[i];
    if (c === "'") {
      if (bruto[i + 1] === "'") {
        out += "'";
        i += 2;
        continue;
      }
      fechou = true;
      i++;
      break;
    }
    out += c;
    i++;
  }
  if (!fechou) {
    return { ok: false, erro: `Aspas simples não fechadas no frontmatter YAML (linha ${numLinha})` };
  }
  if (bruto.slice(i).trim() !== "") {
    return { ok: false, erro: `Conteúdo inesperado após fechamento de aspas simples na linha ${numLinha}` };
  }
  return { ok: true, valor: out };
}

/**
 * Extrai e valida estritamente o frontmatter YAML de um SKILL.md.
 * Aceita subconjunto fechado compatível com YAML 1.2 / PyYAML: mapeamento plano
 * de chaves simples com valores escalares string (sem aspas seguros, aspas ou bloco `|`/`>`).
 */
export function parsearFrontmatterSkill(conteudo) {
  if (!conteudo.startsWith("---\n")) {
    return {
      ok: false,
      erro: "SKILL.md deve iniciar na linha 1 com delimitador YAML '---' seguido de LF",
    };
  }

  const linhas = conteudo.split("\n");
  let idxFecho = -1;
  for (let i = 1; i < linhas.length; i++) {
    if (linhas[i] === "---") {
      idxFecho = i;
      break;
    }
  }
  if (idxFecho === -1) {
    return { ok: false, erro: "Frontmatter YAML não possui delimitador de fechamento '---'" };
  }

  const linhasYaml = linhas.slice(1, idxFecho);
  const corpo = linhas.slice(idxFecho + 1).join("\n");
  const campos = Object.create(null);

  let i = 0;
  while (i < linhasYaml.length) {
    const linhaBruta = linhasYaml[i];
    const numLinha = i + 2;

    if (!linhaBruta.trim() || /^\s*#/.test(linhaBruta)) {
      i++;
      continue;
    }
    if (linhaBruta.startsWith("\t")) {
      return { ok: false, erro: `Indentação com TAB proibida em YAML na linha ${numLinha}` };
    }
    if (/^\s+/.test(linhaBruta)) {
      return { ok: false, erro: `Linha indentada inesperada fora de bloco escalar na linha ${numLinha}` };
    }

    const m = /^([A-Za-z0-9_-]+):(?:( .*)|)$/.exec(linhaBruta);
    if (!m) {
      return { ok: false, erro: `Sintaxe YAML inválida na linha ${numLinha}: "${linhaBruta.trim().slice(0, 80)}"` };
    }

    const chave = m[1];
    const restoBruto = m[2] ?? "";
    if (Object.prototype.hasOwnProperty.call(campos, chave)) {
      return { ok: false, erro: `Chave YAML duplicada "${chave}" na linha ${numLinha}` };
    }

    const valorTrim = restoBruto.trim();
    if (!valorTrim) {
      return { ok: false, erro: `Valor ausente para a chave "${chave}" na linha ${numLinha}` };
    }

    // Bloco escalar literal (`|`, `|-`, `|+`) ou dobrado (`>`, `>-`, `>+`) — nunca texto na mesma linha
    if (valorTrim.startsWith("|") || valorTrim.startsWith(">")) {
      if (!/^[|>][+-]?$/.test(valorTrim)) {
        return {
          ok: false,
          erro: `Indicador de bloco YAML '${valorTrim[0]}' não aceita texto na mesma linha (linha ${numLinha})`,
        };
      }
      const estilo = valorTrim[0];
      const coletadas = [];
      let indentBase = null;
      i++;
      while (i < linhasYaml.length) {
        const l = linhasYaml[i];
        const nl = i + 2;
        if (l.startsWith("\t")) {
          return { ok: false, erro: `Indentação com TAB proibida em bloco YAML na linha ${nl}` };
        }
        if (l.trim() === "") {
          coletadas.push("");
          i++;
          continue;
        }
        const mInd = /^( +)(.*)$/.exec(l);
        if (!mInd) break;
        if (indentBase === null) indentBase = mInd[1].length;
        if (mInd[1].length < indentBase) {
          return { ok: false, erro: `Indentação inconsistente em bloco YAML na linha ${nl}` };
        }
        coletadas.push(l.slice(indentBase));
        i++;
      }
      if (coletadas.length === 0 || !coletadas.some((l) => l.trim() !== "")) {
        return { ok: false, erro: `Bloco escalar vazio para a chave "${chave}" na linha ${numLinha}` };
      }
      const textoBloco = estilo === ">"
        ? coletadas.join(" ").replace(/\s+/g, " ").trim()
        : coletadas.join("\n").trimEnd();
      campos[chave] = textoBloco;
      continue;
    }

    if (valorTrim.startsWith('"')) {
      const dec = decodificarStringAspasDuplas(valorTrim, numLinha);
      if (!dec.ok) return dec;
      campos[chave] = dec.valor;
      i++;
      continue;
    }

    if (valorTrim.startsWith("'")) {
      const dec = decodificarStringAspasSimples(valorTrim, numLinha);
      if (!dec.ok) return dec;
      campos[chave] = dec.valor;
      i++;
      continue;
    }

    // Rejeita indicadores reservados YAML no início de escalar sem aspas
    if (RE_INICIO_RESERVADO_YAML.test(valorTrim)) {
      return {
        ok: false,
        erro: `Valor escalar sem aspas para "${chave}" não pode iniciar com indicador reservado YAML '${valorTrim[0]}' (linha ${numLinha})`,
      };
    }

    // Rejeita ': ' ou ':' final em escalar sem aspas (ScannerError em YAML real)
    if (/(?::\s|:$)/.test(valorTrim)) {
      return {
        ok: false,
        erro: `Sequência ': ' ou ':' final proibida em escalar YAML sem aspas para "${chave}" na linha ${numLinha} (use aspas)`,
      };
    }

    // Rejeita comentário inline ' #' em escalar sem aspas
    if (/\s#/.test(valorTrim)) {
      return {
        ok: false,
        erro: `Comentário inline ' #' proibido em escalar YAML sem aspas para "${chave}" na linha ${numLinha}`,
      };
    }

    // Rejeita literais YAML não-string (null, booleanos, números) em escalar sem aspas
    if (RE_ESCALAR_NAO_STRING_YAML.test(valorTrim)) {
      return {
        ok: false,
        erro: `Valor sem aspas "${valorTrim}" não é string em YAML para "${chave}" na linha ${numLinha} (use aspas)`,
      };
    }

    campos[chave] = valorTrim;
    i++;
  }

  if (Object.keys(campos).length === 0) {
    return { ok: false, erro: "Frontmatter YAML vazio" };
  }

  return { ok: true, campos, corpo };
}

// =====================================================================
// Detecção de binários / executáveis e higiene P10/P14
// =====================================================================

function detectarAssinaturaExecutavel(buf) {
  if (buf.length >= 2 && buf[0] === 0x23 && buf[1] === 0x21) {
    return "shebang (#!)";
  }
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return "binário ELF";
  }
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    return "binário PE/MZ";
  }
  if (buf.length >= 4) {
    const u32 = buf.readUInt32BE(0);
    if (u32 === 0xfeedface || u32 === 0xfeedfacf || u32 === 0xcefaedfe || u32 === 0xcffaedfe || u32 === 0xcafebabe) {
      return "binário Mach-O";
    }
    if (u32 === 0x0061736d) {
      return "módulo WebAssembly";
    }
  }
  return null;
}

function checarHigieneConteudo(texto, relArquivo) {
  const hits = [];
  const linhas = texto.split("\n");
  for (const regra of REGRAS_HIGIENE) {
    for (let idx = 0; idx < linhas.length; idx++) {
      if (regra.re.global || regra.re.sticky) regra.re.lastIndex = 0;
      const m = regra.re.exec(linhas[idx]);
      if (m) {
        hits.push({
          regra: "higiene_p10_p14",
          regra_gate: regra.id,
          grupo: regra.grupo,
          descricao: regra.descricao,
          arquivo: relArquivo,
          linha: idx + 1,
          encontrado: m[0],
          trecho: linhas[idx].trim().slice(0, 180),
        });
      }
    }
  }
  return hits;
}

// =====================================================================
// Validação completa da árvore de habilidades de fábrica
// =====================================================================

export function validarHabilidadesFabrica(opcoes = {}) {
  const raizRepo = resolve(opcoes.root ?? RAIZ_PADRAO);
  const dirFabrica = resolve(opcoes.dir ?? join(raizRepo, "dados", "habilidades-fabrica"));
  const limites = { ...LIMITES_PADRAO, ...(opcoes.limites ?? {}) };
  const violacoes = [];
  const habilidades = [];

  if (REGRAS_HIGIENE.length !== 16) {
    violacoes.push({
      regra: "gate_regras_divergentes",
      detalhe: `Esperadas 16 regras em REGRAS_HIGIENE de scripts/gate-p10.mjs, encontradas ${REGRAS_HIGIENE.length}`,
    });
  }

  let stDir;
  try {
    stDir = lstatSync(dirFabrica);
  } catch {
    return {
      ok: false,
      diretorio: dirFabrica,
      regras_higiene_aplicadas: REGRAS_HIGIENE.length,
      slugs_esperados: [...SLUGS_FABRICA],
      resumo: { habilidades_validas: 0, total_arquivos: 0, total_bytes: 0, violacoes: 1 },
      habilidades: [],
      violacoes: [
        {
          regra: "diretorio_ausente",
          caminho: dirFabrica,
          detalhe: `Diretório de habilidades de fábrica não encontrado: ${dirFabrica}`,
        },
      ],
    };
  }

  if (stDir.isSymbolicLink()) {
    violacoes.push({
      regra: "symlink_proibido",
      caminho: dirFabrica,
      detalhe: "Diretório raiz de habilidades de fábrica não pode ser link simbólico",
    });
    return {
      ok: false,
      diretorio: dirFabrica,
      regras_higiene_aplicadas: REGRAS_HIGIENE.length,
      slugs_esperados: [...SLUGS_FABRICA],
      resumo: { habilidades_validas: 0, total_arquivos: 0, total_bytes: 0, violacoes: violacoes.length },
      habilidades: [],
      violacoes,
    };
  }

  if (!stDir.isDirectory()) {
    violacoes.push({
      regra: "diretorio_invalido",
      caminho: dirFabrica,
      detalhe: `Caminho não é um diretório: ${dirFabrica}`,
    });
    return {
      ok: false,
      diretorio: dirFabrica,
      regras_higiene_aplicadas: REGRAS_HIGIENE.length,
      slugs_esperados: [...SLUGS_FABRICA],
      resumo: { habilidades_validas: 0, total_arquivos: 0, total_bytes: 0, violacoes: violacoes.length },
      habilidades: [],
      violacoes,
    };
  }

  const entradasTopo = readdirSync(dirFabrica).sort((a, b) => a.localeCompare(b));
  const setEsperados = new Set(SLUGS_FABRICA);
  const dirsEncontrados = new Set();

  for (const nome of entradasTopo) {
    const cheio = join(dirFabrica, nome);
    const st = lstatSync(cheio);

    const anomaliasNome = detectarAnomaliasM73(nome);
    if (anomaliasNome.length > 0) {
      violacoes.push({
        regra: "unicode_m73",
        arquivo: nome,
        detalhe: `Nome de entrada contém anomalia Unicode M-73: ${anomaliasNome.map((a) => `${a.codepoint}(${a.tipo})`).join(", ")}`,
        anomalias: anomaliasNome,
      });
    }

    if (st.isSymbolicLink()) {
      violacoes.push({
        regra: "symlink_proibido",
        arquivo: nome,
        detalhe: `Link simbólico proibido no topo de habilidades-fabrica: ${nome}`,
      });
      continue;
    }

    if (!st.isDirectory()) {
      violacoes.push({
        regra: "entrada_inesperada",
        arquivo: nome,
        detalhe: `Arquivo ou entrada não-diretório inesperada no topo de habilidades-fabrica: ${nome}`,
      });
      continue;
    }

    dirsEncontrados.add(nome);
    if (!setEsperados.has(nome)) {
      violacoes.push({
        regra: "slug_extra",
        slug: nome,
        detalhe: `Pasta "${nome}" não faz parte dos 6 slugs normativos de fábrica (C5-31.1)`,
      });
    }
    if (!RE_SLUG_HABILIDADE.test(nome)) {
      violacoes.push({
        regra: "slug_invalido",
        slug: nome,
        detalhe: `Slug "${nome}" não casa com ${RE_SLUG_HABILIDADE}`,
      });
    }
  }

  for (const slug of SLUGS_FABRICA) {
    if (!dirsEncontrados.has(slug)) {
      violacoes.push({
        regra: "slug_ausente",
        slug,
        detalhe: `Habilidade de fábrica obrigatória ausente: ${slug} (C5-31.1)`,
      });
    }
  }

  let totalArquivosGlobal = 0;
  let totalBytesGlobal = 0;

  for (const slug of SLUGS_FABRICA) {
    if (!dirsEncontrados.has(slug)) continue;

    const dirSkill = join(dirFabrica, slug);
    const violacoesAntes = violacoes.length;
    let arquivosSkill = 0;
    let bytesSkill = 0;
    let temSkillMd = false;
    let metaSkill = {
      slug,
      name: null,
      description: null,
      bytes_skill_md: 0,
      sha256_skill_md: null,
      arquivos: 0,
      bytes_total: 0,
      ok: false,
    };

    const andar = (atual) => {
      const nomes = readdirSync(atual).sort((a, b) => a.localeCompare(b));
      for (const nome of nomes) {
        const cheio = join(atual, nome);
        const rel = normalizarRel(dirFabrica, cheio);
        const st = lstatSync(cheio);

        const anomaliasNome = detectarAnomaliasM73(nome);
        if (anomaliasNome.length > 0) {
          violacoes.push({
            regra: "unicode_m73",
            slug,
            arquivo: rel,
            detalhe: `Nome contém anomalia Unicode M-73: ${anomaliasNome.map((a) => `${a.codepoint}(${a.tipo})`).join(", ")}`,
            anomalias: anomaliasNome,
          });
        }

        if (nome.startsWith(".")) {
          violacoes.push({
            regra: "arquivo_oculto_inesperado",
            slug,
            arquivo: rel,
            detalhe: `Entrada oculta inesperada em habilidade de fábrica: ${rel}`,
          });
        }

        if (st.isSymbolicLink()) {
          violacoes.push({
            regra: "symlink_proibido",
            slug,
            arquivo: rel,
            detalhe: `Link simbólico proibido dentro da habilidade de fábrica: ${rel}`,
          });
          continue;
        }

        if (st.isDirectory()) {
          andar(cheio);
          continue;
        }

        if (!st.isFile()) {
          violacoes.push({
            regra: "arquivo_especial_proibido",
            slug,
            arquivo: rel,
            detalhe: `Arquivo especial não regular proibido: ${rel}`,
          });
          continue;
        }

        arquivosSkill++;
        bytesSkill += st.size;
        totalArquivosGlobal++;
        totalBytesGlobal += st.size;

        // Verifica bit executável POSIX
        if (process.platform !== "win32" && (st.mode & 0o111) !== 0) {
          violacoes.push({
            regra: "arquivo_executavel_inesperado",
            slug,
            arquivo: rel,
            modo: `0${(st.mode & 0o777).toString(8)}`,
            detalhe: `Arquivo com permissão executável inesperada em habilidade de fábrica: ${rel}`,
          });
        }

        const ext = extname(nome).toLowerCase();
        if (EXTENSOES_EXECUTAVEIS.has(ext)) {
          violacoes.push({
            regra: "script_ou_binario_inesperado",
            slug,
            arquivo: rel,
            detalhe: `Script ou binário inesperado (${ext}) em habilidade de fábrica: ${rel}`,
          });
        }

        const buf = readFileSync(cheio);
        const assinaturaExec = detectarAssinaturaExecutavel(buf);
        if (assinaturaExec !== null) {
          violacoes.push({
            regra: "script_ou_binario_inesperado",
            slug,
            arquivo: rel,
            detalhe: `Assinatura executável (${assinaturaExec}) proibida em habilidade de fábrica: ${rel}`,
          });
        }

        // Decodificação UTF-8 estrita
        let texto = null;
        try {
          texto = DECODER_UTF8_ESTRITO.decode(buf);
        } catch {
          violacoes.push({
            regra: "utf8_invalido",
            slug,
            arquivo: rel,
            detalhe: `Arquivo não é UTF-8 válido: ${rel}`,
          });
          continue;
        }

        // Checagem Unicode M-73
        const anomalias = detectarAnomaliasM73(texto);
        if (anomalias.length > 0) {
          violacoes.push({
            regra: "unicode_m73",
            slug,
            arquivo: rel,
            detalhe: `${anomalias.length} anomalia(s) Unicode M-73 em ${rel} (ex.: ${anomalias[0].codepoint} ${anomalias[0].tipo} em L${anomalias[0].linha}:${anomalias[0].coluna})`,
            anomalias: anomalias.slice(0, 20),
          });
        }

        // Checagem das 16 regras P10/P14 de scripts/gate-p10.mjs
        const hitsHigiene = checarHigieneConteudo(texto, rel);
        for (const h of hitsHigiene) {
          violacoes.push({ slug, ...h });
        }

        // Validação específica do SKILL.md na raiz da pasta da habilidade
        if (atual === dirSkill && nome === "SKILL.md") {
          temSkillMd = true;
          metaSkill.bytes_skill_md = buf.length;
          metaSkill.sha256_skill_md = createHash("sha256").update(buf).digest("hex");

          if (buf.length === 0) {
            violacoes.push({
              regra: "skill_md_vazio",
              slug,
              arquivo: rel,
              detalhe: `SKILL.md está vazio em ${rel}`,
            });
          } else if (buf.length > limites.maxBytesSkillMd) {
            violacoes.push({
              regra: "tamanho_excedido",
              slug,
              arquivo: rel,
              bytes: buf.length,
              limite_bytes: limites.maxBytesSkillMd,
              detalhe: `SKILL.md excede o teto de ${limites.maxBytesSkillMd} bytes (${buf.length} bytes)`,
            });
          }

          const fm = parsearFrontmatterSkill(texto);
          if (!fm.ok) {
            violacoes.push({
              regra: "yaml_invalido",
              slug,
              arquivo: rel,
              detalhe: fm.erro,
            });
          } else {
            // Reaplica M-73 e as 16 regras P10/P14 sobre todos os valores YAML decodificados
            // (bloqueia contrabando por escape \uXXXX, \UXXXXXXXX, \xXX, \r, etc.)
            for (const [chave, valor] of Object.entries(fm.campos)) {
              if (typeof valor !== "string") continue;

              const anomaliasDecod = detectarAnomaliasM73(valor);
              if (anomaliasDecod.length > 0) {
                violacoes.push({
                  regra: "unicode_m73",
                  origem: "frontmatter_decodificado",
                  campo: chave,
                  slug,
                  arquivo: rel,
                  detalhe: `${anomaliasDecod.length} anomalia(s) Unicode M-73 no valor YAML decodificado de '${chave}' em ${rel} (ex.: ${anomaliasDecod[0].codepoint} ${anomaliasDecod[0].tipo})`,
                  anomalias: anomaliasDecod.slice(0, 20),
                });
              }

              const hitsHigieneDecod = checarHigieneConteudo(valor, rel);
              for (const h of hitsHigieneDecod) {
                violacoes.push({
                  slug,
                  origem: "frontmatter_decodificado",
                  campo: chave,
                  ...h,
                });
              }
            }

            const nameVal = fm.campos.name;
            const descVal = fm.campos.description;
            metaSkill.name = nameVal ?? null;
            metaSkill.description = descVal ?? null;

            if (typeof nameVal !== "string" || !nameVal.trim()) {
              violacoes.push({
                regra: "name_ausente",
                slug,
                arquivo: rel,
                detalhe: `Campo obrigatório 'name' ausente ou vazio no frontmatter de ${rel}`,
              });
            } else {
              if (!RE_SLUG_HABILIDADE.test(nameVal)) {
                violacoes.push({
                  regra: "name_invalido",
                  slug,
                  arquivo: rel,
                  encontrado: nameVal,
                  detalhe: `Campo 'name' ("${nameVal}") não casa com ${RE_SLUG_HABILIDADE}`,
                });
              }
              if (nameVal !== slug) {
                violacoes.push({
                  regra: "name_divergente",
                  slug,
                  arquivo: rel,
                  encontrado: nameVal,
                  esperado: slug,
                  detalhe: `Campo 'name' ("${nameVal}") diverge do slug da pasta ("${slug}")`,
                });
              }
            }

            if (typeof descVal !== "string" || !descVal.trim()) {
              violacoes.push({
                regra: "description_invalida",
                slug,
                arquivo: rel,
                detalhe: `Campo obrigatório 'description' ausente ou vazio no frontmatter de ${rel}`,
              });
            } else if (descVal.length > limites.maxDescriptionChars) {
              violacoes.push({
                regra: "description_longa",
                slug,
                arquivo: rel,
                comprimento: descVal.length,
                limite: limites.maxDescriptionChars,
                detalhe: `Campo 'description' excede ${limites.maxDescriptionChars} caracteres (${descVal.length})`,
              });
            }

            const corpoLimpo = fm.corpo.trim();
            if (corpoLimpo.length < limites.minCorpoChars) {
              violacoes.push({
                regra: "corpo_insuficiente",
                slug,
                arquivo: rel,
                comprimento: corpoLimpo.length,
                minimo: limites.minCorpoChars,
                detalhe: `Corpo de instruções em ${rel} é curto demais (${corpoLimpo.length} < ${limites.minCorpoChars} chars)`,
              });
            }
          }
        }
      }
    };

    andar(dirSkill);

    if (!temSkillMd) {
      violacoes.push({
        regra: "skill_md_ausente",
        slug,
        arquivo: `${slug}/SKILL.md`,
        detalhe: `Arquivo obrigatório ${slug}/SKILL.md não encontrado`,
      });
    }

    if (bytesSkill > limites.maxBytesPorHabilidade) {
      violacoes.push({
        regra: "tamanho_excedido",
        slug,
        bytes: bytesSkill,
        limite_bytes: limites.maxBytesPorHabilidade,
        detalhe: `Habilidade "${slug}" excede o teto C5-34 de ${limites.maxBytesPorHabilidade} bytes (${bytesSkill} bytes)`,
      });
    }

    if (arquivosSkill > limites.maxArquivosPorHabilidade) {
      violacoes.push({
        regra: "arquivos_excedidos",
        slug,
        arquivos: arquivosSkill,
        limite_arquivos: limites.maxArquivosPorHabilidade,
        detalhe: `Habilidade "${slug}" excede o teto C5-34 de ${limites.maxArquivosPorHabilidade} arquivos (${arquivosSkill})`,
      });
    }

    metaSkill.arquivos = arquivosSkill;
    metaSkill.bytes_total = bytesSkill;
    metaSkill.ok = violacoes.length === violacoesAntes;
    habilidades.push(metaSkill);
  }

  if (totalBytesGlobal > limites.maxBytesTotal) {
    violacoes.push({
      regra: "tamanho_total_excedido",
      bytes: totalBytesGlobal,
      limite_bytes: limites.maxBytesTotal,
      detalhe: `Conjunto das habilidades de fábrica excede ${limites.maxBytesTotal} bytes (${totalBytesGlobal} bytes)`,
    });
  }

  if (totalArquivosGlobal > limites.maxArquivosTotal) {
    violacoes.push({
      regra: "arquivos_total_excedido",
      arquivos: totalArquivosGlobal,
      limite_arquivos: limites.maxArquivosTotal,
      detalhe: `Conjunto das habilidades de fábrica excede ${limites.maxArquivosTotal} arquivos (${totalArquivosGlobal})`,
    });
  }

  const habilidadesValidas = habilidades.filter((h) => h.ok).length;
  const ok = violacoes.length === 0 && habilidadesValidas === SLUGS_FABRICA.length;

  return {
    ok,
    diretorio: dirFabrica,
    regras_higiene_aplicadas: REGRAS_HIGIENE.length,
    slugs_esperados: [...SLUGS_FABRICA],
    resumo: {
      habilidades_validas: habilidadesValidas,
      habilidades_esperadas: SLUGS_FABRICA.length,
      total_arquivos: totalArquivosGlobal,
      total_bytes: totalBytesGlobal,
      violacoes: violacoes.length,
    },
    habilidades,
    violacoes,
  };
}

// =====================================================================
// CLI
// =====================================================================

function parseArgs(argv) {
  const opts = { root: RAIZ_PADRAO, dir: null, json: false, ajuda: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") opts.json = true;
    else if (a === "--help" || a === "-h") opts.ajuda = true;
    else if (a === "--root") {
      if (i + 1 >= argv.length) throw new Error("--root exige um diretório");
      opts.root = resolve(argv[++i]);
    } else if (a.startsWith("--root=")) {
      opts.root = resolve(a.slice("--root=".length));
    } else if (a === "--dir") {
      if (i + 1 >= argv.length) throw new Error("--dir exige um diretório");
      opts.dir = resolve(argv[++i]);
    } else if (a.startsWith("--dir=")) {
      opts.dir = resolve(a.slice("--dir=".length));
    } else {
      throw new Error(`Argumento desconhecido: ${a}`);
    }
  }
  return opts;
}

function imprimirTexto(rel) {
  const estado = rel.ok ? "PASSOU" : "FALHOU";
  console.log(`Validador de Habilidades de Fábrica (${rel.diretorio}) -> ${estado}`);
  console.log(
    `  Habilidades válidas: ${rel.resumo.habilidades_validas}/${rel.resumo.habilidades_esperadas} | Arquivos: ${rel.resumo.total_arquivos} | Bytes: ${rel.resumo.total_bytes} | Regras P10/P14: ${rel.regras_higiene_aplicadas} | Violações: ${rel.resumo.violacoes}`,
  );
  for (const h of rel.habilidades) {
    const s = h.ok ? "OK" : "ERRO";
    console.log(`  - [${s}] ${h.slug} (${h.bytes_skill_md} B, sha256:${(h.sha256_skill_md ?? "").slice(0, 12)})`);
  }
  for (const v of rel.violacoes) {
    const onde = v.arquivo ? ` ${v.arquivo}${v.linha ? `:${v.linha}` : ""}` : v.slug ? ` ${v.slug}` : "";
    console.log(`  ! [${v.regra}]${onde}: ${v.detalhe ?? v.descricao}`);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === ESTE_ARQUIVO) {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Erro: ${err.message}`);
    process.exit(1);
  }

  if (opts.ajuda) {
    console.log(
      [
        "Uso: node scripts/validar-habilidades-fabrica.mjs [opções]",
        "  --root <dir>   Raiz do repositório (usa <dir>/dados/habilidades-fabrica)",
        "  --dir <dir>    Diretório específico das habilidades de fábrica",
        "  --json         Imprime relatório estruturado em JSON",
      ].join("\n"),
    );
    process.exit(0);
  }

  const rel = validarHabilidadesFabrica({
    root: opts.root,
    ...(opts.dir ? { dir: opts.dir } : {}),
  });

  if (opts.json) {
    process.stdout.write(JSON.stringify(rel, null, 2) + "\n");
  } else {
    imprimirTexto(rel);
  }
  process.exit(rel.ok ? 0 : 1);
}
