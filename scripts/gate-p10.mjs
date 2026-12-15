#!/usr/bin/env node
// Gate automático P10/P14 de CI para o novo núcleo (-).
//
// Uso:
//   node scripts/gate-p10.mjs
//   node scripts/gate-p10.mjs --root . --json
//   node scripts/gate-p10.mjs --root <dir> --comparar-6grams <dir-ref> [--limiar-6grams 6] [--json]
//   node scripts/gate-p10.mjs --sem-baseline
//
// Saída:
//   0 = todas as verificações aprovadas
//   1 = ao menos uma violação ou erro de argumento/entrada
//
// Zero dependências externas (Node.js 22 padrão + delegação opcional a scripts/avisos-de-terceiros.mjs).
// Nunca lê diretórios externos no fluxo padrão; comparação de 6-grams é estritamente opt-in.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, extname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ESTE_ARQUIVO = fileURLToPath(import.meta.url);
const RAIZ_PADRAO = resolve(dirname(ESTE_ARQUIVO), "..");

// =====================================================================
// Políticas, allowlist auditável e baseline congelado de main @ 8ac1380
// =====================================================================

/**
 * Exclusões mínimas e auditáveis na varredura de strings P10/P14.
 * Somente o próprio gate e sua suíte de testes (que precisam conter os padrões
 * literais para defini-los e plantar fixtures negativos). Nenhum código de produto.
 */
export const ALLOWLIST_HIGIENE = Object.freeze({
  "scripts/gate-p10.mjs": "Define os padrões proibidos P10/P14 do próprio gate",
  "scripts/gate-p10.test.mjs": "Contém strings proibidas em fixtures de testes negativos do gate",
});

/**
 * Exceção P14 da camada de compatibilidade com os apps e páginas da Ratoeira (Leo,
 * 14/12/2026, opção A: os 10 apps T5 e as 31 páginas rodam no CorpPane sem reescrita).
 * Vale só nestes arquivos, só nas regras listadas e só para os nomes do contrato:
 * `/_ratoeira/`, `X-Ratoeira-*`, `window.ratoeira`, `ratoeira-play.json` e os nomes que
 * o mesmo contrato usa (`data-ratoeira-tema`, separador `ratoeira-aviso` do HMAC,
 * `ratoeira-segredo`). P10 e os demais P14 (`/opt/ratoeira`, porta 6768, `curl | sh`...)
 * seguem barrados nesses arquivos.
 */
export const EXCECAO_P14_COMPAT = Object.freeze({
  arquivos: Object.freeze({
    "crates/servico/src/c4_apps.rs": "Importa e serve os apps T5 descritos por ratoeira-play.json",
    "crates/servico/src/c4_caminho.rs": "Roteia /_ratoeira/* para a ponte dos apps",
    "crates/servico/src/c4_ponte_ratoeira.rs": "Ponte do contrato dos apps (app.js, window.ratoeira, X-Ratoeira-*)",
    "crates/servico/src/c4_proxy_caminho.rs": "Proxy por caminho dos apps T5 com os cabeçalhos do contrato",
    "crates/servico/src/operador_local.rs": "publicado criar --de-ratoeira lê o ratoeira-play.json",
    "crates/servico/src/seguranca.rs": "Aviso de /_ratoeira/* fora do host por caminho",
    "crates/subir/src/c4/publicados.rs": "Página ao vivo recusa servir o ratoeira-play.json da pasta (#6352)",
    "crates/subir/src/c4/repositorio.rs": "Identidade x-ratoeira-identidade da compatibilidade (#6166)",
  }),
  regras: Object.freeze(new Set(["p14_rota_ratoeira", "p14_header_ratoeira", "p14_window_ratoeira", "p14_artefato_ratoeira"])),
  encontrado:
    /^(?:\/_ratoeira|window\.ratoeira|x-ratoeira-(?:[a-z-]*)|ratoeira-(?:play(?:\.json\.?)?|app|assinatura|identidade|aviso|segredo|tema))$/i,
});

/** A violação cai na exceção P14 de compatibilidade (arquivo, regra e nome do contrato)? */
export function cobertaPelaExcecaoP14Compat(rel, regraId, encontrado) {
  return (
    Object.prototype.hasOwnProperty.call(EXCECAO_P14_COMPAT.arquivos, rel) &&
    EXCECAO_P14_COMPAT.regras.has(regraId) &&
    EXCECAO_P14_COMPAT.encontrado.test(encontrado)
  );
}

/**
 * Regras de higiene (P10) e desacoplamento runtime (P14).
 * Calibrado a (uso interno): NÃO barra paleta/cores do tema interno.
 */
export const REGRAS_HIGIENE = Object.freeze([
  // --- P14: acoplamento runtime à Ratoeira / porta local / auto-update sem assinatura ---
  { id: "p14_opt_ratoeira", grupo: "P14", descricao: "Caminho /opt/ratoeira", re: /\/opt\/ratoeira\b/i },
  { id: "p14_etc_ratoeira", grupo: "P14", descricao: "Caminho /etc/ratoeira", re: /\/etc\/ratoeira\b/i },
  { id: "p14_var_lib_ratoeira", grupo: "P14", descricao: "Caminho /var/lib/ratoeira", re: /\/var\/lib\/ratoeira\b/i },
  { id: "p14_srv_ratoeira", grupo: "P14", descricao: "Caminho /srv/ratoeira", re: /\/srv\/ratoeira\b/i },
  {
    id: "p14_home_ratoeira",
    grupo: "P14",
    descricao: "Caminho ~/.config/ratoeira ou ~/.local/state/ratoeira",
    re: /(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)[\\/]\.(?:config|local[\\/]state)[\\/]ratoeira\b/i,
  },
  { id: "p14_porta_6768", grupo: "P14", descricao: "Porta local de identidade 127.0.0.1:6768 (C1/#895)", re: /\b127\.0\.0\.1:6768\b/i },
  { id: "p14_uid_app_orquestrador", grupo: "P14", descricao: "UID legado app-orquestrador", re: /\bapp-orquestrador\b/i },
  { id: "p14_artefato_ratoeira", grupo: "P14", descricao: "Artefato/serviço/CLI legado ratoeira-*", re: /\bratoeira-[a-z0-9._@-]+/i },
  { id: "p14_header_ratoeira", grupo: "P14", descricao: "Cabeçalho legado x-ratoeira-*", re: /\bx-ratoeira-[a-z0-9_-]*/i },
  { id: "p14_window_ratoeira", grupo: "P14", descricao: "Global legado window.ratoeira", re: /\bwindow\.ratoeira\b/i },
  { id: "p14_rota_ratoeira", grupo: "P14", descricao: "Rota legada /_ratoeira", re: /\/_ratoeira\b/i },
  {
    id: "p14_pipe_shell",
    grupo: "P14",
    descricao: "Auto-update ou instalação não assinada via curl/wget | sh ou irm | iex",
    re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:env\s+)?(?:ba|da|z|a|k)?sh\b|\birm\b[^\n|]*\|\s*iex\b/i,
    ignorarComentarios: true,
  },

  // --- P10: higiene, zero terceiros/AGPL ---
  { id: "p10_dobralabs", grupo: "P10", descricao: "Referência proibida dobralabs", re: /\bdobralabs\b/i },
  { id: "p10_agentes_chat", grupo: "P10", descricao: "Referência proibida agentes.chat (AGPL)", re: /\bagentes\.chat\b/i },
  { id: "p10_pixel_orbit", grupo: "P10", descricao: "Indicador derivado AGPL PixelOrbit/pixel-orbit", re: /\bpixel[-_]?orbit\b/i },
  { id: "p10_csseocao", grupo: "P10", descricao: "Slug de repositório legado CssEoCAO", re: /\bcsseocao\b/i },
]);

/**
 * Baseline congelado de higiene estática Rust em `main @ 8ac1380`.
 * Regras `row_get`, `panic`, `todo` e `unimplemented` estão em ZERO estrito (0).
 * Todos os 12 crates de domínio N2 (`crates/fundacao`, `arquivos-eventos`, `wiki`,
 * `equipe`, `conectores`, `codemode`, `agenda`, `subir`, `navegadores`, `mcp`,
 * `regras`, `nucleo-redesenho`) e `crates/servico/src/nucleo*.rs` estão em ZERO estrito (0).
 * Qualquer nova ocorrência acima do teto abaixo falha o gate com exit 1.
 */
export const BASELINE_RUST_REF = "8ac1380";
export const BASELINE_RUST_8AC1380 = Object.freeze({
  "crates/agente-falso/src/main.rs": Object.freeze({
    unwrap: 20,
    expect: 1,
    nota: "Crate somente de teste (não entra no executável); congelado em 8ac1380",
  }),
  "crates/falha-disco/src/lib.rs": Object.freeze({
    unsafe: 13,
    nota: "Biblioteca LD_PRELOAD somente de teste (ENOSPC); congelado em 8ac1380",
  }),
  "crates/motor-acp/src/cliente.rs": Object.freeze({
    expect: 3,
    nota: "Legado M1 (Mutex::lock); congelado em 8ac1380",
  }),
  "crates/motor-acp/src/lib.rs": Object.freeze({
    expect: 1,
    nota: "Legado M1 (serde_json::to_value); congelado em 8ac1380",
  }),
  "crates/motor-contrato/src/identidade.rs": Object.freeze({
    expect: 1,
    unwrap: 1,
    nota: "Legado M1 (u16/utf8 interno); congelado em 8ac1380",
  }),
  "crates/servico/src/banco.rs": Object.freeze({
    unsafe: 1,
    nota: "Legado N1 (libc::getuid em checagem de dono); congelado em 8ac1380",
  }),
  // Exceção nova (não é legado de 8ac1380): aprovada pelo Leo na ("unsafe num
  // único módulo do pacote") e pelo parecer do @rev-codigo sobre o shell rápido.
  // Só o módulo `confinado::cru` (close_range antes do exec e as tentativas da sonda de
  // capacidade: io_uring_setup, socket x32, prlimit64 só leitura, shmget, keyctl, fcntl).
  "crates/shell-rapido/src/confinado.rs": Object.freeze({
    unsafe: 7,
    nota: "Exceção #1821: só o módulo confinado::cru do executor confinado do shell rápido (7 blocos)",
  }),
  // Exceção nova, aprovada pelo Leo (14/12/2026, repassada pela coordenação),
  // como a: FFI Win32
  // da casca desktop, isolado em `crates/desktop-win32/src/ffi.rs`, cada bloco com `// SAFETY:`
  // (clippy `undocumented_unsafe_blocks` e `multiple_unsafe_ops_per_block` em deny). `lib.rs`
  // do mesmo crate segue em zero.
  "crates/desktop-win32/src/ffi.rs": Object.freeze({
    unsafe: 26,
    nota: "Exceção #6183 (Leo #5637, 14/12/2026): só o módulo ffi do crate desktop-win32 (26 blocos, um por chamada Win32)",
  }),
  "src/agentes.rs": Object.freeze({
    expect: 1,
    nota: "Legado M1 (tabela embutida); congelado em 8ac1380",
  }),
  "src/armazenamento.rs": Object.freeze({
    expect: 14,
    unwrap: 6,
    nota: "Legado M1 (travas Mutex/RwLock e serde_json); congelado em 8ac1380",
  }),
  "src/conexao.rs": Object.freeze({
    expect: 1,
    nota: "Legado M1 (Mutex::lock); congelado em 8ac1380",
  }),
  "src/main.rs": Object.freeze({
    expect: 3,
    nota: "Legado M1 (inicialização runtime tokio); congelado em 8ac1380",
  }),
  "src/mascara.rs": Object.freeze({
    expect: 4,
    nota: "Legado M1 (Regex fixo e RwLock); congelado em 8ac1380",
  }),
  "src/nucleo.rs": Object.freeze({
    expect: 18,
    nota: "Legado M1 (Mutex::lock); congelado em 8ac1380",
  }),
  "src/politica.rs": Object.freeze({
    expect: 1,
    nota: "Legado M1 (política padrão vazia); congelado em 8ac1380",
  }),
  "src/ponte.rs": Object.freeze({
    expect: 5,
    nota: "Legado M1 (Mutex::lock); congelado em 8ac1380",
  }),
  "src/resumo.rs": Object.freeze({
    expect: 1,
    nota: "Legado M1 (HMAC chave 32B); congelado em 8ac1380",
  }),
  "src/segredos.rs": Object.freeze({
    unsafe: 1,
    nota: "Legado M1 (write_volatile zeroize); congelado em 8ac1380",
  }),
  "src/sessao.rs": Object.freeze({
    expect: 15,
    nota: "Legado M1 (Mutex/serde_json/invariantes); congelado em 8ac1380",
  }),
  "src/sistema/arquivos.rs": Object.freeze({
    unsafe: 1,
    nota: "Legado M1 (libc::geteuid); congelado em 8ac1380",
  }),
  "src/sistema/diversos.rs": Object.freeze({
    expect: 1,
    unsafe: 4,
    nota: "Legado M1 (statvfs/flock/gethostname/signal); congelado em 8ac1380",
  }),
  "src/sistema/processos.rs": Object.freeze({
    unsafe: 7,
    nota: "Legado M1 (pre_exec/setsid/prctl/sysconf); congelado em 8ac1380",
  }),
});

const REGRAS_RUST_PRODUCAO = Object.freeze([
  { id: "row_get", descricao: "row.get( / Row::get( (exigir try_get)", re: /\b(?:row\s*\.\s*get|Row::get)\s*(?:::<[^>]*>)?\s*\(/g },
  { id: "unwrap", descricao: ".unwrap() em código de produção", re: /\.\s*unwrap\s*(?:::<[^>]*>)?\s*\(/g },
  { id: "expect", descricao: ".expect( em código de produção", re: /\.\s*expect\s*(?:::<[^>]*>)?\s*\(/g },
  { id: "panic", descricao: "panic!() em código de produção", re: /\bpanic\s*!\s*[(\[{]/g },
  { id: "todo", descricao: "todo!() em código de produção", re: /\btodo\s*!\s*[(\[{]/g },
  { id: "unimplemented", descricao: "unimplemented!() em código de produção", re: /\bunimplemented\s*!\s*[(\[{]/g },
  { id: "unsafe", descricao: "unsafe (bloco/fn/impl/trait/extern)", re: /\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)/g },
]);

const EXTENSOES_BINARIAS = new Set([
  ".woff", ".woff2", ".ttf", ".otf", ".eot",
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".avif",
  ".mp4", ".webm", ".mp3", ".wav", ".ogg", ".m4a",
  ".zip", ".tar", ".gz", ".xz", ".bz2", ".zst", ".7z",
  ".pdf", ".wasm", ".exe", ".dll", ".so", ".dylib", ".a", ".rlib", ".o",
  ".db", ".db-wal", ".db-shm", ".sqlite", ".redb", ".bin", ".bundle",
]);

const PASTAS_IGNORADAS_GERAL = new Set([
  ".git", "target", "node_modules", ".cargo", ".next", "__pycache__", ".venv",
]);

const EXTENSOES_CODIGO_6GRAMS = new Set([
  ".rs", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".html", ".sh", ".py", ".sql",
]);

// =====================================================================
// Utilitários gerais
// =====================================================================

function normalizarRel(raiz, caminho) {
  return relative(raiz, caminho).split(sep).join("/");
}

function envComCargo() {
  const cargoBin = join(homedir(), ".cargo", "bin");
  const pathAtual = process.env.PATH ?? "";
  if (existsSync(cargoBin) && !pathAtual.split(":").includes(cargoBin)) {
    return { ...process.env, PATH: `${cargoBin}:${pathAtual}` };
  }
  return { ...process.env };
}

function encontrarNoPath(cmd, env) {
  for (const dir of (env.PATH ?? "").split(":")) {
    if (!dir) continue;
    const cheio = join(dir, cmd);
    if (existsSync(cheio)) return cheio;
  }
  return null;
}

function comandoDisponivel(cmd, env) {
  if (!encontrarNoPath(cmd, env)) return false;
  const res = spawnSync(cmd, ["--version"], { env, encoding: "utf8", timeout: 5000 });
  return !res.error && res.status === 0;
}

function listarArquivos(dir, opcoes = {}) {
  const { excluirPastas = PASTAS_IGNORADAS_GERAL, excluirNomePasta = null, filtro = null } = opcoes;
  const saida = [];
  if (!existsSync(dir)) return saida;
  const andar = (atual) => {
    let entradas;
    try {
      entradas = readdirSync(atual, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return;
    }
    for (const ent of entradas) {
      if (ent.isSymbolicLink()) continue;
      const cheio = join(atual, ent.name);
      if (ent.isDirectory()) {
        if (excluirPastas.has(ent.name)) continue;
        if (excluirNomePasta && excluirNomePasta(ent.name, cheio)) continue;
        andar(cheio);
      } else if (ent.isFile()) {
        if (!filtro || filtro(cheio, ent.name)) saida.push(cheio);
      }
    }
  };
  andar(dir);
  return saida;
}

function ehArquivoTexto(caminho) {
  const ext = extname(caminho).toLowerCase();
  if (EXTENSOES_BINARIAS.has(ext)) return false;
  try {
    const st = statSync(caminho);
    if (st.size > 4 * 1024 * 1024) return false;
  } catch {
    return false;
  }
  return true;
}

// =====================================================================
// Lexers: remoção de comentários e blocos #[cfg(test)] em Rust
// =====================================================================

/**
 * Avalia um predicado `cfg(...)` assumindo `test = false` e todas as demais
 * flags podendo ser verdadeiras ou falsas. Retorna `false` se e somente se o
 * item anotado NUNCA pode ser compilado em build de produção (ex.: `cfg(test)`,
 * `cfg(all(target_os = "linux", test))`), preservando `cfg(any(windows, test))` e `cfg(not(test))`.
 */
export function cfgPodeRodarEmProducao(expr) {
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    const c = expr[i];
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (c === "(" || c === ")" || c === "," || c === "=") {
      tokens.push(c);
      i++;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      while (j < expr.length && expr[j] !== '"') {
        if (expr[j] === "\\") j += 2;
        else j++;
      }
      tokens.push(expr.slice(i, Math.min(expr.length, j + 1)));
      i = j + 1;
      continue;
    }
    if (/[A-Za-z0-9_:-]/.test(c)) {
      let j = i;
      while (j < expr.length && /[A-Za-z0-9_:-]/.test(expr[j])) j++;
      tokens.push(expr.slice(i, j));
      i = j;
      continue;
    }
    i++;
  }

  let pos = 0;
  function parsePred() {
    if (pos >= tokens.length) return { podeV: true, podeF: true };
    const tok = tokens[pos++];
    if (tok === "not" && tokens[pos] === "(") {
      pos++; // (
      const inner = parsePred();
      if (tokens[pos] === ")") pos++;
      return { podeV: inner.podeF, podeF: inner.podeV };
    }
    if ((tok === "all" || tok === "any") && tokens[pos] === "(") {
      pos++; // (
      const filhos = [];
      while (pos < tokens.length && tokens[pos] !== ")") {
        filhos.push(parsePred());
        if (tokens[pos] === ",") pos++;
      }
      if (tokens[pos] === ")") pos++;
      if (tok === "all") {
        if (filhos.length === 0) return { podeV: true, podeF: false };
        return {
          podeV: filhos.every((f) => f.podeV),
          podeF: filhos.some((f) => f.podeF),
        };
      }
      if (filhos.length === 0) return { podeV: false, podeF: true };
      return {
        podeV: filhos.some((f) => f.podeV),
        podeF: filhos.every((f) => f.podeF),
      };
    }
    // key = "value" (consumir valor somente se existir e não for delimitador)
    if (tokens[pos] === "=") {
      pos++;
      if (pos < tokens.length && tokens[pos] !== "," && tokens[pos] !== ")") {
        pos++;
      }
      return { podeV: true, podeF: true };
    }
    if (tok === "test") return { podeV: false, podeF: true };
    return { podeV: true, podeF: true };
  }

  const res = parsePred();
  return res.podeV;
}

/**
 * Extrai a expressão interna de `cfg(...)` validando balanceamento real de parênteses.
 * Retorna `null` se `dentroAttr` não for exatamente `cfg(...)`.
 */
function extrairCfgExpr(dentroAttr) {
  const m = /^cfg\s*\(/.exec(dentroAttr);
  if (!m) return null;
  const inicio = m[0].length - 1; // índice do '('
  let depth = 0;
  let emStr = false;
  for (let i = inicio; i < dentroAttr.length; i++) {
    const ch = dentroAttr[i];
    if (emStr) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === '"') emStr = false;
      continue;
    }
    if (ch === '"') {
      emStr = true;
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) {
        if (dentroAttr.slice(i + 1).trim() !== "") return null;
        return dentroAttr.slice(inicio + 1, i);
      }
    }
  }
  return null;
}

/**
 * Primeira passada léxica em Rust: gera duas strings do mesmo comprimento (preservando `\n`):
 * - `semComentarios`: comentários substituídos por espaço, strings preservadas.
 * - `semComentariosEStrings`: comentários, strings e char literals substituídos por espaço.
 */
function lexRust(src) {
  const n = src.length;
  const semCom = new Array(n);
  const semComStr = new Array(n);
  let i = 0;

  while (i < n) {
    const c = src[i];
    const next = src[i + 1];

    // Comentário de linha //
    if (c === "/" && next === "/") {
      while (i < n && src[i] !== "\n") {
        semCom[i] = " ";
        semComStr[i] = " ";
        i++;
      }
      continue;
    }

    // Comentário de bloco aninhado /* ... */
    if (c === "/" && next === "*") {
      let depth = 1;
      semCom[i] = " ";
      semComStr[i] = " ";
      semCom[i + 1] = " ";
      semComStr[i + 1] = " ";
      i += 2;
      while (i < n && depth > 0) {
        if (src[i] === "/" && src[i + 1] === "*") {
          depth++;
          semCom[i] = " ";
          semComStr[i] = " ";
          semCom[i + 1] = " ";
          semComStr[i + 1] = " ";
          i += 2;
        } else if (src[i] === "*" && src[i + 1] === "/") {
          depth--;
          semCom[i] = " ";
          semComStr[i] = " ";
          semCom[i + 1] = " ";
          semComStr[i + 1] = " ";
          i += 2;
        } else {
          const ch = src[i] === "\n" ? "\n" : " ";
          semCom[i] = ch;
          semComStr[i] = ch;
          i++;
        }
      }
      continue;
    }

    // Raw string: r#"..."#, br#"..."#, cr#"..."#
    if (c === "r" || ((c === "b" || c === "c") && next === "r")) {
      const prev = i > 0 ? src[i - 1] : " ";
      if (!/[A-Za-z0-9_]/.test(prev)) {
        let j = c === "r" ? i + 1 : i + 2;
        let hashes = 0;
        while (j < n && src[j] === "#") {
          hashes++;
          j++;
        }
        if (j < n && src[j] === '"') {
          for (let k = i; k <= j; k++) {
            semCom[k] = src[k];
            semComStr[k] = " ";
          }
          i = j + 1;
          const endSeq = '"' + "#".repeat(hashes);
          while (i < n) {
            if (src.startsWith(endSeq, i)) {
              for (let k = 0; k < endSeq.length; k++) {
                semCom[i + k] = src[i + k];
                semComStr[i + k] = " ";
              }
              i += endSeq.length;
              break;
            }
            semCom[i] = src[i];
            semComStr[i] = src[i] === "\n" ? "\n" : " ";
            i++;
          }
          continue;
        }
      }
    }

    // String normal "..." (inclusive após b ou c)
    if (c === '"') {
      semCom[i] = c;
      semComStr[i] = " ";
      i++;
      while (i < n) {
        if (src[i] === "\\") {
          semCom[i] = src[i];
          semComStr[i] = " ";
          i++;
          if (i < n) {
            semCom[i] = src[i];
            semComStr[i] = src[i] === "\n" ? "\n" : " ";
            i++;
          }
          continue;
        }
        if (src[i] === '"') {
          semCom[i] = '"';
          semComStr[i] = " ";
          i++;
          break;
        }
        semCom[i] = src[i];
        semComStr[i] = src[i] === "\n" ? "\n" : " ";
        i++;
      }
      continue;
    }

    // Char literal ('x', '\'', '\\', '\n', '\x7f', '\u{...}') sem confundir com lifetime ('a)
    if (c === "'") {
      let fimChar = -1;
      if (src[i + 1] === "\\" && i + 2 < n && src[i + 2] !== "\n") {
        const esc = src[i + 2];
        if (esc === "x") {
          // '\xNN'
          if (i + 5 < n && src[i + 5] === "'" && /[0-9a-fA-F]{2}/.test(src.slice(i + 3, i + 5))) {
            fimChar = i + 5;
          }
        } else if (esc === "u" && src[i + 3] === "{") {
          // '\u{...}'
          let j = i + 4;
          while (j < n && src[j] !== "}" && src[j] !== "\n" && j - i < 16) j++;
          if (j < n && src[j] === "}" && j + 1 < n && src[j + 1] === "'") {
            fimChar = j + 1;
          }
        } else if (i + 3 < n && src[i + 3] === "'") {
          // Escape simples: '\'', '\\', '\n', '\r', '\t', '\0', '\"', etc.
          fimChar = i + 3;
        }
      } else if (i + 2 < n && src[i + 2] === "'" && src[i + 1] !== "\n" && src[i + 1] !== "'") {
        fimChar = i + 2;
      }
      if (fimChar > 0) {
        for (let k = i; k <= fimChar; k++) {
          semCom[k] = src[k];
          semComStr[k] = " ";
        }
        i = fimChar + 1;
        continue;
      }
    }

    semCom[i] = c;
    semComStr[i] = c;
    i++;
  }

  return { semComentarios: semCom.join(""), semComentariosEStrings: semComStr.join("") };
}

/**
 * Remove comentários e blocos `#[cfg(test)]` (e `#![cfg(test)]`) de código Rust,
 * preservando exatamente os números de linha e sem jamais engolir código de produção
 * após campos de struct, literais de struct, variantes de enum, braços de match ou
 * módulos internos com `#![cfg(test)]`.
 */
export function removerTestesRust(src) {
  const { semComentarios, semComentariosEStrings } = lexRust(src);
  const arrCodigo = semComentariosEStrings.split("");
  const arrComStrings = semComentarios.split("");
  let blocosTesteRemovidos = 0;

  const n = semComentariosEStrings.length;
  const pilhaChaves = []; // índices dos '{' abertos no fluxo de produção
  let profParenPai = 0;
  let profColchPai = 0;

  const mascararIntervalo = (de, ate) => {
    for (let p = de; p < ate; p++) {
      if (arrCodigo[p] !== "\n") arrCodigo[p] = " ";
      if (arrComStrings[p] !== "\n") arrComStrings[p] = " ";
    }
  };

  const encontrarFechoColchete = (idxAbre) => {
    let b = 0;
    let k = idxAbre;
    while (k < n) {
      if (semComentariosEStrings[k] === "[") b++;
      else if (semComentariosEStrings[k] === "]") {
        b--;
        if (b === 0) return k + 1;
      }
      k++;
    }
    return n;
  };

  const pularEspacos = (idx) => {
    let p = idx;
    while (p < n && /\s/.test(semComentariosEStrings[p])) p++;
    return p;
  };

  let i = 0;
  while (i < n) {
    const chAtual = semComentariosEStrings[i];

    if (chAtual === "{") {
      pilhaChaves.push(i);
      i++;
      continue;
    }
    if (chAtual === "}") {
      if (pilhaChaves.length > 0) pilhaChaves.pop();
      i++;
      continue;
    }
    if (chAtual === "(") {
      profParenPai++;
      i++;
      continue;
    }
    if (chAtual === ")") {
      if (profParenPai > 0) profParenPai--;
      i++;
      continue;
    }
    if (chAtual === "[") {
      profColchPai++;
      i++;
      continue;
    }
    if (chAtual === "]") {
      if (profColchPai > 0) profColchPai--;
      i++;
      continue;
    }

    if (chAtual === "#") {
      const aposHash = pularEspacos(i + 1);

      // (1) Inner attribute: #![cfg(...)]
      if (semComentariosEStrings[aposHash] === "!") {
        const idxColch = pularEspacos(aposHash + 1);
        if (semComentariosEStrings[idxColch] === "[") {
          const fimAttr = encontrarFechoColchete(idxColch);
          // Ler o texto do atributo de `semComentarios` para preservar strings literais (ex.: target_os = "linux")
          const dentroAttr = semComentarios.slice(idxColch + 1, fimAttr - 1).trim();
          const cfgExpr = extrairCfgExpr(dentroAttr);
          if (cfgExpr !== null && !cfgPodeRodarEmProducao(cfgExpr)) {
            blocosTesteRemovidos++;
            if (pilhaChaves.length === 0) {
              // Na raiz do arquivo: descarta o arquivo inteiro
              const vazio = src.replace(/[^\n]/g, " ");
              return { codigo: vazio, comStrings: vazio, blocosTesteRemovidos, arquivoInteiroDeTeste: true };
            }
            // Dentro de um módulo/bloco interno: descarta SOMENTE o bloco pai até seu '}' correspondente
            const inicioBlocoPai = pilhaChaves.pop();
            let depth = 1;
            let cur = fimAttr;
            while (cur < n && depth > 0) {
              if (semComentariosEStrings[cur] === "{") depth++;
              else if (semComentariosEStrings[cur] === "}") {
                depth--;
                if (depth === 0) break;
              }
              cur++;
            }
            // Mascara apenas o conteúdo interno de `{ ... }`, preservando tudo antes e depois
            mascararIntervalo(inicioBlocoPai + 1, cur);
            i = cur < n ? cur + 1 : n;
            continue;
          }
          i = fimAttr;
          continue;
        }
      }

      // (2) Outer attribute: #[cfg(...)]
      if (semComentariosEStrings[aposHash] === "[") {
        const attrInicio = i;
        const fimAttr = encontrarFechoColchete(aposHash);
        // Ler de `semComentarios` (preservando strings em target_os = "linux", feature = "foo")
        const dentroAttr = semComentarios.slice(aposHash + 1, fimAttr - 1).trim();
        const cfgExpr = extrairCfgExpr(dentroAttr);

        if (cfgExpr !== null && !cfgPodeRodarEmProducao(cfgExpr)) {
          // Consome atributos externos encadeados #[...] subsequentes
          let cur = fimAttr;
          while (cur < n) {
            const prox = pularEspacos(cur);
            if (semComentariosEStrings[prox] === "#") {
              const col = pularEspacos(prox + 1);
              if (semComentariosEStrings[col] === "[") {
                cur = encontrarFechoColchete(col);
                continue;
              }
            }
            cur = prox;
            break;
          }

          const cabeca = semComentarios.slice(cur, Math.min(n, cur + 120));
          const exigePontoEVirgula =
            /^(?:pub(?:\s*\([^)]*\))?\s+)?(?:use|type|static|let|const(?!\s+(?:unsafe\s+)?(?:extern\b|fn\b)))\b/.test(cabeca);
          const ehDeclItem =
            /^(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:async|unsafe|const)\s+)*(?:extern(?:\s+"[^"]*")?\s+)?(?:mod|fn|struct|enum|union|trait|impl|use|type|static|const|let|macro_rules\s*!)\b/.test(cabeca);
          const dentroDeContainer = pilhaChaves.length > 0 || profParenPai > 0 || profColchPai > 0;

          let parenDepth = 0;
          let bracketDepth = 0;
          let braceDepth = 0;
          let angleDepth = 0;
          let sawBrace = false;

          while (cur < n) {
            const ch = semComentariosEStrings[cur];
            const prev = cur > 0 ? semComentariosEStrings[cur - 1] : " ";
            const next = cur + 1 < n ? semComentariosEStrings[cur + 1] : " ";

            // Operadores compostos que contêm '<' ou '>' (não alteram angleDepth)
            if ((ch === "=" && next === ">") || (ch === "-" && next === ">") || (ch === "<" && (next === "=" || next === "<")) || (ch === ">" && (next === "=" || next === ">"))) {
              cur += 2;
              continue;
            }

            // Trava de fronteira: NUNCA cruzar o fechamento do container pai (`}`, `)`, `]`)
            if (braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
              if (ch === "}" && pilhaChaves.length > 0) break;
              if (ch === ")" && profParenPai > 0) break;
              if (ch === "]" && profColchPai > 0) break;
            }

            if (ch === "(") parenDepth++;
            else if (ch === ")") {
              if (parenDepth > 0) parenDepth--;
            } else if (ch === "[") bracketDepth++;
            else if (ch === "]") {
              if (bracketDepth > 0) bracketDepth--;
            } else if (ch === "<" && /[A-Za-z0-9_:]/.test(prev)) {
              angleDepth++;
            } else if (ch === ">" && angleDepth > 0) {
              angleDepth--;
            } else if (ch === "{") {
              braceDepth++;
              sawBrace = true;
            } else if (ch === "}") {
              braceDepth--;
              if (!exigePontoEVirgula && sawBrace && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
                // Em braço de match com padrão struct (`Pat::X { a } => expr,`), se o próximo token for `=>` ou `if`, o corpo do braço ainda segue
                const aposFecha = pularEspacos(cur + 1);
                const segueSetaMatch =
                  !ehDeclItem &&
                  dentroDeContainer &&
                  (semComentariosEStrings.startsWith("=>", aposFecha) || /^if\b/.test(semComentariosEStrings.slice(aposFecha, aposFecha + 4)));
                if (segueSetaMatch) {
                  cur++;
                  continue;
                }
                cur++;
                // Consome vírgula opcional logo após `}` em variante de enum / campo / braço de match
                if (!ehDeclItem && dentroDeContainer) {
                  const apos = pularEspacos(cur);
                  if (semComentariosEStrings[apos] === ",") cur = apos + 1;
                }
                break;
              }
            } else if (ch === ";" && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0 && (exigePontoEVirgula || !sawBrace)) {
              cur++;
              break;
            } else if (ch === "," && !ehDeclItem && dentroDeContainer && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0 && angleDepth === 0) {
              cur++;
              break;
            }
            cur++;
          }

          mascararIntervalo(attrInicio, cur);
          blocosTesteRemovidos++;
          i = cur;
          continue;
        }
        i = fimAttr;
        continue;
      }
    }
    i++;
  }

  return {
    codigo: arrCodigo.join(""),
    comStrings: arrComStrings.join(""),
    blocosTesteRemovidos,
    arquivoInteiroDeTeste: false,
  };
}

/**
 * Remove comentários preservando strings literais e quebras de linha, para varredura
 * de `curl | sh` / `wget | sh` e para pré-processamento do detector de 6-grams.
 */
function removerComentariosMantendoStrings(src, ext) {
  const e = ext.toLowerCase();
  if (e === ".rs") return lexRust(src).semComentarios;

  if ([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"].includes(e)) {
    const out = new Array(src.length);
    let i = 0;
    let aspas = null;
    while (i < src.length) {
      const c = src[i];
      const d = src[i + 1];
      if (aspas) {
        out[i] = c;
        if (c === "\\") {
          if (i + 1 < src.length) {
            out[i + 1] = src[i + 1];
            i += 2;
            continue;
          }
        }
        if (c === aspas) aspas = null;
        i++;
        continue;
      }
      if (c === '"' || c === "'" || c === "`") {
        aspas = c;
        out[i] = c;
        i++;
        continue;
      }
      if (c === "/" && d === "/") {
        while (i < src.length && src[i] !== "\n") {
          out[i] = " ";
          i++;
        }
        continue;
      }
      if (c === "/" && d === "*") {
        out[i] = " ";
        out[i + 1] = " ";
        i += 2;
        while (i < src.length) {
          if (src[i] === "*" && src[i + 1] === "/") {
            out[i] = " ";
            out[i + 1] = " ";
            i += 2;
            break;
          }
          out[i] = src[i] === "\n" ? "\n" : " ";
          i++;
        }
        continue;
      }
      out[i] = c;
      i++;
    }
    return out.join("");
  }

  if (e === ".css") {
    return src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  }

  if (e === ".html" || e === ".svg" || e === ".xml") {
    return src.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, " "));
  }

  if ([".sh", ".bash", ".py", ".toml", ".service", ".yml", ".yaml"].includes(e)) {
    const out = new Array(src.length);
    let i = 0;
    let aspas = null;
    while (i < src.length) {
      const c = src[i];
      if (aspas) {
        out[i] = c;
        if (c === "\\" && aspas !== "'" && i + 1 < src.length) {
          out[i + 1] = src[i + 1];
          i += 2;
          continue;
        }
        if (c === aspas) aspas = null;
        i++;
        continue;
      }
      if (c === '"' || c === "'") {
        aspas = c;
        out[i] = c;
        i++;
        continue;
      }
      if (c === "#") {
        while (i < src.length && src[i] !== "\n") {
          out[i] = " ";
          i++;
        }
        continue;
      }
      out[i] = c;
      i++;
    }
    return out.join("");
  }

  if (e === ".sql") {
    let s = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
    s = s.replace(/--[^\n]*/g, (m) => " ".repeat(m.length));
    return s;
  }

  return src;
}

// =====================================================================
// 1. Higiene e P14 (strings proibidas / acoplamento)
// =====================================================================

function coletarArquivosHigiene(raiz) {
  const arquivos = [];
  const raizCargo = join(raiz, "Cargo.toml");
  if (existsSync(raizCargo)) arquivos.push(raizCargo);

  for (const pasta of ["src", "scripts", "dist", "web", "dados"]) {
    const p = join(raiz, pasta);
    if (!existsSync(p)) continue;
    arquivos.push(...listarArquivos(p, { filtro: ehArquivoTexto }));
  }

  // Em crates/, varrer código de produção de cada crate (excluindo crates/*/tests/)
  const dirCrates = join(raiz, "crates");
  if (existsSync(dirCrates)) {
    arquivos.push(
      ...listarArquivos(dirCrates, {
        excluirNomePasta: (nome, cheio) => {
          if (nome !== "tests") return false;
          const rel = normalizarRel(dirCrates, cheio).split("/");
          return rel.length === 2; // crates/<crate>/tests
        },
        filtro: ehArquivoTexto,
      }),
    );
  }

  return [...new Set(arquivos)].sort();
}

export function verificarHigiene(raiz) {
  const arquivos = coletarArquivosHigiene(raiz);
  const violacoes = [];
  const ignoradosAllowlist = [];
  const excecaoP14Compat = [];

  for (const cheio of arquivos) {
    const rel = normalizarRel(raiz, cheio);
    if (Object.prototype.hasOwnProperty.call(ALLOWLIST_HIGIENE, rel)) {
      ignoradosAllowlist.push({ arquivo: rel, motivo: ALLOWLIST_HIGIENE[rel] });
      continue;
    }

    const bruto = readFileSync(cheio, "utf8");
    const ext = extname(cheio);
    let semComentarios = null;
    const linhasBrutas = bruto.split("\n");
    let linhasSemComentarios = null;

    for (const regra of REGRAS_HIGIENE) {
      let linhasAlvo = linhasBrutas;
      if (regra.ignorarComentarios) {
        if (semComentarios === null) {
          semComentarios = removerComentariosMantendoStrings(bruto, ext);
          linhasSemComentarios = semComentarios.split("\n");
        }
        linhasAlvo = linhasSemComentarios;
      }
      for (let idx = 0; idx < linhasAlvo.length; idx++) {
        const linha = linhasAlvo[idx];
        const m = regra.re.exec(linha);
        if (m && cobertaPelaExcecaoP14Compat(rel, regra.id, m[0])) {
          excecaoP14Compat.push({ arquivo: rel, linha: idx + 1, regra: regra.id, encontrado: m[0] });
        } else if (m) {
          violacoes.push({
            regra: regra.id,
            grupo: regra.grupo,
            descricao: regra.descricao,
            arquivo: rel,
            linha: idx + 1,
            encontrado: m[0],
            trecho: linhasBrutas[idx].trim().slice(0, 180),
          });
        }
      }
    }
  }

  return {
    ok: violacoes.length === 0,
    arquivos_verificados: arquivos.length - ignoradosAllowlist.length,
    calibracao: {
      decisoes: ["#805", "#835", "#847", "#895", "#896", "#897", "#898"],
      paleta_interna_permitida: true,
    },
    allowlist_aplicada: ignoradosAllowlist,
    excecao_p14_compat: excecaoP14Compat,
    violacoes,
  };
}

// =====================================================================
// 2. Licenças (fail-closed: allowlist permissiva, 0 copyleft, alerta MPL-2.0, OFL-1.1)
// =====================================================================

/**
 * Allowlist permissiva explícita alinhada a `scripts/avisos-de-terceiros.mjs`
 * (M-62 + permissivas aprovadas P-1 e N2 Ondas 0-9). Qualquer licença fora
 * desta allowlist (exceto MPL-2.0, que gera alerta explícito) falha fechado.
 */
export const LICENCAS_PERMISSIVAS_PERMITIDAS = new Set([
  "Apache-2.0",
  "MIT",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "0BSD",
  "Unlicense",
  "CC0-1.0",
  "Zlib",
  "Unicode-3.0",
  "BSL-1.0",
]);

/** Pares `LICENCA WITH EXCECAO` explicitamente aprovados. */
export const EXCECOES_WITH_APROVADAS = new Set([
  "Apache-2.0 WITH LLVM-exception",
]);

const RE_COPYLEFT_PROIBIDA = /^(?:A?GPL|LGPL|SSPL|EUPL|OSL|CC-BY-SA|CPAL|QPL|RPL)(?:[-.]|$)/i;
const RE_MPL = /^MPL-2\.0(?:-no-copyleft-exception)?$/i;
const RE_ID_SPDX = /^[A-Za-z0-9][A-Za-z0-9.+-]*$/;
const PALAVRAS_OPERADOR_MINUSCULA = new Set(["or", "and", "with"]);

/**
 * Avalia estritamente uma expressão SPDX (OR < AND < WITH < parênteses, aceitando `/` como OR)
 * em modo fail-closed baseado em allowlist permissiva explícita:
 * - `valida`: false para strings vazias, caracteres inválidos, parênteses não fechados ou operadores órfãos.
 * - `permitida`: true somente se existe ramo satisfazível 100% dentro de `LICENCAS_PERMISSIVAS_PERMITIDAS` / `EXCECOES_WITH_APROVADAS`.
 * - `copyleftObrigatorio`: true se nenhum ramo satisfazível está livre de AGPL/GPL/LGPL/SSPL/EUPL/etc.
 * - `requerMpl`: true se não satisfaz só com permissivas, não tem copyleft proibido obrigatório, e satisfaz permitindo MPL-2.0.
 * - `naoAprovada`: true se a expressão é sintaticamente válida, mas não satisfaz nem pela allowlist permissiva nem via MPL-2.0 (ex.: "Proprietary", "BUSL-1.1", "AGPL-3.0-only OR UnknownCustomLicense").
 */
export function avaliarSpdx(expr) {
  const falhaSintaxe = (motivo, limpa = "") => {
    const temCopyleftTexto = /\b(?:A?GPL|LGPL|SSPL|EUPL)\b/i.test(limpa);
    return {
      valida: false,
      permitida: false,
      copyleftObrigatorio: temCopyleftTexto,
      requerMpl: false,
      naoAprovada: true,
      motivo,
      copyleftTokens: [],
      mplTokens: [],
      naoAprovadasTokens: [],
    };
  };

  if (typeof expr !== "string") return falhaSintaxe("expressão SPDX ausente");
  const limpa = expr.trim();
  if (!limpa) return falhaSintaxe("expressão SPDX vazia");

  // Rejeita caracteres fora da sintaxe SPDX/Cargo e barras inválidas (ex.: "MIT/", "/MIT", "MIT//Apache-2.0")
  if (!/^[A-Za-z0-9.+()/\s-]+$/.test(limpa)) {
    return falhaSintaxe(`caracteres inválidos na expressão SPDX: ${limpa}`, limpa);
  }
  if (/^\s*\/|\/\s*$|\/\s*\//.test(limpa)) {
    return falhaSintaxe(`operador '/' mal posicionado em expressão SPDX: ${limpa}`, limpa);
  }

  const toks = limpa
    .replace(/\//g, " OR ")
    .replace(/\(/g, " ( ")
    .replace(/\)/g, " ) ")
    .split(/\s+/)
    .filter(Boolean);

  if (toks.length === 0) return falhaSintaxe("expressão SPDX vazia");

  const ehOperadorOuDelim = (t) => t === "OR" || t === "AND" || t === "WITH" || t === "(" || t === ")";

  let pos = 0;
  let erroSintaxe = null;

  function parseOr() {
    let no = parseAnd();
    if (!no) return null;
    while (pos < toks.length && toks[pos] === "OR") {
      pos++;
      if (pos >= toks.length || toks[pos] === "OR" || toks[pos] === "AND" || toks[pos] === "WITH" || toks[pos] === ")") {
        erroSintaxe = `operando ausente após OR em "${limpa}"`;
        return null;
      }
      const dir = parseAnd();
      if (!dir) return null;
      no = { tipo: "OR", esq: no, dir };
    }
    return no;
  }

  function parseAnd() {
    let no = parseAtom();
    if (!no) return null;
    while (pos < toks.length && toks[pos] === "AND") {
      pos++;
      if (pos >= toks.length || toks[pos] === "OR" || toks[pos] === "AND" || toks[pos] === "WITH" || toks[pos] === ")") {
        erroSintaxe = `operando ausente após AND em "${limpa}"`;
        return null;
      }
      const dir = parseAtom();
      if (!dir) return null;
      no = { tipo: "AND", esq: no, dir };
    }
    return no;
  }

  function parseAtom() {
    if (pos >= toks.length) {
      erroSintaxe = `fim inesperado em "${limpa}"`;
      return null;
    }
    if (toks[pos] === "(") {
      pos++;
      if (pos >= toks.length || toks[pos] === ")") {
        erroSintaxe = `parênteses vazios ou não fechados em "${limpa}"`;
        return null;
      }
      const inner = parseOr();
      if (!inner) return null;
      if (toks[pos] !== ")") {
        erroSintaxe = `parêntese sem fechamento ')' em "${limpa}"`;
        return null;
      }
      pos++;
      return inner;
    }
    const id = toks[pos];
    if (ehOperadorOuDelim(id) || !RE_ID_SPDX.test(id) || PALAVRAS_OPERADOR_MINUSCULA.has(id)) {
      erroSintaxe = `identificador de licença inválido "${id}" em "${limpa}"`;
      return null;
    }
    pos++;
    let exc = null;
    if (toks[pos] === "WITH") {
      pos++;
      if (pos >= toks.length) {
        erroSintaxe = `exceção ausente após WITH em "${limpa}"`;
        return null;
      }
      const idExc = toks[pos];
      if (ehOperadorOuDelim(idExc) || !RE_ID_SPDX.test(idExc) || PALAVRAS_OPERADOR_MINUSCULA.has(idExc)) {
        erroSintaxe = `exceção inválida "${idExc}" após WITH em "${limpa}"`;
        return null;
      }
      exc = idExc;
      pos++;
    }
    return { tipo: "LIC", id, exc };
  }

  const ast = parseOr();
  if (!ast || erroSintaxe || pos !== toks.length) {
    return falhaSintaxe(erroSintaxe ?? `tokens inesperados a partir de "${toks[pos]}" em "${limpa}"`, limpa);
  }

  const ehPermissiva = (id, exc) => {
    if (exc !== null) return EXCECOES_WITH_APROVADAS.has(`${id} WITH ${exc}`);
    return LICENCAS_PERMISSIVAS_PERMITIDAS.has(id);
  };
  const ehMpl = (id, exc) => exc === null && RE_MPL.test(id);
  const ehCopyleft = (id) => RE_COPYLEFT_PROIBIDA.test(id);

  const copyleftTokens = [];
  const mplTokens = [];
  const naoAprovadasTokens = [];

  function coletarTokens(no) {
    if (no.tipo === "LIC") {
      const rotulo = no.exc ? `${no.id} WITH ${no.exc}` : no.id;
      if (ehCopyleft(no.id)) copyleftTokens.push(rotulo);
      else if (ehMpl(no.id, no.exc)) mplTokens.push(rotulo);
      else if (!ehPermissiva(no.id, no.exc)) naoAprovadasTokens.push(rotulo);
      return;
    }
    coletarTokens(no.esq);
    coletarTokens(no.dir);
  }
  coletarTokens(ast);

  function evalAst(no, fn) {
    if (no.tipo === "LIC") return fn(no.id, no.exc);
    if (no.tipo === "OR") return evalAst(no.esq, fn) || evalAst(no.dir, fn);
    return evalAst(no.esq, fn) && evalAst(no.dir, fn);
  }

  const permitida = evalAst(ast, (id, exc) => ehPermissiva(id, exc));
  const satisfazComMpl = evalAst(ast, (id, exc) => ehPermissiva(id, exc) || ehMpl(id, exc));
  const satisfazSemCopyleft = evalAst(ast, (id) => !ehCopyleft(id));

  const copyleftObrigatorio = !satisfazSemCopyleft;
  const requerMpl = !permitida && !copyleftObrigatorio && satisfazComMpl;
  const naoAprovada = !permitida && !requerMpl;

  return {
    valida: true,
    permitida,
    copyleftObrigatorio,
    requerMpl,
    naoAprovada,
    motivo: null,
    copyleftTokens,
    mplTokens,
    naoAprovadasTokens,
  };
}

function parsearCargoLock(conteudo) {
  const pacotes = [];
  const blocos = conteudo.split(/^\[\[package\]\]\s*$/m).slice(1);
  for (const bloco of blocos) {
    const name = /^\s*name\s*=\s*"([^"]+)"/m.exec(bloco)?.[1];
    const version = /^\s*version\s*=\s*"([^"]+)"/m.exec(bloco)?.[1] ?? "";
    const source = /^\s*source\s*=\s*"([^"]+)"/m.exec(bloco)?.[1] ?? null;
    const licMatch = /^\s*license\s*=\s*"([^"]*)"/m.exec(bloco);
    const license = licMatch ? licMatch[1] : null;
    if (name) pacotes.push({ name, version, source, license });
  }
  return pacotes;
}

function parsearThirdPartyNotices(conteudo) {
  const entradas = [];
  const linhas = conteudo.split("\n");
  let emTabelaCrates = false;

  for (let i = 0; i < linhas.length; i++) {
    const l = linhas[i].trim();
    if (/^\|\s*Crate\s*\|\s*Vers[aã]o\s*\|\s*Licen[cç]a\s*\|/i.test(l)) {
      emTabelaCrates = true;
      continue;
    }
    if (!emTabelaCrates) continue;
    if (!l.startsWith("|")) {
      emTabelaCrates = false;
      continue;
    }
    if (/^\|\s*-+/.test(l)) continue;
    const cols = l
      .slice(1, l.endsWith("|") ? -1 : undefined)
      .split(/(?<!\\)\|/)
      .map((c) => c.replace(/\\\|/g, "|").trim());
    if (cols.length >= 3) {
      entradas.push({
        linha: i + 1,
        nome: cols[0],
        versao: cols[1],
        licenca: cols[2],
        uso: cols[3] ?? "",
        situacao: cols[4] ?? "ok",
      });
    }
  }
  return entradas;
}

function verificarFontesOfl(raiz, noticesTexto, provenanceTexto) {
  const candidatos = [
    join(raiz, "crates", "servico", "web", "ativos", "fontes"),
    join(raiz, "web", "ativos", "fontes"),
  ];
  const dirFontes = candidatos.find((d) => existsSync(d));
  if (!dirFontes) {
    return { presente: false, total: 0, violacoes: [] };
  }

  const pastas = readdirSync(dirFontes, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  const violacoes = [];
  const fontes = [];

  for (const pasta of pastas) {
    const d = join(dirFontes, pasta);
    const itens = readdirSync(d).sort();
    const woff2 = itens.filter((n) => n.endsWith(".woff2"));
    const oflPath = join(d, "OFL.txt");
    const oflTexto = existsSync(oflPath) ? readFileSync(oflPath, "utf8") : "";

    if (woff2.length !== 1) {
      violacoes.push({
        regra: "fonte_ofl",
        fonte: pasta,
        detalhe: `Esperado 1 arquivo .woff2 em ${normalizarRel(raiz, d)}, encontrados ${woff2.length}`,
      });
    }
    if (!/SIL OPEN FONT LICENSE Version 1\.1/i.test(oflTexto)) {
      violacoes.push({
        regra: "fonte_ofl",
        fonte: pasta,
        detalhe: `OFL.txt ausente ou sem cabeçalho SIL OPEN FONT LICENSE Version 1.1 em ${normalizarRel(raiz, d)}`,
      });
    }

    let sha256 = null;
    if (woff2.length === 1) {
      const buf = readFileSync(join(d, woff2[0]));
      const magic = buf.subarray(0, 4).toString("latin1");
      sha256 = createHash("sha256").update(buf).digest("hex");
      if (magic !== "wOF2") {
        violacoes.push({
          regra: "fonte_ofl",
          fonte: pasta,
          detalhe: `${woff2[0]} sem assinatura mágica wOF2`,
        });
      }
      if (noticesTexto && !noticesTexto.includes(sha256)) {
        violacoes.push({
          regra: "fonte_ofl",
          fonte: pasta,
          detalhe: `SHA-256 ${sha256} de ${pasta}/${woff2[0]} ausente em THIRD-PARTY-NOTICES.md`,
        });
      }
      if (provenanceTexto && !provenanceTexto.includes(sha256)) {
        violacoes.push({
          regra: "fonte_ofl",
          fonte: pasta,
          detalhe: `SHA-256 ${sha256} de ${pasta}/${woff2[0]} ausente em PROVENANCE.md`,
        });
      }
    }
    fontes.push({ pasta, arquivo: woff2[0] ?? null, sha256 });
  }

  return { presente: true, total: fontes.length, fontes, violacoes };
}

export function verificarLicencas(raiz) {
  const env = envComCargo();
  const violacoes = [];
  const alertasMpl = [];

  const cargoTomlPath = join(raiz, "Cargo.toml");
  const cargoLockPath = join(raiz, "Cargo.lock");
  const noticesPath = join(raiz, "THIRD-PARTY-NOTICES.md");
  const provenancePath = join(raiz, "PROVENANCE.md");
  const avisosScriptPath = join(raiz, "scripts", "avisos-de-terceiros.mjs");

  const noticesTexto = existsSync(noticesPath) ? readFileSync(noticesPath, "utf8") : "";
  const provenanceTexto = existsSync(provenancePath) ? readFileSync(provenancePath, "utf8") : "";
  const lockTexto = existsSync(cargoLockPath) ? readFileSync(cargoLockPath, "utf8") : "";

  if (!existsSync(cargoLockPath)) {
    violacoes.push({ regra: "cargo_lock_ausente", detalhe: "Cargo.lock não encontrado na raiz" });
  }
  if (!existsSync(noticesPath) || !noticesTexto.trim()) {
    violacoes.push({ regra: "notices_ausente", detalhe: "THIRD-PARTY-NOTICES.md ausente ou vazio" });
  }

  // (A) Delegação ao scripts/avisos-de-terceiros.mjs --conferir quando disponível com Cargo real
  let delegacaoAvisos = { executado: false, ok: null, resumo: null };
  const temArquivosDelegacao = existsSync(avisosScriptPath) && existsSync(cargoTomlPath) && existsSync(cargoLockPath);
  const cargoOk = temArquivosDelegacao && comandoDisponivel("cargo", env);
  if (temArquivosDelegacao && cargoOk) {
    const res = spawnSync(process.execPath, [avisosScriptPath, "--conferir"], {
      cwd: raiz,
      env,
      encoding: "utf8",
      timeout: 60_000,
    });
    const saida = `${res.stdout ?? ""}\n${res.stderr ?? ""}`.trim();
    delegacaoAvisos = {
      executado: true,
      ok: res.status === 0,
      status: res.status,
      resumo: saida.split("\n").filter(Boolean).slice(-3).join(" | "),
    };
    if (res.status !== 0) {
      violacoes.push({
        regra: "avisos_de_terceiros",
        detalhe: `scripts/avisos-de-terceiros.mjs --conferir falhou (exit ${res.status}): ${saida.slice(0, 400)}`,
      });
    }
  } else {
    delegacaoAvisos = {
      executado: false,
      ok: null,
      resumo: !existsSync(avisosScriptPath)
        ? "modo estático (scripts/avisos-de-terceiros.mjs ausente no root)"
        : !cargoOk
          ? "modo estático (cargo indisponível no PATH)"
          : "modo estático (Cargo.toml/Cargo.lock ausente)",
    };
  }

  // (B) Parser direto de Cargo.lock + THIRD-PARTY-NOTICES.md (sempre executado)
  const pacotesLock = lockTexto ? parsearCargoLock(lockTexto) : [];
  const entradasNotices = noticesTexto ? parsearThirdPartyNotices(noticesTexto) : [];
  const mapaNotices = new Map();

  const jaReportadosViolacao = new Set();
  const jaReportadosMpl = new Set();

  function julgarLicenca({ licenca, fonte, crate = null, versao = null, linha = null, chave = null }) {
    const av = avaliarSpdx(licenca);
    const alvo = crate ? `${crate}${versao ? ` ${versao}` : ""}` : fonte;
    if (!av.valida) {
      if (chave) jaReportadosViolacao.add(chave);
      violacoes.push({
        regra: "licenca_invalida",
        fonte,
        ...(linha !== null ? { linha } : {}),
        ...(crate !== null ? { crate, versao } : {}),
        licenca,
        copyleft_detectado: av.copyleftObrigatorio,
        detalhe: `Expressão SPDX inválida em ${fonte} (${alvo}): ${av.motivo}`,
      });
      return;
    }
    if (av.copyleftObrigatorio) {
      if (chave) jaReportadosViolacao.add(chave);
      violacoes.push({
        regra: "licenca_copyleft",
        fonte,
        ...(linha !== null ? { linha } : {}),
        ...(crate !== null ? { crate, versao } : {}),
        licenca,
        detalhe: `Licença copyleft obrigatória (${av.copyleftTokens.join(", ") || licenca}) em ${fonte}: ${alvo}`,
      });
      return;
    }
    if (av.naoAprovada) {
      if (chave) jaReportadosViolacao.add(chave);
      violacoes.push({
        regra: "licenca_nao_aprovada",
        fonte,
        ...(linha !== null ? { linha } : {}),
        ...(crate !== null ? { crate, versao } : {}),
        licenca,
        detalhe: `Licença fora da allowlist permissiva (${av.naoAprovadasTokens.join(", ") || licenca}) em ${fonte}: ${alvo}`,
      });
      return;
    }
    if (av.requerMpl) {
      if (!chave || !jaReportadosMpl.has(chave)) {
        if (chave) jaReportadosMpl.add(chave);
        alertasMpl.push({
          fonte,
          ...(linha !== null ? { linha } : {}),
          ...(crate !== null ? { crate, versao } : {}),
          licenca,
          nota: "Licença MPL-2.0 (weak copyleft): conferir escopo de uso interno (#835) ou aprovação",
        });
      }
    }
  }

  for (const e of entradasNotices) {
    const chave = `${e.nome}@${e.versao}`;
    mapaNotices.set(chave, e);
    julgarLicenca({ licenca: e.licenca, fonte: "THIRD-PARTY-NOTICES.md", crate: e.nome, versao: e.versao, linha: e.linha, chave });

    if (/FORA DA LISTA|^pendente:/i.test(e.situacao)) {
      jaReportadosViolacao.add(chave);
      violacoes.push({
        regra: "licenca_fora_da_lista",
        fonte: "THIRD-PARTY-NOTICES.md",
        linha: e.linha,
        crate: e.nome,
        versao: e.versao,
        licenca: e.licenca,
        detalhe: `Situação não aprovada em THIRD-PARTY-NOTICES.md: ${e.situacao}`,
      });
    }
  }

  // Analisa blocos [[package]] do Cargo.lock (cobre fixtures com license="..." ou license="" em Cargo.lock simulado)
  const nomesMembrosWorkspace = lerNomesPacotesWorkspace(raiz);
  for (const p of pacotesLock) {
    const chave = `${p.name}@${p.version}`;
    if (p.license !== null && !jaReportadosViolacao.has(chave)) {
      julgarLicenca({ licenca: p.license, fonte: "Cargo.lock", crate: p.name, versao: p.version, chave });
    }

    // Em modo estático (sem avisos-de-terceiros.mjs), exige que dependências externas do Cargo.lock
    // tenham aviso em THIRD-PARTY-NOTICES.md (salvo se já falhou na checagem de licença)
    const ehExterno = p.source !== null || (!nomesMembrosWorkspace.has(p.name) && nomesMembrosWorkspace.size > 0);
    if (!delegacaoAvisos.executado && ehExterno && !mapaNotices.has(chave) && !jaReportadosViolacao.has(chave)) {
      violacoes.push({
        regra: "notices_inconsistente",
        fonte: "Cargo.lock",
        crate: p.name,
        versao: p.version,
        detalhe: `Dependência externa ${p.name} ${p.version} presente no Cargo.lock mas ausente em THIRD-PARTY-NOTICES.md`,
      });
    }
  }

  // Confere também se algum Cargo.toml local declara licença inválida, copyleft ou fora da allowlist
  for (const tomlPath of coletarCargoTomlsLocais(raiz)) {
    const txt = readFileSync(tomlPath, "utf8");
    const m = /^\s*license\s*=\s*"([^"]*)"/m.exec(txt);
    if (m) {
      julgarLicenca({ licenca: m[1], fonte: normalizarRel(raiz, tomlPath) });
    }
  }

  // (C) Fontes OFL-1.1
  const fontes = verificarFontesOfl(raiz, noticesTexto, provenanceTexto);
  for (const v of fontes.violacoes) violacoes.push(v);

  // (D) cargo-deny opcional (nunca é dependência obrigatória)
  let cargoDeny = { disponivel: false, executado: false, ok: null, nota: "cargo-deny não encontrado no PATH (opcional)" };
  if (comandoDisponivel("cargo-deny", env)) {
    const denyToml = join(raiz, "deny.toml");
    if (existsSync(denyToml) && existsSync(cargoTomlPath)) {
      const res = spawnSync("cargo-deny", ["check", "licenses"], { cwd: raiz, env, encoding: "utf8", timeout: 60_000 });
      cargoDeny = {
        disponivel: true,
        executado: true,
        ok: res.status === 0,
        nota: res.status === 0 ? "cargo-deny check licenses OK" : (res.stderr || res.stdout).trim().slice(0, 300),
      };
    } else {
      cargoDeny = {
        disponivel: true,
        executado: false,
        ok: null,
        nota: "cargo-deny disponível, mas sem deny.toml no root (opcional)",
      };
    }
  }

  return {
    ok: violacoes.length === 0,
    delegacao_avisos_de_terceiros: delegacaoAvisos,
    pacotes_cargo_lock: pacotesLock.length,
    entradas_third_party_notices: entradasNotices.length,
    copyleft_obrigatorio: violacoes.filter((v) => v.regra === "licenca_copyleft" || v.copyleft_detectado).length,
    alertas_mpl: alertasMpl,
    fontes_ofl: { presente: fontes.presente, total: fontes.total, problemas: fontes.violacoes.length },
    cargo_deny: cargoDeny,
    violacoes,
  };
}

function coletarCargoTomlsLocais(raiz) {
  const saida = [];
  const tomlRaiz = join(raiz, "Cargo.toml");
  if (existsSync(tomlRaiz)) saida.push(tomlRaiz);
  const dirCrates = join(raiz, "crates");
  if (existsSync(dirCrates)) {
    for (const ent of readdirSync(dirCrates, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (!ent.isDirectory()) continue;
      const p = join(dirCrates, ent.name, "Cargo.toml");
      if (existsSync(p)) saida.push(p);
    }
  }
  return saida;
}

function extrairSecaoToml(texto, nomeSecao) {
  const linhas = texto.split(/\r?\n/);
  const coletadas = [];
  let ativa = false;
  for (const linha of linhas) {
    const t = linha.trim();
    if (t.startsWith("[[")) {
      if (ativa) break;
      continue;
    }
    if (t.startsWith("[")) {
      if (t === `[${nomeSecao}]`) {
        ativa = true;
        continue;
      }
      if (ativa) break;
      continue;
    }
    if (ativa) coletadas.push(linha);
  }
  return coletadas.join("\n");
}

function lerNomesPacotesWorkspace(raiz) {
  const nomes = new Set();
  for (const p of coletarCargoTomlsLocais(raiz)) {
    const txt = readFileSync(p, "utf8");
    const secaoPkg = extrairSecaoToml(txt, "package");
    if (secaoPkg) {
      const m = /^\s*name\s*=\s*"([^"]+)"/m.exec(secaoPkg);
      if (m) nomes.add(m[1]);
    }
  }
  return nomes;
}

// =====================================================================
// 3. Segurança & Higiene Estática em Rust de produção + CSP
// =====================================================================

function coletarArquivosRustProducao(raiz) {
  const arquivos = [];
  const dirSrc = join(raiz, "src");
  if (existsSync(dirSrc)) {
    arquivos.push(...listarArquivos(dirSrc, { filtro: (p) => p.endsWith(".rs") }));
  }
  const dirCrates = join(raiz, "crates");
  if (existsSync(dirCrates)) {
    for (const ent of readdirSync(dirCrates, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (!ent.isDirectory()) continue;
      const crateSrc = join(dirCrates, ent.name, "src");
      if (existsSync(crateSrc)) {
        arquivos.push(...listarArquivos(crateSrc, { filtro: (p) => p.endsWith(".rs") }));
      }
    }
  }
  return arquivos.sort();
}

export function verificarRustECsp(raiz, { usarBaseline = true } = {}) {
  const arquivosRs = coletarArquivosRustProducao(raiz);
  const violacoes = [];
  const avisosBaseline = [];
  const reducoesBaseline = [];
  const totaisPorRegra = Object.fromEntries(REGRAS_RUST_PRODUCAO.map((r) => [r.id, 0]));
  let blocosTesteIgnorados = 0;

  // Checagem de CSP em crates/servico/ (e web/ se existir meta CSP), cobrindo format! com {nonce}, concat! multilinha e default-src
  const violacoesCsp = [];
  const reCspStyleUnsafe = /\bstyle-src\b[^;]{0,240}'unsafe-inline'/gi;
  const reCspScriptUnsafe = /\bscript-src\b[^;]{0,240}'(?:unsafe-inline|unsafe-eval)'/gi;
  const reCspDefaultUnsafe = /\bdefault-src\b[^;]{0,240}'(?:unsafe-inline|unsafe-eval)'/gi;
  let arquivosCspVerificados = 0;

  // PS-C3 / L2: exceção cirúrgica travada na string exata de CSP_PREVIA (qualquer diretiva extra
  // ou valor alterado como `img-src https:` falha fechado com exit 1).
  const CSP_PREVIA_EXATA =
    "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";

  function ehExcecaoCspPrevia(rel, id, linhaTexto) {
    if (rel !== "crates/servico/src/seguranca.rs" || id !== "csp_style_unsafe_inline") {
      return false;
    }
    const mDecl = /^\s*(?:pub\s+)?const\s+CSP_PREVIA\s*:\s*&str\s*=\s*"([^"]+)"\s*;\s*$/.exec(linhaTexto);
    if (!mDecl) return false;
    return mDecl[1] === CSP_PREVIA_EXATA;
  }

  function checarCspTexto(textoSemComentarios, linhasBrutas, rel) {
    const linhasSemCom = textoSemComentarios.split("\n");
    for (const [id, re] of [
      ["csp_style_unsafe_inline", reCspStyleUnsafe],
      ["csp_script_unsafe", reCspScriptUnsafe],
      ["csp_default_unsafe", reCspDefaultUnsafe],
    ]) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(textoSemComentarios)) !== null) {
        const linha = textoSemComentarios.slice(0, m.index).split("\n").length;
        const linhaLimpa = linhasSemCom[linha - 1] ?? "";
        const linhaBruta = linhasBrutas[linha - 1] ?? m[0];
        if (ehExcecaoCspPrevia(rel, id, linhaLimpa) && ehExcecaoCspPrevia(rel, id, linhaBruta)) {
          continue;
        }
        violacoesCsp.push({
          regra: id,
          arquivo: rel,
          linha,
          trecho: linhaBruta.trim().slice(0, 180),
        });
      }
    }
  }

  for (const cheio of arquivosRs) {
    const rel = normalizarRel(raiz, cheio);
    const bruto = readFileSync(cheio, "utf8");
    const linhasBrutas = bruto.split("\n");
    const { codigo, comStrings, blocosTesteRemovidos } = removerTestesRust(bruto);
    blocosTesteIgnorados += blocosTesteRemovidos;

    const linhasCodigo = codigo.split("\n");
    const hitsArquivoPorRegra = new Map();

    for (let li = 0; li < linhasCodigo.length; li++) {
      const linha = linhasCodigo[li];
      for (const regra of REGRAS_RUST_PRODUCAO) {
        regra.re.lastIndex = 0;
        let m;
        while ((m = regra.re.exec(linha)) !== null) {
          totaisPorRegra[regra.id]++;
          if (!hitsArquivoPorRegra.has(regra.id)) hitsArquivoPorRegra.set(regra.id, []);
          hitsArquivoPorRegra.get(regra.id).push({
            linha: li + 1,
            encontrado: m[0],
            trecho: linhasBrutas[li].trim().slice(0, 180),
          });
        }
      }
    }

    const baseArq = usarBaseline && Object.prototype.hasOwnProperty.call(BASELINE_RUST_8AC1380, rel)
      ? BASELINE_RUST_8AC1380[rel]
      : null;

    for (const regra of REGRAS_RUST_PRODUCAO) {
      const lista = hitsArquivoPorRegra.get(regra.id) ?? [];
      const atual = lista.length;
      const limite = baseArq && typeof baseArq[regra.id] === "number" ? baseArq[regra.id] : 0;

      if (atual > limite) {
        violacoes.push({
          regra: regra.id,
          descricao: regra.descricao,
          arquivo: rel,
          atual,
          limite_baseline: limite,
          excesso: atual - limite,
          ocorrencias: lista,
        });
      } else if (atual > 0 && atual === limite) {
        avisosBaseline.push({
          regra: regra.id,
          arquivo: rel,
          atual,
          limite_baseline: limite,
          nota: baseArq.nota,
        });
      } else if (limite > 0 && atual < limite) {
        reducoesBaseline.push({
          regra: regra.id,
          arquivo: rel,
          atual,
          limite_baseline: limite,
          nota: `Reduziu de ${limite} para ${atual} (apertar BASELINE_RUST_8AC1380)`,
        });
      }
    }

    // CSP em crates/servico/src/**/*.rs (usando `comStrings` — sem comentários nem #[cfg(test)], mas preservando literais!)
    if (rel.startsWith("crates/servico/src/")) {
      arquivosCspVerificados++;
      checarCspTexto(comStrings, linhasBrutas, rel);
    }
  }

  // Também checa HTML em crates/servico/web/ e web/ contra <meta Content-Security-Policy> com unsafe-inline
  for (const dirWeb of [join(raiz, "crates", "servico", "web"), join(raiz, "web")]) {
    if (!existsSync(dirWeb)) continue;
    for (const html of listarArquivos(dirWeb, { filtro: (p) => p.endsWith(".html") })) {
      arquivosCspVerificados++;
      const rel = normalizarRel(raiz, html);
      const bruto = readFileSync(html, "utf8");
      const limpo = removerComentariosMantendoStrings(bruto, ".html");
      checarCspTexto(limpo, bruto.split("\n"), rel);
    }
  }

  const totalLegadoBaseline = avisosBaseline.reduce((a, b) => a + b.atual, 0);

  return {
    ok: violacoes.length === 0 && violacoesCsp.length === 0,
    arquivos_rs_verificados: arquivosRs.length,
    blocos_cfg_test_ignorados: blocosTesteIgnorados,
    baseline_ativo: usarBaseline,
    baseline_ref: BASELINE_RUST_REF,
    totais_por_regra: totaisPorRegra,
    legado_em_baseline: totalLegadoBaseline,
    avisos_baseline: avisosBaseline,
    reducoes_baseline: reducoesBaseline,
    violacoes,
    csp: {
      ok: violacoesCsp.length === 0,
      arquivos_verificados: arquivosCspVerificados,
      violacoes: violacoesCsp,
    },
  };
}

// =====================================================================
// 4. Integridade de PROVENANCE.md
// =====================================================================

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extrairMembrosWorkspace(cargoTomlTexto) {
  const bloco = extrairSecaoToml(cargoTomlTexto, "workspace");
  if (!bloco) return [];
  const blocoLimpo = bloco.replace(/#[^\n]*/g, "");
  const m = /\bmembers\s*=\s*\[([\s\S]*?)\]/.exec(blocoLimpo);
  if (!m) return [];
  return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1].trim()).filter(Boolean);
}

function extrairNomePacoteRaiz(cargoTomlTexto) {
  const bloco = extrairSecaoToml(cargoTomlTexto, "package");
  if (!bloco) return null;
  return /^\s*name\s*=\s*"([^"]+)"/m.exec(bloco)?.[1] ?? null;
}

export function verificarProveniencia(raiz) {
  const provPath = join(raiz, "PROVENANCE.md");
  const cargoPath = join(raiz, "Cargo.toml");
  const violacoes = [];

  if (!existsSync(provPath)) {
    return {
      ok: false,
      existe: false,
      bytes: 0,
      membros_workspace: 0,
      scripts_produto: 0,
      violacoes: [{ regra: "provenance_ausente", detalhe: "PROVENANCE.md não encontrado na raiz" }],
    };
  }

  const provTexto = readFileSync(provPath, "utf8");
  const bytes = Buffer.byteLength(provTexto, "utf8");
  if (!provTexto.trim()) {
    return {
      ok: false,
      existe: true,
      bytes,
      membros_workspace: 0,
      scripts_produto: 0,
      violacoes: [{ regra: "provenance_vazio", detalhe: "PROVENANCE.md está vazio" }],
    };
  }

  let membros = [];
  if (existsSync(cargoPath)) {
    const cargoTexto = readFileSync(cargoPath, "utf8");
    membros = extrairMembrosWorkspace(cargoTexto);
    const nomeRaiz = extrairNomePacoteRaiz(cargoTexto);

    for (const mem of membros) {
      if (mem === ".") {
        const coberto =
          provTexto.includes("src/main.rs") ||
          provTexto.includes("src/lib.rs") ||
          provTexto.includes("`src/") ||
          (nomeRaiz !== null && new RegExp(`\\b${escapeRegex(nomeRaiz)}\\b`).test(provTexto));
        if (!coberto) {
          violacoes.push({
            regra: "provenance_membro_nao_coberto",
            membro: ".",
            detalhe: `Pacote raiz${nomeRaiz ? ` (${nomeRaiz})` : ""} listado em [workspace].members não está documentado em PROVENANCE.md`,
          });
        }
        continue;
      }
      const reMembro = new RegExp(`(?<![A-Za-z0-9_/-])${escapeRegex(mem)}(?![A-Za-z0-9_-])`);
      if (!reMembro.test(provTexto)) {
        violacoes.push({
          regra: "provenance_membro_nao_coberto",
          membro: mem,
          detalhe: `Crate membro "${mem}" (Cargo.toml [workspace].members) não mencionado em PROVENANCE.md`,
        });
      }
    }
  }

  // Scripts de produto em scripts/ (exclui testes *.test.* / *.spec.* e ocultos)
  const dirScripts = join(raiz, "scripts");
  const scriptsProduto = existsSync(dirScripts)
    ? listarArquivos(dirScripts, {
        filtro: (cheio, nome) =>
          !nome.startsWith(".") &&
          !/\.(test|spec)\.[a-z0-9]+$/i.test(nome) &&
          ehArquivoTexto(cheio),
      })
    : [];

  for (const sc of scriptsProduto) {
    const rel = normalizarRel(raiz, sc);
    const reScript = new RegExp(`(?<![A-Za-z0-9_/-])${escapeRegex(rel)}(?![A-Za-z0-9_.-])`);
    if (!reScript.test(provTexto)) {
      violacoes.push({
        regra: "provenance_script_nao_coberto",
        script: rel,
        detalhe: `Script de produto "${rel}" não mencionado em PROVENANCE.md`,
      });
    }
  }

  return {
    ok: violacoes.length === 0,
    existe: true,
    bytes,
    membros_workspace: membros.length,
    scripts_produto: scriptsProduto.length,
    violacoes,
  };
}

// =====================================================================
// 5. Detector opcional de 6-grams (--comparar-6grams <dir-ref>)
// =====================================================================

const RE_LINHA_BOILERPLATE =
  /^\s*(?:(?:pub(?:\s*\([^)]*\))?\s+)?use\s+|extern\s+crate\s+|import\s+|from\s+\S+\s+import\s+|export\s+(?:\*|\{)|#!\/|set\s+-[euox]|SPDX-License-Identifier)/;

/**
 * Normaliza código-fonte em sequência de tokens `{ val, linha }` para janelas de 6 tokens,
 * removendo comentários, cabeçalhos SPDX e linhas puras de import.
 */
export function tokenizarPara6Grams(bruto, ext) {
  const semCom = removerComentariosMantendoStrings(bruto, ext);
  const linhas = semCom.split("\n");
  const tokens = [];
  const tokenRe = /[A-Za-z_À-ÿ][A-Za-z0-9_À-ÿ]*|0x[0-9a-fA-F_]+|[0-9][0-9_]*(?:\.[0-9_]+)?|=>|->|::|==|!=|<=|>=|&&|\|\||\+=|-=|\*=|\/=/g;

  for (let i = 0; i < linhas.length; i++) {
    const linha = linhas[i];
    if (!linha.trim()) continue;
    if (RE_LINHA_BOILERPLATE.test(linha)) continue;
    tokenRe.lastIndex = 0;
    let m;
    while ((m = tokenRe.exec(linha)) !== null) {
      tokens.push({ val: m[0].toLowerCase(), linha: i + 1 });
    }
  }
  return tokens;
}

function coletarArquivos6GramsAlvo(raiz) {
  const candidatos = [];
  for (const pasta of ["src", "web", "scripts"]) {
    const p = join(raiz, pasta);
    if (!existsSync(p)) continue;
    candidatos.push(
      ...listarArquivos(p, {
        filtro: (cheio) => EXTENSOES_CODIGO_6GRAMS.has(extname(cheio).toLowerCase()) && ehArquivoTexto(cheio),
      }),
    );
  }
  const dirCrates = join(raiz, "crates");
  if (existsSync(dirCrates)) {
    candidatos.push(
      ...listarArquivos(dirCrates, {
        excluirNomePasta: (nome, cheio) => {
          if (nome !== "tests") return false;
          return normalizarRel(dirCrates, cheio).split("/").length === 2;
        },
        filtro: (cheio) => EXTENSOES_CODIGO_6GRAMS.has(extname(cheio).toLowerCase()) && ehArquivoTexto(cheio),
      }),
    );
  }
  const filtrados = candidatos.filter((c) => !Object.prototype.hasOwnProperty.call(ALLOWLIST_HIGIENE, normalizarRel(raiz, c)));
  if (filtrados.length > 0) return [...new Set(filtrados)].sort();

  // Fallback para fixtures minimalistas que colocam arquivos direto na raiz
  return listarArquivos(raiz, {
    filtro: (cheio) => EXTENSOES_CODIGO_6GRAMS.has(extname(cheio).toLowerCase()) && ehArquivoTexto(cheio),
  }).sort();
}

export const MAX_6GRAMS_INDICE_PADRAO = 500_000;
const MAX_ORIGENS_POR_6GRAM = 5;

export function comparar6Grams(raiz, dirRef, limiar = 6, opcoes = {}) {
  const maxIndice = opcoes.maxIndice ?? MAX_6GRAMS_INDICE_PADRAO;
  const maxEntradas = maxIndice * MAX_ORIGENS_POR_6GRAM;
  const refResolvido = resolve(dirRef);

  let st;
  try {
    st = lstatSync(refResolvido);
  } catch {
    return {
      ativo: true,
      ok: false,
      dir_ref: dirRef,
      limiar,
      limite_indice: maxIndice,
      truncado: false,
      arquivos_ref: 0,
      arquivos_alvo: 0,
      violacoes: [{ regra: "seis_grams_dir_invalido", detalhe: `Diretório de referência não encontrado: ${dirRef}` }],
    };
  }
  if (st.isSymbolicLink()) {
    return {
      ativo: true,
      ok: false,
      dir_ref: dirRef,
      limiar,
      limite_indice: maxIndice,
      truncado: false,
      arquivos_ref: 0,
      arquivos_alvo: 0,
      violacoes: [{ regra: "seis_grams_symlink_recusado", detalhe: `Diretório de referência não pode ser link simbólico: ${dirRef}` }],
    };
  }
  if (!st.isDirectory()) {
    return {
      ativo: true,
      ok: false,
      dir_ref: dirRef,
      limiar,
      limite_indice: maxIndice,
      truncado: false,
      arquivos_ref: 0,
      arquivos_alvo: 0,
      violacoes: [{ regra: "seis_grams_dir_invalido", detalhe: `Caminho de referência não é um diretório: ${dirRef}` }],
    };
  }

  const arquivosRef = listarArquivos(refResolvido, {
    filtro: (cheio) => EXTENSOES_CODIGO_6GRAMS.has(extname(cheio).toLowerCase()) && ehArquivoTexto(cheio),
  }).sort();

  // Índice de 6-grams com teto global explícito de chaves/entradas (fail-closed contra OOM)
  const indice = new Map();
  let total6GramsRef = 0;
  let totalEntradasIndice = 0;

  for (const arqRef of arquivosRef) {
    const relRef = normalizarRel(refResolvido, arqRef);
    const bruto = readFileSync(arqRef, "utf8");
    const toks = tokenizarPara6Grams(bruto, extname(arqRef));
    for (let i = 0; i + 6 <= toks.length; i++) {
      const chave = `${toks[i].val}\x00${toks[i + 1].val}\x00${toks[i + 2].val}\x00${toks[i + 3].val}\x00${toks[i + 4].val}\x00${toks[i + 5].val}`;
      let lista = indice.get(chave);
      if (!lista) {
        if (total6GramsRef >= maxIndice || totalEntradasIndice >= maxEntradas) {
          return {
            ativo: true,
            ok: false,
            dir_ref: dirRef,
            limiar,
            limite_indice: maxIndice,
            truncado: true,
            arquivos_ref: arquivosRef.length,
            seis_grams_ref_unicos: total6GramsRef,
            arquivos_alvo: 0,
            violacoes: [
              {
                regra: "seis_grams_limite_indice",
                detalhe: `Índice de 6-grams excedeu o teto de ${maxIndice} chaves únicas ao indexar ${relRef} (abortado em modo fail-closed contra OOM; reduza o escopo ou ajuste --max-indice-6grams)`,
              },
            ],
          };
        }
        lista = [];
        indice.set(chave, lista);
        total6GramsRef++;
      }
      if (lista.length < MAX_ORIGENS_POR_6GRAM) {
        if (totalEntradasIndice >= maxEntradas) {
          return {
            ativo: true,
            ok: false,
            dir_ref: dirRef,
            limiar,
            limite_indice: maxIndice,
            truncado: true,
            arquivos_ref: arquivosRef.length,
            seis_grams_ref_unicos: total6GramsRef,
            arquivos_alvo: 0,
            violacoes: [
              {
                regra: "seis_grams_limite_indice",
                detalhe: `Índice de 6-grams excedeu o teto de ${maxEntradas} entradas ao indexar ${relRef} (abortado em modo fail-closed contra OOM)`,
              },
            ],
          };
        }
        lista.push({ arquivo: relRef, linha: toks[i].linha });
        totalEntradasIndice++;
      }
    }
  }

  const arquivosAlvo = coletarArquivos6GramsAlvo(raiz);
  const violacoes = [];

  for (const arqAlvo of arquivosAlvo) {
    const relAlvo = normalizarRel(raiz, arqAlvo);
    const bruto = readFileSync(arqAlvo, "utf8");
    const linhasBrutas = bruto.split("\n");
    const toks = tokenizarPara6Grams(bruto, extname(arqAlvo));
    if (toks.length < 6) continue;

    // Agrupa hits por arquivo de referência
    const porRef = new Map();
    for (let i = 0; i + 6 <= toks.length; i++) {
      const chave = `${toks[i].val}\x00${toks[i + 1].val}\x00${toks[i + 2].val}\x00${toks[i + 3].val}\x00${toks[i + 4].val}\x00${toks[i + 5].val}`;
      const hitsRef = indice.get(chave);
      if (!hitsRef) continue;
      const vistosNoPasso = new Set();
      for (const h of hitsRef) {
        if (vistosNoPasso.has(h.arquivo)) continue;
        vistosNoPasso.add(h.arquivo);
        let arr = porRef.get(h.arquivo);
        if (!arr) {
          arr = [];
          porRef.set(h.arquivo, arr);
        }
        arr.push({ idxTok: i, linhaInicio: toks[i].linha, linhaFim: toks[i + 5].linha, linhaRef: h.linha });
      }
    }

    for (const [relRef, lista] of porRef.entries()) {
      if (lista.length < limiar) continue;

      // Funde janelas sobrepostas/contíguas para destacar o maior trecho coincidente
      const trechos = [];
      let atual = null;
      for (const item of lista) {
        if (!atual || item.idxTok > atual.ultimoIdx + 6) {
          if (atual) trechos.push(atual);
          atual = {
            ultimoIdx: item.idxTok,
            linhaInicio: item.linhaInicio,
            linhaFim: item.linhaFim,
            linhaRef: item.linhaRef,
            qtd: 1,
          };
        } else {
          atual.ultimoIdx = item.idxTok;
          atual.linhaFim = Math.max(atual.linhaFim, item.linhaFim);
          atual.qtd++;
        }
      }
      if (atual) trechos.push(atual);
      trechos.sort((a, b) => b.qtd - a.qtd);
      const principal = trechos[0];
      const trechoTexto = linhasBrutas
        .slice(principal.linhaInicio - 1, Math.min(principal.linhaFim, principal.linhaInicio + 5))
        .map((l) => l.trim())
        .filter(Boolean)
        .join(" ")
        .slice(0, 240);

      violacoes.push({
        regra: "seis_grams_similaridade",
        arquivo: relAlvo,
        linha: principal.linhaInicio,
        linha_fim: principal.linhaFim,
        arquivo_ref: relRef,
        linha_ref: principal.linhaRef,
        seis_grams_casados: lista.length,
        limiar,
        trecho: trechoTexto,
      });
    }
  }

  return {
    ativo: true,
    ok: violacoes.length === 0,
    dir_ref: dirRef,
    limiar,
    limite_indice: maxIndice,
    truncado: false,
    arquivos_ref: arquivosRef.length,
    seis_grams_ref_unicos: total6GramsRef,
    arquivos_alvo: arquivosAlvo.length,
    violacoes,
  };
}

// =====================================================================
// Orquestrador principal + CLI
// =====================================================================

export function executarGate(opcoes = {}) {
  const raiz = resolve(opcoes.root ?? RAIZ_PADRAO);
  if (!existsSync(raiz) || !statSync(raiz).isDirectory()) {
    throw new Error(`Diretório --root não encontrado: ${raiz}`);
  }
  const usarBaseline = opcoes.semBaseline ? false : true;
  const limiar6Grams = opcoes.limiar6Grams ?? 6;
  const maxIndice6Grams = opcoes.maxIndice6Grams ?? MAX_6GRAMS_INDICE_PADRAO;
  const dirRef6Grams = opcoes.comparar6Grams ?? null;

  const higiene = verificarHigiene(raiz);
  const licencas = verificarLicencas(raiz);
  const rust = verificarRustECsp(raiz, { usarBaseline });
  const proveniencia = verificarProveniencia(raiz);
  const seisGrams = dirRef6Grams
    ? comparar6Grams(raiz, dirRef6Grams, limiar6Grams, { maxIndice: maxIndice6Grams })
    : {
        ativo: false,
        ok: true,
        nota: "desligado por padrão (ative com --comparar-6grams <dir-ref>)",
        violacoes: [],
      };

  const ok = higiene.ok && licencas.ok && rust.ok && proveniencia.ok && seisGrams.ok;

  return {
    ok,
    gate: "P10/P14",
    root: raiz,
    timestamp: new Date().toISOString(),
    secoes: {
      higiene_p10_p14: higiene,
      licencas,
      rust_e_csp: rust,
      proveniencia,
      seis_grams: seisGrams,
    },
  };
}

function parseArgs(argv) {
  const opts = {
    root: RAIZ_PADRAO,
    json: false,
    comparar6Grams: null,
    limiar6Grams: 6,
    maxIndice6Grams: MAX_6GRAMS_INDICE_PADRAO,
    semBaseline: false,
    ajuda: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") opts.json = true;
    else if (a === "--sem-baseline") opts.semBaseline = true;
    else if (a === "--help" || a === "-h") opts.ajuda = true;
    else if (a === "--root") {
      if (i + 1 >= argv.length) throw new Error("--root exige um diretório");
      opts.root = resolve(argv[++i]);
    } else if (a.startsWith("--root=")) {
      opts.root = resolve(a.slice("--root=".length));
    } else if (a === "--comparar-6grams") {
      if (i + 1 >= argv.length) throw new Error("--comparar-6grams exige um diretório de referência");
      opts.comparar6Grams = argv[++i];
    } else if (a.startsWith("--comparar-6grams=")) {
      opts.comparar6Grams = a.slice("--comparar-6grams=".length);
    } else if (a === "--limiar-6grams") {
      if (i + 1 >= argv.length) throw new Error("--limiar-6grams exige um número inteiro positivo");
      const n = Number.parseInt(argv[++i], 10);
      if (!Number.isInteger(n) || n < 1) throw new Error(`--limiar-6grams inválido: ${argv[i]}`);
      opts.limiar6Grams = n;
    } else if (a.startsWith("--limiar-6grams=")) {
      const val = a.slice("--limiar-6grams=".length);
      const n = Number.parseInt(val, 10);
      if (!Number.isInteger(n) || n < 1) throw new Error(`--limiar-6grams inválido: ${val}`);
      opts.limiar6Grams = n;
    } else if (a === "--max-indice-6grams") {
      if (i + 1 >= argv.length) throw new Error("--max-indice-6grams exige um número inteiro positivo");
      const n = Number.parseInt(argv[++i], 10);
      if (!Number.isInteger(n) || n < 1) throw new Error(`--max-indice-6grams inválido: ${argv[i]}`);
      opts.maxIndice6Grams = n;
    } else if (a.startsWith("--max-indice-6grams=")) {
      const val = a.slice("--max-indice-6grams=".length);
      const n = Number.parseInt(val, 10);
      if (!Number.isInteger(n) || n < 1) throw new Error(`--max-indice-6grams inválido: ${val}`);
      opts.maxIndice6Grams = n;
    } else {
      throw new Error(`Argumento desconhecido: ${a}`);
    }
  }
  return opts;
}

function imprimirRelatorioTexto(rel) {
  const { higiene_p10_p14: hig, licencas: lic, rust_e_csp: rust, proveniencia: prov, seis_grams: sg } = rel.secoes;
  const s = (ok) => (ok ? "PASSOU" : "FALHOU");

  console.log(`Gate P10/P14 (${rel.root}) -> ${s(rel.ok)}`);
  console.log(`  1. Higiene #805/P14: ${s(hig.ok)} (${hig.arquivos_verificados} arquivos, ${hig.violacoes.length} violações, ${hig.allowlist_aplicada.length} na allowlist, ${hig.excecao_p14_compat.length} na exceção P14 de compatibilidade #5654)`);
  for (const v of hig.violacoes) {
    console.log(`     - [${v.grupo}/${v.regra}] ${v.arquivo}:${v.linha} (${v.encontrado}) -> ${v.trecho}`);
  }

  console.log(
    `  2. Licenças: ${s(lic.ok)} (Cargo.lock=${lic.pacotes_cargo_lock}, notices=${lic.entradas_third_party_notices}, copyleft=${lic.copyleft_obrigatorio}, alertas_mpl=${lic.alertas_mpl.length}, fontes_ofl=${lic.fontes_ofl.total})`,
  );
  if (lic.delegacao_avisos_de_terceiros.resumo) {
    console.log(`     avisos-de-terceiros: ${lic.delegacao_avisos_de_terceiros.resumo}`);
  }
  for (const a of lic.alertas_mpl) {
    console.log(`     ! ALERTA MPL-2.0: ${a.crate ?? a.fonte} (${a.licenca})`);
  }
  for (const v of lic.violacoes) {
    console.log(`     - [${v.regra}] ${v.detalhe}`);
  }

  console.log(
    `  3. Rust estático + CSP: ${s(rust.ok)} (${rust.arquivos_rs_verificados} .rs, ${rust.blocos_cfg_test_ignorados} blocos #[cfg(test)] ignorados, ${rust.violacoes.length} regressões, ${rust.legado_em_baseline} sob baseline ${rust.baseline_ref}, CSP=${s(rust.csp.ok)})`,
  );
  for (const v of rust.violacoes) {
    const linhas = v.ocorrencias.map((o) => `L${o.linha}`).join(",");
    console.log(`     - [${v.regra}] ${v.arquivo}: ${v.atual} > baseline ${v.limite_baseline} (${linhas})`);
  }
  for (const v of rust.csp.violacoes) {
    console.log(`     - [${v.regra}] ${v.arquivo}:${v.linha} -> ${v.trecho}`);
  }
  if (rust.reducoes_baseline.length > 0) {
    console.log(`     * Reduções abaixo do baseline (${rust.reducoes_baseline.length}) — pode apertar BASELINE_RUST_8AC1380:`);
    for (const r of rust.reducoes_baseline) {
      console.log(`       - ${r.arquivo} [${r.regra}]: ${r.limite_baseline} -> ${r.atual}`);
    }
  }

  console.log(`  4. PROVENANCE.md: ${s(prov.ok)} (${prov.membros_workspace} membros workspace, ${prov.scripts_produto} scripts, ${prov.violacoes.length} violações)`);
  for (const v of prov.violacoes) {
    console.log(`     - [${v.regra}] ${v.detalhe}`);
  }

  if (sg.ativo) {
    console.log(`  5. 6-grams: ${s(sg.ok)} (${sg.arquivos_alvo} alvo vs ${sg.arquivos_ref} ref, limiar=${sg.limiar}, ${sg.violacoes.length} violações)`);
    for (const v of sg.violacoes) {
      if (v.detalhe) {
        console.log(`     - [${v.regra}] ${v.detalhe}`);
      } else {
        console.log(`     - ${v.arquivo}:${v.linha}-${v.linha_fim} ~= ${v.arquivo_ref}:${v.linha_ref} (${v.seis_grams_casados} 6-grams) -> ${v.trecho}`);
      }
    }
  } else {
    console.log(`  5. 6-grams: INATIVO (${sg.nota})`);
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
        "Uso: node scripts/gate-p10.mjs [opções]",
        "  --root <dir>                  Raiz do repositório a auditar (padrão: raiz deste repo)",
        "  --json                        Imprime relatório estruturado em JSON",
        "  --comparar-6grams <dir-ref>   Ativa comparação opcional de 6-grams contra <dir-ref>",
        "  --limiar-6grams <n>           Mínimo de 6-grams casados por par de arquivos (padrão: 6)",
        `  --max-indice-6grams <n>       Teto de chaves únicas no índice de 6-grams (padrão: ${MAX_6GRAMS_INDICE_PADRAO})`,
        "  --sem-baseline                Falha também nas ocorrências legadas do baseline 8ac1380",
      ].join("\n"),
    );
    process.exit(0);
  }

  let relatorio;
  try {
    relatorio = executarGate(opts);
  } catch (err) {
    console.error(`Erro: ${err.message}`);
    process.exit(1);
  }
  if (opts.json) {
    process.stdout.write(JSON.stringify(relatorio, null, 2) + "\n");
  } else {
    imprimirRelatorioTexto(relatorio);
  }
  process.exit(relatorio.ok ? 0 : 1);
}
