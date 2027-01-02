// Motor léxico e leitor de código unificado (lazy, 0 B na Faixa 1).
// CSP C-8 / Trusted Types: zero HTML cru, zero element.style, zero regex catastrófica (scanner O(N)).
// M-73: todo texto passa por `revelarEm`, preservando caracteres ocultos/bidi e contagem exata.

import { h, botao } from '../dom.js';
import { revelarEm } from '../revelar.js';

export const MAX_LINHAS_REALCE = 4000;
export const MAX_CHARS_LINHA = 2000;
export const MAX_BYTES_REALCE = 320 * 1024;
export const LIMIAR_VIRTUAL_LINHAS = 600;
export const JANELA_VIRTUAL_LINHAS = 200;

/** Calcula faixa [ini, fim) 0-based para renderização em janela de arquivos grandes (sem style inline). */
export function calcularJanelaVirtual(inicioDesejado, totalLinhas, janela = JANELA_VIRTUAL_LINHAS) {
  const tot = Math.max(0, Number(totalLinhas) || 0);
  const tam = Math.max(20, Number(janela) || JANELA_VIRTUAL_LINHAS);
  if (tot <= LIMIAR_VIRTUAL_LINHAS) return { virtual: false, ini: 0, fim: tot, total: tot };
  const maxIni = Math.max(0, tot - tam);
  const ini = Math.max(0, Math.min(maxIni, Math.floor(Number(inicioDesejado) || 0)));
  return { virtual: true, ini, fim: Math.min(tot, ini + tam), total: tot };
}

/** Carrega css/lazy/codigo.css sob demanda (uma vez por documento). */
export function garantirCssCodigo() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-codigo')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-codigo';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/codigo.css', import.meta.url).href;
  document.head.append(link);
}

// Definições compactas de linguagens: [chaves, id do motor, rótulo UI, grupo visual, tabSize]
const LINGUAS = Object.create(null);
for (const [chaves, id, rotulo, grupo, tabSize] of [
  [['html', 'htm'], 'html', 'HTML', 'markup', 2],
  [['xhtml'], 'html', 'XHTML', 'markup', 2],
  [['vue'], 'html', 'Vue', 'markup', 2],
  [['svelte'], 'html', 'Svelte', 'markup', 2],
  [['astro'], 'html', 'Astro', 'markup', 2],
  [['xml'], 'xml', 'XML', 'markup', 2],
  [['svg'], 'xml', 'SVG', 'markup', 2],
  [['xsl'], 'xml', 'XSL', 'markup', 2],
  [['rss'], 'xml', 'RSS', 'markup', 2],
  [['plist'], 'xml', 'Plist', 'markup', 2],

  [['js', 'mjs', 'cjs', 'javascript'], 'js', 'JavaScript', 'script', 2],
  [['jsx'], 'jsx', 'JSX', 'script', 2],
  [['ts', 'mts', 'cts', 'typescript'], 'ts', 'TypeScript', 'script', 2],
  [['tsx'], 'tsx', 'TSX', 'script', 2],

  [['css'], 'css', 'CSS', 'estilo', 2],
  [['scss'], 'css', 'SCSS', 'estilo', 2],
  [['sass'], 'css', 'Sass', 'estilo', 2],
  [['less'], 'css', 'Less', 'estilo', 2],

  [['rs', 'rust'], 'rust', 'Rust', 'sistema', 4],
  [['go', 'golang'], 'go', 'Go', 'sistema', 4],
  [['py', 'python'], 'python', 'Python', 'script', 4],
  [['c'], 'c', 'C', 'sistema', 4],
  [['h'], 'c', 'C/C++ Header', 'sistema', 4],
  [['cpp', 'cc', 'cxx'], 'c', 'C++', 'sistema', 4],
  [['hpp', 'hh'], 'c', 'C++ Header', 'sistema', 4],
  [['java'], 'java', 'Java', 'sistema', 4],
  [['kt', 'kotlin'], 'java', 'Kotlin', 'sistema', 4],
  [['cs', 'csharp'], 'java', 'C#', 'sistema', 4],
  [['swift'], 'java', 'Swift', 'sistema', 4],
  [['dart'], 'java', 'Dart', 'sistema', 2],
  [['scala'], 'java', 'Scala', 'sistema', 2],
  [['zig'], 'rust', 'Zig', 'sistema', 4],
  [['php'], 'php', 'PHP', 'script', 4],
  [['rb', 'ruby'], 'ruby', 'Ruby', 'script', 2],
  [['lua'], 'ruby', 'Lua', 'script', 2],
  [['ex', 'exs'], 'ruby', 'Elixir', 'script', 2],

  [['json'], 'json', 'JSON', 'dados', 2],
  [['jsonc'], 'json', 'JSONC', 'dados', 2],
  [['json5'], 'json', 'JSON5', 'dados', 2],
  [['jsonl'], 'json', 'JSONL', 'dados', 2],
  [['webmanifest'], 'json', 'Web Manifest', 'dados', 2],
  [['yaml', 'yml'], 'yaml', 'YAML', 'dados', 2],
  [['toml'], 'toml', 'TOML', 'dados', 2],
  [['ini'], 'ini', 'INI', 'dados', 2],
  [['cfg', 'conf'], 'ini', 'Config', 'dados', 2],
  [['env', 'dotenv'], 'ini', 'Env', 'dados', 2],
  [['editorconfig'], 'ini', 'EditorConfig', 'dados', 2],
  [['gitignore'], 'ini', 'Gitignore', 'dados', 2],
  [['dockerignore'], 'ini', 'Dockerignore', 'dados', 2],
  [['gitattributes'], 'ini', 'Gitattributes', 'dados', 2],
  [['npmrc'], 'ini', 'NPM Config', 'dados', 2],
  [['lock'], 'toml', 'Lockfile', 'dados', 2],

  [['sql'], 'sql', 'SQL', 'dados', 2],
  [['sqlite'], 'sql', 'SQLite', 'dados', 2],
  [['pgsql', 'postgres'], 'sql', 'PostgreSQL', 'dados', 2],
  [['mysql'], 'sql', 'MySQL', 'dados', 2],
  [['graphql', 'gql'], 'ts', 'GraphQL', 'dados', 2],
  [['prisma'], 'ts', 'Prisma', 'dados', 2],
  [['proto'], 'c', 'Protobuf', 'dados', 2],
  [['tf'], 'toml', 'Terraform', 'dados', 2],
  [['hcl'], 'toml', 'HCL', 'dados', 2],
  [['nix'], 'js', 'Nix', 'sistema', 2],

  [['sh', 'shell'], 'shell', 'Shell', 'shell', 2],
  [['bash'], 'shell', 'Bash', 'shell', 2],
  [['zsh'], 'shell', 'Zsh', 'shell', 2],
  [['fish'], 'shell', 'Fish', 'shell', 2],
  [['console'], 'shell', 'Terminal', 'shell', 2],
  [['ps1', 'powershell'], 'shell', 'PowerShell', 'shell', 2],
  [['bat', 'cmd'], 'shell', 'Batch', 'shell', 2],
  [['dockerfile'], 'dockerfile', 'Dockerfile', 'shell', 2],
  [['containerfile'], 'dockerfile', 'Containerfile', 'shell', 2],
  [['makefile', 'mk'], 'makefile', 'Makefile', 'shell', 4],
  [['justfile'], 'makefile', 'Justfile', 'shell', 2],
  [['caddyfile'], 'ini', 'Caddyfile', 'shell', 2],

  [['md', 'markdown'], 'markdown', 'Markdown', 'doc', 2],
  [['mdx'], 'markdown', 'MDX', 'doc', 2],
  [['diff'], 'diff', 'Diff', 'doc', 2],
  [['patch'], 'diff', 'Patch', 'doc', 2],
  [['log'], 'log', 'Log', 'texto', 2],
  [['csv'], 'texto', 'CSV', 'dados', 2],
  [['tsv'], 'texto', 'TSV', 'dados', 2],
  [['http'], 'ini', 'HTTP', 'dados', 2],
  [['txt', 'text', 'plaintext'], 'texto', 'Texto', 'texto', 2],
]) {
  const def = Object.freeze({ id, rotulo, grupo, tabSize });
  for (const c of chaves) LINGUAS[c] = def;
}

const NOMES_EXATOS = {
  dockerfile: LINGUAS.dockerfile,
  containerfile: LINGUAS.containerfile,
  makefile: LINGUAS.makefile,
  gnumakefile: LINGUAS.makefile,
  justfile: LINGUAS.justfile,
  caddyfile: LINGUAS.caddyfile,
  gemfile: LINGUAS.ruby,
  rakefile: LINGUAS.ruby,
  brewfile: LINGUAS.ruby,
  procfile: LINGUAS.ini,
  'cargo.lock': LINGUAS.toml,
  '.gitignore': LINGUAS.gitignore,
  '.dockerignore': LINGUAS.dockerignore,
  '.gitattributes': LINGUAS.gitattributes,
  '.editorconfig': LINGUAS.editorconfig,
  '.npmrc': LINGUAS.npmrc,
  '.eslintrc': LINGUAS.json,
  '.prettierrc': LINGUAS.json,
};

const TEXTO_PADRAO = Object.freeze({ id: 'texto', rotulo: 'Texto', grupo: 'texto', tabSize: 2 });

/** Inferência heurística rápida quando não há extensão ou tag de linguagem. */
export function inferirLinguagemPorConteudo(texto) {
  const amostra = String(texto ?? '').slice(0, 2400);
  const limpo = amostra.trimStart();
  if (!limpo) return TEXTO_PADRAO;

  // Shebang
  if (limpo.startsWith('#!')) {
    const l1 = limpo.split('\n', 1)[0].toLowerCase();
    if (/python/.test(l1)) return LINGUAS.python;
    if (/\b(node|deno|bun)\b/.test(l1)) return LINGUAS.js;
    if (/\b(bash|sh|zsh|fish|ash|dash)\b/.test(l1)) return LINGUAS.shell;
    if (/ruby/.test(l1)) return LINGUAS.ruby;
    if (/php/.test(l1)) return LINGUAS.php;
  }

  // Diff unificado
  if (/^(diff --git |@@ -\d+|---\s+\S+\n\+\+\+\s+\S+)/m.test(limpo)) return LINGUAS.diff;

  // HTML / XML / SVG
  if (/^<!doctype\s+html\b/i.test(limpo) || /^<(html|head|body|div|section|article|main|header|footer|nav|form|table|ul|ol|p|h[1-6]|script|style|template)\b[^>]*>/i.test(limpo)) {
    return LINGUAS.html;
  }
  if (/^<\?xml\b/i.test(limpo) || /^<svg\b[^>]*>/i.test(limpo)) return LINGUAS.xml;
  if (/^<[a-zA-Z][\w:-]*(?:\s+[^<>]*)?>[\s\S]*<\/[a-zA-Z][\w:-]*>/.test(limpo)) return LINGUAS.html;

  // JSON
  if ((limpo.startsWith('{') || limpo.startsWith('[')) && /"[^"\n]+"\s*:/.test(limpo)) return LINGUAS.json;

  // Dockerfile
  if (/^(FROM\s+\S+[\s\S]*?(?:RUN|COPY|WORKDIR|CMD|ENTRYPOINT)\s+)/m.test(limpo)) return LINGUAS.dockerfile;

  // SQL
  if (/^\s*(SELECT\b[\s\S]+\bFROM\b|CREATE\s+(?:OR\s+REPLACE\s+)?(?:TABLE|INDEX|VIEW)|INSERT\s+INTO\b|UPDATE\s+\w+\s+SET\b|ALTER\s+TABLE\b|DELETE\s+FROM\b)/im.test(limpo)) {
    return LINGUAS.sql;
  }

  // Rust
  if (/^\s*(pub\s+)?(async\s+)?fn\s+\w+|^\s*use\s+(std|crate|super|self)::|^\s*#\[derive\(/m.test(limpo)) return LINGUAS.rust;

  // Go
  if (/^\s*package\s+\w+[\s\S]*\bfunc\s+/m.test(limpo)) return LINGUAS.go;

  // Python
  if (/^\s*(async\s+)?def\s+\w+\s*\([^)]*\)\s*(?:->\s*[^:]+)?:\s*$|^\s*from\s+[\w.]+\s+import\s+/m.test(limpo)) return LINGUAS.python;

  // CSS
  if (/^\s*(@media|@keyframes|@font-face|:root\b|[.#][a-zA-Z_-][\w-]*\s*\{)/m.test(limpo) && /:\s*[^;\n]+;/.test(limpo)) return LINGUAS.css;

  // JS / TS / JSX
  if (/^\s*(import\s+[\s\S]*?\s+from\s+['"]|export\s+(default\s+)?(async\s+)?(function|const|let|class|interface|type)\b|const\s+\w+\s*=\s*(async\s+)?\()/m.test(limpo)) {
    if (/^\s*(interface|type)\s+[A-Z]|:\s*(string|number|boolean|unknown|Record<|Promise<)/m.test(limpo)) {
      return /<[A-Za-z][\w.-]*[\s/>]/.test(limpo) ? LINGUAS.tsx : LINGUAS.ts;
    }
    return /<[A-Za-z][\w.-]*[\s/>]/.test(limpo) ? LINGUAS.jsx : LINGUAS.js;
  }

  // TOML
  if (/^\s*\[[a-zA-Z0-9_.-]+\]\s*$/m.test(limpo) && /^\s*[a-zA-Z0-9_-]+\s*=\s*/m.test(limpo)) return LINGUAS.toml;

  // Shell
  if (/^\s*(\$\s+)?(git|npm|pnpm|yarn|node|cargo|docker|curl|sudo|systemctl|chmod|mkdir|rm|cp|mv|grep|rg|sed|awk|export|set -[euo])\s+/m.test(limpo)) return LINGUAS.shell;

  // YAML
  if (/^---\s*$/m.test(limpo) || (/^[a-zA-Z0-9_.-]+:\s+\S/m.test(limpo) && limpo.split('\n').filter((l) => /^\s*[a-zA-Z0-9_.-]+:\s*/.test(l)).length >= 2)) return LINGUAS.yaml;

  // Log estruturado
  if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|\b(ERROR|WARN|WARNING|INFO|DEBUG|TRACE|FATAL)\b/.test(limpo)) return LINGUAS.log;

  return TEXTO_PADRAO;
}

/** Detecta linguagem a partir de nome/caminho/tag de cerca e, se genérico, pelo conteúdo. */
export function detectarLinguagem(dica, texto = '') {
  const bruto = String(dica ?? '').trim();
  if (bruto) {
    const base = bruto.split(/[\\/]/).pop().toLowerCase();
    if (NOMES_EXATOS[base]) return NOMES_EXATOS[base];
    if (base.startsWith('.env')) return LINGUAS.env;
    if (base.startsWith('dockerfile.')) return LINGUAS.dockerfile;
    const limpo = base.replace(/^\.+/, '');
    if (LINGUAS[limpo] && limpo !== 'txt' && limpo !== 'text' && limpo !== 'plaintext') return LINGUAS[limpo];
    const ponto = base.lastIndexOf('.');
    if (ponto > 0 && ponto < base.length - 1) {
      const ext = base.slice(ponto + 1);
      if (LINGUAS[ext]) {
        if (ext === 'txt') {
          const inf = inferirLinguagemPorConteudo(texto);
          return inf.id === 'texto' ? LINGUAS.txt : inf;
        }
        return LINGUAS[ext];
      }
    }
    if (LINGUAS[base]) return LINGUAS[base];
  }
  return inferirLinguagemPorConteudo(texto);
}

// ---------- Conjuntos de palavras-chave ----------

const KW_JS = new Set([
  'import', 'export', 'from', 'default', 'as', 'const', 'let', 'var', 'function', 'async', 'await',
  'return', 'if', 'else', 'for', 'while', 'do', 'switch', 'case', 'break', 'continue', 'try', 'catch',
  'finally', 'throw', 'new', 'class', 'extends', 'super', 'this', 'typeof', 'instanceof', 'in', 'of',
  'delete', 'void', 'yield', 'static', 'get', 'set', 'debugger', 'with',
  'interface', 'type', 'enum', 'implements', 'readonly', 'private', 'protected', 'public', 'abstract',
  'declare', 'namespace', 'module', 'keyof', 'infer', 'satisfies', 'override', 'asserts', 'is',
]);
const CONST_JS = new Set(['true', 'false', 'null', 'undefined', 'NaN', 'Infinity']);
const TYPES_JS = new Set(['string', 'number', 'boolean', 'bigint', 'symbol', 'object', 'unknown', 'never', 'any', 'void', 'Promise', 'Array', 'Map', 'Set', 'Record', 'Partial', 'Readonly', 'Date', 'RegExp', 'Error', 'Response', 'Request', 'URL']);

const KW_RUST = new Set([
  'as', 'async', 'await', 'break', 'const', 'continue', 'crate', 'dyn', 'else', 'enum', 'extern',
  'fn', 'for', 'if', 'impl', 'in', 'let', 'loop', 'match', 'mod', 'move', 'mut', 'pub', 'ref',
  'return', 'self', 'Self', 'static', 'struct', 'super', 'trait', 'type', 'unsafe', 'use', 'where', 'while',
  'try', 'macro_rules', 'comptime', 'defer', 'errdefer', 'orelse', 'catch', 'test', 'var',
]);
const CONST_RUST = new Set(['true', 'false', 'Some', 'None', 'Ok', 'Err']);
const TYPES_RUST = new Set(['bool', 'char', 'str', 'u8', 'u16', 'u32', 'u64', 'u128', 'usize', 'i8', 'i16', 'i32', 'i64', 'i128', 'isize', 'f32', 'f64', 'String', 'Vec', 'Option', 'Result', 'Box', 'Arc', 'Rc', 'Mutex', 'HashMap', 'HashSet', 'Path', 'PathBuf', 'Duration', 'Instant']);

const KW_PY = new Set([
  'and', 'as', 'assert', 'async', 'await', 'break', 'class', 'continue', 'def', 'del', 'elif', 'else',
  'except', 'finally', 'for', 'from', 'global', 'if', 'import', 'in', 'is', 'lambda', 'match', 'case',
  'nonlocal', 'not', 'or', 'pass', 'raise', 'return', 'try', 'while', 'with', 'yield',
]);
const CONST_PY = new Set(['True', 'False', 'None', 'self', 'cls']);
const TYPES_PY = new Set(['int', 'float', 'str', 'bool', 'bytes', 'list', 'dict', 'set', 'tuple', 'object', 'Any', 'Optional', 'Union', 'Callable', 'Iterable', 'Sequence', 'Mapping']);

const KW_GO = new Set([
  'break', 'case', 'chan', 'const', 'continue', 'default', 'defer', 'else', 'fallthrough', 'for',
  'func', 'go', 'goto', 'if', 'import', 'interface', 'map', 'package', 'range', 'return', 'select',
  'struct', 'switch', 'type', 'var',
]);
const CONST_GO = new Set(['true', 'false', 'nil', 'iota']);
const TYPES_GO = new Set(['bool', 'byte', 'complex64', 'complex128', 'error', 'float32', 'float64', 'int', 'int8', 'int16', 'int32', 'int64', 'rune', 'string', 'uint', 'uint8', 'uint16', 'uint32', 'uint64', 'uintptr', 'any']);

const KW_C = new Set([
  'auto', 'break', 'case', 'const', 'continue', 'default', 'do', 'else', 'enum', 'extern', 'for',
  'goto', 'if', 'inline', 'register', 'restrict', 'return', 'sizeof', 'static', 'struct', 'switch',
  'typedef', 'union', 'volatile', 'while', 'class', 'namespace', 'using', 'template', 'typename',
  'public', 'private', 'protected', 'virtual', 'override', 'final', 'new', 'delete', 'try', 'catch',
  'throw', 'constexpr', 'noexcept', 'nullptr', 'message', 'service', 'rpc', 'returns', 'syntax', 'repeated', 'optional',
]);
const CONST_C = new Set(['true', 'false', 'NULL', 'nullptr', 'EOF']);
const TYPES_C = new Set(['void', 'char', 'short', 'int', 'long', 'float', 'double', 'signed', 'unsigned', 'bool', 'size_t', 'ssize_t', 'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t', 'int8_t', 'int16_t', 'int32_t', 'int64_t', 'string', 'bytes']);

const KW_JAVA = new Set([
  'abstract', 'assert', 'break', 'case', 'catch', 'class', 'const', 'continue', 'default', 'do',
  'else', 'enum', 'extends', 'final', 'finally', 'for', 'if', 'implements', 'import', 'instanceof',
  'interface', 'native', 'new', 'package', 'private', 'protected', 'public', 'record', 'return',
  'sealed', 'static', 'super', 'switch', 'synchronized', 'this', 'throw', 'throws', 'transient',
  'try', 'var', 'val', 'fun', 'object', 'when', 'async', 'await', 'namespace', 'using', 'override',
  'func', 'let', 'guard', 'struct', 'protocol', 'extension', 'actor', 'while', 'yield',
]);
const CONST_JAVA = new Set(['true', 'false', 'null', 'nil', 'this', 'super']);
const TYPES_JAVA = new Set(['void', 'boolean', 'bool', 'byte', 'char', 'short', 'int', 'long', 'float', 'double', 'String', 'Int', 'Double', 'Boolean', 'List', 'Map', 'Set', 'Object', 'Task', 'Future']);

const KW_RUBY = new Set([
  'alias', 'and', 'begin', 'break', 'case', 'class', 'def', 'defined?', 'do', 'else', 'elsif', 'end',
  'ensure', 'for', 'if', 'in', 'module', 'next', 'not', 'or', 'redo', 'rescue', 'retry', 'return',
  'self', 'super', 'then', 'undef', 'unless', 'until', 'when', 'while', 'yield', 'require', 'require_relative',
  'local', 'function', 'elseif', 'repeat', 'defp', 'defmodule', 'use', 'import', 'fn', 'with',
]);
const CONST_RUBY = new Set(['true', 'false', 'nil', 'self']);

const KW_PHP = new Set([
  'abstract', 'and', 'array', 'as', 'break', 'callable', 'case', 'catch', 'class', 'clone', 'const',
  'continue', 'declare', 'default', 'do', 'echo', 'else', 'elseif', 'empty', 'endfor', 'endforeach',
  'endif', 'endswitch', 'endwhile', 'enum', 'extends', 'final', 'finally', 'fn', 'for', 'foreach',
  'function', 'global', 'if', 'implements', 'include', 'include_once', 'instanceof', 'interface',
  'isset', 'match', 'namespace', 'new', 'or', 'print', 'private', 'protected', 'public', 'readonly',
  'require', 'require_once', 'return', 'static', 'switch', 'throw', 'trait', 'try', 'unset', 'use',
  'var', 'while', 'yield',
]);
const CONST_PHP = new Set(['true', 'false', 'null', 'TRUE', 'FALSE', 'NULL']);

const KW_SQL = new Set([
  'select', 'from', 'where', 'join', 'inner', 'left', 'right', 'full', 'outer', 'cross', 'on', 'using',
  'group', 'by', 'having', 'order', 'asc', 'desc', 'limit', 'offset', 'union', 'all', 'distinct',
  'insert', 'into', 'values', 'update', 'set', 'delete', 'create', 'table', 'index', 'view', 'trigger',
  'alter', 'add', 'column', 'drop', 'rename', 'to', 'if', 'not', 'exists', 'primary', 'key', 'foreign',
  'references', 'unique', 'check', 'default', 'constraint', 'cascade', 'restrict', 'and', 'or', 'in',
  'is', 'like', 'ilike', 'glob', 'between', 'case', 'when', 'then', 'else', 'end', 'as', 'with',
  'recursive', 'returning', 'conflict', 'do', 'nothing', 'begin', 'commit', 'rollback', 'transaction',
  'explain', 'query', 'plan', 'pragma', 'vacuum', 'analyze', 'concurrently', 'temp', 'temporary',
]);
const TYPES_SQL = new Set([
  'int', 'integer', 'bigint', 'smallint', 'tinyint', 'serial', 'bigserial', 'real', 'float', 'double',
  'numeric', 'decimal', 'text', 'varchar', 'char', 'character', 'varying', 'blob', 'bytea', 'boolean',
  'bool', 'date', 'time', 'timestamp', 'timestamptz', 'json', 'jsonb', 'uuid', 'null', 'true', 'false',
]);

const KW_SH = new Set([
  'if', 'then', 'else', 'elif', 'fi', 'for', 'in', 'do', 'done', 'while', 'until', 'case', 'esac',
  'function', 'select', 'return', 'exit', 'break', 'continue', 'export', 'local', 'readonly', 'unset',
  'set', 'shift', 'source', 'eval', 'exec', 'trap', 'declare', 'typeset', 'echo', 'printf', 'read',
  'cd', 'pwd', 'test', 'true', 'false', 'sudo', 'git', 'npm', 'pnpm', 'yarn', 'node', 'cargo',
  'rustc', 'docker', 'curl', 'wget', 'ssh', 'scp', 'rsync', 'tar', 'gzip', 'chmod', 'chown', 'mkdir',
  'rm', 'cp', 'mv', 'ls', 'cat', 'grep', 'rg', 'sed', 'awk', 'find', 'xargs', 'systemctl', 'journalctl',
  'sqlite3', 'psql', 'wrangler', 'uv', 'python', 'python3', 'pip',
]);

const KW_DOCKER = new Set([
  'FROM', 'AS', 'RUN', 'CMD', 'LABEL', 'MAINTAINER', 'EXPOSE', 'ENV', 'ADD', 'COPY', 'ENTRYPOINT',
  'VOLUME', 'USER', 'WORKDIR', 'ARG', 'ONBUILD', 'STOPSIGNAL', 'HEALTHCHECK', 'SHELL',
]);

// ---------- Utilitários de scanner ----------

const ehLetra = (c) => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '_' || c === '$';
const ehDigito = (c) => c >= '0' && c <= '9';
const ehIdent = (c) => ehLetra(c) || ehDigito(c);
const ehHex = (c) => ehDigito(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
const ehTagChar = (c) => ehLetra(c) || ehDigito(c) || c === '-' || c === ':' || c === '.';

function pushTok(out, tipo, texto) {
  if (!texto) return;
  const ult = out.length ? out[out.length - 1] : null;
  if (ult && ult[0] === tipo) ult[1] += texto;
  else out.push([tipo, texto]);
}

function lerString(s, i, aspa, permiteEscape = true) {
  let j = i + 1;
  while (j < s.length) {
    if (permiteEscape && s[j] === '\\') { j += 2; continue; }
    if (s[j] === aspa) return j + 1;
    j++;
  }
  return s.length;
}

function lerNumero(s, i) {
  let j = i;
  if (s[j] === '0' && (s[j + 1] === 'x' || s[j + 1] === 'X')) {
    j += 2;
    while (j < s.length && (ehHex(s[j]) || s[j] === '_')) j++;
  } else if (s[j] === '0' && (s[j + 1] === 'b' || s[j + 1] === 'B' || s[j + 1] === 'o' || s[j + 1] === 'O')) {
    j += 2;
    while (j < s.length && (ehDigito(s[j]) || s[j] === '_')) j++;
  } else {
    while (j < s.length && (ehDigito(s[j]) || s[j] === '_')) j++;
    if (s[j] === '.' && ehDigito(s[j + 1] || '')) {
      j++;
      while (j < s.length && (ehDigito(s[j]) || s[j] === '_')) j++;
    }
    if ((s[j] === 'e' || s[j] === 'E') && (ehDigito(s[j + 1] || '') || ((s[j + 1] === '+' || s[j + 1] === '-') && ehDigito(s[j + 2] || '')))) {
      j++;
      if (s[j] === '+' || s[j] === '-') j++;
      while (j < s.length && (ehDigito(s[j]) || s[j] === '_')) j++;
    }
  }
  // Sufixo numérico (n, u64, i32, f64, px, rem, em, %, dvh, vw, ms, s, deg)
  if (j < s.length && (ehLetra(s[j]) || s[j] === '%')) {
    let k = j;
    if (s[k] === '%') k++;
    else while (k < s.length && (ehLetra(s[k]) || ehDigito(s[k]))) k++;
    j = k;
  }
  return j;
}

// ---------- Tokenizador de Markup (HTML / XML / SVG / Vue / Svelte / Astro) ----------

function tokenizarTagMarkup(s, i, st, out) {
  let j = i;
  while (j < s.length) {
    const c = s[j];
    if (c === ' ' || c === '\t') {
      const ini = j;
      while (j < s.length && (s[j] === ' ' || s[j] === '\t')) j++;
      pushTok(out, '', s.slice(ini, j));
      continue;
    }
    if (c === '/' && s[j + 1] === '>') {
      pushTok(out, 'punc', '/>');
      st.tagAberta = false;
      st.tagNome = '';
      return j + 2;
    }
    if (c === '>') {
      pushTok(out, 'punc', '>');
      const nome = (st.tagNome || '').toLowerCase();
      st.tagAberta = false;
      st.tagNome = '';
      if (!st.tagFechando) {
        if (nome === 'script') st.embutido = 'js';
        else if (nome === 'style') st.embutido = 'css';
      }
      st.tagFechando = false;
      return j + 1;
    }
    if (c === '=') {
      pushTok(out, 'punc', '=');
      j++;
      continue;
    }
    if (c === '"' || c === "'") {
      const fim = lerString(s, j, c, false);
      pushTok(out, 'str', s.slice(j, fim));
      j = fim;
      continue;
    }
    if (c === '{') {
      // Expressão embutida em atributo (Astro/Svelte/JSX)
      let prof = 1;
      let k = j + 1;
      while (k < s.length && prof > 0) {
        if (s[k] === '{') prof++;
        else if (s[k] === '}') prof--;
        else if (s[k] === '"' || s[k] === "'" || s[k] === '`') { k = lerString(s, k, s[k], true); continue; }
        k++;
      }
      pushTok(out, 'punc', '{');
      if (k - 1 > j + 1) {
        const sub = [];
        tokenizarCLike(s.slice(j + 1, k - 1), 'js', {}, sub);
        for (const t of sub) pushTok(out, t[0], t[1]);
      }
      if (s[k - 1] === '}') pushTok(out, 'punc', '}');
      j = k;
      continue;
    }
    // Nome de atributo (inclui @click, :prop, v-bind:x, data-acao, aria-label, xmlns:xlink)
    if (ehTagChar(c) || c === '@' || c === '#' || c === '?') {
      const ini = j;
      j++;
      while (j < s.length && (ehTagChar(s[j]) || s[j] === '@' || s[j] === '_')) j++;
      pushTok(out, 'attr', s.slice(ini, j));
      continue;
    }
    pushTok(out, 'punc', c);
    j++;
  }
  return j;
}

function tokenizarMarkup(s, st, out) {
  let i = 0;
  // Modo embutido dentro de <script> ou <style>
  if (st.embutido) {
    const fecha = st.embutido === 'js' ? '</script' : '</style';
    const idx = s.toLowerCase().indexOf(fecha);
    if (idx < 0) {
      if (st.embutido === 'js') tokenizarCLike(s, 'js', st, out);
      else tokenizarCss(s, st, out);
      return;
    }
    if (idx > 0) {
      if (st.embutido === 'js') tokenizarCLike(s.slice(0, idx), 'js', st, out);
      else tokenizarCss(s.slice(0, idx), st, out);
    }
    st.embutido = null;
    st.blocoCom = false;
    i = idx;
  }

  while (i < s.length) {
    if (st.htmlCom) {
      const fim = s.indexOf('-->', i);
      if (fim < 0) {
        pushTok(out, 'com', s.slice(i));
        return;
      }
      pushTok(out, 'com', s.slice(i, fim + 3));
      st.htmlCom = false;
      i = fim + 3;
      continue;
    }
    if (st.tagAberta) {
      i = tokenizarTagMarkup(s, i, st, out);
      if (st.embutido && i < s.length) {
        // Restante da mesma linha já está dentro de <script> ou <style>
        const resto = s.slice(i);
        const subSt = st;
        const fecha = subSt.embutido === 'js' ? '</script' : '</style';
        const idx = resto.toLowerCase().indexOf(fecha);
        if (idx < 0) {
          if (subSt.embutido === 'js') tokenizarCLike(resto, 'js', subSt, out);
          else tokenizarCss(resto, subSt, out);
          return;
        }
        if (idx > 0) {
          if (subSt.embutido === 'js') tokenizarCLike(resto.slice(0, idx), 'js', subSt, out);
          else tokenizarCss(resto.slice(0, idx), subSt, out);
        }
        subSt.embutido = null;
        i += idx;
      }
      continue;
    }
    const c = s[i];
    if (c === '<') {
      // Comentário HTML/XML <!-- ... -->
      if (s.startsWith('<!--', i)) {
        const fim = s.indexOf('-->', i + 4);
        if (fim < 0) {
          pushTok(out, 'com', s.slice(i));
          st.htmlCom = true;
          return;
        }
        pushTok(out, 'com', s.slice(i, fim + 3));
        i = fim + 3;
        continue;
      }
      // <!DOCTYPE ...>, <![CDATA[...]]>, <?xml ...?>
      if (s[i + 1] === '!' || s[i + 1] === '?') {
        const fecha = s[i + 1] === '?' ? '?>' : s.startsWith('<![CDATA[', i) ? ']]>' : '>';
        const fim = s.indexOf(fecha, i + 2);
        const ate = fim < 0 ? s.length : fim + fecha.length;
        pushTok(out, 'meta', s.slice(i, ate));
        i = ate;
        continue;
      }
      // Abertura ou fechamento de tag: <tag ou </tag
      const fechando = s[i + 1] === '/';
      const iniNome = fechando ? i + 2 : i + 1;
      if (iniNome < s.length && (ehLetra(s[iniNome]) || s[iniNome] === '_')) {
        let k = iniNome + 1;
        while (k < s.length && ehTagChar(s[k])) k++;
        const nomeTag = s.slice(iniNome, k);
        pushTok(out, 'punc', fechando ? '</' : '<');
        const ehComp = nomeTag[0] >= 'A' && nomeTag[0] <= 'Z';
        pushTok(out, ehComp ? 'type' : 'tag', nomeTag);
        st.tagAberta = true;
        st.tagNome = nomeTag;
        st.tagFechando = fechando;
        i = k;
        continue;
      }
    }
    // Entidades HTML (&amp;, &#x20;, &nbsp;)
    if (c === '&') {
      const m = /^&(?:#x[0-9a-fA-F]+|#\d+|[a-zA-Z][\w]{1,20});/.exec(s.slice(i));
      if (m) {
        pushTok(out, 'num', m[0]);
        i += m[0].length;
        continue;
      }
    }
    // Interpolação {{ expr }} (Vue/Astro/Handlebars)
    if (c === '{' && s[i + 1] === '{') {
      const fim = s.indexOf('}}', i + 2);
      if (fim > i) {
        pushTok(out, 'punc', '{{');
        const sub = [];
        tokenizarCLike(s.slice(i + 2, fim), 'js', {}, sub);
        for (const t of sub) pushTok(out, t[0], t[1]);
        pushTok(out, 'punc', '}}');
        i = fim + 2;
        continue;
      }
    }
    // Texto normal até próximo <, & ou {{
    const ini = i;
    i++;
    while (i < s.length && s[i] !== '<' && s[i] !== '&' && !(s[i] === '{' && s[i + 1] === '{')) i++;
    pushTok(out, '', s.slice(ini, i));
  }
}

// ---------- Tokenizador CSS / SCSS / Less ----------

function tokenizarCss(s, st, out) {
  let i = 0;
  while (i < s.length) {
    if (st.blocoCom) {
      const fim = s.indexOf('*/', i);
      if (fim < 0) { pushTok(out, 'com', s.slice(i)); return; }
      pushTok(out, 'com', s.slice(i, fim + 2));
      st.blocoCom = false;
      i = fim + 2;
      continue;
    }
    const c = s[i];
    if (c === '/' && s[i + 1] === '*') {
      const fim = s.indexOf('*/', i + 2);
      if (fim < 0) { pushTok(out, 'com', s.slice(i)); st.blocoCom = true; return; }
      pushTok(out, 'com', s.slice(i, fim + 2));
      i = fim + 2;
      continue;
    }
    if (c === '/' && s[i + 1] === '/') {
      pushTok(out, 'com', s.slice(i));
      return;
    }
    if (c === '"' || c === "'") {
      const fim = lerString(s, i, c, true);
      pushTok(out, 'str', s.slice(i, fim));
      i = fim;
      continue;
    }
    if (c === '!') {
      const m = /^!important\b/i.exec(s.slice(i));
      if (m) { pushTok(out, 'meta', m[0]); i += m[0].length; continue; }
    }
    if (c === '@') {
      const m = /^@[a-zA-Z_-][\w-]*/.exec(s.slice(i));
      if (m) { pushTok(out, 'kw', m[0]); i += m[0].length; continue; }
    }
    if (c === '-' && s[i + 1] === '-') {
      const m = /^--[a-zA-Z0-9_-]+/.exec(s.slice(i));
      if (m) { pushTok(out, 'var', m[0]); i += m[0].length; continue; }
    }
    if (c === '#') {
      const mh = /^#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3})\b/.exec(s.slice(i));
      if (mh && st.emBlocoCss) { pushTok(out, 'num', mh[0]); i += mh[0].length; continue; }
      const mid = /^#[a-zA-Z_-][\w-]*/.exec(s.slice(i));
      if (mid) { pushTok(out, 'tag', mid[0]); i += mid[0].length; continue; }
    }
    if (c === '{') { st.emBlocoCss = (st.emBlocoCss || 0) + 1; pushTok(out, 'punc', '{'); i++; continue; }
    if (c === '}') { st.emBlocoCss = Math.max(0, (st.emBlocoCss || 0) - 1); pushTok(out, 'punc', '}'); i++; continue; }
    if (c === '.' && !st.emBlocoCss && i + 1 < s.length && (ehLetra(s[i + 1]) || s[i + 1] === '-')) {
      const m = /^\.[a-zA-Z_-][\w-]*/.exec(s.slice(i));
      if (m) { pushTok(out, 'fn', m[0]); i += m[0].length; continue; }
    }
    if (c === ':' && !st.emBlocoCss) {
      const m = /^::?[a-zA-Z_-][\w-]*/.exec(s.slice(i));
      if (m) { pushTok(out, 'attr', m[0]); i += m[0].length; continue; }
    }
    if (ehDigito(c) || (c === '.' && ehDigito(s[i + 1] || '')) || (c === '-' && ehDigito(s[i + 1] || '') && st.emBlocoCss)) {
      const ini = i;
      if (c === '-') i++;
      const fim = lerNumero(s, i);
      pushTok(out, 'num', s.slice(ini, fim));
      i = fim;
      continue;
    }
    if (ehLetra(c) || c === '-') {
      const m = /^[a-zA-Z_-][\w-]*/.exec(s.slice(i));
      if (m) {
        const pal = m[0];
        const prox = s[i + pal.length];
        if (prox === '(') {
          pushTok(out, 'fn', pal);
        } else if (st.emBlocoCss && /^\s*:/.test(s.slice(i + pal.length))) {
          pushTok(out, 'prop', pal);
        } else if (!st.emBlocoCss) {
          pushTok(out, 'tag', pal);
        } else {
          pushTok(out, '', pal);
        }
        i += pal.length;
        continue;
      }
    }
    if ('()[];,:>+~='.includes(c)) { pushTok(out, 'punc', c); i++; continue; }
    pushTok(out, '', c);
    i++;
  }
}

// ---------- Tokenizador JSON / JSONC ----------

function tokenizarJson(s, st, out) {
  let i = 0;
  while (i < s.length) {
    if (st.blocoCom) {
      const fim = s.indexOf('*/', i);
      if (fim < 0) { pushTok(out, 'com', s.slice(i)); return; }
      pushTok(out, 'com', s.slice(i, fim + 2));
      st.blocoCom = false;
      i = fim + 2;
      continue;
    }
    const c = s[i];
    if (c === '/' && s[i + 1] === '/') { pushTok(out, 'com', s.slice(i)); return; }
    if (c === '/' && s[i + 1] === '*') {
      const fim = s.indexOf('*/', i + 2);
      if (fim < 0) { pushTok(out, 'com', s.slice(i)); st.blocoCom = true; return; }
      pushTok(out, 'com', s.slice(i, fim + 2));
      i = fim + 2;
      continue;
    }
    if (c === '"' || c === "'") {
      const fim = lerString(s, i, c, true);
      const ehChave = /^\s*:/.test(s.slice(fim));
      pushTok(out, ehChave ? 'prop' : 'str', s.slice(i, fim));
      i = fim;
      continue;
    }
    if (ehDigito(c) || (c === '-' && ehDigito(s[i + 1] || ''))) {
      const ini = i;
      if (c === '-') i++;
      const fim = lerNumero(s, i);
      pushTok(out, 'num', s.slice(ini, fim));
      i = fim;
      continue;
    }
    if (ehLetra(c)) {
      const m = /^[a-zA-Z_$][\w$]*/.exec(s.slice(i));
      if (m) {
        const p = m[0];
        if (p === 'true' || p === 'false' || p === 'null') pushTok(out, 'num', p);
        else if (/^\s*:/.test(s.slice(i + p.length))) pushTok(out, 'prop', p);
        else pushTok(out, '', p);
        i += p.length;
        continue;
      }
    }
    if ('{}[]:,'.includes(c)) { pushTok(out, 'punc', c); i++; continue; }
    pushTok(out, '', c);
    i++;
  }
}

// ---------- Tokenizador YAML / TOML / INI ----------

function tokenizarValorConfig(s, i, out) {
  let j = i;
  while (j < s.length) {
    const c = s[j];
    if (c === '#' && (j === i || /\s/.test(s[j - 1]))) {
      pushTok(out, 'com', s.slice(j));
      return;
    }
    if (c === '"' || c === "'") {
      const fim = lerString(s, j, c, c === '"');
      pushTok(out, 'str', s.slice(j, fim));
      j = fim;
      continue;
    }
    if (c === '&' || c === '*') {
      const m = /^[&*][a-zA-Z0-9_-]+/.exec(s.slice(j));
      if (m) { pushTok(out, 'meta', m[0]); j += m[0].length; continue; }
    }
    if (ehDigito(c) || ((c === '-' || c === '+') && ehDigito(s[j + 1] || '') && (j === i || /[\s[,{=]/.test(s[j - 1])))) {
      const md = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?/.exec(s.slice(j));
      if (md) { pushTok(out, 'num', md[0]); j += md[0].length; continue; }
      const ini = j;
      if (c === '-' || c === '+') j++;
      const fim = lerNumero(s, j);
      pushTok(out, 'num', s.slice(ini, fim));
      j = fim;
      continue;
    }
    if (ehLetra(c)) {
      const m = /^[a-zA-Z0-9_.-]+/.exec(s.slice(j));
      if (m) {
        const w = m[0];
        if (/^(true|false|yes|no|null|~|on|off)$/i.test(w)) pushTok(out, 'num', w);
        else pushTok(out, 'str', w);
        j += w.length;
        continue;
      }
    }
    if ('[]{},:=|>-'.includes(c)) { pushTok(out, 'punc', c); j++; continue; }
    pushTok(out, '', c);
    j++;
  }
}

function tokenizarConfig(s, lang, out) {
  const trim = s.trimStart();
  const ind = s.length - trim.length;
  if (!trim) { pushTok(out, '', s); return; }
  if (ind > 0) pushTok(out, '', s.slice(0, ind));

  // Comentário
  if (trim.startsWith('#') || (lang === 'ini' && trim.startsWith(';'))) {
    pushTok(out, 'com', trim);
    return;
  }
  // Delimitador YAML --- ou ...
  if (lang === 'yaml' && (trim === '---' || trim === '...')) {
    pushTok(out, 'meta', trim);
    return;
  }
  // Seção TOML/INI [secao] ou [[tabela]]
  if ((lang === 'toml' || lang === 'ini') && trim.startsWith('[')) {
    const ms = /^(\[{1,2})([^\]]+)(\]{1,2})(.*)$/.exec(trim);
    if (ms) {
      pushTok(out, 'punc', ms[1]);
      pushTok(out, 'tag', ms[2]);
      pushTok(out, 'punc', ms[3]);
      if (ms[4]) tokenizarValorConfig(ms[4], 0, out);
      return;
    }
  }
  // Item de lista YAML `- chave: val`
  let base = trim;
  if (lang === 'yaml' && /^-\s+/.test(base)) {
    const ml = /^(-\s+)/.exec(base);
    pushTok(out, 'punc', ml[1]);
    base = base.slice(ml[1].length);
  }
  // Chave: valor (YAML) ou chave = valor (TOML/INI)
  const mk = lang === 'yaml'
    ? /^("[^"]+"|'[^']+'|[^:\s][^:]*?)(\s*:)(\s|$)/.exec(base)
    : /^([a-zA-Z0-9_.-]+|"[^"]+"|'[^']+')(\s*=\s*)/.exec(base);
  if (mk) {
    pushTok(out, 'prop', mk[1]);
    pushTok(out, 'punc', mk[2]);
    const resto = base.slice(mk[1].length + mk[2].length);
    if (resto) tokenizarValorConfig(resto, 0, out);
    return;
  }
  tokenizarValorConfig(base, 0, out);
}

// ---------- Tokenizador SQL ----------

function tokenizarSql(s, st, out) {
  let i = 0;
  while (i < s.length) {
    if (st.blocoCom) {
      const fim = s.indexOf('*/', i);
      if (fim < 0) { pushTok(out, 'com', s.slice(i)); return; }
      pushTok(out, 'com', s.slice(i, fim + 2));
      st.blocoCom = false;
      i = fim + 2;
      continue;
    }
    const c = s[i];
    if (c === '-' && s[i + 1] === '-') { pushTok(out, 'com', s.slice(i)); return; }
    if (c === '/' && s[i + 1] === '*') {
      const fim = s.indexOf('*/', i + 2);
      if (fim < 0) { pushTok(out, 'com', s.slice(i)); st.blocoCom = true; return; }
      pushTok(out, 'com', s.slice(i, fim + 2));
      i = fim + 2;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') {
      let j = i + 1;
      while (j < s.length) {
        if (s[j] === c && s[j + 1] === c) { j += 2; continue; }
        if (s[j] === c) { j++; break; }
        j++;
      }
      pushTok(out, c === "'" ? 'str' : 'prop', s.slice(i, j));
      i = j;
      continue;
    }
    if ((c === '$' || c === ':') && (ehDigito(s[i + 1] || '') || ehLetra(s[i + 1] || ''))) {
      let j = i + 1;
      while (j < s.length && ehIdent(s[j])) j++;
      pushTok(out, 'var', s.slice(i, j));
      i = j;
      continue;
    }
    if (c === '?') { pushTok(out, 'var', '?'); i++; continue; }
    if (ehDigito(c)) {
      const fim = lerNumero(s, i);
      pushTok(out, 'num', s.slice(i, fim));
      i = fim;
      continue;
    }
    if (ehLetra(c)) {
      let j = i + 1;
      while (j < s.length && ehIdent(s[j])) j++;
      const pal = s.slice(i, j);
      const low = pal.toLowerCase();
      if (KW_SQL.has(low)) pushTok(out, 'kw', pal);
      else if (TYPES_SQL.has(low)) pushTok(out, 'type', pal);
      else if (s[j] === '(') pushTok(out, 'fn', pal);
      else pushTok(out, '', pal);
      i = j;
      continue;
    }
    if ('(),;.*=<>!+-/'.includes(c)) { pushTok(out, 'punc', c); i++; continue; }
    pushTok(out, '', c);
    i++;
  }
}

// ---------- Tokenizador Shell / Dockerfile / Makefile ----------

function tokenizarShell(s, lang, out) {
  let i = 0;
  const trim = s.trimStart();
  if (trim.startsWith('#')) {
    if (s.length > trim.length) pushTok(out, '', s.slice(0, s.length - trim.length));
    pushTok(out, trim.startsWith('#!') ? 'meta' : 'com', trim);
    return;
  }
  if (lang === 'dockerfile') {
    const md = /^(\s*)([A-Z]+)(\s+)/.exec(s);
    if (md && KW_DOCKER.has(md[2])) {
      pushTok(out, '', md[1]);
      pushTok(out, 'kw', md[2]);
      pushTok(out, '', md[3]);
      i = md[0].length;
    }
  } else if (lang === 'makefile') {
    const mt = /^([a-zA-Z0-9_./%-]+)(\s*:)(?!=)/.exec(s);
    if (mt) {
      pushTok(out, 'fn', mt[1]);
      pushTok(out, 'punc', mt[2]);
      i = mt[0].length;
    }
  }

  let inicioCmd = i === 0;
  while (i < s.length) {
    const c = s[i];
    if (c === '#' && (i === 0 || /\s/.test(s[i - 1]))) {
      pushTok(out, 'com', s.slice(i));
      return;
    }
    if (c === "'") {
      const fim = lerString(s, i, "'", false);
      pushTok(out, 'str', s.slice(i, fim));
      i = fim;
      inicioCmd = false;
      continue;
    }
    if (c === '"') {
      // String dupla com interpolação de $VAR / ${VAR}
      let j = i + 1;
      let seg = i;
      while (j < s.length) {
        if (s[j] === '\\') { j += 2; continue; }
        if (s[j] === '$') {
          if (j > seg) pushTok(out, 'str', s.slice(seg, j));
          const mv = /^\$(?:\{[^}\n]+\}|\([^)\n]+\)|[a-zA-Z_][\w]*|[0-9?*@#$-])/.exec(s.slice(j));
          if (mv) {
            pushTok(out, 'var', mv[0]);
            j += mv[0].length;
            seg = j;
            continue;
          }
        }
        if (s[j] === '"') { j++; break; }
        j++;
      }
      if (j > seg) pushTok(out, 'str', s.slice(seg, j));
      i = j;
      inicioCmd = false;
      continue;
    }
    if (c === '$') {
      const mv = /^\$(?:\{[^}\n]+\}|\([^)\n]+\)|[a-zA-Z_][\w]*|[0-9?*@#$-])/.exec(s.slice(i));
      if (mv) { pushTok(out, 'var', mv[0]); i += mv[0].length; inicioCmd = false; continue; }
    }
    if (c === '-' && (i === 0 || /\s/.test(s[i - 1]))) {
      const mf = /^--?[a-zA-Z0-9][\w-]*/.exec(s.slice(i));
      if (mf) { pushTok(out, 'attr', mf[0]); i += mf[0].length; continue; }
    }
    if (ehDigito(c) && (i === 0 || /[\s=(]/.test(s[i - 1]))) {
      const fim = lerNumero(s, i);
      pushTok(out, 'num', s.slice(i, fim));
      i = fim;
      inicioCmd = false;
      continue;
    }
    if (ehLetra(c)) {
      let j = i + 1;
      while (j < s.length && (ehIdent(s[j]) || s[j] === '-')) j++;
      const pal = s.slice(i, j);
      if (s[j] === '=' && !pal.includes('-')) {
        pushTok(out, 'var', pal);
      } else if (KW_SH.has(pal) || (lang === 'dockerfile' && KW_DOCKER.has(pal))) {
        pushTok(out, 'kw', pal);
      } else if (inicioCmd) {
        pushTok(out, 'fn', pal);
      } else {
        pushTok(out, '', pal);
      }
      i = j;
      inicioCmd = false;
      continue;
    }
    if ('|&;><()'.includes(c)) {
      pushTok(out, 'punc', c);
      if (c === '|' || c === ';' || c === '&') inicioCmd = true;
      i++;
      continue;
    }
    if (c === '=' || c === '\\') { pushTok(out, 'punc', c); i++; continue; }
    pushTok(out, '', c);
    i++;
  }
}

// ---------- Tokenizador Diff / Markdown / Log ----------

function tokenizarDiff(s, out) {
  if (/^(diff --git |index [0-9a-f]|--- |\+\+\+ )/.test(s)) {
    pushTok(out, 'meta', s);
  } else if (s.startsWith('@@')) {
    const fim = s.indexOf('@@', 2);
    if (fim > 0) {
      pushTok(out, 'attr', s.slice(0, fim + 2));
      if (fim + 2 < s.length) pushTok(out, 'com', s.slice(fim + 2));
    } else pushTok(out, 'attr', s);
  } else if (s.startsWith('+')) {
    pushTok(out, 'add', s);
  } else if (s.startsWith('-')) {
    pushTok(out, 'del', s);
  } else {
    pushTok(out, '', s);
  }
}

function tokenizarMarkdownLinha(s, st, out) {
  if (/^\s{0,3}(`{3,}|~{3,})/.test(s)) {
    pushTok(out, 'meta', s);
    st.mdCerca = !st.mdCerca;
    return;
  }
  if (st.mdCerca) {
    pushTok(out, 'str', s);
    return;
  }
  if (/^\s{0,3}#{1,6}\s/.test(s)) {
    pushTok(out, 'tag', s);
    return;
  }
  if (/^\s{0,3}>/.test(s)) {
    pushTok(out, 'com', s);
    return;
  }
  let i = 0;
  const ml = /^(\s*(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s+)?)/.exec(s);
  if (ml) {
    pushTok(out, 'attr', ml[1]);
    i = ml[1].length;
  }
  while (i < s.length) {
    const c = s[i];
    if (c === '`') {
      const fim = s.indexOf('`', i + 1);
      if (fim > i) { pushTok(out, 'str', s.slice(i, fim + 1)); i = fim + 1; continue; }
    }
    if (c === '*' && s[i + 1] === '*') {
      const fim = s.indexOf('**', i + 2);
      if (fim > i) { pushTok(out, 'kw', s.slice(i, fim + 2)); i = fim + 2; continue; }
    }
    if (c === '[') {
      const m = /^(\[[^\]\n]+\])(\([^)\n]+\))/.exec(s.slice(i));
      if (m) {
        pushTok(out, 'fn', m[1]);
        pushTok(out, 'attr', m[2]);
        i += m[0].length;
        continue;
      }
    }
    pushTok(out, '', c);
    i++;
  }
}

function tokenizarLog(s, out) {
  let i = 0;
  // Timestamp ISO no início
  const mts = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)/.exec(s);
  if (mts) {
    pushTok(out, 'com', mts[1]);
    i = mts[1].length;
  }
  while (i < s.length) {
    const c = s[i];
    if (c === '"' || c === "'") {
      const fim = lerString(s, i, c, true);
      pushTok(out, 'str', s.slice(i, fim));
      i = fim;
      continue;
    }
    if (ehLetra(c)) {
      let j = i + 1;
      while (j < s.length && (ehIdent(s[j]) || s[j] === '-' || s[j] === '.')) j++;
      const pal = s.slice(i, j);
      if (/^(ERROR|ERR|FATAL|CRIT|CRITICAL|FAIL|FAILED|PANIC)$/.test(pal)) pushTok(out, 'del', pal);
      else if (/^(WARN|WARNING|ALERT|RETRY|TIMEOUT)$/.test(pal)) pushTok(out, 'attr', pal);
      else if (/^(INFO|OK|PASS|PASSED|READY|SUCCESS|DONE)$/.test(pal)) pushTok(out, 'add', pal);
      else if (/^(DEBUG|TRACE|VERBOSE)$/.test(pal)) pushTok(out, 'com', pal);
      else if (s[j] === '=') pushTok(out, 'prop', pal);
      else pushTok(out, '', pal);
      i = j;
      continue;
    }
    if (ehDigito(c) && (i === 0 || /[\s=([:,/]/.test(s[i - 1]))) {
      const fim = lerNumero(s, i);
      pushTok(out, 'num', s.slice(i, fim));
      i = fim;
      continue;
    }
    pushTok(out, '', c);
    i++;
  }
}

// ---------- Tokenizador C-like / JS / TS / JSX / TSX / Rust / Python / Go / Java / PHP / Ruby ----------

function ehContextoJsx(ultimoSignif) {
  if (!ultimoSignif) return true;
  if ('=([{:?,!&|;>'.includes(ultimoSignif)) return true;
  return ultimoSignif === 'return' || ultimoSignif === '=>' || ultimoSignif === 'export' || ultimoSignif === 'default' || ultimoSignif === 'case' || ultimoSignif === 'yield' || ultimoSignif === 'await';
}

function tokenizarCLike(s, lang, st, out) {
  const isJs = lang === 'js' || lang === 'ts' || lang === 'jsx' || lang === 'tsx';
  const isJsx = lang === 'jsx' || lang === 'tsx' || lang === 'js' || lang === 'ts';
  const isRust = lang === 'rust';
  const isPy = lang === 'python';
  const isRuby = lang === 'ruby';
  const isPhp = lang === 'php';
  const isC = lang === 'c';
  const hashCom = isPy || isRuby || isPhp;

  const kws = isJs ? KW_JS
    : isRust ? KW_RUST
      : isPy ? KW_PY
        : lang === 'go' ? KW_GO
          : isC ? KW_C
            : lang === 'java' ? KW_JAVA
              : isRuby ? KW_RUBY
                : isPhp ? KW_PHP : KW_JS;
  const consts = isJs ? CONST_JS
    : isRust ? CONST_RUST
      : isPy ? CONST_PY
        : lang === 'go' ? CONST_GO
          : isC ? CONST_C
            : lang === 'java' ? CONST_JAVA
              : isRuby ? CONST_RUBY
                : isPhp ? CONST_PHP : CONST_JS;
  const types = isJs ? TYPES_JS
    : isRust ? TYPES_RUST
      : isPy ? TYPES_PY
        : lang === 'go' ? TYPES_GO
          : isC ? TYPES_C
            : lang === 'java' ? TYPES_JAVA : null;

  let i = 0;
  let ultimoSignif = '';

  while (i < s.length) {
    // Continuação de comentário de bloco /* ... */
    if (st.blocoCom) {
      const fim = s.indexOf('*/', i);
      if (fim < 0) { pushTok(out, 'com', s.slice(i)); return; }
      pushTok(out, 'com', s.slice(i, fim + 2));
      st.blocoCom = false;
      i = fim + 2;
      continue;
    }
    // Continuação de docstring Python """ ou '''
    if (st.triplaAspas) {
      const fim = s.indexOf(st.triplaAspas, i);
      if (fim < 0) { pushTok(out, 'str', s.slice(i)); return; }
      pushTok(out, 'str', s.slice(i, fim + 3));
      st.triplaAspas = null;
      i = fim + 3;
      continue;
    }
    // Continuação de template string `...`
    if (st.template) {
      let j = i;
      let seg = i;
      while (j < s.length) {
        if (s[j] === '\\') { j += 2; continue; }
        if (s[j] === '$' && s[j + 1] === '{') {
          if (j > seg) pushTok(out, 'str', s.slice(seg, j));
          pushTok(out, 'punc', '${');
          let prof = 1;
          let k = j + 2;
          while (k < s.length && prof > 0) {
            if (s[k] === '{') prof++;
            else if (s[k] === '}') prof--;
            else if (s[k] === '"' || s[k] === "'") { k = lerString(s, k, s[k], true); continue; }
            k++;
          }
          if (k - 1 > j + 2) tokenizarCLike(s.slice(j + 2, k - 1), lang, {}, out);
          if (s[k - 1] === '}') pushTok(out, 'punc', '}');
          j = k;
          seg = j;
          continue;
        }
        if (s[j] === '`') {
          pushTok(out, 'str', s.slice(seg, j + 1));
          st.template = false;
          i = j + 1;
          seg = i;
          break;
        }
        j++;
      }
      if (st.template) {
        if (j > seg) pushTok(out, 'str', s.slice(seg, j));
        return;
      }
      ultimoSignif = '`';
      continue;
    }
    // Continuação de tag JSX multi-linha
    if (st.tagAberta) {
      i = tokenizarTagMarkup(s, i, st, out);
      ultimoSignif = '>';
      continue;
    }

    const c = s[i];
    if (c === ' ' || c === '\t') {
      const ini = i;
      while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i++;
      pushTok(out, '', s.slice(ini, i));
      continue;
    }
    // Comentários // e /* */
    if (!isPy && !isRuby && c === '/' && s[i + 1] === '/') {
      pushTok(out, 'com', s.slice(i));
      return;
    }
    if (!isPy && !isRuby && c === '/' && s[i + 1] === '*') {
      const fim = s.indexOf('*/', i + 2);
      if (fim < 0) { pushTok(out, 'com', s.slice(i)); st.blocoCom = true; return; }
      pushTok(out, 'com', s.slice(i, fim + 2));
      i = fim + 2;
      continue;
    }
    // Comentário # (Python/Ruby/PHP) ou atributo Rust #[...] / diretiva C #include
    if (c === '#') {
      if (isRust && (s[i + 1] === '[' || (s[i + 1] === '!' && s[i + 2] === '['))) {
        const fim = s.indexOf(']', i);
        const ate = fim < 0 ? s.length : fim + 1;
        pushTok(out, 'meta', s.slice(i, ate));
        i = ate;
        continue;
      }
      if (isC) {
        const md = /^#\s*[a-zA-Z_]+/.exec(s.slice(i));
        if (md) { pushTok(out, 'meta', md[0]); i += md[0].length; continue; }
      }
      if (hashCom) {
        pushTok(out, 'com', s.slice(i));
        return;
      }
    }
    // Decorator @nome
    if (c === '@' && (isJs || isPy || lang === 'java')) {
      const m = /^@[a-zA-Z_][\w.]*/.exec(s.slice(i));
      if (m) { pushTok(out, 'meta', m[0]); i += m[0].length; continue; }
    }
    // Variável PHP $nome
    if (isPhp && c === '$' && ehLetra(s[i + 1] || '')) {
      let j = i + 2;
      while (j < s.length && ehIdent(s[j])) j++;
      pushTok(out, 'var', s.slice(i, j));
      i = j;
      ultimoSignif = 'var';
      continue;
    }
    // Docstring Python """ ou '''
    if (isPy && ((c === '"' && s[i + 1] === '"' && s[i + 2] === '"') || (c === "'" && s[i + 1] === "'" && s[i + 2] === "'"))) {
      const delim = s.slice(i, i + 3);
      const fim = s.indexOf(delim, i + 3);
      if (fim < 0) { pushTok(out, 'str', s.slice(i)); st.triplaAspas = delim; return; }
      pushTok(out, 'str', s.slice(i, fim + 3));
      i = fim + 3;
      ultimoSignif = '"';
      continue;
    }
    // Raw string Rust r#"..."# ou r"..."
    if (isRust && c === 'r' && (s[i + 1] === '#' || s[i + 1] === '"')) {
      let k = i + 1;
      let hashes = 0;
      while (s[k] === '#') { hashes++; k++; }
      if (s[k] === '"') {
        const fecha = `"${'#'.repeat(hashes)}`;
        const fim = s.indexOf(fecha, k + 1);
        const ate = fim < 0 ? s.length : fim + fecha.length;
        pushTok(out, 'str', s.slice(i, ate));
        i = ate;
        ultimoSignif = '"';
        continue;
      }
    }
    // Lifetime Rust 'a / 'static (não fecha com ' logo após 1 char)
    if (isRust && c === "'") {
      const ml = /^'([a-zA-Z_][\w]*)/.exec(s.slice(i));
      if (ml && s[i + ml[0].length] !== "'") {
        pushTok(out, 'attr', ml[0]);
        i += ml[0].length;
        continue;
      }
    }
    // Template string JS/TS `...` ou Go raw string `...`
    if (c === '`') {
      if (isJs) {
        st.template = true;
        pushTok(out, 'str', '`');
        i++;
        continue;
      }
      const fim = lerString(s, i, '`', false);
      pushTok(out, 'str', s.slice(i, fim));
      i = fim;
      ultimoSignif = '`';
      continue;
    }
    // Strings "..." e '...'
    if (c === '"' || c === "'") {
      const fim = lerString(s, i, c, true);
      pushTok(out, 'str', s.slice(i, fim));
      i = fim;
      ultimoSignif = c;
      continue;
    }
    // Tags JSX/TSX (<Tag ...>, </Tag>, <>, </>)
    if (isJsx && c === '<' && (ehContextoJsx(ultimoSignif) || s[i + 1] === '/')) {
      if (s[i + 1] === '>' || (s[i + 1] === '/' && s[i + 2] === '>')) {
        const frag = s[i + 1] === '/' ? '</>' : '<>';
        pushTok(out, 'punc', frag);
        i += frag.length;
        ultimoSignif = '>';
        continue;
      }
      const fechando = s[i + 1] === '/';
      const iniNome = fechando ? i + 2 : i + 1;
      if (iniNome < s.length && ehLetra(s[iniNome])) {
        let k = iniNome + 1;
        while (k < s.length && ehTagChar(s[k])) k++;
        const prox = s[k] || '';
        const pareceTag = fechando
          ? prox === '>' || prox === ' '
          : (prox === '>' || prox === '/' || prox === ' ' || prox === '\t' || prox === '' || prox === '\n');
        if (pareceTag) {
          const nomeTag = s.slice(iniNome, k);
          pushTok(out, 'punc', fechando ? '</' : '<');
          const ehComp = nomeTag[0] >= 'A' && nomeTag[0] <= 'Z';
          pushTok(out, ehComp ? 'type' : 'tag', nomeTag);
          st.tagAberta = true;
          st.tagNome = '';
          st.tagFechando = fechando;
          i = k;
          continue;
        }
      }
    }
    // Números
    if (ehDigito(c) || (c === '.' && ehDigito(s[i + 1] || ''))) {
      const fim = lerNumero(s, i);
      pushTok(out, 'num', s.slice(i, fim));
      i = fim;
      ultimoSignif = 'num';
      continue;
    }
    // Propriedade após ponto `.nome`
    if (c === '.' && ehLetra(s[i + 1] || '')) {
      pushTok(out, 'punc', '.');
      let j = i + 2;
      while (j < s.length && ehIdent(s[j])) j++;
      const nome = s.slice(i + 1, j);
      pushTok(out, s[j] === '(' ? 'fn' : 'prop', nome);
      i = j;
      ultimoSignif = nome;
      continue;
    }
    // Identificadores, keywords, tipos, funções, macros Rust
    if (ehLetra(c)) {
      let j = i + 1;
      while (j < s.length && ehIdent(s[j])) j++;
      const pal = s.slice(i, j);
      if (isRust && s[j] === '!') {
        pushTok(out, 'fn', `${pal}!`);
        i = j + 1;
        ultimoSignif = pal;
        continue;
      }
      if (kws.has(pal)) {
        pushTok(out, 'kw', pal);
      } else if (consts.has(pal)) {
        pushTok(out, 'num', pal);
      } else if (ultimoSignif === 'function' || ultimoSignif === 'fn' || ultimoSignif === 'def' || ultimoSignif === 'func') {
        pushTok(out, 'fn', pal);
      } else if ((types && types.has(pal)) || (pal.length >= 2 && pal[0] >= 'A' && pal[0] <= 'Z' && /[a-z]/.test(pal))) {
        pushTok(out, 'type', pal);
      } else if (s[j] === '(') {
        pushTok(out, 'fn', pal);
      } else if (isJs && /^\s*:/.test(s.slice(j)) && (ultimoSignif === '{' || ultimoSignif === ',' || ultimoSignif === '')) {
        pushTok(out, 'prop', pal);
      } else {
        pushTok(out, '', pal);
      }
      i = j;
      ultimoSignif = pal;
      continue;
    }
    // Seta =>
    if (c === '=' && s[i + 1] === '>') {
      pushTok(out, 'kw', '=>');
      i += 2;
      ultimoSignif = '=>';
      continue;
    }
    // Pontuação / operadores
    if ('{}()[];,.:?+-*/%=<>!&|^~'.includes(c)) {
      pushTok(out, 'punc', c);
      ultimoSignif = c;
      i++;
      continue;
    }
    pushTok(out, '', c);
    i++;
  }
}

/**
 * Tokeniza o texto inteiro linha a linha, preservando estado multi-linha.
 * Devolve `Array<Array<[tipo, trecho]>>`. Linhas acima do teto voltam como `[['', linha]]`.
 */
export function tokenizarLinhas(texto, langId = 'texto') {
  const bruto = String(texto ?? '').replace(/\r\n?/g, '\n');
  const linhas = bruto.split('\n');
  if (!langId || langId === 'texto' || bruto.length > MAX_BYTES_REALCE) {
    return linhas.map((l) => (l ? [['', l]] : []));
  }
  const st = {};
  const resultado = new Array(linhas.length);
  for (let idx = 0; idx < linhas.length; idx++) {
    const l = linhas[idx];
    if (!l) { resultado[idx] = []; continue; }
    if (idx >= MAX_LINHAS_REALCE || l.length > MAX_CHARS_LINHA) {
      resultado[idx] = [['', l]];
      continue;
    }
    const out = [];
    if (langId === 'html' || langId === 'xml') tokenizarMarkup(l, st, out);
    else if (langId === 'css') tokenizarCss(l, st, out);
    else if (langId === 'json') tokenizarJson(l, st, out);
    else if (langId === 'yaml' || langId === 'toml' || langId === 'ini') tokenizarConfig(l, langId, out);
    else if (langId === 'sql') tokenizarSql(l, st, out);
    else if (langId === 'shell' || langId === 'dockerfile' || langId === 'makefile') tokenizarShell(l, langId, out);
    else if (langId === 'diff') tokenizarDiff(l, out);
    else if (langId === 'markdown') tokenizarMarkdownLinha(l, st, out);
    else if (langId === 'log') tokenizarLog(l, out);
    else tokenizarCLike(l, langId, st, out);
    resultado[idx] = out;
  }
  return resultado;
}

/**
 * Emite tokens já analisados dentro de `el`, aplicando M-73 (`revelarEm`) e busca opcional.
 * Devolve `{ ocultos, nos, ocorrencias }`.
 */
export function emitirTokens(el, tokens, opcoes = {}) {
  const termo = opcoes.termoBusca ? String(opcoes.termoBusca).toLowerCase() : '';
  const buscaRef = opcoes.buscaRef || null; // { total, ativoIdx }
  const limiteNos = Number.isInteger(opcoes.maxNosRestantes) ? opcoes.maxNosRestantes : Infinity;
  let ocultos = 0;
  let nos = 0;
  let ocorrencias = 0;

  const emitirTexto = (alvo, txt) => {
    if (!txt) return;
    if (!termo || nos + 4 >= limiteNos) {
      ocultos += revelarEm(alvo, txt);
      nos += 1;
      return;
    }
    const low = txt.toLowerCase();
    let pos = 0;
    while (pos < txt.length) {
      const ach = low.indexOf(termo, pos);
      if (ach < 0) {
        ocultos += revelarEm(alvo, txt.slice(pos));
        nos += 1;
        break;
      }
      if (ach > pos) {
        ocultos += revelarEm(alvo, txt.slice(pos, ach));
        nos += 1;
      }
      const mk = document.createElement('mark');
      const idxGlobal = buscaRef ? buscaRef.total : ocorrencias;
      const ehAtual = !!(buscaRef && buscaRef.ativoIdx === idxGlobal);
      mk.className = ehAtual ? 'cod-acha atual' : 'cod-acha';
      mk.setAttribute('data-busca-idx', String(idxGlobal));
      ocultos += revelarEm(mk, txt.slice(ach, ach + termo.length));
      alvo.append(mk);
      nos += 2;
      ocorrencias += 1;
      if (buscaRef) buscaRef.total += 1;
      pos = ach + termo.length;
    }
  };

  for (const [tipo, trecho] of tokens) {
    if (!trecho) continue;
    if (!tipo || nos + 2 >= limiteNos) {
      emitirTexto(el, trecho);
    } else {
      const sp = document.createElement('span');
      sp.className = `syn-${tipo}`;
      emitirTexto(sp, trecho);
      el.append(sp);
      nos += 1;
    }
  }
  return { ocultos, nos, ocorrencias };
}

/** Cria a coluna de números de linha (`.cod-gutter`) para `n` linhas (fora do fluxo de seleção/cópia). */
export function criarGutterLinhas(qtdLinhas) {
  const gutter = document.createElement('div');
  gutter.className = 'cod-gutter';
  gutter.setAttribute('aria-hidden', 'true');
  const linhas = [];
  for (let i = 1; i <= qtdLinhas; i++) linhas.push(String(i));
  gutter.textContent = linhas.join('\n');
  return gutter;
}

/**
 * Realça o conteúdo de um `<pre>` ou `<code>` existente, preservando `textContent` exato e M-73.
 * Devolve `{ lang, linhas, ocultos, nos }`.
 */
export function realcarEmElemento(el, texto, opcoes = {}) {
  garantirCssCodigo();
  const bruto = String(texto ?? '');
  const lang = detectarLinguagem(opcoes.dica || opcoes.lang || opcoes.caminho || '', bruto);
  const linhasTok = tokenizarLinhas(bruto, lang.id);
  const limiteNos = Number.isInteger(opcoes.maxNos) ? opcoes.maxNos : Infinity;
  const frag = document.createDocumentFragment();
  let ocultos = 0;
  let nos = 0;
  for (let i = 0; i < linhasTok.length; i++) {
    if (i > 0) {
      frag.append(document.createTextNode('\n'));
      nos += 1;
    }
    const r = emitirTokens(frag, linhasTok[i], { maxNosRestantes: limiteNos - nos });
    ocultos += r.ocultos;
    nos += r.nos;
  }
  el.replaceChildren(frag);
  return { lang, linhas: linhasTok.length, ocultos, nos };
}

async function copiarTextoBotao(bt, texto) {
  const original = bt.getAttribute('data-rotulo-copiar') || bt.textContent || 'Copiar';
  bt.setAttribute('data-rotulo-copiar', original);
  const ok = () => {
    bt.textContent = 'Copiado';
    setTimeout(() => { bt.textContent = original; }, 1500);
  };
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(texto);
      ok();
    } else {
      bt.textContent = 'Não copiou';
      setTimeout(() => { bt.textContent = original; }, 1500);
    }
  } catch {
    bt.textContent = 'Não copiou';
    setTimeout(() => { bt.textContent = original; }, 1500);
  }
}

/**
 * Monta um bloco de código completo estilo leitor de código (cabeçalho + gutter + realce + quebra + copiar).
 * Usado por Markdown, Drive, Wiki e SFTP.
 */
export function montarBlocoCodigo(texto, opcoes = {}) {
  garantirCssCodigo();
  const bruto = String(texto ?? '');
  const lang = detectarLinguagem(opcoes.dica || opcoes.lang || opcoes.caminho || '', bruto);
  const linhasTok = tokenizarLinhas(bruto, lang.id);
  const qtdLinhas = linhasTok.length;
  const mostrarLinhas = opcoes.mostrarLinhas !== undefined ? !!opcoes.mostrarLinhas : qtdLinhas >= 4;
  const mostrarBarra = opcoes.mostrarBarra !== false;
  const mostrarCopiar = opcoes.mostrarCopiar !== false;
  const mostrarQuebra = opcoes.mostrarQuebra !== false;
  const limiteNos = Number.isInteger(opcoes.maxNos) ? opcoes.maxNos : Infinity;

  const corpo = document.createElement('div');
  corpo.className = mostrarLinhas ? 'cod-bloco-corpo com-linhas' : 'cod-bloco-corpo';
  corpo.setAttribute('data-tab', String(lang.tabSize || 2));
  if (opcoes.quebraInicial) corpo.setAttribute('data-quebra', '1');

  let nos = 4;
  if (mostrarLinhas) {
    corpo.append(criarGutterLinhas(qtdLinhas));
    nos += 2;
  }

  const pre = document.createElement('pre');
  pre.className = opcoes.classePre ? `cod-pre ${opcoes.classePre}` : 'cod-pre';
  if (opcoes.tabindex !== undefined) pre.setAttribute('tabindex', String(opcoes.tabindex));
  const code = document.createElement('code');
  code.setAttribute('data-lang', lang.id);

  let ocultos = 0;
  for (let i = 0; i < linhasTok.length; i++) {
    if (i > 0) {
      code.append(document.createTextNode('\n'));
      nos += 1;
    }
    const r = emitirTokens(code, linhasTok[i], { maxNosRestantes: Math.max(0, limiteNos - nos) });
    ocultos += r.ocultos;
    nos += r.nos;
  }
  pre.append(code);
  corpo.append(pre);

  const caixa = document.createElement('div');
  caixa.className = opcoes.classe ? `cod-bloco ${opcoes.classe}` : 'cod-bloco';
  caixa.setAttribute('data-lang', lang.id);
  caixa.setAttribute('data-realcado', '1');

  if (mostrarBarra) {
    const cab = document.createElement('div');
    cab.className = opcoes.classeCab ? `cod-bloco-cab ${opcoes.classeCab}` : 'cod-bloco-cab';
    const esq = h('span.cod-barra-esq',
      h('span.cod-lang', { 'data-lang-grupo': lang.grupo }, lang.rotulo),
      qtdLinhas > 1 ? h('span.cod-meta-txt', `${qtdLinhas} linhas`) : null,
    );
    const acoes = h('span.cod-bloco-acoes');
    if (mostrarQuebra) {
      const btQuebra = botao('Quebrar', {
        classe: 'fantasma pequeno',
        'aria-pressed': opcoes.quebraInicial ? 'true' : 'false',
        'data-acao': 'cod-quebra',
        title: 'Alternar quebra de linha',
      }, () => {
        const ativo = corpo.getAttribute('data-quebra') === '1';
        if (ativo) corpo.removeAttribute('data-quebra');
        else corpo.setAttribute('data-quebra', '1');
        btQuebra.setAttribute('aria-pressed', ativo ? 'false' : 'true');
      });
      acoes.append(btQuebra);
      nos += 2;
    }
    if (mostrarCopiar) {
      const btCopiar = botao('Copiar', {
        classe: 'fantasma pequeno',
        icone: 'copiar',
        rotuloAria: 'Copiar bloco de código',
        'data-acao': 'cod-copiar',
      }, () => copiarTextoBotao(btCopiar, bruto));
      acoes.append(btCopiar);
      nos += 3;
    }
    cab.append(esq, acoes);
    caixa.append(cab);
    nos += 5;
  }

  caixa.append(corpo);
  return { el: caixa, pre, code, corpo, lang, linhas: qtdLinhas, ocultos, nos };
}

/**
 * Monta tabela estruturada de diff unificado (`diff --git ...`) com realce léxico na linguagem do arquivo.
 */
export function montarDiffUnificado(textoDiff, opcoes = {}) {
  garantirCssCodigo();
  const linhas = String(textoDiff ?? '').replace(/\r\n?/g, '\n').split('\n');
  if (linhas.length > 1 && linhas[linhas.length - 1] === '') linhas.pop();
  const lang = detectarLinguagem(opcoes.caminho || opcoes.dica || '', '');
  const tab = h('div.dif-tabela', { role: 'table', 'aria-label': `Diferenças de ${opcoes.caminho || 'versão'}` });
  let numAnt = null;
  let numNov = null;
  let ocultos = 0;
  let adicionadas = 0;
  let removidas = 0;

  for (const l of linhas) {
    if (/^(diff --git |index [0-9a-f]|--- |\+\+\+ |new file|deleted file|old mode|new mode|rename from |rename to |copy from |copy to |similarity index |dissimilarity index |\\ No newline)/.test(l)) {
      const meta = h('div.dif-trecho', { role: 'row' });
      ocultos += revelarEm(meta, l);
      tab.append(meta);
      continue;
    }
    const mh = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@(.*)$/.exec(l);
    if (mh) {
      numAnt = Number(mh[1]);
      numNov = Number(mh[2]);
      const hdr = h('div.dif-trecho', { role: 'row' });
      ocultos += revelarEm(hdr, l);
      tab.append(hdr);
      continue;
    }
    if (numAnt !== null && (l.startsWith('+') || l.startsWith('-') || l.startsWith(' ') || l === '')) {
      const op = l.startsWith('+') ? 'posta' : l.startsWith('-') ? 'tirada' : 'contexto';
      if (op === 'posta') adicionadas += 1;
      else if (op === 'tirada') removidas += 1;
      const sinal = op === 'posta' ? '+' : op === 'tirada' ? '−' : ' ';
      const antTxt = op !== 'posta' ? String(numAnt++) : '';
      const novTxt = op !== 'tirada' ? String(numNov++) : '';
      const conteudo = l.length > 0 ? l.slice(1) : '';
      const sp = h('span');
      if (lang.id !== 'texto' && conteudo.length <= MAX_CHARS_LINHA) {
        const toks = tokenizarLinhas(conteudo, lang.id)[0] || [];
        ocultos += emitirTokens(sp, toks).ocultos;
      } else {
        ocultos += revelarEm(sp, conteudo);
      }
      tab.append(h(`div.dif-l.${op}`, { role: 'row' },
        h('span.n', antTxt),
        h('span.n', novTxt),
        h('span.s', sinal),
        sp,
      ));
    } else {
      const sp = h('span');
      ocultos += revelarEm(sp, l);
      tab.append(h('div.dif-l.contexto', { role: 'row' }, h('span.n', ''), h('span.n', ''), h('span.s', ' '), sp));
    }
  }
  return { el: h('div.dif.arq-ver-diff-wrap', tab), ocultos, adicionadas, removidas };
}

const EXT_POR_LANG = Object.freeze({
  markdown: 'md', html: 'html', xml: 'xml', js: 'js', jsx: 'jsx', ts: 'ts', tsx: 'tsx',
  css: 'css', rust: 'rs', go: 'go', python: 'py', c: 'c', java: 'java', php: 'php',
  ruby: 'rb', json: 'json', yaml: 'yml', toml: 'toml', ini: 'ini', sql: 'sql',
  shell: 'sh', dockerfile: 'dockerfile', makefile: 'mk', diff: 'diff', log: 'log', texto: 'txt',
});

/** Infere extensão de arquivo para download a partir da linguagem do bloco. */
export function extensaoParaLinguagem(langId, dica = '') {
  const d = String(dica || '').trim().toLowerCase().replace(/^\.+/, '');
  if (/^[a-z0-9]{1,10}$/.test(d) && d !== 'código' && d !== 'codigo' && d !== 'plaintext' && d !== 'text') {
    if (d === 'markdown') return 'md';
    if (d === 'javascript') return 'js';
    if (d === 'typescript') return 'ts';
    if (d === 'python') return 'py';
    if (d === 'rust') return 'rs';
    if (d === 'ruby') return 'rb';
    if (d === 'shell' || d === 'bash') return 'sh';
    if (d === 'yaml') return 'yml';
    return d;
  }
  return EXT_POR_LANG[langId] || 'txt';
}

export function baixarTextoComoArquivo(conteudo, nomeArquivo = 'trecho.txt') {
  if (typeof document === 'undefined' || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') return false;
  const blob = new Blob([String(conteudo ?? '')], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = String(nomeArquivo || 'trecho.txt');
  a.rel = 'noopener noreferrer';
  document.body.append(a);
  if (typeof a.click === 'function') a.click();
  a.remove();
  setTimeout(() => {
    try { URL.revokeObjectURL(url); } catch { /* ignora */ }
  }, 1000);
  return true;
}

/**
 * Pós-processador DOM (0 B na Faixa 1) para blocos `.codigo-bloco` e diffs `.dif-tabela` na conversa.
 * Mantém o botão Copiar original, adiciona linguagem formatada + Quebrar + gutter + realce léxico.
 */
export function realcarBlocosNaConversa(raiz) {
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return 0;
  let alterados = 0;

  // 1. Blocos de código na prosa (.codigo-bloco)
  for (const bloco of raiz.querySelectorAll('.codigo-bloco')) {
    const pre = bloco.querySelector('pre');
    const code = pre && pre.querySelector('code');
    if (!pre || !code) continue;
    // Se a prosa ainda está em streaming e este é o último bloco dela, aguarda fechar (dentro de um
    // item de lista o bloco não é o último filho: a cerca ainda aberta vem marcada, #105544)
    const prosaAtiva = typeof bloco.closest === 'function' ? bloco.closest('.prosa.ativa') : null;
    if (prosaAtiva && (bloco === prosaAtiva.lastElementChild || bloco.getAttribute('data-cerca-aberta') === '1')) continue;
    const texto = code.textContent || '';
    const cab = bloco.querySelector('.codigo-cab');
    const primCab = cab ? (cab.firstElementChild || (cab.children && cab.children[0])) : null;
    const rotOrig = primCab ? (cab.getAttribute('data-lang-orig') ?? primCab.textContent ?? '') : '';
    const chave = `${rotOrig}:${texto.length}:${texto.slice(0, 24)}:${texto.slice(-24)}`;
    if (bloco.getAttribute('data-realce-chave') === chave) continue;

    garantirCssCodigo();
    const dica = rotOrig.trim().toLowerCase() === 'código' ? '' : rotOrig.trim();
    const res = realcarEmElemento(code, texto, { dica });
    bloco.setAttribute('data-realce-chave', chave);
    bloco.setAttribute('data-realcado', '1');
    bloco.setAttribute('data-lang', res.lang.id);

    // Envolve <pre> em .cod-bloco-corpo com gutter quando >= 4 linhas (compatível com DOM real e dom-falso)
    let corpo = pre.parentNode && pre.parentNode.classList && pre.parentNode.classList.contains('cod-bloco-corpo')
      ? pre.parentNode
      : null;
    if (!corpo) {
      corpo = document.createElement('div');
      corpo.className = 'cod-bloco-corpo';
      const paiPre = pre.parentNode;
      if (paiPre) {
        if (typeof pre.before === 'function') pre.before(corpo);
        else if (typeof paiPre.insertBefore === 'function') paiPre.insertBefore(corpo, pre);
        else paiPre.append(corpo);
      }
      corpo.append(pre);
    }
    corpo.setAttribute('data-tab', String(res.lang.tabSize || 2));
    if (res.linhas >= 4) {
      corpo.classList.add('com-linhas');
      corpo.replaceChildren(criarGutterLinhas(res.linhas), pre);
    } else {
      corpo.classList.remove('com-linhas');
      corpo.replaceChildren(pre);
    }

    if (cab) {
      if (!cab.hasAttribute('data-lang-orig')) cab.setAttribute('data-lang-orig', rotOrig);
      const btCopiar = [...cab.querySelectorAll('button')].find((b) => !b.getAttribute('data-acao')) || null;
      const esq = h('span.cod-barra-esq',
        h('span.cod-lang', { 'data-lang-grupo': res.lang.grupo }, res.lang.rotulo),
        res.linhas >= 4 ? h('span.cod-meta-txt', `${res.linhas} linhas`) : null,
      );
      const acoes = h('span.cod-bloco-acoes');
      const ehMd = res.lang.id === 'markdown';
      const ext = extensaoParaLinguagem(res.lang.id, dica);

      const btQuebra = botao('Quebrar', {
        classe: 'fantasma pequeno',
        'aria-pressed': bloco.getAttribute('data-quebra') === '1' ? 'true' : 'false',
        'data-acao': 'cod-quebra',
        title: 'Alternar quebra de linha',
      }, () => {
        const ativo = bloco.getAttribute('data-quebra') === '1';
        if (ativo) {
          bloco.removeAttribute('data-quebra');
          corpo.removeAttribute('data-quebra');
        } else {
          bloco.setAttribute('data-quebra', '1');
          corpo.setAttribute('data-quebra', '1');
        }
        btQuebra.setAttribute('aria-pressed', ativo ? 'false' : 'true');
      });

      if (ehMd) {
        let mdBox = corpo.querySelector('.cod-md-formatado');
        const definirModoMd = async (formatado) => {
          btFmt.setAttribute('aria-pressed', formatado ? 'true' : 'false');
          btCod.setAttribute('aria-pressed', formatado ? 'false' : 'true');
          bloco.setAttribute('data-md-modo', formatado ? 'formatado' : 'codigo');
          const gutter = corpo.querySelector('.cod-gutter');
          if (formatado) {
            const mod = await import('./n3a-leitor-md.js');
            if (bloco.getAttribute('data-md-modo') !== 'formatado') return;
            corpo.classList.toggle('com-linhas', !formatado && res.linhas >= 4);
            if (!mdBox) {
              mdBox = h('div.cod-md-formatado');
              corpo.append(mdBox);
            }
            mod.renderizarBlocoMarkdown(mdBox, texto);
            mdBox.hidden = false;
            pre.hidden = true;
            if (gutter) gutter.hidden = true;
            btQuebra.hidden = true;
          } else {
            corpo.classList.toggle('com-linhas', !formatado && res.linhas >= 4);
            if (mdBox) mdBox.hidden = true;
            pre.hidden = false;
            if (gutter) gutter.hidden = false;
            btQuebra.hidden = false;
          }
        };
        const btFmt = botao('Formatado', {
          classe: 'fantasma pequeno',
          'aria-pressed': 'false',
          'data-acao': 'cod-md-formatado',
        }, () => { void definirModoMd(true); });
        const btCod = botao('Código', {
          classe: 'fantasma pequeno',
          'aria-pressed': 'true',
          'data-acao': 'cod-md-codigo',
        }, () => { void definirModoMd(false); });
        acoes.append(h('span.cod-bloco-seg', { role: 'group', 'aria-label': 'Modo de exibição' }, btFmt, btCod));
      }

      const btLeitor = botao('Abrir no leitor', {
        classe: 'fantasma pequeno',
        'data-acao': 'cod-leitor',
        title: 'Abrir em leitor amplo',
      }, () => {
        void import('./n3a-leitor-md.js').then((mod) => mod.abrirLeitorMemoria({
          titulo: ehMd ? `Markdown (${ext.toUpperCase()})` : `${res.lang.rotulo} · Trecho`,
          conteudo: texto,
          langId: res.lang.id,
          rotuloLang: res.lang.rotulo,
          extensao: ext,
          dica,
          nomeArquivo: `trecho.${ext}`,
          formatadoInicial: ehMd,
        }));
      });

      const btBaixar = botao('Baixar', {
        classe: 'fantasma pequeno',
        'data-acao': 'cod-baixar',
        title: `Baixar trecho.${ext}`,
      }, () => baixarTextoComoArquivo(texto, `trecho.${ext}`));

      acoes.append(btQuebra, btLeitor, btBaixar);
      if (btCopiar) acoes.append(btCopiar);
      cab.replaceChildren(esq, acoes);
    }
    alterados++;
  }

  // 2. Diffs de ferramenta (.bloco-fer → .dif-tabela)
  for (const tab of raiz.querySelectorAll('.dif-tabela')) {
    if (tab.getAttribute('data-realcado') === '1') continue;
    let fer = null;
    for (let p = tab.parentNode; p; p = p.parentNode) {
      if (p.classList && p.classList.contains('bloco-fer')) { fer = p; break; }
    }
    const cabFer = fer ? fer.querySelector('.bloco-fer-cab') : null;
    const camEl = cabFer ? cabFer.querySelector('.caminho') : null;
    const cam = camEl ? (camEl.textContent || '').trim() : '';
    const lang = detectarLinguagem(cam, '');
    tab.setAttribute('data-realcado', '1');
    if (lang.id === 'texto') continue;
    garantirCssCodigo();
    const linhasEl = tab.querySelectorAll('.dif-l');
    if (linhasEl.length > MAX_LINHAS_REALCE) continue;
    for (const row of linhasEl) {
      const cel = row.lastElementChild || (row.children && row.children[row.children.length - 1]);
      if (!cel) continue;
      // Preserva marcadores M-73 se já houver u-oculto
      if (cel.querySelector && cel.querySelector('.u-oculto')) continue;
      const linhaTxt = cel.textContent || '';
      if (!linhaTxt || linhaTxt.length > MAX_CHARS_LINHA) continue;
      const toks = tokenizarLinhas(linhaTxt, lang.id)[0] || [];
      cel.replaceChildren();
      emitirTokens(cel, toks);
    }
    alterados++;
  }

  return alterados;
}

