// Máscara linear de credenciais e detecção segura no chat (CONV-24 + exibição inline).
// Clean-room em JS puro (0 B na Faixa 1, CSP C-8 / Trusted Types: só h(), createElementNS e textContent).
// - Scanner estritamente linear O(n): alternação de prefixos literais + tabela ASCII Uint8Array +
//   padrões sticky `[class]*` (sem backtracking e sem alocação antes de encontrar um candidato).
// - Máscara de exibição inline nas bolhas (.balao) e fila (.fila-item .txt) com controle Mostrar/Ocultar
//   ancorado ao valor original em WeakMap (o valor nunca vai para data-*, console ou storage).
// - Cópia segura: enquanto mascarado, o DOM só contém o texto mascarado (não vaza ao copiar).

import { h } from '../dom.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const OLHO_CONTORNO = 'M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12z';
const OLHO_ABERTO = [OLHO_CONTORNO, 'M12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z'];
const OLHO_FECHADO = [OLHO_CONTORNO, 'M3 3l18 18'];

/** Caractere de máscara em monospace (1 marca por code point, mesmo avanço 1ch). */
export const CARACTERE_MASCARA = '*';
const PREFIXO_VISIVEL = 8;
const MAX_TOKEN = 4096;
const MAX_PEM_ABERTO = 8192;

// Tabela ASCII de classes de caracteres (lookup O(1) sem alocação de substring).
const FIM_AUT = 1; // / ? espaço \t \n \r " ' < > `  (tratamos '#' com distinção de porta vs senha)
const SEP_TOK = 2; // separador de token (espaços, aspas, = , ; ( ) < > [ ] { } | :)
const ID_CH = 4;   // [A-Za-z0-9_-]
const ESQ_CH = 8;  // [A-Za-z0-9+.-]
const CLASSE = new Uint8Array(128);
for (const c of ['/', '?', ' ', '\t', '\n', '\r', '"', "'", '<', '>', '`']) CLASSE[c.charCodeAt(0)] |= FIM_AUT;
for (const c of [' ', '\t', '\n', '\r', '"', "'", '`', '=', ',', ';', '(', ')', '<', '>', '[', ']', '{', '}', '|', ':']) CLASSE[c.charCodeAt(0)] |= SEP_TOK;
for (let i = 48; i <= 57; i++) CLASSE[i] |= ID_CH | ESQ_CH;
for (let i = 65; i <= 90; i++) CLASSE[i] |= ID_CH | ESQ_CH;
for (let i = 97; i <= 122; i++) CLASSE[i] |= ID_CH | ESQ_CH;
CLASSE[95] |= ID_CH; // _
CLASSE[45] |= ID_CH | ESQ_CH; // -
CLASSE[43] |= ESQ_CH; // +
CLASSE[46] |= ESQ_CH; // .

function ehSepAntes(s, ini) {
  if (ini <= 0) return true;
  const c = s.charCodeAt(ini - 1);
  return c < 128 && (CLASSE[c] & SEP_TOK) !== 0;
}

// ---------------------------------------------------------------------------
// Formatos publicados de credenciais: alternação literal-only + sticky run
// ---------------------------------------------------------------------------
const RE_INICIO_TOKEN = /sk-ant-|sk-or-v1-|sk-proj-|sk-svcacct-|sk-|AIza|gh[pousr]_|github_pat_|glpat-|npm_|hf_|AKIA|ASIA|LTAI|AKID|xox[abposr]-|(?:sk|rk)_(?:live|test)_|whsec_|gsk_|xai-|cfut_|SG\.|eyJ/g;
const RE_CORPO_TOKEN_SIMPLES = /[A-Za-z0-9_-]*/y;
const RE_CORPO_TOKEN_PONTO = /[A-Za-z0-9._-]*/y;
const RE_CORPO_BEARER = /[A-Za-z0-9._~+/=-]*/y;
const RE_CORPO_VALOR_SEM_ASPA = /[^\s"'`,;)=}\]]*/y;

const PADROES_TOKEN = [
  ['ANTHROPIC_API_KEY', /^sk-ant-[A-Za-z0-9_-]{20,}$/, false],
  ['OPENROUTER_API_KEY', /^sk-or-v1-[A-Za-z0-9]{32,}$/, false],
  ['OPENAI_API_KEY', /^sk-(?:proj-|svcacct-)[A-Za-z0-9_-]{20,}$/, false],
  // `sk-` genérico (OpenAI / DeepSeek / provedores compatíveis) exige ao menos 1 dígito
  // nos primeiros 256 caracteres para evitar falso positivo em identificadores hifenizados.
  ['OPENAI_API_KEY', /^sk-[A-Za-z0-9_-]{20,}$/, true],
  ['GOOGLE_API_KEY', /^AIza[0-9A-Za-z_-]{35}$/, false],
  ['GITHUB_TOKEN', /^(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})$/, false],
  ['GITLAB_TOKEN', /^glpat-[A-Za-z0-9_-]{20,}$/, false],
  ['NPM_TOKEN', /^npm_[A-Za-z0-9]{36,}$/, false],
  ['HUGGINGFACE_TOKEN', /^hf_[A-Za-z0-9]{30,}$/, false],
  ['AWS_ACCESS_KEY_ID', /^(?:AKIA|ASIA)[0-9A-Z]{16}$/, false],
  ['ALIBABA_ACCESS_KEY_ID', /^LTAI[A-Za-z0-9]{12,20}$/, false],
  ['TENCENT_SECRET_ID', /^AKID[A-Za-z0-9]{28,36}$/, false],
  ['SLACK_TOKEN', /^xox[abposr]-[A-Za-z0-9-]{10,}$/, false],
  ['STRIPE_SECRET_KEY', /^(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}$/, false],
  ['STRIPE_WEBHOOK_SECRET', /^whsec_[0-9A-Za-z]{24,}$/, false],
  ['GROQ_API_KEY', /^gsk_[A-Za-z0-9]{40,}$/, false],
  ['XAI_API_KEY', /^xai-[A-Za-z0-9]{40,}$/, false],
  ['CLOUDFLARE_API_TOKEN', /^cfut_[A-Za-z0-9]{30,}$/, false],
  ['SENDGRID_API_KEY', /^SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$/, false],
  ['JWT_SEGREDO', /^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}$/, false],
];

const RE_TELEGRAM = /[0-9]{8,10}:[A-Za-z0-9_-]{35}/g;
const RE_BEARER_LIT = /\bBearer[ \t]+/gi;
// Busca apenas pelas palavras-chave sensíveis (zero custo em textos sem essas palavras).
const RE_PALAVRA_SENSIVEL = /(?:password|passwd|senha|secret|api_?key|private_key|access_key|secret_key|master_key|signing_key|encryption_key|auth_token|access_token|refresh_token|session_token|bot_token|bearer_token|api_token|cookie|csrf_token|chave_secreta|chave_api|token_acesso|db_pass|smtp_pass)/gi;

const SUFIXOS_SENSIVEIS = new Set([
  'PASSWORD', 'PASSWD', 'SENHA', 'SECRET', 'API_KEY', 'APIKEY', 'PRIVATE_KEY',
  'ACCESS_KEY', 'SECRET_KEY', 'MASTER_KEY', 'SIGNING_KEY', 'ENCRYPTION_KEY',
  'AUTH_TOKEN', 'ACCESS_TOKEN', 'REFRESH_TOKEN', 'SESSION_TOKEN', 'BOT_TOKEN',
  'BEARER_TOKEN', 'API_TOKEN', 'CLIENT_SECRET', 'WEBHOOK_SECRET', 'APP_SECRET',
  'SESSION_SECRET', 'JWT_SECRET', 'COOKIE', 'SESSION_COOKIE', 'CSRF_TOKEN',
  'CHAVE_SECRETA', 'CHAVE_API', 'TOKEN_ACESSO', 'DB_PASS', 'DATABASE_PASSWORD',
  'POSTGRES_PASSWORD', 'MYSQL_PASSWORD', 'REDIS_PASSWORD', 'SMTP_PASSWORD',
  'SMTP_PASS', 'SENHA_BANCO', 'SENHA_APP', 'APP_PASSWORD',
]);

const SUFIXOS_NAO_SEGREDO = new Set([
  'NAME', 'NOME', 'ENV', 'VAR', 'FILE', 'ARQUIVO', 'PATH', 'CAMINHO', 'COUNT',
  'TOTAL', 'LEN', 'LENGTH', 'TAMANHO', 'ID', 'HEADER', 'CABECALHO', 'HINT',
  'DICA', 'TYPE', 'TIPO', 'POLICY', 'POLITICA', 'MODE', 'MODO', 'ENABLED',
  'ATIVO', 'REQUIRED', 'OBRIGATORIO', 'LABEL', 'ROTULO', 'FIELD', 'CAMPO',
  'URL', 'URI', 'ENDPOINT', 'HOST', 'PORT', 'PORTA', 'PREFIX', 'PREFIXO',
  'SUFFIX', 'SUFIXO', 'MASK', 'MASCARA', 'HASH', 'ALGO', 'ALGORITHM', 'EXPIRES',
  'TTL', 'TIMEOUT', 'USAGE', 'USO', 'STATUS', 'ESTADO',
]);

const PLACEHOLDERS_EXATOS = new Set([
  'changeme', 'change_me', 'change-me', 'example', 'exemplo', 'placeholder',
  'dummy', 'test', 'teste', 'fake', 'sample', 'amostra', 'undefined', 'null',
  'none', 'true', 'false', 'redacted', 'mascarado', 'secret', 'password',
  'senha', 'token', 'apikey', 'api_key', 'xxxxxxxx', '12345678', '123456789',
  '1234567890', '00000000', 'abcdefgh', 'qwertyui', 'password123',
]);

const NOMES_IGNORADOS_SUGESTAO = new Set([
  'AUTHORIZATION', 'BEARER', 'BASIC', 'TOKEN', 'HTTP', 'HTTPS', 'POST', 'GET',
  'PUT', 'PATCH', 'DELETE', 'CURL', 'EXPORT', 'SET', 'CONST', 'LET', 'VAR',
]);

function temDigito(s) {
  const lim = Math.min(s.length, 256);
  for (let i = 0; i < lim; i++) {
    const c = s.charCodeAt(i);
    if (c >= 48 && c <= 57) return true;
  }
  return false;
}

function casarTokenPublicado(tok) {
  if (tok.length < 14 || tok.length > MAX_TOKEN) return null;
  for (let i = 0; i < PADROES_TOKEN.length; i++) {
    const [tipo, re, exigeDigito] = PADROES_TOKEN[i];
    if (!re.test(tok)) continue;
    if (exigeDigito && !temDigito(tok)) continue;
    return tipo;
  }
  return null;
}

function normalizarNomeChave(bruto) {
  const norm = String(bruto || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64);
  if (norm.length < 2 || !/^[A-Z0-9_]{2,64}$/.test(norm)) return null;
  if (NOMES_IGNORADOS_SUGESTAO.has(norm)) return null;
  return norm;
}

function chaveEhSensivel(nomeRaw) {
  const norm = normalizarNomeChave(nomeRaw);
  if (!norm) return null;
  if (SUFIXOS_SENSIVEIS.has(norm)) return norm;
  const partes = norm.split('_').filter(Boolean);
  if (partes.length < 2) return null;
  const ult = partes[partes.length - 1];
  if (SUFIXOS_NAO_SEGREDO.has(ult)) return null;
  if (SUFIXOS_SENSIVEIS.has(ult)) return norm;
  const ult2 = `${partes[partes.length - 2]}_${ult}`;
  if (SUFIXOS_SENSIVEIS.has(ult2)) return norm;
  return null;
}

function ehPlaceholderOuTrivial(val) {
  const s = String(val || '').trim();
  if (s.length < 8 || s.length > 2048) return true;
  if (/^(?:<[^>]+>?|\{\{[^}]+(?:\}\})?|\[mascarado:[^\]]+\]?|\[REDACTED[^\]]*\]?|\$\{?[A-Za-z0-9_.]+\}?)$/i.test(s)) return true;
  if (/^[*\u2022xX._-]+$/.test(s)) return true;
  if (/^(?:process\.env\.|os\.environ|env\.|vault:|op:\/\/|pass:\/\/)/i.test(s)) return true;
  if (/^https?:\/\//i.test(s)) return true;
  const baixo = s.toLowerCase();
  if (PLACEHOLDERS_EXATOS.has(baixo)) return true;
  if (/^(?:your[_-]|seu[_-]|sua[_-]|coloque[_-]|insira[_-]|replace[_-]|example[_-]|dummy[_-]|fake[_-]|todo[_-])/i.test(baixo)) return true;
  let iguais = true;
  const c0 = s.charCodeAt(0);
  for (let i = 1; i < s.length; i++) {
    if (s.charCodeAt(i) !== c0) { iguais = false; break; }
  }
  if (iguais) return true;
  if (/^[A-Z]+(?:_[A-Z]+)+$/.test(s)) return true;
  if (/^[0-9]+$/.test(s) && s.length < 12) return true;
  return false;
}

function extrairNomeAntes(s, ini) {
  let k = ini - 1;
  if (k >= 0) {
    const q = s.charCodeAt(k);
    if (q === 34 || q === 39 || q === 96) k--;
  }
  while (k >= 0 && (s.charCodeAt(k) === 32 || s.charCodeAt(k) === 9)) k--;
  if (k < 0) return null;
  const op = s.charCodeAt(k);
  if (op !== 61 && op !== 58) return null; // = ou :
  k--;
  while (k >= 0 && (s.charCodeAt(k) === 32 || s.charCodeAt(k) === 9)) k--;
  if (k >= 0 && (s.charCodeAt(k) === 34 || s.charCodeAt(k) === 39)) k--;
  const fimNome = k + 1;
  const minIni = Math.max(0, fimNome - 64);
  while (k >= minIni) {
    const c = s.charCodeAt(k);
    if (c >= 128 || (CLASSE[c] & ID_CH) === 0) break;
    k--;
  }
  const iniNome = k + 1;
  if (fimNome - iniNome < 2) return null;
  return normalizarNomeChave(s.slice(iniNome, fimNome));
}

// Prioridade de resolução quando dois candidatos se sobrepõem (menor número vence).
const PRIORIDADE = {
  CHAVE_PRIVADA: 0,
  CREDENCIAL_URL: 1,
  TOKEN: 2,
  BEARER_TOKEN: 3,
  SEGREDO_ATRIBUIDO: 4,
};

function prioridadeDe(tipo) {
  if (tipo === 'CHAVE_PRIVADA') return PRIORIDADE.CHAVE_PRIVADA;
  if (tipo === 'CREDENCIAL_URL') return PRIORIDADE.CREDENCIAL_URL;
  if (tipo === 'BEARER_TOKEN') return PRIORIDADE.BEARER_TOKEN;
  if (tipo === 'SEGREDO_ATRIBUIDO') return PRIORIDADE.SEGREDO_ATRIBUIDO;
  return PRIORIDADE.TOKEN;
}

/**
 * Acha trechos que parecem credencial ou atribuição sensível.
 * Devolve `[{ ini, fim, tipo, modoMascara, nomeSugerido? }]` em ordem, sem sobreposição.
 * Tempo estritamente linear O(n) no tamanho do texto (sem backtracking).
 */
export function acharSegredos(texto) {
  const s = String(texto || '');
  const len = s.length;
  if (len < 8) return [];
  const achados = [];

  // 1) Blocos PEM: só indexOf (linear).
  let de = 0;
  for (;;) {
    const i = s.indexOf('-----BEGIN ', de);
    if (i < 0) break;
    const cab = s.slice(i, i + 80);
    const m = /^-----BEGIN ([A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?)-----/.exec(cab);
    if (!m) {
      de = i + 11;
      continue;
    }
    const fimMarca = `-----END ${m[1]}-----`;
    const j = s.indexOf(fimMarca, i + m[0].length);
    const fim = j < 0 ? Math.min(len, i + MAX_PEM_ABERTO) : j + fimMarca.length;
    achados.push({ ini: i, fim, tipo: 'CHAVE_PRIVADA', modoMascara: 'pem', nomeSugerido: extrairNomeAntes(s, i) || undefined });
    de = fim;
  }

  // 2) Token de bot Telegram (id:35chars). Só varre se houver ':'.
  if (s.indexOf(':') >= 0) {
    RE_TELEGRAM.lastIndex = 0;
    for (let m; (m = RE_TELEGRAM.exec(s));) {
      const ini = m.index;
      const fim = ini + m[0].length;
      if (ini > 0) {
        const ant = s.charCodeAt(ini - 1);
        if (ant >= 48 && ant <= 57) continue;
      }
      if (fim < len) {
        const dep = s.charCodeAt(fim);
        if (dep < 128 && (CLASSE[dep] & ID_CH) !== 0) continue;
      }
      achados.push({
        ini,
        fim,
        tipo: 'TELEGRAM_BOT_TOKEN',
        modoMascara: 'prefixo',
        nomeSugerido: extrairNomeAntes(s, ini) || undefined,
      });
    }
  }

  // 3) Credencial dentro de URL (esquema://usuario:senha@host ou esquema://TOKEN@host).
  // Pula instantaneamente trechos sem '@' (O(n) nativo em C++) e evita alocar strings curtas.
  let proxAt = s.indexOf('@');
  if (proxAt >= 0) {
    for (let k = Math.max(0, proxAt - MAX_TOKEN); ;) {
      const i = s.indexOf('://', k);
      if (i < 0) break;
      k = i + 3;
      if (proxAt < k) {
        proxAt = s.indexOf('@', k);
        if (proxAt < 0) break;
      }
      if (proxAt - k > MAX_TOKEN) {
        k = proxAt - MAX_TOKEN;
        continue;
      }
      const lim = Math.min(len, k + MAX_TOKEN);
      let j = k;
      let at = -1;
      let dp = -1;
      let hashPos = -1;
      for (; j < lim; j++) {
        const c = s.charCodeAt(j);
        if (c < 128 && (CLASSE[c] & FIM_AUT) !== 0) break;
        if (c === 35 && hashPos < 0) hashPos = j; // #
        if (c === 64) at = j; // @
        else if (c === 58 && dp < 0) dp = j; // primeiro :
      }
      // Se '#' apareceu antes de '@', só aceita como parte de senha colada sem percent-encode
      // quando há ':' antes do '#' e o trecho entre ':' e '#' não é apenas número de porta (host:8080#a@b).
      if (hashPos >= 0 && hashPos < at) {
        const antesHash = dp > k && dp < hashPos ? s.slice(dp + 1, hashPos) : '';
        if (!antesHash || /^[0-9]{1,5}$/.test(antesHash)) {
          k = Math.max(i + 3, j - 2);
          continue;
        }
      }
      if (at <= k) {
        k = Math.max(i + 3, j - 2);
        continue;
      }
      if (dp > k && dp < at - 1) {
        const ini = dp + 1;
        const senha = s.slice(ini, at);
        if (!/^(?:<[^>]+>|\{\{[^}]+\}\}|\[mascarado:[^\]]+\]|[*•]+)$/i.test(senha)) {
          let iniEsq = i;
          const minEsq = Math.max(0, i - 16);
          while (iniEsq > minEsq) {
            const ch = s.charCodeAt(iniEsq - 1);
            if (ch >= 128 || (CLASSE[ch] & ESQ_CH) === 0) break;
            iniEsq--;
          }
          const nomeVarUrl = extrairNomeAntes(s, iniEsq);
          achados.push({
            ini,
            fim: at,
            tipo: 'CREDENCIAL_URL',
            modoMascara: 'total',
            nomeSugerido: nomeVarUrl ? `${nomeVarUrl}_SENHA`.slice(0, 64) : undefined,
          });
        }
      } else if ((dp < 0 || dp > at) && at - k >= 14 && at - k <= MAX_TOKEN) {
        const cred = s.slice(k, at);
        if (casarTokenPublicado(cred)) {
          let iniEsq = i;
          const minEsq = Math.max(0, i - 16);
          while (iniEsq > minEsq) {
            const ch = s.charCodeAt(iniEsq - 1);
            if (ch >= 128 || (CLASSE[ch] & ESQ_CH) === 0) break;
            iniEsq--;
          }
          const nomeVarUrl = extrairNomeAntes(s, iniEsq);
          achados.push({
            ini: k,
            fim: at,
            tipo: 'CREDENCIAL_URL',
            modoMascara: 'total',
            nomeSugerido: nomeVarUrl || undefined,
          });
        }
      }
      k = j;
    }
  }

  // 4) Tokens com prefixo publicado: alternação literal-only + sticky run (zero split/alocação prévia).
  RE_INICIO_TOKEN.lastIndex = 0;
  for (let m; (m = RE_INICIO_TOKEN.exec(s));) {
    const ini = m.index;
    if (!ehSepAntes(s, ini)) continue;
    const lit = m[0];
    const comPonto = lit === 'eyJ' || lit === 'SG.';
    const reCorpo = comPonto ? RE_CORPO_TOKEN_PONTO : RE_CORPO_TOKEN_SIMPLES;
    reCorpo.lastIndex = ini;
    reCorpo.test(s);
    let fim = Math.min(reCorpo.lastIndex, ini + MAX_TOKEN + 1);
    if (comPonto) {
      while (fim > ini && s.charCodeAt(fim - 1) === 46) fim--;
    }
    const tokLen = fim - ini;
    if (tokLen < 14 || tokLen > MAX_TOKEN) {
      if (fim > RE_INICIO_TOKEN.lastIndex) RE_INICIO_TOKEN.lastIndex = fim;
      continue;
    }
    const tok = s.slice(ini, fim);
    const tipo = casarTokenPublicado(tok);
    if (tipo) {
      achados.push({
        ini,
        fim,
        tipo,
        modoMascara: 'prefixo',
        nomeSugerido: extrairNomeAntes(s, ini) || undefined,
      });
      RE_INICIO_TOKEN.lastIndex = fim;
    }
  }

  // 5) Authorization: Bearer <token> via literal + sticky run (zero backtracking).
  if (s.indexOf('Bearer') >= 0 || s.indexOf('bearer') >= 0 || s.indexOf('BEARER') >= 0) {
    RE_BEARER_LIT.lastIndex = 0;
    for (let m; (m = RE_BEARER_LIT.exec(s));) {
      const ini = RE_BEARER_LIT.lastIndex;
      RE_CORPO_BEARER.lastIndex = ini;
      RE_CORPO_BEARER.test(s);
      const fim = RE_CORPO_BEARER.lastIndex;
      const tam = fim - ini;
      if (tam >= 16 && tam <= MAX_TOKEN) {
        const val = s.slice(ini, fim);
        if (!ehPlaceholderOuTrivial(val)) {
          achados.push({ ini, fim, tipo: 'BEARER_TOKEN', modoMascara: 'prefixo' });
        }
        RE_BEARER_LIT.lastIndex = fim;
      }
    }
  }

  // 6) Atribuições nomeadas sensíveis: varre só onde há palavra-chave sensível.
  if (s.indexOf('=') >= 0 || s.indexOf(':') >= 0) {
    RE_PALAVRA_SENSIVEL.lastIndex = 0;
    for (let m; (m = RE_PALAVRA_SENSIVEL.exec(s));) {
      // Expande o identificador inteiro ao redor da palavra-chave (máx 64 chars).
      let iniId = m.index;
      const minId = Math.max(0, m.index - 64);
      while (iniId > minId) {
        const c = s.charCodeAt(iniId - 1);
        if (c >= 128 || (CLASSE[c] & ID_CH) === 0) break;
        iniId--;
      }
      let fimId = RE_PALAVRA_SENSIVEL.lastIndex;
      const maxId = Math.min(len, iniId + 64);
      while (fimId < maxId) {
        const c = s.charCodeAt(fimId);
        if (c >= 128 || (CLASSE[c] & ID_CH) === 0) break;
        fimId++;
      }
      RE_PALAVRA_SENSIVEL.lastIndex = fimId;
      // Confere delimitador à esquerda (não pode ser meio de texto colado sem fronteira).
      if (iniId > 0) {
        const ant = s.charCodeAt(iniId - 1);
        if (ant >= 128 || (CLASSE[ant] & SEP_TOK) === 0) continue;
      }
      let k = fimId;
      if (k < len && (s.charCodeAt(k) === 34 || s.charCodeAt(k) === 39)) k++;
      while (k < len && (s.charCodeAt(k) === 32 || s.charCodeAt(k) === 9)) k++;
      if (k >= len) continue;
      const op = s.charCodeAt(k);
      if (op !== 61 && op !== 58) continue; // precisa ser '=' ou ':'
      k++;
      while (k < len && (s.charCodeAt(k) === 32 || s.charCodeAt(k) === 9)) k++;
      if (k >= len) continue;

      const q = s.charCodeAt(k);
      let iniVal;
      let fimVal;
      if (q === 34 || q === 39) {
        iniVal = k + 1;
        const limV = Math.min(len, iniVal + 2048);
        let j = iniVal;
        for (; j < limV; j++) {
          const ch = s.charCodeAt(j);
          if (ch === q || ch === 10 || ch === 13) break;
        }
        if (j >= len || s.charCodeAt(j) !== q) continue;
        fimVal = j;
        RE_PALAVRA_SENSIVEL.lastIndex = j + 1;
      } else {
        iniVal = k;
        RE_CORPO_VALOR_SEM_ASPA.lastIndex = iniVal;
        RE_CORPO_VALOR_SEM_ASPA.test(s);
        fimVal = Math.min(RE_CORPO_VALOR_SEM_ASPA.lastIndex, iniVal + 2049);
        // Se terminou em '=', é outro par `KEY=KEY=` repetido (não um valor).
        if (fimVal < len && s.charCodeAt(fimVal) === 61) continue;
      }
      const tam = fimVal - iniVal;
      if (tam < 8 || tam > 2048) continue;
      const nomeNorm = chaveEhSensivel(s.slice(iniId, fimId));
      if (!nomeNorm) continue;
      const val = s.slice(iniVal, fimVal);
      if (ehPlaceholderOuTrivial(val)) continue;
      achados.push({
        ini: iniVal,
        fim: fimVal,
        tipo: 'SEGREDO_ATRIBUIDO',
        modoMascara: 'total',
        nomeSugerido: nomeNorm,
      });
      if (fimVal > RE_PALAVRA_SENSIVEL.lastIndex) RE_PALAVRA_SENSIVEL.lastIndex = fimVal;
    }
  }

  if (!achados.length) return [];

  // Ordena por início crescente e, em empate, por prioridade (PEM > URL > Token > Bearer > Atribuído) e maior alcance.
  achados.sort((a, b) => (a.ini - b.ini)
    || (prioridadeDe(a.tipo) - prioridadeDe(b.tipo))
    || ((b.fim - b.ini) - (a.fim - a.ini)));

  // Remove sobreposições preservando o vencedor de maior prioridade / início mais cedo.
  const out = [];
  for (const a of achados) {
    if (!out.length) {
      out.push(a);
      continue;
    }
    const ant = out[out.length - 1];
    if (a.ini >= ant.fim) {
      out.push(a);
    } else if (a.ini === ant.ini && prioridadeDe(a.tipo) < prioridadeDe(ant.tipo)) {
      out[out.length - 1] = a;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Formatação de máscara para exibição inline (preserva comprimento e quebras)
// ---------------------------------------------------------------------------

function mascararTrecho(s) {
  let out = '';
  for (const ch of s) {
    out += ch === '\n' || ch === '\r' ? ch : CARACTERE_MASCARA;
  }
  return out;
}

function mascararPem(s) {
  const primQuebra = s.indexOf('\n');
  if (primQuebra < 0) return mascararTrecho(s);
  const iniCorpo = primQuebra + 1;
  const ultEnd = s.lastIndexOf('\n-----END ');
  const fimCorpo = ultEnd >= iniCorpo ? ultEnd : s.length;
  return s.slice(0, iniCorpo) + mascararTrecho(s.slice(iniCorpo, fimCorpo)) + s.slice(fimCorpo);
}

/**
 * Produz a representação mascarada para desenho inline nas bolhas do chat:
 * - `pem`: mantém cabeçalho `BEGIN`, rodapé `END` e quebras de linha; mascara o miolo.
 * - `total` (senha em URL ou atribuição nomeada): mascara 100% dos caracteres.
 * - `prefixo` (chaves/tokens/JWT): mantém os primeiros 8 caracteres e mascara o resto 1:1.
 */
export function mascararExibicao(valor, modoMascara = 'prefixo') {
  const s = String(valor || '');
  if (!s) return '';
  if (modoMascara === 'pem') return mascararPem(s);
  if (modoMascara === 'total') return mascararTrecho(s);
  const cps = [...s];
  if (cps.length <= PREFIXO_VISIVEL + 2) return mascararTrecho(s);
  return cps.slice(0, PREFIXO_VISIVEL).join('') + CARACTERE_MASCARA.repeat(cps.length - PREFIXO_VISIVEL);
}

// ---------------------------------------------------------------------------
// Renderização segura no DOM das bolhas (.balao) e fila (.fila-item .txt)
// ---------------------------------------------------------------------------

// Estado guardado só em memória (WeakMap): nunca grava valor em data-* nem storage.
const estadoElemento = new WeakMap();
const estadoSegredoRun = new WeakMap();

export function garantirCssMascara() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a-mascara')) return;
  const link = h('link', {
    id: 'css-lazy-n3a-mascara',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/n3a-mascara-segredo.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

function svgOlho(caminhos) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '15');
  svg.setAttribute('height', '15');
  svg.setAttribute('class', 'n3a-seg-olho-ico');
  svg.setAttribute('aria-hidden', 'true');
  for (const d of caminhos) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}

function alternarVisibilidade(spanRun) {
  const st = estadoSegredoRun.get(spanRun);
  if (!st) return;
  const revelado = st.reveladoBruto === st.bruto;
  if (revelado) {
    st.reveladoBruto = null;
    st.elVal.textContent = st.mascarado;
    st.elVal.setAttribute('data-mascarado', '1');
    st.elBt.setAttribute('aria-pressed', 'false');
    st.elBt.setAttribute('aria-label', 'Mostrar segredo');
    st.elBt.setAttribute('title', 'Mostrar segredo');
    st.elBt.replaceChildren(svgOlho(OLHO_ABERTO));
  } else {
    st.reveladoBruto = st.bruto;
    st.elVal.textContent = st.bruto;
    st.elVal.setAttribute('data-mascarado', '0');
    st.elBt.setAttribute('aria-pressed', 'true');
    st.elBt.setAttribute('aria-label', 'Ocultar segredo');
    st.elBt.setAttribute('title', 'Ocultar segredo');
    st.elBt.replaceChildren(svgOlho(OLHO_FECHADO));
  }
}

function criarSpanSegredo(bruto, tipo, modoMascara, interativo) {
  const mascarado = mascararExibicao(bruto, modoMascara);
  const elVal = h('span.n3a-seg-val', { 'data-mascarado': '1' }, mascarado);
  const filhos = [elVal];
  let elBt = null;
  if (interativo) {
    elBt = h('button.n3a-seg-olho', {
      type: 'button',
      'aria-pressed': 'false',
      'aria-label': 'Mostrar segredo',
      title: 'Mostrar segredo',
      'data-acao': 'segredo-revelar',
    }, svgOlho(OLHO_ABERTO));
    filhos.push(elBt);
  }
  const spanRun = h('span.n3a-seg-run', { 'data-segredo': '1', 'data-tipo': tipo }, filhos);
  // Sempre registra no WeakMap (inclusive modo não-interativo) para manter mascararElemento idempotente.
  estadoSegredoRun.set(spanRun, { bruto, mascarado, reveladoBruto: null, elVal, elBt });
  if (interativo && elBt) {
    elBt.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      alternarVisibilidade(spanRun);
    });
  }
  return spanRun;
}

/**
 * Monta fragmentos DOM substituindo cada credencial reconhecida em `texto` por um trecho
 * mascarado em monospace (e botão Mostrar/Ocultar se `interativo`). Devolve `null` se não
 * houver credenciais no texto.
 */
export function construirNosMascarados(texto, { interativo = true } = {}) {
  const achados = acharSegredos(texto);
  if (!achados.length) return null;
  const nos = [];
  let ult = 0;
  for (const a of achados) {
    if (a.ini > ult) nos.push(document.createTextNode(texto.slice(ult, a.ini)));
    nos.push(criarSpanSegredo(texto.slice(a.ini, a.fim), a.tipo, a.modoMascara, interativo));
    ult = a.fim;
  }
  if (ult < texto.length) nos.push(document.createTextNode(texto.slice(ult)));
  return nos;
}

/**
 * Aplica máscara inline nos textos de um elemento (ex.: `.balao`, preservando `.balao-meta`,
 * ou `.fila-item .txt`). Idempotente: não reescreve se o conteúdo não mudou.
 */
export function mascararElemento(el, { interativo = true, preservarClasse = '' } = {}) {
  if (!el || !el.childNodes) return 0;
  const preservados = [];
  const partesTexto = [];
  let temRunAnterior = false;
  for (const no of [...el.childNodes]) {
    if (preservarClasse && no.nodeType === 1 && no.classList && no.classList.contains(preservarClasse)) {
      preservados.push(no);
      continue;
    }
    if (no.nodeType === 1 && typeof no.getAttribute === 'function' && no.getAttribute('data-segredo') === '1') {
      temRunAnterior = true;
      const st = estadoSegredoRun.get(no);
      partesTexto.push(st ? st.bruto : (no.textContent || ''));
      continue;
    }
    if (no.nodeType === 3) {
      partesTexto.push(no.data !== undefined ? no.data : (no.nodeValue || ''));
      continue;
    }
    // Se houver outro elemento desconhecido no meio, não mexe neste nó.
    return 0;
  }
  const bruto = partesTexto.join('');
  const anterior = estadoElemento.get(el);
  if (anterior && anterior.bruto === bruto && (temRunAnterior || !anterior.achados)) {
    return anterior.achados;
  }
  const nos = construirNosMascarados(bruto, { interativo });
  if (!nos) {
    estadoElemento.set(el, { bruto, achados: 0 });
    return 0;
  }
  garantirCssMascara();
  el.replaceChildren(...nos, ...preservados);
  const qtd = nos.filter((n) => n.nodeType === 1 && n.getAttribute('data-segredo') === '1').length;
  estadoElemento.set(el, { bruto, achados: qtd });
  return qtd;
}

/** Mascara todas as bolhas de mensagem do usuário (`.balao`) dentro de um container de conversa. */
export function mascararSegredosNaConversa(raiz) {
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return 0;
  let total = 0;
  for (const balao of raiz.querySelectorAll('.balao')) {
    total += mascararElemento(balao, { interativo: true, preservarClasse: 'balao-meta' });
  }
  return total;
}

/** Mascara textos da fila de mensagens pendentes (`.fila-item .txt`) sem botão de revelar. */
export function mascararSegredosNaFila(raizFila) {
  if (!raizFila || typeof raizFila.querySelectorAll !== 'function') return 0;
  let total = 0;
  for (const item of raizFila.querySelectorAll('.fila-item')) {
    const txtEl = typeof item.querySelector === 'function' ? item.querySelector('.txt') : null;
    if (txtEl) total += mascararElemento(txtEl, { interativo: false });
  }
  return total;
}
