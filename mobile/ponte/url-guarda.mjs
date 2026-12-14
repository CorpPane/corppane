// Validador estrutural de URL e rotas para a casca Mobile (Sec-W2 / CM-41.2 / W-121 / M-13).
// Analisa URLs via parser estruturado WHATWG URL + validação lexical de autoridade/IDN.
// Zero uso de startsWith/hasPrefix sobre a string bruta da URL.

export const ESQUEMAS_PERIGOSOS = Object.freeze(new Set([
  'javascript:',
  'data:',
  'blob:',
  'file:',
  'intent:',
  'vbscript:',
  'about:',
]));

export const PARAMETROS_PROIBIDOS_URL = Object.freeze(new Set([
  'token',
  'access_token',
  'bearer',
  'auth',
  'authorization',
  'key',
  'secret',
  'senha',
  'password',
  'ticket',
  'bilhete',
  'refresh_token',
  'id_token',
  'jwt',
  'api_key',
  'apikey',
  'codigo_pareamento',
  'device_token',
  'orq_at',
  'orq_rt',
  'session',
  'motor_sessao',
  'motor_web',
  '__host-motor_web',
]));

const RE_CONTROLE_OU_ESPACO = /[\x00-\x20\x7f]/;
const RE_NAO_ASCII = /[^\x21-\x7e]/;
const RE_ESQUEMA_AUTORIDADE = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)/;
const RE_HOST_ASCII = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const RE_PORTA_EXPLICITA = /:([0-9]*)$/;
const RE_SEGMENTO_DOT_CODIFICADO = /(?:^|\/)(?:\.{1,2}|%2e(?:\.|%2e)?|\.%2e)(?:\/|$)/i;
const RE_BARRA_OU_CONTROLE = /\\|%5c|%2f|%00|[\x00-\x1f\x7f]/i;

function desfazerPorcento(texto) {
  return texto.replace(/\+/g, ' ').replace(/%([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

/** Normaliza um host da allowlist para ASCII DNS minúsculo estrito (sem curingas, sem porta, sem userinfo). */
export function normalizarHostPermitido(cru) {
  if (typeof cru !== 'string') return null;
  const limpo = cru.trim();
  if (!limpo || limpo.length > 253 || RE_NAO_ASCII.test(limpo) || /[A-Z]/.test(limpo)) {
    return null;
  }
  if (!RE_HOST_ASCII.test(limpo)) return null;
  return limpo;
}

/** Inspeciona estrutura bruta + parseada de uma URL HTTPS canônica (Sec-W2 / CM-41.2). */
function analisarUrlEstrutural(cru, { exigirPortaExata = '' } = {}) {
  if (typeof cru !== 'string') {
    return { ok: false, motivo: 'url_invalida' };
  }
  const s = cru;
  if (!s || s.length > 2048 || RE_CONTROLE_OU_ESPACO.test(s)) {
    return { ok: false, motivo: 'url_controle_ou_vazia' };
  }
  if (s.includes('\\')) {
    return { ok: false, motivo: 'barra_invertida_proibida' };
  }

  let parsed;
  try {
    parsed = new URL(s);
  } catch {
    return { ok: false, motivo: 'url_malformada' };
  }

  if (parsed.protocol === 'http:') {
    return { ok: false, motivo: 'esquema_http_proibido' };
  }
  if (ESQUEMAS_PERIGOSOS.has(parsed.protocol)) {
    return { ok: false, motivo: 'esquema_perigoso' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, motivo: 'esquema_proprio_proibido' };
  }

  const m = RE_ESQUEMA_AUTORIDADE.exec(s);
  if (!m) {
    return { ok: false, motivo: 'autoridade_ausente' };
  }
  const [, esquemaBruto, autoridadeBruta] = m;

  if (!autoridadeBruta) {
    return { ok: false, motivo: 'host_vazio' };
  }
  if (/[A-Z]/.test(esquemaBruto) || /[A-Z]/.test(autoridadeBruta)) {
    return { ok: false, motivo: 'maiusculas_fora_normalizacao' };
  }
  if (autoridadeBruta.includes('%')) {
    return { ok: false, motivo: 'percent_encoding_autoridade' };
  }
  if (autoridadeBruta.includes('@') || parsed.username !== '' || parsed.password !== '') {
    return { ok: false, motivo: 'userinfo_proibido' };
  }
  if (RE_NAO_ASCII.test(autoridadeBruta)) {
    return { ok: false, motivo: 'homografo_idn' };
  }

  const portaConfig = exigirPortaExata ? String(exigirPortaExata) : '';
  const portaMatch = RE_PORTA_EXPLICITA.exec(autoridadeBruta);
  // Achado #14: rejeita explicitamente dois-pontos com porta vazia (ex.: https://nucleo.exemplo:/)
  if (autoridadeBruta.includes(':')) {
    if (!portaMatch || portaMatch[1] === '' || portaConfig === '') {
      return { ok: false, motivo: 'porta_nao_permitida' };
    }
  }
  const portaBruta = portaMatch ? portaMatch[1] : '';
  const hostBruto = portaMatch ? autoridadeBruta.slice(0, portaMatch.index) : autoridadeBruta;

  if (portaBruta !== portaConfig || parsed.port !== portaConfig) {
    return { ok: false, motivo: 'porta_nao_permitida' };
  }
  if (!RE_HOST_ASCII.test(hostBruto) || parsed.hostname !== hostBruto) {
    return { ok: false, motivo: 'host_invalido' };
  }

  // Rejeita rótulo Punycode xn-- a menos que o chamador valide contra allowlist explícita
  const rotulos = parsed.hostname.split('.');
  const temPunycode = rotulos.some((r) => /^xn--/i.test(r));

  return {
    ok: true,
    url: parsed,
    host: parsed.hostname,
    porta: parsed.port,
    temPunycode,
  };
}

/**
 * Valida URL de navegação contra uma lista fechada de hosts permitidos (Sec-W2 / CM-41.2).
 * Recusa todos os 13 vetores maliciosos (sufixo, userinfo, %2e, maiúsculas, porta :444,
 * http://, javascript:, data:, blob:, file:, intent://, esquema próprio e homógrafo IDN).
 */
export function validarUrlPermitida(cru, hostsPermitidos, { portaEsperada = '' } = {}) {
  const conjunto = new Set();
  if (Array.isArray(hostsPermitidos)) {
    for (const h of hostsPermitidos) {
      const norm = normalizarHostPermitido(h);
      if (norm) conjunto.add(norm);
    }
  }
  if (conjunto.size === 0) {
    return { permitida: false, acao: 'bloquear', motivo: 'allowlist_vazia' };
  }

  const analise = analisarUrlEstrutural(cru, { exigirPortaExata: portaEsperada });
  if (!analise.ok) {
    return { permitida: false, acao: 'bloquear', motivo: analise.motivo };
  }
  if (!conjunto.has(analise.host)) {
    return {
      permitida: false,
      acao: 'bloquear',
      motivo: analise.temPunycode ? 'homografo_idn' : 'host_nao_permitido',
    };
  }
  return {
    permitida: true,
    acao: 'permitir',
    url: analise.url.href,
    host: analise.host,
    caminho: analise.url.pathname,
  };
}

/**
 * Valida URL externa para abertura em SFSafariViewController / Chrome Custom Tabs (Sec-W1 / Sec-W2).
 * Exige HTTPS estruturalmente limpo, sem userinfo, sem % na autoridade, sem homógrafo não-ASCII
 * e sem porta fora do padrão.
 */
export function validarUrlExterna(cru) {
  const analise = analisarUrlEstrutural(cru, { exigirPortaExata: '' });
  if (!analise.ok) {
    return { permitida: false, acao: 'bloquear', motivo: analise.motivo };
  }
  if (analise.temPunycode) {
    return { permitida: false, acao: 'bloquear', motivo: 'homografo_idn' };
  }
  if (
    !analise.host.includes('.') ||
    analise.host === 'localhost' ||
    /\.localhost$/.test(analise.host) ||
    /\.\d+$/.test(analise.host)
  ) {
    return { permitida: false, acao: 'bloquear', motivo: 'host_local_proibido' };
  }
  return {
    permitida: true,
    acao: 'abrir_externo',
    url: analise.url.href,
    host: analise.host,
  };
}

/** Verifica se a query string contém qualquer parâmetro proibido por S-5 / R-5 / CM-18. */
export function contemParametroProibido(queryBruta) {
  if (!queryBruta) return false;
  const limpa = queryBruta.charAt(0) === '?' ? queryBruta.slice(1) : queryBruta;
  if (!limpa) return false;
  for (const par of limpa.split('&')) {
    if (!par) continue;
    const eq = par.indexOf('=');
    const chaveBruta = eq >= 0 ? par.slice(0, eq) : par;
    const chave = desfazerPorcento(chaveBruta).trim().toLowerCase();
    if (PARAMETROS_PROIBIDOS_URL.has(chave)) return true;
  }
  return false;
}

/**
 * Valida rota relativa permitida para a ponte nativa (`api.chamar`, `api.abrirFluxo`, `arquivos.baixarRota`).
 * Permite exclusivamente `/api/v1/*` e `/api/orq/*`, bloqueando `..`, esquema, `@`, `#`, `\` e CM-18.
 */
export function validarRotaNativa(rota) {
  if (typeof rota !== 'string' || !rota || rota.length > 2048) {
    return { valida: false, motivo: 'rota_invalida' };
  }
  if (RE_BARRA_OU_CONTROLE.test(rota) || rota.includes('#') || rota.includes('@') || rota.includes('://')) {
    return { valida: false, motivo: 'rota_caractere_proibido' };
  }
  if (!/^\/api\/(?:v1|orq)\/[A-Za-z0-9._~:/@!$&'()*+,;=%?-]*$/.test(rota)) {
    return { valida: false, motivo: 'rota_fora_allowlist' };
  }
  const idxQ = rota.indexOf('?');
  const caminho = idxQ >= 0 ? rota.slice(0, idxQ) : rota;
  const query = idxQ >= 0 ? rota.slice(idxQ + 1) : '';
  if (caminho.includes('//') || RE_SEGMENTO_DOT_CODIFICADO.test(caminho)) {
    return { valida: false, motivo: 'rota_traversal' };
  }
  if (contemParametroProibido(query)) {
    return { valida: false, motivo: 'parametro_proibido' };
  }
  return { valida: true, rota, caminho, query };
}

const RE_ROTA_MIDIA_LOCAL =
  /^\/api\/v1\/(?:areas\/[A-Za-z0-9._-]{1,64}\/arquivos\/(?:conteudo|previa|miniatura|pdf\/pagina\/[1-9][0-9]{0,4})|midias\/[A-Za-z0-9_-]{22,128}(?:\/miniatura)?)$/;
/** Lados de miniatura que o servidor faz (lista fechada, igual à do servidor). */
const LADOS_MINIATURA = new Set(['256', '1024']);

/**
 * Valida rota permitida para o manipulador nativo local de mídia/PDF/prévia (W-130.1 / CM-36.2).
 * Aceita exclusivamente `{conteudo, previa, miniatura, pdf/pagina/{n}}` sob `/api/v1/areas/{area}/arquivos/`
 * e `/api/v1/midias/{id}` (opaco >= 22 chars base64url / >= 128 bits, CM-34.5) com `/miniatura` opcional.
 * Em miniatura, `lado` só pode ser 256 ou 1024 e a da mídia não aceita outro parâmetro.
 */
export function validarRotaMidiaLocal(rota) {
  const base = validarRotaNativa(rota);
  if (!base.valida) return base;
  if (!RE_ROTA_MIDIA_LOCAL.test(base.caminho)) {
    return { valida: false, motivo: 'rota_midia_fora_allowlist' };
  }
  if (/\/miniatura$/.test(base.caminho)) {
    const daMidia = /^\/api\/v1\/midias\//.test(base.caminho);
    for (const par of base.query ? base.query.split('&') : []) {
      const i = par.indexOf('=');
      const chave = i >= 0 ? par.slice(0, i) : par;
      const valor = i >= 0 ? par.slice(i + 1) : '';
      if (chave === 'lado' ? !LADOS_MINIATURA.has(valor) : daMidia || chave !== 'caminho') {
        return { valida: false, motivo: 'miniatura_parametro_invalido' };
      }
    }
  }
  return base;
}

/**
 * Valida caminho de entrada de Universal Link / App Link (Sec-W6 / CM-18 / W-129).
 * Preserva query e fragmento legítimos (ex.: `/conversas/nova#rascunho=<id>`, `/orq/por-ti?tipo=duvida&id=42`)
 * e bloqueia parâmetros proibidos `CM-18` tanto na query quanto no fragmento.
 */
export function validarCaminhoDeepLink(caminho) {
  if (typeof caminho !== 'string' || !caminho || caminho.length > 1024) {
    return { valido: false, motivo: 'caminho_invalido' };
  }
  if (RE_BARRA_OU_CONTROLE.test(caminho) || caminho.includes('@') || caminho.includes('://')) {
    return { valido: false, motivo: 'caminho_caractere_proibido' };
  }
  const idxH = caminho.indexOf('#');
  const antesHash = idxH >= 0 ? caminho.slice(0, idxH) : caminho;
  const fragmento = idxH >= 0 ? caminho.slice(idxH + 1) : '';
  const idxQ = antesHash.indexOf('?');
  const path = idxQ >= 0 ? antesHash.slice(0, idxQ) : antesHash;
  const query = idxQ >= 0 ? antesHash.slice(idxQ + 1) : '';
  if (path.includes('//') || !/^\/(?:conversas\/nova|orq\/(?:caixa|por-ti|conversas|equipe|agenda|subir)|mesa|caixa|por-ti|conversas)(?:\/[A-Za-z0-9._-]{1,128})?$/.test(path)) {
    return { valido: false, motivo: 'caminho_fora_allowlist' };
  }
  if (RE_SEGMENTO_DOT_CODIFICADO.test(path) || contemParametroProibido(query) || contemParametroProibido(fragmento)) {
    return { valido: false, motivo: 'caminho_proibido' };
  }
  const destino = `${path}${query ? `?${query}` : ''}${fragmento ? `#${fragmento}` : ''}`;
  return { valido: true, caminho: path, destino, query, fragmento };
}
