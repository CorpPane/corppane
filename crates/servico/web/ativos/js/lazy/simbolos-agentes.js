// Símbolos dos agentes (Leo): um glifo pequeno ao lado do nome do agente ou fornecedor, nas
// telas onde ele aparecia só como texto. Módulo sob demanda (fora do pacote inicial, PS-C4): quem
// usa importa daqui; as telas do pacote inicial (lista de conversas, cabeçalho, Caixa, sub chats)
// são decoradas pelo `ligarSimbolos()`, que os módulos lazy delas chamam ao ligar.
//
// Regras (CSP estrita + Trusted Types): SVG montado com createElementNS, sem HTML cru, sem style=,
// sem servidor de terceiro. Monocromático por currentColor: vale em toda paleta, clara e escura.
// O nome continua ao lado em texto; o SVG leva role="img" + aria-label + <title> com o nome.
//
// Duas opções, escolhidas aqui e não pela pessoa:
//   (A) "proprio": glifo desenhado por nós (monograma ou forma), que lembra o agente sem reproduzir
//       logotipo nenhum. É o padrão.
//   (B) "oficial": símbolo do dono, só de fonte com licença que permita redistribuir, registrada em
//       PROVENANCE.md. Em 08/12/2026 nenhum dono tinha fonte assim (ver PROVENANCE.md, "Símbolos dos
//       agentes"): OFICIAIS está vazio e (B) cai em (A) para todo id. Não preencher sem licença.

const NS = 'http://www.w3.org/2000/svg';

/** Opção em uso. `<html data-simbolos-agentes="oficial">` troca, para prints e conferência. */
export const ESTILO_PADRAO = 'proprio';
export const ESTILOS = ['proprio', 'oficial'];

/** Ids com símbolo próprio: PROVEDORES_CONHECIDOS (agentes_catalogo.rs) + deepseek. */
export const NOMES = {
  claude: 'Claude',
  codex: 'Codex',
  grok: 'Grok',
  opencode: 'opencode',
  antigravity: 'Antigravity',
  gemini: 'Gemini',
  deepseek: 'DeepSeek',
};
export const GENERICO = 'generico';

// Fornecedor (dados/agentes.toml `fornecedor`, consumo "Por origem") e nomes de executável → id.
const APELIDOS = {
  anthropic: 'claude',
  'claude-code': 'claude',
  'claude-agent-acp': 'claude',
  openai: 'codex',
  'codex-acp': 'codex',
  xai: 'grok',
  'x-ai': 'grok',
  google: 'gemini',
  'gemini-cli': 'gemini',
  'opencode-ai': 'opencode',
};

/** Id do catálogo para qualquer texto (id, fornecedor, executável, "claude 0.112"). Vazio → ''. */
export function idDoAgente(valor) {
  const s = String(valor == null ? '' : valor).trim().toLowerCase();
  if (!s) return '';
  if (NOMES[s]) return s;
  if (APELIDOS[s]) return APELIDOS[s];
  const cab = s.split(/[\s·/:@]+/).filter(Boolean)[0] || '';
  if (NOMES[cab]) return cab;
  if (APELIDOS[cab]) return APELIDOS[cab];
  for (const id of Object.keys(NOMES)) if (cab.startsWith(`${id}-`)) return id;
  return GENERICO;
}

/** Nome para leitura em voz e dica. Desconhecido → o próprio texto, ou "Agente". */
export function nomeDoAgente(valor) {
  const id = idDoAgente(valor);
  if (id && id !== GENERICO) return NOMES[id];
  const s = String(valor == null ? '' : valor).trim();
  return s || 'Agente';
}

// ---- (A) glifos próprios, viewBox 24, traço 2 ----
// Cada item: ['p', d] traço; ['c', cx, cy, r] disco cheio. Nenhum copia logotipo: monograma ou forma.
export const GLIFOS = {
  // "C" aberto com um ponto: monograma.
  claude: [['p', 'M17.5 6.6A7.6 7.6 0 1 0 17.5 17.4'], ['c', 18.2, 12, 1.8]],
  // Prompt de terminal ">_": agente de código em linha de comando.
  codex: [['p', 'M4.5 7l5 5-5 5'], ['p', 'M12 17.5h7.5']],
  // "G" com a barra para dentro: monograma.
  grok: [['p', 'M18 7.2A7.4 7.4 0 1 0 19.4 12H13']],
  // Chaves "{ }": código aberto.
  opencode: [['p', 'M9 4.5c-2 0-2.5 1-2.5 2.6v2.3c0 1.3-.7 2.2-2 2.6 1.3.4 2 1.3 2 2.6v2.3c0 1.6.5 2.6 2.5 2.6'], ['p', 'M15 4.5c2 0 2.5 1 2.5 2.6v2.3c0 1.3.7 2.2 2 2.6-1.3.4-2 1.3-2 2.6v2.3c0 1.6-.5 2.6-2.5 2.6']],
  // Um disco que flutua acima da curva: "antigravidade".
  antigravity: [['c', 12, 7.5, 3], ['p', 'M4 18.5c2.4-3 5-4.4 8-4.4s5.6 1.4 8 4.4']],
  // O sinal dos gêmeos (♊, de uso comum): duas colunas entre duas barras curvas.
  gemini: [['p', 'M5 5c4.4 1.6 9.6 1.6 14 0'], ['p', 'M5 19c4.4-1.6 9.6-1.6 14 0'], ['p', 'M9 6.4v11.2'], ['p', 'M15 6.4v11.2']],
  // Lupa sobre uma onda: "procurar fundo".
  deepseek: [['p', 'M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 1 0 0-13z'], ['p', 'M15.3 15.3L20 20'], ['p', 'M7 11.2c1.2-1.2 2.3-1.2 3.5 0s2.3 1.2 3.5 0']],
  // Genérico: um rosto de robô num quadrado arredondado.
  generico: [['p', 'M7 6.5h10a2.5 2.5 0 0 1 2.5 2.5v7a2.5 2.5 0 0 1-2.5 2.5H7A2.5 2.5 0 0 1 4.5 16V9A2.5 2.5 0 0 1 7 6.5z'], ['p', 'M12 3.5v3'], ['c', 9.3, 12.5, 1.3], ['c', 14.7, 12.5, 1.3]],
};

// ---- (B) símbolos oficiais com licença de redistribuição ----
// Formato de cada entrada: { viewBox, caminhos: [d, ...] } (preenchidos com currentColor) e a origem
// registrada em PROVENANCE.md. Vazio de propósito: nenhum dono tinha fonte com licença clara.
export const OFICIAIS = Object.freeze({});

function estiloAtual(estilo) {
  if (ESTILOS.includes(estilo)) return estilo;
  const el = typeof document !== 'undefined' && document.documentElement;
  const attr = el && typeof el.getAttribute === 'function' ? el.getAttribute('data-simbolos-agentes') : '';
  return ESTILOS.includes(attr) ? attr : ESTILO_PADRAO;
}

/** Qual desenho vale para o id na opção: ['proprio'|'oficial', id-do-glifo]. Nunca falha. */
export function desenhoDe(valor, estilo) {
  const id = idDoAgente(valor) || GENERICO;
  if (estiloAtual(estilo) === 'oficial' && OFICIAIS[id]) return ['oficial', id];
  return ['proprio', GLIFOS[id] ? id : GENERICO];
}

function el(nome, attrs) {
  const n = document.createElementNS(NS, nome);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  return n;
}

/**
 * <svg> do agente, 16 px por padrão (o CSS limita a 16–20 px). `rotulo` troca o nome acessível.
 * Id vazio ou desconhecido → glifo genérico; nunca lança.
 */
export function simboloAgente(valor, { tamanho = 16, estilo, rotulo } = {}) {
  const [fonte, id] = desenhoDe(valor, estilo);
  const nome = rotulo || nomeDoAgente(valor);
  const t = Math.min(20, Math.max(16, Number(tamanho) || 16));
  const oficial = fonte === 'oficial' ? OFICIAIS[id] : null;
  const svg = el('svg', {
    viewBox: oficial ? oficial.viewBox : '0 0 24 24', width: t, height: t, role: 'img', 'aria-label': nome,
    focusable: 'false', class: 'sim-ag', 'data-sim-agente': id, 'data-sim-fonte': fonte,
  });
  const tit = el('title', {});
  tit.textContent = nome;
  svg.append(tit);
  if (oficial) {
    for (const d of oficial.caminhos) svg.append(el('path', { d, fill: 'currentColor' }));
    return svg;
  }
  for (const [tipo, ...a] of GLIFOS[id]) {
    svg.append(tipo === 'c'
      ? el('circle', { cx: a[0], cy: a[1], r: a[2], fill: 'currentColor' })
      : el('path', { d: a[0], fill: 'none', stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
  }
  return svg;
}

let cssPedido = false;
/** Liga css/lazy/simbolos-agentes.css uma vez (tamanho, alinhamento, espaço até o nome). */
export function garantirCssSimbolos() {
  if (cssPedido || typeof document === 'undefined' || !document.head) return;
  cssPedido = true;
  if (typeof document.getElementById === 'function' && document.getElementById('css-lazy-simbolos')) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-simbolos';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/simbolos-agentes.css', import.meta.url).href;
  document.head.append(link);
}

/** <span class="sim-ag-par">: símbolo + o conteúdo de antes (texto ou nó). Sem id → só o conteúdo. */
export function comSimbolo(valor, conteudo, opcoes) {
  garantirCssSimbolos();
  const par = document.createElement('span');
  par.className = 'sim-ag-par';
  if (String(valor == null ? '' : valor).trim()) par.append(simboloAgente(valor, opcoes));
  if (conteudo !== undefined && conteudo !== null) par.append(conteudo);
  return par;
}

// ---- decoração das telas do pacote inicial ----
// Lista de conversas, cartão parado do Por ti, cabeçalho da conversa, seletor de agente da Caixa e
// da nova conversa, chips dos sub chats. O símbolo entra como irmão ANTES do elemento (que tem o
// texto regravado a cada atualização) e é trocado quando o agente muda.

const ALVOS = '.cartao-sessao .agente-nome, .porti-parada .agente-nome, .conv-meta, select[name="agente"], .ma-chip .ma-chip-nome';
const MARCA = 'data-sim-de';

function sessaoDe(no) {
  const c = no.closest && no.closest('[data-sessao], [data-abrir-sessao]');
  return c ? (c.getAttribute('data-sessao') || c.getAttribute('data-abrir-sessao')) : '';
}

/** Agente do alvo: dado estruturado (sessão, valor do seletor) ou, sem ele, a 1ª parte do texto. */
export function agenteDoAlvo(alvo, sessoes) {
  if (alvo.tagName === 'SELECT') return { valor: alvo.value || '', certo: true };
  const s = sessaoDe(alvo);
  const info = s && sessoes && typeof sessoes.get === 'function' ? sessoes.get(s) : null;
  if (info && info.agente) return { valor: String(info.agente), certo: true };
  const txt = String(alvo.textContent || '').split(' · ')[0].trim();
  if (!txt || txt.startsWith('@')) return { valor: '', certo: false };
  return { valor: txt, certo: false };
}

/** Põe, troca ou tira o símbolo antes de um alvo. Texto solto só ganha símbolo se for id conhecido. */
export function decorarAlvo(alvo, sessoes) {
  const { valor, certo } = agenteDoAlvo(alvo, sessoes);
  const id = idDoAgente(valor);
  const mostrar = id && (certo || id !== GENERICO);
  const ant = alvo.previousSibling;
  const meu = ant && ant.nodeType === 1 && ant.getAttribute && ant.getAttribute(MARCA) === '1' ? ant : null;
  if (!mostrar) { if (meu) meu.remove(); return null; }
  const [fonte, gid] = desenhoDe(valor);
  if (meu && meu.getAttribute('data-sim-agente') === gid && meu.getAttribute('data-sim-fonte') === fonte
    && meu.getAttribute('aria-label') === nomeDoAgente(valor)) return meu;
  const svg = simboloAgente(valor);
  svg.setAttribute(MARCA, '1');
  if (meu) meu.replaceWith(svg);
  else alvo.before(svg);
  return svg;
}

let observador = null;
let sessoesRef = null;

/** Decora tudo sob `raiz` (padrão: document). */
export function decorarTudo(raiz, sessoes = sessoesRef) {
  const r = raiz || (typeof document !== 'undefined' ? document : null);
  if (!r || typeof r.querySelectorAll !== 'function') return 0;
  let n = 0;
  for (const a of r.querySelectorAll(ALVOS)) if (decorarAlvo(a, sessoes)) n += 1;
  return n;
}

/**
 * Liga a decoração das telas do pacote inicial (idempotente). `sessoes` é o mapa estado.sessoes,
 * para pegar o agente da conversa sem depender do texto.
 */
export function ligarSimbolos(sessoes) {
  if (sessoes) sessoesRef = sessoes;
  if (typeof document === 'undefined' || !document.body) return false;
  garantirCssSimbolos();
  if (observador) return true;
  decorarTudo(document);
  if (typeof MutationObserver === 'undefined') return true;
  const pend = new Set();
  let agendado = false;
  const rodar = () => {
    agendado = false;
    const lote = [...pend];
    pend.clear();
    for (const no of lote) {
      if (!no.isConnected) continue;
      if (no.matches && no.matches(ALVOS)) decorarAlvo(no, sessoesRef);
      else decorarTudo(no, sessoesRef);
    }
  };
  observador = new MutationObserver((muts) => {
    for (const m of muts) {
      const t = m.target.nodeType === 1 ? m.target : m.target.parentNode;
      if (!t || (t.getAttribute && t.getAttribute(MARCA) === '1')) continue;
      const alvo = t.closest && t.closest(ALVOS);
      if (alvo) pend.add(alvo);
      for (const a of m.addedNodes || []) if (a.nodeType === 1 && !(a.getAttribute && a.getAttribute(MARCA) === '1')) pend.add(a);
    }
    if (pend.size && !agendado) { agendado = true; queueMicrotask(rodar); }
  });
  observador.observe(document.body, { childList: true, subtree: true, characterData: true });
  // trocar o agente no seletor não muda a árvore
  document.addEventListener('change', (e) => {
    const a = e.target;
    if (a && a.matches && a.matches('select[name="agente"]')) decorarAlvo(a, sessoesRef);
  }, true);
  return true;
}
