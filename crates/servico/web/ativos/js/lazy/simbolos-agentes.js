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
//       logotipo nenhum. Reserva para id sem símbolo oficial.
//   (B) "oficial": o símbolo do agente, das versões mono de @lobehub/icons-static-svg 1.107.0 (MIT),
//       registradas em PROVENANCE.md com o sha256 de cada SVG. É o padrão desde 15/12/2026 (Leo
//       : os glifos próprios não lembravam o agente). As marcas são dos donos; aqui só dizem
//       qual agente roda, ao lado do nome.

const NS = 'http://www.w3.org/2000/svg';

/** Opção em uso. `<html data-simbolos-agentes="oficial">` troca, para prints e conferência. */
export const ESTILO_PADRAO = 'oficial';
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

// ---- (B) símbolos oficiais ----
// Formato de cada entrada: { viewBox, regra, caminhos: [d, ...] } (preenchidos com currentColor, com
// `fill-rule`/`clip-rule` = regra) e a origem registrada em PROVENANCE.md. Cópia literal do `d` de
// icons/<id>.svg de @lobehub/icons-static-svg 1.107.0 (MIT).
export const OFICIAIS = Object.freeze({
  claude: { viewBox: '0 0 24 24', regra: 'evenodd', caminhos: ['M4.709 15.955l4.72-2.647.08-.23-.08-.128H9.2l-.79-.048-2.698-.073-2.339-.097-2.266-.122-.571-.121L0 11.784l.055-.352.48-.321.686.06 1.52.103 2.278.158 1.652.097 2.449.255h.389l.055-.157-.134-.098-.103-.097-2.358-1.596-2.552-1.688-1.336-.972-.724-.491-.364-.462-.158-1.008.656-.722.881.06.225.061.893.686 1.908 1.476 2.491 1.833.365.304.145-.103.019-.073-.164-.274-1.355-2.446-1.446-2.49-.644-1.032-.17-.619a2.97 2.97 0 01-.104-.729L6.283.134 6.696 0l.996.134.42.364.62 1.414 1.002 2.229 1.555 3.03.456.898.243.832.091.255h.158V9.01l.128-1.706.237-2.095.23-2.695.08-.76.376-.91.747-.492.584.28.48.685-.067.444-.286 1.851-.559 2.903-.364 1.942h.212l.243-.242.985-1.306 1.652-2.064.73-.82.85-.904.547-.431h1.033l.76 1.129-.34 1.166-1.064 1.347-.881 1.142-1.264 1.7-.79 1.36.073.11.188-.02 2.856-.606 1.543-.28 1.841-.315.833.388.091.395-.328.807-1.969.486-2.309.462-3.439.813-.042.03.049.061 1.549.146.662.036h1.622l3.02.225.79.522.474.638-.079.485-1.215.62-1.64-.389-3.829-.91-1.312-.329h-.182v.11l1.093 1.068 2.006 1.81 2.509 2.33.127.578-.322.455-.34-.049-2.205-1.657-.851-.747-1.926-1.62h-.128v.17l.444.649 2.345 3.521.122 1.08-.17.353-.608.213-.668-.122-1.374-1.925-1.415-2.167-1.143-1.943-.14.08-.674 7.254-.316.37-.729.28-.607-.461-.322-.747.322-1.476.389-1.924.315-1.53.286-1.9.17-.632-.012-.042-.14.018-1.434 1.967-2.18 2.945-1.726 1.845-.414.164-.717-.37.067-.662.401-.589 2.388-3.036 1.44-1.882.93-1.086-.006-.158h-.055L4.132 18.56l-1.13.146-.487-.456.061-.746.231-.243 1.908-1.312-.006.006z'] },
  codex: { viewBox: '0 0 24 24', regra: 'evenodd', caminhos: ['M8.086.457a6.105 6.105 0 013.046-.415c1.333.153 2.521.72 3.564 1.7a.117.117 0 00.107.029c1.408-.346 2.762-.224 4.061.366l.063.03.154.076c1.357.703 2.33 1.77 2.918 3.198.278.679.418 1.388.421 2.126a5.655 5.655 0 01-.18 1.631.167.167 0 00.04.155 5.982 5.982 0 011.578 2.891c.385 1.901-.01 3.615-1.183 5.14l-.182.22a6.063 6.063 0 01-2.934 1.851.162.162 0 00-.108.102c-.255.736-.511 1.364-.987 1.992-1.199 1.582-2.962 2.462-4.948 2.451-1.583-.008-2.986-.587-4.21-1.736a.145.145 0 00-.14-.032c-.518.167-1.04.191-1.604.185a5.924 5.924 0 01-2.595-.622 6.058 6.058 0 01-2.146-1.781c-.203-.269-.404-.522-.551-.821a7.74 7.74 0 01-.495-1.283 6.11 6.11 0 01-.017-3.064.166.166 0 00.008-.074.115.115 0 00-.037-.064 5.958 5.958 0 01-1.38-2.202 5.196 5.196 0 01-.333-1.589 6.915 6.915 0 01.188-2.132c.45-1.484 1.309-2.648 2.577-3.493.282-.188.55-.334.802-.438.286-.12.573-.22.861-.304a.129.129 0 00.087-.087A6.016 6.016 0 015.635 2.31C6.315 1.464 7.132.846 8.086.457zm-.804 7.85a.848.848 0 00-1.473.842l1.694 2.965-1.688 2.848a.849.849 0 001.46.864l1.94-3.272a.849.849 0 00.007-.854l-1.94-3.393zm5.446 6.24a.849.849 0 000 1.695h4.848a.849.849 0 000-1.696h-4.848z'] },
  grok: { viewBox: '0 0 24 24', regra: 'evenodd', caminhos: ['M9.27 15.29l7.978-5.897c.391-.29.95-.177 1.137.272.98 2.369.542 5.215-1.41 7.169-1.951 1.954-4.667 2.382-7.149 1.406l-2.711 1.257c3.889 2.661 8.611 2.003 11.562-.953 2.341-2.344 3.066-5.539 2.388-8.42l.006.007c-.983-4.232.242-5.924 2.75-9.383.06-.082.12-.164.179-.248l-3.301 3.305v-.01L9.267 15.292M7.623 16.723c-2.792-2.67-2.31-6.801.071-9.184 1.761-1.763 4.647-2.483 7.166-1.425l2.705-1.25a7.808 7.808 0 00-1.829-1A8.975 8.975 0 005.984 5.83c-2.533 2.536-3.33 6.436-1.962 9.764 1.022 2.487-.653 4.246-2.34 6.022-.599.63-1.199 1.259-1.682 1.925l7.62-6.815'] },
  opencode: { viewBox: '0 0 24 24', regra: 'evenodd', caminhos: ['M16 6H8v12h8V6zm4 16H4V2h16v20z'] },
  antigravity: { viewBox: '0 0 24 24', regra: 'evenodd', caminhos: ['M21.751 22.607c1.34 1.005 3.35.335 1.508-1.508C17.73 15.74 18.904 1 12.037 1 5.17 1 6.342 15.74.815 21.1c-2.01 2.009.167 2.511 1.507 1.506 5.192-3.517 4.857-9.714 9.715-9.714 4.857 0 4.522 6.197 9.714 9.715z'] },
  gemini: { viewBox: '0 0 24 24', regra: 'evenodd', caminhos: ['M20.616 10.835a14.147 14.147 0 01-4.45-3.001 14.111 14.111 0 01-3.678-6.452.503.503 0 00-.975 0 14.134 14.134 0 01-3.679 6.452 14.155 14.155 0 01-4.45 3.001c-.65.28-1.318.505-2.002.678a.502.502 0 000 .975c.684.172 1.35.397 2.002.677a14.147 14.147 0 014.45 3.001 14.112 14.112 0 013.679 6.453.502.502 0 00.975 0c.172-.685.397-1.351.677-2.003a14.145 14.145 0 013.001-4.45 14.113 14.113 0 016.453-3.678.503.503 0 000-.975 13.245 13.245 0 01-2.003-.678z'] },
  deepseek: { viewBox: '0 0 24 24', regra: 'evenodd', caminhos: ['M23.748 4.482c-.254-.124-.364.113-.512.234-.051.039-.094.09-.137.136-.372.397-.806.657-1.373.626-.829-.046-1.537.214-2.163.848-.133-.782-.575-1.248-1.247-1.548-.352-.156-.708-.311-.955-.65-.172-.241-.219-.51-.305-.774-.055-.16-.11-.323-.293-.35-.2-.031-.278.136-.356.276-.313.572-.434 1.202-.422 1.84.027 1.436.633 2.58 1.838 3.393.137.093.172.187.129.323-.082.28-.18.552-.266.833-.055.179-.137.217-.329.14a5.526 5.526 0 01-1.736-1.18c-.857-.828-1.631-1.742-2.597-2.458a11.365 11.365 0 00-.689-.471c-.985-.957.13-1.743.388-1.836.27-.098.093-.432-.779-.428-.872.004-1.67.295-2.687.684a3.055 3.055 0 01-.465.137 9.597 9.597 0 00-2.883-.102c-1.885.21-3.39 1.102-4.497 2.623C.082 8.606-.231 10.684.152 12.85c.403 2.284 1.569 4.175 3.36 5.653 1.858 1.533 3.997 2.284 6.438 2.14 1.482-.085 3.133-.284 4.994-1.86.47.234.962.327 1.78.397.63.059 1.236-.03 1.705-.128.735-.156.684-.837.419-.961-2.155-1.004-1.682-.595-2.113-.926 1.096-1.296 2.746-2.642 3.392-7.003.05-.347.007-.565 0-.845-.004-.17.035-.237.23-.256a4.173 4.173 0 001.545-.475c1.396-.763 1.96-2.015 2.093-3.517.02-.23-.004-.467-.247-.588zM11.581 18c-2.089-1.642-3.102-2.183-3.52-2.16-.392.024-.321.471-.235.763.09.288.207.486.371.739.114.167.192.416-.113.603-.673.416-1.842-.14-1.897-.167-1.361-.802-2.5-1.86-3.301-3.307-.774-1.393-1.224-2.887-1.298-4.482-.02-.386.093-.522.477-.592a4.696 4.696 0 011.529-.039c2.132.312 3.946 1.265 5.468 2.774.868.86 1.525 1.887 2.202 2.891.72 1.066 1.494 2.082 2.48 2.914.348.292.625.514.891.677-.802.09-2.14.11-3.054-.614zm1-6.44a.306.306 0 01.415-.287.302.302 0 01.2.288.306.306 0 01-.31.307.303.303 0 01-.304-.308zm3.11 1.596c-.2.081-.399.151-.59.16a1.245 1.245 0 01-.798-.254c-.274-.23-.47-.358-.552-.758a1.73 1.73 0 01.016-.588c.07-.327-.008-.537-.239-.727-.187-.156-.426-.199-.688-.199a.559.559 0 01-.254-.078c-.11-.054-.2-.19-.114-.358.028-.054.16-.186.192-.21.356-.202.767-.136 1.146.016.352.144.618.408 1.001.782.391.451.462.576.685.914.176.265.336.537.445.848.067.195-.019.354-.25.452z'] },
});

// Borda direita da tinta de cada desenho, em unidades do viewBox (24), medida com getBBox no
// Chromium (meio traço incluído nos glifos próprios). Onde a tinta não chega a 24, o viewBox é
// cortado ali e o desenho encosta à direita da caixa (xMaxYMid, mesma escala): a distância até o
// nome fica a mesma em todo agente e os nomes seguem alinhados de uma linha para a outra (Leo).
export const TINTA_DIREITA = Object.freeze({
  'oficial:opencode': 20, 'oficial:gemini': 23,
  'proprio:claude': 20, 'proprio:codex': 20.5, 'proprio:grok': 20.4, 'proprio:opencode': 20.5,
  'proprio:antigravity': 21, 'proprio:gemini': 20, 'proprio:deepseek': 21, 'proprio:generico': 20.5,
});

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
  const direita = TINTA_DIREITA[`${fonte}:${id}`];
  const caixa = direita ? { viewBox: `0 0 ${direita} 24`, preserveAspectRatio: 'xMaxYMid meet' } : { viewBox: oficial ? oficial.viewBox : '0 0 24 24' };
  const svg = el('svg', {
    ...caixa, width: t, height: t, role: 'img', 'aria-label': nome,
    focusable: 'false', class: 'sim-ag', 'data-sim-agente': id, 'data-sim-fonte': fonte,
  });
  const tit = el('title', {});
  tit.textContent = nome;
  svg.append(tit);
  if (oficial) {
    const regra = oficial.regra ? { 'fill-rule': oficial.regra, 'clip-rule': oficial.regra } : {};
    for (const d of oficial.caminhos) svg.append(el('path', { d, fill: 'currentColor', ...regra }));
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
//
// Espaço até o nome (Leo): um só, --sim-ag-espaco no CSS. Quando o pai é flex ou grade em
// linha, o `gap` dele se somaria à margem; o vão do pai fica em data-sim-vao e o CSS desconta, sem
// regra por pai. O <select> vai para dentro de um span.sim-ag-campo junto com o símbolo: num rótulo
// em grade (nova conversa) o símbolo irmão caía numa linha só dele, acima do campo.

const ALVOS = '.cartao-sessao .agente-nome, .agora-cartao .agente-nome, .porti-parada .agente-nome, .conv-meta, select[name="agente"], .ma-chip .ma-chip-nome';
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

const VAO_MAX = 16;

/** Vão (column-gap, px inteiro) que o pai põe entre o símbolo e o alvo; 0 fora de flex/grade em linha. */
export function vaoDoPai(no) {
  const pai = no && no.parentElement;
  if (!pai || typeof getComputedStyle !== 'function') return 0;
  const cs = getComputedStyle(pai);
  const disp = String(cs.display || '');
  if (!/flex|grid/.test(disp)) return 0;
  if (/flex/.test(disp) && String(cs.flexDirection || '').startsWith('column')) return 0;
  const v = parseFloat(cs.columnGap);
  return Number.isFinite(v) && v > 0 ? Math.min(VAO_MAX, Math.round(v)) : 0;
}

function marcarVao(svg) {
  const v = vaoDoPai(svg);
  if (v) { if (svg.getAttribute('data-sim-vao') !== String(v)) svg.setAttribute('data-sim-vao', String(v)); }
  else if (svg.hasAttribute && svg.hasAttribute('data-sim-vao')) svg.removeAttribute('data-sim-vao');
}

/** O alvo e o símbolo dividem um span próprio (linha própria, sem quebrar no flex-wrap do pai). */
function envolverCampo(alvo, classe = 'sim-ag-campo') {
  const pai = alvo.parentElement;
  if (pai && pai.classList && pai.classList.contains(classe)) return pai;
  if (!pai) return null;
  const campo = document.createElement('span');
  campo.className = classe;
  alvo.before(campo);
  campo.append(alvo);
  return campo;
}

/** Põe, troca ou tira o símbolo antes de um alvo. Texto solto só ganha símbolo se for id conhecido. */
export function decorarAlvo(alvo, sessoes) {
  // O campo nasce já na 1ª passada, mesmo sem símbolo: mover o <select> depois tiraria o foco dele.
  if (alvo.tagName === 'SELECT') envolverCampo(alvo, 'sim-ag-campo');
  else if (alvo.matches && alvo.matches('.pedido .agente-nome')) envolverCampo(alvo, 'pedido-motor');
  else if (alvo.matches && alvo.matches('.cs-meta .agente-nome')) envolverCampo(alvo, 'cs-motor');
  if (alvo.matches && alvo.matches('.cs-meta .agente-nome')) decorarEspecialistaMeta(alvo, sessoes);
  const { valor, certo } = agenteDoAlvo(alvo, sessoes);
  const id = idDoAgente(valor);
  const mostrar = id && (certo || id !== GENERICO);
  const ant = alvo.previousSibling;
  const meu = ant && ant.nodeType === 1 && ant.getAttribute && ant.getAttribute(MARCA) === '1' ? ant : null;
  if (!mostrar) { if (meu) meu.remove(); return null; }
  const [fonte, gid] = desenhoDe(valor);
  if (meu && meu.getAttribute('data-sim-agente') === gid && meu.getAttribute('data-sim-fonte') === fonte
    && meu.getAttribute('aria-label') === nomeDoAgente(valor)) { marcarVao(meu); return meu; }
  const svg = simboloAgente(valor);
  svg.setAttribute(MARCA, '1');
  if (meu) meu.replaceWith(svg);
  else alvo.before(svg);
  marcarVao(svg);
  return svg;
}

/** Em /conversas (.cs-meta), insere .esp-id antes do símbolo/nome do motor sem pesar na Faixa 1. */
function decorarEspecialistaMeta(alvo, sessoes) {
  const meta = (alvo.closest && alvo.closest('.cs-meta')) || alvo.parentElement;
  if (!meta) return;
  const s = sessaoDe(alvo);
  const info = s && sessoes && typeof sessoes.get === 'function' ? sessoes.get(s) : null;
  const f = info && info.funcionario;
  const sl = String(f && typeof f === 'object' ? (f.slug || '') : (f || '')).trim().replace(/^@+/, '');
  const nm = String(f && typeof f === 'object' ? (f.nome || '') : '').trim();
  const rotulo = nm || (sl ? `@${sl}` : '');
  const ant = meta.querySelector('.esp-id[data-sim-esp="1"]');
  if (!rotulo) { if (ant) ant.remove(); return; }
  const sub = sl && nm && nm.toLowerCase() !== sl.toLowerCase() ? `@${sl}` : '';
  const cargo = f && typeof f === 'object' ? String(f.cargo || '').trim() : '';
  const dica = cargo ? `${rotulo} · ${cargo}` : sub ? `${rotulo} (${sub})` : rotulo;
  if (ant && ant.getAttribute('title') === dica) return;
  const span = document.createElement('span');
  span.className = 'esp-id';
  span.setAttribute('data-sim-esp', '1');
  span.setAttribute('title', dica);
  const nEl = document.createElement('span');
  nEl.className = 'esp-nome';
  nEl.textContent = rotulo;
  span.append(nEl);
  if (sub) {
    const sEl = document.createElement('span');
    sEl.className = 'esp-slug mono';
    sEl.textContent = sub;
    span.append(sEl);
  }
  const pai = alvo.parentElement;
  const ancora = pai && pai.classList && pai.classList.contains('cs-motor') ? pai : alvo;
  const ref = ancora.previousSibling && ancora.previousSibling.getAttribute && ancora.previousSibling.getAttribute(MARCA) === '1'
    ? ancora.previousSibling : ancora;
  if (ant) ant.replaceWith(span);
  else ref.before(span);
}

/** Relê o vão do pai de todo símbolo decorado (a largura da janela pode mudar o gap). */
export function revaoTudo(raiz) {
  const r = raiz || (typeof document !== 'undefined' ? document : null);
  if (!r || typeof r.querySelectorAll !== 'function') return 0;
  const lista = Array.from(r.querySelectorAll(`svg[${MARCA}="1"]`));
  for (const s of lista) marcarVao(s);
  return lista.length;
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
      for (const a of m.addedNodes || []) if (a.nodeType === 1 && !(a.getAttribute && (a.getAttribute(MARCA) === '1' || a.getAttribute('data-sim-esp') === '1'))) pend.add(a);
    }
    if (pend.size && !agendado) { agendado = true; queueMicrotask(rodar); }
  });
  observador.observe(document.body, { childList: true, subtree: true, characterData: true });
  // trocar o agente no seletor não muda a árvore
  document.addEventListener('change', (e) => {
    const a = e.target;
    if (a && a.matches && a.matches('select[name="agente"]')) decorarAlvo(a, sessoesRef);
  }, true);
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    let quadro = 0;
    window.addEventListener('resize', () => {
      if (quadro || typeof requestAnimationFrame !== 'function') return;
      quadro = requestAnimationFrame(() => { quadro = 0; revaoTudo(document); });
    });
  }
  return true;
}
