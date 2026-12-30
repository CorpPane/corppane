// Peças comuns das telas N3-B (Equipe, Agenda, Drive/Wiki/Mídia, Subir, Consumo, Máquinas, Busca).
// CSP C-8 + Trusted Types: só createElement/textContent; zero element.style, zero HTML cru (W-11, W-41).
// M-73 em todo texto que vem de fora: revelarEm + faixa de aviso quando há caractere oculto (W-58).

import { h, botao, limpar, icone } from '../dom.js';
import { estado, souAdmin, podeEscrever, emitir } from '../estado.js';
import { resolverIdSessao } from './sessao-id.js';
import { chamar, novaChave, ErroApi, mensagemAmigavel, enc } from '../api.js';
import { revelarEm } from '../revelar.js';
import { avisar } from '../dialogos.js';
import { criarAvatar, definirEstadoAvatar, CHAVES_PALETA, OLHOS, ACESSORIOS } from '../avatar.js';
import { esqueleto } from '../vistas.js';
import { txt, tempoRelativo, FMT_DATA_HORA, FMT_NUMERO } from '../util.js';
import { botaoPedirIa, pedidoInvestigarM73, pedidoCorrigirErro } from './pedir-ia.js';

// ---------- CSS sob demanda (um arquivo por área, <= 60 KiB gzip junto do JS) ----------
const RE_ESQUEMA_CSS = /^(?:https?|tauri|app|corppane|capacitor):/;
const cssCarregado = new Set();
export function garantirCss(nome) {
  if (nome !== 'base') garantirCss('base');
  if (typeof document === 'undefined' || !document.head || cssCarregado.has(nome)) return;
  if (!RE_ESQUEMA_CSS.test(import.meta.url)) return;
  const id = `css-n3b-${nome}`;
  if (document.getElementById(id)) { cssCarregado.add(nome); return; }
  let href;
  try {
    href = new URL(`../../css/lazy/n3b-${nome}.css`, import.meta.url).href;
  } catch {
    return;
  }
  cssCarregado.add(nome);
  const link = document.createElement('link');
  link.id = id;
  link.rel = 'stylesheet';
  link.href = href;
  document.head.append(link);
}

// ---------- Leitura tolerante (o backend Rust fala camelCase; o caderno, snake_case) ----------
const camel = (k) => k.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
const snake = (k) => k.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);

/** Primeiro valor não nulo entre as chaves (aceita snake_case e camelCase de cada uma). */
export function ler(o, ...chaves) {
  if (!o || typeof o !== 'object') return undefined;
  for (const k of chaves) {
    for (const c of [k, camel(k), snake(k)]) {
      if (o[c] !== undefined && o[c] !== null) return o[c];
    }
  }
  return undefined;
}

/** Lista dentro da resposta: o próprio array, `dados[chave]` ou `dados.resultado[chave]`. */
export function listaDe(d, ...chaves) {
  if (Array.isArray(d)) return d;
  if (!d || typeof d !== 'object') return [];
  for (const k of chaves) {
    const v = ler(d, k);
    if (Array.isArray(v)) return v;
  }
  if (d.resultado && typeof d.resultado === 'object') return listaDe(d.resultado, ...chaves);
  return [];
}

export const num = (v, padrao = 0) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : padrao;
};

/** Ms desde a época, segundos ou texto ISO → ms (NaN se não der). */
export function paraMs(v) {
  if (typeof v === 'number' && Number.isFinite(v)) return v < 1e11 ? v * 1000 : v;
  if (typeof v === 'string' && v.trim()) {
    if (/^\d+$/.test(v.trim())) return paraMs(Number(v));
    const t = Date.parse(v);
    return Number.isFinite(t) ? t : NaN;
  }
  return NaN;
}

export function quando(v, agora = Date.now()) {
  const ms = paraMs(v);
  if (!Number.isFinite(ms)) return '';
  return tempoRelativo(new Date(ms).toISOString(), agora);
}

export function dataHoraCurta(v) {
  const ms = paraMs(v);
  return Number.isFinite(ms) ? FMT_DATA_HORA.format(new Date(ms)) : '';
}

export const milhar = (n) => FMT_NUMERO.format(num(n));

// ---------- Texto de fora com M-73 ----------

/** <span> com o texto revelado (U+XXXX nos ocultos). Guarda o total em data-ocultos. */
export function T(valor, fallback = '', seletor = 'span') {
  const el = h(seletor);
  const total = revelarEm(el, txt(valor, fallback));
  if (total) {
    el.classList.add('n3b-tem-oculto');
    el.setAttribute('data-ocultos', String(total));
  }
  return el;
}

/** Soma dos ocultos revelados dentro de um nó (para a faixa de aviso). */
export function contarRevelados(raiz) {
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return 0;
  return raiz.querySelectorAll('.u-oculto').length;
}

/** Faixa de aviso M-73: aparece só se houver caractere oculto revelado no bloco. */
export function faixaOcultos(raiz, onde = 'neste conteúdo') {
  const n = contarRevelados(raiz);
  if (!n) return null;
  const btIa = botaoPedirIa(
    () => pedidoInvestigarM73({ origem: onde, quantidade: n }),
    { classe: 'pequeno', origem: 'm73-conteudo', rotuloAria: `Pedir pra IA investigar caracteres ocultos ${onde}` },
  );
  return h('div.n3b-faixa.vez', { role: 'note', 'data-m73': String(n) },
    icone('olho'),
    h('span', `${n} caractere${n > 1 ? 's' : ''} invisível${n > 1 ? 'is' : ''} ou de direção ${onde}, mostrado${n > 1 ? 's' : ''} como U+XXXX. Confira antes de agir.`),
    btIa ? h('div.acoes', btIa) : null,
  );
}

/** Coloca a faixa M-73 no topo de `cont` se o conteúdo tiver oculto. */
export function avisarOcultos(cont, onde) {
  const f = faixaOcultos(cont, onde);
  if (!f) return cont;
  if (typeof cont.prepend === 'function') cont.prepend(f);
  else cont.replaceChildren(f, ...cont.childNodes);
  return cont;
}

// ---------- Quem pode o quê (S-4, S-8, S-22, capacidades declaradas em sessao-web/atual) ----------

export function ehPessoa() {
  return !!(estado.eu && (estado.eu.tipo_ator === undefined || estado.eu.tipo_ator === 'pessoa'));
}

/** Administrador ou capacidade explícita em GET /api/v1/sessao-web/atual. */
export function pode(capacidade) {
  if (!estado.eu || !podeEscrever()) return false;
  const caps = estado.eu.capacidades;
  if (caps && typeof caps === 'object' && caps[capacidade] === true) return true;
  if (Array.isArray(caps) && caps.includes(capacidade)) return true;
  return souAdmin() && ehPessoa();
}

/** Decisão humana (aprovar, negar, subir, disputa): pessoa, nunca serviço (S-8/S-24). */
export function podeDecidir(capacidade) {
  return ehPessoa() && pode(capacidade);
}

// ---------- Estados explícitos (W-58: carregando, vazio, erro S-44) ----------

export function carregando(n = 3, alto = false) {
  return esqueleto(n, alto);
}

export function vazioN3b(titulo, frase, acao = null, filtrado = false, aoLimpar = null) {
  return h('div.n3b-vazio', { role: 'status', 'data-estado': filtrado ? 'vazio-filtro' : 'vazio' },
    h('h2', titulo),
    h('p.apoio', frase),
    filtrado && aoLimpar ? botao('Limpar filtros', { classe: 'pequeno' }, aoLimpar) : acao,
  );
}

/** Erro S-44 traduzido (403, 409, 503 com atalho pra Máquinas) + Tentar de novo. */
export function blocoErroN3b(e, aoTentar, contexto = '') {
  const st = e instanceof ErroApi ? e.status : 0;
  let frase = mensagemAmigavel(e);
  if (st === 403) frase = `Sem permissão${contexto ? ` para ${contexto}` : ''}. ${e.message && e.message !== 'Falha de comunicação com o servidor.' ? e.message : ''}`.trim();
  else if (st === 409) frase = `Conflito de versão: alguém mudou isso antes de ti. ${e.message || ''}`.trim();
  else if (st === 503) frase = 'A máquina que guarda isso está desligada ou fora do ar agora.';
  const cod = e instanceof ErroApi ? e.codigo : '';
  emitir('erro-tela', { onde: contexto || 'tela do CorpPane', mensagem: frase, codigo: cod, status: st, erro: e });
  return h('div.n3b-erro', { role: 'alert', 'data-estado': 'erro', 'data-status': String(st || 0) },
    h('strong', st === 403 ? 'Sem permissão' : st === 409 ? 'Conflito' : st === 503 ? 'Máquina fora do ar' : 'Não deu pra carregar'),
    h('p', frase),
    cod ? h('p.apoio.mono', `código: ${cod}`) : null,
    h('div.acoes',
      aoTentar ? botao('Tentar de novo', { classe: 'pequeno' }, aoTentar) : null,
      st === 503 ? botao('Ver Conexões › Máquinas', { classe: 'pequeno fantasma', 'data-ir': 'conexoes' }, () => irPara('conexoes', 'maquinas')) : null,
      botaoPedirIa(
        () => pedidoCorrigirErro({ onde: contexto || 'tela do CorpPane', mensagem: frase, codigo: cod, status: st }),
        { classe: 'pequeno fantasma', origem: 'erro-n3b', rotuloAria: 'Pedir pra IA investigar este erro' },
      ),
    ),
  );
}

// ---------- Cliente: rota existente (/api/orq/*) ou do caderno (/api/v1/*) ----------

export function qs(obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

export const pegar = (caminho, sinal) => chamar(caminho, { sinal });
export const mandar = (metodo, caminho, corpo = {}, chave = novaChave()) =>
  chamar(caminho, { metodo, corpo: metodo === 'DELETE' && (!corpo || !Object.keys(corpo).length) ? undefined : corpo, chave });
export { enc, novaChave };

/** Rota que o servidor ainda não tem (404/405/501 S-44): a tela diz "aguardando integração". */
/**
 * Rota ainda não ligada neste servidor: 405/501, ou 404 com `rota.inexistente` (simulado),
 * `recurso.nao_encontrado` (servidor real, api.rs) ou sem corpo JSON (404 em texto puro vira `http_404`).
 */
export function ehFaltando(e) {
  if (!(e instanceof ErroApi)) return false;
  if (e.status === 405 || e.status === 501) return true;
  return e.status === 404 && (!e.codigo || /rota|inexistente|metodo|nao_encontrad|^http_404$/.test(String(e.codigo)));
}

/**
 * Ação com Idempotency-Key estável entre tentativas da MESMA intenção (S-21): o botão fica
 * ocupado enquanto voa; erro de rede mantém a chave, sucesso ou recusa gira a chave.
 */
export function acaoIdem(bt, fn, { ok, depois } = {}) {
  let chave = novaChave();
  let voando = false;
  return async (ev) => {
    if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
    if (voando) return;
    voando = true;
    if (bt) bt.setAttribute('aria-busy', 'true');
    try {
      const r = await fn(chave);
      chave = novaChave();
      if (r !== false) {
        if (ok) avisar(typeof ok === 'function' ? ok(r) : ok);
        if (depois) await depois(r);
      }
    } catch (e) {
      if (!(e instanceof ErroApi && e.rede)) chave = novaChave();
      if (e && e.name !== 'AbortError') avisar(mensagemAmigavel(e), true);
    } finally {
      voando = false;
      if (bt) bt.removeAttribute('aria-busy');
    }
  };
}

// ---------- Componentes ----------

/** Barra de sub-vistas (tablist) com contador e setas do teclado. */
export function subAbas(rotulo, itens, atual, aoEscolher) {
  const mapa = new Map();
  const barra = h('div.sub-abas.n3b-subabas', { role: 'tablist', 'aria-label': rotulo });
  for (const [id, rot] of itens) {
    const cont = h('span.sub-cont', { hidden: true });
    const b = h('button.sub-aba', { type: 'button', role: 'tab', 'aria-selected': id === atual ? 'true' : 'false', 'data-subvista': id, tabindex: id === atual ? '0' : '-1' }, rot, cont);
    b.addEventListener('click', () => aoEscolher(id));
    b.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
      const ids = itens.map((x) => x[0]);
      const i = ids.indexOf(id);
      const prox = ids[(i + (e.key === 'ArrowRight' ? 1 : ids.length - 1)) % ids.length];
      e.preventDefault();
      aoEscolher(prox);
      const alvo = mapa.get(prox);
      if (alvo) alvo.bt.focus();
    });
    mapa.set(id, { bt: b, cont });
    barra.append(b);
  }
  return {
    el: barra,
    marcar(id) {
      for (const [k, { bt }] of mapa) {
        bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
        bt.setAttribute('tabindex', k === id ? '0' : '-1');
      }
    },
    contar(id, n) {
      const it = mapa.get(id);
      if (!it) return;
      const v = num(n);
      it.cont.textContent = v > 0 ? String(v) : '';
      it.cont.hidden = !(v > 0);
    },
  };
}

/** Controle segmentado (radiogroup) com rótulo e contador por opção. */
export function segmentado(rotulo, opcoes, atual, aoMudar) {
  const g = h('div.n3b-seg', { role: 'radiogroup', 'aria-label': rotulo });
  const bts = new Map();
  for (const [id, rot, n] of opcoes) {
    const b = h('button.n3b-seg-op', { type: 'button', role: 'radio', 'aria-checked': id === atual ? 'true' : 'false', 'data-valor': id },
      rot, n !== undefined && n !== null ? h('span.n3b-seg-n.num', String(n)) : null);
    b.addEventListener('click', () => {
      for (const [k, x] of bts) x.setAttribute('aria-checked', k === id ? 'true' : 'false');
      aoMudar(id);
    });
    bts.set(id, b);
    g.append(b);
  }
  return g;
}

/** Campo com rótulo visível (form acessível) e ajuda opcional. */
export function rotulado(rotulo, campo, ajuda = '') {
  const id = campo.id || `n3b-c-${Math.random().toString(36).slice(2, 9)}`;
  campo.id = id;
  return h('label.n3b-campo', { for: id }, h('span.n3b-campo-rot', rotulo), campo, ajuda ? h('span.apoio', ajuda) : null);
}

export function campoTexto(attrs = {}) {
  return h('input.campo', { type: 'text', autocomplete: 'off', ...attrs });
}

export function campoArea(attrs = {}) {
  return h('textarea.campo', { rows: '4', ...attrs });
}

export function seletor(opcoes, valor, attrs = {}) {
  const s = h('select.campo', attrs, opcoes.map(([v, rot]) => h('option', { value: v }, rot)));
  if (valor !== undefined && valor !== null) s.value = String(valor);
  return s;
}

/** Menu "Mais ações" acessível com <details> (fecha ao escolher ou com Escape). */
export function menuMais(rotulo, itens) {
  const d = h('details.n3b-menu');
  const sum = h('summary.botao.fantasma.pequeno.icone', { 'aria-label': rotulo, title: rotulo }, icone('mais'));
  const lista = h('div.n3b-menu-lista', { role: 'menu' });
  for (const it of itens.filter(Boolean)) {
    const [rot, fn, perigo] = it;
    const b = h(`button.n3b-menu-item${perigo ? '.perigo' : ''}`, { type: 'button', role: 'menuitem' }, rot);
    b.addEventListener('click', () => { d.open = false; fn(); });
    lista.append(b);
  }
  d.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && d.open) { e.preventDefault(); e.stopPropagation(); d.open = false; sum.focus(); }
  });
  d.append(sum, lista);
  return d;
}

/** Barra de progresso nativa (W-41: nunca element.style.width). */
export function barra(valor, max = 100, rotulo = '', faixa = '') {
  const v = Math.max(0, Math.min(num(max, 100), num(valor)));
  const p = h(`progress.n3b-prog${faixa ? `.${faixa}` : ''}`, { max: String(num(max, 100) || 100), value: String(v), 'aria-label': rotulo || undefined });
  return p;
}

/** Faixa por porcentagem: normal, atencao (>= 80), critico (>= 95). */
export function faixaUso(pct) {
  const n = num(pct);
  return n >= 95 ? 'critico' : n >= 80 ? 'atencao' : 'normal';
}

/**
 * Avatar 16×16 do funcionário (W-38). `ap` opcional sobrepõe paleta/olhos/acessório
 * (aparência salva na ficha); o estado da sessão liga o .ag-ativo quando "rodando".
 */
export function avatarDe(slug, estadoSessao = 'livre', tamanho = 'p', ap = null, rotulo = '') {
  const id = txt(slug, 'agente').replace(/^@/, '');
  const c = criarAvatar(id, estadoSessao, tamanho, rotulo || `@${id}`, { animar: estadoSessao === 'rodando' });
  aplicarAparencia(c, ap, estadoSessao);
  return c;
}

export function aplicarAparencia(casulo, ap, estadoSessao) {
  const av = casulo && casulo._av;
  if (!av || !ap || typeof ap !== 'object') return;
  const paleta = ap.paleta || ap.cor;
  const novo = { ...av.ap };
  if (CHAVES_PALETA.includes(paleta)) novo.paleta = paleta;
  if (OLHOS.includes(ap.olhos)) novo.olhos = ap.olhos;
  if (ACESSORIOS.includes(ap.acessorio)) novo.acessorio = ap.acessorio;
  av.ap = novo;
  definirEstadoAvatar(casulo, estadoSessao);
}

/** Classe pal-* que o avatar escolheu (pra pintar o céu do cartão com a mesma paleta). */
export function paletaDoAvatar(casulo) {
  const c = String((casulo && casulo.className) || '').split(/\s+/).find((x) => x.startsWith('pal-'));
  return c || 'pal-marca';
}

/** Chip "avatar + @slug" clicável (abre a ficha ou a conversa). */
export function chipAgente(slug, { estado: est = 'livre', ap = null, aoAbrir = null, nome = '' } = {}) {
  const s = txt(slug).replace(/^@/, '');
  const filhos = [avatarDe(s, est, 'pp', ap), h('span.n3b-chip-txt', nome ? T(nome) : null, h('span.mono', `@${s}`))];
  if (!aoAbrir) return h('span.n3b-chip', ...filhos);
  const b = h('button.n3b-chip.n3b-chip-bt', { type: 'button', 'data-agente': s }, ...filhos);
  b.addEventListener('click', aoAbrir);
  return b;
}

/** Selo de estado com cor por família (ok, vez, erro, neutro). */
const SELOS = {
  ok: ['no_ar', 'concluida', 'concluido', 'respondida', 'aprovada', 'ok', 'ativa', 'ligada', 'entregue', 'sucesso', 'verificada', 'conectado', 'online'],
  vez: ['espera', 'esperando', 'na_fila', 'fila', 'pendente', 'andando', 'trabalhando', 'subindo', 'rodando', 'aprendida', 'atencao', 'pronta', 'lida'],
  erro: ['bloqueada', 'falhou', 'erro', 'revertida', 'critico', 'externa', 'desconectado', 'offline', 'retirada'],
};
export function seloEstado(est, rotulo) {
  const e = txt(est).toLowerCase();
  const fam = SELOS.ok.includes(e) ? 'ok' : SELOS.vez.includes(e) ? 'vez' : SELOS.erro.includes(e) ? 'erro' : '';
  return h(`span.selo${fam ? `.${fam}` : ''}`, { 'data-estado': e }, rotulo || e.replace(/_/g, ' ') || '—');
}

/** Copia texto para a área de transferência (só por gesto do usuário). */
export async function copiar(texto, msg = 'Copiado.') {
  try {
    await navigator.clipboard.writeText(String(texto));
    avisar(msg);
  } catch {
    avisar('Não deu pra copiar: selecione e copie à mão.', true);
  }
}

/** Atualiza a URL da sub-vista sem empilhar histórico (só se a vista está na tela). */
export function trocarUrl(vista, caminho) {
  if (typeof history === 'undefined' || typeof location === 'undefined') return;
  if (estado.vista !== vista || estado.sessaoAberta) return;
  if (location.pathname !== caminho) history.replaceState(null, '', caminho);
}

/** Abre a conversa no painel direito (W-9), pelo mesmo tópico que a Caixa usa. */
export function abrirConversa(id, origem = null) {
  const s = resolverIdSessao(txt(id));
  if (s) emitir('abrir-sessao', { sessao: s, origem });
}

export function linkConversa(id, rotulo) {
  const bruto = txt(id);
  const s = resolverIdSessao(bruto);
  if (!s) return null;
  const b = h('button.n3b-link-conv', { type: 'button', 'data-abrir-sessao': s }, rotulo || `conversa #${bruto}`);
  b.addEventListener('click', () => abrirConversa(s, b));
  return b;
}

/** Navega pra outra vista (o main.js escuta 'navegar'). */
const URL_VISTA = { porti: '/por-ti', conversas: '/conversas', conexoes: '/conexoes/maquinas', apps: '/apps', navegador: '/navegador', terminal: '/terminal' };

/** URL que o rotaAtual() do main.js conhece para (vista, subvista); arquivo da VPS vira /vps/arquivo. */
export function urlDe(vista, sub = null) {
  if (vista === 'arquivos') return sub ? `/vps/arquivo?caminho=${encodeURIComponent(sub)}` : '/arquivos';
  if (vista === 'conhecimento') return sub ? `/arquivos/${sub}` : '/conhecimento';
  if (vista === 'config') return sub ? `/config/${sub}` : '/config';
  if (['equipe', 'agenda', 'subir'].includes(vista)) return sub ? `/${vista}/${sub}` : `/${vista}`;
  return URL_VISTA[vista] || '/caixa';
}

/** Navega pelo histórico: o popstate do main.js lê a URL e abre a vista (sem registro novo no pacote inicial, C-33). */
export function irPara(vista, subvista = null) {
  if (typeof history === 'undefined' || typeof dispatchEvent !== 'function') return;
  history.pushState(null, '', urlDe(vista, subvista));
  dispatchEvent(new PopStateEvent('popstate'));
}

/** Leva um pedido pronto pra Caixa e põe o texto no compositor; nada é enviado sozinho. */
export function pedidoNaCaixa(texto) {
  irPara('caixa');
  setTimeout(() => {
    const campo = typeof document !== 'undefined' && document.querySelector('#vista-caixa textarea.compor-texto');
    if (!campo) return;
    campo.value = txt(texto);
    campo.dispatchEvent(new Event('input', { bubbles: true }));
    campo.focus();
  }, 60);
}

export function cartao(seletor = 'article', attrs = {}, ...filhos) {
  return h(`${seletor}.cartao.n3b-cartao`, attrs, ...filhos);
}

export { h, botao, limpar, icone, txt, avisar };

/** Põe nós no começo (prepend, com reserva para ambientes sem ele). */
export function noInicio(pai, ...nos) {
  const vivos = nos.filter(Boolean);
  if (!pai || !vivos.length) return;
  if (typeof pai.prepend === 'function') pai.prepend(...vivos);
  else pai.replaceChildren(...vivos, ...[...pai.childNodes].filter((c) => !vivos.includes(c)));
}

/** Põe `no` logo antes de `ref` dentro de `pai` (reserva: no fim). */
export function antesDe(pai, no, ref) {
  if (!pai || !no) return;
  if (ref && typeof pai.insertBefore === 'function') pai.insertBefore(no, ref);
  else if (ref) {
    const filhos = [...pai.childNodes];
    const i = filhos.indexOf(ref);
    if (i < 0) pai.append(no);
    else pai.replaceChildren(...filhos.slice(0, i), no, ...filhos.slice(i));
  } else pai.append(no);
}
