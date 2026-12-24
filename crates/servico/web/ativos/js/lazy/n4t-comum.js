// Peças comuns das telas N4 (Apps, Conexões, Configurações e Rede; W-60, W-72..W-74).
// Só createElement/textContent (C-8, PS-C4): nada de HTML montado de texto, zero style=, zero element.style.
// Todo texto de fora passa por `seguro()` (M-73: revela U+XXXX e avisa). Segredo nunca
// fica guardado aqui: campos de senha/chave são lidos no envio e zerados logo depois.

import { h, botao, limpar } from '../dom.js';
import { emitir } from '../estado.js';
import { chamar, novaChave, ErroApi, mensagemAmigavel, ehErroImportModulo } from '../api.js';
import { abrirDialogo } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { esqueleto } from '../vistas.js';
import { txt, PRODUTO, FMT_NUMERO, FMT_DATA_HORA } from '../util.js';
import { botaoPedirIa, pedidoCorrigirErro, pedidoRecursoIndisponivel } from './pedir-ia.js';

// ---------- CSS preguiçoso (um arquivo para todas as telas N4) ----------
let cssPedido = false;
export function carregarCssN4() {
  if (cssPedido || typeof document === 'undefined' || !document.head) return;
  cssPedido = true;
  if (document.getElementById('css-lazy-n4t')) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-n4t';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/n4t.css', import.meta.url).href;
  document.head.append(link);
}

// ---------- Texto de fora (M-73) ----------
/** Texto não confiável: revela caracteres ocultos e marca o elemento com aviso. */
export function seguro(valor, fallback = '', tag = 'span') {
  const el = h(tag);
  const n = revelarEm(el, txt(valor, fallback));
  if (n > 0) {
    el.classList.add('n4t-oculto');
    el.setAttribute('title', `${n} caractere(s) oculto(s) revelado(s) como U+XXXX`);
  }
  return el;
}

/** Bloco <pre tabindex="0"> com texto revelado (registros, prévias, roteiros). */
export function preSeguro(valor, rotulo) {
  const pre = h('pre.n4t-pre', { tabindex: '0', 'aria-label': rotulo || 'Conteúdo' });
  const n = revelarEm(pre, txt(valor));
  return n > 0
    ? h('div', h('p.alerta.n4t-aviso-oculto', { role: 'note' }, `Atenção: ${n} caractere(s) oculto(s) revelado(s) como U+XXXX.`), pre)
    : pre;
}

// ---------- Formatação ----------
export function quando(v) {
  if (v === null || v === undefined || v === '') return '—';
  const ms = typeof v === 'number' ? (v < 1e12 ? v * 1000 : v) : Date.parse(v);
  if (!Number.isFinite(ms)) return '—';
  return FMT_DATA_HORA.format(new Date(ms));
}
export function num(v) {
  return Number.isFinite(Number(v)) ? FMT_NUMERO.format(Number(v)) : '—';
}
export function bytesCurto(b) {
  const n = Number(b);
  if (!Number.isFinite(n) || n < 0) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let x = n;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
  return `${x >= 10 || i === 0 ? Math.round(x) : x.toFixed(1).replace('.', ',')} ${u[i]}`;
}
export function lista(v) {
  return Array.isArray(v) ? v : [];
}
export function obj(v) {
  return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
}

// ---------- API (W-72: Idempotency-Key em toda mutação) ----------
export const enc = encodeURIComponent;
export function ler(caminho, sinal) {
  return chamar(caminho, { sinal });
}
export function mudar(metodo, caminho, corpo, chave) {
  return chamar(caminho, { metodo, corpo: corpo === undefined ? {} : corpo, chave: chave || novaChave() });
}

/** Erro S-44 em texto curto, com Retry-After quando houver. */
export function textoErro(e) {
  if (e instanceof ErroApi) {
    const cod = e.codigo && !/^http_/.test(e.codigo) ? ` (${e.codigo})` : '';
    return `${mensagemAmigavel(e)}${cod}`;
  }
  return 'Algo deu errado.';
}

/** Estado de erro S-44 (W-73) com botão "Tentar de novo". */
export function blocoErroN4(e, aoTentar) {
  if (ehErroImportModulo(e)) {
    emitir('modulo-lazy', e);
    return h('div.cartao.n4t-erro', { role: 'alert', 'data-estado': 'atualizar' },
      h('h2', `O ${PRODUTO} foi atualizado`),
      h('p', 'Esta tela precisa da versão nova do portal. Recarregue a página para continuar.'),
      h('div.acoes', botao('Recarregar a página', {
        classe: 'primario pequeno',
        icone: 'recarregar',
        'data-acao': 'recarregar-modulo-lazy',
      }, () => {
        if (typeof window !== 'undefined' && window.location && typeof window.location.reload === 'function') {
          window.location.reload();
        }
      })),
    );
  }
  const st = e instanceof ErroApi ? e.status : 0;
  const titulo = st === 403 ? 'Sem permissão para esta tela'
    : st === 409 ? 'O estado mudou enquanto você olhava'
      : st === 429 ? 'Muitas tentativas seguidas'
        : st === 503 ? 'Serviço fora do ar agora'
          : st === 404 || st === 501 ? 'Ainda não disponível neste servidor'
            : 'Não deu para carregar';
  const msg = textoErro(e);
  emitir('erro-tela', { onde: titulo, mensagem: msg, codigo: e instanceof ErroApi ? e.codigo : '', status: st, erro: e });
  const btIa = botaoPedirIa(
    () => pedidoCorrigirErro({
      onde: titulo,
      mensagem: msg,
      codigo: e instanceof ErroApi ? e.codigo : '',
      status: st,
    }),
    { classe: 'pequeno fantasma', origem: 'erro-n4', rotuloAria: 'Pedir pra IA investigar este erro' },
  );
  const acoes = aoTentar || btIa
    ? h('div.acoes',
      aoTentar ? botao('Tentar de novo', { classe: 'pequeno', icone: 'recarregar', 'data-acao': 'tentar-de-novo' }, aoTentar) : null,
      btIa,
    )
    : null;
  return h('div.cartao.n4t-erro', { role: 'alert', 'data-estado': 'erro', 'data-status': String(st) },
    h('h2', titulo),
    h('p', msg),
    acoes,
  );
}

/** Estado vazio útil (W-73), com ação real opcional. */
export function vazioN4(titulo, frase, acao) {
  return h('div.cartao.n4t-vazio', { 'data-estado': 'vazio' }, h('h2', titulo), h('p.apoio', frase), acao ? h('div.acoes', acao) : null);
}

/**
 * Recurso carregado sob demanda com os 3 estados (W-73). `buscar(sinal)` devolve os dados;
 * `desenhar(dados)` devolve nós. A vista chama `mostrar(alvo)` sempre que redesenha.
 */
export class Recurso {
  constructor(buscar, { aoMudar } = {}) {
    this.buscar = buscar;
    this.aoMudar = aoMudar || (() => {});
    this.situacao = 'inicial';
    this.dados = null;
    this.erro = null;
    this.ctl = null;
    this.geracao = 0;
  }
  zerar() {
    if (this.ctl) this.ctl.abort();
    this.ctl = null;
    this.situacao = 'inicial';
    this.dados = null;
    this.erro = null;
    this.geracao++;
  }
  async carregar(forcar = false) {
    // Erro não se recarrega sozinho: só com `forcar` (Tentar de novo, evento, recarregar) ou depois de zerar().
    // Sem isso, render → carregar → erro → aoMudar → render vira laço de pedidos contra o servidor com falha.
    if (!forcar && this.situacao !== 'inicial') return;
    if (this.ctl) this.ctl.abort();
    const ctl = typeof AbortController === 'function' ? new AbortController() : null;
    this.ctl = ctl;
    const ger = ++this.geracao;
    this.situacao = 'carregando';
    this.aoMudar();
    try {
      const d = await this.buscar(ctl ? ctl.signal : undefined);
      if (ger !== this.geracao) return;
      this.dados = d;
      this.situacao = 'ok';
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (ger !== this.geracao) return;
      this.erro = e;
      this.situacao = 'erro';
    }
    this.aoMudar();
  }
  /** Nós do estado atual. */
  render(desenhar, linhas = 2) {
    if (this.situacao === 'inicial' || this.situacao === 'carregando') {
      const esq = esqueleto(linhas);
      esq.setAttribute('data-estado', 'carregando');
      return esq;
    }
    if (this.situacao === 'erro') return blocoErroN4(this.erro, () => this.carregar(true));
    return desenhar(this.dados);
  }
}

// ---------- Controles ----------
/** Interruptor acessível (role=switch, alvo >= 40 px). */
export function interruptor(rotulo, ligado, aoMudar, opcoes = {}) {
  const b = h('button.n4t-switch', {
    type: 'button',
    role: 'switch',
    'aria-checked': ligado ? 'true' : 'false',
    'aria-label': rotulo,
    disabled: opcoes.desligado ? true : undefined,
    'data-switch': opcoes.id || undefined,
  }, h('span.n4t-switch-trilho', { 'aria-hidden': 'true' }, h('span.n4t-switch-bola')));
  b.addEventListener('click', async () => {
    const novo = b.getAttribute('aria-checked') !== 'true';
    b.disabled = true;
    try {
      const ok = await aoMudar(novo);
      if (ok !== false) b.setAttribute('aria-checked', novo ? 'true' : 'false');
    } finally {
      if (!opcoes.desligado) b.disabled = false;
    }
  });
  return b;
}

/** Controle segmentado (radiogroup) com setas de teclado. */
export function segmentos(rotulo, opcoes, atual, aoEscolher, id) {
  const grupo = h('div.n4t-seg', { role: 'radiogroup', 'aria-label': rotulo, 'data-seg': id || undefined });
  const botoes = opcoes.map(([valor, texto]) => {
    const b = h('button.n4t-seg-op', {
      type: 'button',
      role: 'radio',
      'aria-checked': valor === atual ? 'true' : 'false',
      tabindex: valor === atual ? '0' : '-1',
      'data-valor': valor,
    }, texto);
    b.addEventListener('click', () => marcar(valor, true));
    return b;
  });
  let atualSel = atual;
  function pintar(valor) {
    for (const x of botoes) {
      const sel = x.getAttribute('data-valor') === valor;
      x.setAttribute('aria-checked', sel ? 'true' : 'false');
      x.setAttribute('tabindex', sel ? '0' : '-1');
    }
  }
  // aoEscolher pode vetar (false ou null, direto ou em Promise: cancelou ou falhou): a seleção volta à anterior.
  function marcar(valor, avisarMudanca) {
    const antes = atualSel;
    atualSel = valor;
    pintar(valor);
    if (!avisarMudanca) return;
    const r = aoEscolher(valor);
    const voltar = () => { if (atualSel === valor) { atualSel = antes; pintar(antes); } };
    if (r === false || r === null) voltar();
    else if (r && typeof r.then === 'function') r.then((ok) => { if (ok === false || ok === null) voltar(); }, voltar);
  }
  grupo.addEventListener('keydown', (e) => {
    if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) return;
    const i = botoes.findIndex((x) => x.getAttribute('aria-checked') === 'true');
    const passo = e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 1;
    const prox = botoes[(i + passo + botoes.length) % botoes.length];
    e.preventDefault();
    prox.focus();
    marcar(prox.getAttribute('data-valor'), true);
  });
  limpar(grupo, ...botoes);
  return grupo;
}

/** Abas internas (tablist) de uma seção: devolve { barra, definir }. */
export function abasInternas(rotulo, itens, atual, aoTrocar, prefixo = 'n4t') {
  const mapa = new Map();
  const barra = h('div.sub-abas.n4t-abas', { role: 'tablist', 'aria-label': rotulo },
    itens.map(([id, texto, cont]) => {
      const b = h('button.sub-aba', {
        type: 'button', role: 'tab', 'aria-selected': id === atual ? 'true' : 'false', [`data-${prefixo}-aba`]: id,
      }, texto, cont ? h('span.sub-cont.n4t-cont', String(cont)) : null);
      b.addEventListener('click', () => aoTrocar(id));
      mapa.set(id, b);
      return b;
    }));
  return {
    barra,
    definir(id) { for (const [k, b] of mapa) b.setAttribute('aria-selected', k === id ? 'true' : 'false'); },
  };
}

/** Tabela acessível (rolagem própria no mobile, sem empurrar a página). */
export function tabela(rotulo, cabecalhos, linhas, classe = '') {
  return h(`div.n4t-tabela-wrap${classe ? '.' + classe : ''}`, { role: 'region', 'aria-label': rotulo, tabindex: '0' },
    h('table.n4t-tabela',
      h('thead', h('tr', cabecalhos.map((c) => h('th', { scope: 'col' }, c)))),
      h('tbody', linhas.length ? linhas : h('tr', h('td', { colspan: String(cabecalhos.length) }, 'Nada por aqui ainda.'))),
    ),
  );
}

/** Barra de uso em <progress> com faixa visual (normal, >= 80 atenção, >= 95 crítico). */
export function barraUso(rotulo, valor, maximo = 100, detalhe, { compacto = false } = {}) {
  const v = Math.max(0, Number(valor) || 0);
  const m = Math.max(1, Number(maximo) || 100);
  const pct = Math.min(100, Math.round((v / m) * 100));
  const faixa = pct >= 95 ? 'critico' : pct >= 80 ? 'atencao' : 'normal';
  // `compacto` (cartão de conta, #104674): o detalhe vai na linha do rótulo e a barra fica logo
  // abaixo, sem linha própria para o detalhe entre uma janela e a seguinte.
  return h(`div.n4t-uso${compacto ? '.n4t-uso-compacto' : ''}`, { 'data-faixa': faixa },
    h('div.n4t-uso-cab', h('span', rotulo), compacto && detalhe ? h('span.n4t-uso-det', detalhe) : null, h('span.num', `${pct}%`)),
    h('progress.n4t-progresso', { value: String(Math.min(v, m)), max: String(m), 'aria-label': `${rotulo}: ${pct}%`, 'data-faixa': faixa }),
    detalhe && !compacto ? h('div.apoio', detalhe) : null,
  );
}

/** Contagem regressiva ao vivo até `ate` (s ou ms). Para sozinha ao sair do DOM. */
export function contagem(ate, aoAcabar) {
  const alvo = typeof ate === 'number' ? (ate < 1e12 ? ate * 1000 : ate) : Date.parse(ate);
  const el = h('span.num.n4t-contagem', { role: 'timer', 'aria-live': 'off' });
  let id = null;
  const tick = () => {
    const resta = Math.max(0, Math.round((alvo - Date.now()) / 1000));
    el.textContent = `${Math.floor(resta / 60)}:${String(resta % 60).padStart(2, '0')}`;
    el.setAttribute('data-resta', String(resta));
    if (resta <= 0 || (id !== null && !el.isConnected)) {
      if (id !== null) clearInterval(id);
      id = null;
      if (resta <= 0 && aoAcabar) aoAcabar();
    }
  };
  tick();
  if (Number.isFinite(alvo) && alvo > Date.now()) id = setInterval(tick, 1000);
  return el;
}

/** Avatar quadrado de iniciais (sem canvas) para pessoas e agentes em listas longas. */
export function iniciais(nome) {
  const base = txt(nome).replace(/^@/, '').trim();
  const partes = base.split(/[\s._-]+/).filter(Boolean);
  const ini = (partes[0] || '?').slice(0, 1) + (partes[1] || '').slice(0, 1);
  return h('span.n4t-ini', { 'aria-hidden': 'true' }, ini.toUpperCase());
}

/** Pilha de agentes (@slug), no máximo 4 visíveis. */
export function pilhaAgentes(slugs) {
  const l = lista(slugs).map((s) => txt(s)).filter(Boolean);
  if (!l.length) return h('span.apoio', 'ninguém usa ainda');
  return h('span.n4t-pilha', { 'aria-label': `Usada por ${l.map((s) => '@' + s).join(', ')}` },
    l.slice(0, 4).map((s) => h('span.n4t-pilha-item', { title: `@${s}` }, iniciais(s))),
    l.length > 4 ? h('span.apoio', `+${l.length - 4}`) : null,
  );
}

/** Seletor <select> com rótulo. */
export function seletor(rotulo, opcoes, atual, attrs = {}) {
  const el = h('select.campo', { 'aria-label': rotulo, ...attrs },
    opcoes.map(([v, t]) => h('option', { value: v, selected: v === atual ? true : undefined }, t)));
  if (atual !== undefined && atual !== null) el.value = String(atual);
  return el;
}

/**
 * Diálogo com formulário. `campos` são nós; `enviar()` devolve true para fechar.
 * Erros S-44 aparecem no próprio diálogo, sem perder o que foi digitado.
 */
export function dialogoForm({ titulo, corpo, rotuloOk = 'Salvar', rotuloEnviando = 'Salvando…', perigo = false, enviar, classe = '', mostrarCancelar = true }) {
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  const btOk = botao(rotuloOk, { classe: perigo ? 'perigo' : 'primario', 'data-acao': 'dialogo-ok' });
  const dlg = abrirDialogo({
    titulo,
    classe: `n4t-dlg${classe ? ' ' + classe : ''}`.replace(/ /g, '.'),
    corpo: [h('div.form-grade', ...[].concat(corpo), erro)],
    rodape: mostrarCancelar ? [botao('Cancelar', { 'data-acao': 'dialogo-cancelar' }, () => dlg.close()), btOk] : [btOk],
  });
  btOk.addEventListener('click', async () => {
    btOk.disabled = true;
    btOk.setAttribute('aria-busy', 'true');
    const rotuloOriginal = btOk.textContent;
    btOk.textContent = rotuloEnviando;
    erro.hidden = true;
    try {
      const ok = await enviar();
      if (ok !== false) dlg.close();
    } catch (e) {
      erro.hidden = false;
      erro.textContent = typeof e === 'string' ? e : textoErro(e);
      if (typeof erro.scrollIntoView === 'function') erro.scrollIntoView({ block: 'nearest' });
    } finally {
      btOk.disabled = false;
      btOk.removeAttribute('aria-busy');
      btOk.textContent = rotuloOriginal;
    }
  });
  return dlg;
}

/**
 * Campo de segredo (cartão seguro, W-58/W-67): type=password, autocomplete=new-password,
 * sem spellcheck. `lerEZerar()` devolve o valor e apaga o campo na hora.
 */
export function campoSegredo(rotulo, nome = 'segredo') {
  const inp = h('input.campo.n4t-segredo', {
    type: 'password', autocomplete: 'new-password', spellcheck: 'false', autocapitalize: 'none',
    'aria-label': rotulo, name: nome, 'data-segredo': '1',
  });
  return {
    el: h('label.rotulo', rotulo, inp),
    input: inp,
    lerEZerar() {
      const v = inp.value;
      inp.value = '';
      return v;
    },
  };
}

/**
 * Confirmação destrutiva: o botão só libera quando o texto digitado bate (opcional).
 * Resolve true/false.
 */
export function confirmarDestrutivo({ titulo, texto, rotuloOk = 'Apagar', digitar }) {
  return new Promise((resolver) => {
    let ok = false;
    const inp = digitar ? h('input.campo', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': `Digite ${digitar} para confirmar` }) : null;
    const btOk = botao(rotuloOk, { classe: 'perigo', 'data-confirmar': '', disabled: digitar ? true : undefined }, () => {
      ok = true;
      dlg.close();
    });
    if (inp) inp.addEventListener('input', () => { btOk.disabled = inp.value.trim() !== digitar; });
    const dlg = abrirDialogo({
      titulo,
      corpo: [h('p', texto), inp ? h('label.rotulo', ['Para confirmar, digite ', h('code', digitar)], inp) : null],
      rodape: [botao('Cancelar', {}, () => dlg.close()), btOk],
      aoFechar: () => resolver(ok),
    });
  });
}

/**
 * Botão de dois cliques (S-24): o 1º arma por `janelaMs` mostrando `rotuloArmado`;
 * só o 2º dentro da janela chama `aoConfirmar`.
 */
/**
 * Ação sem consumidor no servidor (ROTAS-FALTANDO-N4T.md §1, "fora de onda, escopo com o Leo"):
 * o botão fica na tela, desabilitado, com o motivo curto ao lado. Nada chama a API.
 */
export const MOTIVO_FORA_DE_ONDA = 'Ainda não disponível no núcleo novo.';
/**
 * Ação cuja rota existe mas responde 501 porque o efeito roda pelo ajudante do sistema (C3-18.3;
 * c4_apps.rs `sem_ajudante`; c11_rede.rs `duas_fases_sem_ajudante`). Leo: a tela diz o porquê.
 */
export const MOTIVO_AJUDANTE = 'Depende do ajudante do sistema, que não está ligado neste servidor.';
/** `POST /config/backup/restaurar` (c3_admin.rs `backup_restaurar_interno`): 501 depois das travas. */
export const MOTIVO_RESTAURAR = 'Restaurar depende do serviço de cópias, que não está ligado neste servidor.';
/** `POST /config/backup/agora` (c3_admin.rs): 501 depois das travas (executor de cópias ausente). */
export const MOTIVO_COPIA_AGORA = 'A cópia na hora depende do serviço de cópias, que não está ligado neste servidor.';
/** Fora desta onda por decisão do Leo: sem chamada desenhada. */
export const MOTIVO_EM_BREVE = 'Em breve.';
let seqForaDeOnda = 0;
export function botaoForaDeOnda(rotulo, { nome, acao, classe = 'pequeno', icone, motivo = MOTIVO_FORA_DE_ONDA } = {}) {
  const id = `n4t-fora-onda-${++seqForaDeOnda}`;
  const b = botao(rotulo, { classe, icone, disabled: true, 'aria-describedby': id, 'data-acao': acao, 'data-fora-de-onda': nome || acao || rotulo });
  const btIa = motivo !== MOTIVO_EM_BREVE
    ? botaoPedirIa(
      () => pedidoRecursoIndisponivel({ acao: rotulo, motivo }),
      { classe: 'fantasma pequeno', origem: nome || acao || 'fora-de-onda', rotuloAria: `Pedir pra IA habilitar ${rotulo}` },
    )
    : null;
  return h('span.n4t-fora-onda', b, h('span.n4t-fora-onda-motivo', { id }, motivo), btIa);
}

export function botaoDoisCliques(rotulo, rotuloArmado, aoConfirmar, { classe = 'primario pequeno', janelaMs = 5000, ...attrs } = {}) {
  const b = botao(rotulo, { classe, ...attrs });
  let timer = null;
  const desarmar = () => {
    if (timer) clearTimeout(timer);
    timer = null;
    b.textContent = rotulo;
    b.removeAttribute('data-armado');
  };
  b.addEventListener('click', async () => {
    if (!b.hasAttribute('data-armado')) {
      b.setAttribute('data-armado', '1');
      b.textContent = rotuloArmado;
      timer = setTimeout(desarmar, janelaMs);
      return;
    }
    desarmar();
    b.disabled = true;
    try { await aoConfirmar(); } finally { b.disabled = false; }
  });
  return b;
}

/** Copia texto não secreto (nome de chave, link, comando) para a área de transferência. */
export async function copiarTexto(t, aviso) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) await navigator.clipboard.writeText(String(t));
    if (aviso) aviso('Copiado.');
  } catch {
    if (aviso) aviso('Não deu para copiar neste navegador.', true);
  }
}

/** Cabeçalho de seção com título, apoio e ações. */
export function cabSecao(titulo, apoio, ...acoes) {
  return h('div.n4t-cab',
    h('div.n4t-cab-txt', h('h2', titulo), apoio ? h('p.apoio', apoio) : null),
    acoes.filter(Boolean).length ? h('div.acoes', ...acoes) : null,
  );
}

/** Linha de resumo (números de topo). */
export function resumoTopo(itens) {
  return h('div.n4t-resumo', { role: 'list' },
    itens.map(([n, rotulo, tom]) => h('div.n4t-resumo-item', { role: 'listitem', 'data-tom': tom || undefined },
      h('span.n4t-resumo-num.num', String(n)), h('span.apoio', rotulo))));
}

/** Selo de estado com tom fixo por valor. */
const TOM_ESTADO = {
  no_ar: 'ok', ligado: 'ok', ativa: 'ok', ativo: 'ok', rodando: 'marca', pausado: '', encerrada: '', ao_vivo: 'ok', logado: 'ok', conectado: 'ok', ok: 'ok', aplicada: 'ok', filtrado: 'ok', so_laco: 'ok',
  publicando: 'marca', conectando: 'marca', verificando: 'marca', provando: 'marca',
  parado: '', desligado: '', desligada: '', pausada: '', fechada: '',
  reautenticar: 'vez', reentrar: 'vez', aguardando_ajuda: 'vez', login_vencido: 'vez', verificacao_pendente: 'vez', aguardando_administrador: 'vez', exposto_por_conteiner: 'vez',
  falhou: 'erro', erro: 'erro', indisponivel: 'erro', exposto: 'erro', deriva: 'erro',
};
const ROTULO_ESTADO_N4 = {
  no_ar: 'no ar', publicando: 'publicando', parado: 'parado', ligado: 'ligado', desligado: 'desligado', desligada: 'desligada',
  reautenticar: 'reautenticar', falhou: 'falhou', ativa: 'ativa', pausada: 'pausada', login_vencido: 'login vencido',
  verificacao_pendente: 'verificação pendente', indisponivel: 'indisponível', ao_vivo: 'ao vivo', aguardando_ajuda: 'aguardando ajuda',
  logado: 'logado', reentrar: 'entrar de novo', conectando: 'conectando', exposto: 'exposto', exposto_por_conteiner: 'exposto por contêiner',
  filtrado: 'filtrado', so_laco: 'só no laço local', ativo: 'ativa', pausado: 'pausada', rodando: 'rodando', encerrada: 'encerrada',
  revogado: 'revogado', desligado_por_decisao: 'desligado por decisão', sem_entrada: 'sem entrada', entrada_desligada: 'entrada desligada',
  nao_instalada: 'não instalada', nao_conectado: 'não conectado', nao_conferido: 'não conferido', nao_autenticado: 'não autenticado',
};
export function seloEstado(valor) {
  const v = txt(valor);
  const tom = TOM_ESTADO[v];
  return h(`span.selo${tom ? '.' + tom : ''}`, { 'data-estado-item': v }, ROTULO_ESTADO_N4[v] || v.replace(/_/g, ' ') || '—');
}
