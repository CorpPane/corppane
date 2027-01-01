// P0/P1 · Selo de acesso total herdado (#7) + Topo compacto numa linha no desktop (#3).
// Carregado sob demanda via n3a-conversa.js (0 B na Faixa 1).
// CSP C-8 / Trusted Types: só h(), createElementNS, textContent e revelarEm; zero estilo inline.

import { h, limpar, icone, botao } from '../dom.js';
import { normalizarEquipe } from '../multiAgente.js';
import { revelarEm } from '../revelar.js';
import { estado, emitir, ouvir, lerPref, salvarPref } from '../estado.js';
import { criarAvatar, definirEstadoAvatar } from '../avatar.js';
import { txt, resumoPasta } from '../util.js';
import { atualizarDuvidaConversa } from './n3a-duvida-conversa.js';
import {
  resolverIdentidadeConversa, criarBotaoCopiarId, criarSeloAgenteIdent, preencherSlot,
} from './n3a-identidade-conversa.js';
import { ligarCelular, atualizarCelular } from './n3a-celular.js';
import { inserirAntes } from './n3a-compositor.js';
import { podeAprovarSubidaOk, entregasParaAprovarSessao, aprovarSubidaOk } from './n3a-subir-ok.js';
import { chamar, enc, novaChave, mensagemAmigavel } from '../api.js';
import { avisar } from '../dialogos.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

// ---------- Leo: vista da conversa (Simplificada ou Detalhada) ----------
/** Vista de quem nunca escolheu. Ponto único: troque aqui para mudar o padrão. */
export const VISTA_PADRAO = 'simples';
const CHAVE_VISTA = 'portal.vistaConversa';
const ROTULO_VISTA = { simples: 'Simplificada', detalhada: 'Detalhada' };

/** Vista escolhida neste navegador (`simples` | `detalhada`), ou o padrão. */
export function lerVistaConversa() {
  const v = lerPref(CHAVE_VISTA);
  return v === 'simples' || v === 'detalhada' ? v : VISTA_PADRAO;
}

/** Grava a vista (vale para todas as conversas abertas) e avisa as outras. */
export function gravarVistaConversa(v) {
  const vista = v === 'detalhada' ? 'detalhada' : 'simples';
  salvarPref(CHAVE_VISTA, vista);
  emitir('vista-conversa', vista);
  return vista;
}

function desenharBotaoVista(bt, vista) {
  const outra = vista === 'simples' ? 'detalhada' : 'simples';
  bt.setAttribute('data-vista', vista);
  bt.setAttribute('aria-label', `Vista ${ROTULO_VISTA[vista]}. Trocar para ${ROTULO_VISTA[outra]}`);
  bt.setAttribute('title', vista === 'simples'
    ? 'Vista Simplificada: foco na resposta. Clique para ver tudo o que a IA fez (Detalhada).'
    : 'Vista Detalhada: tudo o que a IA fez. Clique para focar na resposta (Simplificada).');
  limpar(bt, icone('camadas'), h('span.n3a-vista-txt', ROTULO_VISTA[vista]));
}

/** Aplica a vista guardada na conversa: liga ou desliga o módulo da Simplificada. */
export function aplicarVistaConversa(c) {
  if (!c || c.destruida) return Promise.resolve(false);
  const vista = lerVistaConversa();
  if (c.n3aTopo && c.n3aTopo.btVista) desenharBotaoVista(c.n3aTopo.btVista, vista);
  if (vista === 'detalhada') {
    if (c.csMod) c.csMod.desligarSimples(c);
    return Promise.resolve(true);
  }
  return import('./conversa-simples.js').then((m) => {
    c.csMod = m;
    if (!c.destruida && lerVistaConversa() === 'simples') m.ligarSimples(c);
    return true;
  }).catch(() => false);
}

function ligarVista(c, header) {
  // o CSS da vista é pequeno e lazy: vem nas duas vistas porque também desenha este botão
  // (mesmo id do garantirCssSimples de conversa-simples.js: nunca entra duas vezes)
  if (typeof document !== 'undefined' && !document.getElementById('css-lazy-conversa-simples') && /^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url) && document.head) {
    document.head.append(h('link', { id: 'css-lazy-conversa-simples', rel: 'stylesheet', href: new URL('../../css/lazy/conversa-simples.css', import.meta.url).href }));
  }
  const bt = botao('', { classe: 'fantasma pequeno n3a-vista-bt', 'data-acao': 'vista-conversa' }, () => {
    gravarVistaConversa(lerVistaConversa() === 'simples' ? 'detalhada' : 'simples');
  });
  const acoes = header.querySelector('.conv-acoes');
  if (acoes && c.btMenu && c.btMenu.parentNode === acoes && typeof c.btMenu.before === 'function') c.btMenu.before(bt);
  else (acoes || header).append(bt);
  c.n3aTopo.btVista = bt;
  const sair = ouvir('vista-conversa', () => {
    if (c.destruida) { sair(); return; }
    aplicarVistaConversa(c);
  });
  if (Array.isArray(c.desligar)) c.desligar.push(sair);
  aplicarVistaConversa(c);
}

const ROTULO_TIPO_ORIGEM = {
  conversa: 'conversa',
  app: 'app',
  assistente: 'assistente',
  rotina: 'rotina',
};

export function garantirCssTopo() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a-topo')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', {
    id: 'css-lazy-n3a-topo',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/n3a-topo.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

/** Ícone SVG próprio de alerta/escudo (sem mexer em dom.js da Faixa 1). */
export function criarIconeAcessoTotal() {
  if (typeof document === 'undefined' || typeof document.createElementNS !== 'function') {
    return h('span.n3a-acesso-ico', { 'aria-hidden': 'true' }, '!');
  }
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '15');
  svg.setAttribute('height', '15');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', 'n3a-acesso-ico');
  const p1 = document.createElementNS(SVG_NS, 'path');
  p1.setAttribute('d', 'M12 3l7 3v5c0 4.6-3 8.5-7 10-4-1.5-7-5.4-7-10V6l7-3z');
  const p2 = document.createElementNS(SVG_NS, 'path');
  p2.setAttribute('d', 'M12 9v4');
  const p3 = document.createElementNS(SVG_NS, 'path');
  p3.setAttribute('d', 'M12 16h.01');
  svg.append(p1, p2, p3);
  return svg;
}

/** Verifica se o modo atual (ou da sessão em estado) está em acesso total (`sem_permissao`). */
export function ehAcessoTotal(info, sessaoId = '') {
  const s = sessaoId ? estado.sessoes.get(sessaoId) : null;
  const modo = (info && info.modo) || (s && s.modo) || null;
  const classe = (modo && modo.classe) || (info && info.modo_classe) || (s && s.modo_classe) || '';
  return classe === 'sem_permissao';
}

/** Texto legível do selo de acesso total (com origem herdada quando presente). */
export function textoAcessoTotal(herdado) {
  if (!herdado || typeof herdado !== 'object') return 'Acesso total';
  const slug = txt(herdado.slug || herdado.agente).trim().replace(/^@+/, '');
  const tit = txt(herdado.titulo).trim();
  const quem = slug ? `@${slug}` : '';
  if (quem && tit) return `Acesso total · herdado de ${quem} (${tit})`;
  if (quem) return `Acesso total · herdado de ${quem}`;
  if (tit) return `Acesso total · herdado de ${tit}`;
  return 'Acesso total · herdado';
}

/**
 * Cria a pílula/aviso de alto contraste para `modo.classe === 'sem_permissao'`.
 * Texto externo passa sempre por `revelarEm` (M-73). Se houver `modo_herdado_de.sessao`,
 * vira botão clicável que abre a conversa mãe.
 */
export function criarSeloAcessoTotal({
  modo = null,
  modoClasse = '',
  modoHerdadoDe = null,
  aoAbrirMae = null,
  mini = false,
} = {}) {
  const classe = (modo && modo.classe) || modoClasse || '';
  if (classe !== 'sem_permissao') return null;
  garantirCssTopo();

  if (mini) {
    return h('span.n3a-acesso-mini', {
      'data-acesso-total': '1',
      title: 'Esta conversa está em modo Acesso total (sem confirmação de permissão)',
    }, criarIconeAcessoTotal(), h('span', 'Acesso total'));
  }

  const texto = textoAcessoTotal(modoHerdadoDe);
  const txtEl = h('span.n3a-acesso-txt');
  revelarEm(txtEl, texto);

  const sessaoMae = modoHerdadoDe && txt(modoHerdadoDe.sessao).trim();
  if (sessaoMae) {
    const bt = h('button.n3a-acesso-selo', {
      type: 'button',
      'data-acesso-total': '1',
      'data-acesso-herdado': sessaoMae,
      'data-abrir-sessao': sessaoMae,
      title: texto,
      'aria-label': `${texto}. Abrir conversa de origem`,
    }, criarIconeAcessoTotal(), txtEl);
    bt.addEventListener('click', (e) => {
      e.stopPropagation();
      if (typeof aoAbrirMae === 'function') aoAbrirMae(sessaoMae, bt, e);
      else emitir('abrir-sessao', { sessao: sessaoMae, origem: bt });
    });
    return bt;
  }

  return h('span.n3a-acesso-selo', {
    role: 'status',
    'data-acesso-total': '1',
    title: texto,
  }, criarIconeAcessoTotal(), txtEl);
}

/** Resolve a origem "Aberta por" de uma conversa (`orq.origem` ou fallback `equipe.mae`). */
export function resolverOrigemConversa(info, eq = null) {
  const orq = info && info.orq && typeof info.orq === 'object' ? info.orq : null;
  if (orq && orq.origem && typeof orq.origem === 'object') {
    const o = orq.origem;
    const tipo = txt(o.tipo).trim();
    const slug = txt(o.slug).trim().replace(/^@+/, '');
    const tit = txt(o.titulo).trim();
    const id = o.id !== undefined && o.id !== null ? String(o.id) : '';
    const sessao = tipo === 'conversa' ? (txt(o.sessao).trim() || id) : '';
    const rotuloTipo = ROTULO_TIPO_ORIGEM[tipo] || tipo;
    let texto = '';
    if (tipo === 'conversa') {
      if (slug && tit) texto = `Aberta por @${slug} · ${tit}`;
      else if (slug) texto = `Aberta por @${slug}`;
      else if (tit) texto = `Aberta por ${tit}`;
      else if (id) texto = `Aberta por conversa #${id}`;
    } else if (tit) {
      texto = rotuloTipo ? `Aberta por ${rotuloTipo} · ${tit}` : `Aberta por ${tit}`;
    } else if (slug) {
      texto = rotuloTipo ? `Aberta por ${rotuloTipo} @${slug}` : `Aberta por @${slug}`;
    }
    if (texto) return { tipo: tipo || 'origem', texto, sessao, id };
  }

  const mae = (eq && eq.mae) || (info && info.equipe && info.equipe.mae) || null;
  if (mae && typeof mae === 'object') {
    const slug = txt(mae.slug).trim().replace(/^@+/, '');
    const nome = txt(mae.nome).trim();
    const tit = txt(mae.titulo).trim();
    const quem = slug ? `@${slug}` : nome;
    const texto = quem && tit ? `Aberta por ${quem} · ${tit}` : quem ? `Aberta por ${quem}` : tit ? `Aberta por ${tit}` : '';
    if (texto) return { tipo: 'conversa', texto, sessao: txt(mae.sessao).trim(), id: txt(mae.sessao).trim() };
  }

  if (orq && (orq.mae_id !== undefined && orq.mae_id !== null || txt(orq.mae_titulo).trim())) {
    const tit = txt(orq.mae_titulo).trim();
    const id = orq.mae_id !== undefined && orq.mae_id !== null ? String(orq.mae_id) : '';
    return {
      tipo: 'conversa',
      texto: tit ? `Aberta por ${tit}` : `Aberta por conversa #${id}`,
      sessao: txt(orq.mae_sessao).trim(),
      id,
    };
  }
  return null;
}

function contarArquivosTocados(c) {
  if (!c || !Array.isArray(c.itens)) return 0;
  const set = new Set();
  for (const it of c.itens) {
    if (!it || it.tipo !== 'ferramenta' || !it.dados) continue;
    const locs = Array.isArray(it.dados.locais) ? it.dados.locais : [];
    for (const l of locs) {
      if (l && l.caminho) set.add(String(l.caminho));
    }
  }
  return set.size;
}

/** Cria os slots do topo compacto e do selo mobile na Conversa (idempotente). */
export function ligarTopoConversa(c) {
  if (!c || !c.raiz || c.n3aTopo) return false;
  garantirCssTopo();
  const header = c.raiz.querySelector('.conv-topo');
  if (!header) return false;

  const bar = h('div.n3a-topo-bar', {
    hidden: true,
    'data-n3a-topo': '1',
    'aria-label': 'Contexto da conversa',
  });
  const mobAcesso = h('div.n3a-topo-acesso-mob', {
    hidden: true,
    'data-n3a-acesso-mob': '1',
  });
  // Identidade mobile (<= 620px): no desktop (>= 621px) especialista/modelo e #ID entram
  // direto na barra única `.n3a-topo-bar`, reduzindo o cabeçalho sem duplicar `.conv-meta`.
  const idSlot = h('span.n3a-cab-id-slot', { hidden: true, 'data-n3a-id-slot': '1' });
  const identSlot = h('div.n3a-cab-ident-slot', { hidden: true, 'data-n3a-ident-slot': '1' });
  const identBar = h('div.n3a-cab-ident-bar', {
    hidden: true,
    'data-n3a-ident-bar': '1',
    'aria-label': 'Identidade da conversa',
  }, identSlot, idSlot);
  const linha = header.querySelector('.conv-linha');
  if (linha && typeof linha.after === 'function') {
    linha.after(identBar, bar, mobAcesso);
  } else {
    header.append(identBar, bar, mobAcesso);
  }
  // Leo: a dúvida aberta da conversa, com as opções, logo acima do campo de mensagem.
  const duvida = h('div.n3a-duvida-conv', { hidden: true, 'data-n3a-duvida': '1', 'aria-label': 'Dúvida esperando tua resposta' });
  // Leo: faixa direta de aprovação quando a conversa está "Esperando ok · Subir" (sem dúvida aberta).
  const subirOk = h('div.n3a-subir-conv', { hidden: true, 'data-n3a-subir-ok': '1', 'aria-label': 'Aprovação de subida pendente' });
  const antesDe = (c.elFila && c.elFila.parentNode) ? c.elFila : c.compositor;
  if (antesDe && antesDe.parentNode) {
    inserirAntes(antesDe.parentNode, duvida, antesDe);
    inserirAntes(antesDe.parentNode, subirOk, antesDe);
  }
  c.n3aTopo = { bar, mobAcesso, identBar, idSlot, identSlot, duvida, subirOk, assin: '', identAssin: '', subirAssin: '' };
  ligarVista(c, header);
  // celular (<= 620 px): topo em 2 linhas com a gaveta "Detalhes", caixa baixa e âncora da rolagem
  ligarCelular(c, header);
  const sairOrq = ouvir('orq-estado', () => {
    if (c.destruida) { sairOrq(); return; }
    atualizarDuvidaConversa(duvida, conversaIdDe(c));
    atualizarTopoConversa(c);
  });
  const sairSes = ouvir('sessao', (ses) => {
    if (c.destruida) { sairSes(); return; }
    if (ses && (ses.sessao === c.sessao || (c.info && c.info.equipe))) atualizarTopoConversa(c);
  });
  const sairSit = ouvir('n3a-situacao', (ev) => {
    if (c.destruida) { sairSit(); return; }
    if (ev && ev.sessao === c.sessao) atualizarTopoConversa(c);
  });
  if (Array.isArray(c.desligar)) c.desligar.push(sairOrq, sairSes, sairSit);
  atualizarTopoConversa(c);
  return true;
}

function atualizarFaixaSubirConversa(c, info) {
  const el = c && c.n3aTopo && c.n3aTopo.subirOk;
  if (!el) return;
  const duvVisivel = Boolean(c.n3aTopo.duvida && !c.n3aTopo.duvida.hidden);
  const orq = info && info.orq && typeof info.orq === 'object' ? info.orq : {};
  const ents = entregasParaAprovarSessao({ ...info, sessao: c.sessao, orq }, estado.orqEstado);
  const espOk = typeof orq.esperando_ok === 'boolean' ? orq.esperando_ok : orq.situacao === 'esperando';
  const ehSubir = ents.length > 0 || (espOk && txt(orq.motivo_espera).trim() === 'subir');
  const mostrar = !duvVisivel && ehSubir;
  if (!mostrar) {
    if (!el.hidden) {
      el.hidden = true;
      limpar(el);
      c.n3aTopo.subirAssin = '';
    }
    return;
  }
  const ent0 = ents[0] || null;
  const podeAprovar = podeAprovarSubidaOk();
  const resumoEnt = ent0
    ? `${txt(ent0.produto || ent0.repo, 'Entrega')} #${ent0.id}${ent0.branch ? ` · ${txt(ent0.branch)}` : ''}${ent0.sha ? ` · ${txt(ent0.sha).slice(0, 10)}` : ''}`
    : '';
  const detalhe = resumoEnt || txt(orq.espera).trim() || 'Aguardando teu ok para subir.';
  const assin = JSON.stringify([podeAprovar, detalhe, ents.map((x) => `${x.id}:${x.sha || ''}`), orq.conversa_id || 0]);
  if (assin === c.n3aTopo.subirAssin && !el.hidden) return;
  c.n3aTopo.subirAssin = assin;

  const acoes = [];
  if (podeAprovar) {
    acoes.push(botao('Aprovar subida', {
      classe: 'primario pequeno',
      'data-acao': 'conv-topo-aprovar-subida',
    }, () => aprovarSubidaOk({
      sessaoObj: { ...info, sessao: c.sessao, orq },
      sessao: c.sessao,
      entrega: ent0,
      titulo: txt(info.titulo || c.sessao),
      espera: txt(orq.espera),
    })));
  }
  acoes.push(botao('Ver em Subir', {
    classe: podeAprovar ? 'pequeno' : 'primario pequeno',
    'data-acao': 'conv-topo-ver-subir',
  }, () => emitir('navegar', { vista: 'subir' })));
  const cid = orq.conversa_id !== undefined && orq.conversa_id !== null ? String(orq.conversa_id).trim() : '';
  const urlConcluir = /^\d+$/.test(cid) && cid !== '0'
    ? `/api/orq/conversas/${enc(cid)}/concluir`
    : (c.sessao ? `/api/v1/sessoes/${enc(c.sessao)}/concluir` : '');
  if (urlConcluir && podeAprovar) {
    acoes.push(botao('Concluir', {
      classe: 'fantasma pequeno',
      'data-acao': 'conv-topo-concluir',
    }, async () => {
      try {
        await chamar(urlConcluir, { metodo: 'POST', corpo: {}, chave: novaChave() });
        const novoOrq = { ...orq, situacao: 'concluida', espera: '', esperando_ok: false, motivo_espera: null };
        if (c.info) c.info.orq = novoOrq;
        emitir('n3a-situacao', { sessao: c.sessao, orq: novoOrq });
        emitir('orq-estado');
        emitir('contador');
        avisar('Conversa concluída.');
      } catch (e) {
        avisar(mensagemAmigavel(e), true);
      }
    }));
  }

  const detEl = h('p.n3a-subir-conv-det');
  revelarEm(detEl, detalhe.slice(0, 260));
  el.hidden = false;
  limpar(el,
    h('div.cartao.n3a-subir-conv-card',
      h('div.n3a-subir-conv-cab',
        h('span.selo.vez', 'Esperando ok · Subir'),
        detEl,
      ),
      h('div.n3a-subir-conv-acoes', acoes),
    ),
  );
}

/** Id da conversa do orquestrador ligada à sessão aberta em `c` (ou ''). */
function conversaIdDe(c) {
  const s = estado.sessoes.get(c.sessao) || null;
  const o = { ...(s && s.orq ? s.orq : {}), ...(c.info && c.info.orq ? c.info.orq : {}) };
  return o.conversa_id ?? '';
}

/** Atualiza o topo compacto numa linha (desktop) + selo de acesso total herdado (desktop + mobile). */
export function atualizarTopoConversa(c) {
  if (!c || !c.n3aTopo) return false;
  const s = estado.sessoes.get(c.sessao) || null;
  const info = {
    ...(s || {}),
    ...(c.info || {}),
    orq: { ...(s && s.orq ? s.orq : {}), ...(c.info && c.info.orq ? c.info.orq : {}) },
    modo: (c.info && c.info.modo) || (s && s.modo) || null,
    modo_herdado_de: (c.info && c.info.modo_herdado_de !== undefined) ? c.info.modo_herdado_de : (s ? s.modo_herdado_de : null),
  };

  const eq = normalizarEquipe(info.equipe);
  const origem = resolverOrigemConversa(info, eq);
  const pasta = txt(info.pasta).trim();
  const pastaCurta = pasta ? resumoPasta(pasta) : '';
  const nLigadas = eq.delegados.length + eq.superadas.length;
  const nEsperando = Number(eq.resumo && eq.resumo.esperando) || 0;
  const nArqs = contarArquivosTocados(c);
  const acessoClasse = (info.modo && info.modo.classe) || '';
  const herdado = info.modo_herdado_de || null;
  // : o agente não tem a classe pedida e a sessão caiu para a maior abaixo dela.
  const rebaixado = info.modo_rebaixado && info.modo_rebaixado.efetiva === acessoClasse
    ? txt(info.modo_rebaixado.aviso).trim()
    : '';

  if (c.n3aTopo.duvida) atualizarDuvidaConversa(c.n3aTopo.duvida, info.orq.conversa_id ?? '');
  atualizarFaixaSubirConversa(c, info);

  // Identidade clara (especialista + @slug + ícone/modelo + botão copiar #ID).
  // A faixa "Trabalhando junto" foi removida do cabeçalho: a barra Equipe logo abaixo das sub-abas
  // e o chip "Ligadas" já reúnem os subchats/delegados sem duplicar linhas no topo.
  const ident = resolverIdentidadeConversa(info, { sessaoId: c.sessao });
  const identAssin = JSON.stringify(ident);
  if (identAssin !== c.n3aTopo.identAssin) {
    c.n3aTopo.identAssin = identAssin;
    const seloIdentMob = criarSeloAgenteIdent(ident);
    preencherSlot(c.n3aTopo.idSlot, criarBotaoCopiarId(ident, { compacto: true }));
    preencherSlot(c.n3aTopo.identSlot, seloIdentMob);
    if (c.n3aTopo.identBar) {
      c.n3aTopo.identBar.hidden = c.n3aTopo.identSlot.hidden && c.n3aTopo.idSlot.hidden;
      if (seloIdentMob) c.n3aTopo.identBar.setAttribute('data-tem-ident', '1');
      else c.n3aTopo.identBar.removeAttribute('data-tem-ident');
    }
    const btUuid = c.menu && c.menu.querySelector ? c.menu.querySelector('[data-acao="copiar-uuid-menu"]') : null;
    if (btUuid) btUuid.hidden = !(ident.conversaId > 0 && ident.sessaoId && ident.sessaoId !== String(ident.conversaId));
    if (ident.especialistaSlug && c.avatar && c.avatar.getAttribute && c.avatar.getAttribute('data-n3a-av-seed') !== ident.especialistaSlug) {
      const novoAv = criarAvatar(ident.especialistaSlug, info.estado || 'livre', 'm', undefined, { animar: (info.estado || 'livre') !== 'fechada' });
      novoAv.setAttribute('data-n3a-av-seed', ident.especialistaSlug);
      if (typeof c.avatar.replaceWith === 'function') c.avatar.replaceWith(novoAv);
      c.avatar = novoAv;
    } else if (c.avatar) {
      definirEstadoAvatar(c.avatar, info.estado || 'livre', { animar: (info.estado || 'livre') !== 'fechada' });
    }
  }

  // celular: o escudo do acesso total fica no botão da gaveta (o selo grande vai para dentro dela)
  atualizarCelular(c, { acessoTotal: acessoClasse === 'sem_permissao', criarIcone: criarIconeAcessoTotal });

  const assin = JSON.stringify([
    ident, origem, pasta, nLigadas, nEsperando, c.modoEquipe, nArqs, acessoClasse, herdado, rebaixado,
  ]);
  if (assin === c.n3aTopo.assin) return false;
  c.n3aTopo.assin = assin;

  const emFolha = Boolean(c.o && c.o.emFolha);

  // 1. Selo mobile (<= 620px): só aparece quando acesso total está ativo (na folha já fica em .n3a-folha-cab)
  const seloMob = emFolha ? null : criarSeloAcessoTotal({ modo: info.modo, modoHerdadoDe: herdado });
  c.n3aTopo.mobAcesso.hidden = !seloMob;
  limpar(c.n3aTopo.mobAcesso, seloMob);

  // 2. Barra única compacta no desktop (>= 621px): reúne identidade, contexto, chips e #ID
  const esq = [];
  const seloIdentDesk = criarSeloAgenteIdent(ident);
  if (seloIdentDesk) esq.push(seloIdentDesk);
  if (origem) {
    const sp = h('span.n3a-topo-chip-txt');
    revelarEm(sp, origem.texto);
    if (origem.sessao) {
      const btOrig = h('button.n3a-topo-chip.n3a-topo-origem', {
        type: 'button',
        'data-acao': 'topo-origem',
        'data-abrir-sessao': origem.sessao,
        title: origem.texto,
      }, sp);
      btOrig.addEventListener('click', (e) => {
        e.stopPropagation();
        emitir('abrir-sessao', { sessao: origem.sessao, origem: btOrig });
      });
      esq.push(btOrig);
    } else {
      esq.push(h('span.n3a-topo-chip.n3a-topo-origem', { title: origem.texto }, sp));
    }
  }

  if (pasta) {
    const spPasta = h('span.n3a-topo-chip-txt');
    revelarEm(spPasta, pastaCurta || pasta);
    const btPasta = h('button.n3a-topo-chip.n3a-topo-pasta', {
      type: 'button',
      'data-acao': 'topo-pasta',
      title: `Abrir pasta: ${pasta}`,
      'aria-label': `Pasta ${pastaCurta || pasta}. Abrir arquivos`,
    }, icone('pasta'), spPasta);
    btPasta.addEventListener('click', () => c.trocarSubvista('pasta'));
    esq.push(btPasta);
  }

  const seloDesk = emFolha ? null : criarSeloAcessoTotal({ modo: info.modo, modoHerdadoDe: herdado });
  if (seloDesk) esq.push(seloDesk);
  if (rebaixado) {
    const spReb = h('span.n3a-topo-chip-txt');
    revelarEm(spReb, rebaixado);
    esq.push(h('span.n3a-topo-chip.n3a-topo-modo-rebaixado', {
      'data-modo-rebaixado': acessoClasse,
      title: rebaixado,
    }, spReb));
  }

  const dir = [];
  if (nLigadas > 0) {
    const btLig = h('button.n3a-topo-chip.n3a-topo-ligadas', {
      type: 'button',
      'data-acao': 'topo-ligadas',
      'aria-expanded': c.modoEquipe !== 'recolhida' ? 'true' : 'false',
      title: 'Abrir ou recolher conversas ligadas',
    },
      h('span', `Ligadas: ${nLigadas}`),
      nEsperando > 0 ? h('span.n3a-topo-esp', `${nEsperando} esperando`) : null,
    );
    btLig.addEventListener('click', () => c.alternarEquipe());
    dir.push(btLig);
  }

  if (pasta || nArqs > 0) {
    const rotArq = nArqs > 0 ? `Arquivos (${nArqs})` : 'Arquivos';
    const btArq = h('button.n3a-topo-chip.n3a-topo-arquivos', {
      type: 'button',
      'data-acao': 'topo-arquivos',
      title: 'Ver arquivos da pasta',
    }, icone('arquivo'), h('span', rotArq));
    btArq.addEventListener('click', () => c.trocarSubvista('pasta'));
    dir.push(btArq);
  }

  const btIdDesk = criarBotaoCopiarId(ident, { compacto: true });
  if (btIdDesk) dir.push(btIdDesk);

  const temAlgo = esq.length > 0 || dir.length > 0;
  c.n3aTopo.bar.hidden = !temAlgo;
  if (seloIdentDesk) c.n3aTopo.bar.setAttribute('data-tem-ident', '1');
  else c.n3aTopo.bar.removeAttribute('data-tem-ident');
  limpar(c.n3aTopo.bar,
    esq.length ? h('div.n3a-topo-esq', esq) : h('div.n3a-topo-esq'),
    dir.length ? h('div.n3a-topo-dir', dir) : null,
  );
  return true;
}
