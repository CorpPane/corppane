// Sub-abas de conversas filhas/ligadas dentro da mesma sessão (#conversa).
// Mantém a Principal montada (preservando rolagem e fluxo SSE) e troca a conversa visível
// entre Principal e cada conversa iniciada por ela (subchat, repasse, consulta, revisão, aviso).
// Carregado sob demanda via n3a-conversa.js (0 B na Faixa 1).
// DOM 100% seguro (C-8, TW-16, PS-C4): só h(), limpar(), textContent e revelarEm; zero estilo inline.

import { h, botao, limpar } from '../dom.js';
import { estado, emitir, ouvir, pendentesDaSessao } from '../estado.js';
import { Conversa } from '../conversa.js';
import {
  normalizarEquipe, rotuloParticipante, ROTULO_PAPEL, ROTULO_ESTADO_MULTI,
  estadoSessaoParaMulti, filhasDoGrupo, resolverRaizSessaoId,
} from '../multiAgente.js';
import { revelarEm } from '../revelar.js';
import { txt } from '../util.js';
import {
  salvarRascunhoFolha, lerRascunhoFolha, delegadoPrecisaDecisao, proximaFilhaQuePede,
} from './n3a-conversa-folha.js';
import { criarSeloAcessoTotal } from './n3a-topo-conversa.js';

export function garantirCssSubAbasSessao() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a-sessao-filhas')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', {
    id: 'css-lazy-n3a-sessao-filhas',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/n3a-sessao-filhas.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

/** Lista ordenada de delegados/filhas visíveis como sub-abas da sessão raiz `c`. */
export function listarAbasSessao(c) {
  if (!c || !c.sessao) return [];
  const eq = normalizarEquipe(c.info && c.info.equipe);
  const porSessao = new Map();
  const itens = [];

  const adicionar = (d) => {
    if (!d) return;
    if (d.sessao) {
      if (d.sessao === c.sessao || porSessao.has(d.sessao)) return;
      const viva = estado.sessoes.get(d.sessao);
      const estadoEf = viva
        ? (pendentesDaSessao(d.sessao).length > 0 ? 'esperando' : estadoSessaoParaMulti(viva))
        : d.estado;
      const item = {
        ...d,
        estado: d.estado === 'travada' ? 'travada' : estadoEf,
        assunto: d.assunto || txt(viva && viva.titulo),
        modo_classe: d.modo_classe || (viva && viva.modo && viva.modo.classe) || '',
      };
      porSessao.set(d.sessao, item);
      itens.push(item);
      return;
    }
    itens.push(d);
  };

  for (const d of eq.delegados) adicionar(d);

  // Também inclui filhas já carregadas em `estado.sessoes` cuja raiz seja esta sessão
  // (mesmo antes de `equipe.atualizada` terminar de chegar).
  for (const f of filhasDoGrupo({ sessao: c.sessao }, estado.sessoes)) {
    if (porSessao.has(f.sessao)) continue;
    const fn = f.funcionario && typeof f.funcionario === 'object' ? f.funcionario : null;
    adicionar({
      troca_id: null,
      tipo: 'subchat',
      papel: fn ? 'delegado' : 'subchat',
      sessao: f.sessao,
      slug: fn ? txt(fn.slug || fn).replace(/^@+/, '').toLowerCase() || null : null,
      nome: txt(fn && fn.nome) || txt(f.agente, 'Colega'),
      estado: pendentesDaSessao(f.sessao).length > 0 ? 'esperando' : estadoSessaoParaMulti(f),
      superada: false,
      parecer: '',
      assunto: txt(f.titulo),
      modelo: txt(f.modelo),
      agente: txt(f.agente),
      nivel: 1,
      criado_em: txt(f.criada_em),
      atualizado_em: txt(f.ultima_atividade || f.criada_em),
      modo_classe: (f.modo && f.modo.classe) || '',
    });
  }

  // Se uma filha foi selecionada explicitamente (ex.: link direto) e ainda não veio em `equipe`, garante aba dela.
  const ativa = c.filhaAtiva || (c.o && c.o.filhaInicial) || null;
  if (ativa && ativa !== c.sessao && !porSessao.has(ativa)) {
    const viva = estado.sessoes.get(ativa);
    const fn = viva && viva.funcionario && typeof viva.funcionario === 'object' ? viva.funcionario : null;
    adicionar({
      troca_id: null,
      tipo: 'subchat',
      papel: fn ? 'delegado' : 'subchat',
      sessao: ativa,
      slug: fn ? txt(fn.slug || fn).replace(/^@+/, '').toLowerCase() || null : null,
      nome: txt(fn && fn.nome) || txt(viva && viva.agente) || ativa.slice(0, 12),
      estado: viva ? estadoSessaoParaMulti(viva) : 'trabalhando',
      superada: false,
      parecer: '',
      assunto: txt(viva && viva.titulo),
      modelo: txt(viva && viva.modelo),
      agente: txt(viva && viva.agente),
      nivel: 1,
      criado_em: txt(viva && viva.criada_em),
      atualizado_em: txt(viva && viva.ultima_atividade),
      modo_classe: (viva && viva.modo && viva.modo.classe) || '',
    });
  }

  return itens;
}

function principalVisivel(c, mostrar) {
  const st = c.__subAbas;
  if (!st) return;
  if (!mostrar) {
    if (!st.principalOculta) {
      st.principalOculta = true;
      st.scrollPrincipal = c.lt ? c.lt.scrollTop : 0;
      st.ocultosAntes = {
        chipMae: c.elChipMae ? c.elChipMae.hidden : true,
        faixaEquipe: c.elFaixaEquipe ? c.elFaixaEquipe.hidden : true,
        faixas: c.faixas ? c.faixas.hidden : false,
        caixaLt: c.caixaLt ? c.caixaLt.hidden : false,
        painelSub: c.painelSub ? c.painelSub.hidden : true,
        rodape: c.rodape ? c.rodape.hidden : false,
      };
    }
    for (const el of [c.elChipMae, c.elFaixaEquipe, c.faixas, c.caixaLt, c.painelSub, c.rodape]) {
      if (el) el.hidden = true;
    }
    if (c.raiz) c.raiz.setAttribute('data-subaba-filha', c.filhaAtiva || '1');
    return;
  }

  if (c.raiz) c.raiz.removeAttribute('data-subaba-filha');
  if (!st.principalOculta) return;
  st.principalOculta = false;
  const ant = st.ocultosAntes || {};
  const ehConv = c.subvista === 'conversa';
  if (c.elChipMae) c.elChipMae.hidden = Boolean(ant.chipMae);
  if (c.elFaixaEquipe) c.elFaixaEquipe.hidden = Boolean(ant.faixaEquipe);
  if (c.faixas) c.faixas.hidden = Boolean(ant.faixas);
  if (c.caixaLt) c.caixaLt.hidden = !ehConv;
  if (c.painelSub) c.painelSub.hidden = ehConv;
  if (c.rodape) c.rodape.hidden = !ehConv;
  if (c.lt && Number.isFinite(st.scrollPrincipal)) c.lt.scrollTop = st.scrollPrincipal;
}

function encerrarInstanciaFilha(c) {
  const st = c && c.__subAbas;
  if (!st || !st.instFilha) return;
  const inst = st.instFilha;
  try {
    if (inst.texto) salvarRascunhoFolha(inst.sessao, inst.texto.value);
  } catch { /* noop */ }
  st.instFilha = null;
  try {
    inst.fechar();
  } catch { /* noop */ }
  if (st.corpoFilha) limpar(st.corpoFilha);
}

function desenharSubcabFilha(c, childId, itens) {
  const st = c.__subAbas;
  if (!st || !st.subcab) return;
  const item = itens.find((d) => d.sessao === childId) || null;
  const viva = estado.sessoes.get(childId) || null;
  const papel = (item && ROTULO_PAPEL[item.papel]) || 'Filha';
  const assunto = txt((item && item.assunto) || (viva && viva.titulo) || childId);
  const assEl = h('span.n3a-filha-subcab-assunto');
  revelarEm(assEl, assunto);

  const modoClasse = (item && item.modo_classe) || (viva && viva.modo && viva.modo.classe) || '';
  const seloAcesso = modoClasse === 'sem_permissao'
    ? criarSeloAcessoTotal({ modoClasse, mini: true })
    : null;

  const { proxima, total } = proximaFilhaQuePede(itens, childId);
  const btProx = proxima
    ? botao(`Próxima (${total})`, {
      classe: 'primario pequeno',
      'data-acao': 'subaba-proxima',
      'aria-label': `Próxima conversa que pede decisão (${total}): ${rotuloParticipante(proxima)}`,
      title: `Próxima que pede: ${rotuloParticipante(proxima)}`,
    }, () => selecionarFilhaSessao(c, proxima.sessao))
    : null;

  const btAba = botao('Abrir em aba', {
    classe: 'fantasma pequeno',
    'data-acao': 'subaba-abrir-aba',
    title: 'Abrir esta conversa em uma aba separada',
  }, (e) => {
    const inst = st.instFilha;
    if (inst && inst.texto) salvarRascunhoFolha(childId, inst.texto.value);
    emitir('abrir-sessao', { sessao: childId, origem: e.currentTarget, emAba: true });
  });

  limpar(st.subcab,
    h('div.n3a-filha-subcab-info',
      h('span.n3a-filha-subcab-papel', papel),
      assEl,
      seloAcesso,
    ),
    h('div.n3a-filha-subcab-acoes', btProx, btAba),
  );
}

/** Alterna entre Principal (`childId === null`) e qualquer conversa filha dentro da mesma sessão. */
export function selecionarFilhaSessao(c, childId = null) {
  if (!c || c.destruida || (c.o && c.o.ehSubAba)) return false;
  if (!c.__subAbas) ligarSubAbasSessao(c);
  const st = c.__subAbas;
  if (!st) return false;

  const alvo = childId && childId !== c.sessao ? String(childId) : null;
  if (c.o) c.o.filhaInicial = null;

  if (!alvo) {
    encerrarInstanciaFilha(c);
    c.filhaAtiva = null;
    if (st.palco) st.palco.hidden = true;
    principalVisivel(c, true);
    atualizarSubAbasSessao(c);
    return true;
  }

  if (c.filhaAtiva === alvo && st.instFilha && !st.instFilha.destruida) {
    atualizarSubAbasSessao(c);
    return true;
  }

  encerrarInstanciaFilha(c);
  c.filhaAtiva = alvo;
  principalVisivel(c, false);
  if (st.palco) st.palco.hidden = false;

  const itens = listarAbasSessao(c);
  desenharSubcabFilha(c, alvo, itens);

  const inst = new Conversa(alvo, st.corpoFilha, {
    ehSubAba: true,
    aoFechar: () => selecionarFilhaSessao(c, null),
    aoFoco: c.o && c.o.aoFoco,
    ao401: c.o && c.o.ao401,
  });
  st.instFilha = inst;

  const rasc = lerRascunhoFolha(alvo);
  if (rasc && inst.texto) inst.texto.value = rasc;
  if (inst.texto) {
    inst.texto.addEventListener('input', () => salvarRascunhoFolha(alvo, inst.texto.value));
  }
  inst.abrir();
  atualizarSubAbasSessao(c);
  return true;
}

/** Redesenha a barra de sub-abas da sessão raiz `c` e trata redirecionamento caso `c` seja filha direta. */
export function atualizarSubAbasSessao(c) {
  if (!c || c.destruida || (c.o && c.o.ehSubAba)) return false;

  // Se alguém abriu uma filha por URL direta antes da lista carregar, ancora na raiz assim que o detalhe trouxer `equipe.mae`.
  if (c.o && typeof c.o.aoRedirecionarRaiz === 'function' && !c.__subAbasRedir) {
    const maeId = c.info && c.info.equipe && c.info.equipe.mae && c.info.equipe.mae.sessao;
    if (maeId && maeId !== c.sessao) {
      const raizId = resolverRaizSessaoId(maeId, estado.sessoes);
      if (raizId && raizId !== c.sessao && estado.sessoes.has(raizId)) {
        c.__subAbasRedir = true;
        c.o.aoRedirecionarRaiz(raizId, c.sessao);
        return true;
      }
    }
  }

  const st = c.__subAbas;
  if (!st || !st.barra) return false;

  if (c.o && c.o.filhaInicial && c.o.filhaInicial !== c.sessao && !c.filhaAtiva) {
    const fInit = c.o.filhaInicial;
    c.o.filhaInicial = null;
    selecionarFilhaSessao(c, fInit);
    return true;
  }

  const itens = listarAbasSessao(c);
  if (!itens.length && !c.filhaAtiva) {
    st.barra.hidden = true;
    limpar(st.barra);
    return false;
  }

  garantirCssSubAbasSessao();
  st.barra.hidden = false;

  const stRaiz = pendentesDaSessao(c.sessao).length > 0 ? 'esperando_permissao' : (c.info.estado || 'livre');
  const pendRaiz = stRaiz === 'esperando_permissao' || pendentesDaSessao(c.sessao).length > 0;
  const fRaiz = c.info && c.info.funcionario && typeof c.info.funcionario === 'object' ? c.info.funcionario : null;
  const slRaiz = fRaiz ? txt(fRaiz.slug || fRaiz).replace(/^@+/, '') : '';
  const rotRaiz = slRaiz ? `Principal (@${slRaiz})` : 'Principal';

  const abasEl = [];
  const btPrincipal = h('button.n3a-filha-aba', {
    type: 'button',
    role: 'tab',
    'data-filha-aba': 'principal',
    'data-filha-estado': stRaiz,
    'data-filha-alerta': pendRaiz ? '1' : '0',
    'aria-selected': c.filhaAtiva ? 'false' : 'true',
    title: `${txt(c.info.titulo) || 'Conversa principal'}`,
  },
    h('span.n3a-filha-dot', { 'data-est': stRaiz, 'aria-hidden': 'true' }),
    h('span.n3a-filha-rot', rotRaiz),
    pendRaiz ? h('span.n3a-filha-tag.vez', 'Por ti') : null,
  );
  btPrincipal.addEventListener('click', () => selecionarFilhaSessao(c, null));
  abasEl.push(btPrincipal);

  for (const d of itens) {
    const id = d.sessao || '';
    const ativa = Boolean(id && c.filhaAtiva === id);
    const precisa = delegadoPrecisaDecisao(d);
    const rot = rotuloParticipante(d);
    const rotEl = h('span.n3a-filha-rot');
    revelarEm(rotEl, rot);

    let tag = null;
    if (d.estado === 'erro' || d.estado === 'travada') {
      tag = h('span.n3a-filha-tag.erro', d.estado === 'travada' ? 'Travada' : 'Erro');
    } else if (precisa) {
      tag = h('span.n3a-filha-tag.vez', 'Por ti');
    } else if (!id || d.estado === 'enfileirado') {
      tag = h('span.n3a-filha-tag', 'Na fila');
    } else if (d.papel === 'revisor') {
      tag = h('span.n3a-filha-tag', 'Rev');
    }

    const estRot = ROTULO_ESTADO_MULTI[d.estado] || d.estado;
    const tip = [rot, d.assunto && d.assunto !== rot ? d.assunto : '', estRot, id ? 'Clique para abrir nesta sessão (Ctrl+clique abre em aba)' : 'Aguardando vaga na fila'].filter(Boolean).join(' · ');

    const bt = h('button.n3a-filha-aba', {
      type: 'button',
      role: 'tab',
      disabled: !id,
      'data-filha-aba': id || `fila:${d.troca_id || rot}`,
      'data-filha-estado': d.estado,
      'data-filha-alerta': precisa ? '1' : '0',
      'aria-selected': ativa ? 'true' : 'false',
      title: tip,
    },
      h('span.n3a-filha-dot', { 'data-est': d.estado, 'aria-hidden': 'true' }),
      rotEl,
      tag,
    );
    if (id) {
      bt.addEventListener('click', (e) => {
        if (e && (e.metaKey || e.ctrlKey)) {
          emitir('abrir-sessao', { sessao: id, origem: bt, emAba: true });
          return;
        }
        selecionarFilhaSessao(c, id);
      });
    }
    abasEl.push(bt);
  }

  limpar(st.barra, abasEl);

  if (c.filhaAtiva) {
    desenharSubcabFilha(c, c.filhaAtiva, itens);
  }
  return true;
}

/** Liga o barramento de sub-abas dentro da sessão raiz `c` (idempotente). */
export function ligarSubAbasSessao(c) {
  if (!c || c.destruida || (c.o && c.o.ehSubAba) || c.__subAbas) return null;
  if (!c.raiz) return null;

  const barra = h('nav.n3a-filhas-barra', {
    role: 'tablist',
    'aria-label': 'Conversas desta sessão',
    hidden: true,
  });
  barra.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    const bts = [...barra.querySelectorAll('button.n3a-filha-aba:not(:disabled)')];
    if (bts.length < 2) return;
    const idx = bts.indexOf(e.target);
    if (idx < 0) return;
    e.preventDefault();
    const prox = bts[(idx + (e.key === 'ArrowRight' ? 1 : -1) + bts.length) % bts.length];
    if (prox && typeof prox.focus === 'function') prox.focus();
  });

  const subcab = h('div.n3a-filha-subcab');
  const corpoFilha = h('div.n3a-filha-corpo');
  const palco = h('div.n3a-filha-palco', { hidden: true }, subcab, corpoFilha);

  const topo = c.raiz.querySelector('.conv-topo');
  if (topo && typeof topo.after === 'function') topo.after(barra);
  else c.raiz.prepend(barra);
  c.raiz.append(palco);

  c.__subAbas = {
    barra,
    palco,
    subcab,
    corpoFilha,
    instFilha: null,
    principalOculta: false,
    scrollPrincipal: 0,
    ocultosAntes: null,
  };
  c.filhaAtiva = null;
  c.selecionarFilha = (id) => selecionarFilhaSessao(c, id);

  const atualizarSeRelevante = () => {
    if (!c.destruida) atualizarSubAbasSessao(c);
  };
  if (Array.isArray(c.desligar)) {
    c.desligar.push(ouvir('sessao', atualizarSeRelevante));
    c.desligar.push(ouvir('sessoes-lista', atualizarSeRelevante));
    c.desligar.push(ouvir('permissao', atualizarSeRelevante));
    c.desligar.push(() => destruirSubAbasSessao(c));
  }

  atualizarSubAbasSessao(c);
  return c.__subAbas;
}

export function destruirSubAbasSessao(c) {
  if (!c || !c.__subAbas) return;
  encerrarInstanciaFilha(c);
  c.filhaAtiva = null;
  if (c.raiz) c.raiz.removeAttribute('data-subaba-filha');
  if (c.__subAbas.barra) c.__subAbas.barra.remove();
  if (c.__subAbas.palco) c.__subAbas.palco.remove();
  c.__subAbas = null;
}
