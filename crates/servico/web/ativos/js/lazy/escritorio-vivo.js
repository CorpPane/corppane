// Faixa "Escritório ao vivo" na Caixa: especialistas/agentes ativos agora (`rodando` / `esperando_permissao`)
// com avatar vivo, função/especialidade, tarefa atual e clique para abrir a conversa.
// CSP C-8 / Trusted Types: só h(), limpar() e textContent, sem estilo inline nem HTML cru.

import { h, limpar } from '../dom.js';
import { criarAvatar } from '../avatar.js';
import { emitir, estado } from '../estado.js';
import { substituirPreservandoFoco } from '../multiAgente.js';
import { txt, resumoPasta, rotuloAgenteModelo } from '../util.js';

export function garantirCssEscritorioVivo() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-escritorio-vivo')) return;
  const link = h('link', {
    id: 'css-lazy-escritorio-vivo',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/escritorio-vivo.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

/**
 * Extrai lista ordenada de especialistas/agentes ativos (`rodando` ou `esperando_permissao`).
 * Função pura para testes unitários sem DOM.
 */
export function agentesAtivosEscritorio(sessoes, funcionarios = []) {
  const listaSessoes = sessoes instanceof Map
    ? [...sessoes.values()]
    : Array.isArray(sessoes) ? sessoes : [];
  const mapaFunc = new Map();
  for (const f of Array.isArray(funcionarios) ? funcionarios : []) {
    if (!f || typeof f !== 'object') continue;
    const sl = txt(f.slug || f.identificador).replace(/^@/, '').toLowerCase();
    if (sl) mapaFunc.set(sl, f);
  }

  const ativos = [];
  for (const s of listaSessoes) {
    if (!s || (s.estado !== 'rodando' && s.estado !== 'esperando_permissao')) continue;
    const funcSessao = s.funcionario && typeof s.funcionario === 'object' ? s.funcionario : null;
    const slugBruto = txt(
      (funcSessao && (funcSessao.slug || funcSessao.identificador))
      || (typeof s.funcionario === 'string' ? s.funcionario : '')
      || s.funcionario_slug
      || s.agente
      || s.sessao,
    ).replace(/^@/, '');
    const funcCatalogo = mapaFunc.get(slugBruto.toLowerCase()) || null;
    const nome = txt((funcSessao && funcSessao.nome) || (funcCatalogo && funcCatalogo.nome) || s.funcionario_nome || s.agente, slugBruto || 'Agente');
    const cargo = txt(
      (funcSessao && (funcSessao.cargo || funcSessao.especialidade))
      || (funcCatalogo && (funcCatalogo.cargo || funcCatalogo.especialidade))
      || '',
    );
    const tarefa = txt(s.titulo) || resumoPasta(s.pasta) || txt(s.sessao);
    ativos.push({
      sessao: txt(s.sessao),
      slug: slugBruto || txt(s.sessao),
      nome,
      cargo,
      tarefa,
      estado: s.estado,
      agente: txt(s.agente),
      modelo: txt(s.modelo),
      ultimaAtividadeMs: Date.parse(s.ultima_atividade) || 0,
    });
  }

  ativos.sort((a, b) => {
    const pa = a.estado === 'esperando_permissao' ? 0 : 1;
    const pb = b.estado === 'esperando_permissao' ? 0 : 1;
    if (pa !== pb) return pa - pb;
    return b.ultimaAtividadeMs - a.ultimaAtividadeMs;
  });
  return ativos;
}

/**
 * Monta e sincroniza a faixa "Escritório ao vivo" acima da lista da Caixa.
 */
export function ligarEscritorioVivo(v) {
  if (!v || !v.raiz) return null;
  if (v.escritorioVivo) return v.escritorioVivo;
  garantirCssEscritorioVivo();

  const cont = h('span.contador-aba', '0');
  const resumo = h('span.escritorio-vivo-resumo', 'Nenhum especialista ativo');
  const faixa = h('div.escritorio-vivo-faixa', { 'aria-label': 'Especialistas em atividade' });
  const sec = h('section.escritorio-vivo.cartao', {
    'aria-label': 'Escritório ao vivo',
    'data-escritorio-vivo': '1',
  },
    h('div.escritorio-vivo-cab',
      h('div.sec-tit', h('span.escritorio-vivo-pulso', { 'aria-hidden': 'true' }), h('h2', 'Escritório ao vivo'), cont),
      resumo,
    ),
    faixa,
  );

  const ancora = v.secAgora || v.raiz.querySelector('.caixa-sec');
  if (ancora && ancora.parentNode === v.raiz) {
    if (typeof ancora.before === 'function') ancora.before(sec);
    else if (typeof v.raiz.insertBefore === 'function') v.raiz.insertBefore(sec, ancora);
    else if (typeof v.raiz.replaceChildren === 'function') {
      const filhos = [...v.raiz.childNodes];
      filhos.splice(filhos.indexOf(ancora), 0, sec);
      v.raiz.replaceChildren(...filhos);
    } else {
      v.raiz.append(sec);
    }
  } else {
    v.raiz.append(sec);
  }

  let funcionarios = [];

  function criarCard(item) {
    const rotEstado = item.estado === 'esperando_permissao' ? 'Por ti' : 'Rodando';
    const seloCls = item.estado === 'esperando_permissao' ? 'selo vez' : 'selo ok';
    const subFunc = item.cargo || rotuloAgenteModelo(item.agente, item.modelo).texto;
    const showSlug = item.slug && item.nome.toLowerCase() !== item.slug.toLowerCase() ? `@${item.slug}` : '';
    const bt = h('button.escritorio-vivo-card', {
      type: 'button',
      'data-sessao': item.sessao,
      'data-estado': item.estado,
      'aria-label': `${item.nome}${subFunc ? ` · ${subFunc}` : ''} · ${item.tarefa} · ${rotEstado}`,
    },
      h('div.escritorio-vivo-card-topo',
        criarAvatar(item.slug, item.estado, 'm', undefined, { animar: true }),
        h('div.escritorio-vivo-id',
          h('div.escritorio-vivo-nome-linha',
            h('strong.escritorio-vivo-nome', item.nome),
            showSlug ? h('span.esp-slug.mono', showSlug) : null,
          ),
          subFunc ? h('span.escritorio-vivo-funcao', subFunc) : null,
        ),
        h('span', { classe: seloCls }, rotEstado),
      ),
      h('div.escritorio-vivo-tarefa', item.tarefa),
    );
    bt.addEventListener('click', () => emitir('abrir-sessao', { sessao: item.sessao, origem: bt }));
    return bt;
  }

  function atualizar(novosFuncionarios) {
    if (Array.isArray(novosFuncionarios)) funcionarios = novosFuncionarios;
    const ativos = agentesAtivosEscritorio(estado.sessoes, funcionarios);
    cont.textContent = String(ativos.length);
    sec.setAttribute('data-ativos', String(ativos.length));
    if (!ativos.length) {
      resumo.textContent = 'Todos livres agora';
      substituirPreservandoFoco(
        faixa,
        h('p.escritorio-vivo-vazio', 'Nenhum especialista trabalhando no momento — envie um pedido acima para começar.'),
        v.campoTexto,
      );
      return;
    }
    const porTi = ativos.filter((a) => a.estado === 'esperando_permissao').length;
    resumo.textContent = porTi
      ? `${ativos.length} em atividade (${porTi} esperando por ti)`
      : `${ativos.length} ${ativos.length === 1 ? 'especialista ativo' : 'especialistas ativos'}`;
    substituirPreservandoFoco(faixa, ativos.map(criarCard), v.campoTexto);
  }

  function zerar() {
    funcionarios = [];
    cont.textContent = '0';
    resumo.textContent = 'Nenhum especialista ativo';
    limpar(faixa);
  }

  v.escritorioVivo = { el: sec, atualizar, zerar };
  atualizar();
  return v.escritorioVivo;
}
