// Sub-vistas lazy da Conversa ('terminal' e 'pasta'), carregadas sob demanda por conversa.js.
// 100% CSP C-8 / Trusted Types: sem estilo inline e sem HTML injetado.

import { h, botao, limpar } from '../dom.js';
import { api, ErroApi, mensagemAmigavel } from '../api.js';
import { estado, areaAtual, emitir } from '../estado.js';
import { renderFerramenta } from '../ferramenta.js';
import { revelarEm } from '../revelar.js';
import { txt, bytes } from '../util.js';
import { montarAbaTerminal, desmontarAbaTerminal } from './terminal-aba.js';

function areaDaConversa(c) {
  return (c && c.info && c.info.area) || estado.areaAtiva || 'trabalho';
}

function caminhosTocados(c) {
  const fers = (c && Array.isArray(c.itens) ? c.itens : [])
    .filter((it) => it && it.tipo === 'ferramenta' && it.dados);
  const caminhos = new Set();
  for (const it of fers) {
    const d = it.dados;
    for (const loc of Array.isArray(d.locais) ? d.locais : []) {
      if (loc && typeof loc.caminho === 'string' && loc.caminho.trim()) caminhos.add(loc.caminho.trim());
    }
    for (const cam of Array.isArray(d.caminhos) ? d.caminhos : []) {
      if (cam && typeof cam.caminho === 'string' && cam.caminho.trim()) caminhos.add(cam.caminho.trim());
    }
    for (const b of Array.isArray(d.conteudo) ? d.conteudo : []) {
      if (b && b.tipo === 'mudanca' && b.mudanca && typeof b.mudanca.caminho === 'string' && b.mudanca.caminho.trim()) {
        caminhos.add(b.mudanca.caminho.trim());
      }
    }
  }
  return [...caminhos];
}

function raizesDaArea(areaObj) {
  if (!areaObj) return [];
  const brutas = [areaObj.caminho, ...(Array.isArray(areaObj.raizes_nos) ? areaObj.raizes_nos : [])];
  const vistas = new Set();
  const out = [];
  for (const r of brutas) {
    if (typeof r !== 'string') continue;
    const norm = r.trim().replace(/\\/g, '/').replace(/\/+$/, '');
    if (!norm || vistas.has(norm)) continue;
    vistas.add(norm);
    out.push(norm);
  }
  out.sort((a, b) => b.length - a.length);
  return out;
}

function normalizarCaminhoArea(bruto, pastaConversa, areaObj) {
  const raw = txt(bruto).trim();
  if (!raw) return '';
  const bases = raizesDaArea(areaObj);
  const norm = raw.replace(/\\/g, '/');
  for (const baseArea of bases) {
    if (norm.startsWith(baseArea + '/')) return norm.slice(baseArea.length + 1);
    if (norm === baseArea) return '';
  }
  const baseConv = txt(pastaConversa).replace(/\\/g, '/').replace(/\/+$/, '');
  if (baseConv && !norm.startsWith('/')) {
    const baseArea = bases.find((b) => baseConv.startsWith(b + '/'));
    if (baseArea) {
      const relConv = baseConv.slice(baseArea.length + 1);
      return norm.startsWith(relConv + '/') ? norm : `${relConv}/${norm}`;
    }
  }
  return norm.replace(/^\/+/, '');
}

function caminhoPai(caminho) {
  const s = txt(caminho).replace(/\/+$/, '');
  if (!s) return '';
  const idx = s.lastIndexOf('/');
  return idx > 0 ? s.slice(0, idx) : '';
}

function montarTerminal(c, painel) {
  const area = areaDaConversa(c);
  const abaId = `conv-term-${c.sessao}`;
  const abaObj = { id: abaId, tipo: 'terminal', pasta: txt(c.info && c.info.pasta) };
  const boxTerm = h('div.cvp-term-host');
  const hostTerm = h('section.cartao.cvp-pasta-info',
    h('div.cvp-sub-cab', h('h2', 'Terminal interativo')),
    boxTerm);
  const secCmds = h('section.cartao.cvp-pasta-info');

  function atualizarComandos(conv) {
    const fers = (conv && Array.isArray(conv.itens) ? conv.itens : [])
      .filter((it) => it && it.tipo === 'ferramenta' && it.dados && it.dados.tipo === 'executar');
    if (!fers.length) {
      limpar(secCmds,
        h('h2', 'Comandos executados nesta conversa'),
        h('p.apoio', 'Nenhum comando executado pelo agente nesta conversa ainda.'));
      return;
    }
    limpar(secCmds,
      h('h2', 'Comandos executados nesta conversa'),
      h('div.lista', fers.map((it) => renderFerramenta(null, it, { sessao: conv.sessao }))));
  }

  limpar(painel, hostTerm, secCmds);
  montarAbaTerminal(abaObj, boxTerm, area, { pasta: abaObj.pasta });
  atualizarComandos(c);

  return {
    atualizar: (conv) => atualizarComandos(conv),
    destruir: () => desmontarAbaTerminal(abaId),
  };
}

function montarPasta(c, painel) {
  const area = areaDaConversa(c);
  const noConv = txt(c && c.info && c.info.no).trim();
  const areaObj = areaAtual();
  const pastaConv = txt(c.info && c.info.pasta);
  let destruida = false;
  let ctl = typeof AbortController === 'function' ? new AbortController() : null;
  let caminhoAtual = '';
  if (pastaConv) {
    const conv = pastaConv.replace(/\\/g, '/').replace(/\/+$/, '');
    const base = raizesDaArea(areaObj).find((b) => conv.startsWith(b + '/'));
    if (base) caminhoAtual = conv.slice(base.length + 1);
  }

  const secTocados = h('section.cartao.cvp-pasta-info');
  const elBreadcrumb = h('span.mono');
  const elListaArvore = h('div.cvp-arvore-lista');
  const secArvore = h('section.cartao.cvp-pasta-info',
    h('div.cvp-sub-cab',
      h('h2', 'Arquivos da pasta'),
      h('div.acoes',
        botao('Raiz', { classe: 'fantasma pequeno', 'data-acao': 'pasta-raiz' }, () => carregarArvore('')),
        botao('Subir', { classe: 'fantasma pequeno', 'data-acao': 'pasta-subir' }, () => carregarArvore(caminhoPai(caminhoAtual))),
        botao('Atualizar', { classe: 'fantasma pequeno', icone: 'recarregar', 'data-acao': 'pasta-recarregar' }, () => carregarArvore(caminhoAtual)),
      ),
    ),
    h('div.apoio', 'Caminho: ', elBreadcrumb),
    elListaArvore,
  );
  const secPrevia = h('section.cartao.cvp-pasta-info', { hidden: true });

  function novoSinal() {
    if (ctl) {
      try { ctl.abort(); } catch { /* ignora */ }
    }
    ctl = typeof AbortController === 'function' ? new AbortController() : null;
    return ctl ? ctl.signal : undefined;
  }

  async function abrirPrevia(caminho) {
    if (destruida || !caminho) return;
    const camArea = normalizarCaminhoArea(caminho, pastaConv, areaObj);
    secPrevia.hidden = false;
    limpar(secPrevia,
      h('div.cvp-sub-cab', h('h2', 'Prévia de arquivo'), h('span.mono', camArea)),
      h('p.apoio', 'Carregando…'));
    try {
      const { dados } = await api.arquivosTexto(area, camArea, novoSinal(), noConv);
      if (destruida) return;
      const pre = h('pre.saida');
      revelarEm(pre, txt(dados && dados.conteudo));
      limpar(secPrevia,
        h('div.cvp-sub-cab',
          h('h2', 'Prévia de arquivo'),
          botao('Abrir no editor', { classe: 'fantasma pequeno', icone: 'externo', 'data-acao': 'abrir-arquivo-aba' }, () => emitir('arquivo:abrir', { caminho: camArea, area, ...(noConv ? { no: noConv } : {}) })),
        ),
        h('div.apoio.mono', camArea),
        pre);
    } catch (e) {
      if (destruida || (e && e.name === 'AbortError')) return;
      const msg = e instanceof ErroApi && e.status === 415
        ? 'Arquivo binário: sem prévia de texto aqui.'
        : mensagemAmigavel(e);
      limpar(secPrevia,
        h('div.cvp-sub-cab',
          h('h2', 'Prévia de arquivo'),
          botao('Abrir na aba', { classe: 'fantasma pequeno', icone: 'externo' }, () => emitir('arquivo:abrir', { caminho: camArea, area, ...(noConv ? { no: noConv } : {}) })),
        ),
        h('div.apoio.mono', camArea),
        h('p.apoio', msg));
    }
  }

  async function carregarArvore(caminho) {
    if (destruida) return;
    caminhoAtual = txt(caminho);
    elBreadcrumb.textContent = caminhoAtual || '/';
    limpar(elListaArvore, h('p.apoio', 'Carregando arquivos…'));
    try {
      const { dados } = await api.arquivosArvore(area, caminhoAtual, { profundidade: 1, limite: 300 }, novoSinal());
      if (destruida) return;
      const brutos = Array.isArray(dados && dados.itens)
        ? dados.itens
        : Array.isArray(dados && dados.entradas)
          ? dados.entradas
          : [];
      const itens = [...brutos].sort((a, b) => {
        const pa = a && a.tipo === 'pasta' ? 0 : 1;
        const pb = b && b.tipo === 'pasta' ? 0 : 1;
        if (pa !== pb) return pa - pb;
        return txt(a && a.nome).localeCompare(txt(b && b.nome), 'pt-BR', { numeric: true });
      });
      if (!itens.length) {
        limpar(elListaArvore, h('p.apoio', 'Pasta vazia.'));
        return;
      }
      limpar(elListaArvore, h('ul.perm-caminhos', itens.map((it) => {
        const ehPasta = it && it.tipo === 'pasta';
        const nome = txt(it && it.nome) || txt(it && it.caminho);
        const cam = txt(it && it.caminho) || (caminhoAtual ? `${caminhoAtual}/${nome}` : nome);
        const meta = !ehPasta && Number.isFinite(Number(it && it.tamanho)) ? ` · ${bytes(Number(it.tamanho))}` : '';
        return h('li',
          botao(`${nome}${meta}`, {
            classe: 'fantasma pequeno',
            icone: ehPasta ? 'pasta' : 'arquivo',
            'data-caminho-arvore': cam,
          }, () => (ehPasta ? carregarArvore(cam) : abrirPrevia(cam))));
      })));
    } catch (e) {
      if (destruida || (e && e.name === 'AbortError')) return;
      limpar(elListaArvore, h('p.apoio', mensagemAmigavel(e)));
    }
  }

  function atualizarTocados(conv) {
    const lista = caminhosTocados(conv);
    limpar(secTocados,
      h('h2', 'Pasta da conversa'),
      h('p.mono', txt(conv && conv.info && conv.info.pasta, '—')),
      lista.length
        ? h('div',
          h('h3', 'Caminhos tocados nesta conversa'),
          h('ul.perm-caminhos', lista.map((cam) => h('li',
            botao(cam, { classe: 'fantasma pequeno mono', icone: 'arquivo', 'data-caminho-tocado': cam }, () => abrirPrevia(cam))))))
        : h('p.apoio', 'Nenhum arquivo lido ou editado ainda.'));
  }

  limpar(painel, secTocados, secArvore, secPrevia);
  atualizarTocados(c);
  carregarArvore(caminhoAtual);

  return {
    atualizar: (conv) => atualizarTocados(conv),
    destruir: () => {
      destruida = true;
      if (ctl) {
        try { ctl.abort(); } catch { /* ignora */ }
        ctl = null;
      }
    },
  };
}

/** Monta a sub-vista lazy ('terminal' ou 'pasta') da conversa e devolve controle de ciclo de vida. */
export function montarSubvistaConversa(tipo, c, painel) {
  if (tipo === 'terminal') return montarTerminal(c, painel);
  if (tipo === 'pasta') return montarPasta(c, painel);
  return null;
}
