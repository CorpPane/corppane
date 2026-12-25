// Paleta de busca rápida (Ctrl+K) carregada sob demanda (C-33 / PS-C4).
// 100% CSP C-8 / Trusted Types, sem HTML cru e com revelação M-73.

import { h, botao, limpar } from '../dom.js';
import { estado, ehSoApps } from '../estado.js';
import { textoBusca, ordenarSessoes } from '../vistas.js';
import { abrirDialogo } from '../dialogos.js';
import { criarAvatar } from '../avatar.js';
import { revelarEm } from '../revelar.js';
import { ROTULO_ESTADO, txt, resumoPasta } from '../util.js';

export function abrirDialogoBusca(dep) {
  const {
    abas, vistas, painelLat, sidebar,
    temaEfetivo, alternarTemaClaroEscuro,
    irNovoPedido, abrirEspacos, iniciarPareamento,
    trocarArea, navegar, abrirSessao, fecharSessaoMovel,
    rotulosVistas, rotas, vistasLista, ancoraBusca,
  } = dep;
  // N3-B: Ctrl+Shift+K abre direto a busca geral (busca.db); a paleta tem a entrada "Buscar em tudo".
  const buscaGeral = (q = '') => import('./n3b-busca.js').then((m) => m.abrirBusca(q));
  if (dep.tudo) { buscaGeral(); return; }

  const campo = h('input.campo', {
    type: 'search',
    placeholder: 'Buscar ou ir…',
    'aria-label': 'Buscar ou ir',
    autocomplete: 'off',
  });
  const lista = h('div.busca-grupos', { 'aria-label': 'Resultados da busca' });
  let idxAtivo = 0;

  const acoesBase = [
    ...(!ehSoApps() ? [
      { rotulo: 'Novo pedido', apoio: 'Ir para Caixa e focar compositor', fn: () => irNovoPedido() },
      { rotulo: 'Fazer brainstorming pra mim', apoio: 'Ideias e rotinas personalizadas (/ideias)', fn: () => navegar('ideias', true, 'para-voce') },
      { rotulo: 'Buscar em tudo', apoio: 'Conversas, tarefas, Drive, Wiki e memória (Ctrl+Shift+K)', fn: () => buscaGeral(campo.value) },
      { rotulo: 'Nova aba', apoio: 'Alt+T', fn: () => abas && abas.abrir({ tipo: 'nova', titulo: 'Nova aba' }) },
      { rotulo: 'Alternar painel lateral', apoio: 'Arquivos / Conversas (Ctrl+\\)', fn: () => painelLat && painelLat.alternar('arquivos') },
      { rotulo: 'Espaços salvos', apoio: 'Salvar ou restaurar arranjo de abas', fn: () => abrirEspacos() },
    ] : []),
    { rotulo: 'Recolher/expandir menu lateral', apoio: 'Ctrl+B', fn: () => sidebar && sidebar.alternarRail() },
    ...(!ehSoApps() ? [{ rotulo: 'Ir para Máquinas', apoio: 'Conexões › Máquinas', fn: () => navegar('conexoes', true, 'maquinas') }] : []),
    { rotulo: 'Ir para Páginas publicadas', apoio: 'Páginas publicadas (/apps/publicados)', fn: () => navegar('apps', true, 'publicados') },
    { rotulo: 'Passkeys e 2FA', apoio: 'Configurações › Conta (Passkey, verificação em dois passos, senha)', fn: () => navegar('config', true, 'conta') },
    { rotulo: 'Alternar tema claro/escuro', apoio: `Agora: ${temaEfetivo()}`, fn: () => alternarTemaClaroEscuro() },
    ...(!ehSoApps() && estado.eu && estado.eu.tipo_ator === 'pessoa'
      ? [{ rotulo: 'Parear máquina', apoio: 'Gerar código de pareamento', fn: () => iniciarPareamento() }]
      : []),
  ];

  const vistasVisiveis = ehSoApps() ? vistasLista.filter((v) => ['apps', 'config', 'porti'].includes(v)) : vistasLista;
  const irParaBase = vistasVisiveis.map((v) => ({
    vista: v,
    rotulo: v === 'conexoes' ? 'Conexões › Máquinas' : v === 'config' ? 'Configurações › Conta' : rotulosVistas[v],
    apoio: rotas[v],
  }));

  const marcarAtivo = () => {
    const bts = [...lista.querySelectorAll('button.busca-item')];
    if (!bts.length) return;
    idxAtivo = ((idxAtivo % bts.length) + bts.length) % bts.length;
    bts.forEach((b, i) => b.classList.toggle('ativo', i === idxAtivo));
  };

  const desenhar = () => {
    const q = String(campo.value || '').trim().toLowerCase();
    const grupos = [];

    const acs = acoesBase.filter((a) => !q || `${a.rotulo} ${a.apoio}`.toLowerCase().includes(q));
    if (acs.length) {
      grupos.push(h('section.busca-grupo',
        h('h3', 'Ações'),
        h('ul.busca-lista', acs.map((a) => {
          const b = botao('', { classe: 'fantasma busca-item' }, () => { dlg.close(); a.fn(); });
          b.append(h('span', a.rotulo), h('span.apoio', a.apoio));
          return h('li', b);
        })),
      ));
    }

    const areasDisp = estado.areas.filter((a) => !a.arquivada && (!q || `${a.nome} ${a.id}`.toLowerCase().includes(q)));
    if (areasDisp.length > 1) {
      grupos.push(h('section.busca-grupo',
        h('h3', 'Áreas'),
        h('ul.busca-lista', areasDisp.map((a) => {
          const b = botao('', { classe: 'fantasma busca-item' }, () => { dlg.close(); trocarArea(a.id); });
          const sp = h('span');
          revelarEm(sp, a.nome);
          b.append(h('span.area-cor', { 'data-cor-area': a.cor, 'aria-hidden': 'true' }), sp, h('span.apoio', a.id === estado.areaAtiva ? 'Ativa' : 'Trocar área'));
          return h('li', b);
        })),
      ));
    }

    const irs = irParaBase.filter((x) => !q || `${x.rotulo} ${x.apoio}`.toLowerCase().includes(q));
    if (irs.length) {
      grupos.push(h('section.busca-grupo',
        h('h3', 'Ir para'),
        h('ul.busca-lista', irs.map((x) => {
          const b = botao('', { classe: 'fantasma busca-item' }, () => {
            dlg.close();
            fecharSessaoMovel();
            navegar(x.vista);
          });
          b.append(h('span', x.rotulo), h('span.apoio', x.apoio));
          return h('li', b);
        })),
      ));
    }

    const convs = ordenarSessoes([...estado.sessoes.values()]).filter((s) => !q || textoBusca(s).includes(q)).slice(0, 12);
    if (convs.length) {
      grupos.push(h('section.busca-grupo',
        h('h3', 'Conversas'),
        h('ul.busca-lista', convs.map((s) => {
          const b = botao('', { classe: 'fantasma busca-item', 'data-sessao': s.sessao }, () => {
            dlg.close();
            abrirSessao(s.sessao, ancoraBusca);
          });
          b.append(criarAvatar(txt(s.agente) || s.sessao, s.estado, 'p'), h('span', txt(s.titulo) || resumoPasta(s.pasta) || s.sessao), h('span.apoio', ROTULO_ESTADO[s.estado] || ''));
          return h('li', b);
        })),
      ));
    }

    const agentesMap = new Map();
    for (const s of estado.sessoes.values()) {
      if (!s.agente) continue;
      const k = txt(s.agente);
      const atual = agentesMap.get(k) || { nome: k, rodando: false };
      if (s.estado === 'rodando') atual.rodando = true;
      agentesMap.set(k, atual);
    }
    for (const n of estado.nos) {
      const ags = n && n.ultimo_estado && Array.isArray(n.ultimo_estado.agentes) ? n.ultimo_estado.agentes : [];
      for (const a of ags) if (a && a.agente && !agentesMap.has(txt(a.agente))) agentesMap.set(txt(a.agente), { nome: txt(a.agente), rodando: false });
    }
    const ags = [...agentesMap.values()].filter((a) => !q || a.nome.toLowerCase().includes(q)).sort((a, b) => a.nome.localeCompare(b.nome));
    if (ags.length) {
      grupos.push(h('section.busca-grupo',
        h('h3', 'Agentes em uso'),
        h('ul.busca-lista', ags.map((a) => {
          const b = botao('', { classe: 'fantasma busca-item' }, () => {
            dlg.close();
            fecharSessaoMovel();
            navegar('caixa');
            if (vistas && vistas.caixa) vistas.caixa.filtrarPorAgente(a.nome);
          });
          b.append(criarAvatar(a.nome, a.rodando ? 'rodando' : 'livre', 'p'), h('span', a.nome), h('span.apoio', a.rodando ? 'Rodando' : 'Filtrar na Caixa'));
          return h('li', b);
        })),
      ));
    }

    idxAtivo = 0;
    limpar(lista, grupos.length ? grupos : h('p.apoio', 'Nenhum resultado encontrado.'));
    marcarAtivo();
  };

  campo.addEventListener('input', desenhar);
  campo.addEventListener('keydown', (e) => {
    const bts = [...lista.querySelectorAll('button.busca-item')];
    if (e.key === 'ArrowDown') { e.preventDefault(); idxAtivo++; marcarAtivo(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); idxAtivo--; marcarAtivo(); }
    else if (e.key === 'Enter') { e.preventDefault(); if (bts[idxAtivo]) bts[idxAtivo].click(); }
  });
  const dlg = abrirDialogo({ titulo: 'Buscar ou ir', corpo: [campo, lista], classe: 'busca' });
  desenhar();
  campo.focus();
}
