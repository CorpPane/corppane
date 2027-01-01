// Popover rápido (.topo-maq) e árvore viva lateral de Servidores Conectados
// (CADERNO-TELA-SERVIDORES v1.1 W-141, W-142). Sem estilo inline, sem HTML cru.

import { h, botao, limpar, icone } from '../dom.js';
import { criarAvatar } from '../avatar.js';
import { estado, ehSoApps, souAdmin } from '../estado.js';
import { avisar } from '../dialogos.js';
import { mensagemAmigavel } from '../api.js';
import { txt, tempoRelativo } from '../util.js';
import {
  apiServidores, storeServidores, ROTULO_ESTADO_SRV, ROTULO_TRANSPORTE, SIGLA_AMBIENTE,
  ROTULO_AMBIENTE, ROTULO_TIPO_BIND, ambienteCritico, servidorBloqueado,
  revelarSpan, revelarTexto, garantirCssServidores, precedenciaLedPainel,
} from './servidores-api.js';

function ehPessoa() {
  return !ehSoApps() && (!estado.eu || estado.eu.tipo_ator === 'pessoa');
}

function classeLedServidor(est) {
  if (est === 'online' || est === 'conectado') return 'estado-conectado';
  if (est === 'chave_alterada') return 'estado-erro';
  if (est === 'degradado' || est === 'aguardando_host_key') return 'estado-esperando_permissao';
  return 'estado-desconectado';
}

function podeTerminal(srv) {
  if (!ehPessoa()) return { ok: false, motivo: 'Apenas pessoas podem abrir terminal SSH.' };
  if (servidorBloqueado(srv.estado_conexao) || srv.estado_conexao === 'offline') {
    return { ok: false, motivo: `Indisponível: ${ROTULO_ESTADO_SRV[srv.estado_conexao] || txt(srv.estado_conexao)}.` };
  }
  const niv = srv.permissao_efetiva || (souAdmin() ? 'operar' : 'nenhum');
  if (niv !== 'operar' && niv !== 'operar_com_aprovacao') {
    return { ok: false, motivo: 'Requer permissão de operação neste servidor.' };
  }
  if (ambienteCritico(srv.ambiente) && !souAdmin()) {
    return { ok: false, motivo: 'Terminal em produção/banco exige administrador + Nível 3.' };
  }
  return { ok: true, motivo: '' };
}

function podeArquivos(srv, ehNo) {
  if (!ehPessoa()) return { ok: false, motivo: 'Apenas pessoas podem abrir arquivos.' };
  if (ehNo) {
    const online = srv.estado_conexao === 'conectado' || srv.estado_conexao === 'online';
    return online ? { ok: true, motivo: '' } : { ok: false, motivo: 'Nó offline.' };
  }
  if (servidorBloqueado(srv.estado_conexao) || srv.estado_conexao === 'offline') {
    return { ok: false, motivo: `Indisponível: ${ROTULO_ESTADO_SRV[srv.estado_conexao] || txt(srv.estado_conexao)}.` };
  }
  const niv = srv.permissao_efetiva || (souAdmin() ? 'operar' : 'nenhum');
  if (niv === 'nenhum') return { ok: false, motivo: 'Sem permissão de leitura neste servidor.' };
  return { ok: true, motivo: '' };
}

function badgeAmbiente(amb) {
  const sig = SIGLA_AMBIENTE[amb];
  if (!sig) return null;
  const cls = amb === 'producao' ? 'selo srv-amb-prod' : amb === 'banco' ? 'selo srv-amb-banco' : 'selo';
  return h('span', { classe: cls, title: ROTULO_AMBIENTE[amb] || '' }, sig);
}

/** Atualiza o indicador .topo-maq na barra superior (W-141 #1). */
export function atualizarIndicadorServidores(els = {}, store = storeServidores) {
  const st = store.estado;
  const info = precedenciaLedPainel(st.totais, st.servidores_ssh);
  if (els.botao) {
    els.botao.setAttribute('aria-label', info.aria);
    if (info.chaveAlterada > 0) els.botao.setAttribute('data-chave-alterada', String(info.chaveAlterada));
    else els.botao.removeAttribute('data-chave-alterada');
  }
  if (els.led) els.led.className = `led ${info.classeLed}`;
  if (els.rotulo) els.rotulo.textContent = info.longo;
  if (els.curto) els.curto.textContent = info.curto;
  return info;
}

/** Popover rápido unificado (#pop-maquinas, W-141 #2). */
export function montarPopoverServidores(el, deps = {}) {
  const store = deps.store || storeServidores;
  if (ehSoApps()) {
    limpar(el);
    return { atualizar() {}, destruir() {} };
  }
  garantirCssServidores();
  const origemFoco = typeof document !== 'undefined' ? document.activeElement : null;

  function fecharPopover() {
    if (deps.aoFechar) deps.aoFechar();
    if (origemFoco && origemFoco.isConnected && typeof origemFoco.focus === 'function') origemFoco.focus();
  }

  const onKey = (e) => {
    if (e.key === 'Escape' && !e.defaultPrevented) {
      e.preventDefault();
      fecharPopover();
    }
  };
  const onFora = (e) => {
    if (e.target && typeof el.contains === 'function' && !el.contains(e.target)) fecharPopover();
  };
  el.addEventListener('keydown', onKey);
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('pointerdown', onFora);
  }

  function linhaItem(item, ehNo) {
    const est = txt(item.estado_conexao, 'offline');
    const online = est === 'online' || est === 'conectado' || est === 'degradado';
    const rtt = Number.isFinite(Number(item.rtt_ms)) && online ? `${Math.round(Number(item.rtt_ms))} ms` : '—';
    const tipoRotulo = ehNo ? 'Nó do Núcleo' : (ROTULO_TRANSPORTE[item.transporte] || 'SSH');
    const termOk = !ehNo && podeTerminal(item).ok;
    const cont = [];
    if (Number(item.terminais_ativos) > 0) cont.push(`${item.terminais_ativos} term.`);
    if (Number(item.sessoes_ativas) > 0) cont.push(`${item.sessoes_ativas} ag.`);

    return h('div.srv-linha-item', { 'data-servidor-id': txt(item.id || item.no) },
      h('div.srv-card-meta',
        h(`span.led.${classeLedServidor(est)}`, { title: ROTULO_ESTADO_SRV[est] || est }),
        revelarSpan('srv-no-nome', item.nome || item.id || item.no, 'Servidor'),
        h('span.selo', tipoRotulo),
        item.ambiente === 'producao' ? h('span.selo.srv-amb-prod', 'Produção') : badgeAmbiente(item.ambiente),
        h('span.srv-rtt', rtt),
        cont.length ? h('span.num', cont.join(' · ')) : null,
      ),
      h('div.srv-card-acoes',
        termOk && deps.aoAbrirTerminal
          ? botao('Terminal', { classe: 'fantasma pequeno', icone: 'terminal' }, (e) => {
            if (deps.aoFechar) deps.aoFechar();
            deps.aoAbrirTerminal(item, { split: !!e.altKey });
          })
          : null,
        online && ehPessoa() && deps.aoNovaConversa
          ? botao('Nova conversa', { classe: 'fantasma pequeno', icone: 'conversas' }, () => {
            if (deps.aoFechar) deps.aoFechar();
            deps.aoNovaConversa(item, { ehNo });
          })
          : null,
      ),
    );
  }

  function desenhar() {
    if (ehSoApps()) { limpar(el); return; }
    const st = store.estado;
    const t = st.totais || {};
    const criticos = st.servidores_ssh.filter((s) => s.estado_conexao === 'chave_alterada');

    const cab = h('div.srv-cab',
      h('strong', 'Servidores'),
      h('span.num', `${Number(t.online) || 0} de ${Number(t.total) || 0} online · ${Number(t.terminais_ativos) || 0} terminais · ${Number(t.sessoes_ativas) || 0} sessões`),
    );

    const alerta = criticos.length
      ? h('div.srv-alerta-critico', { role: 'alert' },
        h('span', `${criticos.length} servidor(es) com chave alterada — bloqueado por segurança.`),
        botao('Revisar chave alterada', { classe: 'perigo pequeno' }, () => {
          if (deps.aoFechar) deps.aoFechar();
          if (deps.aoAbrirModal) deps.aoAbrirModal('chave_alterada', criticos[0]);
        }),
      )
      : null;

    const grupos = [];
    if (st.servidores_ssh.length) {
      grupos.push(h('div.srv-pop-grupo',
        h('div.sec-tit', 'Servidores SSH'),
        ...st.servidores_ssh.map((s) => linhaItem(s, false)),
      ));
    }
    if (st.nos.length) {
      grupos.push(h('div.srv-pop-grupo',
        h('div.sec-tit', 'Nós do Núcleo'),
        ...st.nos.map((n) => linhaItem(n, true)),
      ));
    }
    if (!grupos.length) {
      grupos.push(h('p.apoio', st.situacao === 'carregando' ? 'Carregando servidores…' : 'Nenhum servidor conectado.'));
    }

    const rodape = h('div.srv-card-acoes',
      deps.aoAbrirPainel ? botao('Abrir painel', { classe: 'fantasma pequeno', icone: 'externo' }, () => { if (deps.aoFechar) deps.aoFechar(); deps.aoAbrirPainel(); }) : null,
      deps.aoFixarLateral ? botao('Fixar na lateral', { classe: 'fantasma pequeno', icone: 'fixar' }, () => { if (deps.aoFechar) deps.aoFechar(); deps.aoFixarLateral(); }) : null,
      ehPessoa() && deps.aoAbrirModal ? botao('Conectar servidor', { classe: 'primario pequeno', icone: 'novo' }, () => { if (deps.aoFechar) deps.aoFechar(); deps.aoAbrirModal('conectar'); }) : null,
    );

    limpar(el, h('div.srv-pop', { role: 'dialog', 'aria-label': 'Servidores conectados' }, cab, alerta, ...grupos, rodape));
  }

  const desassinar = store.assinar(desenhar);
  desenhar();
  return {
    atualizar: desenhar,
    destruir() {
      desassinar();
      if (typeof el.removeEventListener === 'function') el.removeEventListener('keydown', onKey);
      if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
        document.removeEventListener('pointerdown', onFora);
      }
    },
  };
}

/** Árvore viva de Servidores no painel lateral (.painel-lat, W-142). */
export function montarArvoreServidores(el, deps = {}) {
  const store = deps.store || storeServidores;
  const apiSrv = deps.api || apiServidores;
  if (ehSoApps()) {
    limpar(el);
    return { atualizar() {}, destruir() {} };
  }
  garantirCssServidores();

  let busca = '';
  let filtroEstado = 'todos'; // todos | online | alertas
  const expandidos = new Set();

  const campoBusca = h('input', {
    type: 'search',
    placeholder: 'Filtrar servidores…',
    'aria-label': 'Filtrar servidores',
    on: { input: () => { busca = txt(campoBusca.value).trim().toLowerCase(); desenharLista(); } },
  });

  const corpoLista = h('div.srv-arvore-corpo');

  function casaFiltro(item, ehNo) {
    const est = txt(item.estado_conexao, 'offline');
    if (filtroEstado === 'online' && est !== 'online' && est !== 'conectado') return false;
    if (filtroEstado === 'alertas' && est !== 'chave_alterada' && est !== 'aguardando_host_key' && est !== 'degradado' && est !== 'offline') return false;
    if (!busca) return true;
    const alvo = [
      item.nome, item.slug, item.host, item.ambiente, item.transporte, item.no,
      ...(Array.isArray(item.tags) ? item.tags : []),
    ].map((x) => txt(x).toLowerCase()).join(' ');
    return alvo.includes(busca);
  }

  function sublinhaResumo(item, ehNo) {
    if (item.estado_conexao === 'chave_alterada') return 'Chave alterada — bloqueado';
    if (item.estado_conexao === 'aguardando_host_key') return 'Aguardando host key';
    if (item.estado_conexao === 'pausado') return 'Pausado';
    const partes = [];
    if (!ehNo && Number(item.terminais_ativos) > 0) partes.push(`${item.terminais_ativos} terminal(is)`);
    if (Number(item.sessoes_ativas) > 0) partes.push(`${item.sessoes_ativas} agente(s)`);
    if (Number(item.tarefas_ativas) > 0) partes.push(`${item.tarefas_ativas} tarefa(s)`);
    if (Number(item.tuneis_ativos) > 0) partes.push(`${item.tuneis_ativos} túnel(is)`);
    return partes.join(' · ') || (ehNo ? 'Nó do Núcleo' : (ROTULO_TRANSPORTE[item.transporte] || 'SSH'));
  }

  function construirFilhos(item, ehNo) {
    const nosFilhos = [];
    const terms = Array.isArray(item.terminais_lista) ? item.terminais_lista : [];
    const sessoes = Array.isArray(item.sessoes_lista) ? item.sessoes_lista : [];

    for (const tm of terms) {
      const btFechar = botao('', {
        classe: 'fantasma icone pequeno',
        icone: 'fechar',
        rotuloAria: 'Encerrar terminal SSH',
      }, async (e) => {
        e.stopPropagation();
        try {
          await apiSrv.fecharTerminal(item.id, tm.terminal_id);
          store.aplicarEventoSse('servidor.terminal_fechado', { servidor_id: item.id, terminal_id: tm.terminal_id });
        } catch (err) {
          avisar(mensagemAmigavel(err), true);
        }
      });
      const linha = h('div.srv-no-linha', {
        role: 'treeitem',
        'data-nivel': '1',
        tabindex: '0',
        on: {
          click: (e) => { if (deps.aoAbrirTerminal) deps.aoAbrirTerminal(item, { terminal_id: tm.terminal_id, split: !!e.altKey }); },
        },
      },
      icone('terminal'),
      revelarSpan('srv-no-nome mono', tm.titulo || tm.pasta_inicial || tm.terminal_id, 'terminal'),
      tm.criado_em ? h('span.srv-rtt', tempoRelativo(tm.criado_em)) : null,
      btFechar);
      nosFilhos.push(h('li', { role: 'none' }, linha));
    }

    for (const cs of sessoes) {
      const rodando = cs.estado === 'rodando';
      const av = criarAvatar(txt(cs.funcionario_id || cs.agente || cs.id), rodando ? 'rodando' : 'ocioso', 'p');
      if (rodando) av.classList.add('ag-ativo');
      const linha = h('button.srv-no-linha', {
        type: 'button',
        role: 'treeitem',
        'data-nivel': '1',
        on: { click: () => { if (deps.aoAbrirConversa) deps.aoAbrirConversa(cs.sessao || cs.id); } },
      },
      av,
      h('span.mono', `@${txt(cs.slug || cs.funcionario_id, 'agente')}`),
      revelarSpan('srv-no-nome', cs.titulo || cs.sessao, 'Conversa'),
      h('span.selo', rodando ? 'Rodando' : (cs.estado === 'esperando_permissao' ? 'Por ti' : txt(cs.estado, 'Ativo'))));
      nosFilhos.push(h('li', { role: 'none' }, linha));
    }

    if (!ehNo && Number(item.tarefas_ativas) > 0) {
      nosFilhos.push(h('li', { role: 'none' }, h('button.srv-no-linha', {
        type: 'button',
        role: 'treeitem',
        'data-nivel': '1',
        on: { click: () => { if (deps.aoAbrirSubpainel) deps.aoAbrirSubpainel(item, 'tarefas'); } },
      }, icone('config'), h('span.srv-no-nome', `${item.tarefas_ativas} tarefa(s) rodando`))));
    }

    if (!ehNo && Number(item.tuneis_ativos) > 0) {
      const bindRot = item.tipo_bind_padrao ? ` (${ROTULO_TIPO_BIND[item.tipo_bind_padrao] || item.tipo_bind_padrao})` : '';
      nosFilhos.push(h('li', { role: 'none' }, h('button.srv-no-linha', {
        type: 'button',
        role: 'treeitem',
        'data-nivel': '1',
        on: { click: () => { if (deps.aoAbrirSubpainel) deps.aoAbrirSubpainel(item, 'tuneis'); } },
      }, icone('link'), h('span.srv-no-nome', `${item.tuneis_ativos} túnel(is) ativo(s)${bindRot}`))));
    }

    const termPerm = !ehNo ? podeTerminal(item) : { ok: false, motivo: 'Use SSH para terminal.' };
    const arqPerm = podeArquivos(item, ehNo);
    const convOk = ehPessoa() && (item.estado_conexao === 'online' || item.estado_conexao === 'conectado' || item.estado_conexao === 'degradado');

    const atalhos = h('div.srv-atalhos-inline', { 'data-nivel': '1' },
      !ehNo ? botao('+ Terminal', {
        classe: 'fantasma pequeno',
        disabled: !termPerm.ok,
        title: termPerm.ok ? 'Abrir terminal SSH (Alt+Clique abre dividido)' : termPerm.motivo,
      }, (e) => { if (deps.aoAbrirTerminal) deps.aoAbrirTerminal(item, { split: !!e.altKey }); }) : null,
      botao('Arquivos', {
        classe: 'fantasma pequeno',
        disabled: !arqPerm.ok,
        title: arqPerm.ok ? 'Abrir arquivos remotos' : arqPerm.motivo,
      }, () => { if (deps.aoAbrirSftp) deps.aoAbrirSftp(item, { ehNo }); }),
      botao('+ Conversa', {
        classe: 'fantasma pequeno',
        disabled: !convOk,
        title: convOk ? 'Iniciar conversa neste servidor' : 'Servidor indisponível para nova conversa.',
      }, () => { if (deps.aoNovaConversa) deps.aoNovaConversa(item, { ehNo }); }),
    );
    nosFilhos.push(h('li', { role: 'none' }, atalhos));
    return h('ul.srv-arvore', { role: 'group' }, ...nosFilhos);
  }

  function itemRaiz(item, ehNo) {
    const chave = `${ehNo ? 'no' : 'ssh'}:${txt(item.id || item.no)}`;
    const aberto = expandidos.has(chave);
    const est = txt(item.estado_conexao, 'offline');
    const online = est === 'online' || est === 'conectado' || est === 'degradado';
    const rtt = Number.isFinite(Number(item.rtt_ms)) && online ? `${Math.round(Number(item.rtt_ms))} ms` : '—';

    const bt = h('button.srv-no-linha', {
      type: 'button',
      'data-nivel': '0',
      'data-servidor-id': txt(item.id || item.no),
      title: revelarTexto(sublinhaResumo(item, ehNo)),
      on: {
        click: () => {
          if (expandidos.has(chave)) expandidos.delete(chave);
          else expandidos.add(chave);
          desenharLista();
        },
        dblclick: () => { if (deps.aoAbrirDetalhe) deps.aoAbrirDetalhe(item, { ehNo }); },
      },
    },
    icone(aberto ? 'chevronBaixo' : 'chevron'),
    h(`span.led.${classeLedServidor(est)}`, { title: ROTULO_ESTADO_SRV[est] || est }),
    icone(ehNo ? 'mesa' : 'nos'),
    revelarSpan('srv-no-nome', item.nome || item.id || item.no, 'Servidor'),
    badgeAmbiente(item.ambiente),
    h('span.srv-rtt', rtt));

    return h('li', {
      role: 'treeitem',
      'aria-expanded': String(aberto),
      'data-chave-arvore': chave,
      tabindex: '0',
    }, bt, aberto ? construirFilhos(item, ehNo) : null);
  }

  function tratarTeclaArvore(e) {
    const arvore = corpoLista.querySelector('[role="tree"]');
    if (!arvore) return;
    const itens = [...arvore.querySelectorAll('[role="treeitem"]')];
    if (!itens.length) return;
    const atual = (e.target && typeof e.target.closest === 'function' ? e.target.closest('[role="treeitem"]') : null) || itens[0];
    const idx = itens.indexOf(atual);
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const prox = itens[Math.min(itens.length - 1, idx + 1)];
      if (prox) prox.focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      const ant = itens[Math.max(0, idx - 1)];
      if (ant) ant.focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      itens[0].focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      itens[itens.length - 1].focus();
    } else if (e.key === 'ArrowRight') {
      const ch = atual.getAttribute('data-chave-arvore');
      if (ch && !expandidos.has(ch)) {
        e.preventDefault();
        expandidos.add(ch);
        desenharLista();
      } else if (itens[idx + 1]) {
        e.preventDefault();
        itens[idx + 1].focus();
      }
    } else if (e.key === 'ArrowLeft') {
      const ch = atual.getAttribute('data-chave-arvore');
      if (ch && expandidos.has(ch)) {
        e.preventDefault();
        expandidos.delete(ch);
        desenharLista();
      } else {
        const pai = atual.parentNode && typeof atual.parentNode.closest === 'function' ? atual.parentNode.closest('[role="treeitem"]') : null;
        if (pai) { e.preventDefault(); pai.focus(); }
      }
    }
  }

  function desenharLista() {
    const st = store.estado;
    const criticos = st.servidores_ssh.filter((s) => s.estado_conexao === 'chave_alterada');
    const alerta = criticos.length
      ? h('div.srv-alerta-critico', { role: 'alert' },
        h('span', `${criticos.length} chave(s) alterada(s)`),
        botao('Investigar', { classe: 'perigo pequeno' }, () => {
          if (deps.aoAbrirModal) deps.aoAbrirModal('chave_alterada', criticos[0]);
        }),
      )
      : null;

    const ssh = st.servidores_ssh.filter((s) => casaFiltro(s, false));
    const nos = st.nos.filter((n) => casaFiltro(n, true));
    const linhas = [...ssh.map((s) => itemRaiz(s, false)), ...nos.map((n) => itemRaiz(n, true))];

    if (!linhas.length) {
      limpar(corpoLista, alerta, h('p.apoio', st.situacao === 'carregando' ? 'Carregando servidores…' : 'Nenhum servidor encontrado.'));
      return;
    }
    limpar(corpoLista, alerta, h('ul.srv-arvore', {
      role: 'tree',
      'aria-label': 'Servidores conectados',
      on: { keydown: tratarTeclaArvore },
    }, ...linhas));
  }

  const botoesFiltro = [['todos', 'Todos'], ['online', 'Online'], ['alertas', 'Alertas']].map(([val, rot]) => {
    const b = botao(rot, { classe: val === filtroEstado ? 'primario pequeno' : 'fantasma pequeno' }, () => {
      filtroEstado = val;
      for (const [v, btn] of botoesFiltro) btn.className = v === filtroEstado ? 'botao primario pequeno' : 'botao fantasma pequeno';
      desenharLista();
    });
    return [val, b];
  });

  const barraTopo = h('div.srv-cab',
    campoBusca,
    h('div.srv-card-acoes',
      ehPessoa() && deps.aoAbrirModal ? botao('', { classe: 'fantasma icone pequeno', icone: 'novo', rotuloAria: 'Conectar servidor' }, () => deps.aoAbrirModal('conectar')) : null,
      botao('', { classe: 'fantasma icone pequeno', icone: 'recarregar', rotuloAria: 'Atualizar painel' }, () => store.carregarPainel()),
      deps.aoAbrirPainel ? botao('', { classe: 'fantasma icone pequeno', icone: 'externo', rotuloAria: 'Abrir vista completa de Servidores' }, () => deps.aoAbrirPainel()) : null,
    ),
  );
  const barraFiltros = h('div.srv-filtros', ...botoesFiltro.map(([, b]) => b));

  limpar(el, h('div.srv-arvore-wrap', barraTopo, barraFiltros, corpoLista));
  const desassinar = store.assinar(desenharLista);
  desenharLista();

  return {
    atualizar: desenharLista,
    destruir() { desassinar(); },
  };
}

/** Entradas da paleta Ctrl+K (W-142 #4). */
export function itensPaletaServidores(store = storeServidores, deps = {}) {
  if (ehSoApps()) return [];
  const st = store && store.estado ? store.estado : { servidores_ssh: [], nos: [] };
  const itens = [
    {
      id: 'srv-ir-painel',
      grupo: 'Ir para',
      tipo: 'ir',
      rotulo: 'Ir para Servidores',
      apoio: 'Conexões › Servidores',
      termos: 'servidores ssh conexoes infraestrutura maquinas',
      acao: () => deps.aoAbrirPainel && deps.aoAbrirPainel(),
    },
  ];
  if (ehPessoa()) {
    itens.push({
      id: 'srv-acao-conectar',
      grupo: 'Ações',
      tipo: 'acao',
      rotulo: 'Conectar servidor',
      apoio: 'Novo servidor SSH',
      termos: 'conectar servidor ssh novo adicionar cadastrar',
      acao: () => deps.aoAbrirModal && deps.aoAbrirModal('conectar'),
    });
  }
  for (const s of st.servidores_ssh || []) {
    if (!s) continue;
    const est = txt(s.estado_conexao, 'offline');
    const online = est === 'online' || est === 'conectado' || est === 'degradado';
    const rtt = Number.isFinite(Number(s.rtt_ms)) && online ? ` · ${Math.round(Number(s.rtt_ms))} ms` : '';
    const amb = SIGLA_AMBIENTE[s.ambiente] ? ` · ${SIGLA_AMBIENTE[s.ambiente]}` : '';
    const hostTxt = txt(s.host);
    const termOk = podeTerminal(s).ok;
    const arqOk = podeArquivos(s, false).ok;
    itens.push({
      id: `srv-ssh-${txt(s.id || s.slug || s.nome)}`,
      grupo: 'Servidores',
      tipo: 'servidor',
      servidor: s,
      ehNo: false,
      host: hostTxt,
      estado: est,
      rotulo: `${revelarTexto(s.nome, s.id)} (${revelarTexto(s.host)})`,
      apoio: `${ROTULO_ESTADO_SRV[est] || est}${amb}${rtt}`,
      termos: [s.id, s.nome, s.slug, s.host, s.ambiente, s.transporte, est, ...(Array.isArray(s.tags) ? s.tags : [])].filter(Boolean).join(' '),
      podeTerminal: termOk,
      podeArquivos: arqOk,
      acao: () => (deps.aoAbrirDetalhe ? deps.aoAbrirDetalhe(s, { ehNo: false }) : deps.aoAbrirPainel && deps.aoAbrirPainel()),
      acaoTerminal: termOk && deps.aoAbrirTerminal ? () => deps.aoAbrirTerminal(s, { split: false }) : null,
      acaoArquivos: arqOk && deps.aoAbrirSftp ? () => deps.aoAbrirSftp(s, { ehNo: false }) : null,
    });
  }
  for (const n of st.nos || []) {
    if (!n) continue;
    const idNo = txt(n.no || n.id || n.nome);
    const est = txt(n.estado_conexao || n.estado, 'offline');
    const arqOk = podeArquivos(n, true).ok;
    itens.push({
      id: `srv-no-${idNo}`,
      grupo: 'Servidores',
      tipo: 'servidor',
      servidor: n,
      ehNo: true,
      host: txt(n.maquina || n.host),
      estado: est,
      rotulo: `${revelarTexto(n.nome || n.maquina || n.no, idNo)} (Nó)`,
      apoio: `${ROTULO_ESTADO_SRV[est] || est} · Nó do Núcleo`,
      termos: [idNo, n.nome, n.maquina, n.host, 'no', 'maquina', 'computador', est].filter(Boolean).join(' '),
      podeTerminal: false,
      podeArquivos: arqOk,
      acao: () => (deps.aoAbrirDetalhe ? deps.aoAbrirDetalhe(n, { ehNo: true }) : deps.aoAbrirPainel && deps.aoAbrirPainel()),
      acaoTerminal: null,
      acaoArquivos: arqOk && deps.aoAbrirSftp ? () => deps.aoAbrirSftp(n, { ehNo: true }) : null,
    });
  }
  return itens;
}
