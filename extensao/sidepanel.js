// Controlador do Side Panel da Extensão Chrome MV3 v0.3 (CADERNO-7 §5 / C7-20..C7-25).
// - Construção 100% segura via createElement/textContent e classes CSS (C7-29.4).
// - Paleta claro/escuro própria, avatar 16x16 <canvas> autoral e indicador .ag-ativo de 3 barrinhas.
// - Suporta bridge de teste (`window.__ORQ_BRIDGE__`) para validação visual automatizada.

import { h, icone, limpar } from './lib/dom.js';
import { criarCanvasAvatar, repintarCanvasAvatar } from './lib/avatar.js';
import { normalizarDominio, normalizarEntradaAllowlist, validarUrlBase } from './lib/dominios.js';
import { normalizarCodigoPareamento } from './lib/protocolo.js';
import { parsearEVerificarConvite } from './lib/convite.js';
import { PALETAS_PAINEL } from './lib/armazenamento.js';
import { PRODUTO } from './lib/produto.js';

const PALETAS_SO_ESCURAS = new Set(['matrix', 'ambar']);
let timerAviso = null;

function normalizarPaletaPainel(valor) {
  return PALETAS_PAINEL.includes(valor) ? valor : 'grade';
}

function pulsoCopiado(el, rotuloTemp = null) {
  if (!el) return;
  const orig = rotuloTemp !== null ? el.textContent : null;
  el.setAttribute('data-copiado', '1');
  if (rotuloTemp !== null) el.textContent = rotuloTemp;
  clearTimeout(el._tmCopiado);
  el._tmCopiado = setTimeout(() => {
    el.removeAttribute('data-copiado');
    if (orig !== null) el.textContent = orig;
  }, 1600);
}

function vincularDoisToques(btn, rotuloNormal, rotuloArmado, aoConfirmar, janelaMs = 4000) {
  if (!btn) return;
  let tm = null;
  const desarmar = () => {
    clearTimeout(tm);
    tm = null;
    btn.removeAttribute('data-armado');
    btn.textContent = rotuloNormal;
  };
  btn.addEventListener('click', async () => {
    if (!btn.hasAttribute('data-armado')) {
      btn.setAttribute('data-armado', '1');
      btn.textContent = rotuloArmado;
      tm = setTimeout(desarmar, janelaMs);
      return;
    }
    desarmar();
    await aoConfirmar();
  });
}

const DESCRICOES_MODO = {
  acesso_total: 'Libera todas as abas sem pedir aprovação (domínios novos, mensageiros e Muse AI), mantendo sua lista de domínios bloqueados.',
  todas: 'Opera qualquer aba aberta fora da sua lista de domínios bloqueados.',
  grupo: `Isola os agentes exclusivamente nas abas dentro do grupo roxo ${PRODUTO}.`,
  aprovar: 'Pede sua confirmação aqui antes de executar qualquer ação que altera páginas.',
};

let estadoAtual = null;
let equipeCarregada = [];
let abaSelecionada = 'painel';
let avatarMarcaCanvas = null;
let avatarFuncCanvas = null;
let timerAnimacao = null;
let quadroAvatar = 0;
let chaveCitacaoMostrada = '';
let sincronizandoCotaMuse = false;

function obterPonte() {
  if (typeof window !== 'undefined' && window.__ORQ_BRIDGE__) {
    return window.__ORQ_BRIDGE__;
  }
  if (typeof chrome !== 'undefined' && chrome?.runtime?.sendMessage) {
    return {
      enviar: (msg) => chrome.runtime.sendMessage(msg),
      assinar: (fn) => chrome.runtime.onMessage.addListener((m) => {
        if (m?.tipo === 'ORQ_ESTADO_ATUALIZADO') fn();
      }),
    };
  }
  return {
    enviar: async (msg) => {
      if (msg.tipo === 'ORQ_OBTER_ESTADO') {
        return {
          ok: true,
          versao: '0.5.6',
          cfg: {
            url_base: '',
            conectado: false,
            sessao: null,
            chave_servidor: null,
            modo: 'todas',
            pausada: false,
            perguntar_dominio_novo: true,
            allowlist_transfer: [],
            dominios_bloqueados: [],
            mensageiros_protegidos: ['web.whatsapp.com', 'web.telegram.org'],
            muse_aprovacao: 'perguntar',
            muse_auto_aprovar: false,
            muse_expandir_pendentes: false,
            muse_preferir_sempre_permitir: false,
            muse_interface_ativa: true,
            muse_mostrar_horarios: true,
            muse_canais_no_final: true,
            muse_som_concluir: true,
            muse_som_aprovar: true,
            paleta: 'grade',
            tema: 'claro',
            usar_debugger: true,
          },
          runtime: {
            estado_conexao: 'desconectado',
            ultimo_erro: '',
            versao_disponivel: null,
            atualizar: false,
            atividade: null,
            ajuda: null,
            aprovacoes_pendentes: [],
            historico: [],
          },
          abaAtiva: null,
          abasGrupo: 0,
          muse: {
            aba_aberta: false,
            tab_id: null,
            cota: null,
            aprovacoes_hoje: 0,
            ultimas_aprovacoes: [],
            gatilhos: [],
            pastas: { grupos: [], atribuicoes: {} },
          },
        };
      }
      return { ok: false, erro: { mensagem: 'Runtime da extensão indisponível.' } };
    },
    assinar: () => {},
  };
}

const ponte = obterPonte();

function temaResolvido(pref) {
  if (pref === 'escuro' || pref === 'claro') return pref;
  if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)')?.matches) {
    return 'escuro';
  }
  return 'claro';
}

function aplicarTema(pref, prefPaleta) {
  const efetivo = temaResolvido(pref);
  document.documentElement.setAttribute('data-tema', efetivo);
  if (prefPaleta) {
    document.documentElement.setAttribute('data-paleta', normalizarPaletaPainel(prefPaleta));
  } else if (!document.documentElement.getAttribute('data-paleta')) {
    document.documentElement.setAttribute('data-paleta', 'grade');
  }
  const paletaAtiva = document.documentElement.getAttribute('data-paleta') || 'grade';
  const escuroVisual = efetivo === 'escuro' || PALETAS_SO_ESCURAS.has(paletaAtiva);
  const btnTema = document.getElementById('btn-tema');
  if (btnTema) {
    limpar(btnTema, icone(efetivo === 'escuro' ? 'sol' : 'lua'));
    btnTema.setAttribute('aria-label', efetivo === 'escuro' ? 'Mudar para tema claro' : 'Mudar para tema escuro');
  }
  const ativo = Boolean(estadoAtual?.runtime?.atividade);
  if (avatarMarcaCanvas) {
    repintarCanvasAvatar(avatarMarcaCanvas, { escuro: escuroVisual, ativo, quadro: quadroAvatar });
  }
  if (avatarFuncCanvas) {
    repintarCanvasAvatar(avatarFuncCanvas, { escuro: escuroVisual, ativo: false, quadro: 0 });
  }
}

function mostrarAviso(texto, tipo = 'erro') {
  const el = document.getElementById('aviso-global');
  const txtEl = document.getElementById('aviso-global-texto');
  if (!el) return;
  clearTimeout(timerAviso);
  if (!texto) {
    el.hidden = true;
    if (txtEl) txtEl.textContent = '';
    else el.textContent = '';
    el.className = 'aviso-faixa';
    return;
  }
  if (txtEl) txtEl.textContent = texto;
  else el.textContent = texto;
  el.className = tipo === 'ok' ? 'aviso-faixa ok' : 'aviso-faixa';
  el.hidden = false;
  if (tipo === 'ok') {
    timerAviso = setTimeout(() => mostrarAviso(''), 3500);
  }
}

function selecionarAba(nome) {
  abaSelecionada = nome;
  for (const id of ['painel', 'muse', 'caixa', 'ajustes']) {
    const btn = document.getElementById(`aba-btn-${id}`);
    const sec = document.getElementById(`aba-${id}`);
    const ativa = id === nome;
    if (btn) btn.setAttribute('aria-selected', ativa ? 'true' : 'false');
    if (sec) sec.hidden = !ativa;
  }
  if (nome === 'caixa' && estadoAtual?.cfg?.conectado && equipeCarregada.length === 0) {
    carregarEquipe().catch(() => {});
  }
}

function atualizarAnimacaoAvatar(ativo) {
  const reduzido = typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches;
  const ind = document.getElementById('indicador-ativo');
  if (ind) {
    ind.className = ativo ? 'ag-ativo em-curso' : 'ag-ativo';
    ind.setAttribute('aria-label', ativo ? 'Agente em atividade' : 'Aguardando');
  }
  if (!ativo || reduzido) {
    if (timerAnimacao) {
      clearInterval(timerAnimacao);
      timerAnimacao = null;
    }
    const escuro = document.documentElement.getAttribute('data-tema') === 'escuro';
    if (avatarMarcaCanvas) repintarCanvasAvatar(avatarMarcaCanvas, { escuro, ativo, quadro: 0 });
    return;
  }
  if (!timerAnimacao) {
    timerAnimacao = setInterval(() => {
      quadroAvatar++;
      const escuro = document.documentElement.getAttribute('data-tema') === 'escuro';
      if (avatarMarcaCanvas) repintarCanvasAvatar(avatarMarcaCanvas, { escuro, ativo: true, quadro: quadroAvatar });
    }, 280);
  }
}

function rotuloConexao(cfg, runtime) {
  if (!cfg?.conectado) {
    if (runtime?.estado_conexao === 'revogado') return 'Sessão revogada';
    return 'Desconectado';
  }
  if (cfg.pausada || runtime?.estado_conexao === 'pausado') return 'Pausado';
  if (runtime?.estado_conexao === 'substituido') return 'Substituído em outra janela';
  if (runtime?.estado_conexao === 'erro') return 'Reconectando';
  if (runtime?.atividade) return `Executando ${runtime.atividade.acao}`;
  return 'Conectado';
}

function renderizarAprovacoes(lista) {
  const cont = document.getElementById('lista-aprovacoes');
  if (!cont) return;
  if (!Array.isArray(lista) || lista.length === 0) {
    cont.hidden = true;
    cont.replaceChildren();
    return;
  }
  cont.hidden = false;
  const nos = lista.map((item) => {
    const ehDominio = item.tipo === 'dominio_novo';
    const ehMensageiro = item.tipo === 'mensageiro_protegido';
    const ehMuse = item.tipo === 'muse_aprovacao';
    const titulo = ehDominio
      ? `Novo site solicitado: ${item.dominio}`
      : ehMensageiro
        ? `Mensageiro protegido (${item.dominio}): aprovar ${item.acao}?`
        : ehMuse
          ? `Meta Muse AI: aprovar "${item.resumo || 'solicitação'}"?`
          : `Confirmar ação: ${item.acao}`;
    const botoes = ehDominio
      ? [
          h('button.botao.pequeno.destaque', {
            type: 'button',
            texto: 'Só desta vez',
            on: { click: () => responderAprovacao(item.id, 'desta_vez') },
          }),
          h('button.botao.pequeno', {
            type: 'button',
            texto: 'Permitir sempre',
            on: { click: () => responderAprovacao(item.id, 'sempre') },
          }),
          h('button.botao.pequeno.perigo', {
            type: 'button',
            texto: 'Negar',
            on: { click: () => responderAprovacao(item.id, 'negar') },
          }),
        ]
      : [
          h('button.botao.pequeno.destaque', {
            type: 'button',
            texto: 'Aprovar',
            on: { click: () => responderAprovacao(item.id, 'desta_vez') },
          }),
          h('button.botao.pequeno.perigo', {
            type: 'button',
            texto: 'Negar',
            on: { click: () => responderAprovacao(item.id, 'negar') },
          }),
        ];
    return h(
      ehMensageiro || ehMuse ? 'div.cartao-aprovacao.mensageiro' : 'div.cartao-aprovacao',
      { role: 'region', 'aria-label': titulo },
      h('div.texto-forte', { texto: titulo }),
      ehMensageiro
        ? h('div.apoio-mensageiro', { texto: 'Confira destinatário e texto antes de aprovar.' })
        : ehMuse
          ? h('div.apoio-mensageiro', { texto: 'Confira a solicitação da Muse AI antes de liberar (uso único).' })
          : null,
      item.contexto ? h('div.apoio', { texto: item.contexto }) : null,
      h('div.aprovacao-acoes', botoes),
    );
  });
  limpar(cont, nos);
}

function renderizarAjuda(ajuda) {
  const el = document.getElementById('faixa-ajuda');
  if (!el) return;
  if (!ajuda || !ajuda.motivo) {
    el.hidden = true;
    el.replaceChildren();
    return;
  }
  el.hidden = false;
  limpar(
    el,
    h('div.texto-forte', { texto: 'Pedido de ajuda na aba' }),
    h('div.apoio', { texto: ajuda.motivo }),
    h('button.botao.pequeno.destaque', {
      type: 'button',
      texto: 'Pronto, pode seguir',
      on: {
        click: async () => {
          await ponte.enviar({ tipo: 'ORQ_LIMPAR_AJUDA' });
          await carregarEstado();
        },
      },
    }),
  );
}

function renderizarHistorico(historico) {
  const ul = document.getElementById('lista-historico');
  if (!ul) return;
  if (!Array.isArray(historico) || historico.length === 0) {
    limpar(ul, h('li.apoio', { texto: 'Nenhuma ação executada nesta sessão.' }));
    return;
  }
  const itens = historico.slice(0, 8).map((ev) =>
    h(
      `li.item-historico${ev.ok === false ? '.erro' : ''}`,
      h('span.item-historico-acao', { texto: ev.acao }),
      h('span.item-historico-resumo', { texto: ev.resumo || (ev.ok === false ? 'Falhou' : 'OK') }),
    ),
  );
  limpar(ul, itens);
}

function renderizarListaDominios(ulId, dominios, aoRemover) {
  const ul = document.getElementById(ulId);
  if (!ul) return;
  if (!Array.isArray(dominios) || dominios.length === 0) {
    limpar(ul, h('li.apoio', { texto: 'Lista vazia.' }));
    return;
  }
  const itens = dominios.map((dom) =>
    h(
      'li.item-dominio',
      h('span.item-dominio-texto.mono', { texto: dom }),
      h(
        'button.botao.pequeno.icone',
        {
          type: 'button',
          'aria-label': `Remover ${dom}`,
          on: { click: () => aoRemover(dom) },
        },
        icone('lixeira'),
      ),
    ),
  );
  limpar(ul, itens);
}

function renderizarEquipe(funcionarios) {
  const sel = document.getElementById('sel-equipe');
  if (!sel) return;
  const atual = sel.value;
  const opcoes = [h('option', { value: '', texto: 'Automático (roteador)' })];
  for (const f of funcionarios) {
    const rotulo = f.papel ? `${f.nome} (${f.papel})` : f.nome;
    opcoes.push(h('option', { value: f.slug, texto: rotulo }));
  }
  limpar(sel, opcoes);
  if (atual && funcionarios.some((f) => f.slug === atual)) {
    sel.value = atual;
  }
  atualizarAvatarFuncionario();
}

function atualizarAvatarFuncionario() {
  const cont = document.getElementById('avatar-funcionario');
  const sel = document.getElementById('sel-equipe');
  if (!cont || !sel) return;
  const escuro = document.documentElement.getAttribute('data-tema') === 'escuro';
  avatarFuncCanvas = criarCanvasAvatar(sel.value || 'orquestrador', { tamanho: 'p', escuro });
  limpar(cont, avatarFuncCanvas);
}

let idCitacaoAtiva = null;
const edicoesCitacao = new Map();
let ultimaCaixaUrl = null;

function mostrarAvisoCitacao(texto) {
  const el = document.getElementById('aviso-citacao');
  if (!el) return;
  el.textContent = texto || '';
  el.hidden = !texto;
}

function pilhaCitacoesRuntime(runtime) {
  if (Array.isArray(runtime?.citacoes_pendentes) && runtime.citacoes_pendentes.length > 0) {
    return runtime.citacoes_pendentes;
  }
  return runtime?.citacao_pendente ? [runtime.citacao_pendente] : [];
}

function salvarEdicaoCitacaoAtual() {
  if (!idCitacaoAtiva) return;
  const inp = document.getElementById('inp-citacao-texto');
  const chkHtml = document.getElementById('chk-citacao-html');
  const chkPrint = document.getElementById('chk-citacao-print');
  edicoesCitacao.set(idCitacaoAtiva, {
    texto: inp ? inp.value : '',
    incluirHtml: chkHtml ? Boolean(chkHtml.checked) : true,
    incluirPrint: chkPrint ? Boolean(chkPrint.checked) : true,
  });
}

function rotuloChipCitacao(c, idx) {
  const mapa = { elemento: 'Elemento', selecao: 'Trecho', link: 'Link', imagem: 'Imagem', pagina: 'Print' };
  const base = mapa[c.tipo || 'elemento'] || 'Trecho';
  const det = c.tipo === 'elemento' || !c.tipo ? c.seletor : (c.texto || '').slice(0, 22);
  return `${idx + 1}. ${base}${det ? ` · ${det}` : ''}`;
}

function renderizarCitacao(runtime) {
  const selecionando = Boolean(runtime?.citacao_selecionando);
  const pilha = pilhaCitacoesRuntime(runtime);
  const btn = document.getElementById('btn-citar');
  const atalhos = document.getElementById('citacao-atalhos');
  const blocoSel = document.getElementById('citacao-selecionando');
  const blocoPilha = document.getElementById('citacoes-pilha');
  const blocoPrev = document.getElementById('citacao-previa');
  if (btn) {
    btn.hidden = selecionando;
    btn.textContent = pilha.length > 0 ? 'Citar outro trecho' : 'Citar trecho da página';
  }
  if (atalhos) atalhos.hidden = selecionando;
  if (blocoSel) blocoSel.hidden = !selecionando;
  const detCitar = document.getElementById('detalhes-caixa-citar');
  if (detCitar && (selecionando || pilha.length > 0)) detCitar.open = true;
  mostrarAvisoCitacao(runtime?.aviso_citacao || '');

  const idsVivos = new Set(pilha.map((c) => c.id).filter(Boolean));
  for (const k of [...edicoesCitacao.keys()]) {
    if (!idsVivos.has(k)) edicoesCitacao.delete(k);
  }

  if (!blocoPrev) return;
  if (pilha.length === 0) {
    blocoPrev.hidden = true;
    if (blocoPilha) blocoPilha.hidden = true;
    chaveCitacaoMostrada = '';
    idCitacaoAtiva = null;
    return;
  }

  let pend = (idCitacaoAtiva && pilha.find((c) => c.id === idCitacaoAtiva)) || pilha[pilha.length - 1];
  idCitacaoAtiva = pend.id || null;

  if (blocoPilha) {
    blocoPilha.hidden = pilha.length <= 1;
    if (pilha.length > 1) {
      const cont = document.getElementById('citacoes-pilha-cont');
      if (cont) cont.textContent = `Citações empilhadas (${pilha.length})`;
      const listaEl = document.getElementById('citacoes-pilha-lista');
      if (listaEl) {
        listaEl.replaceChildren();
        pilha.forEach((item, idx) => {
          const wrap = document.createElement('span');
          wrap.className = 'citacao-chip';
          const bSel = document.createElement('button');
          bSel.type = 'button';
          bSel.className = `botao pequeno citacao-chip-btn${item === pend ? ' ativa' : ''}`;
          bSel.textContent = rotuloChipCitacao(item, idx);
          bSel.addEventListener('click', () => {
            salvarEdicaoCitacaoAtual();
            idCitacaoAtiva = item.id || null;
            chaveCitacaoMostrada = '';
            renderizarCitacao(estadoAtual?.runtime);
          });
          wrap.append(bSel);
          listaEl.append(wrap);
        });
      }
    }
  }

  blocoPrev.hidden = false;
  const chave = `${pend.id || ''}\n${pend.url}\n${pend.seletor}\n${pend.html_bytes}\n${pend.texto.length}\n${pend.print_bytes || 0}`;
  const tit = document.getElementById('citacao-titulo');
  if (tit) tit.textContent = pend.titulo || 'Página sem título';
  const end = document.getElementById('citacao-endereco');
  if (end) end.textContent = pend.url || '';
  const sel = document.getElementById('citacao-seletor');
  if (sel) sel.textContent = `Seletor: ${pend.seletor}`;
  const pre = document.getElementById('citacao-html');
  if (pre) pre.textContent = pend.html || '(sem HTML)';
  const rot = document.getElementById('rotulo-citacao-html');
  const kb = Math.max(1, Math.round((pend.html_bytes || 0) / 1024));
  if (rot) rot.textContent = `Incluir HTML do trecho (${kb} KB)`;
  const chk = document.getElementById('chk-citacao-html');
  if (chk) chk.disabled = !pend.html;

  const printWrap = document.getElementById('citacao-print-wrap');
  const printImg = document.getElementById('citacao-print-img');
  const chkPrint = document.getElementById('chk-citacao-print');
  const rotPrint = document.getElementById('rotulo-citacao-print');
  if (printWrap) {
    const temPrint = Boolean(pend.print_base64);
    printWrap.hidden = !temPrint;
    if (temPrint) {
      if (printImg && printImg.src !== pend.print_base64) printImg.src = pend.print_base64;
      const pKb = Math.max(1, Math.round((pend.print_bytes || 0) / 1024));
      if (rotPrint) rotPrint.textContent = `Anexar print recortado (${pKb} KB)`;
    } else if (printImg) {
      printImg.removeAttribute('src');
    }
  }

  const avisoCorte = document.getElementById('citacao-aviso-corte');
  if (avisoCorte) {
    const partes = [];
    if (pend.texto_cortado) partes.push('o texto');
    if (pend.html_cortado) partes.push('o HTML');
    avisoCorte.hidden = partes.length === 0;
    avisoCorte.textContent = partes.length ? `Trecho grande: ${partes.join(' e ')} foi cortado no limite.` : '';
  }
  if (chave !== chaveCitacaoMostrada) {
    chaveCitacaoMostrada = chave;
    const ed = (pend.id && edicoesCitacao.get(pend.id)) || null;
    const inp = document.getElementById('inp-citacao-texto');
    if (inp) inp.value = ed ? ed.texto : pend.texto || '';
    if (chk) chk.checked = ed ? ed.incluirHtml : Boolean(pend.html);
    if (chkPrint) chkPrint.checked = ed ? ed.incluirPrint : pend.incluir_print !== false;
  }
}

function rotuloPoliticaMuse(politica) {
  if (politica === 'tudo') return 'Acesso total (tudo)';
  if (politica === 'somente_leitura') return 'Somente leitura';
  if (politica === 'tudo_exceto_pagamento') return 'Tudo exceto pagamento';
  return 'Perguntar (manual)';
}

function formatarCotaMuse(cota) {
  if (!cota || typeof cota !== 'object') return '';
  const partes = [];
  if (cota.unlimited === true) {
    partes.push('Ilimitada');
  } else if (typeof cota.restante_pct === 'number' && Number.isFinite(cota.restante_pct)) {
    partes.push(`${Math.round(cota.restante_pct)}% livre`);
  } else {
    const usado = Number.isFinite(Number(cota.percent_used))
      ? Number(cota.percent_used)
      : Number(cota.usado_pct);
    if (Number.isFinite(usado)) {
      partes.push(`${Math.round(usado)}% usado`);
    }
  }
  const plano = cota.plan || cota.plano;
  if (plano) partes.push(String(plano));
  const renova = cota.reset_at ?? cota.reinicia_em;
  if (renova) {
    const dt = typeof renova === 'number' ? new Date(renova) : new Date(String(renova));
    if (!Number.isNaN(dt.getTime())) {
      partes.push(`renova ${dt.toLocaleDateString('pt-BR')}`);
    } else {
      partes.push(`renova ${String(renova)}`);
    }
  }
  return partes.join(' · ');
}

function renderizarMusePainel(cfg, muse) {
  const elEstado = document.getElementById('muse-painel-estado');
  const elPol = document.getElementById('muse-painel-politica');
  const elCota = document.getElementById('muse-painel-cota');
  const btnAbrir = document.getElementById('btn-abrir-muse');

  const aberta = Boolean(muse?.aba_aberta);
  if (elEstado) {
    elEstado.textContent = aberta ? 'Aba Muse ativa' : 'Aba Muse fechada';
  }
  if (elPol) {
    const acessoTotal = cfg.modo === 'acesso_total';
    const modo = rotuloPoliticaMuse(acessoTotal ? 'tudo' : cfg.muse_aprovacao);
    const autoAtiva = acessoTotal || cfg.muse_auto_aprovar;
    elPol.textContent = autoAtiva ? `Modo: ${modo} · Auto-aprovação ativa` : `Modo: ${modo}`;
  }
  if (elCota) {
    const cotaTxt = formatarCotaMuse(muse?.cota);
    const hoje = Number(muse?.aprovacoes_hoje || 0);
    elCota.textContent = cotaTxt ? `Cota: ${cotaTxt} · Hoje: ${hoje}` : `Aprovações hoje: ${hoje}`;
  }
  if (btnAbrir) {
    btnAbrir.textContent = aberta ? 'Focar Muse AI' : 'Abrir Muse AI';
  }
}

function tocarSomPreviewMuse() {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return false;
    const ctx = new Ctx();
    const agora = ctx.currentTime;
    [587.33, 880].forEach((freq, idx) => {
      const osc = ctx.createOscillator();
      const ganho = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(freq, agora + idx * 0.08);
      ganho.gain.setValueAtTime(0.0001, agora + idx * 0.08);
      ganho.gain.exponentialRampToValueAtTime(0.07, agora + idx * 0.08 + 0.015);
      ganho.gain.exponentialRampToValueAtTime(0.0001, agora + idx * 0.08 + 0.16);
      osc.connect(ganho);
      ganho.connect(ctx.destination);
      osc.start(agora + idx * 0.08);
      osc.stop(agora + idx * 0.08 + 0.18);
    });
    setTimeout(() => ctx.close?.().catch?.(() => {}), 500);
    return true;
  } catch {
    return false;
  }
}

function extrairPctCotaMuse(cota) {
  if (!cota || typeof cota !== 'object') return 0;
  if (cota.unlimited === true) return 100;
  if (typeof cota.restante_pct === 'number' && Number.isFinite(cota.restante_pct)) {
    return Math.max(0, Math.min(100, Math.round(cota.restante_pct)));
  }
  const usado = Number.isFinite(Number(cota.percent_used))
    ? Number(cota.percent_used)
    : Number(cota.usado_pct);
  if (Number.isFinite(usado)) {
    return Math.max(0, Math.min(100, Math.round(100 - usado)));
  }
  return 0;
}

function renderizarMuseAjustes(cfg, muse) {
  const elEstadoAba = document.getElementById('muse-aba-estado');
  if (elEstadoAba) {
    elEstadoAba.textContent = muse?.aba_aberta ? 'Aba Muse ativa' : 'Aba Muse fechada';
  }
  const btnAbrirAba = document.getElementById('btn-abrir-muse-aba');
  if (btnAbrirAba) {
    btnAbrirAba.textContent = muse?.aba_aberta ? 'Focar Muse AI' : 'Abrir Muse AI';
  }

  const prog = document.getElementById('muse-cota-barra');
  const elCotaDet = document.getElementById('muse-cota-detalhe');
  const btnSincronizar = document.getElementById('btn-sincronizar-muse');
  const cotaTxt = formatarCotaMuse(muse?.cota);
  if (prog) {
    prog.value = extrairPctCotaMuse(muse?.cota);
  }
  if (elCotaDet) {
    elCotaDet.textContent = cotaTxt || 'Abra muse.ai para sincronizar a cota';
  }
  if (btnSincronizar && !sincronizandoCotaMuse) {
    btnSincronizar.disabled = false;
    btnSincronizar.textContent = 'Sincronizar agora';
  }

  const chkAuto = document.getElementById('chk-muse-auto-aprovar');
  if (chkAuto) chkAuto.checked = Boolean(cfg.muse_auto_aprovar);

  const chkExpandir = document.getElementById('chk-muse-expandir-pendentes');
  if (chkExpandir) chkExpandir.checked = Boolean(cfg.muse_expandir_pendentes);

  const chkSempre = document.getElementById('chk-muse-sempre-permitir');
  if (chkSempre) chkSempre.checked = Boolean(cfg.muse_preferir_sempre_permitir);

  const chkSomConcluir = document.getElementById('chk-muse-som-concluir');
  if (chkSomConcluir) chkSomConcluir.checked = cfg.muse_som_concluir !== false;

  const chkSomAprovar = document.getElementById('chk-muse-som-aprovar');
  if (chkSomAprovar) chkSomAprovar.checked = cfg.muse_som_aprovar !== false;

  const chkIface = document.getElementById('chk-muse-interface');
  if (chkIface) chkIface.checked = cfg.muse_interface_ativa !== false;

  const chkHorarios = document.getElementById('chk-muse-horarios');
  if (chkHorarios) chkHorarios.checked = cfg.muse_mostrar_horarios !== false;

  const chkCanais = document.getElementById('chk-muse-canais-final');
  if (chkCanais) chkCanais.checked = cfg.muse_canais_no_final !== false;

  const hoje = Number(muse?.aprovacoes_hoje || 0);
  const lista = Array.isArray(muse?.ultimas_aprovacoes) ? muse.ultimas_aprovacoes : [];

  const elResumo = document.getElementById('muse-log-resumo');
  if (elResumo) {
    elResumo.textContent = `${hoje} hoje · ${lista.length} registradas`;
  }

  const btnLimpar = document.getElementById('btn-limpar-log-muse');
  if (btnLimpar) btnLimpar.disabled = lista.length === 0;

  const ul = document.getElementById('lista-muse-aprovacoes');
  if (ul) {
    limpar(ul);
    if (!lista.length) {
      ul.appendChild(h('li', { className: 'vazio' }, 'Nenhuma aprovação registrada.'));
    } else {
      for (const item of lista.slice(0, 20)) {
        const origem = String(item?.origem || item?.status || 'ok');
        const tipo = String(item?.classificacao || item?.tipo || item?.categoria || '');
        const ferramenta = String(item?.titulo || item?.ferramenta || item?.acao || 'Aprovação');
        const brutoTs = item?.em ?? item?.ts;
        const ts = brutoTs ? new Date(brutoTs) : null;
        const hora =
          ts && !Number.isNaN(ts.getTime())
            ? ts.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' })
            : '';
        const detalhe = [origem, tipo, hora].filter(Boolean).join(' · ');
        ul.appendChild(
          h(
            'li',
            { className: 'item-historico' },
            h('span', { className: 'item-historico-acao' }, ferramenta),
            h('span', { className: 'item-historico-detalhe' }, detalhe),
          ),
        );
      }
    }
  }

  const ulPastas = document.getElementById('lista-muse-pastas');
  const pastas = muse?.pastas && typeof muse.pastas === 'object' ? muse.pastas : { grupos: [], atribuicoes: {} };
  const grupos = Array.isArray(pastas.grupos) ? pastas.grupos : [];
  const contPastas = document.getElementById('cont-muse-pastas');
  if (contPastas) contPastas.textContent = String(grupos.length);
  if (ulPastas) {
    if (!grupos.length) {
      limpar(ulPastas, h('li.vazio-chips',
        h('span.apoio', { texto: 'Nenhuma pasta criada. Sugestões rápidas:' }),
        h('div.chips-rapidos', ['Trabalho', 'Campanhas'].map((sug) =>
          h('button.chip-rapido', {
            type: 'button',
            texto: sug,
            on: {
              click: () => {
                const inp = document.getElementById('inp-muse-pasta-nome');
                if (inp) { inp.value = sug; inp.focus(); }
              },
            },
          }))),
      ));
    } else {
      const atr = pastas.atribuicoes && typeof pastas.atribuicoes === 'object' ? pastas.atribuicoes : {};
      limpar(
        ulPastas,
        grupos.map((g) => {
          const qtd = Object.values(atr).filter((v) => v === g.id).length;
          return h(
            'li.item-dominio',
            h(
              'span.muse-pasta-info',
              h('span.muse-pasta-ponto', { dataset: { cor: g.cor || 'ultramar' } }),
              h('span.item-dominio-texto', { texto: `${g.nome} (${qtd})` }),
            ),
            h(
              'button.botao.pequeno.icone',
              {
                attrs: { type: 'button', 'aria-label': `Remover pasta ${g.nome}` },
                on: {
                  click: async () => {
                    const proximosGrupos = grupos.filter((x) => x.id !== g.id);
                    const proximasAtr = Object.fromEntries(
                      Object.entries(atr).filter(([, v]) => v !== g.id),
                    );
                    await ponte.enviar({
                      tipo: 'ORQ_SALVAR_PASTAS_MUSE',
                      pastas: { grupos: proximosGrupos, atribuicoes: proximasAtr },
                    });
                    await carregarEstado();
                  },
                },
              },
              icone('fechar'),
            ),
          );
        }),
      );
    }
  }

  const ulGatilhos = document.getElementById('lista-muse-gatilhos');
  const gatilhos = Array.isArray(muse?.gatilhos) ? muse.gatilhos : [];
  const contGatilhos = document.getElementById('cont-muse-gatilhos');
  if (contGatilhos) contGatilhos.textContent = String(gatilhos.length);
  if (ulGatilhos) {
    if (!gatilhos.length) {
      limpar(ulGatilhos, h('li.vazio-chips',
        h('span.apoio', { texto: 'Nenhum gatilho salvo. Sugestões rápidas:' }),
        h('div.chips-rapidos', ['/resumo', '/traduzir'].map((sug) =>
          h('button.chip-rapido', {
            type: 'button',
            texto: sug,
            on: {
              click: () => {
                const inp = document.getElementById('inp-muse-gatilho-cmd');
                if (inp) { inp.value = sug; inp.focus(); }
              },
            },
          }))),
      ));
    } else {
      limpar(
        ulGatilhos,
        gatilhos.map((g) =>
          h(
            'li.item-dominio',
            h(
              'div.muse-gatilho-info',
              h(
                'div.muse-gatilho-cabeca',
                g.gatilho ? h('span.mono.texto-forte', { texto: g.gatilho }) : null,
                g.atalho ? h('span.apoio.mono', { texto: g.atalho }) : null,
              ),
              h('span.apoio.truncar', { texto: g.texto }),
            ),
            h(
              'button.botao.pequeno.icone',
              {
                attrs: { type: 'button', 'aria-label': `Remover gatilho ${g.gatilho || g.atalho}` },
                on: {
                  click: async () => {
                    const proximos = gatilhos.filter((x) => x.id !== g.id);
                    await ponte.enviar({ tipo: 'ORQ_SALVAR_GATILHOS_MUSE', gatilhos: proximos });
                    await carregarEstado();
                  },
                },
              },
              icone('fechar'),
            ),
          ),
        ),
      );
    }
  }
}

function renderizar(estado) {
  estadoAtual = estado;
  const { cfg, runtime, abaAtiva, abasGrupo, versao, muse } = estado;

  aplicarTema(cfg.tema, cfg.paleta);

  const sub = document.getElementById('status-subtitulo');
  if (sub) sub.textContent = rotuloConexao(cfg, runtime);

  atualizarAnimacaoAvatar(Boolean(runtime?.atividade));

  const visaoParear = document.getElementById('visao-parear');
  const visaoConectada = document.getElementById('visao-conectada');

  if (!cfg.conectado) {
    if (visaoParear) visaoParear.hidden = false;
    if (visaoConectada) visaoConectada.hidden = true;
    const inpUrl = document.getElementById('inp-url');
    if (inpUrl && !inpUrl.value && cfg.url_base) inpUrl.value = cfg.url_base;
    if (runtime?.ultimo_erro) mostrarAviso(runtime.ultimo_erro, 'erro');
    else mostrarAviso('');
    return;
  }

  if (visaoParear) visaoParear.hidden = true;
  if (visaoConectada) visaoConectada.hidden = false;

  if (runtime?.estado_conexao === 'substituido' || runtime?.estado_conexao === 'erro') {
    mostrarAviso(runtime.ultimo_erro || 'Conexão interrompida.', 'erro');
  } else if (runtime?.aviso_aprovacao) {
    mostrarAviso(runtime.aviso_aprovacao, 'erro');
  } else {
    mostrarAviso('');
  }

  // Barra de controle
  const txtGrupo = document.getElementById('texto-grupo');
  if (txtGrupo) {
    const n = Number(abasGrupo || 0);
    txtGrupo.textContent = `Grupo roxo: ${n} ${n === 1 ? 'aba' : 'abas'}`;
  }

  const btnPausar = document.getElementById('btn-pausar');
  if (btnPausar) {
    btnPausar.textContent = cfg.pausada ? 'Retomar' : 'Pausar';
    btnPausar.className = cfg.pausada ? 'botao pequeno destaque' : 'botao pequeno';
  }

  // Aviso de nova versão
  const faixaAtu = document.getElementById('faixa-atualizar');
  if (faixaAtu) {
    if (runtime?.atualizar && runtime?.versao_disponivel) {
      faixaAtu.textContent = `Versão ${runtime.versao_disponivel} disponível no servidor.`;
      faixaAtu.hidden = false;
    } else {
      faixaAtu.hidden = true;
      faixaAtu.textContent = '';
    }
  }

  renderizarAjuda(runtime?.ajuda);
  renderizarAprovacoes(runtime?.aprovacoes_pendentes);

  // Modo de operação
  const radios = document.querySelectorAll('input[name="modo-op"]');
  for (const r of radios) r.checked = r.value === cfg.modo;
  const descModo = document.getElementById('descricao-modo');
  if (descModo) descModo.textContent = DESCRICOES_MODO[cfg.modo] || '';

  // Atividade atual
  const blocoAtiv = document.getElementById('bloco-atividade-atual');
  if (blocoAtiv) {
    if (runtime?.atividade) {
      blocoAtiv.hidden = false;
      limpar(
        blocoAtiv,
        h('span.mono', { texto: runtime.atividade.acao }),
        h('span.truncar', { texto: runtime.atividade.contexto || 'Em andamento' }),
      );
    } else {
      blocoAtiv.hidden = true;
      blocoAtiv.replaceChildren();
    }
  }

  renderizarHistorico(runtime?.historico);

  const sNome = document.getElementById('sessao-nome');
  const sDet = document.getElementById('sessao-detalhe');
  if (sNome) sNome.textContent = cfg.sessao?.nome || 'Chrome conectado';
  if (sDet) {
    const slug = cfg.sessao?.slug || 'sessao';
    const dica = cfg.sessao?.tokenDica || cfg.sessao?.token_dica || '';
    const chaveCurta = cfg.chave_servidor ? ` · Ed25519 ${String(cfg.chave_servidor).slice(0, 8)}` : '';
    sDet.textContent = `${slug} · v${versao}${dica ? ` · ${dica}` : ''}${chaveCurta}`;
  }

  // Preview da aba na Caixa
  const cTit = document.getElementById('caixa-aba-titulo');
  const cHost = document.getElementById('caixa-aba-host');
  if (cTit) cTit.textContent = abaAtiva?.titulo || 'Aba atual';
  if (cHost) {
    try {
      cHost.textContent = abaAtiva?.url ? new URL(abaAtiva.url).hostname : 'Nenhuma página web ativa';
    } catch {
      cHost.textContent = 'Página interna do navegador';
    }
  }

  renderizarCitacao(runtime);
  if (runtime?.aba_painel_preferida === 'caixa') {
    selecionarAba('caixa');
    ponte.enviar({ tipo: 'ORQ_LIMPAR_ABA_PREFERIDA' }).catch(() => {});
  }

  // Ajustes
  const chkDom = document.getElementById('chk-perguntar-dominio');
  if (chkDom) chkDom.checked = Boolean(cfg.perguntar_dominio_novo);
  const chkDbg = document.getElementById('chk-usar-debugger');
  if (chkDbg) chkDbg.checked = Boolean(cfg.usar_debugger);
  const chkPriv = document.getElementById('chk-permitir-rede-privada');
  if (chkPriv) chkPriv.checked = Boolean(cfg.permitir_rede_privada);

  renderizarListaDominios('lista-allowlist', cfg.allowlist_transfer, async (dom) => {
    const proxima = cfg.allowlist_transfer.filter((d) => d !== dom);
    await ponte.enviar({ tipo: 'ORQ_SALVAR_CONFIG', parcial: { allowlist_transfer: proxima } });
    await carregarEstado();
  });
  const contAllow = document.getElementById('cont-allowlist');
  if (contAllow) contAllow.textContent = String((cfg.allowlist_transfer || []).length);

  renderizarListaDominios('lista-bloqueados', cfg.dominios_bloqueados, async (dom) => {
    const proxima = cfg.dominios_bloqueados.filter((d) => d !== dom);
    await ponte.enviar({ tipo: 'ORQ_SALVAR_CONFIG', parcial: { dominios_bloqueados: proxima } });
    await carregarEstado();
  });
  const contBloq = document.getElementById('cont-bloqueados');
  if (contBloq) contBloq.textContent = String((cfg.dominios_bloqueados || []).length);

  renderizarListaDominios('lista-mensageiros', cfg.mensageiros_protegidos || [], async (dom) => {
    const proxima = (cfg.mensageiros_protegidos || []).filter((d) => d !== dom);
    await ponte.enviar({ tipo: 'ORQ_SALVAR_CONFIG', parcial: { mensageiros_protegidos: proxima } });
    await carregarEstado();
  });
  const contMens = document.getElementById('cont-mensageiros');
  if (contMens) contMens.textContent = String((cfg.mensageiros_protegidos || []).length);

  const selMuse = document.getElementById('sel-muse-aprovacao');
  if (selMuse) {
    const polEfetiva = cfg.modo === 'acesso_total' ? 'tudo' : cfg.muse_aprovacao;
    selMuse.value =
      polEfetiva === 'somente_leitura' || polEfetiva === 'tudo_exceto_pagamento' || polEfetiva === 'tudo'
        ? polEfetiva
        : 'perguntar';
  }
  const selPaleta = document.getElementById('sel-paleta');
  if (selPaleta) {
    selPaleta.value = normalizarPaletaPainel(cfg.paleta);
  }
  renderizarMusePainel(cfg, muse);
  renderizarMuseAjustes(cfg, muse);
}

async function responderAprovacao(id, decisao) {
  await ponte.enviar({ tipo: 'ORQ_RESOLVER_APROVACAO', id, decisao });
  await carregarEstado();
}

async function carregarEquipe() {
  const res = await ponte.enviar({ tipo: 'ORQ_LISTAR_EQUIPE' });
  if (res?.ok && Array.isArray(res.funcionarios)) {
    equipeCarregada = res.funcionarios;
    renderizarEquipe(equipeCarregada);
  }
}

async function carregarEstado() {
  const res = await ponte.enviar({ tipo: 'ORQ_OBTER_ESTADO' });
  if (res?.ok) renderizar(res);
}

function vincularEventos() {
  // Avatar principal 16x16 <canvas>
  const contMarca = document.getElementById('avatar-marca');
  if (contMarca) {
    avatarMarcaCanvas = criarCanvasAvatar('orquestrador', {
      tamanho: 'm',
      escuro: false,
      rotulo: PRODUTO,
    });
    limpar(contMarca, avatarMarcaCanvas);
  }
  atualizarAvatarFuncionario();

  // Alternar tema claro/escuro
  document.getElementById('btn-tema')?.addEventListener('click', async () => {
    const atual = document.documentElement.getAttribute('data-tema');
    const proximo = atual === 'escuro' ? 'claro' : 'escuro';
    aplicarTema(proximo);
    await ponte.enviar({ tipo: 'ORQ_SALVAR_CONFIG', parcial: { tema: proximo } });
  });

  // Fechar aviso global
  document.getElementById('btn-fechar-aviso')?.addEventListener('click', () => mostrarAviso(''));

  // Colar convite em 1 toque
  document.getElementById('btn-colar-convite')?.addEventListener('click', async (ev) => {
    const btn = ev.currentTarget;
    if (!navigator.clipboard?.readText) {
      mostrarAviso('Área de transferência indisponível neste contexto. Cole com Ctrl+V.', 'erro');
      return;
    }
    try {
      const texto = String(await navigator.clipboard.readText() || '').trim();
      if (!texto) {
        mostrarAviso('A área de transferência está vazia.', 'erro');
        return;
      }
      const inpConvite = document.getElementById('inp-convite');
      if (inpConvite) inpConvite.value = texto;
      await atualizarStatusConvite(texto);
      pulsoCopiado(btn, 'Colado ✓');
      mostrarAviso('Convite colado.', 'ok');
    } catch {
      mostrarAviso('Permita leitura da área de transferência ou cole manualmente.', 'erro');
    }
  });

  // Chips rápidos de pedido na aba Caixa
  for (const chip of document.querySelectorAll('[data-chip-pedido]')) {
    chip.addEventListener('click', () => {
      const inp = document.getElementById('inp-pedido');
      if (!inp) return;
      const texto = chip.getAttribute('data-chip-pedido') || '';
      inp.value = inp.value.trim() ? `${inp.value.trim()} ${texto}` : texto;
      inp.focus();
      pulsoCopiado(chip);
    });
  }

  // Abas
  document.getElementById('aba-btn-painel')?.addEventListener('click', () => selecionarAba('painel'));
  document.getElementById('aba-btn-muse')?.addEventListener('click', () => selecionarAba('muse'));
  document.getElementById('aba-btn-caixa')?.addEventListener('click', () => selecionarAba('caixa'));
  document.getElementById('aba-btn-ajustes')?.addEventListener('click', () => selecionarAba('ajustes'));

  let seqValidacaoConvite = 0;
  const atualizarStatusConvite = async (bruto) => {
    const seq = ++seqValidacaoConvite;
    const elStatus = document.getElementById('convite-status');
    const inpNome = document.getElementById('inp-nome');
    const texto = String(bruto || '').trim();
    if (!texto) {
      if (elStatus) {
        elStatus.hidden = true;
        elStatus.textContent = '';
        elStatus.classList.remove('ok', 'aviso-ok', 'aviso-erro');
      }
      if (inpNome) inpNome.placeholder = 'Chrome do trabalho';
      return null;
    }
    const ver = await parsearEVerificarConvite(texto);
    if (seq !== seqValidacaoConvite) return null;
    if (elStatus) {
      elStatus.hidden = false;
      elStatus.classList.toggle('ok', ver.ok);
      elStatus.classList.toggle('aviso-ok', ver.ok);
      elStatus.classList.toggle('aviso-erro', !ver.ok);
      if (ver.ok) {
        const host = (() => {
          try {
            return new URL(ver.urlBase).host;
          } catch {
            return ver.urlBase;
          }
        })();
        elStatus.textContent = `Assinatura Ed25519 válida · ${host} · chave ${ver.impressao}`;
      } else {
        elStatus.textContent = ver.erro;
      }
    }
    if (ver.ok && ver.nomeSugerido && inpNome && !inpNome.value.trim()) {
      inpNome.placeholder = ver.nomeSugerido;
    }
    return ver;
  };

  document.getElementById('inp-convite')?.addEventListener('input', (ev) => {
    atualizarStatusConvite(ev.target?.value || '').catch(() => {});
  });

  // Parear
  document.getElementById('form-parear')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const conviteBruto = (document.getElementById('inp-convite')?.value || '').trim();
    const urlBase = document.getElementById('inp-url')?.value || '';
    const codigo = document.getElementById('inp-codigo')?.value || '';
    const nome = document.getElementById('inp-nome')?.value || '';

    let payloadParear = null;
    if (conviteBruto) {
      const ver = await atualizarStatusConvite(conviteBruto);
      if (!ver?.ok) {
        mostrarAviso(ver?.erro || 'Link ou chave criptografada inválida.', 'erro');
        return;
      }
      payloadParear = {
        tipo: 'ORQ_PAREAR',
        convite: conviteBruto,
        nome,
      };
    } else {
      const vUrl = validarUrlBase(urlBase);
      if (!vUrl.ok) {
        mostrarAviso(vUrl.erro, 'erro');
        return;
      }
      const codNorm = normalizarCodigoPareamento(codigo);
      if (!codNorm) {
        mostrarAviso('Cole o link/chave criptografado ou informe um código CPC-/CHR-.', 'erro');
        return;
      }
      payloadParear = {
        tipo: 'ORQ_PAREAR',
        urlBase: vUrl.url,
        codigo: codNorm,
        nome,
      };
    }

    const btn = document.getElementById('btn-parear');
    if (btn) btn.disabled = true;
    mostrarAviso('');
    try {
      const res = await ponte.enviar(payloadParear);
      if (!res?.ok) {
        mostrarAviso(res?.erro?.mensagem || 'Não foi possível parear a extensão.', 'erro');
        return;
      }
      const inpConvite = document.getElementById('inp-convite');
      if (inpConvite) inpConvite.value = '';
      const elStatus = document.getElementById('convite-status');
      if (elStatus) {
        elStatus.hidden = true;
        elStatus.textContent = '';
      }
      const inpCodigo = document.getElementById('inp-codigo');
      if (inpCodigo) inpCodigo.value = '';
      equipeCarregada = [];
      await carregarEstado();
      selecionarAba('painel');
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  // Pausar / Retomar / Parar / Desconectar
  document.getElementById('btn-pausar')?.addEventListener('click', async () => {
    const tipo = estadoAtual?.cfg?.pausada ? 'ORQ_RETOMAR' : 'ORQ_PAUSAR';
    await ponte.enviar({ tipo });
    await carregarEstado();
  });

  vincularDoisToques(
    document.getElementById('btn-parar'),
    'Parar',
    'Confirmar parada?',
    async () => {
      await ponte.enviar({ tipo: 'ORQ_PARAR' });
      await carregarEstado();
    },
    4000,
  );

  vincularDoisToques(
    document.getElementById('btn-desconectar'),
    'Desconectar',
    'Confirmar desconexão?',
    async () => {
      await ponte.enviar({ tipo: 'ORQ_DESCONECTAR' });
      equipeCarregada = [];
      await carregarEstado();
    },
    4000,
  );

  // Modo de atuação
  document.getElementById('seletor-modo')?.addEventListener('change', async (ev) => {
    const alvo = ev.target;
    if (alvo?.name !== 'modo-op') return;
    await ponte.enviar({ tipo: 'ORQ_SALVAR_CONFIG', parcial: { modo: alvo.value } });
    await carregarEstado();
  });

  // Citação de trecho da página
  document.getElementById('btn-citar')?.addEventListener('click', async () => {
    mostrarAvisoCitacao('');
    const res = await ponte.enviar({ tipo: 'ORQ_CITAR_INICIAR' });
    if (!res?.ok && res?.erro?.mensagem) mostrarAvisoCitacao(res.erro.mensagem);
    await carregarEstado();
  });
  for (const [id, comando] of [
    ['btn-citar-pai', 'pai'],
    ['btn-citar-filho', 'filho'],
    ['btn-citar-confirmar', 'confirmar'],
    ['btn-citar-cancelar', 'cancelar'],
  ]) {
    document.getElementById(id)?.addEventListener('click', async () => {
      await ponte.enviar({ tipo: 'ORQ_CITAR_COMANDO', comando });
      await carregarEstado();
    });
  }
  document.getElementById('btn-citar-selecao')?.addEventListener('click', async () => {
    salvarEdicaoCitacaoAtual();
    mostrarAvisoCitacao('');
    const res = await ponte.enviar({ tipo: 'ORQ_CITAR_SELECAO' });
    if (!res?.ok && res?.erro?.mensagem) mostrarAvisoCitacao(res.erro.mensagem);
    await carregarEstado();
  });
  document.getElementById('btn-citar-print')?.addEventListener('click', async () => {
    salvarEdicaoCitacaoAtual();
    mostrarAvisoCitacao('');
    const res = await ponte.enviar({ tipo: 'ORQ_CITAR_PRINT_ABA' });
    if (!res?.ok && res?.erro?.mensagem) mostrarAvisoCitacao(res.erro.mensagem);
    await carregarEstado();
  });
  document.getElementById('btn-citacoes-limpar')?.addEventListener('click', async () => {
    edicoesCitacao.clear();
    idCitacaoAtiva = null;
    await ponte.enviar({ tipo: 'ORQ_CITAR_DESCARTAR' });
    await carregarEstado();
  });
  document.getElementById('inp-citacao-texto')?.addEventListener('input', salvarEdicaoCitacaoAtual);
  document.getElementById('chk-citacao-html')?.addEventListener('change', salvarEdicaoCitacaoAtual);
  document.getElementById('chk-citacao-print')?.addEventListener('change', salvarEdicaoCitacaoAtual);
  document.getElementById('btn-citacao-remover')?.addEventListener('click', async () => {
    const pilha = pilhaCitacoesRuntime(estadoAtual?.runtime);
    if (pilha.length > 1 && idCitacaoAtiva) {
      edicoesCitacao.delete(idCitacaoAtiva);
      const removerId = idCitacaoAtiva;
      idCitacaoAtiva = null;
      await ponte.enviar({ tipo: 'ORQ_CITAR_REMOVER_ITEM', id: removerId });
    } else {
      edicoesCitacao.clear();
      idCitacaoAtiva = null;
      await ponte.enviar({ tipo: 'ORQ_CITAR_DESCARTAR' });
    }
    await carregarEstado();
  });
  document.getElementById('btn-abrir-caixa-portal')?.addEventListener('click', async () => {
    if (!ultimaCaixaUrl) return;
    await ponte.enviar({ tipo: 'ORQ_ABRIR_URL_CAIXA', url: ultimaCaixaUrl });
  });

  // Seletor de funcionário
  document.getElementById('sel-equipe')?.addEventListener('change', atualizarAvatarFuncionario);

  async function dispararEnvioCaixa(modoEnvio) {
    salvarEdicaoCitacaoAtual();
    const inpPedido = document.getElementById('inp-pedido');
    const pedido = (inpPedido?.value || '').trim();
    const retorno = document.getElementById('retorno-caixa');
    const btnAbrirCaixa = document.getElementById('btn-abrir-caixa-portal');
    if (btnAbrirCaixa) btnAbrirCaixa.hidden = true;
    ultimaCaixaUrl = null;
    if (!pedido) {
      if (retorno) retorno.textContent = 'Escreva um pedido antes de enviar.';
      return;
    }
    const btnEnviar = document.getElementById('btn-enviar-caixa');
    const btnRasc = document.getElementById('btn-rascunho-caixa');
    if (btnEnviar) btnEnviar.disabled = true;
    if (btnRasc) btnRasc.disabled = true;
    if (retorno) retorno.textContent = modoEnvio === 'rascunho' ? 'Abrindo rascunho na Caixa...' : 'Enviando para a Caixa...';
    const pilha = pilhaCitacoesRuntime(estadoAtual?.runtime);
    const temCit = pilha.length > 0;
    const msg = {
      tipo: 'ORQ_ENVIAR_CAIXA',
      pedido,
      modo: modoEnvio,
      incluirTexto: Boolean(document.getElementById('chk-texto-aba')?.checked),
      incluirPrint: Boolean(document.getElementById('chk-print-aba')?.checked),
      funcionarioSlug: document.getElementById('sel-equipe')?.value || null,
      citacao: temCit
        ? {
            texto: document.getElementById('inp-citacao-texto')?.value ?? '',
            incluirHtml: Boolean(document.getElementById('chk-citacao-html')?.checked),
          }
        : null,
    };
    if (temCit && pilha.length > 1) {
      msg.citacoes = pilha.map((c) => {
        const ed = (c.id && edicoesCitacao.get(c.id)) || null;
        return {
          id: c.id,
          texto: ed ? ed.texto : c.texto,
          incluirHtml: ed ? ed.incluirHtml : c.incluir_html !== false,
          incluirPrint: ed ? ed.incluirPrint : c.incluir_print !== false,
        };
      });
    } else if (temCit && pilha[0]?.print_base64) {
      msg.citacoes = [
        {
          id: pilha[0].id,
          texto: document.getElementById('inp-citacao-texto')?.value ?? '',
          incluirHtml: Boolean(document.getElementById('chk-citacao-html')?.checked),
          incluirPrint: Boolean(document.getElementById('chk-citacao-print')?.checked),
        },
      ];
    }
    try {
      const res = await ponte.enviar(msg);
      if (!res?.ok) {
        let txt = res?.erro?.mensagem || 'Falha ao enviar para a Caixa.';
        if (temCit) txt += ' A citação continua aqui.';
        if (retorno) retorno.textContent = txt;
        await carregarEstado();
        return;
      }
      if (inpPedido) inpPedido.value = '';
      edicoesCitacao.clear();
      idCitacaoAtiva = null;
      if (retorno) {
        let txt;
        if (res.destino === 'caixa') {
          const printsTxt = res.anexos_salvos > 0 ? ` · ${res.anexos_salvos} print(s) anexado(s)` : '';
          txt = `Enviado para a Caixa (pedido #${res.item_id}${printsTxt}).`;
          if (res.caixa_url) {
            ultimaCaixaUrl = res.caixa_url;
            if (btnAbrirCaixa) btnAbrirCaixa.hidden = false;
          }
        } else if (res.destino === 'rascunho') {
          if (res.rascunho_url) {
            ultimaCaixaUrl = res.rascunho_url;
            if (btnAbrirCaixa) btnAbrirCaixa.hidden = false;
          }
          txt = res.aba_aberta
            ? 'Rascunho aberto no portal: revise e envie por lá. Nada foi enviado ainda.'
            : `Rascunho criado: abra ${res.rascunho_url} para revisar e enviar (vale 10 minutos).`;
        } else {
          txt = `Enviado para a Caixa (conversa #${res.conversa_id}).`;
        }
        pulsoCopiado(modoEnvio === 'rascunho' ? btnRasc : btnEnviar, modoEnvio === 'rascunho' ? 'Aberto ✓' : 'Enviado ✓');
        if (res.citacao_enviada && res.contexto_aba_ignorado) {
          txt += ' O texto da aba não foi junto: a aba ativa não é a da citação.';
        }
        retorno.textContent = txt;
      }
      if (res.citacao_enviada) await carregarEstado();
    } finally {
      if (btnEnviar) btnEnviar.disabled = false;
      if (btnRasc) btnRasc.disabled = false;
    }
  }

  document.getElementById('form-caixa')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    await dispararEnvioCaixa('enviar');
  });
  document.getElementById('btn-rascunho-caixa')?.addEventListener('click', async () => {
    await dispararEnvioCaixa('rascunho');
  });

  // Ajustes
  document.getElementById('chk-perguntar-dominio')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { perguntar_dominio_novo: Boolean(ev.target.checked) },
    });
    pulsoCopiado(ev.target.closest('label'));
    await carregarEstado();
  });

  document.getElementById('chk-usar-debugger')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { usar_debugger: Boolean(ev.target.checked) },
    });
    pulsoCopiado(ev.target.closest('label'));
    await carregarEstado();
  });

  document.getElementById('chk-permitir-rede-privada')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { permitir_rede_privada: Boolean(ev.target.checked) },
    });
    pulsoCopiado(ev.target.closest('label'));
    await carregarEstado();
  });

  document.getElementById('form-allowlist')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const inp = document.getElementById('inp-allowlist');
    const entrada = normalizarEntradaAllowlist(inp?.value || '');
    if (!entrada) {
      mostrarAviso('Informe um domínio válido, localhost[:porta], IP local (127.x/10.x/172.16-31.x/192.168.x) ou *.local.', 'erro');
      return;
    }
    mostrarAviso('');
    const lista = [...(estadoAtual?.cfg?.allowlist_transfer || []), entrada];
    await ponte.enviar({ tipo: 'ORQ_SALVAR_CONFIG', parcial: { allowlist_transfer: lista } });
    if (inp) inp.value = '';
    await carregarEstado();
  });

  document.getElementById('form-bloqueados')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const inp = document.getElementById('inp-bloqueado');
    const dom = normalizarDominio(inp?.value || '');
    if (!dom) {
      mostrarAviso('Informe um domínio público válido para bloquear.', 'erro');
      return;
    }
    mostrarAviso('');
    const lista = [...(estadoAtual?.cfg?.dominios_bloqueados || []), dom];
    await ponte.enviar({ tipo: 'ORQ_SALVAR_CONFIG', parcial: { dominios_bloqueados: lista } });
    if (inp) inp.value = '';
    await carregarEstado();
  });

  document.getElementById('form-mensageiros')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const inp = document.getElementById('inp-mensageiro');
    const dom = normalizarDominio(inp?.value || '');
    if (!dom) {
      mostrarAviso('Informe um domínio público válido para proteger.', 'erro');
      return;
    }
    mostrarAviso('');
    const lista = [...(estadoAtual?.cfg?.mensageiros_protegidos || []), dom];
    await ponte.enviar({ tipo: 'ORQ_SALVAR_CONFIG', parcial: { mensageiros_protegidos: lista } });
    if (inp) inp.value = '';
    await carregarEstado();
  });

  document.getElementById('sel-muse-aprovacao')?.addEventListener('change', async (ev) => {
    const bruto = ev.target?.value;
    const valor =
      bruto === 'somente_leitura' || bruto === 'tudo_exceto_pagamento' || bruto === 'tudo'
        ? bruto
        : 'perguntar';
    await ponte.enviar({ tipo: 'ORQ_SALVAR_CONFIG', parcial: { muse_aprovacao: valor } });
    await carregarEstado();
  });

  const abrirAbaMuse = async () => {
    const res = await ponte.enviar({ tipo: 'ORQ_ABRIR_MUSE' });
    if (!res?.ok) {
      mostrarAviso(res?.erro?.mensagem || 'Não foi possível abrir o Muse AI.', 'erro');
      return;
    }
    await carregarEstado();
  };

  const mostrarAvisoCotaMuse = (texto, tipo = 'aviso') => {
    const el = document.getElementById('muse-cota-aviso');
    if (!el) return;
    if (!texto) {
      el.hidden = true;
      el.textContent = '';
      el.className = 'aviso-inline';
      return;
    }
    el.textContent = texto;
    el.className = tipo === 'ok' ? 'aviso-inline ok' : tipo === 'erro' ? 'aviso-inline erro' : 'aviso-inline';
    el.hidden = false;
  };

  document.getElementById('btn-abrir-muse')?.addEventListener('click', abrirAbaMuse);
  document.getElementById('btn-abrir-muse-aba')?.addEventListener('click', abrirAbaMuse);

  document.getElementById('btn-sincronizar-muse')?.addEventListener('click', async () => {
    if (sincronizandoCotaMuse) return;
    const btn = document.getElementById('btn-sincronizar-muse');
    sincronizandoCotaMuse = true;
    if (btn) {
      btn.disabled = true;
      btn.setAttribute('aria-busy', 'true');
      btn.textContent = 'Sincronizando...';
    }
    mostrarAvisoCotaMuse('');
    try {
      const res = await ponte.enviar({ tipo: 'ORQ_SINCRONIZAR_COTA_MUSE' });
      if (!res?.ok) {
        const msg =
          res?.mensagem ||
          res?.erro?.mensagem ||
          'Não foi possível sincronizar a cota do Muse AI.';
        const tipoAviso = res?.motivo === 'sem_aba_muse' || res?.motivo === 'cota_nao_detectada' ? 'aviso' : 'erro';
        mostrarAvisoCotaMuse(msg, tipoAviso);
        return;
      }
      if (res.cota && estadoAtual) {
        estadoAtual = {
          ...estadoAtual,
          muse: {
            ...(estadoAtual.muse || {}),
            aba_aberta: true,
            tab_id: res.tab_id ?? estadoAtual.muse?.tab_id ?? null,
            cota: res.cota,
          },
        };
        renderizarMusePainel(estadoAtual.cfg, estadoAtual.muse);
        renderizarMuseAjustes(estadoAtual.cfg, estadoAtual.muse);
      }
      await carregarEstado();
      mostrarAvisoCotaMuse('Cota do Muse AI sincronizada.', 'ok');
    } catch (err) {
      mostrarAvisoCotaMuse(String(err?.message || err || 'Erro ao sincronizar a cota do Muse AI.'), 'erro');
    } finally {
      sincronizandoCotaMuse = false;
      if (btn) {
        btn.disabled = false;
        btn.removeAttribute('aria-busy');
        btn.textContent = 'Sincronizar agora';
      }
    }
  });

  document.getElementById('btn-ajustar-muse')?.addEventListener('click', () => {
    selecionarAba('muse');
  });

  document.getElementById('sel-paleta')?.addEventListener('change', async (ev) => {
    const valor = normalizarPaletaPainel(ev.target?.value);
    aplicarTema(estadoAtual?.cfg?.tema || 'sistema', valor);
    await ponte.enviar({ tipo: 'ORQ_SALVAR_CONFIG', parcial: { paleta: valor } });
    pulsoCopiado(ev.target);
    await carregarEstado();
  });

  document.getElementById('chk-muse-auto-aprovar')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { muse_auto_aprovar: Boolean(ev.target?.checked) },
    });
    await carregarEstado();
  });

  document.getElementById('chk-muse-expandir-pendentes')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { muse_expandir_pendentes: Boolean(ev.target?.checked) },
    });
    await carregarEstado();
  });

  document.getElementById('chk-muse-sempre-permitir')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { muse_preferir_sempre_permitir: Boolean(ev.target?.checked) },
    });
    await carregarEstado();
  });

  document.getElementById('chk-muse-som-concluir')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { muse_som_concluir: Boolean(ev.target?.checked) },
    });
    await carregarEstado();
  });

  document.getElementById('chk-muse-som-aprovar')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { muse_som_aprovar: Boolean(ev.target?.checked) },
    });
    await carregarEstado();
  });

  document.getElementById('chk-muse-interface')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { muse_interface_ativa: Boolean(ev.target?.checked) },
    });
    await carregarEstado();
  });

  document.getElementById('chk-muse-horarios')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { muse_mostrar_horarios: Boolean(ev.target?.checked) },
    });
    await carregarEstado();
  });

  document.getElementById('chk-muse-canais-final')?.addEventListener('change', async (ev) => {
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_CONFIG',
      parcial: { muse_canais_no_final: Boolean(ev.target?.checked) },
    });
    await carregarEstado();
  });

  document.getElementById('btn-testar-som-muse')?.addEventListener('click', () => {
    if (!tocarSomPreviewMuse()) {
      mostrarAviso('Áudio do navegador indisponível neste momento.', 'erro');
    }
  });

  document.getElementById('btn-limpar-log-muse')?.addEventListener('click', async () => {
    await ponte.enviar({ tipo: 'ORQ_LIMPAR_LOG_MUSE' });
    await carregarEstado();
  });

  document.getElementById('form-muse-pasta')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const inpNome = document.getElementById('inp-muse-pasta-nome');
    const selCor = document.getElementById('sel-muse-pasta-cor');
    const nome = String(inpNome?.value || '').trim().slice(0, 60);
    if (!nome) {
      mostrarAviso('Informe o nome da pasta do Muse AI.', 'erro');
      return;
    }
    mostrarAviso('');
    const pastas = estadoAtual?.muse?.pastas || { grupos: [], atribuicoes: {} };
    const grupos = Array.isArray(pastas.grupos) ? [...pastas.grupos] : [];
    grupos.push({
      id: `grp_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      nome,
      cor: selCor?.value || 'ultramar',
      recolhido: false,
    });
    await ponte.enviar({
      tipo: 'ORQ_SALVAR_PASTAS_MUSE',
      pastas: { grupos, atribuicoes: pastas.atribuicoes || {} },
    });
    if (inpNome) inpNome.value = '';
    await carregarEstado();
  });

  document.getElementById('btn-exportar-pastas-muse')?.addEventListener('click', () => {
    const pastas = estadoAtual?.muse?.pastas || { grupos: [], atribuicoes: {} };
    const gatilhos = estadoAtual?.muse?.gatilhos || [];
    const conteudo = JSON.stringify({ ...pastas, gatilhos, versao: 1 }, null, 2);
    const blob = new Blob([conteudo], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `corppane-muse-backup-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  document.getElementById('btn-importar-pastas-muse')?.addEventListener('click', () => {
    document.getElementById('inp-importar-pastas-muse')?.click();
  });

  document.getElementById('inp-importar-pastas-muse')?.addEventListener('change', async (ev) => {
    const arq = ev.target?.files?.[0];
    if (!arq) return;
    try {
      const bruto = JSON.parse(await arq.text());
      if (bruto && typeof bruto === 'object') {
        await ponte.enviar({ tipo: 'ORQ_SALVAR_PASTAS_MUSE', pastas: bruto });
        const listaG = Array.isArray(bruto.gatilhos)
          ? bruto.gatilhos
          : Array.isArray(bruto.snippets)
            ? bruto.snippets
            : null;
        if (listaG) {
          await ponte.enviar({ tipo: 'ORQ_SALVAR_GATILHOS_MUSE', gatilhos: listaG });
        }
        mostrarAviso('Backup do Muse AI importado.', 'ok');
        await carregarEstado();
      }
    } catch {
      mostrarAviso('Arquivo JSON de backup inválido.', 'erro');
    } finally {
      ev.target.value = '';
    }
  });

  document.getElementById('form-muse-gatilho')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const inpCmd = document.getElementById('inp-muse-gatilho-cmd');
    const inpAtalho = document.getElementById('inp-muse-gatilho-atalho');
    const inpTexto = document.getElementById('inp-muse-gatilho-texto');
    let cmd = String(inpCmd?.value || '').trim().replace(/\s+/g, '');
    const atalho = String(inpAtalho?.value || '').trim().slice(0, 32);
    const texto = String(inpTexto?.value || '').trim();
    if (!texto || (!cmd && !atalho)) {
      mostrarAviso('Informe /comando ou atalho e o texto do gatilho.', 'erro');
      return;
    }
    if (cmd && !cmd.startsWith('/')) cmd = `/${cmd}`;
    mostrarAviso('');
    const atuais = Array.isArray(estadoAtual?.muse?.gatilhos) ? [...estadoAtual.muse.gatilhos] : [];
    atuais.unshift({
      id: `gat_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      gatilho: cmd.slice(0, 32),
      atalho,
      texto: texto.slice(0, 4000),
    });
    await ponte.enviar({ tipo: 'ORQ_SALVAR_GATILHOS_MUSE', gatilhos: atuais });
    if (inpCmd) inpCmd.value = '';
    if (inpAtalho) inpAtalho.value = '';
    if (inpTexto) inpTexto.value = '';
    await carregarEstado();
  });

  ponte.assinar(() => {
    carregarEstado().catch(() => {});
  });
}

if (typeof document !== 'undefined') {
  vincularEventos();
  carregarEstado().catch(() => {});
}
